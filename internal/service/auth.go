package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/brionac626/member-service/internal/config"
	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/mailer"
	"github.com/brionac626/member-service/internal/oauth"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/store/sqlc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var otpCodePattern = regexp.MustCompile(`^[0-9]{6}$`)

type AuthService struct {
	cfg      *config.Config
	tx       *db.TxManager
	tokens   *security.TokenManager
	limiter  security.OTPRateLimiter
	mailer   mailer.EmailSender
	google   oauth.GoogleProvider
}

func NewAuthService(
	cfg *config.Config,
	tx *db.TxManager,
	tokens *security.TokenManager,
	limiter security.OTPRateLimiter,
	mailSender mailer.EmailSender,
	googleProvider oauth.GoogleProvider,
) *AuthService {
	return &AuthService{
		cfg:     cfg,
		tx:      tx,
		tokens:  tokens,
		limiter: limiter,
		mailer:  mailSender,
		google:  googleProvider,
	}
}

func normalizeAndValidateEmail(raw string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" || len(trimmed) > 254 {
		return "", ErrBadRequest("INVALID_EMAIL", "Please provide a valid email address.")
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil || strings.ToLower(addr.Address) != trimmed || !strings.Contains(trimmed, "@") {
		return "", ErrBadRequest("INVALID_EMAIL", "Please provide a valid email address.")
	}
	return trimmed, nil
}

func (s *AuthService) RequestEmailOTP(ctx context.Context, rawEmail string, meta RequestMeta) (expiresIn int, resendAfter int, err error) {
	email, err := normalizeAndValidateEmail(rawEmail)
	if err != nil {
		return 0, 0, err
	}

	ipKey := ""
	if meta.IPAddress != nil && meta.IPAddress.IsValid() {
		ipKey = meta.IPAddress.String()
	}
	if s.limiter != nil {
		if allowed, retryAfter := s.limiter.AllowOTPRequest(ipKey, email); !allowed {
			return 0, 0, NewAppError(
				http.StatusTooManyRequests,
				"RATE_LIMITED",
				"Too many verification code requests. Please try again later.",
				map[string]any{"retry_after_seconds": max(int(retryAfter.Seconds()), 1)},
			)
		}
	}

	code, err := security.GenerateOTPCode()
	if err != nil {
		return 0, 0, err
	}
	codeHash := security.HashOTP(s.cfg.OTPPepper, email, code)
	challengeID, err := uuid.NewV7()
	if err != nil {
		return 0, 0, fmt.Errorf("generate challenge id: %w", err)
	}
	expiresAt := time.Now().UTC().Add(s.cfg.OTPTTL)

	err = s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		if err := q.InvalidateActiveChallengesByEmail(ctx, email); err != nil {
			return fmt.Errorf("invalidate old challenges: %w", err)
		}
		if _, err := q.CreateAuthChallenge(ctx, sqlc.CreateAuthChallengeParams{
			ID:          challengeID,
			Lower:       email,
			CodeHash:    codeHash,
			MaxAttempts: int32(s.cfg.OTPMaxAttempts),
			ExpiresAt:   expiresAt,
			RequestIp:   meta.IPAddress,
		}); err != nil {
			return fmt.Errorf("create auth challenge: %w", err)
		}
		return recordAudit(ctx, q, meta, auditInput{
			ActorType:    "anonymous",
			Action:       "auth.otp.requested",
			ResourceType: "auth",
			Changes: map[string]any{
				"email_masked": security.MaskEmail(email),
			},
		})
	})
	if err != nil {
		return 0, 0, err
	}

	if err := s.mailer.SendOTP(ctx, email, code, s.cfg.OTPTTL); err != nil {
		return 0, 0, fmt.Errorf("dispatch otp email: %w", err)
	}

	return int(s.cfg.OTPTTL.Seconds()), 60, nil
}

func (s *AuthService) VerifyEmailOTP(ctx context.Context, rawEmail, code string, meta RequestMeta) (*AuthResult, error) {
	email, err := normalizeAndValidateEmail(rawEmail)
	if err != nil {
		return nil, err
	}
	code = strings.TrimSpace(code)
	if !otpCodePattern.MatchString(code) {
		return nil, ErrBadRequest("INVALID_OTP_FORMAT", "Verification code must be a 6-digit number.")
	}

	var (
		authRes *AuthResult
		authErr *AppError
	)

	err = s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		ch, err := q.GetLatestActiveChallengeByEmailForUpdate(ctx, email)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				if aErr := recordAudit(ctx, q, meta, auditInput{
					ActorType:    "anonymous",
					Action:       "auth.otp.failed",
					ResourceType: "auth",
					Changes: map[string]any{
						"email_masked": security.MaskEmail(email),
						"reason":       "challenge_not_found",
					},
				}); aErr != nil {
					return aErr
				}
				authErr = ErrUnauthorized("OTP_INVALID", "The verification code is invalid or has expired.")
				return nil
			}
			return fmt.Errorf("get active challenge: %w", err)
		}

		now := time.Now().UTC()
		if now.After(ch.ExpiresAt) || ch.Attempts >= ch.MaxAttempts {
			if _, err := q.ConsumeChallenge(ctx, ch.ID); err != nil {
				return fmt.Errorf("consume expired challenge: %w", err)
			}
			if aErr := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "anonymous",
				Action:       "auth.otp.failed",
				ResourceType: "auth",
				Changes: map[string]any{
					"email_masked": security.MaskEmail(email),
					"reason":       "expired_or_max_attempts",
				},
			}); aErr != nil {
				return aErr
			}
			authErr = ErrUnauthorized("OTP_INVALID", "The verification code is invalid or has expired.")
			return nil
		}

		expectedHash := security.HashOTP(s.cfg.OTPPepper, email, code)
		if !security.ConstantTimeHashEqual(ch.CodeHash, expectedHash) {
			updated, err := q.IncrementChallengeAttempts(ctx, ch.ID)
			if err != nil {
				return fmt.Errorf("increment challenge attempts: %w", err)
			}
			if aErr := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "anonymous",
				Action:       "auth.otp.failed",
				ResourceType: "auth",
				Changes: map[string]any{
					"email_masked": security.MaskEmail(email),
					"reason":       "invalid_code",
					"attempts":     updated.Attempts,
				},
			}); aErr != nil {
				return aErr
			}
			authErr = ErrUnauthorized("OTP_INVALID", "The verification code is invalid or has expired.")
			return nil
		}

		if _, err := q.ConsumeChallenge(ctx, ch.ID); err != nil {
			return fmt.Errorf("consume challenge: %w", err)
		}

		user, isNew, appErr, err := s.findOrCreateUserTx(ctx, q, email, "", "", "email_otp", meta)
		if err != nil {
			return err
		}
		if appErr != nil {
			authErr = appErr
			return nil
		}

		rawRefresh, _, err := s.createRefreshSessionTx(ctx, q, user.ID, uuid.Nil, meta)
		if err != nil {
			return err
		}

		uid := user.ID
		if err := recordAudit(ctx, q, meta, auditInput{
			ActorType:    user.Role,
			ActorID:      &uid,
			ActorRole:    user.Role,
			Action:       "auth.otp.verified",
			ResourceType: "auth",
			TargetUserID: &uid,
			Changes: map[string]any{
				"method":      "email_otp",
				"is_new_user": isNew,
			},
		}); err != nil {
			return err
		}

		accessToken, err := s.tokens.IssueAccessToken(user.ID, user.Email, user.Role)
		if err != nil {
			return err
		}

		authRes = &AuthResult{
			AccessToken:  accessToken,
			RefreshToken: rawRefresh,
			ExpiresIn:    int(s.tokens.AccessTTL().Seconds()),
			User:         toUserDTO(user),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if authErr != nil {
		return nil, authErr
	}
	return authRes, nil
}

func (s *AuthService) StartGoogleOAuth(ctx context.Context, redirectURI string) (string, error) {
	if s.google == nil || !s.google.Enabled() {
		return "", NewAppError(http.StatusServiceUnavailable, "OAUTH_NOT_CONFIGURED", "Google OAuth is not configured on this server.", nil)
	}
	redirectURI = strings.TrimSpace(redirectURI)
	if !s.cfg.IsAllowedRedirectURI(redirectURI) {
		return "", ErrBadRequest("INVALID_REDIRECT_URI", "The provided redirect_uri is not allowed.")
	}

	state, err := security.GenerateRandomToken(32)
	if err != nil {
		return "", err
	}
	pkceVerifier, err := security.GenerateRandomToken(32)
	if err != nil {
		return "", err
	}

	_, err = s.tx.Queries().CreateOAuthState(ctx, sqlc.CreateOAuthStateParams{
		State:        state,
		PkceVerifier: pkceVerifier,
		RedirectUri:  redirectURI,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	})
	if err != nil {
		return "", fmt.Errorf("persist oauth state: %w", err)
	}

	authURL, err := s.google.AuthCodeURL(state, pkceVerifier)
	if err != nil {
		return "", err
	}
	return authURL, nil
}

func (s *AuthService) HandleGoogleOAuthCallback(ctx context.Context, state, code string, meta RequestMeta) (string, error) {
	if s.google == nil || !s.google.Enabled() {
		return "", NewAppError(http.StatusServiceUnavailable, "OAUTH_NOT_CONFIGURED", "Google OAuth is not configured on this server.", nil)
	}
	state = strings.TrimSpace(state)
	code = strings.TrimSpace(code)
	if state == "" || code == "" {
		return "", ErrBadRequest("INVALID_OAUTH_CALLBACK", "Both state and code query parameters are required.")
	}

	// Step 1: Validate state and obtain pkce_verifier before calling Google.
	var stored sqlc.OauthState
	err := s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		st, err := q.GetOAuthStateForUpdate(ctx, state)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrBadRequest("INVALID_OAUTH_STATE", "OAuth state is invalid or expired.")
			}
			return fmt.Errorf("get oauth state: %w", err)
		}
		if st.ConsumedAt != nil || st.ExchangeCodeHash.Valid || time.Now().UTC().After(st.ExpiresAt) {
			return ErrBadRequest("INVALID_OAUTH_STATE", "OAuth state is invalid or expired.")
		}
		stored = st
		return nil
	})
	if err != nil {
		return "", err
	}

	// Step 2: Exchange code with Google & verify OIDC id_token outside DB tx.
	info, err := s.google.ExchangeAndVerify(ctx, code, stored.PkceVerifier)
	if err != nil {
		return "", ErrUnauthorized("OAUTH_EXCHANGE_FAILED", "Failed to verify Google authentication.")
	}

	if !info.EmailVerified {
		_ = s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
			_, _ = q.ConsumeOAuthState(ctx, state)
			return nil
		})
		return "", ErrForbidden("OAUTH_EMAIL_UNVERIFIED", "Google account email must be verified to sign in.")
	}

	exchangeCode, err := security.GenerateRandomToken(32)
	if err != nil {
		return "", err
	}
	exchangeHash := security.HashTokenSHA256(exchangeCode)

	var appErr *AppError
	err = s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		// Re-lock state to guarantee single callback consumption.
		st, err := q.GetOAuthStateForUpdate(ctx, state)
		if err != nil {
			return ErrBadRequest("INVALID_OAUTH_STATE", "OAuth state is invalid or expired.")
		}
		if st.ConsumedAt != nil || st.ExchangeCodeHash.Valid || time.Now().UTC().After(st.ExpiresAt) {
			return ErrBadRequest("INVALID_OAUTH_STATE", "OAuth state is invalid or expired.")
		}

		var (
			user   sqlc.User
			isNew  bool
			linked bool
		)

		ident, err := q.GetIdentityByProviderSubject(ctx, sqlc.GetIdentityByProviderSubjectParams{
			Provider:        "google",
			ProviderSubject: info.Subject,
		})
		if err == nil {
			u, err := q.GetUserByID(ctx, ident.UserID)
			if err != nil {
				return fmt.Errorf("get user by identity: %w", err)
			}
			if u.Status != "active" {
				appErr = ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active.")
				_, _ = q.ConsumeOAuthState(ctx, state)
				return nil
			}
			user = u
		} else if errors.Is(err, pgx.ErrNoRows) {
			var uErr *AppError
			user, isNew, uErr, err = s.findOrCreateUserTx(ctx, q, info.Email, info.Name, info.Picture, "google_oauth", meta)
			if err != nil {
				return err
			}
			if uErr != nil {
				appErr = uErr
				_, _ = q.ConsumeOAuthState(ctx, state)
				return nil
			}

			identID, err := uuid.NewV7()
			if err != nil {
				return fmt.Errorf("generate identity id: %w", err)
			}
			if _, err := q.CreateIdentity(ctx, sqlc.CreateIdentityParams{
				ID:              identID,
				UserID:          user.ID,
				Provider:        "google",
				ProviderSubject: info.Subject,
				Lower:           info.Email,
			}); err != nil {
				return fmt.Errorf("create google identity: %w", err)
			}
			linked = !isNew
		} else {
			return fmt.Errorf("lookup google identity: %w", err)
		}

		uid := user.ID
		if linked {
			if err := recordAudit(ctx, q, meta, auditInput{
				ActorType:    user.Role,
				ActorID:      &uid,
				ActorRole:    user.Role,
				Action:       "auth.oauth.linked",
				ResourceType: "auth",
				TargetUserID: &uid,
				Changes: map[string]any{
					"provider": "google",
				},
			}); err != nil {
				return err
			}
		}

		if err := recordAudit(ctx, q, meta, auditInput{
			ActorType:    user.Role,
			ActorID:      &uid,
			ActorRole:    user.Role,
			Action:       "auth.oauth.login",
			ResourceType: "auth",
			TargetUserID: &uid,
			Changes: map[string]any{
				"provider":    "google",
				"is_new_user": isNew,
			},
		}); err != nil {
			return err
		}

		if _, err := q.SetOAuthExchangeCode(ctx, sqlc.SetOAuthExchangeCodeParams{
			State:            state,
			ExchangeCodeHash: pgtype.Text{String: exchangeHash, Valid: true},
			ExchangedUserID:  &uid,
			ExpiresAt:        time.Now().UTC().Add(30 * time.Second),
		}); err != nil {
			return fmt.Errorf("set oauth exchange code: %w", err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if appErr != nil {
		return "", appErr
	}

	parsedRedirect, err := url.Parse(stored.RedirectUri)
	if err != nil {
		return "", fmt.Errorf("parse redirect_uri: %w", err)
	}
	qs := parsedRedirect.Query()
	qs.Set("code", exchangeCode)
	parsedRedirect.RawQuery = qs.Encode()
	return parsedRedirect.String(), nil
}

func (s *AuthService) ExchangeOAuthCode(ctx context.Context, rawCode string, meta RequestMeta) (*AuthResult, error) {
	rawCode = strings.TrimSpace(rawCode)
	if len(rawCode) < 16 || len(rawCode) > 256 {
		return nil, ErrBadRequest("INVALID_EXCHANGE_CODE", "Exchange code format is invalid.")
	}

	hash := security.HashTokenSHA256(rawCode)
	var authRes *AuthResult

	err := s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		st, err := q.GetOAuthStateByExchangeHashForUpdate(ctx, pgtype.Text{String: hash, Valid: true})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized("INVALID_EXCHANGE_CODE", "Exchange code is invalid or has expired.")
			}
			return fmt.Errorf("lookup exchange code: %w", err)
		}
		if st.ConsumedAt != nil || st.ExchangedUserID == nil || time.Now().UTC().After(st.ExpiresAt) {
			return ErrUnauthorized("INVALID_EXCHANGE_CODE", "Exchange code is invalid or has expired.")
		}

		if _, err := q.ConsumeOAuthState(ctx, st.State); err != nil {
			return fmt.Errorf("consume oauth state: %w", err)
		}

		user, err := q.GetUserByID(ctx, *st.ExchangedUserID)
		if err != nil {
			return fmt.Errorf("get exchanged user: %w", err)
		}
		if user.Status != "active" {
			return ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active.")
		}

		rawRefresh, _, err := s.createRefreshSessionTx(ctx, q, user.ID, uuid.Nil, meta)
		if err != nil {
			return err
		}

		accessToken, err := s.tokens.IssueAccessToken(user.ID, user.Email, user.Role)
		if err != nil {
			return err
		}

		authRes = &AuthResult{
			AccessToken:  accessToken,
			RefreshToken: rawRefresh,
			ExpiresIn:    int(s.tokens.AccessTTL().Seconds()),
			User:         toUserDTO(user),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return authRes, nil
}

func (s *AuthService) Refresh(ctx context.Context, rawRefreshToken string, meta RequestMeta) (*AuthResult, error) {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return nil, ErrUnauthorized("MISSING_REFRESH_TOKEN", "Refresh token is required.")
	}

	tokenHash := security.HashTokenSHA256(rawRefreshToken)
	var (
		authRes *AuthResult
		authErr *AppError
	)

	err := s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		rt, err := q.GetRefreshTokenByHashForUpdate(ctx, tokenHash)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				authErr = ErrUnauthorized("INVALID_REFRESH_TOKEN", "Refresh token is invalid.")
				return nil
			}
			return fmt.Errorf("get refresh token: %w", err)
		}

		uid := rt.UserID

		// Reuse detection: if a previously revoked token is presented again, revoke the entire family!
		if rt.RevokedAt != nil {
			if err := q.RevokeRefreshTokenFamily(ctx, rt.FamilyID); err != nil {
				return fmt.Errorf("revoke refresh token family: %w", err)
			}
			if err := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "user",
				ActorID:      &uid,
				Action:       "auth.token.reuse_detected",
				ResourceType: "auth",
				TargetUserID: &uid,
				Changes: map[string]any{
					"family_id":      rt.FamilyID.String(),
					"revoked_family": true,
				},
			}); err != nil {
				return err
			}
			authErr = ErrUnauthorized("REFRESH_TOKEN_REUSED", "Refresh token reuse detected. Session family has been revoked.")
			return nil
		}

		if time.Now().UTC().After(rt.ExpiresAt) {
			if err := q.RevokeRefreshTokenByID(ctx, rt.ID); err != nil {
				return fmt.Errorf("revoke expired refresh token: %w", err)
			}
			authErr = ErrUnauthorized("REFRESH_TOKEN_EXPIRED", "Refresh token has expired.")
			return nil
		}

		user, err := q.GetUserByID(ctx, rt.UserID)
		if err != nil {
			return fmt.Errorf("get refresh token user: %w", err)
		}
		if user.Status != "active" {
			if err := q.RevokeRefreshTokenFamily(ctx, rt.FamilyID); err != nil {
				return fmt.Errorf("revoke suspended user token family: %w", err)
			}
			authErr = ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active.")
			return nil
		}

		if err := q.RevokeRefreshTokenByID(ctx, rt.ID); err != nil {
			return fmt.Errorf("revoke old refresh token: %w", err)
		}

		newRawRefresh, _, err := s.createRefreshSessionTx(ctx, q, user.ID, rt.FamilyID, meta)
		if err != nil {
			return err
		}

		if err := recordAudit(ctx, q, meta, auditInput{
			ActorType:    user.Role,
			ActorID:      &uid,
			ActorRole:    user.Role,
			Action:       "auth.token.refreshed",
			ResourceType: "auth",
			TargetUserID: &uid,
			Changes: map[string]any{
				"family_id": rt.FamilyID.String(),
			},
		}); err != nil {
			return err
		}

		accessToken, err := s.tokens.IssueAccessToken(user.ID, user.Email, user.Role)
		if err != nil {
			return err
		}

		authRes = &AuthResult{
			AccessToken:  accessToken,
			RefreshToken: newRawRefresh,
			ExpiresIn:    int(s.tokens.AccessTTL().Seconds()),
			User:         toUserDTO(user),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if authErr != nil {
		return nil, authErr
	}
	return authRes, nil
}

func (s *AuthService) Logout(ctx context.Context, principal security.Principal, rawRefreshToken string, meta RequestMeta) error {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)

	return s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		changes := map[string]any{}
		if rawRefreshToken != "" {
			hash := security.HashTokenSHA256(rawRefreshToken)
			rt, err := q.GetRefreshTokenByHashForUpdate(ctx, hash)
			if err == nil && rt.UserID == principal.UserID {
				if err := q.RevokeRefreshTokenByID(ctx, rt.ID); err != nil {
					return fmt.Errorf("revoke refresh token on logout: %w", err)
				}
				changes["family_id"] = rt.FamilyID.String()
			}
		}

		uid := principal.UserID
		return recordAudit(ctx, q, meta, auditInput{
			ActorType:    principal.Role,
			ActorID:      &uid,
			ActorRole:    principal.Role,
			Action:       "auth.logout",
			ResourceType: "auth",
			TargetUserID: &uid,
			Changes:      changes,
		})
	})
}

func (s *AuthService) findOrCreateUserTx(
	ctx context.Context,
	q *sqlc.Queries,
	email, displayName, avatarURL, via string,
	meta RequestMeta,
) (sqlc.User, bool, *AppError, error) {
	u, err := q.GetUserByEmail(ctx, email)
	if err == nil {
		if u.Status != "active" {
			return sqlc.User{}, false, ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active."), nil
		}
		if !u.EmailVerified {
			u, err = q.MarkUserEmailVerified(ctx, u.ID)
			if err != nil {
				return sqlc.User{}, false, nil, fmt.Errorf("mark email verified: %w", err)
			}
		}
		return u, false, nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return sqlc.User{}, false, nil, fmt.Errorf("lookup user by email: %w", err)
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return sqlc.User{}, false, nil, fmt.Errorf("generate user id: %w", err)
	}

	role := "user"
	actorType := "user"
	var actorID *uuid.UUID
	actorRole := "user"
	if s.cfg.IsBootstrapAdmin(email) {
		role = "admin"
		actorType = "system"
		actorRole = "system"
	} else {
		actorID = &userID
	}

	created, err := q.CreateUser(ctx, sqlc.CreateUserParams{
		ID:            userID,
		Lower:         email,
		EmailVerified: true,
		DisplayName:   displayName,
		AvatarUrl:     avatarURL,
		Role:          role,
		Status:        "active",
	})
	if err != nil {
		return sqlc.User{}, false, nil, fmt.Errorf("create user: %w", err)
	}

	if err := recordAudit(ctx, q, meta, auditInput{
		ActorType:    actorType,
		ActorID:      actorID,
		ActorRole:    actorRole,
		Action:       "user.created",
		ResourceType: "user",
		TargetUserID: &userID,
		Changes: map[string]any{
			"after": map[string]any{
				"role":   created.Role,
				"status": created.Status,
				"via":    via,
			},
		},
	}); err != nil {
		return sqlc.User{}, false, nil, err
	}

	return created, true, nil, nil
}

func (s *AuthService) createRefreshSessionTx(
	ctx context.Context,
	q *sqlc.Queries,
	userID uuid.UUID,
	familyID uuid.UUID,
	meta RequestMeta,
) (string, uuid.UUID, error) {
	if familyID == uuid.Nil {
		var err error
		familyID, err = uuid.NewV7()
		if err != nil {
			return "", uuid.Nil, fmt.Errorf("generate family id: %w", err)
		}
	}
	tokenID, err := uuid.NewV7()
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("generate refresh token id: %w", err)
	}
	rawToken, err := security.GenerateRandomToken(32)
	if err != nil {
		return "", uuid.Nil, err
	}
	tokenHash := security.HashTokenSHA256(rawToken)

	_, err = q.CreateRefreshToken(ctx, sqlc.CreateRefreshTokenParams{
		ID:        tokenID,
		UserID:    userID,
		FamilyID:  familyID,
		TokenHash: tokenHash,
		UserAgent: meta.UserAgent,
		IpAddress: meta.IPAddress,
		ExpiresAt: time.Now().UTC().Add(s.cfg.RefreshTokenTTL),
	})
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("insert refresh token: %w", err)
	}
	return rawToken, familyID, nil
}
