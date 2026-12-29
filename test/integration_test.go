package test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brionac626/member-service/db/migrations"
	"github.com/brionac626/member-service/internal/config"
	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/httpapi"
	"github.com/brionac626/member-service/internal/oauth"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/service"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/pressly/goose/v3"
	"golang.org/x/oauth2"
)

type captureMailer struct {
	mu    sync.Mutex
	codes map[string]string
}

func newCaptureMailer() *captureMailer {
	return &captureMailer{codes: make(map[string]string)}
}

func (m *captureMailer) SendOTP(_ context.Context, toEmail, code string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[strings.ToLower(toEmail)] = code
	return nil
}

func (m *captureMailer) LastCode(email string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.codes[strings.ToLower(email)]
}

type mockGoogleOIDC struct {
	server        *httptest.Server
	privKey       ed25519.PrivateKey
	mu            sync.Mutex
	nextSubject   string
	nextEmail     string
	nextVerified  bool
	nextName      string
	nextPicture   string
	clientID      string
}

func newMockGoogleOIDC(t *testing.T, clientID string) *mockGoogleOIDC {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate mock google key: %v", err)
	}
	pubJWK, err := jwk.FromRaw(pub)
	if err != nil {
		t.Fatalf("jwk from raw: %v", err)
	}
	_ = pubJWK.Set(jwk.KeyIDKey, "google-mock-kid")
	_ = pubJWK.Set(jwk.AlgorithmKey, jwa.EdDSA)
	_ = pubJWK.Set(jwk.KeyUsageKey, jwk.ForSignature)
	set := jwk.NewSet()
	_ = set.AddKey(pubJWK)
	jwksBytes, _ := json.Marshal(set)

	m := &mockGoogleOIDC{privKey: priv, clientID: clientID}
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBytes)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		sub, email, verified, name, pic := m.nextSubject, m.nextEmail, m.nextVerified, m.nextName, m.nextPicture
		m.mu.Unlock()

		now := time.Now().UTC()
		tok, _ := jwt.NewBuilder().
			Issuer("https://accounts.google.com").
			Subject(sub).
			Audience([]string{m.clientID}).
			IssuedAt(now).
			Expiration(now.Add(5 * time.Minute)).
			Claim("email", email).
			Claim("email_verified", verified).
			Claim("name", name).
			Claim("picture", pic).
			Build()

		hdrs := jws.NewHeaders()
		_ = hdrs.Set(jws.KeyIDKey, "google-mock-kid")
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSA, m.privKey, jws.WithProtectedHeaders(hdrs)))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-google-access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     string(signed),
		})
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockGoogleOIDC) SetNextUser(sub, email string, verified bool, name, picture string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextSubject = sub
	m.nextEmail = email
	m.nextVerified = verified
	m.nextName = name
	m.nextPicture = picture
}

type testEnv struct {
	t      *testing.T
	server *httptest.Server
	pool   *pgxpool.Pool
	mailer *captureMailer
	google *mockGoogleOIDC
	issuer string
}

func setupTestEnv(t *testing.T, simpleProtocol bool) *testEnv {
	t.Helper()

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx := context.Background()
	pool, err := db.NewPool(ctx, dsn, simpleProtocol)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	t.Cleanup(pool.Close)

	// Run goose migrations cleanly on fresh schema.
	sqlDB := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = sqlDB.Close() })
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose dialect: %v", err)
	}
	if err := goose.Up(sqlDB, "."); err != nil {
		t.Fatalf("goose up: %v", err)
	}

	// Clean all tables before each test run.
	_, err = pool.Exec(ctx, `TRUNCATE TABLE audit_logs, refresh_tokens, oauth_states, auth_challenges, user_identities, users CASCADE`)
	if err != nil {
		t.Fatalf("truncate tables: %v", err)
	}

	mockGoogle := newMockGoogleOIDC(t, "test-google-client-id")
	cfg := &config.Config{
		Port:                 "8080",
		AppEnv:               "test",
		AppVersion:           "0.1.0-test",
		DatabaseURL:          dsn,
		DBSimpleProtocol:     simpleProtocol,
		JWTIssuer:            "https://member-api.test",
		JWTAudience:          "member-service",
		JWTKeyID:             "kid-test-1",
		AccessTokenTTL:       15 * time.Minute,
		RefreshTokenTTL:      24 * time.Hour,
		OTPPepper:            "integration-test-otp-pepper-secret",
		OTPTTL:               5 * time.Minute,
		OTPMaxAttempts:       5,
		BootstrapAdminEmails: map[string]struct{}{"admin@example.com": {}},
		EmailProvider:        "console",
		GoogleClientID:       "test-google-client-id",
		GoogleClientSecret:   "test-google-client-secret",
		GoogleRedirectURL:    "http://member-api.test/v1/auth/oauth/google/callback",
		OAuthAllowedRedirectURIs: map[string]struct{}{
			"https://mvp.test/auth/callback": {},
		},
		CORSAllowedOrigins: []string{"https://mvp.test"},
		CookieSecure:       false,
		CookieSameSite:     http.SameSiteLaxMode,
	}

	tokenMgr, _, err := security.NewTokenManager(cfg.JWTIssuer, cfg.JWTAudience, cfg.JWTKeyID, "", cfg.AccessTokenTTL)
	if err != nil {
		t.Fatalf("token manager: %v", err)
	}

	googleCli, err := oauth.NewGoogleClient(
		ctx,
		cfg.GoogleClientID,
		cfg.GoogleClientSecret,
		cfg.GoogleRedirectURL,
		oauth.WithEndpoint(oauth2.Endpoint{
			AuthURL:  mockGoogle.server.URL + "/authorize",
			TokenURL: mockGoogle.server.URL + "/token",
		}),
		oauth.WithJWKSURL(mockGoogle.server.URL+"/jwks"),
		oauth.WithHTTPClient(mockGoogle.server.Client()),
	)
	if err != nil {
		t.Fatalf("google client: %v", err)
	}

	capMailer := newCaptureMailer()
	txMgr := db.NewTxManager(pool)
	rl := security.NewMemoryOTPRateLimiter()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	authSvc := service.NewAuthService(cfg, txMgr, tokenMgr, rl, capMailer, googleCli)
	userSvc := service.NewUserService(txMgr)
	adminSvc := service.NewAdminService(txMgr)
	api := httpapi.NewServer(cfg, logger, txMgr, tokenMgr, authSvc, userSvc, adminSvc)

	ts := httptest.NewServer(api.Router())
	t.Cleanup(ts.Close)

	return &testEnv{
		t:      t,
		server: ts,
		pool:   pool,
		mailer: capMailer,
		google: mockGoogle,
		issuer: cfg.JWTIssuer,
	}
}

func (e *testEnv) doJSON(method, path, bearer string, cookies []*http.Cookie, body any, extraHeaders map[string]string) *http.Response {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.server.URL+path, reader)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	req.Header.Set("X-Source-Service", "integration-test")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}

	cli := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := cli.Do(req)
	if err != nil {
		e.t.Fatalf("do request %s %s: %v", method, path, err)
	}
	return resp
}

func decodeBody(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode response body: %v", err)
	}
}

func findCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestEndToEnd_MemberServiceFlow(t *testing.T) {
	for _, tc := range []struct {
		name           string
		simpleProtocol bool
	}{
		{name: "extended_protocol", simpleProtocol: false},
		{name: "simple_protocol", simpleProtocol: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runEndToEndMemberServiceFlow(t, tc.simpleProtocol)
		})
	}
}

func runEndToEndMemberServiceFlow(t *testing.T, simpleProtocol bool) {
	env := setupTestEnv(t, simpleProtocol)

	// 1. Health & JWKS discovery
	resp := env.doJSON(http.MethodGet, "/health", "", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /health 200, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = env.doJSON(http.MethodGet, "/.well-known/jwks.json", "", nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected JWKS 200, got %d", resp.StatusCode)
	}
	jwksRaw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	remoteKeySet, err := jwk.Parse(jwksRaw)
	if err != nil {
		t.Fatalf("parse remote jwks: %v", err)
	}

	// 2. Bootstrap admin login via Email OTP + Rate Limit check
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/request", "", nil, map[string]string{
		"email": "admin@example.com",
	}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected otp request 202, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Immediate second request for same email must hit 429 rate limit
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/request", "", nil, map[string]string{
		"email": "admin@example.com",
	}, nil)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on immediate repeat otp request, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Wrong OTP code should fail with 401 and record auth.otp.failed
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/verify", "", nil, map[string]string{
		"email": "admin@example.com",
		"code":  "000000",
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong otp, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Correct OTP code logs in & auto-provisions bootstrap admin
	adminCode := env.mailer.LastCode("admin@example.com")
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/verify", "", nil, map[string]string{
		"email": "admin@example.com",
		"code":  adminCode,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin otp verify, got %d", resp.StatusCode)
	}
	adminCookie := findCookie(resp, "refresh_token")
	if adminCookie == nil || !adminCookie.HttpOnly {
		t.Fatalf("expected HttpOnly refresh_token cookie")
	}
	var adminAuth struct {
		AccessToken string          `json:"access_token"`
		User        service.UserDTO `json:"user"`
	}
	decodeBody(t, resp, &adminAuth)
	if adminAuth.User.Role != "admin" {
		t.Fatalf("expected bootstrap admin role, got %q", adminAuth.User.Role)
	}

	// Verify offline JWT signature against fetched /.well-known/jwks.json!
	parsedTok, err := jwt.ParseString(
		adminAuth.AccessToken,
		jwt.WithKeySet(remoteKeySet, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithIssuer(env.issuer),
	)
	if err != nil {
		t.Fatalf("offline jwks jwt verification failed: %v", err)
	}
	if parsedTok.Subject() != adminAuth.User.ID.String() {
		t.Fatalf("jwt sub mismatch")
	}

	// 3. Regular user login via Email OTP + Self CRUD + Mass Assignment + RBAC checks
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/request", "", nil, map[string]string{
		"email": "alice@example.com",
	}, nil)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 for alice otp, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	aliceCode := env.mailer.LastCode("alice@example.com")
	resp = env.doJSON(http.MethodPost, "/v1/auth/otp/verify", "", nil, map[string]string{
		"email": "alice@example.com",
		"code":  aliceCode,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for alice otp verify, got %d", resp.StatusCode)
	}
	aliceCookie := findCookie(resp, "refresh_token")
	var aliceAuth struct {
		AccessToken string          `json:"access_token"`
		User        service.UserDTO `json:"user"`
	}
	decodeBody(t, resp, &aliceAuth)
	if aliceAuth.User.Role != "user" {
		t.Fatalf("expected role=user for alice, got %q", aliceAuth.User.Role)
	}

	// Mass assignment attempt must fail with 400
	resp = env.doJSON(http.MethodPatch, "/v1/users/me", aliceAuth.AccessToken, nil, map[string]any{
		"display_name": "Alice",
		"role":         "admin",
	}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for mass assignment attempt, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Legitimate self update succeeds
	resp = env.doJSON(http.MethodPatch, "/v1/users/me", aliceAuth.AccessToken, nil, map[string]any{
		"display_name": "Alice Chen",
		"avatar_url":   "https://cdn.test/alice.png",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for self update, got %d", resp.StatusCode)
	}
	var updatedAlice service.UserDTO
	decodeBody(t, resp, &updatedAlice)
	if updatedAlice.DisplayName != "Alice Chen" {
		t.Fatalf("expected updated display_name, got %q", updatedAlice.DisplayName)
	}

	// RBAC: regular user must get 403 on admin endpoints
	resp = env.doJSON(http.MethodGet, "/v1/admin/users", aliceAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for user accessing /v1/admin/users, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. Google OAuth 2.0 (PKCE) flow: whitelist, unverified email rejection, verified account linking & single-use exchange
	resp = env.doJSON(http.MethodGet, "/v1/auth/oauth/google/start?redirect_uri=https://evil.test/cb", "", nil, nil, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed redirect_uri, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4a. Unverified Google email must be rejected with 403
	env.google.SetNextUser("google-sub-unverified", "alice@example.com", false, "Fake Alice", "")
	resp = env.doJSON(http.MethodGet, "/v1/auth/oauth/google/start?redirect_uri="+url.QueryEscape("https://mvp.test/auth/callback"), "", nil, nil, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 on oauth start, got %d", resp.StatusCode)
	}
	loc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	state1 := loc.Query().Get("state")

	resp = env.doJSON(http.MethodGet, "/v1/auth/oauth/google/callback?state="+url.QueryEscape(state1)+"&code=mock-google-code-1", "", nil, nil, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified google email, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 4b. Verified Google email auto-links to existing Alice account
	env.google.SetNextUser("google-sub-alice", "alice@example.com", true, "Alice Google", "https://google.test/pic.png")
	resp = env.doJSON(http.MethodGet, "/v1/auth/oauth/google/start?redirect_uri="+url.QueryEscape("https://mvp.test/auth/callback"), "", nil, nil, nil)
	loc, _ = url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	state2 := loc.Query().Get("state")

	resp = env.doJSON(http.MethodGet, "/v1/auth/oauth/google/callback?state="+url.QueryEscape(state2)+"&code=mock-google-code-2", "", nil, nil, nil)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 on verified google callback, got %d", resp.StatusCode)
	}
	cbLoc, _ := url.Parse(resp.Header.Get("Location"))
	resp.Body.Close()
	exchangeCode := cbLoc.Query().Get("code")
	if exchangeCode == "" {
		t.Fatalf("expected exchange code in callback redirect")
	}

	resp = env.doJSON(http.MethodPost, "/v1/auth/oauth/exchange", "", nil, map[string]string{"code": exchangeCode}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on oauth exchange, got %d", resp.StatusCode)
	}
	var oauthAlice struct {
		AccessToken string          `json:"access_token"`
		User        service.UserDTO `json:"user"`
	}
	decodeBody(t, resp, &oauthAlice)
	if oauthAlice.User.ID != aliceAuth.User.ID {
		t.Fatalf("expected google oauth to link existing alice account")
	}

	// Replaying exchange code must fail with 401
	resp = env.doJSON(http.MethodPost, "/v1/auth/oauth/exchange", "", nil, map[string]string{"code": exchangeCode}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed exchange code, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// GET /v1/users/me now shows Google identity
	resp = env.doJSON(http.MethodGet, "/v1/users/me", aliceAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /v1/users/me, got %d", resp.StatusCode)
	}
	var aliceDetail service.UserDetailDTO
	decodeBody(t, resp, &aliceDetail)
	if len(aliceDetail.Identities) != 1 || aliceDetail.Identities[0].Provider != "google" {
		t.Fatalf("expected 1 linked google identity, got %+v", aliceDetail.Identities)
	}

	// 5. Refresh Token Rotation + Reuse Detection
	resp = env.doJSON(http.MethodPost, "/v1/auth/refresh", "", []*http.Cookie{aliceCookie}, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on first refresh, got %d", resp.StatusCode)
	}
	rotatedCookie := findCookie(resp, "refresh_token")
	if rotatedCookie == nil || rotatedCookie.Value == aliceCookie.Value {
		t.Fatalf("expected rotated refresh cookie with new value")
	}
	resp.Body.Close()

	// Replay old cookie -> must trigger reuse detection (401) and revoke entire family
	resp = env.doJSON(http.MethodPost, "/v1/auth/refresh", "", []*http.Cookie{aliceCookie}, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused old refresh token, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Newly rotated cookie from the same family must ALSO now be revoked!
	resp = env.doJSON(http.MethodPost, "/v1/auth/refresh", "", []*http.Cookie{rotatedCookie}, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on rotated token after family revocation, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 6. Last active admin protection (self delete & admin demote/suspend/delete)
	resp = env.doJSON(http.MethodDelete, "/v1/users/me", adminAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when last admin tries DELETE /v1/users/me, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp = env.doJSON(http.MethodPatch, "/v1/admin/users/"+adminAuth.User.ID.String(), adminAuth.AccessToken, nil, map[string]any{
		"role": "user",
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 when demoting last active admin, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 7. Admin CRUD: create user, list/filter, update/suspend (revokes refresh), delete
	resp = env.doJSON(http.MethodPost, "/v1/admin/users", adminAuth.AccessToken, nil, map[string]any{
		"email":        "bob@example.com",
		"display_name": "Bob",
		"role":         "user",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on admin create user, got %d", resp.StatusCode)
	}
	var bob service.UserDTO
	decodeBody(t, resp, &bob)

	// Admin updates Bob: role -> admin, status -> suspended
	resp = env.doJSON(http.MethodPatch, "/v1/admin/users/"+bob.ID.String(), adminAuth.AccessToken, nil, map[string]any{
		"display_name": "Bob Admin",
		"role":         "admin",
		"status":       "suspended",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin update bob, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Admin lists users filtered by q=bob
	resp = env.doJSON(http.MethodGet, "/v1/admin/users?q=bob&role=admin", adminAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin list users, got %d", resp.StatusCode)
	}
	var listRes service.PaginatedUsersDTO
	decodeBody(t, resp, &listRes)
	if listRes.Pagination.TotalItems != 1 || listRes.Items[0].ID != bob.ID {
		t.Fatalf("unexpected filtered user list: %+v", listRes)
	}

	// Self soft-delete Alice
	resp = env.doJSON(http.MethodDelete, "/v1/users/me", aliceAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on alice self delete, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Verify Alice is anonymized in admin detail view
	resp = env.doJSON(http.MethodGet, "/v1/admin/users/"+aliceAuth.User.ID.String(), adminAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin get deleted alice, got %d", resp.StatusCode)
	}
	var deletedAlice service.UserDetailDTO
	decodeBody(t, resp, &deletedAlice)
	if deletedAlice.Status != "deleted" || !strings.HasSuffix(deletedAlice.Email, "@deleted.invalid") || len(deletedAlice.Identities) != 0 {
		t.Fatalf("expected anonymized soft-deleted user with 0 identities, got %+v", deletedAlice)
	}

	// Admin soft-deletes Bob
	resp = env.doJSON(http.MethodDelete, "/v1/admin/users/"+bob.ID.String(), adminAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on admin delete bob, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Admin logs out (writes auth.logout)
	resp = env.doJSON(http.MethodPost, "/v1/auth/logout", adminAuth.AccessToken, []*http.Cookie{adminCookie}, nil, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on admin logout, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// 8. Verify Audit Logs completeness (all auth + write actions present, no read actions)
	resp = env.doJSON(http.MethodGet, "/v1/admin/audit-logs?page_size=100", adminAuth.AccessToken, nil, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin audit logs, got %d", resp.StatusCode)
	}
	var audits service.PaginatedAuditLogsDTO
	decodeBody(t, resp, &audits)

	seenActions := make(map[string]bool)
	var otpRequestedChanges map[string]any
	for _, entry := range audits.Items {
		seenActions[entry.Action] = true
		if entry.SourceService != "integration-test" {
			t.Fatalf("expected source_service=integration-test, got %q", entry.SourceService)
		}
		if entry.Action == "auth.otp.requested" {
			otpRequestedChanges = entry.Changes
		}
	}

	if emailMasked, ok := otpRequestedChanges["email_masked"].(string); !ok || emailMasked == "" {
		t.Fatalf("expected non-empty email_masked string in auth.otp.requested changes, got %#v", otpRequestedChanges)
	}

	requiredActions := []string{
		"auth.otp.requested",
		"auth.otp.failed",
		"auth.otp.verified",
		"auth.oauth.linked",
		"auth.oauth.login",
		"auth.token.refreshed",
		"auth.token.reuse_detected",
		"auth.logout",
		"user.created",
		"user.self_updated",
		"user.self_deleted",
		"admin.user.created",
		"admin.user.updated",
		"admin.user.role_changed",
		"admin.user.status_changed",
		"admin.user.deleted",
	}
	for _, act := range requiredActions {
		if !seenActions[act] {
			t.Errorf("missing expected audit action %q (seen: %v)", act, seenActions)
		}
	}
}
