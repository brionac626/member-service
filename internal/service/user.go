package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/store/sqlc"
	"github.com/jackc/pgx/v5"
)

type UpdateSelfParams struct {
	DisplayName *string
	AvatarURL   *string
}

type UserService struct {
	tx *db.TxManager
}

func NewUserService(tx *db.TxManager) *UserService {
	return &UserService{tx: tx}
}

func (s *UserService) GetMe(ctx context.Context, principal security.Principal) (*UserDetailDTO, error) {
	q := s.tx.Queries()
	u, err := q.GetUserByID(ctx, principal.UserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUnauthorized("USER_NOT_FOUND", "Authenticated user does not exist.")
		}
		return nil, fmt.Errorf("get current user: %w", err)
	}
	if u.Status != "active" {
		return nil, ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active.")
	}

	idents, err := q.ListIdentitiesByUserID(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("list current user identities: %w", err)
	}

	identDTOs := make([]UserIdentityDTO, 0, len(idents))
	for _, id := range idents {
		identDTOs = append(identDTOs, toIdentityDTO(id))
	}

	return &UserDetailDTO{
		UserDTO:    toUserDTO(u),
		Identities: identDTOs,
	}, nil
}

func (s *UserService) UpdateMe(ctx context.Context, principal security.Principal, in UpdateSelfParams, meta RequestMeta) (*UserDTO, error) {
	if in.DisplayName == nil && in.AvatarURL == nil {
		return nil, ErrBadRequest("NO_FIELDS_TO_UPDATE", "At least one updatable field (display_name or avatar_url) is required.")
	}
	if in.DisplayName != nil {
		trimmed := strings.TrimSpace(*in.DisplayName)
		if trimmed == "" || len(trimmed) > 100 {
			return nil, ErrBadRequest("INVALID_DISPLAY_NAME", "display_name must be between 1 and 100 characters.")
		}
		in.DisplayName = &trimmed
	}
	if in.AvatarURL != nil {
		trimmed := strings.TrimSpace(*in.AvatarURL)
		if len(trimmed) > 500 {
			return nil, ErrBadRequest("INVALID_AVATAR_URL", "avatar_url must not exceed 500 characters.")
		}
		in.AvatarURL = &trimmed
	}

	var updatedDTO UserDTO
	err := s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		cur, err := q.GetUserByIDForUpdate(ctx, principal.UserID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized("USER_NOT_FOUND", "Authenticated user does not exist.")
			}
			return fmt.Errorf("lock current user: %w", err)
		}
		if cur.Status != "active" {
			return ErrForbidden("ACCOUNT_SUSPENDED", "This account is not active.")
		}

		newDisplayName := cur.DisplayName
		newAvatarURL := cur.AvatarUrl
		before := map[string]any{}
		after := map[string]any{}

		if in.DisplayName != nil && *in.DisplayName != cur.DisplayName {
			before["display_name"] = cur.DisplayName
			after["display_name"] = *in.DisplayName
			newDisplayName = *in.DisplayName
		}
		if in.AvatarURL != nil && *in.AvatarURL != cur.AvatarUrl {
			before["avatar_url"] = cur.AvatarUrl
			after["avatar_url"] = *in.AvatarURL
			newAvatarURL = *in.AvatarURL
		}

		if len(after) == 0 {
			updatedDTO = toUserDTO(cur)
			return nil
		}

		updated, err := q.UpdateUserSelf(ctx, sqlc.UpdateUserSelfParams{
			ID:          cur.ID,
			DisplayName: newDisplayName,
			AvatarUrl:   newAvatarURL,
		})
		if err != nil {
			return fmt.Errorf("update self user: %w", err)
		}

		uid := cur.ID
		if err := recordAudit(ctx, q, meta, auditInput{
			ActorType:    cur.Role,
			ActorID:      &uid,
			ActorRole:    cur.Role,
			Action:       "user.self_updated",
			ResourceType: "user",
			TargetUserID: &uid,
			Changes: map[string]any{
				"before": before,
				"after":  after,
			},
		}); err != nil {
			return err
		}

		updatedDTO = toUserDTO(updated)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &updatedDTO, nil
}

func (s *UserService) DeleteMe(ctx context.Context, principal security.Principal, meta RequestMeta) error {
	return s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		cur, err := q.GetUserByIDForUpdate(ctx, principal.UserID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized("USER_NOT_FOUND", "Authenticated user does not exist.")
			}
			return fmt.Errorf("lock current user for delete: %w", err)
		}
		if cur.Status == "deleted" {
			return ErrConflict("USER_ALREADY_DELETED", "Account is already deleted.")
		}

		if cur.Role == "admin" && cur.Status == "active" {
			activeAdmins, err := q.LockActiveAdmins(ctx)
			if err != nil {
				return fmt.Errorf("lock active admins: %w", err)
			}
			if len(activeAdmins) <= 1 {
				return ErrConflict("LAST_ADMIN_PROTECTED", "Cannot delete the last active admin account.")
			}
		}

		if _, err := q.SoftDeleteUser(ctx, cur.ID); err != nil {
			return fmt.Errorf("soft delete current user: %w", err)
		}
		if err := q.DeleteIdentitiesByUserID(ctx, cur.ID); err != nil {
			return fmt.Errorf("delete current user identities: %w", err)
		}
		if err := q.RevokeAllUserRefreshTokens(ctx, cur.ID); err != nil {
			return fmt.Errorf("revoke current user tokens: %w", err)
		}

		uid := cur.ID
		return recordAudit(ctx, q, meta, auditInput{
			ActorType:    cur.Role,
			ActorID:      &uid,
			ActorRole:    cur.Role,
			Action:       "user.self_deleted",
			ResourceType: "user",
			TargetUserID: &uid,
			Changes: map[string]any{
				"before": map[string]any{"status": cur.Status},
				"after":  map[string]any{"status": "deleted"},
			},
		})
	})
}
