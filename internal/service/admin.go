package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/store/sqlc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

type ListUsersFilter struct {
	Page     int
	PageSize int
	Query    string
	Role     string
	Status   string
}

type AdminCreateUserParams struct {
	Email       string
	DisplayName string
	AvatarURL   string
	Role        string
}

type AdminUpdateUserParams struct {
	DisplayName *string
	AvatarURL   *string
	Role        *string
	Status      *string
}

type ListAuditLogsFilter struct {
	Page         int
	PageSize     int
	ActorID      *uuid.UUID
	TargetUserID *uuid.UUID
	Action       string
	From         *time.Time
	To           *time.Time
}

type AdminService struct {
	tx *db.TxManager
}

func NewAdminService(tx *db.TxManager) *AdminService {
	return &AdminService{tx: tx}
}

func (s *AdminService) ListUsers(ctx context.Context, f ListUsersFilter) (*PaginatedUsersDTO, error) {
	page, pageSize := normalizePagination(f.Page, f.PageSize)

	if f.Role != "" && f.Role != "user" && f.Role != "admin" {
		return nil, ErrBadRequest("INVALID_ROLE", "role must be 'user' or 'admin'.")
	}
	if f.Status != "" && f.Status != "active" && f.Status != "suspended" && f.Status != "deleted" {
		return nil, ErrBadRequest("INVALID_STATUS", "status must be 'active', 'suspended', or 'deleted'.")
	}

	qArg := optionalText(strings.TrimSpace(f.Query))
	roleArg := optionalText(f.Role)
	statusArg := optionalText(f.Status)

	q := s.tx.Queries()
	total, err := q.CountUsers(ctx, sqlc.CountUsersParams{
		Q:      qArg,
		Role:   roleArg,
		Status: statusArg,
	})
	if err != nil {
		return nil, fmt.Errorf("count users: %w", err)
	}

	rows, err := q.ListUsers(ctx, sqlc.ListUsersParams{
		Limit:  int32(pageSize),
		Offset: int32((page - 1) * pageSize),
		Q:      qArg,
		Role:   roleArg,
		Status: statusArg,
	})
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}

	items := make([]UserDTO, 0, len(rows))
	for _, r := range rows {
		items = append(items, toUserDTO(r))
	}

	return &PaginatedUsersDTO{
		Items: items,
		Pagination: PaginationMeta{
			Page:       page,
			PageSize:   pageSize,
			TotalItems: total,
			TotalPages: computeTotalPages(total, pageSize),
		},
	}, nil
}

func (s *AdminService) CreateUser(ctx context.Context, actor security.Principal, in AdminCreateUserParams, meta RequestMeta) (*UserDTO, error) {
	email, err := normalizeAndValidateEmail(in.Email)
	if err != nil {
		return nil, err
	}
	role := strings.TrimSpace(in.Role)
	if role == "" {
		role = "user"
	}
	if role != "user" && role != "admin" {
		return nil, ErrBadRequest("INVALID_ROLE", "role must be 'user' or 'admin'.")
	}

	displayName := strings.TrimSpace(in.DisplayName)
	if len(displayName) > 100 {
		return nil, ErrBadRequest("INVALID_DISPLAY_NAME", "display_name must not exceed 100 characters.")
	}
	avatarURL := strings.TrimSpace(in.AvatarURL)
	if len(avatarURL) > 500 {
		return nil, ErrBadRequest("INVALID_AVATAR_URL", "avatar_url must not exceed 500 characters.")
	}

	userID, err := uuid.NewV7()
	if err != nil {
		return nil, fmt.Errorf("generate user id: %w", err)
	}

	var createdDTO UserDTO
	err = s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		created, err := q.CreateUser(ctx, sqlc.CreateUserParams{
			ID:            userID,
			Lower:         email,
			EmailVerified: false,
			DisplayName:   displayName,
			AvatarUrl:     avatarURL,
			Role:          role,
			Status:        "active",
		})
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrConflict("EMAIL_ALREADY_EXISTS", "A user with this email already exists.")
			}
			return fmt.Errorf("admin create user: %w", err)
		}

		actorID := actor.UserID
		targetID := created.ID
		if err := recordAudit(ctx, q, meta, auditInput{
			ActorType:    "admin",
			ActorID:      &actorID,
			ActorRole:    actor.Role,
			Action:       "admin.user.created",
			ResourceType: "user",
			TargetUserID: &targetID,
			Changes: map[string]any{
				"after": map[string]any{
					"role":         created.Role,
					"status":       created.Status,
					"display_name": created.DisplayName,
				},
			},
		}); err != nil {
			return err
		}

		createdDTO = toUserDTO(created)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &createdDTO, nil
}

func (s *AdminService) GetUser(ctx context.Context, targetID uuid.UUID) (*UserDetailDTO, error) {
	q := s.tx.Queries()
	u, err := q.GetUserByID(ctx, targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound("USER_NOT_FOUND", "User not found.")
		}
		return nil, fmt.Errorf("admin get user: %w", err)
	}

	idents, err := q.ListIdentitiesByUserID(ctx, u.ID)
	if err != nil {
		return nil, fmt.Errorf("admin list user identities: %w", err)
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

func (s *AdminService) UpdateUser(ctx context.Context, actor security.Principal, targetID uuid.UUID, in AdminUpdateUserParams, meta RequestMeta) (*UserDTO, error) {
	if in.DisplayName == nil && in.AvatarURL == nil && in.Role == nil && in.Status == nil {
		return nil, ErrBadRequest("NO_FIELDS_TO_UPDATE", "At least one updatable field is required.")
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
	if in.Role != nil && *in.Role != "user" && *in.Role != "admin" {
		return nil, ErrBadRequest("INVALID_ROLE", "role must be 'user' or 'admin'.")
	}
	if in.Status != nil && *in.Status != "active" && *in.Status != "suspended" {
		return nil, ErrBadRequest("INVALID_STATUS", "status must be 'active' or 'suspended'; use DELETE to remove a user.")
	}

	var updatedDTO UserDTO
	err := s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		cur, err := q.GetUserByIDForUpdate(ctx, targetID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound("USER_NOT_FOUND", "User not found.")
			}
			return fmt.Errorf("lock target user: %w", err)
		}
		if cur.Status == "deleted" {
			return ErrConflict("USER_DELETED", "Cannot update a deleted user.")
		}

		newDisplayName := cur.DisplayName
		newAvatarURL := cur.AvatarUrl
		newRole := cur.Role
		newStatus := cur.Status

		profileBefore := map[string]any{}
		profileAfter := map[string]any{}

		if in.DisplayName != nil && *in.DisplayName != cur.DisplayName {
			profileBefore["display_name"] = cur.DisplayName
			profileAfter["display_name"] = *in.DisplayName
			newDisplayName = *in.DisplayName
		}
		if in.AvatarURL != nil && *in.AvatarURL != cur.AvatarUrl {
			profileBefore["avatar_url"] = cur.AvatarUrl
			profileAfter["avatar_url"] = *in.AvatarURL
			newAvatarURL = *in.AvatarURL
		}
		roleChanged := in.Role != nil && *in.Role != cur.Role
		if roleChanged {
			newRole = *in.Role
		}
		statusChanged := in.Status != nil && *in.Status != cur.Status
		if statusChanged {
			newStatus = *in.Status
		}

		// Protect the last active admin from demotion or suspension.
		if cur.Role == "admin" && cur.Status == "active" && (newRole != "admin" || newStatus != "active") {
			activeAdmins, err := q.LockActiveAdmins(ctx)
			if err != nil {
				return fmt.Errorf("lock active admins: %w", err)
			}
			if len(activeAdmins) <= 1 {
				return ErrConflict("LAST_ADMIN_PROTECTED", "Cannot demote or suspend the last active admin.")
			}
		}

		if len(profileAfter) == 0 && !roleChanged && !statusChanged {
			updatedDTO = toUserDTO(cur)
			return nil
		}

		updated, err := q.UpdateUserAdmin(ctx, sqlc.UpdateUserAdminParams{
			ID:          cur.ID,
			DisplayName: newDisplayName,
			AvatarUrl:   newAvatarURL,
			Role:        newRole,
			Status:      newStatus,
		})
		if err != nil {
			return fmt.Errorf("admin update user: %w", err)
		}

		// Revoke all refresh tokens immediately if suspended.
		if statusChanged && newStatus == "suspended" {
			if err := q.RevokeAllUserRefreshTokens(ctx, cur.ID); err != nil {
				return fmt.Errorf("revoke suspended user tokens: %w", err)
			}
		}

		actorID := actor.UserID
		tID := cur.ID

		if len(profileAfter) > 0 {
			if err := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "admin",
				ActorID:      &actorID,
				ActorRole:    actor.Role,
				Action:       "admin.user.updated",
				ResourceType: "user",
				TargetUserID: &tID,
				Changes: map[string]any{
					"before": profileBefore,
					"after":  profileAfter,
				},
			}); err != nil {
				return err
			}
		}

		if roleChanged {
			if err := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "admin",
				ActorID:      &actorID,
				ActorRole:    actor.Role,
				Action:       "admin.user.role_changed",
				ResourceType: "user",
				TargetUserID: &tID,
				Changes: map[string]any{
					"before": map[string]any{"role": cur.Role},
					"after":  map[string]any{"role": newRole},
				},
			}); err != nil {
				return err
			}
		}

		if statusChanged {
			if err := recordAudit(ctx, q, meta, auditInput{
				ActorType:    "admin",
				ActorID:      &actorID,
				ActorRole:    actor.Role,
				Action:       "admin.user.status_changed",
				ResourceType: "user",
				TargetUserID: &tID,
				Changes: map[string]any{
					"before": map[string]any{"status": cur.Status},
					"after":  map[string]any{"status": newStatus},
				},
			}); err != nil {
				return err
			}
		}

		updatedDTO = toUserDTO(updated)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &updatedDTO, nil
}

func (s *AdminService) DeleteUser(ctx context.Context, actor security.Principal, targetID uuid.UUID, meta RequestMeta) error {
	return s.tx.WithTx(ctx, func(q *sqlc.Queries) error {
		cur, err := q.GetUserByIDForUpdate(ctx, targetID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound("USER_NOT_FOUND", "User not found.")
			}
			return fmt.Errorf("lock target user for delete: %w", err)
		}
		if cur.Status == "deleted" {
			return ErrConflict("USER_ALREADY_DELETED", "User is already deleted.")
		}

		if cur.Role == "admin" && cur.Status == "active" {
			activeAdmins, err := q.LockActiveAdmins(ctx)
			if err != nil {
				return fmt.Errorf("lock active admins: %w", err)
			}
			if len(activeAdmins) <= 1 {
				return ErrConflict("LAST_ADMIN_PROTECTED", "Cannot delete the last active admin.")
			}
		}

		if _, err := q.SoftDeleteUser(ctx, cur.ID); err != nil {
			return fmt.Errorf("admin soft delete user: %w", err)
		}
		if err := q.DeleteIdentitiesByUserID(ctx, cur.ID); err != nil {
			return fmt.Errorf("delete target user identities: %w", err)
		}
		if err := q.RevokeAllUserRefreshTokens(ctx, cur.ID); err != nil {
			return fmt.Errorf("revoke target user refresh tokens: %w", err)
		}

		actorID := actor.UserID
		tID := cur.ID
		return recordAudit(ctx, q, meta, auditInput{
			ActorType:    "admin",
			ActorID:      &actorID,
			ActorRole:    actor.Role,
			Action:       "admin.user.deleted",
			ResourceType: "user",
			TargetUserID: &tID,
			Changes: map[string]any{
				"before": map[string]any{"status": cur.Status},
				"after":  map[string]any{"status": "deleted"},
			},
		})
	})
}

func (s *AdminService) ListAuditLogs(ctx context.Context, f ListAuditLogsFilter) (*PaginatedAuditLogsDTO, error) {
	page, pageSize := normalizePagination(f.Page, f.PageSize)
	actionArg := optionalText(strings.TrimSpace(f.Action))

	q := s.tx.Queries()
	total, err := q.CountAuditLogs(ctx, sqlc.CountAuditLogsParams{
		ActorID:      f.ActorID,
		TargetUserID: f.TargetUserID,
		Action:       actionArg,
		FromTime:     f.From,
		ToTime:       f.To,
	})
	if err != nil {
		return nil, fmt.Errorf("count audit logs: %w", err)
	}

	rows, err := q.ListAuditLogs(ctx, sqlc.ListAuditLogsParams{
		Limit:        int32(pageSize),
		Offset:       int32((page - 1) * pageSize),
		ActorID:      f.ActorID,
		TargetUserID: f.TargetUserID,
		Action:       actionArg,
		FromTime:     f.From,
		ToTime:       f.To,
	})
	if err != nil {
		return nil, fmt.Errorf("list audit logs: %w", err)
	}

	items := make([]AuditLogDTO, 0, len(rows))
	for _, r := range rows {
		items = append(items, toAuditLogDTO(r))
	}

	return &PaginatedAuditLogsDTO{
		Items: items,
		Pagination: PaginationMeta{
			Page:       page,
			PageSize:   pageSize,
			TotalItems: total,
			TotalPages: computeTotalPages(total, pageSize),
		},
	}, nil
}

func normalizePagination(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func optionalText(s string) pgtype.Text {
	if s == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: s, Valid: true}
}
