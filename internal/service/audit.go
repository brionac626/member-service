package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/brionac626/member-service/internal/store/sqlc"
	"github.com/google/uuid"
)

type auditInput struct {
	ActorType    string
	ActorID      *uuid.UUID
	ActorRole    string
	Action       string
	ResourceType string
	TargetUserID *uuid.UUID
	Changes      map[string]any
}

func recordAudit(ctx context.Context, q *sqlc.Queries, meta RequestMeta, in auditInput) error {
	id, err := uuid.NewV7()
	if err != nil {
		return fmt.Errorf("generate audit id: %w", err)
	}

	changes := in.Changes
	if changes == nil {
		changes = map[string]any{}
	}
	rawChanges, err := json.Marshal(changes)
	if err != nil {
		return fmt.Errorf("marshal audit changes: %w", err)
	}

	sourceService := meta.SourceService
	if sourceService == "" {
		sourceService = "member-service"
	}
	resourceType := in.ResourceType
	if resourceType == "" {
		resourceType = "user"
	}

	_, err = q.InsertAuditLog(ctx, sqlc.InsertAuditLogParams{
		ID:            id,
		ActorType:     in.ActorType,
		ActorID:       in.ActorID,
		ActorRole:     in.ActorRole,
		Action:        in.Action,
		ResourceType:  resourceType,
		TargetUserID:  in.TargetUserID,
		SourceService: sourceService,
		RequestID:     meta.RequestID,
		IpAddress:     meta.IPAddress,
		UserAgent:     meta.UserAgent,
		Changes:       string(rawChanges),
	})
	if err != nil {
		return fmt.Errorf("insert audit log (%s): %w", in.Action, err)
	}
	return nil
}

func toUserDTO(u sqlc.User) UserDTO {
	return UserDTO{
		ID:            u.ID,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		DisplayName:   u.DisplayName,
		AvatarURL:     u.AvatarUrl,
		Role:          u.Role,
		Status:        u.Status,
		CreatedAt:     u.CreatedAt,
		UpdatedAt:     u.UpdatedAt,
		DeletedAt:     u.DeletedAt,
	}
}

func toIdentityDTO(id sqlc.UserIdentity) UserIdentityDTO {
	return UserIdentityDTO{
		ID:            id.ID,
		Provider:      id.Provider,
		ProviderEmail: id.ProviderEmail,
		CreatedAt:     id.CreatedAt,
	}
}

func toAuditLogDTO(a sqlc.AuditLog) AuditLogDTO {
	var changes map[string]any
	if len(a.Changes) > 0 {
		_ = json.Unmarshal([]byte(a.Changes), &changes)
	}
	if changes == nil {
		changes = map[string]any{}
	}

	var ipStr *string
	if a.IpAddress != nil && a.IpAddress.IsValid() {
		s := a.IpAddress.String()
		ipStr = &s
	}

	return AuditLogDTO{
		ID:            a.ID,
		ActorType:     a.ActorType,
		ActorID:       a.ActorID,
		ActorRole:     a.ActorRole,
		Action:        a.Action,
		ResourceType:  a.ResourceType,
		TargetUserID:  a.TargetUserID,
		SourceService: a.SourceService,
		RequestID:     a.RequestID,
		IPAddress:     ipStr,
		UserAgent:     a.UserAgent,
		Changes:       changes,
		CreatedAt:     a.CreatedAt,
	}
}
