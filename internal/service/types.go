package service

import (
	"net/netip"
	"time"

	"github.com/google/uuid"
)

// RequestMeta carries HTTP request context required by audit logging and session tracking.
type RequestMeta struct {
	RequestID     string
	SourceService string
	IPAddress     *netip.Addr
	UserAgent     string
}

type UserDTO struct {
	ID            uuid.UUID  `json:"id"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"email_verified"`
	DisplayName   string     `json:"display_name"`
	AvatarURL     string     `json:"avatar_url"`
	Role          string     `json:"role"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeletedAt     *time.Time `json:"deleted_at"`
}

type UserIdentityDTO struct {
	ID            uuid.UUID `json:"id"`
	Provider      string    `json:"provider"`
	ProviderEmail string    `json:"provider_email"`
	CreatedAt     time.Time `json:"created_at"`
}

type UserDetailDTO struct {
	UserDTO
	Identities []UserIdentityDTO `json:"identities"`
}

type AuthResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	User         UserDTO
}

type PaginationMeta struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"page_size"`
	TotalItems int64 `json:"total_items"`
	TotalPages int64 `json:"total_pages"`
}

type PaginatedUsersDTO struct {
	Items      []UserDTO      `json:"items"`
	Pagination PaginationMeta `json:"pagination"`
}

type AuditLogDTO struct {
	ID            uuid.UUID      `json:"id"`
	ActorType     string         `json:"actor_type"`
	ActorID       *uuid.UUID     `json:"actor_id"`
	ActorRole     string         `json:"actor_role"`
	Action        string         `json:"action"`
	ResourceType  string         `json:"resource_type"`
	TargetUserID  *uuid.UUID     `json:"target_user_id"`
	SourceService string         `json:"source_service"`
	RequestID     string         `json:"request_id"`
	IPAddress     *string        `json:"ip_address"`
	UserAgent     string         `json:"user_agent"`
	Changes       map[string]any `json:"changes"`
	CreatedAt     time.Time      `json:"created_at"`
}

type PaginatedAuditLogsDTO struct {
	Items      []AuditLogDTO  `json:"items"`
	Pagination PaginationMeta `json:"pagination"`
}

func computeTotalPages(total int64, pageSize int) int64 {
	if total == 0 || pageSize <= 0 {
		return 0
	}
	return (total + int64(pageSize) - 1) / int64(pageSize)
}
