package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brionac626/member-service/internal/service"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type adminCreateUserBody struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	AvatarURL   string `json:"avatar_url"`
	Role        string `json:"role"`
}

type adminUpdateUserBody struct {
	DisplayName *string `json:"display_name"`
	AvatarURL   *string `json:"avatar_url"`
	Role        *string `json:"role"`
	Status      *string `json:"status"`
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	page, _ := strconv.Atoi(qs.Get("page"))
	pageSize, _ := strconv.Atoi(qs.Get("page_size"))

	res, err := s.adminSvc.ListUsers(r.Context(), service.ListUsersFilter{
		Page:     page,
		PageSize: pageSize,
		Query:    qs.Get("q"),
		Role:     strings.TrimSpace(qs.Get("role")),
		Status:   strings.TrimSpace(qs.Get("status")),
	})
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())

	var body adminCreateUserBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	created, err := s.adminSvc.CreateUser(r.Context(), principal, service.AdminCreateUserParams{
		Email:       body.Email,
		DisplayName: body.DisplayName,
		AvatarURL:   body.AvatarURL,
		Role:        body.Role,
	}, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAdminGetUser(w http.ResponseWriter, r *http.Request) {
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, r, s.logger, service.ErrBadRequest("INVALID_USER_ID", "Invalid user UUID."))
		return
	}

	detail, err := s.adminSvc.GetUser(r.Context(), targetID)
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, r, s.logger, service.ErrBadRequest("INVALID_USER_ID", "Invalid user UUID."))
		return
	}

	var body adminUpdateUserBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	updated, err := s.adminSvc.UpdateUser(r.Context(), principal, targetID, service.AdminUpdateUserParams{
		DisplayName: body.DisplayName,
		AvatarURL:   body.AvatarURL,
		Role:        body.Role,
		Status:      body.Status,
	}, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())
	targetID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, r, s.logger, service.ErrBadRequest("INVALID_USER_ID", "Invalid user UUID."))
		return
	}

	if err := s.adminSvc.DeleteUser(r.Context(), principal, targetID, requestMetaFromContext(r.Context())); err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	qs := r.URL.Query()
	page, _ := strconv.Atoi(qs.Get("page"))
	pageSize, _ := strconv.Atoi(qs.Get("page_size"))

	var actorID *uuid.UUID
	if raw := strings.TrimSpace(qs.Get("actor_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, s.logger, service.ErrBadRequest("INVALID_ACTOR_ID", "actor_id must be a valid UUID."))
			return
		}
		actorID = &parsed
	}

	var targetID *uuid.UUID
	if raw := strings.TrimSpace(qs.Get("target_user_id")); raw != "" {
		parsed, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, s.logger, service.ErrBadRequest("INVALID_TARGET_USER_ID", "target_user_id must be a valid UUID."))
			return
		}
		targetID = &parsed
	}

	var fromTime *time.Time
	if raw := strings.TrimSpace(qs.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, r, s.logger, service.ErrBadRequest("INVALID_TIME_RANGE", "from must be RFC 3339 formatted."))
			return
		}
		fromTime = &parsed
	}

	var toTime *time.Time
	if raw := strings.TrimSpace(qs.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeError(w, r, s.logger, service.ErrBadRequest("INVALID_TIME_RANGE", "to must be RFC 3339 formatted."))
			return
		}
		toTime = &parsed
	}

	res, err := s.adminSvc.ListAuditLogs(r.Context(), service.ListAuditLogsFilter{
		Page:         page,
		PageSize:     pageSize,
		ActorID:      actorID,
		TargetUserID: targetID,
		Action:       strings.TrimSpace(qs.Get("action")),
		From:         fromTime,
		To:           toTime,
	})
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
