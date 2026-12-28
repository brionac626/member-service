package httpapi

import (
	"net/http"

	"github.com/brionac626/member-service/internal/service"
)

type updateSelfBody struct {
	DisplayName *string `json:"display_name"`
	AvatarURL   *string `json:"avatar_url"`
}

func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())
	detail, err := s.userSvc.GetMe(r.Context(), principal)
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleUpdateMe(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())

	var body updateSelfBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	updated, err := s.userSvc.UpdateMe(r.Context(), principal, service.UpdateSelfParams{
		DisplayName: body.DisplayName,
		AvatarURL:   body.AvatarURL,
	}, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteMe(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())
	if err := s.userSvc.DeleteMe(r.Context(), principal, requestMetaFromContext(r.Context())); err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	clearRefreshCookie(w, s.cfg)
	w.WriteHeader(http.StatusNoContent)
}
