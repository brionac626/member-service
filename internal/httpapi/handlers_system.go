package httpapi

import (
	"context"
	"net/http"
	"time"

	"github.com/brionac626/member-service/internal/service"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.tx.Ping(ctx); err != nil {
		writeError(w, r, s.logger, service.NewAppError(
			http.StatusServiceUnavailable,
			"DATABASE_UNAVAILABLE",
			"Database health check failed.",
			nil,
		))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "ok",
		"database":  "ok",
		"version":   s.cfg.AppVersion,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.tokens.JWKSBytes())
}
