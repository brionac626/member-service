package httpapi

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/service"
	"github.com/google/uuid"
)

type ctxKey string

const (
	ctxKeyRequestMeta ctxKey = "request_meta"
	ctxKeyPrincipal   ctxKey = "principal"
)

func requestMetaFromContext(ctx context.Context) service.RequestMeta {
	if v, ok := ctx.Value(ctxKeyRequestMeta).(service.RequestMeta); ok {
		return v
	}
	return service.RequestMeta{SourceService: "member-service"}
}

func principalFromContext(ctx context.Context) (security.Principal, bool) {
	v, ok := ctx.Value(ctxKeyPrincipal).(security.Principal)
	return v, ok
}

func requestContextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" || len(reqID) > 64 {
			if id, err := uuid.NewV7(); err == nil {
				reqID = "req_" + id.String()
			} else {
				reqID = "req_unknown"
			}
		}
		w.Header().Set("X-Request-Id", reqID)

		sourceSvc := strings.TrimSpace(r.Header.Get("X-Source-Service"))
		if sourceSvc == "" {
			sourceSvc = "member-service"
		} else if len(sourceSvc) > 64 {
			sourceSvc = sourceSvc[:64]
		}

		ua := r.UserAgent()
		if len(ua) > 512 {
			ua = ua[:512]
		}

		meta := service.RequestMeta{
			RequestID:     reqID,
			SourceService: sourceSvc,
			IPAddress:     extractClientIP(r),
			UserAgent:     ua,
		}

		ctx := context.WithValue(r.Context(), ctxKeyRequestMeta, meta)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractClientIP(r *http.Request) *netip.Addr {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if addr, err := netip.ParseAddr(first); err == nil {
			a := addr.Unmap()
			return &a
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		a := addr.Unmap()
		return &a
	}
	return nil
}

func corsMiddleware(allowedOrigins []string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" && (slices.Contains(allowedOrigins, "*") || slices.Contains(allowedOrigins, origin)) {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Source-Service, X-Request-Id")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Max-Age", "600")
			}

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func loggingMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			meta := requestMetaFromContext(r.Context())
			if logger != nil {
				logger.Info("http request",
					"request_id", meta.RequestID,
					"source_service", meta.SourceService,
					"method", r.Method,
					"path", r.URL.Path,
					"status", rec.status,
					"duration_ms", time.Since(start).Milliseconds(),
				)
			}
		})
	}
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(authHeader, "Bearer ") {
			writeError(w, r, s.logger, service.ErrUnauthorized("MISSING_BEARER_TOKEN", "Authorization Bearer token is required."))
			return
		}
		rawToken := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		principal, err := s.tokens.VerifyAccessToken(rawToken)
		if err != nil {
			writeError(w, r, s.logger, service.ErrUnauthorized("INVALID_ACCESS_TOKEN", "Access token is invalid or expired."))
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyPrincipal, *principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdminMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := principalFromContext(r.Context())
		if !ok || p.Role != "admin" {
			writeError(w, r, s.logger, service.ErrForbidden("ADMIN_REQUIRED", "Administrator privileges are required for this endpoint."))
			return
		}
		next.ServeHTTP(w, r)
	})
}
