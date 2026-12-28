package httpapi

import (
	"log/slog"
	"net/http"

	"github.com/brionac626/member-service/internal/config"
	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/service"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

type Server struct {
	cfg      *config.Config
	logger   *slog.Logger
	tx       *db.TxManager
	tokens   *security.TokenManager
	authSvc  *service.AuthService
	userSvc  *service.UserService
	adminSvc *service.AdminService
}

func NewServer(
	cfg *config.Config,
	logger *slog.Logger,
	tx *db.TxManager,
	tokens *security.TokenManager,
	authSvc *service.AuthService,
	userSvc *service.UserService,
	adminSvc *service.AdminService,
) *Server {
	return &Server{
		cfg:      cfg,
		logger:   logger,
		tx:       tx,
		tokens:   tokens,
		authSvc:  authSvc,
		userSvc:  userSvc,
		adminSvc: adminSvc,
	}
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.Recoverer)
	r.Use(requestContextMiddleware)
	r.Use(corsMiddleware(s.cfg.CORSAllowedOrigins))
	r.Use(loggingMiddleware(s.logger))

	// System & Discovery (2 endpoints)
	r.Get("/healthz", s.handleHealthz)
	r.Get("/.well-known/jwks.json", s.handleJWKS)

	// API v1
	r.Route("/v1", func(v1 chi.Router) {
		// Auth (7 endpoints)
		v1.Route("/auth", func(auth chi.Router) {
			auth.Post("/otp/request", s.handleOTPRequest)
			auth.Post("/otp/verify", s.handleOTPVerify)
			auth.Get("/oauth/google/start", s.handleGoogleOAuthStart)
			auth.Get("/oauth/google/callback", s.handleGoogleOAuthCallback)
			auth.Post("/oauth/exchange", s.handleOAuthExchange)
			auth.Post("/refresh", s.handleRefresh)

			auth.With(s.authMiddleware).Post("/logout", s.handleLogout)
		})

		// Self-service (3 endpoints: user & admin for self only)
		v1.Route("/users/me", func(me chi.Router) {
			me.Use(s.authMiddleware)
			me.Get("/", s.handleGetMe)
			me.Patch("/", s.handleUpdateMe)
			me.Delete("/", s.handleDeleteMe)
		})

		// Admin management (6 endpoints: admin only)
		v1.Route("/admin", func(admin chi.Router) {
			admin.Use(s.authMiddleware)
			admin.Use(s.requireAdminMiddleware)

			admin.Get("/users", s.handleAdminListUsers)
			admin.Post("/users", s.handleAdminCreateUser)
			admin.Get("/users/{id}", s.handleAdminGetUser)
			admin.Patch("/users/{id}", s.handleAdminUpdateUser)
			admin.Delete("/users/{id}", s.handleAdminDeleteUser)
			admin.Get("/audit-logs", s.handleAdminListAuditLogs)
		})
	})

	return r
}
