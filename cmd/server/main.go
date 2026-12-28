package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/brionac626/member-service/internal/config"
	"github.com/brionac626/member-service/internal/db"
	"github.com/brionac626/member-service/internal/httpapi"
	"github.com/brionac626/member-service/internal/mailer"
	"github.com/brionac626/member-service/internal/oauth"
	"github.com/brionac626/member-service/internal/security"
	"github.com/brionac626/member-service/internal/service"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.NewPool(ctx, cfg.DatabaseURL, cfg.DBSimpleProtocol)
	if err != nil {
		logger.Error("failed to initialize database pool", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	tokenMgr, autoGen, err := security.NewTokenManager(
		cfg.JWTIssuer,
		cfg.JWTAudience,
		cfg.JWTKeyID,
		cfg.JWTPrivateKeyPEM,
		cfg.AccessTokenTTL,
	)
	if err != nil {
		logger.Error("failed to initialize jwt token manager", "error", err)
		os.Exit(1)
	}
	if autoGen {
		logger.Warn("JWT_PRIVATE_KEY_PEM not set; generated ephemeral Ed25519 key (development only)")
	}

	var emailSender mailer.EmailSender
	switch cfg.EmailProvider {
	case "resend":
		emailSender = mailer.NewResendSender(cfg.ResendAPIKey, cfg.EmailFrom)
	default:
		emailSender = mailer.NewConsoleSender(logger)
	}

	googleProvider, err := oauth.NewGoogleClient(
		ctx,
		cfg.GoogleClientID,
		cfg.GoogleClientSecret,
		cfg.GoogleRedirectURL,
	)
	if err != nil {
		logger.Error("failed to initialize google oauth provider", "error", err)
		os.Exit(1)
	}

	txMgr := db.NewTxManager(pool)
	rateLimiter := security.NewMemoryOTPRateLimiter()

	authSvc := service.NewAuthService(cfg, txMgr, tokenMgr, rateLimiter, emailSender, googleProvider)
	userSvc := service.NewUserService(txMgr)
	adminSvc := service.NewAdminService(txMgr)

	apiServer := httpapi.NewServer(cfg, logger, txMgr, tokenMgr, authSvc, userSvc, adminSvc)

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           apiServer.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("member-service listening",
			"addr", srv.Addr,
			"env", cfg.AppEnv,
			"version", cfg.AppVersion,
			"google_oauth_enabled", googleProvider.Enabled(),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil {
			logger.Error("server exited with error", "error", err)
			os.Exit(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
	logger.Info("member-service stopped cleanly")
}
