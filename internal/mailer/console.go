package mailer

import (
	"context"
	"log/slog"
	"time"
)

// ConsoleSender logs OTP codes to stdout for local development only (forbidden in production).
type ConsoleSender struct {
	logger *slog.Logger
}

func NewConsoleSender(logger *slog.Logger) *ConsoleSender {
	return &ConsoleSender{logger: logger}
}

func (s *ConsoleSender) SendOTP(_ context.Context, toEmail, code string, ttl time.Duration) error {
	s.logger.Info("DEV ONLY: OTP email dispatched to console",
		"to", toEmail,
		"otp_code", code,
		"ttl_seconds", int(ttl.Seconds()),
	)
	return nil
}
