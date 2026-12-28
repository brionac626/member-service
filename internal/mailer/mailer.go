package mailer

import (
	"context"
	"time"
)

// EmailSender abstracts transactional email delivery for passwordless OTP.
type EmailSender interface {
	SendOTP(ctx context.Context, toEmail, code string, ttl time.Duration) error
}
