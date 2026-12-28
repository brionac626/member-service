package mailer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

const defaultResendEndpoint = "https://api.resend.com/emails"

type ResendSender struct {
	apiKey   string
	from     string
	endpoint string
	client   *http.Client
}

func NewResendSender(apiKey, from string) *ResendSender {
	return &ResendSender{
		apiKey:   apiKey,
		from:     from,
		endpoint: defaultResendEndpoint,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
}

func (s *ResendSender) SendOTP(ctx context.Context, toEmail, code string, ttl time.Duration) error {
	minutes := max(int(ttl.Minutes()), 1)
	payload := map[string]any{
		"from":    s.from,
		"to":      []string{toEmail},
		"subject": fmt.Sprintf("您的登入驗證碼：%s", code),
		"text": fmt.Sprintf(
			"您的 6 位數一次性登入驗證碼為：%s\n\n此驗證碼將於 %d 分鐘後失效，請勿將驗證碼提供給任何人。若非您本人操作，請忽略此信件。",
			code, minutes,
		),
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal resend payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build resend request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("send resend request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("resend api error (%d): %s", resp.StatusCode, string(errBody))
	}
	return nil
}
