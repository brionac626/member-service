package config

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port       string
	AppEnv     string
	AppVersion string

	DatabaseURL       string
	DatabaseDirectURL string
	DBSimpleProtocol  bool

	JWTIssuer        string
	JWTAudience      string
	JWTKeyID         string
	JWTPrivateKeyPEM string
	AccessTokenTTL   time.Duration
	RefreshTokenTTL  time.Duration

	OTPPepper      string
	OTPTTL         time.Duration
	OTPMaxAttempts int

	BootstrapAdminEmails map[string]struct{}

	EmailProvider string
	ResendAPIKey  string
	EmailFrom     string

	GoogleClientID           string
	GoogleClientSecret       string
	GoogleRedirectURL        string
	OAuthAllowedRedirectURIs map[string]struct{}

	CORSAllowedOrigins []string
	CookieSecure       bool
	CookieDomain       string
	CookieSameSite     http.SameSite
}

func Load() (*Config, error) {
	cfg := &Config{
		Port:                 getEnv("PORT", "8080"),
		AppEnv:               strings.ToLower(getEnv("APP_ENV", "development")),
		AppVersion:           getEnv("APP_VERSION", "0.1.0"),
		DatabaseURL:          os.Getenv("DATABASE_URL"),
		DatabaseDirectURL:    os.Getenv("DATABASE_DIRECT_URL"),
		DBSimpleProtocol:     getBoolEnv("DB_SIMPLE_PROTOCOL", false),
		JWTIssuer:            getEnv("JWT_ISSUER", "http://localhost:8080"),
		JWTAudience:          getEnv("JWT_AUDIENCE", "member-service"),
		JWTKeyID:             getEnv("JWT_KEY_ID", "key-2026-12"),
		JWTPrivateKeyPEM:     strings.ReplaceAll(os.Getenv("JWT_PRIVATE_KEY_PEM"), `\n`, "\n"),
		AccessTokenTTL:       getDurationEnv("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:      getDurationEnv("REFRESH_TOKEN_TTL", 14*24*time.Hour),
		OTPPepper:            os.Getenv("OTP_PEPPER"),
		OTPTTL:               getDurationEnv("OTP_TTL", 5*time.Minute),
		OTPMaxAttempts:       getIntEnv("OTP_MAX_ATTEMPTS", 5),
		BootstrapAdminEmails: parseSet(os.Getenv("BOOTSTRAP_ADMIN_EMAILS"), true),
		EmailProvider:        strings.ToLower(getEnv("EMAIL_PROVIDER", "console")),
		ResendAPIKey:         os.Getenv("RESEND_API_KEY"),
		EmailFrom:            getEnv("EMAIL_FROM", "Member Service <no-reply@example.com>"),
		GoogleClientID:       os.Getenv("GOOGLE_CLIENT_ID"),
		GoogleClientSecret:   os.Getenv("GOOGLE_CLIENT_SECRET"),
		GoogleRedirectURL:    os.Getenv("GOOGLE_REDIRECT_URL"),
		OAuthAllowedRedirectURIs: parseSet(
			getEnv("OAUTH_ALLOWED_REDIRECT_URIS", "http://localhost:5173/auth/callback"),
			false,
		),
		CORSAllowedOrigins: parseList(getEnv("CORS_ALLOWED_ORIGINS", "http://localhost:5173")),
		CookieSecure:       getBoolEnv("COOKIE_SECURE", strings.ToLower(getEnv("APP_ENV", "development")) == "production"),
		CookieDomain:       os.Getenv("COOKIE_DOMAIN"),
		CookieSameSite:     parseSameSite(getEnv("COOKIE_SAMESITE", "lax")),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}

	if cfg.IsProduction() {
		if cfg.JWTPrivateKeyPEM == "" {
			return nil, fmt.Errorf("JWT_PRIVATE_KEY_PEM is required in production")
		}
		if len(cfg.OTPPepper) < 16 {
			return nil, fmt.Errorf("OTP_PEPPER must be at least 16 characters in production")
		}
		if cfg.EmailProvider == "console" {
			return nil, fmt.Errorf("EMAIL_PROVIDER=console is forbidden in production")
		}
		if cfg.EmailProvider == "resend" && cfg.ResendAPIKey == "" {
			return nil, fmt.Errorf("RESEND_API_KEY is required when EMAIL_PROVIDER=resend")
		}
	} else if cfg.OTPPepper == "" {
		cfg.OTPPepper = "dev-only-insecure-otp-pepper"
	}

	if cfg.OTPMaxAttempts < 1 {
		cfg.OTPMaxAttempts = 5
	}

	return cfg, nil
}

func (c *Config) IsProduction() bool {
	return c.AppEnv == "production"
}

func (c *Config) IsBootstrapAdmin(email string) bool {
	_, ok := c.BootstrapAdminEmails[strings.ToLower(strings.TrimSpace(email))]
	return ok
}

func (c *Config) IsAllowedRedirectURI(uri string) bool {
	_, ok := c.OAuthAllowedRedirectURIs[strings.TrimSpace(uri)]
	return ok
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getBoolEnv(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getIntEnv(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getDurationEnv(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fallback
	}
	return d
}

func parseList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func parseSet(raw string, lowercase bool) map[string]struct{} {
	set := make(map[string]struct{})
	for _, item := range parseList(raw) {
		if lowercase {
			item = strings.ToLower(item)
		}
		set[item] = struct{}{}
	}
	return set
}

func parseSameSite(raw string) http.SameSite {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}
