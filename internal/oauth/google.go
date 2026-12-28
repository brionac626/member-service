package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/brionac626/member-service/internal/security"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const defaultGoogleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"

var ErrOAuthNotConfigured = errors.New("google oauth is not configured")

// GoogleUserInfo contains verified claims extracted from Google's OIDC id_token.
type GoogleUserInfo struct {
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Picture       string
}

type GoogleProvider interface {
	Enabled() bool
	AuthCodeURL(state, pkceVerifier string) (string, error)
	ExchangeAndVerify(ctx context.Context, code, pkceVerifier string) (*GoogleUserInfo, error)
}

type GoogleClient struct {
	oauthCfg *oauth2.Config
	jwksURL  string
	issuers  map[string]struct{}
	cache    *jwk.Cache
	httpCli  *http.Client
}

type GoogleOption func(*GoogleClient)

func WithEndpoint(ep oauth2.Endpoint) GoogleOption {
	return func(c *GoogleClient) {
		c.oauthCfg.Endpoint = ep
	}
}

func WithJWKSURL(u string) GoogleOption {
	return func(c *GoogleClient) {
		c.jwksURL = u
	}
}

func WithHTTPClient(cli *http.Client) GoogleOption {
	return func(c *GoogleClient) {
		c.httpCli = cli
	}
}

func NewGoogleClient(ctx context.Context, clientID, clientSecret, redirectURL string, opts ...GoogleOption) (*GoogleClient, error) {
	c := &GoogleClient{
		oauthCfg: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Scopes:       []string{"openid", "email", "profile"},
			Endpoint:     google.Endpoint,
		},
		jwksURL: defaultGoogleJWKSURL,
		issuers: map[string]struct{}{
			"https://accounts.google.com": {},
			"accounts.google.com":         {},
		},
		httpCli: &http.Client{Timeout: 10 * time.Second},
	}

	for _, opt := range opts {
		opt(c)
	}

	if c.Enabled() {
		cache := jwk.NewCache(ctx)
		if err := cache.Register(c.jwksURL,
			jwk.WithMinRefreshInterval(15*time.Minute),
			jwk.WithHTTPClient(c.httpCli),
		); err != nil {
			return nil, fmt.Errorf("register google jwks: %w", err)
		}
		c.cache = cache
	}

	return c, nil
}

func (c *GoogleClient) Enabled() bool {
	return c.oauthCfg.ClientID != "" && c.oauthCfg.ClientSecret != "" && c.oauthCfg.RedirectURL != ""
}

func (c *GoogleClient) AuthCodeURL(state, pkceVerifier string) (string, error) {
	if !c.Enabled() {
		return "", ErrOAuthNotConfigured
	}
	challenge := security.PKCEChallengeS256(pkceVerifier)
	rawURL := c.oauthCfg.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("prompt", "select_account"),
	)
	if _, err := url.Parse(rawURL); err != nil {
		return "", fmt.Errorf("invalid auth url: %w", err)
	}
	return rawURL, nil
}

func (c *GoogleClient) ExchangeAndVerify(ctx context.Context, code, pkceVerifier string) (*GoogleUserInfo, error) {
	if !c.Enabled() {
		return nil, ErrOAuthNotConfigured
	}

	ctxWithClient := context.WithValue(ctx, oauth2.HTTPClient, c.httpCli)
	tok, err := c.oauthCfg.Exchange(
		ctxWithClient,
		code,
		oauth2.SetAuthURLParam("code_verifier", pkceVerifier),
	)
	if err != nil {
		return nil, fmt.Errorf("google token exchange: %w", err)
	}

	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, fmt.Errorf("google token response missing id_token")
	}

	keySet, err := c.cache.Get(ctx, c.jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetch google jwks: %w", err)
	}

	parsed, err := jwt.ParseString(
		rawIDToken,
		jwt.WithKeySet(keySet, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithAudience(c.oauthCfg.ClientID),
		jwt.WithAcceptableSkew(30*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("verify google id_token: %w", err)
	}

	if _, ok := c.issuers[parsed.Issuer()]; !ok {
		return nil, fmt.Errorf("unexpected google id_token issuer %q", parsed.Issuer())
	}

	sub := strings.TrimSpace(parsed.Subject())
	emailVal, _ := parsed.Get("email")
	email, _ := emailVal.(string)
	email = strings.ToLower(strings.TrimSpace(email))
	if sub == "" || email == "" {
		return nil, fmt.Errorf("google id_token missing sub or email")
	}

	verifiedVal, _ := parsed.Get("email_verified")
	emailVerified, _ := verifiedVal.(bool)
	nameVal, _ := parsed.Get("name")
	name, _ := nameVal.(string)
	pictureVal, _ := parsed.Get("picture")
	picture, _ := pictureVal.(string)

	return &GoogleUserInfo{
		Subject:       sub,
		Email:         email,
		EmailVerified: emailVerified,
		Name:          strings.TrimSpace(name),
		Picture:       strings.TrimSpace(picture),
	}, nil
}
