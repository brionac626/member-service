package httpapi

import (
	"net/http"

	"github.com/brionac626/member-service/internal/service"
)

type otpRequestBody struct {
	Email string `json:"email"`
}

type otpVerifyBody struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type oauthExchangeBody struct {
	Code string `json:"code"`
}

type refreshTokenBody struct {
	RefreshToken string `json:"refresh_token"`
}

type authTokenResponse struct {
	AccessToken  string          `json:"access_token"`
	TokenType    string          `json:"token_type"`
	ExpiresIn    int             `json:"expires_in"`
	RefreshToken string          `json:"refresh_token,omitempty"`
	User         service.UserDTO `json:"user"`
}

func (s *Server) handleOTPRequest(w http.ResponseWriter, r *http.Request) {
	var body otpRequestBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	expiresIn, resendAfter, err := s.authSvc.RequestEmailOTP(r.Context(), body.Email, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"message":      "If the email is valid, a 6-digit verification code has been sent.",
		"expires_in":   expiresIn,
		"resend_after": resendAfter,
	})
}

func (s *Server) handleOTPVerify(w http.ResponseWriter, r *http.Request) {
	var body otpVerifyBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	res, err := s.authSvc.VerifyEmailOTP(r.Context(), body.Email, body.Code, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	setRefreshCookie(w, s.cfg, res.RefreshToken)
	resp := authTokenResponse{
		AccessToken: res.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   res.ExpiresIn,
		User:        res.User,
	}
	if r.Header.Get("X-Token-Delivery") == "body" {
		resp.RefreshToken = res.RefreshToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGoogleOAuthStart(w http.ResponseWriter, r *http.Request) {
	redirectURI := r.URL.Query().Get("redirect_uri")
	authURL, err := s.authSvc.StartGoogleOAuth(r.Context(), redirectURI)
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleGoogleOAuthCallback(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	redirectTarget, err := s.authSvc.HandleGoogleOAuthCallback(r.Context(), state, code, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}
	http.Redirect(w, r, redirectTarget, http.StatusFound)
}

func (s *Server) handleOAuthExchange(w http.ResponseWriter, r *http.Request) {
	var body oauthExchangeBody
	if err := decodeStrictJSON(w, r, &body, false); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	res, err := s.authSvc.ExchangeOAuthCode(r.Context(), body.Code, requestMetaFromContext(r.Context()))
	if err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	setRefreshCookie(w, s.cfg, res.RefreshToken)
	resp := authTokenResponse{
		AccessToken: res.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   res.ExpiresIn,
		User:        res.User,
	}
	if r.Header.Get("X-Token-Delivery") == "body" {
		resp.RefreshToken = res.RefreshToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var body refreshTokenBody
	if err := decodeStrictJSON(w, r, &body, true); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	rawToken := readRefreshCookie(r)
	if rawToken == "" {
		rawToken = body.RefreshToken
	}

	res, err := s.authSvc.Refresh(r.Context(), rawToken, requestMetaFromContext(r.Context()))
	if err != nil {
		clearRefreshCookie(w, s.cfg)
		writeError(w, r, s.logger, err)
		return
	}

	setRefreshCookie(w, s.cfg, res.RefreshToken)
	resp := authTokenResponse{
		AccessToken: res.AccessToken,
		TokenType:   "Bearer",
		ExpiresIn:   res.ExpiresIn,
		User:        res.User,
	}
	if r.Header.Get("X-Token-Delivery") == "body" || body.RefreshToken != "" {
		resp.RefreshToken = res.RefreshToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	principal, _ := principalFromContext(r.Context())

	var body refreshTokenBody
	if err := decodeStrictJSON(w, r, &body, true); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	rawToken := readRefreshCookie(r)
	if rawToken == "" {
		rawToken = body.RefreshToken
	}

	if err := s.authSvc.Logout(r.Context(), principal, rawToken, requestMetaFromContext(r.Context())); err != nil {
		writeError(w, r, s.logger, err)
		return
	}

	clearRefreshCookie(w, s.cfg)
	w.WriteHeader(http.StatusNoContent)
}
