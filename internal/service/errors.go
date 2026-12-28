package service

import (
	"errors"
	"net/http"
)

// AppError represents a domain error mapped cleanly to OpenAPI ErrorResponse.
type AppError struct {
	HTTPStatus int
	Code       string
	Message    string
	Details    map[string]any
}

func (e *AppError) Error() string {
	return e.Code + ": " + e.Message
}

func NewAppError(status int, code, message string, details map[string]any) *AppError {
	return &AppError{
		HTTPStatus: status,
		Code:       code,
		Message:    message,
		Details:    details,
	}
}

func AsAppError(err error) (*AppError, bool) {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae, true
	}
	return nil, false
}

var (
	ErrBadRequest = func(code, msg string) *AppError {
		return NewAppError(http.StatusBadRequest, code, msg, nil)
	}
	ErrUnauthorized = func(code, msg string) *AppError {
		return NewAppError(http.StatusUnauthorized, code, msg, nil)
	}
	ErrForbidden = func(code, msg string) *AppError {
		return NewAppError(http.StatusForbidden, code, msg, nil)
	}
	ErrNotFound = func(code, msg string) *AppError {
		return NewAppError(http.StatusNotFound, code, msg, nil)
	}
	ErrConflict = func(code, msg string) *AppError {
		return NewAppError(http.StatusConflict, code, msg, nil)
	}
)
