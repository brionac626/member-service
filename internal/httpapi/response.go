package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/brionac626/member-service/internal/service"
)

const maxRequestBodyBytes = 1 << 20 // 1 MiB

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code      string         `json:"code"`
	Message   string         `json:"message"`
	RequestID string         `json:"request_id"`
	Details   map[string]any `json:"details,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	meta := requestMetaFromContext(r.Context())
	if ae, ok := service.AsAppError(err); ok {
		writeJSON(w, ae.HTTPStatus, errorEnvelope{
			Error: errorBody{
				Code:      ae.Code,
				Message:   ae.Message,
				RequestID: meta.RequestID,
				Details:   ae.Details,
			},
		})
		return
	}

	if logger != nil {
		logger.Error("unhandled server error",
			"request_id", meta.RequestID,
			"method", r.Method,
			"path", r.URL.Path,
			"error", err,
		)
	}
	writeJSON(w, http.StatusInternalServerError, errorEnvelope{
		Error: errorBody{
			Code:      "INTERNAL_SERVER_ERROR",
			Message:   "An unexpected error occurred.",
			RequestID: meta.RequestID,
		},
	})
}

// decodeStrictJSON strictly decodes a JSON request body, rejecting unknown fields to prevent Mass Assignment.
func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	err := dec.Decode(dst)
	if err != nil {
		if errors.Is(err, io.EOF) && allowEmpty {
			return nil
		}
		return service.ErrBadRequest("INVALID_JSON", "Request body contains invalid JSON or disallowed fields.")
	}

	// Ensure no trailing JSON garbage exists after the first object.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return service.ErrBadRequest("INVALID_JSON", "Request body must contain a single JSON object.")
	}
	return nil
}
