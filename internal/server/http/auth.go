package httpapi

import (
	"encoding/json"
	"errors"
	"github.com/KirillBelianskiy/secure-storage/internal/server/middleware"
	"io"
	"mime"
	"net/http"

	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
)

func (a *api) readCredentials(w http.ResponseWriter, r *http.Request) (protocol.CredentialsRequest, bool) {
	var input protocol.CredentialsRequest
	format, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if format != "application/json" {
		writeProblem(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "expected application/json")
		return input, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err == nil {
		err = decoder.Decode(new(json.RawMessage))
		if errors.Is(err, io.EOF) {
			if input.Login != "" && input.Password != "" {
				return input, true
			}
			writeProblem(w, http.StatusBadRequest, "invalid_request", "login and password are required")
			return input, false
		}
	}
	var maxBytes *http.MaxBytesError
	if errors.As(err, &maxBytes) {
		a.writeError(w, r, err)
	} else {
		writeProblem(w, http.StatusBadRequest, "invalid_json", "expected one JSON credentials object")
	}
	return input, false
}

func (a *api) register(w http.ResponseWriter, r *http.Request) {
	input, ok := a.readCredentials(w, r)
	if !ok {
		return
	}
	user, err := a.auth.Register(r.Context(), input.Login, input.Password)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, protocol.UserResponse{ID: user.ID, Login: user.Login, CreatedAt: user.CreatedAt})
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	input, ok := a.readCredentials(w, r)
	if !ok {
		return
	}
	session, err := a.auth.Login(r.Context(), input.Login, input.Password)
	if err != nil {
		a.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.LoginResponse{Token: session.Token, ExpiresAt: session.ExpiresAt})
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.auth.Logout(r.Context(), middleware.Token(r.Context())); err != nil {
		a.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
