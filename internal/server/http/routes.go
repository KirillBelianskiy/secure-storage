package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	files "github.com/KirillBelianskiy/secure-storage/internal/files/application"
	filedomain "github.com/KirillBelianskiy/secure-storage/internal/files/domain"
	identity "github.com/KirillBelianskiy/secure-storage/internal/identity/application"
	identitydomain "github.com/KirillBelianskiy/secure-storage/internal/identity/domain"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
	"github.com/KirillBelianskiy/secure-storage/internal/server/middleware"
)

const UploadOverhead int64 = 64 << 10

var errMalformedUpload = errors.New("expected multipart fields path and file in that order")

type api struct {
	auth      *identity.AuthService
	files     *files.Service
	log       *slog.Logger
	maxUpload int64
}

func NewHandler(auth *identity.AuthService, files *files.Service, log *slog.Logger, maxUpload int64) http.Handler {
	a := &api{auth: auth, files: files, log: log, maxUpload: maxUpload}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/register", a.register)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.Handle("POST /api/v1/auth/logout", middleware.Authenticate(auth, a.writeError, http.HandlerFunc(a.logout)))
	mux.HandleFunc("/api/v1/auth/logout", methodNotAllowed("POST"))
	mux.Handle("POST /api/v1/files", middleware.Authenticate(auth, a.writeError, http.HandlerFunc(a.upload)))
	mux.Handle("GET /api/v1/files", middleware.Authenticate(auth, a.writeError, http.HandlerFunc(a.list)))
	mux.Handle("GET /api/v1/files/{id}", middleware.Authenticate(auth, a.writeError, http.HandlerFunc(a.download)))
	mux.Handle("DELETE /api/v1/files/{id}", middleware.Authenticate(auth, a.writeError, http.HandlerFunc(a.delete)))
	mux.HandleFunc("/api/v1/auth/register", methodNotAllowed("POST"))
	mux.HandleFunc("/api/v1/auth/login", methodNotAllowed("POST"))
	mux.HandleFunc("/api/v1/files", methodNotAllowed("GET, HEAD, POST"))
	mux.HandleFunc("/api/v1/files/{id}", methodNotAllowed("DELETE, GET, HEAD"))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeProblem(w, http.StatusNotFound, "not_found", "route not found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func methodNotAllowed(allow string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Allow", allow)
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeProblem(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, protocol.ErrorResponse{Error: protocol.ErrorDetail{Code: code, Message: message}})
}

func (a *api) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var maxBytes *http.MaxBytesError
	switch {
	case errors.As(err, &maxBytes), errors.Is(err, files.ErrFileTooLarge):
		writeProblem(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request exceeds size limit")
	case errors.Is(err, identity.ErrInvalidCredentials):
		writeProblem(w, http.StatusUnauthorized, "invalid_credentials", identity.ErrInvalidCredentials.Error())
	case errors.Is(err, identity.ErrUnauthenticated):
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeProblem(w, http.StatusUnauthorized, "unauthenticated", identity.ErrUnauthenticated.Error())
	case errors.Is(err, identitydomain.ErrInvalidLogin), errors.Is(err, identity.ErrInvalidPassword),
		errors.Is(err, filedomain.ErrInvalidPath):
		writeProblem(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, errMalformedUpload):
		writeProblem(w, http.StatusBadRequest, "invalid_multipart", errMalformedUpload.Error())
	case errors.Is(err, identitydomain.ErrLoginTaken):
		writeProblem(w, http.StatusConflict, "login_taken", identitydomain.ErrLoginTaken.Error())
	case errors.Is(err, filedomain.ErrPathTaken):
		writeProblem(w, http.StatusConflict, "path_taken", filedomain.ErrPathTaken.Error())
	case errors.Is(err, filedomain.ErrNotFound):
		writeProblem(w, http.StatusNotFound, "not_found", filedomain.ErrNotFound.Error())
	default:
		a.log.ErrorContext(r.Context(), "request failed", "method", r.Method, "error", err)
		writeProblem(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}
