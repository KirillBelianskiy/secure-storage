package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/KirillBelianskiy/secure-storage/internal/identity/application"
)

type userIDKey struct{}
type tokenKey struct{}

func Token(ctx context.Context) string {
	token, _ := ctx.Value(tokenKey{}).(string)
	return token
}

func UserID(ctx context.Context) int64 {
	id, _ := ctx.Value(userIDKey{}).(int64)
	return id
}

type authenticator interface {
	Authenticate(ctx context.Context, token string) (int64, error)
}

func Authenticate(auth authenticator, reject func(http.ResponseWriter, *http.Request, error), next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		if len(values) != 1 {
			reject(w, r, application.ErrUnauthenticated)
			return
		}
		scheme, token, ok := strings.Cut(values[0], " ")
		token = strings.TrimLeft(token, " ")
		if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t,") {
			reject(w, r, application.ErrUnauthenticated)
			return
		}
		id, err := auth.Authenticate(r.Context(), token)
		if err != nil {
			reject(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), userIDKey{}, id)
		ctx = context.WithValue(ctx, tokenKey{}, token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
