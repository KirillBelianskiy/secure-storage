package httpapi_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
	"github.com/KirillBelianskiy/secure-storage/internal/database"
	files "github.com/KirillBelianskiy/secure-storage/internal/files/application"
	filedb "github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/persistence"
	"github.com/KirillBelianskiy/secure-storage/internal/files/infrastructure/storage"
	identity "github.com/KirillBelianskiy/secure-storage/internal/identity/application"
	identitydb "github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/persistence/sqlite"
	"github.com/KirillBelianskiy/secure-storage/internal/identity/infrastructure/security"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
	httpapi "github.com/KirillBelianskiy/secure-storage/internal/server/http"
)

type fixture struct {
	handler http.Handler
	db      *sql.DB
	local   *storage.Local
}

func setup(t *testing.T, dir string, limit int64) fixture {
	t.Helper()
	db, err := database.OpenSQLite(t.Context(), filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := database.Migrate(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	local, err := storage.NewLocal(filepath.Join(dir, "storage"), limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { local.Close() })
	auth, err := identity.NewAuthService(identitydb.NewUserRepository(db), identitydb.NewSessionRepository(db), security.Credentials{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	handler := httpapi.NewHandler(auth, files.NewService(filedb.NewRepository(db), local), slog.New(slog.NewTextHandler(io.Discard, nil)), limit)
	return fixture{handler, db, local}
}

const authURL = "/api/v1/auth/"
const filesURL = "/api/v1/files"

func request(handler http.Handler, method, url, token, contentType string, input io.Reader) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, input)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d, body = %q", w.Code, status, w.Body)
	}
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var response T
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	return response
}

func creds(login, password string) io.Reader {
	data, _ := json.Marshal(protocol.CredentialsRequest{Login: login, Password: password})
	return bytes.NewReader(data)
}

func registerAndLogin(t *testing.T, handler http.Handler, login string) string {
	t.Helper()
	w := request(handler, "POST", authURL+"register", "", "application/json", creds(login, "secret123"))
	requireStatus(t, w, http.StatusCreated)
	user := decode[protocol.UserResponse](t, w)
	if user.Login != login || user.ID <= 0 || bytes.Contains(w.Body.Bytes(), []byte("password")) {
		t.Fatalf("invalid public data: %s", w.Body)
	}
	w = request(handler, "POST", authURL+"login", "", "application/json", creds(login, "secret123"))
	requireStatus(t, w, http.StatusOK)
	session := decode[protocol.LoginResponse](t, w)
	if session.Token == "" || !session.ExpiresAt.After(time.Now()) {
		t.Fatal("invalid session response")
	}
	return session.Token
}

func uploadBody(t *testing.T, path string, input io.Reader, extra bool) (string, *bytes.Buffer) {
	t.Helper()
	body := new(bytes.Buffer)
	form := multipart.NewWriter(body)
	if err := form.WriteField("path", path); err != nil {
		t.Fatal(err)
	}
	writer, err := form.CreateFormFile("file", "client-name.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(writer, input); err != nil {
		t.Fatal(err)
	}
	if extra {
		if err := form.WriteField("extra", "invalid"); err != nil {
			t.Fatal(err)
		}
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return form.FormDataContentType(), body
}

func upload(t *testing.T, handler http.Handler, token, path string, input io.Reader) *httptest.ResponseRecorder {
	t.Helper()
	contentType, body := uploadBody(t, path, input, false)
	return request(handler, "POST", filesURL, token, contentType, body)
}

func TestEncryptedRoundTripWithRestart(t *testing.T) {
	for _, cfg := range []symmetric.AlgorithmConfig{
		{Algorithm: symmetric.MacGuffin},
		{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 32, R: 16, B: 16}},
	} {
		t.Run(string(cfg.Algorithm), func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			server := setup(t, dir, 1<<20)
			token := registerAndLogin(t, server.handler, "fileowner")
			otherToken := registerAndLogin(t, server.handler, "otheruser")

			client, err := filecipher.New(2)
			if err != nil {
				t.Fatal(err)
			}
			plain := append(bytes.Repeat([]byte{0, 0xff, 'a', 'b', 'c'}, 4097), 0)
			src, encrypted := filepath.Join(dir, "plain"), filepath.Join(dir, "encrypted")
			if err := os.WriteFile(src, plain, 0600); err != nil {
				t.Fatal(err)
			}
			key := []byte("0123456789abcdef")
			options := symmetric.Config{AlgorithmConfig: cfg, Mode: modes.CTR, Padding: padding.PKCS7}
			if err := client.EncryptFile(ctx, src, encrypted, options, key); err != nil {
				t.Fatal(err)
			}
			container, err := os.ReadFile(encrypted)
			if err != nil {
				t.Fatal(err)
			}
			const logicalPath = "/documents/report.pdf"
			w := upload(t, server.handler, token, logicalPath, bytes.NewReader(container))
			requireStatus(t, w, http.StatusCreated)
			file := decode[protocol.FileResponse](t, w)
			url := filesURL + "/" + file.ID
			if file.ID == "" || file.Path != logicalPath || file.Size != int64(len(container)) || file.CreatedAt.IsZero() ||
				w.Header().Get("Location") != url || bytes.Contains(w.Body.Bytes(), []byte("storage_key")) {
				t.Fatalf("upload metadata: %s", w.Body)
			}
			requireStatus(t, upload(t, server.handler, token, logicalPath, strings.NewReader("different")), http.StatusConflict)

			if err := server.db.Close(); err != nil {
				t.Fatal(err)
			}
			if err := server.local.Close(); err != nil {
				t.Fatal(err)
			}
			server = setup(t, dir, 1<<20)
			w = request(server.handler, "GET", filesURL, token, "", nil)
			requireStatus(t, w, http.StatusOK)
			list := decode[[]protocol.FileResponse](t, w)
			if len(list) != 1 || list[0].ID != file.ID || list[0].Size != file.Size || !list[0].CreatedAt.Equal(file.CreatedAt) {
				t.Fatalf("list after restart: %+v", list)
			}
			w = request(server.handler, "GET", filesURL, otherToken, "", nil)
			requireStatus(t, w, http.StatusOK)
			if w.Body.String() != "[]\n" {
				t.Fatalf("other user's files: %s", w.Body)
			}
			for _, method := range []string{"GET", "DELETE"} {
				requireStatus(t, request(server.handler, method, url, otherToken, "", nil), http.StatusNotFound)
			}
			requireStatus(t, upload(t, server.handler, otherToken, logicalPath, strings.NewReader("other data")), http.StatusCreated)
			w = request(server.handler, "GET", url, token, "", nil)
			requireStatus(t, w, http.StatusOK)
			if w.Header().Get("Content-Type") != "application/octet-stream" || !bytes.Equal(container, w.Body.Bytes()) {
				t.Fatal("server did not preserve encrypted content")
			}
			downloaded, restored := filepath.Join(dir, "downloaded"), filepath.Join(dir, "restored")
			if err := os.WriteFile(downloaded, w.Body.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			if err := client.DecryptFile(ctx, downloaded, restored, key); err != nil {
				t.Fatal(err)
			}
			if output, err := os.ReadFile(restored); err != nil || !bytes.Equal(plain, output) {
				t.Fatalf("restored file differs from source: %v", err)
			}
			w = request(server.handler, "DELETE", url, token, "", nil)
			requireStatus(t, w, http.StatusNoContent)
			if w.Body.Len() != 0 {
				t.Fatal("DELETE returned a response body")
			}
			requireStatus(t, request(server.handler, "GET", url, token, "", nil), http.StatusNotFound)
			requireStatus(t, request(server.handler, "DELETE", url, token, "", nil), http.StatusNotFound)
		})
	}
}

func TestRequestValidation(t *testing.T) {
	dir := t.TempDir()
	server := setup(t, dir, 4)
	h := server.handler
	token := registerAndLogin(t, h, "testuser1")
	requireStatus(t, request(h, "POST", authURL+"register", "", "application/json", creds("testuser1", "secret123")), http.StatusConflict)
	known := request(h, "POST", authURL+"login", "", "application/json", creds("testuser1", "incorrect"))
	unknown := request(h, "POST", authURL+"login", "", "application/json", creds("nonexistent", "incorrect"))
	requireStatus(t, known, http.StatusUnauthorized)
	requireStatus(t, unknown, http.StatusUnauthorized)
	if known.Body.String() != unknown.Body.String() {
		t.Fatal("login error discloses account existence")
	}
	for _, body := range []string{`{`, `{}`, `{"login":"testuser2","password":"secret123","extra":1}`, `{"login":"testuser2","password":"secret123"}{}`} {
		requireStatus(t, request(h, "POST", authURL+"register", "", "application/json", strings.NewReader(body)), http.StatusBadRequest)
	}
	requireStatus(t, request(h, "POST", authURL+"register", "", "application/json",
		strings.NewReader(`{"login":"`+strings.Repeat("a", 16<<10)+`","password":"secret123"}`)), http.StatusRequestEntityTooLarge)
	requireStatus(t, request(h, "POST", authURL+"register", "", "text/plain", strings.NewReader("{}")), http.StatusUnsupportedMediaType)

	for _, invalid := range []string{"", "misformed token", strings.Repeat("x", 43)} {
		w := request(h, "GET", filesURL, invalid, "", nil)
		requireStatus(t, w, http.StatusUnauthorized)
		if w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatal("missing bearer challenge")
		}
	}
	if _, err := server.db.ExecContext(t.Context(), "UPDATE sessions SET created_at=1, expires_at=2"); err != nil {
		t.Fatal(err)
	}
	requireStatus(t, request(h, "GET", filesURL, token, "", nil), http.StatusUnauthorized)
	w := request(h, "POST", authURL+"login", "", "application/json", creds("testuser1", "secret123"))
	requireStatus(t, w, http.StatusOK)
	token = decode[protocol.LoginResponse](t, w).Token

	requireStatus(t, request(h, "GET", filesURL+"/invalid", token, "", nil), http.StatusNotFound)
	requireStatus(t, request(h, "POST", filesURL, token, "text/plain", strings.NewReader("abc")), http.StatusUnsupportedMediaType)
	requireStatus(t, upload(t, h, token, "/dir/../x", strings.NewReader("abc")), http.StatusBadRequest)
	requireStatus(t, upload(t, h, token, "/x", strings.NewReader("oversize")), http.StatusRequestEntityTooLarge)
	format, body := uploadBody(t, "/x", strings.NewReader("abc"), true)
	requireStatus(t, request(h, "POST", filesURL, token, format, body), http.StatusBadRequest)
	format, body = uploadBody(t, "/x", strings.NewReader("abc"), false)
	body.Truncate(body.Len() - 25)
	requireStatus(t, request(h, "POST", filesURL, token, format, body), http.StatusBadRequest)
	format, body = uploadBody(t, "/x", strings.NewReader("abc"), false)
	body.Truncate(body.Len() - len("--\r\n"))
	requireStatus(t, request(h, "POST", filesURL, token, format, body), http.StatusBadRequest)
	format, body = uploadBody(t, "/x", strings.NewReader("abc"), false)
	body.WriteString(strings.Repeat("z", 1<<17))
	// Use a reader of unknown length to exercise the streaming body limit.
	requireStatus(t, request(h, "POST", filesURL, token, format, io.LimitReader(body, int64(body.Len()))), http.StatusRequestEntityTooLarge)
	requireStatus(t, request(h, "PATCH", filesURL, token, "", nil), http.StatusMethodNotAllowed)

	entries, err := os.ReadDir(filepath.Join(dir, "storage"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid uploads left files: %v, %v", entries, err)
	}
	w = request(h, "GET", filesURL, token, "", nil)
	requireStatus(t, w, http.StatusOK)
	if w.Body.String() != "[]\n" {
		t.Fatalf("invalid uploads left metadata: %s", w.Body)
	}
}
