package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/KirillBelianskiy/secure-storage/internal/client/application"
	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
)

type localHTTP struct{ http.Handler }

func (h localHTTP) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result(), nil
}

func TestClientLifecycle(t *testing.T) {
	dir := t.TempDir()
	server := setup(t, dir, 4<<20)
	var rt http.RoundTripper
	address := "http://local"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	switch {
	case errors.Is(err, os.ErrPermission):
		t.Logf("TCP unavailable (%v), using in-process HTTP handler", err)
		rt = localHTTP{server.handler}
	case err != nil:
		t.Fatal(err)
	default:
		srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: server.handler}}
		srv.Start()
		t.Cleanup(srv.Close)
		address = srv.URL
		t.Logf("TCP server %s", address)
	}
	api, err := transport.New(address, rt)
	if err != nil {
		t.Fatal(err)
	}
	fc, err := filecipher.New(2)
	if err != nil {
		t.Fatal(err)
	}
	client := application.Files{API: api, Cipher: fc}
	ctx := t.Context()
	login := func(name string) string {
		creds := protocol.CredentialsRequest{Login: name, Password: "example-password"}
		if err := api.Register(ctx, creds); err != nil {
			t.Fatal(err)
		}
		session, err := api.Login(ctx, creds)
		if err != nil {
			t.Fatal(err)
		}
		return session.Token
	}
	owner, other := login("user-one"), login("user-two")
	t.Run("concurrent", func(t *testing.T) {
		for _, alg := range []symmetric.AlgorithmConfig{{Algorithm: symmetric.RC5, RC5: &symmetric.RC5Params{W: 64, R: 20, B: 16}}, {Algorithm: symmetric.MacGuffin}} {
			t.Run(string(alg.Algorithm), func(t *testing.T) {
				t.Parallel()
				d := t.TempDir()
				data := bytes.Repeat([]byte{0, 7, 9, 0}, 300001)
				if alg.Algorithm == symmetric.MacGuffin {
					data = nil
				}
				src, dst := filepath.Join(d, "in"), filepath.Join(d, "out")
				if err := os.WriteFile(src, data, 0600); err != nil {
					t.Fatal(err)
				}
				key := []byte("abcdefghijklmnop")
				cfg := symmetric.Config{AlgorithmConfig: alg, Mode: modes.CBC, Padding: padding.PKCS7}
				path := "/demo/" + string(alg.Algorithm) + " "
				file, err := client.Upload(ctx, owner, src, path, cfg, key)
				if err != nil {
					t.Fatal(err)
				}
				if file.Path != path || file.Size <= int64(len(data)) {
					t.Fatal(file)
				}
				if _, err = client.Upload(ctx, owner, src, path, cfg, key); !errors.Is(err, transport.HTTPError(409)) {
					t.Fatalf("conflict %v", err)
				}
				list, err := api.List(ctx, owner)
				if err != nil {
					t.Fatal(err)
				}
				found := false
				for _, v := range list {
					if v == file {
						found = true
					}
				}
				if !found {
					t.Fatal(list)
				}
				if list, err := api.List(ctx, other); err != nil || len(list) != 0 {
					t.Fatal(list, err)
				}
				if err := api.Download(ctx, other, file.ID, io.Discard); !errors.Is(err, transport.HTTPError(404)) {
					t.Fatal(err)
				}
				if err := api.Delete(ctx, other, file.ID); !errors.Is(err, transport.HTTPError(404)) {
					t.Fatal(err)
				}
				if err := client.Download(ctx, owner, file.ID, dst, make([]byte, 16)); !errors.Is(err, filecipher.ErrAuthentication) {
					t.Fatal(err)
				}
				// Race two independent downloads for the same name.
				results := make(chan error, 2)
				for range 2 {
					go func() { results <- client.Download(ctx, owner, file.ID, dst, key) }()
				}
				first, second := <-results, <-results
				if first != nil {
					first, second = second, first
				}
				if first != nil || !errors.Is(second, os.ErrExist) {
					t.Fatalf("expected one winner and one conflict, got %v and %v", first, second)
				}
				if err := client.Download(ctx, owner, file.ID, dst, key); !errors.Is(err, os.ErrExist) {
					t.Fatal(err)
				}
				got, err := os.ReadFile(dst)
				if err != nil || !bytes.Equal(data, got) {
					t.Fatal("mismatch", err)
				}
				if entries, err := os.ReadDir(d); err != nil || len(entries) != 2 {
					t.Fatal(entries, err)
				}
				// Change the stored tag without changing the advertised length.
				var storageKey string
				if err := server.db.QueryRowContext(ctx, "SELECT storage_key FROM files WHERE id = ?", file.ID).Scan(&storageKey); err != nil {
					t.Fatal(err)
				}
				box := filepath.Join(dir, "storage", storageKey)
				container, err := os.ReadFile(box)
				if err != nil || int64(len(container)) != file.Size {
					t.Fatalf("container size: %d, want %d, %v", len(container), file.Size, err)
				}
				container[len(container)-1] ^= 1
				if err := os.WriteFile(box, container, 0600); err != nil {
					t.Fatal(err)
				}
				if err := client.Download(ctx, owner, file.ID, dst+"-damaged", key); !errors.Is(err, filecipher.ErrAuthentication) {
					t.Fatalf("damaged container: %v", err)
				}
				if _, err := os.Stat(dst + "-damaged"); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("published damaged file", err)
				}
				if err := api.Delete(ctx, owner, file.ID); err != nil {
					t.Fatal(err)
				}
				if err := api.Download(ctx, owner, file.ID, io.Discard); !errors.Is(err, transport.HTTPError(404)) {
					t.Fatal(err)
				}
			})
		}
	})
	if list, err := api.List(ctx, owner); err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
	if err := api.Logout(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := api.List(ctx, owner); !errors.Is(err, transport.HTTPError(401)) {
		t.Fatal(err)
	}
	if _, err := server.db.ExecContext(ctx, "UPDATE sessions SET created_at=1,expires_at=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := api.List(ctx, other); !errors.Is(err, transport.HTTPError(401)) {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := client.Download(cancelled, owner, "00000000-0000-0000-0000-000000000000", dir+"/cancelled", nil); err == nil {
		t.Fatal("accepted cancelled request")
	}
}
