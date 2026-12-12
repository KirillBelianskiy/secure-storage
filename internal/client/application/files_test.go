package application

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
)

type blocked struct{ started chan struct{} }

func (b blocked) RoundTrip(r *http.Request) (*http.Response, error) {
	close(b.started)
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestCancelDownload(t *testing.T) {
	b := blocked{make(chan struct{})}
	api, err := transport.New("http://local", b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- (Files{API: api}).Download(ctx, "token", "00000000-0000-0000-0000-000000000000", dir+"/out", nil)
	}()
	select {
	case <-b.started:
		cancel()
	case <-ctx.Done():
		t.Fatal("did not start")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}
