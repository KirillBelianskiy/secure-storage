package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KirillBelianskiy/secure-storage/internal/client/application"
	"github.com/KirillBelianskiy/secure-storage/internal/client/operations"
	"github.com/KirillBelianskiy/secure-storage/internal/client/transport"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/filecipher"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/modes"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/padding"
	"github.com/KirillBelianskiy/secure-storage/internal/cryptography/symmetric"
	"github.com/KirillBelianskiy/secure-storage/internal/protocol"
)

func TestInput(t *testing.T) {
	for _, v := range []string{"4\n", "3\n30\n", "3\n32\n0\n", "3\n32\n12\n256\n", "invalid\n"} {
		c := console{input: newInput(strings.NewReader(v)), out: io.Discard}
		c.config()
		if c.err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	c := console{input: newInput(strings.NewReader("\nabc\n")), out: io.Discard}
	cfg, size := c.config()
	if cfg.Algorithm != symmetric.RC5 || cfg.RC5.W != 64 || cfg.RC5.R != 20 || size != 16 || cfg.Mode != modes.CBC || cfg.Padding != padding.PKCS7 {
		t.Fatal(cfg)
	}
	c.key(size)
	if c.err == nil {
		t.Fatal("bad hex accepted")
	}
	c.input = newInput(strings.NewReader(" 3 \n32\n12\n24\n"))
	c.err = nil
	cfg, size = c.config()
	if c.err != nil || cfg.RC5 == nil || *cfg.RC5 != (symmetric.RC5Params{W: 32, R: 12, B: 24}) || size != 24 {
		t.Fatal(cfg, c.err)
	}
	var output bytes.Buffer
	if err := Run(t.Context(), strings.NewReader("x\n3\n7\n8\n1\n0\n"), &output, nil, application.Files{}); err != nil || !strings.Contains(output.String(), "сначала войдите") {
		t.Fatal(output.String(), err)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSessionBoundary(t *testing.T) {
	started := make(chan struct{})
	stopped := make(chan struct{})
	revoked := make(chan string, 1)
	api, err := transport.New("http://local", roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			defer r.Body.Close()
		}
		switch r.URL.Path {
		case "/api/v1/auth/login":
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"token":"private-token"}`))}, nil
		case "/api/v1/files":
			close(started)
			<-r.Context().Done()
			close(stopped)
			return nil, r.Context().Err()
		default:
			revoked <- r.Header.Get("Authorization")
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c := console{input: newInput(strings.NewReader("username\npassword123\n")), out: &out, files: application.Files{API: api}, jobs: operations.New(ctx)}
	defer func() { c.jobs.Stop(); c.jobs.Wait(); c.waitCleanup() }()
	c.command(ctx, "2")
	waitStatus(t, &c, 1, "completed")
	c.command(ctx, "3")
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("not started")
	}
	c.command(ctx, "9")
	waitStatus(t, &c, 1, "completed")
	select {
	case <-stopped:
	default:
		t.Fatal("old task still running")
	}
	if len(c.jobs.Snapshot()) != 1 || c.session != nil || <-revoked != "Bearer private-token" {
		t.Fatal("session leak")
	}
	c.command(ctx, "7")
	if strings.Contains(out.String(), "private-token") || strings.Contains(out.String(), "password123") {
		t.Fatal("secret printed")
	}
}

func TestLongLineRecovery(t *testing.T) {
	long := strings.Repeat("x", 70000)
	for _, prefix := range []string{"", "1\n", "2\nusername\n"} {
		var out bytes.Buffer
		hidden, restored := 0, 0
		hide := func() (func(), error) {
			hidden++
			return func() { restored++ }, nil
		}
		err := Run(t.Context(), strings.NewReader(prefix+long+"\r\n 7 \n0\n"), &out, hide, application.Files{})
		if err != nil || !strings.Contains(out.String(), "слишком длинная") || !strings.Contains(out.String(), "Задач пока нет") || strings.Contains(out.String(), "Задача #") {
			t.Errorf("%q: %v, %s", prefix, err, out.String())
		}
		if hidden != restored || strings.HasPrefix(prefix, "2") && restored != 1 {
			t.Fatal("echo not restored")
		}
	}
}

func TestNothingToCancel(t *testing.T) {
	var out bytes.Buffer
	err := Run(t.Context(), strings.NewReader("8\n7\n0\n"), &out, nil, application.Files{})
	if err != nil || strings.Contains(out.String(), "Номер задачи") || !strings.Contains(out.String(), "Задач пока нет") {
		t.Fatal(err, out.String())
	}
}

func waitStatus(t *testing.T, c *console, id int, state string) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if c.err != nil {
			t.Fatal(c.err)
		}
		for _, s := range c.jobs.Snapshot() {
			if s.ID == id && !s.Active() {
				if s.State != state {
					t.Fatalf("expected %s, got %+v", state, s)
				}
				return
			}
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timeout waiting for #%d: %v", id, c.jobs.Snapshot())
}

func TestLiteralPaths(t *testing.T) {
	dir := t.TempDir()
	src, dst := dir+"/sample", dir+"/restored "
	for name, data := range map[string]string{src: "wrong", src + " ": "chosen"} {
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var box []byte
	api, err := transport.New("http://local", roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet {
			return &http.Response{StatusCode: 200, ContentLength: int64(len(box)), Body: io.NopCloser(bytes.NewReader(box))}, nil
		}
		defer r.Body.Close()
		f, _, err := r.FormFile("file")
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if path := r.FormValue("path"); path != "/folder/sample " {
			t.Errorf("path = %q", path)
		}
		box, err = io.ReadAll(f)
		return &http.Response{StatusCode: 201, Body: io.NopCloser(strings.NewReader("{}"))}, err
	}))
	if err != nil {
		t.Fatal(err)
	}
	const key = "00112233445566778899aabbccddeeff"
	input := src + " \n/folder/sample \n2\n" + key + "\n 550e8400-e29b-41d4-a716-446655440000 \n" + dst + "\n" + key + "\n"
	c := console{input: newInput(strings.NewReader(input)), out: io.Discard, jobs: operations.New(t.Context()),
		session: &session{LoginResponse: protocol.LoginResponse{Token: "test"}}, files: application.Files{API: api, Cipher: &filecipher.FileCipher{}}}
	defer func() { c.jobs.Stop(); c.jobs.Wait() }()
	c.command(t.Context(), "4")
	waitStatus(t, &c, 1, "completed")
	c.command(t.Context(), "5")
	waitStatus(t, &c, 2, "completed")
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "chosen" {
		t.Fatalf("downloaded %q, %v", got, err)
	}
}

func TestExpiredSessionAndHistory(t *testing.T) {
	ctx := t.Context()
	api, err := transport.New("http://local", roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			defer r.Body.Close()
		}
		if r.URL.Path == "/api/v1/auth/login" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"token":"new"}`))}, nil
		}
		switch r.Header.Get("Authorization") {
		case "Bearer old":
			return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
		case "Bearer new":
			if r.URL.Path == "/api/v1/auth/logout" {
				return nil, errors.New("offline")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("[]"))}, nil
		default:
			return nil, errors.New("wrong token")
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	c := console{out: io.Discard, jobs: operations.New(ctx), files: application.Files{API: api}, session: &session{LoginResponse: protocol.LoginResponse{Token: "old"}}}
	defer func() { c.jobs.Stop(); c.jobs.Wait(); c.waitCleanup() }()
	for range 55 {
		id := c.start("private", func(context.Context) (string, error) { return "private", nil })
		waitStatus(t, &c, id, "completed")
	}
	id := c.start("busy", func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() })
	c.input = newInput(strings.NewReader(strconv.Itoa(id) + "\nnew-user\npassword123\n"))
	c.command(ctx, "8")
	waitStatus(t, &c, id, "cancelled")
	c.command(ctx, "3")
	waitStatus(t, &c, id+1, "failed")
	c.command(ctx, "2")
	waitStatus(t, &c, 1, "completed")
	waitStatus(t, &c, 2, "completed")
	if len(c.jobs.Snapshot()) != 2 || c.session.Token != "new" {
		t.Fatal("old state survived")
	}
	c.command(ctx, "3")
	waitStatus(t, &c, 3, "completed")
	c.command(ctx, "9")
	waitStatus(t, &c, 1, "failed")
	if s := c.jobs.Snapshot()[0]; !strings.Contains(s.Result, "не подтверждён") || !strings.Contains(s.Result, "offline") || c.session != nil {
		t.Fatal(s)
	}
}

func TestLongUploadKeyDoesNotStartTask(t *testing.T) {
	input := "file\n/path\n1\n" + strings.Repeat("a", 70000) + "\n7\n"
	c := console{input: newInput(strings.NewReader(input)), out: io.Discard, jobs: operations.New(t.Context()), session: &session{}}
	defer func() { c.jobs.Stop(); c.jobs.Wait() }()
	c.command(t.Context(), "4")
	if c.err == nil || c.eof || len(c.jobs.Snapshot()) != 0 {
		t.Fatal(c.err, c.jobs.Snapshot())
	}
	c.err = nil
	if cmd := c.ask("Команда", false); cmd != "7" {
		t.Fatal(cmd)
	}
}

func TestLineBoundary(t *testing.T) {
	for _, end := range []string{"\r\n", "\n", ""} {
		s := strings.Repeat(" ", maxLine)
		c := console{out: io.Discard, input: newInput(strings.NewReader(s + end))}
		if got := c.ask("Путь", false); got != s || c.err != nil {
			t.Fatal(len(got), c.err)
		}
	}
}
