package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type offline struct{}

var errOffline = errors.New("offline")

func (offline) RoundTrip(*http.Request) (*http.Response, error) { return nil, errOffline }

func TestUnavailable(t *testing.T) {
	for _, addr := range []string{"ftp://test", "http://user:pw@server", "localhost", "http://server?q=1"} {
		if _, err := New(addr, nil); err == nil {
			t.Fatal(addr)
		}
	}
	api, err := New("http://localhost/", offline{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.List(t.Context(), "secret"); !errors.Is(err, errOffline) {
		t.Fatal(err)
	}
	if err := api.Delete(context.Background(), "secret", "../auth"); err == nil || errors.Is(err, errOffline) {
		t.Fatal(err)
	}
}

type listResponse struct {
	length int64
	body   io.Reader
}

func (r listResponse) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, ContentLength: r.length, Body: io.NopCloser(r.body)}, nil
}

func TestListResponseLimit(t *testing.T) {
	data := "[]" + strings.Repeat(" ", maxJSON)
	for _, n := range []int64{maxJSON + 1, -1, maxJSON} {
		body := strings.NewReader(data)
		var src io.Reader = body
		if n == maxJSON {
			src = io.LimitReader(body, n)
		}
		api, err := New("http://local", listResponse{n, src})
		if err != nil {
			t.Fatal(err)
		}
		_, err = api.List(t.Context(), "token")
		if n == maxJSON {
			if err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(err, errJSONTooLarge) || body.Len() == 0 {
			t.Fatalf("length %d: %v, unread %d", n, err, body.Len())
		}
	}
}
