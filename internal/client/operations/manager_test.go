package operations

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBoundedQueue(t *testing.T) {
	m := New(t.Context())
	entered := make(chan struct{}, 20)
	work := func(ctx context.Context) (string, error) { entered <- struct{}{}; <-ctx.Done(); return "", ctx.Err() }
	for range 3 {
		m.Start("run", work)
	}
	for range 3 {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("workers blocked")
		}
	}
	for range 16 {
		if _, err := m.Start("queued", work); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start("overflow", work); err == nil {
		t.Fatal("unbounded queue")
	}
	if m.Snapshot()[3].State != "pending" || !m.Cancel(4) || m.Cancel(4) || !m.Cancel(1) {
		t.Fatal(m.Snapshot())
	}
	m.Stop()
	m.Wait()
	for _, s := range m.Snapshot() {
		if s.State != "cancelled" {
			t.Fatal(s)
		}
	}
	if _, err := m.Start("closed", work); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestHistoryAndStableCancellation(t *testing.T) {
	m := New(t.Context())
	defer func() { m.Stop(); m.Wait() }()
	block := func(ctx context.Context) (string, error) { <-ctx.Done(); return "", ctx.Err() }
	first, err := m.Start("first", block)
	if err != nil {
		t.Fatal(err)
	}
	complete := func(name, value string, problem error) int {
		t.Helper()
		id, err := m.Start(name, func(context.Context) (string, error) { return value, problem })
		if err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
			for _, s := range m.Snapshot() {
				if s.ID == id && !s.Active() {
					return id
				}
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("job didn't finish")
		return 0
	}
	for i := range historyLimit + 5 {
		if id := complete("file", "done", nil); id != i+2 {
			t.Fatal(id)
		}
	}
	complete(ListName, "old", nil)
	last := complete(ListName, "latest", nil)
	complete(ListName, "", errors.New("offline"))
	active, err := m.Start("last", block)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := m.Snapshot()
	if len(snapshot) != historyLimit+2 || snapshot[0].ID != first || snapshot[1].ID == 2 || active <= len(snapshot) {
		t.Fatal(snapshot)
	}
	found := false
	for _, s := range snapshot {
		if s.Name == ListName && s.State == "completed" {
			if s.ID != last || s.Result != "latest" {
				t.Fatal(s)
			}
			found = true
		}
	}
	if !found || m.Cancel(2) || !m.Cancel(active) || !m.Cancel(first) || m.Cancel(active) {
		t.Fatal(snapshot)
	}
}
