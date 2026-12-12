// Package operations runs a bounded queue owned by one CLI session.
package operations

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
)

const (
	historyLimit = 50
	ListName     = "Список"
)

type Work func(context.Context) (string, error)
type Status struct {
	ID                  int
	Name, State, Result string
}

func (s Status) Active() bool { return s.State == "pending" || s.State == "running" }

type job struct {
	status Status
	ctx    context.Context
	cancel context.CancelFunc
	run    Work
}

type Manager struct {
	mu      sync.Mutex
	nextID  int
	active  map[int]*job
	history []Status // completion order
	queue   chan *job
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup
}

func New(parent context.Context) *Manager {
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{ctx: ctx, cancel: cancel, queue: make(chan *job, 16), active: make(map[int]*job)}
	for range 3 {
		m.workers.Go(m.worker)
	}
	return m
}

func (m *Manager) Start(name string, run Work) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ctx.Err(); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithCancel(m.ctx)
	id := m.nextID + 1
	j := &job{Status{id, name, "pending", ""}, ctx, cancel, run}
	select {
	case m.queue <- j:
		m.nextID = id
		m.active[id] = j
		return id, nil
	default:
		cancel()
		return 0, errors.New("очередь заполнена")
	}
}

func (m *Manager) worker() {
	for j := range m.queue {
		m.mu.Lock()
		if j.status.State == "cancelled" { // Cancel already recorded this queued job.
			m.mu.Unlock()
			continue
		}
		if err := j.ctx.Err(); err != nil {
			m.finish(j, "", err)
			m.mu.Unlock()
			continue
		}
		j.status.State = "running"
		m.mu.Unlock()

		result, err := j.run(j.ctx)
		m.mu.Lock()
		m.finish(j, result, err)
		m.mu.Unlock()
	}
}

// finish is called with mu held. Only completed statuses survive the job.
func (m *Manager) finish(j *job, result string, err error) {
	delete(m.active, j.status.ID)
	j.run = nil
	switch {
	case err == nil: // A completed side effect wins a late cancellation.
		j.status.State, j.status.Result = "completed", result
		if j.status.Name == ListName {
			m.history = slices.DeleteFunc(m.history, func(s Status) bool { return s.Name == ListName && s.State == "completed" })
		}
	case j.ctx.Err() != nil || errors.Is(err, context.Canceled):
		j.status.State = "cancelled"
	default:
		j.status.State, j.status.Result = "failed", err.Error()
	}
	j.cancel()
	if len(m.history) == historyLimit {
		m.history = slices.Delete(m.history, 0, 1)
	}
	m.history = append(m.history, j.status)
}

func (m *Manager) Cancel(id int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	j := m.active[id]
	if j == nil || j.ctx.Err() != nil {
		return false
	}
	j.cancel()
	if j.status.State == "pending" {
		m.finish(j, "", context.Canceled)
	}
	return true
}

func (m *Manager) Snapshot() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := slices.Clone(m.history)
	for _, j := range m.active {
		out = append(out, j.status)
	}
	slices.SortFunc(out, func(a, b Status) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// Stop closes admission and cancels all work. The CLI calls it once per session.
func (m *Manager) Stop() {
	m.mu.Lock()
	m.cancel()
	close(m.queue)
	m.mu.Unlock()
}

func (m *Manager) Wait() { m.workers.Wait() }
