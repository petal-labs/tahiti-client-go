package lifecycle

import (
	"context"
	"errors"
	"sync"
)

// ErrNoGuard is returned when a lifecycle node runs outside a Guard, which
// would leave its claim without a generation, a binding, or a release.
var ErrNoGuard = errors.New("tahiti sandbox lifecycle requires a run under a Guard")

// maxSwapAttempts bounds compare-and-swap retries against concurrent
// updates of one binding by the same worker's nodes.
const maxSwapAttempts = 16

// session is one worker generation of one run. The Guard puts it in the run
// context; lifecycle nodes and the computer tool read it from there, never
// from the envelope.
type session struct {
	runID      string
	generation uint64
	bindings   BindingStore

	mu     sync.Mutex
	leases map[string]string
}

type sessionKey struct{}

func withSession(ctx context.Context, s *session) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

func sessionFrom(ctx context.Context) (*session, bool) {
	s, ok := ctx.Value(sessionKey{}).(*session)
	return s, ok
}

// LeaseFor returns the lease this run holds on sandboxID: the lease that
// data-plane calls must name in protocol 1.6. It is false outside a Guard
// or before the sandbox is acquired, and after it is released.
func LeaseFor(ctx context.Context, sandboxID string) (string, bool) {
	s, ok := sessionFrom(ctx)
	if !ok {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, held := s.leases[sandboxID]
	return lease, held
}

func (s *session) hold(sandboxID, lease string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leases[sandboxID] = lease
}

func (s *session) drop(sandboxID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.leases, sandboxID)
}

// update applies mutate to the run's binding by compare-and-swap, retrying
// when another update of the same binding won. mutate sees a copy and may
// refuse with an error, which is returned unchanged.
func update(ctx context.Context, bindings BindingStore, runID string, mutate func(*Binding) error) (Binding, error) {
	for range maxSwapAttempts {
		current, err := bindings.Load(ctx, runID)
		if err != nil {
			return Binding{}, err
		}
		next := current.clone()
		if err := mutate(&next); err != nil {
			return Binding{}, err
		}
		next.Revision = current.Revision + 1
		switch err := bindings.Swap(ctx, current, next); {
		case err == nil:
			return next, nil
		case !errors.Is(err, ErrBindingConflict):
			return Binding{}, err
		}
	}
	return Binding{}, ErrBindingConflict
}

// current refuses when a later generation took the run over.
func (s *session) current(binding *Binding) error {
	if binding.Generation != s.generation {
		return ErrSuperseded
	}
	return nil
}
