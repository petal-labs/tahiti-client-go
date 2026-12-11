package lifecycle

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// Release defaults: the whole release phase is bounded, and each claim is
// tried a few times before its lease expiry becomes the backstop.
const (
	DefaultReleaseTimeout  = 30 * time.Second
	DefaultReleaseAttempts = 3
)

// Claim is one acquire node of a graph: the sandbox it claims.
type Claim struct {
	NodeID    string
	SandboxID string
	node      *AcquireNode
}

// Check validates a graph's lifecycle nodes and returns its claims. Every
// release node must name an acquire node of the same graph, and is bound to
// that node's configured sandbox; a graph that fails runs nothing.
func Check(g graph.Graph) ([]Claim, error) {
	acquires := map[string]*AcquireNode{}
	var claims []Claim
	for _, node := range g.Nodes() {
		if acquire, ok := node.(*AcquireNode); ok {
			acquires[acquire.ID()] = acquire
			claims = append(claims, Claim{NodeID: acquire.ID(), SandboxID: acquire.config.SandboxID, node: acquire})
		}
	}
	for _, node := range g.Nodes() {
		release, ok := node.(*ReleaseNode)
		if !ok {
			continue
		}
		acquire, found := acquires[release.config.Acquire]
		if !found {
			return nil, fmt.Errorf("release node %s names no acquire node of this graph", release.ID())
		}
		sandboxID := acquire.config.SandboxID
		release.sandboxID.Store(&sandboxID)
	}
	return claims, nil
}

// Guard runs a graph and then releases every claim the graph can make, on
// every terminal path: success, error, cancellation, and a panic, which is
// re-raised after the release. Release uses a context that the run's
// cancellation does not reach, bounded by ReleaseTimeout.
//
// Each Run or Resume is one worker generation, recorded in the run's
// Binding (ADR-041). A Resume takes the next generation by compare-and-swap,
// so of two concurrent resumes one wins and the other changes nothing. It
// releases every claim of earlier generations before claiming again, so the
// worker it replaced is left with a released lease that Tahiti refuses as
// stale_lease, and a sandbox never has two writers.
//
// A process that crashes before the Guard returns leaves claims whose
// leases expire; Resume or Sweep for that run ID releases them sooner.
type Guard struct {
	Sandboxes Sandboxes
	// Bindings records each run's generations and claims. Workers that may
	// resume each other's runs share one durable store.
	Bindings        BindingStore
	ReleaseTimeout  time.Duration
	ReleaseAttempts int
}

// Run starts a new run as generation 1. When opts.RunID is empty the Guard
// chooses one, so that the claim keys are known before any node runs. A
// run ID that a Guard already started fails with ErrBindingExists.
func (g Guard) Run(ctx context.Context, rt runtime.Runtime, gr graph.Graph, env *core.Envelope, opts runtime.RunOptions) (*core.Envelope, error) {
	if err := g.usable(); err != nil {
		return nil, err
	}
	if opts.RunID == "" {
		id, err := newRunID()
		if err != nil {
			return nil, err
		}
		opts.RunID = id
	}
	claims, err := Check(gr)
	if err != nil {
		return nil, err
	}
	binding := Binding{Version: BindingVersion, RunID: opts.RunID, Generation: 1, Revision: 1, Claims: []ClaimRecord{}}
	if err := g.Bindings.Create(ctx, binding); err != nil {
		return nil, err
	}
	correlate(&opts)
	fenceRuns(&opts, g.Bindings, opts.RunID, 1)
	s := g.session(opts.RunID, 1)
	return g.guard(ctx, s, claims, opts.EventHandler, func(ctx context.Context) (*core.Envelope, error) {
		return rt.Run(ctx, gr, env, opts)
	})
}

// Resume continues a durable run as its next generation: it releases the
// claims of earlier generations, claims again the sandboxes the run held at
// its checkpoint, resumes, and then releases its own claims. It fails with
// ErrResumeConflict, before any Tahiti call, when another resume won.
func (g Guard) Resume(ctx context.Context, rt runtime.Runtime, gr graph.Graph, runID string, opts runtime.RunOptions) (*core.Envelope, error) {
	if err := g.usable(); err != nil {
		return nil, err
	}
	if runID == "" {
		return nil, errors.New("a sandbox Guard needs a run ID")
	}
	claims, err := Check(gr)
	if err != nil {
		return nil, err
	}
	binding, err := g.advance(ctx, runID, false)
	if err != nil {
		return nil, err
	}
	s := g.session(runID, binding.Generation)
	if err := g.reconcile(ctx, runID, binding.Generation, opts.EventHandler); err != nil {
		return nil, err
	}
	opts.RunID = runID
	correlate(&opts)
	fenceRuns(&opts, g.Bindings, runID, binding.Generation)
	return g.guard(ctx, s, claims, opts.EventHandler, func(ctx context.Context) (*core.Envelope, error) {
		if err := g.reclaim(ctx, s, claims, binding.wanted(), opts.EventHandler); err != nil {
			return nil, err
		}
		return rt.Resume(ctx, gr, runID, opts)
	})
}

// Sweep releases the claims of a run that will not continue, such as one
// abandoned by a crashed worker. It also advances the run's generation, so
// a worker of the abandoned run that is still alive cannot claim again.
func (g Guard) Sweep(ctx context.Context, gr graph.Graph, runID string, events runtime.EventHandler) error {
	if err := g.usable(); err != nil {
		return err
	}
	if _, err := Check(gr); err != nil {
		return err
	}
	binding, err := g.advance(ctx, runID, true)
	if err != nil {
		return err
	}
	return g.reconcile(ctx, runID, binding.Generation, events)
}

func (g Guard) usable() error {
	if g.Sandboxes == nil || g.Bindings == nil {
		return errors.New("a sandbox Guard needs a Tahiti client and a binding store")
	}
	return nil
}

func (g Guard) session(runID string, generation uint64) *session {
	return &session{runID: runID, generation: generation, bindings: g.Bindings, leases: map[string]string{}}
}

// advance takes the run's next generation by one compare-and-swap. A
// conflict means another resume or sweep won, so this one stops having
// changed nothing. A sweep also clears what the run holds.
func (g Guard) advance(ctx context.Context, runID string, sweep bool) (Binding, error) {
	current, err := g.Bindings.Load(ctx, runID)
	if err != nil {
		return Binding{}, err
	}
	next := current.clone()
	next.Generation++
	next.Revision++
	if sweep {
		for index := range next.Claims {
			next.Claims[index].Wanted = false
		}
	}
	if err := g.Bindings.Swap(ctx, current, next); err != nil {
		if errors.Is(err, ErrBindingConflict) {
			return Binding{}, fmt.Errorf("%w: run %s", ErrResumeConflict, runID)
		}
		return Binding{}, err
	}
	return next, nil
}

// reconcile releases every recorded claim of a generation before the given
// one that Tahiti has not confirmed released. Any failure stops the resume
// before it claims; the records stay for the next attempt.
func (g Guard) reconcile(ctx context.Context, runID string, before uint64, events runtime.EventHandler) error {
	binding, err := g.Bindings.Load(ctx, runID)
	if err != nil {
		return err
	}
	var stale []Claim
	var generations []uint64
	for _, record := range binding.Claims {
		if record.Generation < before && !record.Released {
			stale = append(stale, Claim{NodeID: record.NodeID, SandboxID: record.SandboxID})
			generations = append(generations, record.Generation)
		}
	}
	var errs []error
	g.releaseAll(ctx, runID, stale, generations, events, func(_ Claim, _ uint64, err error) {
		if err != nil {
			errs = append(errs, err)
		}
	})
	if len(errs) > 0 {
		return fmt.Errorf("release claims of earlier generations: %w", errors.Join(errs...))
	}
	return nil
}

// reclaim claims again, under this generation's keys, each sandbox the run
// held at its checkpoint, so the resumed nodes act under a live lease.
func (g Guard) reclaim(ctx context.Context, s *session, claims []Claim, wanted map[string]bool, events runtime.EventHandler) error {
	for _, claim := range claims {
		if !wanted[claim.NodeID] {
			continue
		}
		granted, err := acquire(ctx, s, claim.node)
		if err != nil {
			notify(events, failed(EventAcquireFailed, s.runID, claim.NodeID, AcquireType, claim.SandboxID, err).
				WithPayload("source", "guard").WithPayload("generation", s.generation))
			return fmt.Errorf("reclaim sandbox of %s: %w", claim.NodeID, err)
		}
		notify(events, lifecycleEvent(EventAcquired, s.runID, claim.NodeID, AcquireType, status(granted)).
			WithPayload("source", "guard").WithPayload("generation", s.generation))
	}
	return nil
}

func (g Guard) guard(ctx context.Context, s *session, claims []Claim, events runtime.EventHandler, run func(context.Context) (*core.Envelope, error)) (result *core.Envelope, err error) {
	defer func() {
		recovered := recover()
		releaseErr := g.finish(ctx, s, claims, err == nil && recovered == nil, events)
		if recovered != nil {
			panic(recovered)
		}
		err = errors.Join(err, releaseErr)
	}()
	return run(withSession(ctx, s))
}

// finish releases this generation's claims of every acquire node and
// records the releases. A run that completed no longer holds its sandboxes,
// so a later resume claims nothing; a run that failed or paused still
// does.
func (g Guard) finish(ctx context.Context, s *session, claims []Claim, completed bool, events runtime.EventHandler) error {
	generations := make([]uint64, len(claims))
	for index := range generations {
		generations[index] = s.generation
	}
	var errs []error
	g.releaseAll(ctx, s.runID, claims, generations, events, func(claim Claim, _ uint64, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("release sandbox claim of %s: %w", claim.NodeID, err))
		}
		s.drop(claim.SandboxID)
	})
	if completed {
		if _, err := update(context.WithoutCancel(ctx), g.Bindings, s.runID, func(binding *Binding) error {
			if binding.Generation != s.generation {
				return nil
			}
			for index := range binding.Claims {
				binding.Claims[index].Wanted = false
			}
			return nil
		}); err != nil {
			errs = append(errs, fmt.Errorf("record completed run: %w", err))
		}
	}
	return errors.Join(errs...)
}

// releaseAll releases each claim of its generation within the release
// bounds, records each confirmed release in the binding, emits an event,
// and reports every outcome to done.
func (g Guard) releaseAll(ctx context.Context, runID string, claims []Claim, generations []uint64, events runtime.EventHandler, done func(Claim, uint64, error)) {
	timeout := g.ReleaseTimeout
	if timeout <= 0 {
		timeout = DefaultReleaseTimeout
	}
	attempts := g.ReleaseAttempts
	if attempts <= 0 {
		attempts = DefaultReleaseAttempts
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	for index, claim := range claims {
		generation := generations[index]
		released, err := g.releaseOne(releaseCtx, ClaimKey(runID, claim.NodeID, generation), claim.SandboxID, attempts)
		if err == nil {
			_, err = update(releaseCtx, g.Bindings, runID, func(binding *Binding) error {
				for position, record := range binding.Claims {
					if record.NodeID == claim.NodeID && record.Generation == generation {
						binding.Claims[position].Released = true
					}
				}
				return nil
			})
		}
		if err != nil {
			notify(events, failed(EventReleaseFailed, runID, claim.NodeID, AcquireType, claim.SandboxID, err).
				WithPayload("source", "guard").WithPayload("generation", generation))
		} else {
			notify(events, lifecycleEvent(EventReleased, runID, claim.NodeID, AcquireType, released).
				WithPayload("source", "guard").WithPayload("generation", generation))
		}
		done(claim, generation, err)
	}
}

// releaseOne retries only failures that may be transient.
func (g Guard) releaseOne(ctx context.Context, key, sandboxID string, attempts int) (tahiti.SandboxStatus, error) {
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		var status tahiti.SandboxStatus
		status, err = g.Sandboxes.ReleaseSandbox(ctx, key, sandboxID)
		if err == nil && status.State != tahiti.SandboxStopped {
			err = fmt.Errorf("sandbox is %s", status.State)
		}
		if err == nil {
			return status, nil
		}
		if !retryable(err) || attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return status, ctx.Err()
		case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
		}
	}
	return tahiti.SandboxStatus{}, err
}

func retryable(err error) bool {
	var failure *tahiti.Error
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Kind {
	case tahiti.KindTransport, tahiti.KindTimeout:
		return true
	case tahiti.KindServer:
		return failure.Status >= 500
	}
	return false
}

// correlate stamps the run ID on Tahiti events emitted without one, such as
// the computer tool's audit events: PetalFlow tools do not see their run.
// It wraps, rather than replaces, any decorator the caller set.
func correlate(opts *runtime.RunOptions) {
	runID, previous := opts.RunID, opts.EventEmitterDecorator
	opts.EventEmitterDecorator = func(next runtime.EventEmitter) runtime.EventEmitter {
		if previous != nil {
			next = previous(next)
		}
		return func(event runtime.Event) {
			if event.RunID == "" && strings.HasPrefix(string(event.Kind), "tahiti.") {
				event.RunID = runID
			}
			next(event)
		}
	}
}

func notify(events runtime.EventHandler, event runtime.Event) {
	if events != nil {
		events(event)
	}
}

func newRunID() (string, error) {
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", errors.New("cannot generate a run ID")
	}
	return "run-" + hex.EncodeToString(random), nil
}
