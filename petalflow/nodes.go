package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// AcquireNode claims a sandbox for the run. The claim's idempotency key is
// ClaimKey(run ID, node ID, generation), so a retry of this node within a
// worker generation returns the same claim rather than a second one, and a
// resumed generation never reuses the lease of the one it replaced.
type AcquireNode struct {
	core.BaseNode
	config    AcquireConfig
	sandboxes Sandboxes
}

// NewAcquireNode creates an acquire node.
func NewAcquireNode(id string, config AcquireConfig, sandboxes Sandboxes) *AcquireNode {
	config.Scopes = append([]string{}, config.Scopes...)
	return &AcquireNode{BaseNode: core.NewBaseNode(id, AcquireType), config: config, sandboxes: sandboxes}
}

// Config returns the node's configuration.
func (n *AcquireNode) Config() AcquireConfig {
	config := n.config
	config.Scopes = append([]string{}, config.Scopes...)
	return config
}

// Replayable is false: acquiring has an external side effect.
func (n *AcquireNode) Replayable() bool { return false }

// Run claims the configured sandbox and records its ID and state under the
// node ID. Envelope variables are never read: the request comes from the
// graph definition alone. The lease is held in the run's session for the
// computer tool, never in the envelope: checkpoint state is not
// authorization.
func (n *AcquireNode) Run(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
	s, err := guarded(ctx, env)
	if err != nil {
		return nil, err
	}
	claim, err := acquire(ctx, s, n)
	if err != nil {
		emit(ctx, failed(EventAcquireFailed, s.runID, n.ID(), n.Kind(), n.config.SandboxID, err).
			WithPayload("generation", s.generation))
		return nil, fmt.Errorf("tahiti sandbox acquire %s: %w", n.ID(), err)
	}
	env.SetVar(n.ID(), map[string]any{"sandbox_id": claim.SandboxId, "state": string(claim.State)})
	emit(ctx, lifecycleEvent(EventAcquired, s.runID, n.ID(), n.Kind(), status(claim)).
		WithPayload("generation", s.generation))
	return env, nil
}

// acquire records the claim in the binding before making it, so a crash in
// between leaves a record that Resume and Sweep release, then claims under
// this generation's key and holds the lease. A later generation that took
// the run over refuses the claim before it reaches Tahiti.
func acquire(ctx context.Context, s *session, n *AcquireNode) (tahiti.SandboxClaim, error) {
	_, err := update(ctx, s.bindings, s.runID, func(binding *Binding) error {
		if err := s.current(binding); err != nil {
			return err
		}
		index := binding.record(n.ID(), n.config.SandboxID, s.generation)
		binding.Claims[index].Wanted, binding.Claims[index].Released = true, false
		return nil
	})
	if err != nil {
		return tahiti.SandboxClaim{}, err
	}
	spec := tahiti.SandboxSpec{
		Version:   tahiti.ProtocolVersion{Major: tahiti.ProtocolMajor, Minor: tahiti.ProtocolMinor},
		SandboxId: n.config.SandboxID,
		Image:     n.config.Image,
		Scopes:    append([]string{}, n.config.Scopes...),
	}
	claim, err := n.sandboxes.CreateSandbox(ctx, ClaimKey(s.runID, n.ID(), s.generation), spec)
	if err == nil && claim.SandboxId != n.config.SandboxID {
		err = errors.New("tahiti returned a different sandbox")
	}
	if err == nil && claim.State != tahiti.SandboxPending && claim.State != tahiti.SandboxReady {
		err = fmt.Errorf("sandbox is %s", claim.State)
	}
	if err != nil {
		return tahiti.SandboxClaim{}, err
	}
	s.hold(claim.SandboxId, claim.LeaseId)
	return claim, nil
}

// guarded returns the Guard's session for this run, failing closed outside
// one.
func guarded(ctx context.Context, env *core.Envelope) (*session, error) {
	s, ok := sessionFrom(ctx)
	if !ok {
		return nil, ErrNoGuard
	}
	if env.Trace.RunID == "" {
		return nil, ErrNoRun
	}
	if env.Trace.RunID != s.runID {
		return nil, errors.New("tahiti sandbox lifecycle node runs in another run's Guard")
	}
	return s, nil
}

// ReleaseNode releases the claim of the named acquire node in the same run.
// Release is idempotent, and the Guard releases every claim again after the
// run, so this node only makes the release happen at a chosen point.
type ReleaseNode struct {
	core.BaseNode
	config    ReleaseConfig
	sandboxes Sandboxes
	// sandboxID is the acquire node's configured sandbox, bound by Check.
	sandboxID atomic.Pointer[string]
}

// NewReleaseNode creates a release node.
func NewReleaseNode(id string, config ReleaseConfig, sandboxes Sandboxes) *ReleaseNode {
	return &ReleaseNode{BaseNode: core.NewBaseNode(id, ReleaseType), config: config, sandboxes: sandboxes}
}

// Config returns the node's configuration.
func (n *ReleaseNode) Config() ReleaseConfig { return n.config }

// Replayable is false: releasing has an external side effect.
func (n *ReleaseNode) Replayable() bool { return false }

// Run releases the acquire node's claim. The sandbox ID comes from the
// acquire node's configuration, bound when the graph is checked, never from
// the envelope.
func (n *ReleaseNode) Run(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
	bound := n.sandboxID.Load()
	if bound == nil {
		return nil, fmt.Errorf("tahiti sandbox release %s: the graph was not checked by a Guard", n.ID())
	}
	s, err := guarded(ctx, env)
	if err != nil {
		return nil, err
	}
	sandboxID := *bound
	s.drop(sandboxID)
	status, err := n.sandboxes.ReleaseSandbox(ctx, ClaimKey(s.runID, n.config.Acquire, s.generation), sandboxID)
	if err == nil && status.State != tahiti.SandboxStopped {
		err = fmt.Errorf("sandbox is %s", status.State)
	}
	if err == nil {
		// The run no longer holds the sandbox, so a resume must not claim
		// it again.
		_, err = update(ctx, s.bindings, s.runID, func(binding *Binding) error {
			index := binding.record(n.config.Acquire, sandboxID, s.generation)
			binding.Claims[index].Wanted, binding.Claims[index].Released = false, true
			return nil
		})
	}
	if err != nil {
		emit(ctx, failed(EventReleaseFailed, s.runID, n.ID(), n.Kind(), sandboxID, err).
			WithPayload("generation", s.generation))
		return nil, fmt.Errorf("tahiti sandbox release %s: %w", n.ID(), err)
	}
	env.SetVar(n.config.Acquire, map[string]any{"sandbox_id": status.SandboxId, "state": string(status.State)})
	emit(ctx, lifecycleEvent(EventReleased, s.runID, n.ID(), n.Kind(), status).
		WithPayload("generation", s.generation))
	return env, nil
}

func emit(ctx context.Context, event runtime.Event) {
	runtime.EmitterFromContext(ctx)(event)
}

func lifecycleEvent(kind, runID, nodeID string, nodeKind core.NodeKind, status tahiti.SandboxStatus) runtime.Event {
	return runtime.NewEvent(runtime.EventKind(kind), runID).
		WithNode(nodeID, nodeKind).
		WithPayload("sandbox_id", status.SandboxId).
		WithPayload("state", string(status.State))
}

// failed describes a failure by its stable kind only, never by error text.
func failed(kind, runID, nodeID string, nodeKind core.NodeKind, sandboxID string, err error) runtime.Event {
	return runtime.NewEvent(runtime.EventKind(kind), runID).
		WithNode(nodeID, nodeKind).
		WithPayload("sandbox_id", sandboxID).
		WithPayload("failure", failureKind(err))
}

// status is a claim's sandbox status, for events.
func status(claim tahiti.SandboxClaim) tahiti.SandboxStatus {
	return tahiti.SandboxStatus{Version: claim.Version, SandboxId: claim.SandboxId, State: claim.State}
}

func failureKind(err error) string {
	var failure *tahiti.Error
	switch {
	case errors.Is(err, ErrSuperseded):
		return "superseded"
	case errors.As(err, &failure) && failure.Kind == tahiti.KindServer:
		return string(failure.Kind) + ":" + string(failure.Code)
	case errors.As(err, &failure):
		return string(failure.Kind)
	case errors.Is(err, context.Canceled):
		return string(tahiti.KindCancelled)
	case errors.Is(err, context.DeadlineExceeded):
		return string(tahiti.KindTimeout)
	}
	return "unexpected_state"
}
