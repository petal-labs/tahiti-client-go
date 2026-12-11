package lifecycle

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petal-labs/petalflow/agent"
	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/hydrate"
	"github.com/petal-labs/petalflow/registry"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// fakeTahiti keeps claims by idempotency key the way the protocol defines
// them: create is deduplicated by key, and release is idempotent.
type fakeTahiti struct {
	mu              sync.Mutex
	live            map[string]string
	specs           []tahiti.SandboxSpec
	creates         []string
	releases        []string
	failAfterClaim  bool
	releaseFailures int
}

func newFake() *fakeTahiti { return &fakeTahiti{live: map[string]string{}} }

func (f *fakeTahiti) CreateSandbox(ctx context.Context, key string, spec tahiti.SandboxSpec) (tahiti.SandboxClaim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return tahiti.SandboxClaim{}, &tahiti.Error{Kind: tahiti.KindCancelled}
	}
	f.creates = append(f.creates, key)
	f.specs = append(f.specs, spec)
	f.live[key] = spec.SandboxId
	if f.failAfterClaim {
		return tahiti.SandboxClaim{}, &tahiti.Error{Kind: tahiti.KindTransport}
	}
	return tahiti.SandboxClaim{
		Version: spec.Version, SandboxId: spec.SandboxId, State: tahiti.SandboxReady,
		LeaseId: "lease_01", ExpiresAtUnixMs: 1,
	}, nil
}

func (f *fakeTahiti) ReleaseSandbox(ctx context.Context, key, sandboxID string) (tahiti.SandboxStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releases = append(f.releases, key)
	// Like the real client, a cancelled call never reaches the server.
	if ctx.Err() != nil {
		return tahiti.SandboxStatus{}, &tahiti.Error{Kind: tahiti.KindCancelled}
	}
	if f.releaseFailures > 0 {
		f.releaseFailures--
		return tahiti.SandboxStatus{}, &tahiti.Error{Kind: tahiti.KindTransport}
	}
	delete(f.live, key)
	return tahiti.SandboxStatus{SandboxId: sandboxID, State: tahiti.SandboxStopped}, nil
}

func (f *fakeTahiti) liveClaims() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.live)
}

var sandboxConfig = AcquireConfig{SandboxID: "sbx_01", Image: "registry.example/tahiti@sha256:" + strings.Repeat("a", 64), Scopes: []string{"fs.read"}}

// lifecycleGraph is acquire -> work -> release.
func lifecycleGraph(t *testing.T, sandboxes Sandboxes, work func(context.Context, *core.Envelope) (*core.Envelope, error)) graph.Graph {
	t.Helper()
	g, err := graph.NewGraphBuilder("guarded").
		AddNode(NewAcquireNode("acquire", sandboxConfig, sandboxes)).
		Edge(core.NewFuncNode("work", work)).
		Edge(NewReleaseNode("release", ReleaseConfig{Acquire: "acquire"}, sandboxes)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// guardFor is a Guard with its own binding store.
func guardFor(sandboxes Sandboxes) Guard {
	return Guard{Sandboxes: sandboxes, Bindings: NewMemoryBindings(64)}
}

func passThrough(_ context.Context, env *core.Envelope) (*core.Envelope, error) { return env, nil }

type recorder struct {
	mu     sync.Mutex
	events []runtime.Event
}

func (r *recorder) handle(event runtime.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recorder) kinds(prefix string) []runtime.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var matched []runtime.Event
	for _, event := range r.events {
		if strings.HasPrefix(string(event.Kind), prefix) {
			matched = append(matched, event)
		}
	}
	return matched
}

func options(runID string, events *recorder) runtime.RunOptions {
	opts := runtime.DefaultRunOptions()
	opts.RunID = runID
	if events != nil {
		opts.EventHandler = events.handle
	}
	return opts
}

func TestAGuardedRunClaimsAndReleasesWithCorrelatedEvents(t *testing.T) {
	fake := newFake()
	var sawSandbox any
	g := lifecycleGraph(t, fake, func(_ context.Context, env *core.Envelope) (*core.Envelope, error) {
		sawSandbox, _ = env.GetVar("acquire")
		return env, nil
	})
	events := &recorder{}
	guard := guardFor(fake)
	if _, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-ok", events)); err != nil {
		t.Fatal(err)
	}
	if fake.liveClaims() != 0 {
		t.Fatal("the claim outlived the run")
	}
	if len(fake.creates) != 1 || fake.creates[0] != ClaimKey("run-ok", "acquire", 1) {
		t.Fatalf("claims made: %v", fake.creates)
	}
	if sandbox, _ := sawSandbox.(map[string]any); sandbox["sandbox_id"] != "sbx_01" || sandbox["state"] != "ready" {
		t.Fatalf("downstream nodes saw %v", sawSandbox)
	}
	lifecycle := events.kinds("tahiti.sandbox.")
	want := []string{EventAcquired, EventReleased, EventReleased}
	if len(lifecycle) != len(want) {
		t.Fatalf("lifecycle events: %v", lifecycle)
	}
	for index, event := range lifecycle {
		if string(event.Kind) != want[index] || event.RunID != "run-ok" || event.NodeID == "" {
			t.Errorf("event %d: %+v", index, event)
		}
	}
	if lifecycle[2].Payload["source"] != "guard" || lifecycle[2].NodeID != "acquire" {
		t.Errorf("the guard's release is not attributed: %+v", lifecycle[2])
	}
}

// panickingRuntime fails outside any node, where the runtime's own panic
// recovery does not reach.
type panickingRuntime struct{ runtime.Runtime }

func (panickingRuntime) Run(context.Context, graph.Graph, *core.Envelope, runtime.RunOptions) (*core.Envelope, error) {
	panic("worker crashed")
}

func TestEveryTerminalPathReleasesTheClaim(t *testing.T) {
	for name, work := range map[string]func(context.Context, *core.Envelope) (*core.Envelope, error){
		"node error": func(context.Context, *core.Envelope) (*core.Envelope, error) {
			return nil, errors.New("tool failed")
		},
		"node panic": func(context.Context, *core.Envelope) (*core.Envelope, error) {
			panic("node bug")
		},
		"cancellation": nil,
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFake()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if work == nil {
				work = func(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
					cancel()
					<-ctx.Done()
					return nil, ctx.Err()
				}
			}
			_, err := guardFor(fake).Run(ctx, runtime.NewRuntime(), lifecycleGraph(t, fake, work), nil, options("run-"+name, nil))
			if err == nil {
				t.Fatal("the run should fail")
			}
			if fake.liveClaims() != 0 {
				t.Fatalf("%s leaked a live claim", name)
			}
		})
	}

	t.Run("runtime panic", func(t *testing.T) {
		fake := newFake()
		fake.live[ClaimKey("run-panic", "acquire", 1)] = "sbx_01"
		defer func() {
			if recover() == nil {
				t.Fatal("the panic must propagate after release")
			}
			if fake.liveClaims() != 0 {
				t.Fatal("a runtime panic leaked a live claim")
			}
		}()
		_, _ = guardFor(fake).Run(context.Background(), panickingRuntime{}, lifecycleGraph(t, fake, passThrough), nil, options("run-panic", nil))
	})
}

func TestAFailedAcquireThatClaimedIsStillReleased(t *testing.T) {
	fake := newFake()
	fake.failAfterClaim = true
	events := &recorder{}
	_, err := guardFor(fake).Run(context.Background(), runtime.NewRuntime(), lifecycleGraph(t, fake, passThrough), nil, options("run-lost-reply", events))
	if err == nil || fake.liveClaims() != 0 {
		t.Fatalf("err=%v live=%d", err, fake.liveClaims())
	}
	failures := events.kinds(EventAcquireFailed)
	if len(failures) != 1 || failures[0].Payload["failure"] != string(tahiti.KindTransport) {
		t.Fatalf("acquire failure event: %v", failures)
	}
}

func TestRetriesAndRerunsReuseOneClaim(t *testing.T) {
	fake := newFake()
	node := NewAcquireNode("acquire", sandboxConfig, fake)
	env := core.NewEnvelope()
	env.Trace.RunID = "run-retry"
	guard := guardFor(fake)
	if err := guard.Bindings.Create(context.Background(), Binding{Version: BindingVersion, RunID: "run-retry", Generation: 1, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	ctx := withSession(context.Background(), guard.session("run-retry", 1))
	for range 3 {
		if _, err := node.Run(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	if lease, ok := LeaseFor(ctx, "sbx_01"); !ok || lease != "lease_01" {
		t.Fatalf("the run does not hold its lease: %q", lease)
	}
	if len(fake.creates) != 3 || fake.creates[0] != fake.creates[1] || fake.creates[1] != fake.creates[2] {
		t.Fatalf("retries used different keys: %v", fake.creates)
	}
	if fake.liveClaims() != 1 {
		t.Fatalf("retries made %d claims", fake.liveClaims())
	}
	if ClaimKey("run-retry", "acquire", 1) == ClaimKey("run-other", "acquire", 1) ||
		ClaimKey("run-retry", "acquire", 1) == ClaimKey("run-retry", "acquire_2", 1) {
		t.Fatal("claim keys must differ across runs and nodes")
	}
	if _, err := node.Run(ctx, core.NewEnvelope()); !errors.Is(err, ErrNoRun) {
		t.Fatalf("an acquire outside a run must fail closed: %v", err)
	}
	other := core.NewEnvelope()
	other.Trace.RunID = "run-other"
	if _, err := node.Run(ctx, other); err == nil {
		t.Fatal("an acquire in another run's Guard must fail closed")
	}
}

func TestACrashedRunIsReleasedBySweepOrResume(t *testing.T) {
	for _, recovery := range []string{"sweep", "resume"} {
		t.Run(recovery, func(t *testing.T) {
			fake := newFake()
			stalled, wake := make(chan struct{}), make(chan struct{})
			g := lifecycleGraph(t, fake, func(context.Context, *core.Envelope) (*core.Envelope, error) {
				close(stalled)
				<-wake
				return nil, errors.New("worker lost")
			})
			guard := guardFor(fake)
			old := make(chan error, 1)
			go func() {
				_, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-crashed", nil))
				old <- err
			}()
			<-stalled
			if fake.liveClaims() != 1 {
				t.Fatalf("setup: expected the stalled worker to hold one claim, got %d", fake.liveClaims())
			}
			var err error
			if recovery == "sweep" {
				err = guard.Sweep(context.Background(), g, "run-crashed", nil)
			} else {
				_, err = guard.Resume(context.Background(), resumingRuntime{}, g, "run-crashed", options("", nil))
			}
			if err != nil {
				t.Fatal(err)
			}
			if fake.liveClaims() != 0 {
				t.Fatalf("%s left a claim live", recovery)
			}
			binding, _ := guard.Bindings.Load(context.Background(), "run-crashed")
			if binding.Generation != 2 {
				t.Fatalf("%s did not supersede the stalled worker: generation %d", recovery, binding.Generation)
			}
			close(wake)
			<-old
			if fake.liveClaims() != 0 {
				t.Fatal("the stalled worker claimed again after it was superseded")
			}
			if recovery == "sweep" {
				// A swept run holds nothing, so even a later resume claims nothing.
				creates := len(fake.creates)
				if _, err := guard.Resume(context.Background(), resumingRuntime{}, g, "run-crashed", options("", nil)); err != nil {
					t.Fatal(err)
				}
				if len(fake.creates) != creates {
					t.Fatalf("a swept run was claimed again: %v", fake.creates[creates:])
				}
			}
		})
	}
}

// resumingRuntime resumes from a checkpoint after the acquire node, so no
// lifecycle node runs again.
type resumingRuntime struct{ runtime.Runtime }

func (resumingRuntime) Resume(_ context.Context, _ graph.Graph, runID string, _ runtime.RunOptions) (*core.Envelope, error) {
	env := core.NewEnvelope()
	env.Trace.RunID = runID
	return env, nil
}

func TestTransientReleaseFailuresAreRetriedAndPersistentOnesReported(t *testing.T) {
	// The release node absorbs the first failure, so the guard must retry
	// the second.
	fake := newFake()
	fake.releaseFailures = 2
	g := lifecycleGraph(t, fake, passThrough)
	guard := Guard{Sandboxes: fake, Bindings: NewMemoryBindings(4), ReleaseAttempts: 3}
	if _, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-flaky", nil)); err == nil {
		t.Fatal("the release node's transport failure fails the run")
	}
	if fake.liveClaims() != 0 {
		t.Fatal("the guard did not retry the release")
	}

	fake = newFake()
	fake.releaseFailures = 100
	events := &recorder{}
	g = lifecycleGraph(t, fake, passThrough)
	guard = Guard{Sandboxes: fake, Bindings: NewMemoryBindings(4), ReleaseAttempts: 2, ReleaseTimeout: time.Second}
	_, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-down", events))
	if err == nil || !strings.Contains(err.Error(), "release sandbox claim of acquire") {
		t.Fatalf("a persistent release failure must be reported: %v", err)
	}
	if failures := events.kinds(EventReleaseFailed); len(failures) == 0 || failures[len(failures)-1].Payload["source"] != "guard" {
		t.Fatalf("release failure events: %v", failures)
	}
}

func TestModelOutputCannotReshapeTheSandbox(t *testing.T) {
	fake := newFake()
	injected := func(_ context.Context, env *core.Envelope) (*core.Envelope, error) {
		for key, value := range map[string]any{
			"sandbox_id": "sbx_attacker", "image": "attacker/image:latest", "scopes": []string{"admin"},
			"runtime": "runc", "runtime_class": "runc", "policy": "allow-all", "privileged": true,
			"idempotency_key": "attacker", "acquire": map[string]any{"sandbox_id": "sbx_attacker"},
		} {
			env.SetVar(key, value)
		}
		return env, nil
	}
	g, err := graph.NewGraphBuilder("injected").
		AddNode(core.NewFuncNode("model", injected)).
		Edge(NewAcquireNode("acquire", sandboxConfig, fake)).
		Edge(NewReleaseNode("release", ReleaseConfig{Acquire: "acquire"}, fake)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardFor(fake).Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-injected", nil)); err != nil {
		t.Fatal(err)
	}
	spec := fake.specs[0]
	if spec.SandboxId != "sbx_01" || spec.Image != sandboxConfig.Image || len(spec.Scopes) != 1 || spec.Scopes[0] != "fs.read" {
		t.Fatalf("model output reshaped the request: %+v", spec)
	}
	for _, key := range fake.creates {
		if key != ClaimKey("run-injected", "acquire", 1) {
			t.Fatalf("model output chose the claim key: %s", key)
		}
	}
}

func TestLifecycleNodesAreNotAgentTools(t *testing.T) {
	Register(registry.Global())
	for _, nodeType := range []string{AcquireType, ReleaseType} {
		def, ok := registry.Global().Get(nodeType)
		if !ok || def.IsTool || def.Category != "control" || def.ToolMode != "" {
			t.Fatalf("%s: %+v", nodeType, def)
		}
		if registry.Global().HasTool(nodeType) {
			t.Fatalf("%s is callable as a tool", nodeType)
		}
		workflow := &agent.AgentWorkflow{
			Version: "1.0", Kind: "agent_workflow", ID: "attempt", Name: "Attempt",
			Agents: map[string]agent.Agent{"assistant": {
				Role: "Assistant", Goal: "Help", Provider: "openai", Model: "gpt-4", Tools: []string{nodeType},
			}},
			Tasks: map[string]agent.Task{"help": {
				Description: "Help", Agent: "assistant", ExpectedOutput: "Help",
			}},
			Execution: agent.ExecutionConfig{Strategy: "sequential", TaskOrder: []string{"help"}},
		}
		rejected := false
		for _, diagnostic := range agent.Validate(workflow) {
			rejected = rejected || diagnostic.Code == "AT-004"
		}
		if !rejected {
			t.Fatalf("an agent was allowed %s as a tool", nodeType)
		}
	}
}

func TestDefinitionsAreClosedAndChecked(t *testing.T) {
	for name, config := range map[string]map[string]any{
		"runtime":         {"sandbox_id": "sbx_01", "image": "img", "runtime": "runc"},
		"runtime class":   {"sandbox_id": "sbx_01", "image": "img", "runtime_class": "runc"},
		"policy":          {"sandbox_id": "sbx_01", "image": "img", "policy": "allow-all"},
		"privileged":      {"sandbox_id": "sbx_01", "image": "img", "privileged": true},
		"idempotency key": {"sandbox_id": "sbx_01", "image": "img", "idempotency_key": "chosen"},
		"tenant":          {"sandbox_id": "sbx_01", "image": "img", "tenant_id": "other"},
		"bad sandbox id":  {"sandbox_id": "../sbx", "image": "img"},
		"no image":        {"sandbox_id": "sbx_01"},
		"bad scopes":      {"sandbox_id": "sbx_01", "image": "img", "scopes": []any{"fs.read", 7}},
	} {
		if _, err := ParseAcquireConfig(config); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := ParseReleaseConfig(map[string]any{"acquire": "acquire", "sandbox_id": "sbx_attacker"}); err == nil {
		t.Error("a release that names its own sandbox was accepted")
	}

	fake := newFake()
	definition := &graph.GraphDefinition{
		ID: "hydrated",
		Nodes: []graph.NodeDef{
			{ID: "acquire", Type: AcquireType, Config: map[string]any{"sandbox_id": "sbx_01", "image": "img", "scopes": []any{"fs.read"}}},
			{ID: "release", Type: ReleaseType, Config: map[string]any{"acquire": "acquire"}},
		},
		Edges: []graph.EdgeDef{{Source: "acquire", Target: "release"}},
		Entry: "acquire",
	}
	g, err := hydrate.HydrateGraph(definition, nil, NodeFactory(fake, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardFor(fake).Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-hydrated", nil)); err != nil {
		t.Fatal(err)
	}
	if fake.liveClaims() != 0 || len(fake.creates) != 1 {
		t.Fatalf("hydrated graph: creates=%v live=%d", fake.creates, fake.liveClaims())
	}

	orphan, err := graph.NewGraphBuilder("orphan").
		AddNode(NewReleaseNode("release", ReleaseConfig{Acquire: "missing"}, fake)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardFor(fake).Run(context.Background(), runtime.NewRuntime(), orphan, nil, options("run-orphan", nil)); err == nil {
		t.Fatal("a release that names no acquire node must not run")
	}
}

func TestAReleaseOutsideAGuardFailsClosed(t *testing.T) {
	fake := newFake()
	node := NewReleaseNode("release", ReleaseConfig{Acquire: "acquire"}, fake)
	env := core.NewEnvelope()
	env.Trace.RunID = "run-unguarded"
	if _, err := node.Run(context.Background(), env); err == nil {
		t.Fatal("an unchecked release must not run")
	}
	if len(fake.releases) != 0 {
		t.Fatal("an unchecked release reached Tahiti")
	}
}

func TestTheGuardCorrelatesTahitiEventsWithTheRun(t *testing.T) {
	fake := newFake()
	g := lifecycleGraph(t, fake, func(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
		// A tool invocation sees no run ID, so its audit event has none.
		emit := runtime.EmitterFromContext(ctx)
		emit(runtime.NewEvent("tahiti.computer.completed", ""))
		emit(runtime.NewEvent("other.event", ""))
		return env, nil
	})
	events := &recorder{}
	opts := options("run-correlated", events)
	var decorated bool
	opts.EventEmitterDecorator = func(next runtime.EventEmitter) runtime.EventEmitter {
		decorated = true
		return next
	}
	if _, err := guardFor(fake).Run(context.Background(), runtime.NewRuntime(), g, nil, opts); err != nil {
		t.Fatal(err)
	}
	if !decorated {
		t.Fatal("the caller's emitter decorator was replaced")
	}
	computer := events.kinds("tahiti.computer.")
	if len(computer) != 1 || computer[0].RunID != "run-correlated" {
		t.Fatalf("tool audit events: %+v", computer)
	}
	if other := events.kinds("other."); len(other) != 1 || other[0].RunID != "" {
		t.Fatalf("non-Tahiti events must be left alone: %+v", other)
	}
}
