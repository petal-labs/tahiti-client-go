package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// fencedTahiti enforces protocol 1.6's lease rules: a claim key replays its
// own lease, a sandbox has at most one live lease, and the data plane
// refuses any lease that is released, expired, or not the sandbox's
// current one. Workspace files belong to the sandbox, not the lease, so
// they survive release and reacquire.
type fencedTahiti struct {
	mu         sync.Mutex
	now        time.Time
	ttl        time.Duration
	claims     map[string]*fencedClaim
	current    map[string]string
	workspace  map[string]map[string]string
	creates    []string
	releases   []string
	accepted   []string
	refused    int
	releaseErr int
	leases     int
}

type fencedClaim struct {
	lease, sandbox string
	expires        time.Time
	released       bool
}

func newFenced() *fencedTahiti {
	return &fencedTahiti{
		now: time.UnixMilli(1_800_000_000_000), ttl: time.Minute,
		claims: map[string]*fencedClaim{}, current: map[string]string{}, workspace: map[string]map[string]string{},
	}
}

func (f *fencedTahiti) live(claim *fencedClaim) bool {
	return claim != nil && !claim.released && f.now.Before(claim.expires)
}

func (f *fencedTahiti) byLease(lease string) *fencedClaim {
	for _, claim := range f.claims {
		if claim.lease == lease {
			return claim
		}
	}
	return nil
}

func (f *fencedTahiti) CreateSandbox(ctx context.Context, key string, spec tahiti.SandboxSpec) (tahiti.SandboxClaim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return tahiti.SandboxClaim{}, &tahiti.Error{Kind: tahiti.KindCancelled}
	}
	f.creates = append(f.creates, key)
	claim, replay := f.claims[key]
	if !replay {
		if f.live(f.byLease(f.current[spec.SandboxId])) {
			return tahiti.SandboxClaim{}, &tahiti.Error{Kind: tahiti.KindServer, Status: 409, Code: tahiti.ErrorCode("lease_conflict")}
		}
		f.leases++
		claim = &fencedClaim{lease: fmt.Sprintf("lease_%02d", f.leases), sandbox: spec.SandboxId, expires: f.now.Add(f.ttl)}
		f.claims[key] = claim
		f.current[spec.SandboxId] = claim.lease
	}
	return tahiti.SandboxClaim{
		Version: spec.Version, SandboxId: claim.sandbox, State: tahiti.SandboxReady,
		LeaseId: claim.lease, ExpiresAtUnixMs: uint64(claim.expires.UnixMilli()),
	}, nil
}

func (f *fencedTahiti) ReleaseSandbox(ctx context.Context, key, sandboxID string) (tahiti.SandboxStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx.Err() != nil {
		return tahiti.SandboxStatus{}, &tahiti.Error{Kind: tahiti.KindCancelled}
	}
	f.releases = append(f.releases, key)
	if f.releaseErr > 0 {
		f.releaseErr--
		return tahiti.SandboxStatus{}, &tahiti.Error{Kind: tahiti.KindTransport}
	}
	if claim := f.claims[key]; claim != nil {
		claim.released = true
	}
	return tahiti.SandboxStatus{SandboxId: sandboxID, State: tahiti.SandboxStopped}, nil
}

// write is the data plane: it acts only under the sandbox's live lease.
func (f *fencedTahiti) write(lease, sandboxID, path, content string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	claim := f.byLease(lease)
	if !f.live(claim) || claim.sandbox != sandboxID || f.current[sandboxID] != lease {
		f.refused++
		return &tahiti.Error{Kind: tahiti.KindServer, Status: 409, Code: tahiti.ErrorCode("stale_lease")}
	}
	if f.workspace[sandboxID] == nil {
		f.workspace[sandboxID] = map[string]string{}
	}
	f.workspace[sandboxID][path] = content
	f.accepted = append(f.accepted, lease)
	return nil
}

func (f *fencedTahiti) advance(by time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = f.now.Add(by)
}

func (f *fencedTahiti) liveLeases() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, claim := range f.claims {
		if f.live(claim) {
			count++
		}
	}
	return count
}

func (f *fencedTahiti) file(sandboxID, path string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.workspace[sandboxID][path]
}

// writer is a graph node that writes through the run's lease, the way the
// computer tool does.
func writer(f *fencedTahiti, path, content string) func(context.Context, *core.Envelope) (*core.Envelope, error) {
	return func(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
		lease, ok := LeaseFor(ctx, sandboxConfig.SandboxID)
		if !ok {
			return nil, errors.New("no lease in the run")
		}
		return env, f.write(lease, sandboxConfig.SandboxID, path, content)
	}
}

// stall is a node that, the first time it runs, records its lease and
// blocks until released: a worker that hangs or crashes mid-run. When
// resumed it runs again as a normal writer.
type stall struct {
	once     sync.Once
	reached  chan struct{}
	release  chan struct{}
	oldLease string
}

func newStall() *stall { return &stall{reached: make(chan struct{}), release: make(chan struct{})} }

func (s *stall) node(f *fencedTahiti) func(context.Context, *core.Envelope) (*core.Envelope, error) {
	return func(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
		first := false
		s.once.Do(func() { first = true })
		if !first {
			return writer(f, "after.txt", "resumed")(ctx, env)
		}
		s.oldLease, _ = LeaseFor(ctx, sandboxConfig.SandboxID)
		close(s.reached)
		<-s.release
		// The old worker wakes up and tries to keep writing.
		return env, f.write(s.oldLease, sandboxConfig.SandboxID, "after.txt", "stale")
	}
}

// durableGraph is acquire -> before (writes) -> stall -> release.
func durableGraph(t *testing.T, f *fencedTahiti, middle func(context.Context, *core.Envelope) (*core.Envelope, error)) graph.Graph {
	t.Helper()
	g, err := graph.NewGraphBuilder("durable").
		AddNode(NewAcquireNode("acquire", sandboxConfig, f)).
		Edge(core.NewFuncNode("before", writer(f, "before.txt", "kept"))).
		Edge(core.NewFuncNode("middle", middle)).
		Edge(NewReleaseNode("release", ReleaseConfig{Acquire: "acquire"}, f)).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func durable(runID string, store runtime.RunStore) runtime.RunOptions {
	opts := options(runID, nil)
	opts.RunStore = store
	return opts
}

// crash starts a guarded run whose worker stalls in the middle node, and
// returns once the old worker holds its lease mid-run.
func crash(t *testing.T, guard Guard, g graph.Graph, s *stall, runID string, store runtime.RunStore) chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, durable(runID, store))
		done <- err
	}()
	select {
	case <-s.reached:
	case err := <-done:
		t.Fatalf("the run ended before it stalled: %v", err)
	}
	return done
}

func TestAResumedRunGetsANewLeaseAndTheOldWorkerIsFencedOut(t *testing.T) {
	fake, bindings, store, s := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore(), newStall()
	g := durableGraph(t, fake, s.node(fake))
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	old := crash(t, guard, g, s, "run-crash", store)

	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-crash", durable("", store)); err != nil {
		t.Fatal(err)
	}
	close(s.release)
	// The old worker's write is refused by Tahiti as stale, and its attempt to
	// record that failure is refused by the fenced run store.
	var refusal *tahiti.Error
	if err := <-old; !errors.Is(err, ErrSuperseded) && (!errors.As(err, &refusal) || refusal.Code != "stale_lease") {
		t.Fatalf("the old worker must be fenced out: %v", err)
	}
	if fake.refused != 1 {
		t.Fatalf("Tahiti must refuse the old worker's write: %d refusals", fake.refused)
	}

	if fake.file("sbx_01", "before.txt") != "kept" || fake.file("sbx_01", "after.txt") != "resumed" {
		t.Fatalf("workspace: %v", fake.workspace)
	}
	if len(fake.accepted) != 2 || fake.accepted[0] == fake.accepted[1] || fake.accepted[0] != s.oldLease {
		t.Fatalf("the resumed run must act under a new lease: %v", fake.accepted)
	}
	if want := []string{ClaimKey("run-crash", "acquire", 1), ClaimKey("run-crash", "acquire", 2)}; fake.creates[0] != want[0] || fake.creates[len(fake.creates)-1] != want[1] {
		t.Fatalf("claim keys per generation: %v", fake.creates)
	}
	if fake.liveLeases() != 0 {
		t.Fatal("a lease outlived the resumed run")
	}
	binding, err := bindings.Load(context.Background(), "run-crash")
	if err != nil || binding.Generation != 2 || binding.Version != BindingVersion {
		t.Fatalf("binding: %+v %v", binding, err)
	}
}

func TestAnExpiredLeaseCannotActAfterAWorkerCrash(t *testing.T) {
	fake, bindings, store, s := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore(), newStall()
	g := durableGraph(t, fake, s.node(fake))
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	old := crash(t, guard, g, s, "run-expired", store)

	// The worker is gone long enough for its lease to expire.
	fake.advance(2 * fake.ttl)
	if err := fake.write(s.oldLease, "sbx_01", "late.txt", "late"); err == nil {
		t.Fatal("an expired lease acted")
	}
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-expired", durable("", store)); err != nil {
		t.Fatal(err)
	}
	close(s.release)
	<-old
	if fake.file("sbx_01", "late.txt") != "" || fake.file("sbx_01", "after.txt") != "resumed" {
		t.Fatalf("workspace: %v", fake.workspace)
	}
	if fake.refused != 2 {
		t.Fatalf("expected both stale writes refused, got %d", fake.refused)
	}
}

// barrier holds the first n Loads until all n have loaded, so concurrent
// resumes read the same revision before either swaps.
type barrier struct {
	BindingStore
	mu      sync.Mutex
	pending int
	open    chan struct{}
}

func newBarrier(store BindingStore, n int) *barrier {
	return &barrier{BindingStore: store, pending: n, open: make(chan struct{})}
}

func (b *barrier) Load(ctx context.Context, runID string) (Binding, error) {
	binding, err := b.BindingStore.Load(ctx, runID)
	b.mu.Lock()
	held := b.pending > 0
	if held {
		b.pending--
		if b.pending == 0 {
			close(b.open)
		}
	}
	b.mu.Unlock()
	if held {
		<-b.open
	}
	return binding, err
}

func TestConcurrentResumesProduceOneWriter(t *testing.T) {
	concurrentResumesProduceOneWriter(t, NewMemoryBindings(16))
}

// concurrentResumesProduceOneWriter holds for every BindingStore.
func concurrentResumesProduceOneWriter(t *testing.T, bindings BindingStore) {
	t.Helper()
	fake, store, s := newFenced(), runtime.NewMemoryRunStore(), newStall()
	g := durableGraph(t, fake, s.node(fake))
	old := crash(t, Guard{Sandboxes: fake, Bindings: bindings}, g, s, "run-race", store)
	creates := len(fake.creates)

	racing := newBarrier(bindings, 2)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := Guard{Sandboxes: fake, Bindings: racing}.Resume(context.Background(), runtime.NewRuntime(), g, "run-race", durable("", store))
			results <- err
		}()
	}
	var conflicts, successes int
	for range 2 {
		switch err := <-results; {
		case err == nil:
			successes++
		case errors.Is(err, ErrResumeConflict):
			conflicts++
		default:
			t.Fatalf("unexpected resume failure: %v", err)
		}
	}
	close(s.release)
	<-old
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d", successes, conflicts)
	}
	if got := len(fake.creates) - creates; got != 1 {
		t.Fatalf("the losing resume reached Tahiti: %d new claims", got)
	}
	writers := map[string]bool{}
	for _, lease := range fake.accepted[1:] {
		writers[lease] = true
	}
	if len(writers) != 1 || writers[s.oldLease] {
		t.Fatalf("writes after the crash came from %v", writers)
	}
}

func TestRepeatedResumeIsIdempotent(t *testing.T) {
	fake, bindings, store := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore()
	g := durableGraph(t, fake, writer(fake, "after.txt", "done"))
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	if _, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, durable("run-done", store)); err != nil {
		t.Fatal(err)
	}
	creates := len(fake.creates)
	for range 2 {
		if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-done", durable("", store)); !errors.Is(err, runtime.ErrRunAlreadySettled) {
			t.Fatalf("a settled run resumed: %v", err)
		}
	}
	if len(fake.creates) != creates || fake.liveLeases() != 0 {
		t.Fatalf("resuming a settled run claimed again: creates=%v live=%d", fake.creates[creates:], fake.liveLeases())
	}
	if _, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, durable("run-done", store)); !errors.Is(err, ErrBindingExists) {
		t.Fatalf("a second Run of one run ID must use Resume: %v", err)
	}
}

func TestResumeReconcilesClaimsItCouldNotRelease(t *testing.T) {
	fake, bindings, store, s := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore(), newStall()
	g := durableGraph(t, fake, s.node(fake))
	guard := Guard{Sandboxes: fake, Bindings: bindings, ReleaseAttempts: 1}
	old := crash(t, guard, g, s, "run-reconcile", store)

	fake.releaseErr = 1
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-reconcile", durable("", store)); err == nil {
		t.Fatal("a resume that cannot release the old claim must not proceed")
	}
	if len(fake.creates) != 1 {
		t.Fatalf("the failed resume claimed a new lease: %v", fake.creates)
	}
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-reconcile", durable("", store)); err != nil {
		t.Fatal(err)
	}
	close(s.release)
	<-old
	binding, _ := bindings.Load(context.Background(), "run-reconcile")
	for _, claim := range binding.Claims {
		if !claim.Released {
			t.Fatalf("an unreleased claim survived reconciliation: %+v", claim)
		}
	}
	if fake.liveLeases() != 0 || binding.Generation != 3 {
		t.Fatalf("live=%d generation=%d", fake.liveLeases(), binding.Generation)
	}
}

func TestBindingsAreVersionedClosedAndBounded(t *testing.T) {
	good := Binding{Version: BindingVersion, RunID: "run-a", Generation: 2, Revision: 3,
		Claims: []ClaimRecord{{NodeID: "acquire", SandboxID: "sbx_01", Generation: 2, Wanted: true}}}
	encoded, err := EncodeBinding(good)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeBinding(encoded)
	if err != nil || decoded.Generation != 2 || len(decoded.Claims) != 1 || !decoded.Claims[0].Wanted {
		t.Fatalf("round trip: %+v %v", decoded, err)
	}
	// A later schema may add fields; it must still be reported as another
	// version, not as a malformed binding of this one.
	future := strings.Replace(string(encoded), `"version":1`, `"version":2,"fencing_token":"x"`, 1)
	if _, err := DecodeBinding([]byte(future)); !errors.Is(err, ErrBindingVersion) {
		t.Fatalf("a binding from another schema version must fail closed: %v", err)
	}
	for name, raw := range map[string]string{
		"unknown field":    strings.Replace(string(encoded), `"run_id"`, `"lease_id":"lease_01","run_id"`, 1),
		"trailing data":    string(encoded) + "{}",
		"claim from later": strings.Replace(string(encoded), `"generation":2,"wanted"`, `"generation":9,"wanted"`, 1),
		"bad sandbox":      strings.Replace(string(encoded), `"sbx_01"`, `"../sbx"`, 1),
		"no run":           strings.Replace(string(encoded), `"run-a"`, `""`, 1),
	} {
		if _, err := DecodeBinding([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	store := NewMemoryBindings(1)
	ctx := context.Background()
	if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-a", Generation: 1, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-b", Generation: 1, Revision: 1}); err == nil {
		t.Fatal("a full binding store must refuse new runs")
	}
	current, _ := store.Load(ctx, "run-a")
	next := current
	next.Generation, next.Revision = 2, current.Revision+1
	if err := store.Swap(ctx, current, next); err != nil {
		t.Fatal(err)
	}
	if err := store.Swap(ctx, current, next); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("a swap from a stale revision must conflict: %v", err)
	}
	if _, err := store.Load(ctx, "run-missing"); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("missing binding: %v", err)
	}
}

func TestLifecycleNodesNeedAGuardedRun(t *testing.T) {
	fake := newFenced()
	env := core.NewEnvelope()
	env.Trace.RunID = "run-unguarded"
	if _, err := NewAcquireNode("acquire", sandboxConfig, fake).Run(context.Background(), env); !errors.Is(err, ErrNoGuard) {
		t.Fatalf("an acquire outside a Guard must fail closed: %v", err)
	}
	if _, ok := LeaseFor(context.Background(), "sbx_01"); ok {
		t.Fatal("a context outside a run holds no lease")
	}
	if len(fake.creates) != 0 {
		t.Fatal("an unguarded acquire reached Tahiti")
	}
	if ClaimKey("run-a", "acquire", 1) == ClaimKey("run-a", "acquire", 2) {
		t.Fatal("each generation must claim under its own key")
	}
}

// A worker that stalled before its acquire node and wakes after a resume
// took the run over must not claim: its generation is superseded, so the
// claim is refused before it reaches Tahiti.
func TestASupersededWorkerCannotClaim(t *testing.T) {
	fake, bindings, store := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore()
	var once sync.Once
	stalled, wake := make(chan struct{}), make(chan struct{})
	gate := func(_ context.Context, env *core.Envelope) (*core.Envelope, error) {
		first := false
		once.Do(func() { first = true })
		if first {
			close(stalled)
			<-wake
		}
		return env, nil
	}
	g, err := graph.NewGraphBuilder("late-claim").
		AddNode(core.NewFuncNode("gate", gate)).
		Edge(NewAcquireNode("acquire", sandboxConfig, fake)).
		Edge(core.NewFuncNode("work", writer(fake, "work.txt", "done"))).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	old := make(chan error, 1)
	go func() {
		_, err := guard.Run(context.Background(), runtime.NewRuntime(), g, nil, durable("run-late", store))
		old <- err
	}()
	<-stalled
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-late", durable("", store)); err != nil {
		t.Fatal(err)
	}
	creates := len(fake.creates)
	close(wake)
	if err := <-old; !errors.Is(err, ErrSuperseded) {
		t.Fatalf("the superseded worker must not claim: %v", err)
	}
	if len(fake.creates) != creates {
		t.Fatalf("the superseded worker reached Tahiti: %v", fake.creates[creates:])
	}
	if fake.file("sbx_01", "work.txt") != "done" || fake.liveLeases() != 0 {
		t.Fatalf("workspace=%v live=%d", fake.workspace, fake.liveLeases())
	}

	// The fenced run store stops this worker before its acquire node runs, so
	// check the acquire node's own fence directly: it is the second layer.
	stale := guard.session("run-late", 1)
	node := NewAcquireNode("acquire", sandboxConfig, fake)
	if _, err := acquire(withSession(context.Background(), stale), stale, node); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("a superseded generation's acquire must be refused: %v", err)
	}
	if len(fake.creates) != creates {
		t.Fatalf("a superseded acquire reached Tahiti: %v", fake.creates[creates:])
	}
}

// What a run holds decides what a resume claims: a completed run, and a
// sandbox a release node gave back, are not claimed again.
func TestResumeClaimsOnlyWhatTheRunStillHolds(t *testing.T) {
	ctx := context.Background()
	t.Run("completed without a release node", func(t *testing.T) {
		fake, bindings := newFenced(), NewMemoryBindings(4)
		g, err := graph.NewGraphBuilder("no-release").
			AddNode(NewAcquireNode("acquire", sandboxConfig, fake)).
			Edge(core.NewFuncNode("work", writer(fake, "a.txt", "a"))).
			Build()
		if err != nil {
			t.Fatal(err)
		}
		guard := Guard{Sandboxes: fake, Bindings: bindings}
		if _, err := guard.Run(ctx, runtime.NewRuntime(), g, nil, options("run-complete", nil)); err != nil {
			t.Fatal(err)
		}
		creates := len(fake.creates)
		if _, err := guard.Resume(ctx, resumingRuntime{}, g, "run-complete", options("", nil)); err != nil {
			t.Fatal(err)
		}
		if len(fake.creates) != creates {
			t.Fatalf("a completed run was claimed again: %v", fake.creates[creates:])
		}
	})
	t.Run("released, then failed", func(t *testing.T) {
		fake, bindings := newFenced(), NewMemoryBindings(4)
		g, err := graph.NewGraphBuilder("released-then-failed").
			AddNode(NewAcquireNode("acquire", sandboxConfig, fake)).
			Edge(NewReleaseNode("release", ReleaseConfig{Acquire: "acquire"}, fake)).
			Edge(core.NewFuncNode("fail", func(context.Context, *core.Envelope) (*core.Envelope, error) {
				return nil, errors.New("later step failed")
			})).
			Build()
		if err != nil {
			t.Fatal(err)
		}
		guard := Guard{Sandboxes: fake, Bindings: bindings}
		if _, err := guard.Run(ctx, runtime.NewRuntime(), g, nil, options("run-gave-back", nil)); err == nil {
			t.Fatal("the run should fail")
		}
		creates := len(fake.creates)
		if _, err := guard.Resume(ctx, resumingRuntime{}, g, "run-gave-back", options("", nil)); err != nil {
			t.Fatal(err)
		}
		if len(fake.creates) != creates {
			t.Fatalf("a sandbox the run released was claimed again: %v", fake.creates[creates:])
		}
	})
}

// A crashed worker that wakes after a resume settled the run must not write
// its stale state over the resumed run's checkpoint: PetalFlow's run store
// has no compare-and-swap, so the Guard fences it by generation.
func TestASupersededWorkerCannotOverwriteTheResumedRunsCheckpoint(t *testing.T) {
	fake, bindings, store, s := newFenced(), NewMemoryBindings(16), runtime.NewMemoryRunStore(), newStall()
	g := durableGraph(t, fake, s.node(fake))
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	old := crash(t, guard, g, s, "run-zombie", store)
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-zombie", durable("", store)); err != nil {
		t.Fatal(err)
	}
	close(s.release)
	if err := <-old; err == nil {
		t.Fatal("the superseded worker must fail")
	}

	record, err := store.Get(context.Background(), "run-zombie")
	if err != nil || record.Status != runtime.RunStatusCompleted {
		t.Fatalf("the resumed run's settled record was overwritten: %+v %v", record, err)
	}
	if _, err := guard.Resume(context.Background(), runtime.NewRuntime(), g, "run-zombie", durable("", store)); !errors.Is(err, runtime.ErrRunAlreadySettled) {
		t.Fatalf("a settled run must stay settled: %v", err)
	}

	// The fenced store refuses the superseded generation's writes directly.
	superseded := fencedRuns{store: store, bindings: bindings, runID: "run-zombie", generation: 1}
	if err := superseded.Update(context.Background(), record); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("a superseded generation's update must be refused: %v", err)
	}
	if err := superseded.Cancel(context.Background(), "run-zombie"); !errors.Is(err, ErrSuperseded) {
		t.Fatalf("a superseded generation's cancel must be refused: %v", err)
	}
	binding, err := bindings.Load(context.Background(), "run-zombie")
	if err != nil {
		t.Fatal(err)
	}
	current := fencedRuns{store: store, bindings: bindings, runID: "run-zombie", generation: binding.Generation}
	if _, err := current.Get(context.Background(), "run-zombie"); err != nil {
		t.Fatalf("reads are never fenced: %v", err)
	}
	other := &runtime.RunRecord{ID: "run-other"}
	if err := superseded.Update(context.Background(), other); err == nil {
		t.Fatal("a guarded store must refuse records of another run")
	}
}

// capturing records the run store each call hands PetalFlow.
type capturing struct {
	runtime.Runtime
	stores []runtime.RunStore
}

func (c *capturing) Run(_ context.Context, _ graph.Graph, env *core.Envelope, opts runtime.RunOptions) (*core.Envelope, error) {
	c.stores = append(c.stores, opts.RunStore)
	return env, nil
}

func (c *capturing) Resume(_ context.Context, _ graph.Graph, _ string, opts runtime.RunOptions) (*core.Envelope, error) {
	c.stores = append(c.stores, opts.RunStore)
	return core.NewEnvelope(), nil
}

func TestEveryGenerationWritesThroughAStoreFencedToIt(t *testing.T) {
	fake, bindings, store := newFenced(), NewMemoryBindings(4), runtime.NewMemoryRunStore()
	g := durableGraph(t, fake, writer(fake, "x.txt", "x"))
	guard := Guard{Sandboxes: fake, Bindings: bindings}
	pf := &capturing{}
	if _, err := guard.Run(context.Background(), pf, g, core.NewEnvelope(), durable("run-fenced", store)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := guard.Resume(context.Background(), pf, g, "run-fenced", durable("", store)); err != nil {
			t.Fatal(err)
		}
	}
	if len(pf.stores) != 3 {
		t.Fatalf("calls: %d", len(pf.stores))
	}
	for index, handed := range pf.stores {
		fenced, ok := handed.(fencedCompleter)
		if !ok || fenced.store != store || fenced.runID != "run-fenced" || fenced.generation != uint64(index+1) {
			t.Fatalf("call %d must write through a store fenced to generation %d: %#v", index, index+1, handed)
		}
	}
	// A run without a durable store is left without one.
	plain := &capturing{}
	if _, err := guard.Run(context.Background(), plain, g, core.NewEnvelope(), options("run-plain", nil)); err != nil {
		t.Fatal(err)
	}
	if plain.stores[0] != nil {
		t.Fatal("no store must be invented for a run without one")
	}
}
