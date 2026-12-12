// Package gate_test is the Phase 7 exit gate workflow: one PetalFlow run
// through the generated Tahiti client and the governed adapters, crashed
// mid-run and resumed on another worker, with telemetry from both workers.
package gate_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/graph"
	"github.com/petal-labs/petalflow/nodes"
	pfotel "github.com/petal-labs/petalflow/otel"
	"github.com/petal-labs/petalflow/runtime"
	"github.com/petal-labs/petalflow/tool"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	tahiti "github.com/petal-labs/tahiti-client-go/client"
	lifecycle "github.com/petal-labs/tahiti-client-go/petalflow"
	"github.com/petal-labs/tahiti-client-go/petalflow/computer"
	"github.com/petal-labs/tahiti-client-go/petalflow/telemetry"
)

const (
	sandboxID = "sbx_gate"
	runID     = "run-phase7"
	draft     = "private draft"
)

// server is a Tahiti 1.6 server for one sandbox. Like the manager, it keeps
// one active lease per sandbox, replays a claim key's lease, refuses a
// second writer as lease_conflict and any lease but the active one as
// stale_lease, and keeps workspace files across leases.
type server struct {
	mu        sync.Mutex
	claims    map[string]string // claim key -> lease
	active    string            // the sandbox's active lease, if any
	files     map[string][]byte
	leases    int
	accepted  []string // "lease op", every data-plane call that acted
	refused   []string // "lease op", every data-plane call refused as stale
	conflicts int
}

func newServer() *server {
	return &server{claims: map[string]string{}, files: map[string][]byte{}}
}

var version = map[string]any{"major": 1, "minor": 6}

func (s *server) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writer.Header().Set("Tahiti-Protocol-Version", "1.6")
	reply := func(status int, body map[string]any) {
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(status)
		_ = json.NewEncoder(writer).Encode(body)
	}
	refuse := func(status int, code string) {
		reply(status, map[string]any{"version": version, "code": code, "message": "refused"})
	}
	key := request.Header.Get("Idempotency-Key")
	switch {
	case request.URL.Path == "/v1/sandboxes":
		lease, replay := s.claims[key]
		if !replay {
			if s.active != "" {
				s.conflicts++
				refuse(http.StatusConflict, "lease_conflict")
				return
			}
			s.leases++
			lease = fmt.Sprintf("lease_gate_%02d", s.leases)
			s.claims[key] = lease
			s.active = lease
		}
		reply(http.StatusOK, map[string]any{"version": version, "sandbox_id": sandboxID, "state": "ready", "lease_id": lease, "expires_at_unix_ms": 1})
		return
	case request.URL.Path == "/v1/sandboxes/"+sandboxID+"/release":
		if lease, known := s.claims[key]; known && lease == s.active {
			s.active = ""
		}
		reply(http.StatusOK, map[string]any{"version": version, "sandbox_id": sandboxID, "state": "stopped"})
		return
	}
	lease := request.Header.Get("Tahiti-Lease-Id")
	if lease == "" || lease != s.active {
		s.refused = append(s.refused, lease+" "+request.URL.Path)
		refuse(http.StatusConflict, "stale_lease")
		return
	}
	s.accepted = append(s.accepted, lease+" "+request.URL.Path)
	switch request.URL.Path {
	case "/v1/exec":
		writer.WriteHeader(http.StatusAccepted)
	case "/v1/files/write":
		var meta struct {
			Path   string `json:"path"`
			Size   int    `json:"size"`
			Sha256 string `json:"sha256"`
		}
		_ = json.Unmarshal([]byte(request.Header.Get("Tahiti-File-Write")), &meta)
		body, _ := io.ReadAll(request.Body)
		s.files[meta.Path] = body
		reply(http.StatusOK, map[string]any{"version": version, "size": meta.Size, "sha256": meta.Sha256, "modified_unix_ms": 1})
	case "/v1/files/read":
		var read struct {
			Path string `json:"path"`
		}
		_ = json.NewDecoder(request.Body).Decode(&read)
		data, found := s.files[read.Path]
		if !found {
			refuse(http.StatusNotFound, "invalid_request")
			return
		}
		reply(http.StatusOK, map[string]any{"version": version, "offset": 0, "size": len(data), "modified_unix_ms": 1, "eof": true, "data": base64.StdEncoding.EncodeToString(data)})
	default:
		refuse(http.StatusNotFound, "invalid_request")
	}
}

func (s *server) snapshot() (active string, accepted, refused []string, conflicts int, files map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	files = map[string]string{}
	for path, data := range s.files {
		files[path] = string(data)
	}
	return s.active, append([]string(nil), s.accepted...), append([]string(nil), s.refused...), s.conflicts, files
}

// worker is one PetalFlow process: its own PetalFlow tracing handler, Tahiti
// telemetry handler, and meter, exporting spans to the deployment's shared
// backend.
type worker struct {
	events runtime.EventHandler
}

func newWorker(t *testing.T, spans *tracetest.InMemoryExporter, references *telemetry.References) worker {
	t.Helper()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()))
	tracing := pfotel.NewTracingHandler(provider.Tracer("petalflow"))
	tahitiEvents, err := telemetry.NewHandler(telemetry.Config{
		Tracer: provider.Tracer("tahiti"), Meter: meters.Meter("tahiti"),
		Spans: tracing, References: references,
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker{events: func(event runtime.Event) {
		tracing.Handle(event)
		tahitiEvents.Handle(event)
	}}
}

// crash is a node that, on the first worker, records the run's lease and
// hangs: a worker that crashes or is partitioned mid-run. When it wakes, it
// keeps writing with that lease through the generated client. On the
// resumed worker it simply passes.
type crash struct {
	client   *tahiti.Client
	once     sync.Once
	reached  chan struct{}
	wake     chan struct{}
	oldLease string
	stale    error
}

func (c *crash) run(ctx context.Context, env *core.Envelope) (*core.Envelope, error) {
	first := false
	c.once.Do(func() { first = true })
	if !first {
		return env, nil
	}
	c.oldLease, _ = lifecycle.LeaseFor(ctx, sandboxID)
	close(c.reached)
	<-c.wake
	content := []byte("stale overwrite")
	digest := sha256.Sum256(content)
	overwrite := true
	_, c.stale = c.client.WriteFile(ctx, c.oldLease, tahiti.FileWriteRequest{
		Version: tahiti.ProtocolVersion{Major: 1, Minor: 6}, SandboxId: sandboxID, Path: "notes.txt",
		Scopes: []string{"fs.write"}, Overwrite: &overwrite,
		Sha256: hex.EncodeToString(digest[:]), Size: uint64(len(content)),
	}, content)
	return env, c.stale
}

func toolNode(t *testing.T, governed *computer.Tool, id, name string, args map[string]any) core.Node {
	t.Helper()
	for _, petal := range governed.PetalTools() {
		if petal.Name() == name {
			return nodes.NewToolNode(id, petal, nodes.ToolNodeConfig{StaticArgs: args, RetryPolicy: core.RetryPolicy{MaxAttempts: 1}})
		}
	}
	t.Fatalf("no tool %s", name)
	return nil
}

func allowComputer() context.Context {
	return tool.ContextWithPolicyEvaluator(context.Background(), tool.PolicyEvaluatorFunc(func(name string) tool.PolicyDecision {
		if strings.HasPrefix(name, computer.ToolName+".") {
			return tool.PolicyAllow
		}
		return tool.PolicyDeny
	}))
}

// TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry
// is the Phase 7 end-to-end workflow:
//
//  1. Worker 1 acquires the sandbox and writes a file through the governed
//     computer tool and the generated client, then crashes holding its lease.
//  2. Worker 2 resumes the run: it fences worker 1 out, reclaims under a new
//     lease, reads the file written before the crash, runs an allowed
//     command, and releases.
//  3. Worker 1 wakes and tries to write with its old lease; Tahiti refuses it.
//
// The gate fails on an overlapping writer, a lost workspace, a lease left
// live, or telemetry that is uncorrelated, unredacted, or outside schema v1.
func TestPhase7WorkflowRecoversFromACrashWithOneWriterCleanupAndCorrelatedTelemetry(t *testing.T) {
	fake := newServer()
	https := httptest.NewTLSServer(fake)
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	client, err := tahiti.New(tahiti.Config{BaseURL: https.URL, TLS: &tls.Config{RootCAs: roots}})
	if err != nil {
		t.Fatal(err)
	}
	config, err := computer.ParseConfig(map[string]any{
		"sandbox_id": sandboxID,
		"actions":    []any{"exec", "read_file", "write_file"},
		"commands":   []any{map[string]any{"program": "/usr/bin/cargo", "max_args": 2, "interpreter": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	governed, err := computer.New(config, client, computer.NewMemoryApprovals(8))
	if err != nil {
		t.Fatal(err)
	}
	crashed := &crash{client: client, reached: make(chan struct{}), wake: make(chan struct{})}
	g, err := graph.NewGraphBuilder("phase7").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: sandboxID, Image: "img", Scopes: []string{}}, client)).
		Edge(toolNode(t, governed, "draft", "computer.write_file", map[string]any{"path": "notes.txt", "content": draft})).
		Edge(core.NewFuncNode("crash", crashed.run)).
		Edge(toolNode(t, governed, "review", "computer.read_file", map[string]any{"path": "notes.txt"})).
		Edge(toolNode(t, governed, "build", "computer.exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})).
		Edge(lifecycle.NewReleaseNode("release", lifecycle.ReleaseConfig{Acquire: "acquire"}, client)).
		Build()
	if err != nil {
		t.Fatal(err)
	}

	spans := tracetest.NewInMemoryExporter()
	references, err := telemetry.NewReferences([]byte(strings.Repeat("k", telemetry.MinReferenceKeyBytes)))
	if err != nil {
		t.Fatal(err)
	}
	store := runtime.NewMemoryRunStore()
	bindings := lifecycle.NewMemoryBindings(8)
	guard := lifecycle.Guard{Sandboxes: client, Bindings: bindings}
	options := func(id string, w worker) runtime.RunOptions {
		opts := runtime.DefaultRunOptions()
		opts.RunID = id
		opts.RunStore = store
		opts.EventHandler = w.events
		return opts
	}

	// Worker 1 runs until it crashes holding its lease.
	first := newWorker(t, spans, references)
	oldWorker := make(chan error, 1)
	go func() {
		_, err := guard.Run(allowComputer(), runtime.NewRuntime(), g, nil, options(runID, first))
		oldWorker <- err
	}()
	select {
	case <-crashed.reached:
	case err := <-oldWorker:
		t.Fatalf("worker 1 ended before it crashed: %v", err)
	}

	// Worker 2 resumes the run.
	second := newWorker(t, spans, references)
	if _, err := guard.Resume(allowComputer(), runtime.NewRuntime(), g, runID, options("", second)); err != nil {
		t.Fatalf("resume: %v", err)
	}

	// Worker 1 wakes and is fenced out.
	close(crashed.wake)
	var refusal *tahiti.Error
	if err := <-oldWorker; err == nil || !errors.As(crashed.stale, &refusal) || refusal.Code != "stale_lease" {
		t.Fatalf("the crashed worker must be refused as stale: run %v, write %v", err, crashed.stale)
	}

	active, accepted, refused, conflicts, files := fake.snapshot()
	newLease := ""
	for _, call := range accepted {
		lease, _, _ := strings.Cut(call, " ")
		if lease != crashed.oldLease {
			newLease = lease
		}
	}

	t.Run("one writer at a time", func(t *testing.T) {
		if crashed.oldLease == "" || newLease == "" || newLease == crashed.oldLease {
			t.Fatalf("leases: old %q new %q", crashed.oldLease, newLease)
		}
		want := []string{
			crashed.oldLease + " /v1/files/write",
			newLease + " /v1/files/read",
			newLease + " /v1/exec",
		}
		if strings.Join(accepted, ",") != strings.Join(want, ",") {
			t.Fatalf("data-plane calls that acted: %v", accepted)
		}
		if len(refused) != 1 || refused[0] != crashed.oldLease+" /v1/files/write" {
			t.Fatalf("refused calls: %v", refused)
		}
		if conflicts != 0 {
			t.Fatalf("a second writer was attempted while a lease was active: %d", conflicts)
		}
	})

	t.Run("durable workspace", func(t *testing.T) {
		if files["notes.txt"] != draft {
			t.Fatalf("the file written before the crash must survive, unmodified: %q", files["notes.txt"])
		}
	})

	t.Run("cleanup", func(t *testing.T) {
		if active != "" {
			t.Fatalf("lease %s outlived the run", active)
		}
		binding, err := bindings.Load(context.Background(), runID)
		if err != nil || binding.Generation != 2 {
			t.Fatalf("binding: %+v %v", binding, err)
		}
		for _, claim := range binding.Claims {
			if claim.Wanted || !claim.Released {
				t.Fatalf("an unreleased or still-wanted claim remains: %+v", claim)
			}
		}
		if _, err := guard.Resume(allowComputer(), runtime.NewRuntime(), g, runID, options("", second)); !errors.Is(err, runtime.ErrRunAlreadySettled) {
			t.Fatalf("resuming the settled run must claim nothing: %v", err)
		}
		if again, _, _, _, _ := fake.snapshot(); again != "" {
			t.Fatal("a repeated resume claimed a lease")
		}
	})

	t.Run("correlated redacted telemetry", func(t *testing.T) {
		stubs := spans.GetSpans()
		runRef := references.Reference(telemetry.ReferenceRun, "", runID)
		sandboxRef := references.Reference(telemetry.ReferenceSandbox, runID, sandboxID)
		var names []string
		commandTraces := map[string]bool{}
		for _, stub := range stubs {
			if !strings.HasPrefix(stub.Name, "tahiti ") {
				continue
			}
			names = append(names, stub.Name)
			got := map[attribute.Key]attribute.Value{}
			for _, kv := range stub.Attributes {
				got[kv.Key] = kv.Value
				for _, raw := range []string{runID, sandboxID, "lease_gate", draft, "notes.txt", "cargo", "stale overwrite", "sha256:"} {
					if strings.Contains(kv.Value.Emit(), raw) {
						t.Fatalf("%s leaked %q in %s", stub.Name, raw, kv.Key)
					}
				}
			}
			if got[telemetry.AttrRunRef].AsString() != runRef || got[telemetry.AttrSandboxRef].AsString() != sandboxRef {
				t.Fatalf("%s is not correlated with the run and sandbox: %v", stub.Name, got)
			}
			if got[telemetry.AttrSchemaVersion].AsInt64() != telemetry.SchemaVersion {
				t.Fatalf("%s is outside schema v1", stub.Name)
			}
			if strings.HasPrefix(stub.Name, "tahiti command.") {
				if !stub.Parent.SpanID().IsValid() {
					t.Fatalf("%s must be a child of a PetalFlow span", stub.Name)
				}
				commandTraces[stub.SpanContext.TraceID().String()] = true
			}
		}
		// Worker 1 traced its claim and write; worker 2 traced reconciling
		// worker 1's claim, its own claim, the read, the command, and the
		// release. Both workers' traces join through the run reference.
		for _, want := range []string{"tahiti sandbox.acquired", "tahiti command.completed", "tahiti sandbox.released"} {
			if !strings.Contains(strings.Join(names, ","), want) {
				t.Fatalf("missing %s in %v", want, names)
			}
		}
		if count := strings.Count(strings.Join(names, ","), "tahiti command.completed"); count != 3 {
			t.Fatalf("want 3 governed commands traced, got %d: %v", count, names)
		}
		if len(commandTraces) != 2 {
			t.Fatalf("each worker's commands belong to its own run trace: %d traces", len(commandTraces))
		}
	})
}
