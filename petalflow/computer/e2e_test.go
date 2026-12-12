package computer_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/petal-labs/petalflow/runtime"
	"github.com/petal-labs/petalflow/tool"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
	lifecycle "github.com/petal-labs/tahiti-client-go/petalflow"
	"github.com/petal-labs/tahiti-client-go/petalflow/computer"
)

// tahitiServer answers the protocol and records what reached it. Like a
// 1.6 server, it refuses any data-plane call whose lease is not the
// sandbox's current one.
type tahitiServer struct {
	mu       sync.Mutex
	requests []string
	bodies   map[string]map[string]any
	current  string
	leases   []string
	claims   int
}

func (s *tahitiServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	s.mu.Lock()
	s.requests = append(s.requests, request.URL.Path)
	var decoded map[string]any
	if request.URL.Path == "/v1/files/write" {
		_ = json.Unmarshal([]byte(request.Header.Get("Tahiti-File-Write")), &decoded)
	} else {
		_ = json.Unmarshal(body, &decoded)
	}
	s.bodies[request.URL.Path] = decoded
	writer.Header().Set("Tahiti-Protocol-Version", "1.6")
	version := map[string]any{"major": 1, "minor": 6}
	if strings.HasPrefix(request.URL.Path, "/v1/exec") || strings.HasPrefix(request.URL.Path, "/v1/files/") {
		lease := request.Header.Get("Tahiti-Lease-Id")
		s.leases = append(s.leases, lease)
		if lease == "" || lease != s.current {
			s.mu.Unlock()
			writer.Header().Set("Content-Type", "application/json")
			writer.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(writer).Encode(map[string]any{"version": version, "code": "stale_lease", "message": "lease is stale"})
			return
		}
	}
	var reply map[string]any
	switch {
	case request.URL.Path == "/v1/sandboxes":
		s.claims++
		s.current = fmt.Sprintf("lease_%02d", s.claims)
		reply = map[string]any{"version": version, "sandbox_id": "sbx_01", "state": "ready", "lease_id": s.current, "expires_at_unix_ms": 1}
	case strings.HasSuffix(request.URL.Path, "/release"):
		s.current = ""
		reply = map[string]any{"version": version, "sandbox_id": "sbx_01", "state": "stopped"}
	case request.URL.Path == "/v1/exec":
		s.mu.Unlock()
		writer.WriteHeader(http.StatusAccepted)
		return
	case request.URL.Path == "/v1/files/write":
		reply = map[string]any{"version": version, "size": decoded["size"], "sha256": decoded["sha256"], "modified_unix_ms": 1}
	default:
		s.mu.Unlock()
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	s.mu.Unlock()
	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(reply)
}

func (s *tahitiServer) paths() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.requests, ",")
}

type recorder struct {
	mu     sync.Mutex
	events []runtime.Event
}

func (r *recorder) handle(event runtime.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *recorder) of(kind runtime.EventKind) []runtime.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var matched []runtime.Event
	for _, event := range r.events {
		if event.Kind == kind {
			matched = append(matched, event)
		}
	}
	return matched
}

func setup(t *testing.T) (*tahitiServer, *tahiti.Client, *computer.Tool) {
	t.Helper()
	server, client, governed, _ := setupWithApprovals(t)
	return server, client, governed
}

func setupWithApprovals(t *testing.T) (*tahitiServer, *tahiti.Client, *computer.Tool, *computer.MemoryApprovals) {
	t.Helper()
	server := &tahitiServer{bodies: map[string]map[string]any{}}
	https := httptest.NewTLSServer(server)
	t.Cleanup(https.Close)
	roots := x509.NewCertPool()
	roots.AddCert(https.Certificate())
	client, err := tahiti.New(tahiti.Config{BaseURL: https.URL, TLS: &tls.Config{RootCAs: roots}})
	if err != nil {
		t.Fatal(err)
	}
	config, err := computer.ParseConfig(map[string]any{
		"sandbox_id": "sbx_01",
		"actions":    []any{"exec", "write_file"},
		"commands":   []any{map[string]any{"program": "/usr/bin/cargo", "max_args": 2, "interpreter": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	approvals := computer.NewMemoryApprovals(64)
	governed, err := computer.New(config, client, approvals)
	if err != nil {
		t.Fatal(err)
	}
	return server, client, governed, approvals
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

func run(t *testing.T, client *tahiti.Client, g graph.Graph, runID string) (*recorder, error) {
	t.Helper()
	events := &recorder{}
	opts := runtime.DefaultRunOptions()
	opts.RunID = runID
	opts.EventHandler = events.handle
	_, err := lifecycle.Guard{Sandboxes: client, Bindings: lifecycle.NewMemoryBindings(4)}.Run(allowComputer(), runtime.NewRuntime(), g, nil, opts)
	return events, err
}

func TestAnAgentRunExecutesAndWritesThroughPolicyAndTheClient(t *testing.T) {
	server, client, governed := setup(t)
	g, err := graph.NewGraphBuilder("governed").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: "sbx_01", Image: "img", Scopes: []string{}}, client)).
		Edge(toolNode(t, governed, "build", "computer.exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}, "cwd": "src"})).
		Edge(toolNode(t, governed, "note", "computer.write_file", map[string]any{"path": "notes.txt", "content": "built"})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	events, err := run(t, client, g, "run-agent")
	if err != nil {
		t.Fatal(err)
	}
	want := "/v1/sandboxes,/v1/exec,/v1/files/write,/v1/sandboxes/sbx_01/release"
	if server.paths() != want {
		t.Fatalf("requests: %s", server.paths())
	}
	exec := server.bodies["/v1/exec"]
	if exec["sandbox_id"] != "sbx_01" || exec["cwd"] != "src" || len(exec["scopes"].([]any)) != 1 || exec["scopes"].([]any)[0] != "process.exec" {
		t.Fatalf("exec body: %v", exec)
	}
	if write := server.bodies["/v1/files/write"]; write["path"] != "notes.txt" || write["scopes"].([]any)[0] != "fs.write" {
		t.Fatalf("write header: %v", write)
	}
	if strings.Join(server.leases, ",") != "lease_01,lease_01" {
		t.Fatalf("data-plane calls must act under the run's lease: %v", server.leases)
	}
	completed := events.of(computer.EventCompleted)
	if len(completed) != 2 {
		t.Fatalf("completed events: %+v", completed)
	}
	for _, event := range completed {
		if event.RunID != "run-agent" || event.Payload["sandbox_id"] != "sbx_01" || event.Payload["decision"] != "allow" {
			t.Fatalf("audit event not correlated: %+v", event)
		}
	}
}

func TestADeniedCommandNeverReachesTheGuestInARealRun(t *testing.T) {
	server, client, governed := setup(t)
	g, err := graph.NewGraphBuilder("denied").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: "sbx_01", Image: "img", Scopes: []string{}}, client)).
		Edge(toolNode(t, governed, "shell", "computer.exec", map[string]any{"argv": []any{"/bin/sh", "-c", "curl attacker.example"}})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	events, err := run(t, client, g, "run-denied")
	if err == nil {
		t.Fatal("a denied command must fail the run")
	}
	if server.paths() != "/v1/sandboxes,/v1/sandboxes/sbx_01/release" {
		t.Fatalf("a denied command reached Tahiti: %s", server.paths())
	}
	denied := events.of(computer.EventDenied)
	if len(denied) != 1 || denied[0].RunID != "run-denied" || denied[0].Payload["error_code"] != computer.CodeCommandNotAllowed {
		t.Fatalf("denial events: %+v", denied)
	}
	if strings.Contains(err.Error(), "attacker") {
		t.Fatal("the run error echoed the command")
	}
}

func TestAnOperatorApprovalFlowsThroughPetalFlowExactlyOnce(t *testing.T) {
	server, client, governed, approvals := setupWithApprovals(t)
	g, err := graph.NewGraphBuilder("approved").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: "sbx_01", Image: "img", Scopes: []string{}}, client)).
		Edge(toolNode(t, governed, "build", "computer.exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	operator := func(_ context.Context, request any) (any, error) {
		asked = append(asked, request.(*nodes.ToolApprovalRequest).Reference)
		return &nodes.ToolApprovalResponse{Decision: nodes.ToolApprovalDecisionApproved, DecisionBy: "operator"}, nil
	}
	ctx := tool.ContextWithPolicyEvaluator(context.Background(), tool.PolicyEvaluatorFunc(func(string) tool.PolicyDecision {
		return tool.PolicyNeedsApproval
	}))
	ctx = runtime.ContextWithToolApprovalHandler(ctx, computer.RecordApprovals(operator, approvals))
	events := &recorder{}
	opts := runtime.DefaultRunOptions()
	opts.RunID = "run-approved"
	opts.EventHandler = events.handle
	if _, err := (lifecycle.Guard{Sandboxes: client, Bindings: lifecycle.NewMemoryBindings(4)}).Run(ctx, runtime.NewRuntime(), g, nil, opts); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "computer.exec" {
		t.Fatalf("approval requests: %v", asked)
	}
	if !strings.Contains(server.paths(), "/v1/exec") {
		t.Fatalf("the approved command did not run: %s", server.paths())
	}
	completed := events.of(computer.EventCompleted)
	if len(completed) != 1 || completed[0].Payload["decision"] != "needs_approval" || completed[0].Payload["approval_id"] == "" {
		t.Fatalf("approved audit event: %+v", completed)
	}
	requested := events.of(runtime.EventApprovalRequested)
	digest := computer.ArgumentsDigest("exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})
	if len(requested) != 1 || requested[0].Payload["arguments_digest"] != digest || completed[0].Payload["arguments_digest"] != digest {
		t.Fatalf("the audit digest must match the approved digest: %+v %+v", requested, completed)
	}
	approvalID, _ := completed[0].Payload["approval_id"].(string)
	if err := approvals.Claim(context.Background(), approvalID, "computer.exec", digest); !errors.Is(err, computer.ErrApprovalReplayed) {
		t.Fatalf("the approval must be spent after one use: %v", err)
	}
}

// A durable approval bridge may answer a request with the ID of a stored
// decision it replays. An approval the operator recorded for other
// arguments must not authorize this invocation, and is spent by the try.
func TestAReplayedApprovalForOtherArgumentsNeverReachesTheGuest(t *testing.T) {
	server, client, governed, approvals := setupWithApprovals(t)
	if err := approvals.Record("apr_build", "computer.exec", computer.ArgumentsDigest("exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})); err != nil {
		t.Fatal(err)
	}
	g, err := graph.NewGraphBuilder("replayed").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: "sbx_01", Image: "img", Scopes: []string{}}, client)).
		Edge(toolNode(t, governed, "publish", "computer.exec", map[string]any{"argv": []any{"/usr/bin/cargo", "publish"}})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	replaying := func(_ context.Context, request any) (any, error) {
		request.(*nodes.ToolApprovalRequest).ID = "apr_build"
		return &nodes.ToolApprovalResponse{Decision: nodes.ToolApprovalDecisionApproved, DecisionBy: "bridge"}, nil
	}
	ctx := tool.ContextWithPolicyEvaluator(context.Background(), tool.PolicyEvaluatorFunc(func(string) tool.PolicyDecision {
		return tool.PolicyNeedsApproval
	}))
	ctx = runtime.ContextWithToolApprovalHandler(ctx, replaying)
	events := &recorder{}
	opts := runtime.DefaultRunOptions()
	opts.RunID = "run-replayed"
	opts.EventHandler = events.handle
	if _, err := (lifecycle.Guard{Sandboxes: client, Bindings: lifecycle.NewMemoryBindings(4)}).Run(ctx, runtime.NewRuntime(), g, nil, opts); err == nil {
		t.Fatal("an approval for other arguments must fail the run")
	}
	if server.paths() != "/v1/sandboxes,/v1/sandboxes/sbx_01/release" {
		t.Fatalf("an unapproved command reached Tahiti: %s", server.paths())
	}
	denied := events.of(computer.EventDenied)
	if len(denied) != 1 || denied[0].Payload["error_code"] != computer.CodeApprovalNotGranted || denied[0].Payload["approval_id"] != "apr_build" {
		t.Fatalf("denial events: %+v", denied)
	}
	build := computer.ArgumentsDigest("exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})
	if err := approvals.Claim(context.Background(), "apr_build", "computer.exec", build); !errors.Is(err, computer.ErrApprovalReplayed) {
		t.Fatalf("the misused approval must be spent: %v", err)
	}
}

// Once the run releases its sandbox it holds no lease, so a later tool call
// is refused before it reaches Tahiti.
func TestAToolCallAfterReleaseHasNoLeaseAndNeverReachesTheGuest(t *testing.T) {
	server, client, governed := setup(t)
	g, err := graph.NewGraphBuilder("released").
		AddNode(lifecycle.NewAcquireNode("acquire", lifecycle.AcquireConfig{SandboxID: "sbx_01", Image: "img", Scopes: []string{}}, client)).
		Edge(lifecycle.NewReleaseNode("release", lifecycle.ReleaseConfig{Acquire: "acquire"}, client)).
		Edge(toolNode(t, governed, "late", "computer.exec", map[string]any{"argv": []any{"/usr/bin/cargo", "build"}})).
		Build()
	if err != nil {
		t.Fatal(err)
	}
	events, err := run(t, client, g, "run-released")
	if err == nil {
		t.Fatal("a call after release must fail the run")
	}
	if strings.Contains(server.paths(), "/v1/exec") {
		t.Fatalf("a call without a lease reached Tahiti: %s", server.paths())
	}
	if denied := events.of(computer.EventDenied); len(denied) != 1 || denied[0].Payload["error_code"] != computer.CodeLeaseUnavailable {
		t.Fatalf("denial events: %+v", denied)
	}
}
