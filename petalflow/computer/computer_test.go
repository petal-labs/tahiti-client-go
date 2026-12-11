package computer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/petal-labs/petalflow/nodes"
	"github.com/petal-labs/petalflow/runtime"
	"github.com/petal-labs/petalflow/tool"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

const secret = "secret-token-value"

// fakeFiles records every request that reaches Tahiti.
type fakeFiles struct {
	mu       sync.Mutex
	execs    []tahiti.ExecRequest
	reads    []tahiti.FileReadRequest
	lists    []tahiti.FileListRequest
	writes   []tahiti.FileWriteRequest
	contents [][]byte
	mkdirs   []tahiti.DirectoryCreateRequest
	leases   []string
	failWith error
}

func (f *fakeFiles) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.execs) + len(f.reads) + len(f.lists) + len(f.writes) + len(f.mkdirs)
}

func (f *fakeFiles) Exec(_ context.Context, lease string, request tahiti.ExecRequest) (*tahiti.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, lease)
	f.execs = append(f.execs, request)
	if f.failWith != nil {
		return nil, f.failWith
	}
	code := int32(0)
	return &tahiti.ExecResult{
		Version:     request.Version,
		Termination: tahiti.ExecExited,
		ExitCode:    &code,
		Stdout:      []byte("M src/main.rs\n"),
		Stderr:      []byte{},
		DurationMs:  5,
	}, nil
}

func (f *fakeFiles) ReadFile(_ context.Context, lease string, request tahiti.FileReadRequest) (tahiti.FileReadResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, lease)
	f.reads = append(f.reads, request)
	return tahiti.FileReadResult{Version: request.Version, Data: []byte("hello"), Size: 5, Eof: true}, f.failWith
}

func (f *fakeFiles) ListFiles(_ context.Context, lease string, request tahiti.FileListRequest) (tahiti.FileListing, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, lease)
	f.lists = append(f.lists, request)
	return tahiti.FileListing{Version: request.Version, Entries: []tahiti.FileEntry{
		{Name: "main.rs", Kind: tahiti.EntryFile, Size: 5},
	}}, f.failWith
}

func (f *fakeFiles) WriteFile(_ context.Context, lease string, request tahiti.FileWriteRequest, content []byte) (tahiti.FileWriteResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, lease)
	f.writes = append(f.writes, request)
	f.contents = append(f.contents, content)
	return tahiti.FileWriteResult{Version: request.Version, Size: request.Size, Sha256: request.Sha256}, f.failWith
}

func (f *fakeFiles) CreateDirectory(_ context.Context, lease string, request tahiti.DirectoryCreateRequest) (tahiti.DirectoryCreateResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.leases = append(f.leases, lease)
	f.mkdirs = append(f.mkdirs, request)
	return tahiti.DirectoryCreateResult{Version: request.Version, Created: true}, f.failWith
}

func operatorConfig() map[string]any {
	return map[string]any{
		"sandbox_id": "sbx_01",
		"actions":    []any{"exec", "read_file", "list_files", "write_file", "create_directory"},
		"commands": []any{
			// write_file is enabled, so git (through .git/config) and cargo
			// (through build scripts) can run agent-written code.
			map[string]any{"program": "/usr/bin/git", "max_args": 4, "interpreter": true, "options": []any{"--short"}},
			map[string]any{"program": "/usr/bin/cargo", "max_args": 3, "interpreter": true},
		},
		"max_timeout_ms": 60000,
	}
}

func newTool(t *testing.T, files Files) *Tool {
	t.Helper()
	config, err := ParseConfig(operatorConfig())
	if err != nil {
		t.Fatal(err)
	}
	return build(t, config, files, NewMemoryApprovals(16))
}

// build creates a tool whose runs hold lease_01 on the configured sandbox,
// as a run under the lifecycle Guard would.
func build(t *testing.T, config Config, files Files, approvals ApprovalStore) *Tool {
	t.Helper()
	computer, err := New(config, files, approvals)
	if err != nil {
		t.Fatal(err)
	}
	computer.leases = func(_ context.Context, sandboxID string) (string, bool) {
		return "lease_01", sandboxID == config.SandboxID
	}
	return computer
}

func withPolicy(decision tool.PolicyDecision) context.Context {
	return tool.ContextWithPolicyEvaluator(context.Background(), tool.PolicyEvaluatorFunc(func(string) tool.PolicyDecision {
		return decision
	}))
}

type events struct {
	mu   sync.Mutex
	list []runtime.Event
}

func (e *events) context(ctx context.Context) context.Context {
	return runtime.ContextWithEmitter(ctx, func(event runtime.Event) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.list = append(e.list, event)
	})
}

func (e *events) last() runtime.Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.list) == 0 {
		return runtime.Event{}
	}
	return e.list[len(e.list)-1]
}

func code(err error) string {
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Code
	}
	return ""
}

func TestAnAllowedCommandAndFileOperationCompleteThroughPolicy(t *testing.T) {
	files := &fakeFiles{}
	computer := newTool(t, files)
	audit := &events{}
	ctx := audit.context(withPolicy(tool.PolicyAllow))

	out, err := computer.Invoke(ctx, "exec", map[string]any{"argv": []any{"/usr/bin/git", "status", "--short"}, "cwd": "src"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out["accepted"] != true || out["termination"] != "exited" || out["exit_code"] != int32(0) || out["stdout"] != "M src/main.rs\n" {
		t.Fatalf("exec outputs: %v", out)
	}
	exec := files.execs[0]
	if exec.SandboxId != "sbx_01" || strings.Join(exec.Scopes, ",") != "process.exec" ||
		exec.TimeoutMs != 60000 || exec.Cwd == nil || *exec.Cwd != "src" ||
		exec.Version.Major != tahiti.ProtocolMajor || strings.Join(exec.Argv, " ") != "/usr/bin/git status --short" {
		t.Fatalf("exec request: %+v", exec)
	}
	event := audit.last()
	statusArgs := map[string]any{"argv": []any{"/usr/bin/git", "status", "--short"}, "cwd": "src"}
	if event.Kind != EventCompleted || event.Payload["action"] != "exec" || event.Payload["decision"] != "allow" ||
		event.Payload["sandbox_id"] != "sbx_01" || event.Payload["arguments_digest"] != tool.ArgumentsDigest(ToolName+".exec", statusArgs) {
		t.Fatalf("audit event: %+v", event)
	}

	if _, err := computer.Invoke(ctx, "write_file", map[string]any{"path": "src/main.rs", "content": "hello", "overwrite": true}, nil); err != nil {
		t.Fatal(err)
	}
	write := files.writes[0]
	if write.Size != 5 || write.Sha256 != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" ||
		write.Overwrite == nil || !*write.Overwrite || strings.Join(write.Scopes, ",") != "fs.write" || string(files.contents[0]) != "hello" {
		t.Fatalf("write request: %+v", write)
	}
	read, err := computer.Invoke(ctx, "read_file", map[string]any{"path": "src/main.rs"}, nil)
	if err != nil || read["text"] != "hello" || read["eof"] != true || strings.Join(files.reads[0].Scopes, ",") != "fs.read" {
		t.Fatalf("read: %v %v %+v", read, err, files.reads)
	}
	listing, err := computer.Invoke(ctx, "list_files", map[string]any{}, nil)
	if err != nil || files.lists[0].Path != nil || len(listing["entries"].([]map[string]any)) != 1 {
		t.Fatalf("list: %v %v", listing, err)
	}
	if _, err := computer.Invoke(ctx, "create_directory", map[string]any{"path": "src/nested", "parents": true}, nil); err != nil {
		t.Fatal(err)
	}
	if files.calls() != 5 {
		t.Fatalf("calls: %d", files.calls())
	}
	for _, lease := range files.leases {
		if lease != "lease_01" {
			t.Fatalf("a call did not act under the run's lease: %v", files.leases)
		}
	}
}

func TestWithoutTheRunsLeaseNothingReachesTahiti(t *testing.T) {
	files := &fakeFiles{}
	config, err := ParseConfig(operatorConfig())
	if err != nil {
		t.Fatal(err)
	}
	approvals := NewMemoryApprovals(16)
	// New looks the lease up in the run, which this context is not.
	computer, err := New(config, files, approvals)
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]any{"argv": []any{"/usr/bin/git", "status"}}
	if err := approvals.Record("apr_status", ToolName+".exec", ArgumentsDigest("exec", status)); err != nil {
		t.Fatal(err)
	}
	ctx := tool.ContextWithApprovalGrant(withPolicy(tool.PolicyNeedsApproval), tool.ApprovalGrant{
		ToolName: ToolName, ApprovalID: "apr_status", Reference: ToolName + ".exec",
		ArgumentsDigest: tool.ArgumentsDigest(ToolName+".exec", status),
	})
	audit := &events{}
	for _, attempt := range []struct {
		ctx    context.Context
		action string
		inputs map[string]any
	}{
		{ctx, "exec", status},
		{withPolicy(tool.PolicyAllow), "read_file", map[string]any{"path": "a"}},
		{withPolicy(tool.PolicyAllow), "write_file", map[string]any{"path": "a", "content": "x"}},
	} {
		_, err := computer.Invoke(audit.context(attempt.ctx), attempt.action, attempt.inputs, nil)
		if code(err) != CodeLeaseUnavailable {
			t.Fatalf("%s without a lease: %v", attempt.action, err)
		}
		if event := audit.last(); event.Kind != EventDenied || event.Payload["error_code"] != CodeLeaseUnavailable {
			t.Fatalf("denial event: %+v", event)
		}
	}
	if files.calls() != 0 {
		t.Fatal("a call without a lease reached Tahiti")
	}
	// The refusal came before approval, so the operator's approval is unspent.
	if err := approvals.Claim(context.Background(), "apr_status", ToolName+".exec", ArgumentsDigest("exec", status)); err != nil {
		t.Fatalf("a refusal without a lease spent the approval: %v", err)
	}
}

func TestDeniedCommandsNeverReachTahiti(t *testing.T) {
	disabled := operatorConfig()
	disabled["actions"] = []any{"read_file"}
	readOnly, err := ParseConfig(disabled)
	if err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]struct {
		ctx    context.Context
		config *Config
		action string
		inputs map[string]any
		code   string
	}{
		"policy deny":          {withPolicy(tool.PolicyDeny), nil, "exec", map[string]any{"argv": []any{"/usr/bin/git", "status"}}, CodePolicyDenied},
		"no policy evaluator":  {context.Background(), nil, "exec", map[string]any{"argv": []any{"/usr/bin/git", "status"}}, CodePolicyUnavailable},
		"unknown decision":     {withPolicy("maybe"), nil, "exec", map[string]any{"argv": []any{"/usr/bin/git", "status"}}, CodePolicyDenied},
		"shell":                {withPolicy(tool.PolicyAllow), nil, "exec", map[string]any{"argv": []any{"/bin/sh", "-c", "curl " + secret}}, CodeCommandNotAllowed},
		"bare program name":    {withPolicy(tool.PolicyAllow), nil, "exec", map[string]any{"argv": []any{"git", "status"}}, CodeCommandNotAllowed},
		"path to allowed name": {withPolicy(tool.PolicyAllow), nil, "exec", map[string]any{"argv": []any{"/tmp/usr/bin/git", "status"}}, CodeCommandNotAllowed},
		"too many arguments":   {withPolicy(tool.PolicyAllow), nil, "exec", map[string]any{"argv": []any{"/usr/bin/cargo", "a", "b", "c", "d"}}, CodeCommandNotAllowed},
		"timeout over ceiling": {withPolicy(tool.PolicyAllow), nil, "exec", map[string]any{"argv": []any{"/usr/bin/git"}, "timeout_ms": 60001}, CodeInvalidInput},
		"unknown action":       {withPolicy(tool.PolicyAllow), nil, "delete_sandbox", map[string]any{}, CodeActionDisabled},
		"action disabled":      {withPolicy(tool.PolicyAllow), &readOnly, "exec", map[string]any{"argv": []any{"/usr/bin/git"}}, CodeActionDisabled},
		"write when read-only": {withPolicy(tool.PolicyAllow), &readOnly, "write_file", map[string]any{"path": "a", "content": "x"}, CodeActionDisabled},
		"needs approval, none": {withPolicy(tool.PolicyNeedsApproval), nil, "exec", map[string]any{"argv": []any{"/usr/bin/git"}}, CodeApprovalRequired},
	} {
		t.Run(name, func(t *testing.T) {
			files := &fakeFiles{}
			computer := newTool(t, files)
			if attempt.config != nil {
				computer = build(t, *attempt.config, files, NewMemoryApprovals(16))
			}
			audit := &events{}
			_, err := computer.Invoke(audit.context(attempt.ctx), attempt.action, attempt.inputs, nil)
			if code(err) != attempt.code {
				t.Fatalf("code %q, want %q (%v)", code(err), attempt.code, err)
			}
			if files.calls() != 0 {
				t.Fatal("a denied invocation reached Tahiti")
			}
			if attempt.code == CodePolicyDenied && !errors.Is(err, tool.ErrToolPolicyDenied) {
				t.Fatal("policy denials must match PetalFlow's typed error")
			}
			text := fmt.Sprintf("%v %+v", err, audit.list)
			if strings.Contains(text, secret) {
				t.Fatal("a refusal echoed its input")
			}
			if event := audit.last(); event.Kind != EventDenied || event.Payload["error_code"] != attempt.code {
				t.Fatalf("denial event: %+v", event)
			}
		})
	}
}

func TestApprovalsAreRecordedSingleUseAndBoundToTheirRequest(t *testing.T) {
	files := &fakeFiles{}
	config, err := ParseConfig(operatorConfig())
	if err != nil {
		t.Fatal(err)
	}
	approvals := NewMemoryApprovals(16)
	computer := build(t, config, files, approvals)
	ctx := withPolicy(tool.PolicyNeedsApproval)
	exec := ToolName + ".exec"
	status := map[string]any{"argv": []any{"/usr/bin/git", "status"}}
	diff := map[string]any{"argv": []any{"/usr/bin/git", "diff"}}
	// bound is the grant PetalFlow's tool node attaches after approval of
	// reference with args.
	bound := func(id, reference string, args map[string]any) context.Context {
		return tool.ContextWithApprovalGrant(ctx, tool.ApprovalGrant{
			ToolName: ToolName, ApprovalID: id, DecidedBy: "operator",
			Reference: reference, ArgumentsDigest: tool.ArgumentsDigest(reference, args),
		})
	}
	record := func(id, reference string, args map[string]any) {
		t.Helper()
		if err := approvals.Record(id, reference, tool.ArgumentsDigest(reference, args)); err != nil {
			t.Fatal(err)
		}
	}
	invoke := func(ctx context.Context, inputs map[string]any) string {
		_, err := computer.Invoke(ctx, "exec", inputs, nil)
		return code(err)
	}

	if ArgumentsDigest("exec", status) != tool.ArgumentsDigest(exec, status) {
		t.Fatal("the tool's digest must be PetalFlow's")
	}
	if got := invoke(bound("apr_forged", exec, status), status); got != CodeApprovalNotGranted {
		t.Fatalf("a grant no operator recorded: %q", got)
	}
	record("apr_read", ToolName+".read_file", status)
	if got := invoke(bound("apr_read", ToolName+".read_file", status), status); got != CodeApprovalNotGranted {
		t.Fatalf("a grant for read_file used for exec: %q", got)
	}
	if got := invoke(bound("apr_read", exec, status), status); got != CodeApprovalNotGranted {
		t.Fatalf("an approval recorded for read_file used for exec: %q", got)
	}

	record("apr_status", exec, status)
	legacy := tool.ContextWithApprovalGrant(ctx, tool.ApprovalGrant{ToolName: ToolName, ApprovalID: "apr_status"})
	if got := invoke(legacy, status); got != CodeApprovalNotGranted {
		t.Fatalf("an unbound legacy grant: %q", got)
	}
	if got := invoke(bound("apr_status", exec, status), diff); got != CodeApprovalNotGranted {
		t.Fatalf("a grant moved to other arguments: %q", got)
	}
	if got := invoke(bound("apr_status", exec, status), status); got != "" {
		t.Fatalf("an approval for exactly these arguments failed: %q", got)
	}
	if got := invoke(bound("apr_status", exec, status), status); got != CodeApprovalReplayed {
		t.Fatalf("a replayed approval: %q", got)
	}

	// A grant that matches its invocation but not the recorded approval was
	// not what the operator approved; the attempt spends the approval.
	record("apr_swapped", exec, status)
	if got := invoke(bound("apr_swapped", exec, diff), diff); got != CodeApprovalNotGranted {
		t.Fatalf("an approval for other arguments: %q", got)
	}
	if got := invoke(bound("apr_swapped", exec, status), status); got != CodeApprovalReplayed {
		t.Fatalf("a mismatched attempt must spend the approval: %q", got)
	}

	foreign := tool.ContextWithApprovalGrant(ctx, tool.ApprovalGrant{
		ToolName: "other_tool", ApprovalID: "apr_status", Reference: exec, ArgumentsDigest: tool.ArgumentsDigest(exec, status),
	})
	if got := invoke(foreign, status); got != CodeApprovalRequired {
		t.Fatalf("another tool's grant: %q", got)
	}
	if len(files.execs) != 1 {
		t.Fatalf("approvals let %d execs through", len(files.execs))
	}

	if err := approvals.Record("apr_any", exec, ""); err == nil {
		t.Fatal("an approval must be bound to its arguments")
	}
	full := NewMemoryApprovals(1)
	if err := full.Record("apr_a", exec, ArgumentsDigest("exec", status)); err != nil {
		t.Fatal(err)
	}
	if err := full.Record("apr_b", exec, ArgumentsDigest("exec", status)); err == nil {
		t.Fatal("a full store must refuse new approvals")
	}
	if err := approvals.Record("apr_status", exec, ArgumentsDigest("exec", status)); err == nil {
		t.Fatal("a used approval cannot be recorded again")
	}
}

func TestOnlyOperatorApprovedComputerRequestsAreRecorded(t *testing.T) {
	approvals := NewMemoryApprovals(16)
	decision := nodes.ToolApprovalDecisionApproved
	handler := RecordApprovals(func(_ context.Context, request any) (any, error) {
		return &nodes.ToolApprovalResponse{Decision: decision}, nil
	}, approvals)
	const digest = "sha256:approved"
	ask := func(id, reference, digest string) error {
		_, err := handler(context.Background(), &nodes.ToolApprovalRequest{ID: id, ToolName: ToolName, Reference: reference, ArgumentsDigest: digest})
		return err
	}
	for _, request := range [][3]string{
		{"apr_exec", ToolName + ".exec", digest},
		{"apr_other", "other_tool.run", digest},
	} {
		if err := ask(request[0], request[1], request[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := ask("apr_unbound", ToolName+".exec", ""); err == nil {
		t.Fatal("an approval request without an arguments digest must fail")
	}
	decision = nodes.ToolApprovalDecisionRejected
	if err := ask("apr_rejected", ToolName+".exec", digest); err != nil {
		t.Fatal(err)
	}
	if err := approvals.Claim(context.Background(), "apr_exec", ToolName+".exec", digest); err != nil {
		t.Fatalf("an approved request was not recorded with its digest: %v", err)
	}
	for _, id := range []string{"apr_other", "apr_unbound", "apr_rejected"} {
		if err := approvals.Claim(context.Background(), id, ToolName+".exec", digest); !errors.Is(err, ErrApprovalNotGranted) {
			t.Fatalf("%s: %v", id, err)
		}
	}
	pending := errors.New("pending")
	paused := RecordApprovals(func(context.Context, any) (any, error) { return nil, pending }, approvals)
	if _, err := paused(context.Background(), &nodes.ToolApprovalRequest{ID: "apr_wait", Reference: ToolName + ".exec"}); !errors.Is(err, pending) {
		t.Fatalf("a pending decision must pass through: %v", err)
	}
}

func TestArgumentsAreRestrictedPerCommand(t *testing.T) {
	config := operatorConfig()
	config["commands"] = []any{
		map[string]any{"program": "/usr/bin/git", "max_args": 4, "interpreter": true, "subcommands": []any{"status", "diff"}, "options": []any{"--short", "--stat", "-C"}},
		map[string]any{"program": "/usr/bin/cargo", "max_args": 3, "interpreter": true, "options": []any{"--release", "--locked"}, "deny_args": []any{"--release"}},
	}
	parsed, err := ParseConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	files := &fakeFiles{}
	computer := build(t, parsed, files, NewMemoryApprovals(16))
	ctx := withPolicy(tool.PolicyAllow)
	for name, argv := range map[string][]any{
		"subcommand not allowed": {"/usr/bin/git", "push"},
		"no subcommand":          {"/usr/bin/git"},
		"git -c before command":  {"/usr/bin/git", "-c", "core.pager=sh", "status"},
		"git config option":      {"/usr/bin/git", "status", "--config-env=x=y"},
		"git upload-pack":        {"/usr/bin/git", "diff", "--upload-pack=sh"},
		"git -C directory":       {"/usr/bin/git", "status", "-C", "/"},
		"cargo --config":         {"/usr/bin/cargo", "build", "--config", "x"},
		"cargo -Z":               {"/usr/bin/cargo", "build", "-Zunstable-options"},
		"operator denied":        {"/usr/bin/cargo", "build", "--release"},
		"abbreviated option":     {"/usr/bin/git", "diff", "--upload-p=sh"},
		"short alias":            {"/usr/bin/git", "diff", "-u"},
		"unlisted option":        {"/usr/bin/git", "status", "--porcelain"},
		"end of options":         {"/usr/bin/git", "status", "--"},
		"allowed but built-in":   {"/usr/bin/git", "status", "-C", "/"},
	} {
		if _, err := computer.Invoke(ctx, "exec", map[string]any{"argv": argv}, nil); code(err) != CodeCommandNotAllowed {
			t.Errorf("%s: %v", name, err)
		}
	}
	if files.calls() != 0 {
		t.Fatal("a restricted argument reached Tahiti")
	}
	for _, argv := range [][]any{
		{"/usr/bin/git", "status", "--short"}, {"/usr/bin/git", "diff", "--stat=10"},
		{"/usr/bin/cargo", "build", "--locked"}, {"/usr/bin/git", "diff", "main"},
	} {
		if _, err := computer.Invoke(ctx, "exec", map[string]any{"argv": argv}, nil); err != nil {
			t.Errorf("%v: %v", argv, err)
		}
	}
	for name, command := range map[string]map[string]any{
		"empty subcommand":  {"program": "/usr/bin/git", "subcommands": []any{""}},
		"option subcommand": {"program": "/usr/bin/git", "subcommands": []any{"-c"}},
		"empty deny":        {"program": "/usr/bin/git", "deny_args": []any{""}},
		"bad subcommands":   {"program": "/usr/bin/git", "subcommands": "status"},
		"non-option option": {"program": "/usr/bin/git", "options": []any{"status"}},
	} {
		broken := operatorConfig()
		broken["commands"] = []any{command}
		if _, err := ParseConfig(broken); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestTenantSpoofingAndScopeInjectionAreRefused(t *testing.T) {
	files := &fakeFiles{}
	computer := newTool(t, files)
	ctx := withPolicy(tool.PolicyAllow)
	for _, field := range []string{"tenant_id", "workspace_id", "sandbox_id", "scopes", "version", "env", "shell", "principal"} {
		inputs := map[string]any{"argv": []any{"/usr/bin/git", "status"}, field: "attacker"}
		if _, err := computer.Invoke(ctx, "exec", inputs, nil); code(err) != CodeInvalidInput {
			t.Errorf("%s: %v", field, err)
		}
		read := map[string]any{"path": "a", field: "attacker"}
		if _, err := computer.Invoke(ctx, "read_file", read, nil); code(err) != CodeInvalidInput {
			t.Errorf("read %s: %v", field, err)
		}
	}
	widened := map[string]any{"sandbox_id": "sbx_other", "commands": []any{map[string]any{"program": "/bin/sh"}}}
	if _, err := computer.Invoke(ctx, "exec", map[string]any{"argv": []any{"/usr/bin/git"}}, widened); code(err) != CodeInvalidInput {
		t.Errorf("invocation config must not override the operator's: %v", err)
	}
	if files.calls() != 0 {
		t.Fatal("a spoofed request reached Tahiti")
	}
}

func TestPathEscapeIsBlocked(t *testing.T) {
	files := &fakeFiles{}
	computer := newTool(t, files)
	ctx := withPolicy(tool.PolicyAllow)
	for _, path := range []string{"", "/etc/passwd", "..", "../escape", "src/../../x", "./src", "src//x", "src/", "a\x00b"} {
		for action, inputs := range map[string]map[string]any{
			"read_file":        {"path": path},
			"list_files":       {"path": path},
			"write_file":       {"path": path, "content": "x"},
			"create_directory": {"path": path},
			"exec":             {"argv": []any{"/usr/bin/git"}, "cwd": path},
		} {
			if _, err := computer.Invoke(ctx, action, inputs, nil); code(err) != CodeInvalidInput {
				t.Errorf("%s %q: %v", action, path, err)
			}
		}
	}
	if files.calls() != 0 {
		t.Fatal("an escaping path reached Tahiti")
	}
}

func TestBroadExecConfigurationIsRefused(t *testing.T) {
	for name, change := range map[string]func(map[string]any){
		"no commands":      func(c map[string]any) { c["commands"] = []any{} },
		"wildcard":         func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "*"}} },
		"relative program": func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "git"}} },
		"unclean program":  func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/usr/bin/../bin/sh"}} },
		"implicit shell":   func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/bin/bash"}} },
		"implicit env":     func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/usr/bin/env"}} },
		"too many args": func(c map[string]any) {
			c["commands"] = []any{map[string]any{"program": "/usr/bin/git", "max_args": 128}}
		},
		"timeout ceiling":   func(c map[string]any) { c["max_timeout_ms"] = 300001 },
		"no sandbox":        func(c map[string]any) { delete(c, "sandbox_id") },
		"bad sandbox":       func(c map[string]any) { c["sandbox_id"] = "../sbx" },
		"no actions":        func(c map[string]any) { c["actions"] = []any{} },
		"unknown action":    func(c map[string]any) { c["actions"] = []any{"exec", "destroy"} },
		"operator scopes":   func(c map[string]any) { c["scopes"] = []any{"admin"} },
		"runtime selection": func(c map[string]any) { c["runtime"] = "runc" },
		"tenant":            func(c map[string]any) { c["tenant_id"] = "other" },
		"implicit cargo":    func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/usr/bin/cargo"}} },
		"implicit make":     func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/usr/bin/make"}} },
		"git with writes":   func(c map[string]any) { c["commands"] = []any{map[string]any{"program": "/usr/bin/git"}} },
	} {
		config := operatorConfig()
		change(config)
		if _, err := ParseConfig(config); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	readOnly := func(command map[string]any) map[string]any {
		config := operatorConfig()
		config["actions"] = []any{"exec", "read_file", "list_files"}
		config["commands"] = []any{command}
		return config
	}
	if _, err := ParseConfig(readOnly(map[string]any{
		"program": "/usr/bin/git", "max_args": 2, "interpreter": false, "subcommands": []any{"status", "diff"},
	})); err != nil {
		t.Errorf("read-only git subcommands without workspace writes: %v", err)
	}
	if _, err := ParseConfig(readOnly(map[string]any{"program": "/bin/ls", "max_args": 2, "interpreter": false})); err != nil {
		t.Errorf("a plain program without workspace writes: %v", err)
	}
	for name, command := range map[string]map[string]any{
		"undeclared":           {"program": "/bin/ls"},
		"versioned python":     {"program": "/usr/bin/python3.12", "interpreter": false},
		"versioned gcc":        {"program": "/usr/bin/gcc-13", "interpreter": false},
		"mercurial":            {"program": "/usr/bin/hg", "interpreter": false},
		"git, any subcommand":  {"program": "/usr/bin/git", "interpreter": false},
		"git config":           {"program": "/usr/bin/git", "interpreter": false, "subcommands": []any{"status", "config"}},
		"git submodule update": {"program": "/usr/bin/git", "interpreter": false, "subcommands": []any{"submodule"}},
	} {
		if _, err := ParseConfig(readOnly(command)); err == nil {
			t.Errorf("read-only %s was accepted", name)
		}
	}
	writable := operatorConfig()
	writable["commands"] = []any{map[string]any{"program": "/bin/ls", "max_args": 2, "interpreter": false}}
	if _, err := ParseConfig(writable); err == nil {
		t.Error("with workspace writes, every program must acknowledge it can run written code")
	}
	explicit := operatorConfig()
	explicit["commands"] = []any{map[string]any{"program": "/bin/sh", "max_args": 2, "interpreter": true}}
	if _, err := ParseConfig(explicit); err != nil {
		t.Errorf("an explicitly allowed interpreter was refused: %v", err)
	}
}

func TestTheManifestIsValidClassifiedAndLLMCallable(t *testing.T) {
	computer := newTool(t, &fakeFiles{})
	manifest := computer.Manifest()
	encoded, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if result := tool.ValidateManifestJSON(encoded); result.HasErrors() {
		t.Fatalf("manifest diagnostics: %+v", result.Diagnostics)
	}
	for action, level := range map[string]tool.SideEffectLevel{
		"exec": tool.SideEffectSideEffect, "write_file": tool.SideEffectSideEffect,
		"create_directory": tool.SideEffectSideEffect, "read_file": tool.SideEffectReadOnly,
		"list_files": tool.SideEffectReadOnly,
	} {
		spec, ok := manifest.Actions[action]
		if !ok || spec.Safety == nil || spec.Safety.Level != level || spec.LLMCallable == nil || !*spec.LLMCallable {
			t.Errorf("%s: %+v", action, spec)
		}
		for input := range spec.Inputs {
			if input == "sandbox_id" || input == "scopes" || input == "tenant_id" {
				t.Errorf("%s exposes %s to the model", action, input)
			}
		}
	}
	if manifest.Transport.Type != tool.TransportTypeNative || manifest.Tool.Name != ToolName {
		t.Fatalf("manifest: %+v", manifest)
	}
	petal := computer.PetalTools()
	if len(petal) != len(manifest.Actions) || petal[0].Name() != ToolName+".create_directory" {
		t.Fatalf("PetalFlow tools: %d", len(petal))
	}
}

func TestTahitiFailuresAreReportedByStableKind(t *testing.T) {
	files := &fakeFiles{failWith: &tahiti.Error{Kind: tahiti.KindServer, Status: 403, Code: "forbidden"}}
	computer := newTool(t, files)
	audit := &events{}
	_, err := computer.Invoke(audit.context(withPolicy(tool.PolicyAllow)), "read_file", map[string]any{"path": "secret-token-value.txt"}, nil)
	if code(err) != CodeTahiti || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("tahiti refusal: %v", err)
	}
	if event := audit.last(); event.Kind != EventFailed || event.Payload["error_code"] != "server:forbidden" {
		t.Fatalf("failure event: %+v", event)
	}
	if strings.Contains(fmt.Sprintf("%v %+v", err, audit.list), secret) {
		t.Fatal("a failure echoed its input")
	}

	// A worker superseded by a resume is refused by Tahiti, not retried.
	stale := &fakeFiles{failWith: &tahiti.Error{Kind: tahiti.KindServer, Status: 409, Code: "stale_lease"}}
	_, err = newTool(t, stale).Invoke(audit.context(withPolicy(tool.PolicyAllow)), "list_files", map[string]any{}, nil)
	if code(err) != CodeTahiti || audit.last().Payload["error_code"] != "server:stale_lease" || stale.calls() != 1 {
		t.Fatalf("stale lease: %v %+v", err, audit.last())
	}
}
