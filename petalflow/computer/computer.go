// Package computer exposes Tahiti exec and file operations to PetalFlow
// agents as one governed native tool, "computer" (ADR-040).
//
// Every invocation passes, in order, before anything reaches Tahiti:
//  1. the operator's configuration: the action must be enabled, and exec
//     must name an allowed program by exact absolute path within its
//     argument limit;
//  2. a closed input schema: identity, sandbox, scope, and environment
//     fields are refused, and paths must be workspace-relative;
//  3. PetalFlow tool policy, which must be installed (fail closed) and must
//     allow the action, or require approval and carry a grant that an
//     operator approved for this exact action, used only once;
//  4. the Tahiti client's own protocol validation.
//
// The sandbox and scopes come from configuration and the action, never from
// the model, and Tahiti authorizes the request again by the client's mutual
// TLS identity and lease.
package computer

import (
	"context"
	"errors"
	"fmt"

	"github.com/petal-labs/petalflow/runtime"
	"github.com/petal-labs/petalflow/tool"
	lifecycle "github.com/petal-labs/tahiti-client-go/petalflow"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// ToolName is the registered tool; actions are referenced as computer.exec.
const ToolName = "computer"

// Audit events, emitted through the PetalFlow runtime emitter.
const (
	EventDenied    runtime.EventKind = "tahiti.computer.denied"
	EventCompleted runtime.EventKind = "tahiti.computer.completed"
	EventFailed    runtime.EventKind = "tahiti.computer.failed"
)

// Stable error codes.
const (
	CodeActionDisabled      = "action_disabled"
	CodeInvalidInput        = "invalid_input"
	CodeCommandNotAllowed   = "command_not_allowed"
	CodePolicyUnavailable   = "policy_unavailable"
	CodePolicyDenied        = "policy_denied"
	CodeApprovalRequired    = "approval_required"
	CodeApprovalNotGranted  = "approval_not_granted"
	CodeApprovalReplayed    = "approval_replayed"
	CodeApprovalUnavailable = "approval_unavailable"
	CodeLeaseUnavailable    = "lease_unavailable"
	CodeTahiti              = "tahiti_error"
)

// Error is a refusal or failure. It names a stable code, and for Tahiti
// failures the client's stable kind, never the invocation's inputs.
type Error struct {
	Code   string
	Detail string
	cause  error
}

func (e *Error) Error() string {
	if e.Detail != "" {
		return "computer " + e.Code + ": " + e.Detail
	}
	return "computer " + e.Code
}

// Unwrap exposes PetalFlow's typed policy errors to errors.Is.
func (e *Error) Unwrap() error { return e.cause }

// Files is the part of the Tahiti client the tool uses; *client.Client
// satisfies it. Every call names the lease it acts under (protocol 1.6).
type Files interface {
	Exec(ctx context.Context, leaseID string, request tahiti.ExecRequest) (*tahiti.ExecResult, error)
	ReadFile(ctx context.Context, leaseID string, request tahiti.FileReadRequest) (tahiti.FileReadResult, error)
	ListFiles(ctx context.Context, leaseID string, request tahiti.FileListRequest) (tahiti.FileListing, error)
	WriteFile(ctx context.Context, leaseID string, request tahiti.FileWriteRequest, content []byte) (tahiti.FileWriteResult, error)
	CreateDirectory(ctx context.Context, leaseID string, request tahiti.DirectoryCreateRequest) (tahiti.DirectoryCreateResult, error)
}

var _ Files = (*tahiti.Client)(nil)

// leased binds one invocation's lease to every call it makes.
type leased struct {
	files Files
	lease string
}

func (l leased) Exec(ctx context.Context, request tahiti.ExecRequest) (*tahiti.ExecResult, error) {
	return l.files.Exec(ctx, l.lease, request)
}

func (l leased) ReadFile(ctx context.Context, request tahiti.FileReadRequest) (tahiti.FileReadResult, error) {
	return l.files.ReadFile(ctx, l.lease, request)
}

func (l leased) ListFiles(ctx context.Context, request tahiti.FileListRequest) (tahiti.FileListing, error) {
	return l.files.ListFiles(ctx, l.lease, request)
}

func (l leased) WriteFile(ctx context.Context, request tahiti.FileWriteRequest, content []byte) (tahiti.FileWriteResult, error) {
	return l.files.WriteFile(ctx, l.lease, request, content)
}

func (l leased) CreateDirectory(ctx context.Context, request tahiti.DirectoryCreateRequest) (tahiti.DirectoryCreateResult, error) {
	return l.files.CreateDirectory(ctx, l.lease, request)
}

// Tool is the governed computer tool. It implements PetalFlow's NativeTool.
type Tool struct {
	config    Config
	files     Files
	approvals ApprovalStore
	actions   map[string]action
	// leases finds the lease the run holds on a sandbox.
	leases func(ctx context.Context, sandboxID string) (string, bool)
}

// action builds one operation: it validates inputs into a call that, when
// run, performs the Tahiti request.
type action struct {
	spec  tool.ActionSpec
	build func(Config, inputs) (func(context.Context, leased) (map[string]any, error), error)
}

// New creates the tool from operator configuration.
func New(config Config, files Files, approvals ApprovalStore) (*Tool, error) {
	if files == nil || approvals == nil {
		return nil, errors.New("the computer tool needs a Tahiti client and an approval store")
	}
	return &Tool{config: config, files: files, approvals: approvals, actions: actions(), leases: lifecycle.LeaseFor}, nil
}

// Name implements tool.NativeTool.
func (t *Tool) Name() string { return ToolName }

// Invoke implements tool.NativeTool. Registration config cannot change an
// invocation: the operator's configuration was fixed by New.
func (t *Tool) Invoke(ctx context.Context, name string, raw map[string]any, config map[string]any) (map[string]any, error) {
	audit := auditTrail{ctx: ctx, action: name, sandboxID: t.config.SandboxID}
	selected, known := t.actions[name]
	if !known || !t.config.enabled(name) {
		return nil, audit.deny(&Error{Code: CodeActionDisabled})
	}
	if len(config) != 0 {
		return nil, audit.deny(&Error{Code: CodeInvalidInput})
	}
	call, err := selected.build(t.config, inputs(raw))
	if err != nil {
		var refusal *Error
		if errors.As(err, &refusal) {
			return nil, audit.deny(refusal)
		}
		return nil, audit.deny(&Error{Code: CodeInvalidInput})
	}
	audit.digest = ArgumentsDigest(name, raw)
	// The lease comes from the run under the lifecycle Guard, never from
	// the model or the envelope. Without one nothing is sent, and no
	// approval is spent.
	lease, held := t.leases(ctx, t.config.SandboxID)
	if !held {
		return nil, audit.deny(&Error{Code: CodeLeaseUnavailable})
	}
	if err := t.authorize(ctx, &audit, selected.spec); err != nil {
		return nil, audit.deny(err)
	}
	outputs, err := call(ctx, leased{files: t.files, lease: lease})
	if err != nil {
		return nil, audit.fail(err)
	}
	audit.emit(EventCompleted, "")
	return outputs, nil
}

// authorize applies PetalFlow tool policy, failing closed when none is
// installed, and consumes an approval grant when the policy requires one.
func (t *Tool) authorize(ctx context.Context, audit *auditTrail, spec tool.ActionSpec) *Error {
	evaluator, installed := tool.PolicyEvaluatorFromContext(ctx)
	if !installed {
		return &Error{Code: CodePolicyUnavailable, cause: tool.ErrToolPolicyDenied}
	}
	reference := ToolName + "." + audit.action
	var decision tool.PolicyDecision
	if classified, ok := evaluator.(tool.ClassifiedPolicyEvaluator); ok && spec.Safety != nil {
		decision = classified.EvaluatePolicyClassified(reference, *spec.Safety)
	} else {
		decision = evaluator.EvaluatePolicy(reference)
	}
	audit.decision = string(decision)
	switch decision {
	case tool.PolicyAllow:
		return nil
	case tool.PolicyNeedsApproval:
		grant, granted := tool.ApprovalGrantForTool(ctx, ToolName)
		if !granted || grant.ApprovalID == "" {
			return &Error{Code: CodeApprovalRequired, cause: tool.ErrToolApprovalRequired}
		}
		audit.approvalID = grant.ApprovalID
		// Only a grant bound to exactly this invocation counts: a legacy
		// grant, or one moved from other arguments, never reaches the store.
		if _, bound := tool.ApprovalGrantForInvocation(ctx, reference, audit.digest); !bound {
			return &Error{Code: CodeApprovalNotGranted, cause: tool.ErrToolApprovalRequired}
		}
		switch err := t.approvals.Claim(ctx, grant.ApprovalID, reference, audit.digest); {
		case errors.Is(err, ErrApprovalReplayed):
			return &Error{Code: CodeApprovalReplayed, cause: tool.ErrToolApprovalRequired}
		case errors.Is(err, ErrApprovalNotGranted):
			return &Error{Code: CodeApprovalNotGranted, cause: tool.ErrToolApprovalRequired}
		case err != nil:
			return &Error{Code: CodeApprovalUnavailable, cause: tool.ErrToolApprovalRequired}
		}
		return nil
	}
	return &Error{Code: CodePolicyDenied, cause: tool.ErrToolPolicyDenied}
}

// ArgumentsDigest identifies an invocation's arguments for audit and
// approval binding without recording them. It is PetalFlow's
// tool.ArgumentsDigest for the action's reference ("computer.exec"), so it
// equals the arguments_digest of PetalFlow's approval requests and events.
func ArgumentsDigest(action string, raw map[string]any) string {
	return tool.ArgumentsDigest(ToolName+"."+action, raw)
}

// auditTrail emits one event per invocation. Events carry the action,
// sandbox, policy decision, approval ID, and argument digest, never the
// arguments or Tahiti's error text. The lifecycle Guard fills in the run ID.
type auditTrail struct {
	ctx        context.Context
	action     string
	sandboxID  string
	decision   string
	approvalID string
	digest     string
}

func (a *auditTrail) emit(kind runtime.EventKind, errorCode string) {
	event := runtime.NewEvent(kind, "").
		WithPayload("tool_name", ToolName).
		WithPayload("action", a.action).
		WithPayload("sandbox_id", a.sandboxID).
		WithPayload("decision", a.decision).
		WithPayload("arguments_digest", a.digest)
	if a.approvalID != "" {
		event = event.WithPayload("approval_id", a.approvalID)
	}
	if errorCode != "" {
		event = event.WithPayload("error_code", errorCode)
	}
	runtime.EmitterFromContext(a.ctx)(event)
}

func (a *auditTrail) deny(err *Error) error {
	a.emit(EventDenied, err.Code)
	return err
}

func (a *auditTrail) fail(err error) error {
	detail := "unexpected"
	var failure *tahiti.Error
	switch {
	case errors.As(err, &failure) && failure.Kind == tahiti.KindServer:
		detail = fmt.Sprintf("server:%s", failure.Code)
	case errors.As(err, &failure):
		detail = string(failure.Kind)
	case errors.Is(err, context.Canceled):
		detail = string(tahiti.KindCancelled)
	case errors.Is(err, context.DeadlineExceeded):
		detail = string(tahiti.KindTimeout)
	}
	a.emit(EventFailed, detail)
	return &Error{Code: CodeTahiti, Detail: detail, cause: err}
}
