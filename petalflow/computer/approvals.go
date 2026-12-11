package computer

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/petal-labs/petalflow/nodes"
	"github.com/petal-labs/petalflow/runtime"
)

// Approval failures.
var (
	// ErrApprovalNotGranted means no operator approved this approval ID for
	// this action and these arguments.
	ErrApprovalNotGranted = errors.New("approval not granted for this request")
	// ErrApprovalReplayed means the approval was already used.
	ErrApprovalReplayed = errors.New("approval already used")
)

// ApprovalStore holds the approvals operators granted. PetalFlow binds a
// grant to its reference and arguments digest, and the store checks that
// binding against what the operator approved: Claim succeeds once, and only
// for an approval recorded for this exact reference ("computer.exec") and
// arguments digest (see ArgumentsDigest). A claim with other arguments
// spends the approval. A deployment that resumes runs across workers
// supplies a durable store backed by its approval records.
type ApprovalStore interface {
	Claim(ctx context.Context, approvalID, reference, requestDigest string) error
}

type approval struct {
	reference string
	digest    string
	used      bool
}

// MemoryApprovals is a bounded in-process ApprovalStore. When full it
// refuses new approvals rather than forgetting used ones, which would let
// them be recorded and used again.
type MemoryApprovals struct {
	mu        sync.Mutex
	limit     int
	approvals map[string]*approval
}

// NewMemoryApprovals creates a store holding at most limit approvals.
func NewMemoryApprovals(limit int) *MemoryApprovals {
	return &MemoryApprovals{limit: limit, approvals: map[string]*approval{}}
}

// Record stores an operator's approval of approvalID for reference and
// the arguments with argumentsDigest (see ArgumentsDigest).
func (m *MemoryApprovals) Record(approvalID, reference, argumentsDigest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if approvalID == "" || !strings.HasPrefix(reference, ToolName+".") || argumentsDigest == "" {
		return errors.New("an approval needs an ID, a computer reference, and an arguments digest")
	}
	if _, seen := m.approvals[approvalID]; seen {
		return errors.New("approval ID already recorded")
	}
	if len(m.approvals) >= m.limit {
		return errors.New("approval store is full")
	}
	m.approvals[approvalID] = &approval{reference: reference, digest: argumentsDigest}
	return nil
}

// Claim implements ApprovalStore.
func (m *MemoryApprovals) Claim(_ context.Context, approvalID, reference, argumentsDigest string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	recorded, found := m.approvals[approvalID]
	switch {
	case !found || recorded.reference != reference:
		return ErrApprovalNotGranted
	case recorded.used:
		return ErrApprovalReplayed
	}
	recorded.used = true
	if recorded.digest != argumentsDigest {
		return ErrApprovalNotGranted
	}
	return nil
}

// RecordApprovals wraps PetalFlow's tool-approval handler: when an operator
// approves a computer request, its approval ID is recorded for the exact
// reference and arguments digest it was requested for. An approved request
// without a digest cannot be bound, so it fails. Install the result with
// runtime.ContextWithToolApprovalHandler.
func RecordApprovals(handler runtime.ToolApprovalHandler, store *MemoryApprovals) runtime.ToolApprovalHandler {
	return func(ctx context.Context, request any) (any, error) {
		response, err := handler(ctx, request)
		if err != nil {
			return response, err
		}
		asked, isRequest := request.(*nodes.ToolApprovalRequest)
		decided, isResponse := response.(*nodes.ToolApprovalResponse)
		if !isRequest || !isResponse || !decided.Approved() || !strings.HasPrefix(asked.Reference, ToolName+".") {
			return response, nil
		}
		if err := store.Record(asked.ID, asked.Reference, asked.ArgumentsDigest); err != nil {
			return nil, err
		}
		return response, nil
	}
}
