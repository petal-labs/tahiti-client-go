package lifecycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// BindingVersion is the schema version of a Binding. A binding with any
// other version is refused rather than guessed at.
const BindingVersion = 1

// Bounds on one binding, so a corrupt or hostile record cannot grow without
// limit.
const (
	maxBindingClaims = 1024
	maxBindingBytes  = 256 << 10
	maxNodeIDBytes   = 256
)

// Binding errors.
var (
	// ErrBindingNotFound means the run has no binding: it never ran under a
	// Guard.
	ErrBindingNotFound = errors.New("tahiti run binding not found")
	// ErrBindingExists means a Guard already started this run; continue it
	// with Resume.
	ErrBindingExists = errors.New("tahiti run binding already exists; use Resume")
	// ErrBindingConflict means the binding changed since it was read.
	ErrBindingConflict = errors.New("tahiti run binding changed concurrently")
	// ErrBindingVersion means the binding was written by another schema
	// version.
	ErrBindingVersion = errors.New("unsupported tahiti run binding version")
	// ErrResumeConflict means another resume of the run won: this one made
	// no claim and changed nothing.
	ErrResumeConflict = errors.New("another resume of this run won")
	// ErrSuperseded means a later resume or sweep took the run over, so this
	// worker must not claim or act.
	ErrSuperseded = errors.New("tahiti run was resumed elsewhere")
)

// Binding maps a PetalFlow run to its Tahiti claims. It is the bridge's
// checkpoint, kept beside PetalFlow's own: PetalFlow's run store has no
// compare-and-swap, and its envelope is reachable by nodes and model
// output, so neither can decide which worker may act.
//
// Each Resume or Sweep advances Generation by compare-and-swap, and each
// generation claims under its own key, so a resumed run never reuses the
// lease of the worker it replaced. The binding holds claim keys' inputs,
// never leases or credentials: a lease is authorization the server checks,
// not state the bridge can restore.
type Binding struct {
	Version int    `json:"version"`
	RunID   string `json:"run_id"`
	// Generation is the worker generation allowed to act.
	Generation uint64 `json:"generation"`
	// Revision increases with every successful Swap.
	Revision uint64        `json:"revision"`
	Claims   []ClaimRecord `json:"claims"`
}

// ClaimRecord is one claim an acquire node made, or was about to make, in
// one generation. It is written before the claim is made, so a worker that
// crashes between the two leaves a record that Resume and Sweep release.
type ClaimRecord struct {
	NodeID     string `json:"node_id"`
	SandboxID  string `json:"sandbox_id"`
	Generation uint64 `json:"generation"`
	// Wanted means the run holds this sandbox at its checkpoint, so Resume
	// claims it again. A release node or a completed run clears it.
	Wanted bool `json:"wanted"`
	// Released means Tahiti confirmed this generation's claim released.
	Released bool `json:"released"`
}

// BindingStore persists bindings. Swap is compare-and-swap: it replaces the
// stored binding with next only if the stored revision is still
// previous.Revision, and next.Revision is previous.Revision + 1. A
// deployment that resumes runs on other workers supplies a durable store
// with that guarantee, such as a database row updated where revision
// matches.
type BindingStore interface {
	Load(ctx context.Context, runID string) (Binding, error)
	Create(ctx context.Context, binding Binding) error
	Swap(ctx context.Context, previous, next Binding) error
}

// EncodeBinding validates and encodes a binding for storage.
func EncodeBinding(binding Binding) ([]byte, error) {
	if err := binding.validate(); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(binding)
	if err != nil || len(encoded) > maxBindingBytes {
		return nil, errors.New("tahiti run binding is too large")
	}
	return encoded, nil
}

// DecodeBinding decodes a stored binding strictly: unknown fields, trailing
// data, another schema version, and inconsistent claims all fail.
func DecodeBinding(encoded []byte) (Binding, error) {
	var binding Binding
	if len(encoded) > maxBindingBytes {
		return Binding{}, errors.New("tahiti run binding is too large")
	}
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(encoded, &probe); err != nil {
		return Binding{}, errors.New("tahiti run binding is malformed")
	}
	if probe.Version != BindingVersion {
		return Binding{}, fmt.Errorf("%w %d", ErrBindingVersion, probe.Version)
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&binding); err != nil {
		return Binding{}, errors.New("tahiti run binding is malformed")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Binding{}, errors.New("tahiti run binding has trailing data")
	}
	if err := binding.validate(); err != nil {
		return Binding{}, err
	}
	return binding, nil
}

func (b Binding) validate() error {
	if b.Version != BindingVersion {
		return fmt.Errorf("%w %d", ErrBindingVersion, b.Version)
	}
	if b.RunID == "" || len(b.RunID) > maxNodeIDBytes || b.Generation == 0 || b.Revision == 0 ||
		len(b.Claims) > maxBindingClaims {
		return errors.New("tahiti run binding is invalid")
	}
	for _, claim := range b.Claims {
		if claim.NodeID == "" || len(claim.NodeID) > maxNodeIDBytes || !validIdentifier(claim.SandboxID) ||
			claim.Generation == 0 || claim.Generation > b.Generation {
			return errors.New("tahiti run binding has an invalid claim")
		}
	}
	return nil
}

// clone copies a binding so a mutation never aliases a stored one.
func (b Binding) clone() Binding {
	b.Claims = append([]ClaimRecord(nil), b.Claims...)
	return b
}

// record returns the index of the claim for node in generation, adding it
// if absent.
func (b *Binding) record(nodeID, sandboxID string, generation uint64) int {
	for index, claim := range b.Claims {
		if claim.NodeID == nodeID && claim.Generation == generation {
			return index
		}
	}
	b.Claims = append(b.Claims, ClaimRecord{NodeID: nodeID, SandboxID: sandboxID, Generation: generation})
	return len(b.Claims) - 1
}

// wanted lists the nodes whose latest claim the run still holds.
func (b Binding) wanted() map[string]bool {
	latest := map[string]ClaimRecord{}
	for _, claim := range b.Claims {
		if current, seen := latest[claim.NodeID]; !seen || claim.Generation > current.Generation {
			latest[claim.NodeID] = claim
		}
	}
	held := map[string]bool{}
	for node, claim := range latest {
		if claim.Wanted {
			held[node] = true
		}
	}
	return held
}

// MemoryBindings is a bounded in-process BindingStore. It stores encoded
// bindings, so every Load decodes and checks them as a durable store would.
type MemoryBindings struct {
	mu       sync.Mutex
	limit    int
	bindings map[string][]byte
}

// NewMemoryBindings creates a store holding at most limit runs. When full
// it refuses new runs rather than forgetting old ones, which could let a
// forgotten run start again at generation one.
func NewMemoryBindings(limit int) *MemoryBindings {
	return &MemoryBindings{limit: limit, bindings: map[string][]byte{}}
}

// Load implements BindingStore.
func (m *MemoryBindings) Load(_ context.Context, runID string) (Binding, error) {
	m.mu.Lock()
	encoded, found := m.bindings[runID]
	m.mu.Unlock()
	if !found {
		return Binding{}, ErrBindingNotFound
	}
	return DecodeBinding(encoded)
}

// Create implements BindingStore.
func (m *MemoryBindings) Create(_ context.Context, binding Binding) error {
	encoded, err := EncodeBinding(binding)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, found := m.bindings[binding.RunID]; found {
		return ErrBindingExists
	}
	if len(m.bindings) >= m.limit {
		return errors.New("tahiti run binding store is full")
	}
	m.bindings[binding.RunID] = encoded
	return nil
}

// Swap implements BindingStore.
func (m *MemoryBindings) Swap(_ context.Context, previous, next Binding) error {
	if next.RunID != previous.RunID || next.Revision != previous.Revision+1 {
		return errors.New("a binding swap must advance one revision of the same run")
	}
	encoded, err := EncodeBinding(next)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, found := m.bindings[previous.RunID]
	if !found {
		return ErrBindingNotFound
	}
	current, err := DecodeBinding(stored)
	if err != nil {
		return err
	}
	if current.Revision != previous.Revision {
		return ErrBindingConflict
	}
	m.bindings[next.RunID] = encoded
	return nil
}
