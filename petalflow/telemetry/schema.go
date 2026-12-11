package telemetry

import (
	"strings"

	"github.com/petal-labs/petalflow/runtime"

	lifecycle "github.com/petal-labs/tahiti-client-go/petalflow"
	"github.com/petal-labs/tahiti-client-go/petalflow/computer"
)

// SchemaVersion is the Tahiti telemetry schema version, shared with the
// Rust tahiti-telemetry crate.
const SchemaVersion = 1

// Attribute keys of schema v1. A Tahiti span carries no other attribute.
const (
	AttrSchemaVersion  = "tahiti.schema_version"
	AttrEventID        = "tahiti.event.id"
	AttrCategory       = "tahiti.event.category"
	AttrName           = "tahiti.event.name"
	AttrOutcome        = "tahiti.event.outcome"
	AttrRunRef         = "tahiti.run.ref"
	AttrSandboxRef     = "tahiti.sandbox.ref"
	AttrApprovalRef    = "tahiti.approval.ref"
	AttrReason         = "tahiti.reason"
	AttrAction         = "tahiti.action"
	AttrPolicyDecision = "tahiti.policy.decision"
	AttrGeneration     = "tahiti.generation"
)

// Outcomes of schema v1.
const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeFailure = "failure"
)

const maxCodeBytes = 64

// mapping is the schema v1 category and qualified name of one PetalFlow
// event kind.
type mapping struct {
	category string
	name     string
}

// mappings is the closed set of Tahiti events this handler traces. Kinds
// come from the emitting packages, so renaming one breaks the build here.
var mappings = map[runtime.EventKind]mapping{
	lifecycle.EventAcquired:      {"sandbox", "sandbox.acquired"},
	lifecycle.EventAcquireFailed: {"sandbox", "sandbox.acquire_failed"},
	lifecycle.EventReleased:      {"sandbox", "sandbox.released"},
	lifecycle.EventReleaseFailed: {"sandbox", "sandbox.release_failed"},
	computer.EventCompleted:      {"command", "command.completed"},
	computer.EventFailed:         {"command", "command.failed"},
	computer.EventDenied:         {"policy", "policy.denied"},
}

// outcome follows from the name, as in the Rust crate.
func outcome(name string) string {
	switch {
	case strings.HasSuffix(name, "denied"), strings.HasSuffix(name, "blocked"):
		return OutcomeDenied
	case strings.HasSuffix(name, "failed"):
		return OutcomeFailure
	}
	return OutcomeSuccess
}

// code accepts a stable code: 1 to 64 bytes of lowercase letters, digits,
// and _ . : -. Free text, URLs, paths, and addresses fail.
func code(value any) (string, bool) {
	text, ok := value.(string)
	if !ok || text == "" || len(text) > maxCodeBytes {
		return "", false
	}
	for _, r := range text {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("_.:-", r)) {
			return "", false
		}
	}
	return text, true
}

// identifier accepts a non-empty identifier string to reference.
func identifier(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok && text != "" && len(text) <= 256
}
