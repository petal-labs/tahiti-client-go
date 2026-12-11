// Package lifecycle provides deterministic PetalFlow graph nodes that acquire
// and release a Tahiti sandbox, and a Guard that releases every claim a run
// made on every terminal path (ADR-039).
//
// Runs are fenced by lease (ADR-041): each Run or Resume is one worker
// generation with its own claims and leases, so a resumed run never acts
// under the lease of the worker it replaced.
//
// The nodes are graph lifecycle nodes, never agent tools: they register with
// IsTool false, take their sandbox, image, and scopes only from the graph
// definition, and ignore envelope variables, so model output cannot create,
// destroy, or reshape a sandbox. Nothing here selects a runtime or changes
// policy; the protocol has no field for either. PetalFlow stays
// authoritative for runs, policy, and approvals (ADR-002).
package lifecycle

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// Node types registered with PetalFlow.
const (
	AcquireType = "tahiti.sandbox.acquire"
	ReleaseType = "tahiti.sandbox.release"
)

// Runtime events that the nodes and the Guard emit, each carrying the
// PetalFlow run ID and node ID.
const (
	EventAcquired      = "tahiti.sandbox.acquired"
	EventAcquireFailed = "tahiti.sandbox.acquire_failed"
	EventReleased      = "tahiti.sandbox.released"
	EventReleaseFailed = "tahiti.sandbox.release_failed"
)

// Sandboxes is the part of the Tahiti client the lifecycle uses;
// *client.Client satisfies it.
type Sandboxes interface {
	CreateSandbox(ctx context.Context, idempotencyKey string, spec tahiti.SandboxSpec) (tahiti.SandboxClaim, error)
	ReleaseSandbox(ctx context.Context, idempotencyKey, sandboxID string) (tahiti.SandboxStatus, error)
}

var _ Sandboxes = (*tahiti.Client)(nil)

// ErrNoRun is returned when a node runs outside a PetalFlow run, which would
// leave its claim without a run to release it.
var ErrNoRun = errors.New("tahiti sandbox lifecycle requires a PetalFlow run ID")

// ClaimKey is the idempotency key for the claim an acquire node makes in
// one generation of a run. Retries within a generation reuse one claim. A
// resume is a new generation with a new key, because Tahiti replays a key's
// original lease even after it was released or expired: reusing it would
// hand the resumed worker a lease that can no longer act, or share a live
// one with the worker it replaced. The digest bounds the key to the
// protocol's character set and length.
func ClaimKey(runID, acquireNodeID string, generation uint64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], generation)
	digest := sha256.Sum256([]byte(runID + "\x00" + acquireNodeID + "\x00" + string(counter[:])))
	return "pf." + hex.EncodeToString(digest[:])
}

// AcquireConfig is an acquire node's complete configuration. It comes from
// the graph definition only.
type AcquireConfig struct {
	SandboxID string
	Image     string
	Scopes    []string
}

// ReleaseConfig names the acquire node whose claim a release node releases.
type ReleaseConfig struct {
	Acquire string
}

// ParseAcquireConfig reads a graph definition's acquire config. Its keys are
// closed: a runtime, policy, privilege, or any other key fails, so a graph
// cannot ask for something the lifecycle does not govern.
func ParseAcquireConfig(config map[string]any) (AcquireConfig, error) {
	if err := closedKeys(config, "sandbox_id", "image", "scopes"); err != nil {
		return AcquireConfig{}, err
	}
	sandboxID, okID := config["sandbox_id"].(string)
	image, okImage := config["image"].(string)
	if !okID || !okImage || !validIdentifier(sandboxID) || !validImage(image) {
		return AcquireConfig{}, errors.New("acquire needs a sandbox_id identifier and an image")
	}
	parsed := AcquireConfig{SandboxID: sandboxID, Image: image, Scopes: []string{}}
	if raw, present := config["scopes"]; present {
		scopes, ok := stringList(raw)
		if !ok || len(scopes) > 32 {
			return AcquireConfig{}, errors.New("acquire scopes must be at most 32 strings")
		}
		parsed.Scopes = scopes
	}
	return parsed, nil
}

// ParseReleaseConfig reads a graph definition's release config.
func ParseReleaseConfig(config map[string]any) (ReleaseConfig, error) {
	if err := closedKeys(config, "acquire"); err != nil {
		return ReleaseConfig{}, err
	}
	acquire, ok := config["acquire"].(string)
	if !ok || acquire == "" || len(acquire) > 256 {
		return ReleaseConfig{}, errors.New("release needs the acquire node ID")
	}
	return ReleaseConfig{Acquire: acquire}, nil
}

func closedKeys(config map[string]any, allowed ...string) error {
	for key := range config {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("unsupported sandbox lifecycle config key %q", key)
		}
	}
	return nil
}

func stringList(raw any) ([]string, bool) {
	switch values := raw.(type) {
	case []string:
		return slices.Clone(values), true
	case []any:
		list := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			list = append(list, text)
		}
		return list, true
	}
	return nil, false
}

func validIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, char := range []byte(value) {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validImage(image string) bool {
	if len(image) == 0 || len(image) > 512 {
		return false
	}
	for _, char := range []byte(image) {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}
