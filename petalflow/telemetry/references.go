package telemetry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// MinReferenceKeyBytes is the shortest accepted reference key.
const MinReferenceKeyBytes = 32

const (
	referenceDomain = "tahiti.telemetry.v1"
	referenceBytes  = 16
)

// ReferenceKind names what a reference stands for. Each kind is a separate
// HMAC domain.
type ReferenceKind string

// Reference kinds of schema v1.
const (
	ReferenceRun      ReferenceKind = "run"
	ReferenceSandbox  ReferenceKind = "sandbox"
	ReferenceRequest  ReferenceKind = "request"
	ReferenceApproval ReferenceKind = "approval"
	ReferenceArtifact ReferenceKind = "artifact"
)

// References turns identifiers into keyed references, ref:<kind>:<32 hex>,
// computed exactly as the Rust tahiti-telemetry crate computes them, so
// events from both sides correlate in a shared backend without carrying
// real IDs.
//
// Every reference is scoped so that equal IDs in different tenants never
// share one: a run (unique per deployment, since a Guard refuses to reuse a
// run ID) has an empty scope, and sandbox, request, and approval references
// are scoped by their run.
type References struct {
	key []byte
}

// NewReferences creates references from a deployment key.
func NewReferences(key []byte) (*References, error) {
	if len(key) < MinReferenceKeyBytes {
		return nil, errors.New("tahiti telemetry reference key is too short")
	}
	return &References{key: append([]byte(nil), key...)}, nil
}

// Reference returns the reference for one identifier within one scope.
func (r *References) Reference(kind ReferenceKind, scope, value string) string {
	mac := hmac.New(sha256.New, r.key)
	// Each field is length-prefixed, so no choice of scope and value can
	// produce the same input as another.
	for _, field := range []string{referenceDomain, string(kind), scope, value} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		mac.Write(length[:])
		mac.Write([]byte(field))
	}
	return "ref:" + string(kind) + ":" + hex.EncodeToString(mac.Sum(nil)[:referenceBytes])
}

// String never shows the key.
func (r *References) String() string { return "References{redacted}" }
