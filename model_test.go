package protocolfixture

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"testing"
)

func readFixture[T any](t *testing.T, name string) T {
	t.Helper()
	payload, err := os.ReadFile("protocol/fixtures/" + name)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var value T
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("fixture must contain one JSON value: %v", err)
	}
	return value
}

func TestGeneratedModelsReadGoldenProtocolValues(t *testing.T) {
	spec := readFixture[SandboxSpec](t, "sandbox-spec.json")
	if spec.Version.Major != 1 || spec.Version.Minor != 0 || spec.SandboxId != "sbx_01" {
		t.Fatalf("unexpected sandbox spec: %#v", spec)
	}
	if len(spec.Scopes) != 2 || spec.Scopes[1] != "network.egress" {
		t.Fatalf("unexpected sandbox scopes: %#v", spec.Scopes)
	}

	status := readFixture[SandboxStatus](t, "sandbox-status.json")
	if status.State != Ready {
		t.Fatalf("unexpected sandbox state: %q", status.State)
	}

	lease := readFixture[Lease](t, "lease.json")
	if lease.LeaseId != "lease_01" || lease.ExpiresAtUnixMs != 1_794_787_200_000 {
		t.Fatalf("unexpected lease: %#v", lease)
	}

	claim := readFixture[SandboxClaim](t, "sandbox-claim.json")
	if claim.LeaseId != "lease_01" || claim.State != Ready || claim.ExpiresAtUnixMs != 1_794_787_200_000 {
		t.Fatalf("unexpected sandbox claim: %#v", claim)
	}

	execRequest := readFixture[ExecRequest](t, "exec-request.json")
	if len(execRequest.Argv) != 2 || execRequest.Argv[1] != "hello" ||
		execRequest.Cwd == nil || *execRequest.Cwd != "src" {
		t.Fatalf("unexpected exec request: %#v", execRequest)
	}

	execResult := readFixture[ExecResult](t, "exec-result.json")
	if execResult.Version.Major != 1 || execResult.Version.Minor != 9 ||
		execResult.Termination != Exited || execResult.ExitCode == nil || *execResult.ExitCode != 0 ||
		string(execResult.Stdout) != "hello\n" || len(execResult.Stderr) != 0 ||
		execResult.StdoutTruncated || execResult.StderrTruncated || execResult.DurationMs != 12 {
		t.Fatalf("unexpected exec result: %#v", execResult)
	}

	readRequest := readFixture[FileReadRequest](t, "file-read-request.json")
	if readRequest.Path != "src/main.rs" || readRequest.MaxBytes != 32768 {
		t.Fatalf("unexpected read request: %#v", readRequest)
	}

	listRequest := readFixture[FileListRequest](t, "file-list-request.json")
	if listRequest.Path == nil || *listRequest.Path != "src" {
		t.Fatalf("unexpected list request: %#v", listRequest)
	}

	listing := readFixture[FileListing](t, "file-listing.json")
	if len(listing.Entries) != 3 || listing.Entries[2].Kind != File || listing.Entries[2].Size != 5 {
		t.Fatalf("unexpected listing: %#v", listing)
	}

	readResult := readFixture[FileReadResult](t, "file-read-result.json")
	if !readResult.Eof || string(readResult.Data) != "hello" {
		t.Fatalf("unexpected read result: %#v", readResult)
	}

	writeRequest := readFixture[FileWriteRequest](t, "file-write-request.json")
	if writeRequest.Path != "src/main.rs" || writeRequest.Size != 5 ||
		writeRequest.Overwrite == nil || *writeRequest.Overwrite {
		t.Fatalf("unexpected write request: %#v", writeRequest)
	}

	writeResult := readFixture[FileWriteResult](t, "file-write-result.json")
	if writeResult.Sha256 != writeRequest.Sha256 || writeResult.Size != 5 {
		t.Fatalf("unexpected write result: %#v", writeResult)
	}

	mkdirRequest := readFixture[DirectoryCreateRequest](t, "directory-create-request.json")
	if mkdirRequest.Path != "src/nested" || mkdirRequest.Parents == nil || !*mkdirRequest.Parents {
		t.Fatalf("unexpected directory request: %#v", mkdirRequest)
	}

	mkdirResult := readFixture[DirectoryCreateResult](t, "directory-create-result.json")
	if !mkdirResult.Created {
		t.Fatalf("unexpected directory result: %#v", mkdirResult)
	}

	errorEnvelope := readFixture[ErrorEnvelope](t, "error-envelope.json")
	if errorEnvelope.Code != ErrorCodeInvalidRequest || errorEnvelope.Message != "request is invalid" {
		t.Fatalf("unexpected error envelope: %#v", errorEnvelope)
	}
}

func TestStrictDecoderRejectsTenantIdentity(t *testing.T) {
	payload := []byte(`{
		"version":{"major":1,"minor":0},
		"sandbox_id":"sbx_01",
		"argv":["true"],
		"timeout_ms":1000,
		"scopes":[],
		"tenant_id":"attacker"
	}`)
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request ExecRequest
	if err := decoder.Decode(&request); err == nil {
		t.Fatal("tenant identity must not be accepted from a request body")
	}
}

func TestGeneratedEnumsValidateKnownValues(t *testing.T) {
	for _, code := range []ErrorCode{
		ErrorCodeConfiguration,
		ErrorCodeExpiredIdentity,
		ErrorCodeForbidden,
		ErrorCodeIncompatibleVersion,
		ErrorCodeInternal,
		ErrorCodeInvalidIdentity,
		ErrorCodeInvalidRequest,
		ErrorCodeMessageTooLarge,
		ErrorCodeMissingCredential,
		ErrorCodeLeaseConflict,
		ErrorCodeStaleLease,
		ErrorCodeUntrustedIdentity,
	} {
		if !code.Valid() {
			t.Fatalf("generated error code should be valid: %q", code)
		}
	}
	if ErrorCode("unknown").Valid() {
		t.Fatal("unknown error code must be invalid")
	}

	for _, state := range []SandboxState{Failed, Pending, Ready, Stopped} {
		if !state.Valid() {
			t.Fatalf("generated sandbox state should be valid: %q", state)
		}
	}
	if SandboxState("unknown").Valid() {
		t.Fatal("unknown sandbox state must be invalid")
	}

	for _, kind := range []ExecTerminationKind{Cancelled, Exited, OutputLimitExceeded, Signaled, TimedOut} {
		if !kind.Valid() {
			t.Fatalf("generated exec termination kind should be valid: %q", kind)
		}
	}
	if ExecTerminationKind("unknown").Valid() {
		t.Fatal("unknown exec termination kind must be invalid")
	}
}
