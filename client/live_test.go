package client

// The Go client against a deployed tahiti service (docs/install.md). It is
// skipped unless TAHITI_LIVE_URL is set, and needs the same variables as the
// Rust live test, crates/tahiti-client/tests/live_service.rs:
//   - TAHITI_LIVE_URL, TAHITI_LIVE_ROOT;
//   - TAHITI_LIVE_{A,B,UNBOUND}_{CERT,KEY};
//   - TAHITI_LIVE_IMAGE, TAHITI_LIVE_RUN.
//
// TAHITI_LIVE_IMAGE must provide the guest helper (ADR-058). Every
// data-plane operation reaches it, and none works under the lease for
// another tenant.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/petal-labs/tahiti-client-go/client/internal/api"
)

func liveEnv(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Fatalf("%s is required", name)
	}
	return value
}

func liveClient(t *testing.T, prefix string) *Client {
	t.Helper()
	root, err := os.ReadFile(liveEnv(t, "TAHITI_LIVE_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		t.Fatal("TAHITI_LIVE_ROOT holds no certificate")
	}
	identity, err := tls.LoadX509KeyPair(liveEnv(t, prefix+"_CERT"), liveEnv(t, prefix+"_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Config{
		BaseURL: liveEnv(t, "TAHITI_LIVE_URL"),
		TLS:     &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{identity}},
		Timeout: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func refusal(t *testing.T, err error, status int, code ErrorCode) {
	t.Helper()
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindServer || failure.Status != status || failure.Code != code {
		t.Fatalf("expected %d %s, got %v", status, code, err)
	}
}

func TestEveryOperationAgainstTheDeployedService(t *testing.T) {
	if os.Getenv("TAHITI_LIVE_URL") == "" {
		t.Skip("needs a deployed tahiti service; see docs/install.md")
	}
	ctx := context.Background()
	run := liveEnv(t, "TAHITI_LIVE_RUN")
	sandbox := "go-" + run
	key := "go-claim-" + run
	owner := liveClient(t, "TAHITI_LIVE_A")
	other := liveClient(t, "TAHITI_LIVE_B")
	spec := SandboxSpec{
		Version:   ProtocolVersion{Major: ProtocolMajor, Minor: ProtocolMinor},
		SandboxId: sandbox,
		Image:     liveEnv(t, "TAHITI_LIVE_IMAGE"),
		Scopes:    []string{"process.exec", "fs.read", "fs.write"},
	}

	// createSandbox: a replay returns the same lease until the Kata sandbox
	// is ready.
	claim, err := owner.CreateSandbox(ctx, key, spec)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < 90 && claim.State == SandboxPending; attempt++ {
		time.Sleep(2 * time.Second)
		replay, err := owner.CreateSandbox(ctx, key, spec)
		if err != nil {
			t.Fatal(err)
		}
		if replay.LeaseId != claim.LeaseId {
			t.Fatal("a replay returned another lease")
		}
		claim = replay
	}
	if claim.State != SandboxReady {
		t.Fatalf("sandbox is %s, not ready", claim.State)
	}
	lease := claim.LeaseId

	// getLease and renewLease.
	if got, err := owner.GetLease(ctx, lease); err != nil || got.LeaseId != lease {
		t.Fatalf("get lease: %v", err)
	}
	renewal := LeaseRenewRequest{Version: spec.Version, SandboxId: sandbox}
	renewed, err := owner.RenewLease(ctx, lease, renewal)
	if err != nil {
		t.Fatal(err)
	}
	if renewed.ExpiresAtUnixMs < claim.ExpiresAtUnixMs {
		t.Fatal("renewal shortened the lease")
	}

	// The data plane reaches the guest helper (ADR-058), in a directory of
	// this run's own; the guest may need a moment to answer once ready.
	content := []byte("live")
	digest := sha256.Sum256(content)
	directory := "go-" + run
	path := directory + "/a"
	parents := true
	var mkdirErr error
	for attempt := 0; attempt < 60; attempt++ {
		_, mkdirErr = owner.CreateDirectory(ctx, lease, DirectoryCreateRequest{
			Version: spec.Version, SandboxId: sandbox, Path: directory, Parents: &parents, Scopes: []string{"fs.write"},
		})
		var failure *Error
		if mkdirErr == nil || !errors.As(mkdirErr, &failure) || failure.Status != http.StatusInternalServerError {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if mkdirErr != nil {
		t.Fatalf("mkdir: %v", mkdirErr)
	}
	written, err := owner.WriteFile(ctx, lease, FileWriteRequest{
		Version: spec.Version, SandboxId: sandbox, Path: path, Size: uint64(len(content)),
		Sha256: hex.EncodeToString(digest[:]), Scopes: []string{"fs.write"},
	}, content)
	if err != nil || written.Sha256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("write: %v", err)
	}
	listing, err := owner.ListFiles(ctx, lease, FileListRequest{
		Version: spec.Version, SandboxId: sandbox, Path: &directory, Scopes: []string{"fs.read"},
	})
	if err != nil || len(listing.Entries) != 1 || listing.Entries[0].Name != "a" {
		t.Fatalf("list: %v %+v", err, listing)
	}
	read, err := owner.ReadFile(ctx, lease, FileReadRequest{
		Version: spec.Version, SandboxId: sandbox, Path: path, MaxBytes: 16, Scopes: []string{"fs.read"},
	})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(read.Data) != string(content) {
		t.Fatalf("read back %q", read.Data)
	}
	if _, err := owner.Exec(ctx, lease, ExecRequest{
		Version: spec.Version, SandboxId: sandbox, Argv: []string{"/bin/true"}, TimeoutMs: 1000,
		Scopes: []string{"process.exec"},
	}); err != nil {
		t.Fatalf("exec: %v", err)
	}
	_, err = other.ListFiles(ctx, lease, FileListRequest{
		Version: spec.Version, SandboxId: sandbox, Scopes: []string{"fs.read"},
	})
	refusal(t, err, http.StatusConflict, api.ErrorCodeStaleLease)

	// Another tenant sees nothing and changes nothing.
	_, err = other.GetLease(ctx, lease)
	refusal(t, err, http.StatusForbidden, api.ErrorCodeForbidden)
	_, err = other.RenewLease(ctx, lease, renewal)
	refusal(t, err, http.StatusConflict, api.ErrorCodeStaleLease)
	if status, err := other.ReleaseSandbox(ctx, key, sandbox); err != nil || status.State != SandboxStopped {
		t.Fatalf("foreign release: %v", err)
	}
	if _, err := owner.GetLease(ctx, lease); err != nil {
		t.Fatalf("the lease is no longer held: %v", err)
	}

	// One writer per sandbox, and only bound identities.
	_, err = owner.CreateSandbox(ctx, "go-second-"+run, spec)
	refusal(t, err, http.StatusConflict, api.ErrorCodeLeaseConflict)
	_, err = liveClient(t, "TAHITI_LIVE_UNBOUND").GetLease(ctx, lease)
	refusal(t, err, http.StatusUnauthorized, api.ErrorCodeInvalidIdentity)

	// releaseSandbox ends the lease.
	if status, err := owner.ReleaseSandbox(ctx, key, sandbox); err != nil || status.State != SandboxStopped {
		t.Fatalf("release: %v", err)
	}
	_, err = owner.GetLease(ctx, lease)
	refusal(t, err, http.StatusConflict, api.ErrorCodeStaleLease)
}
