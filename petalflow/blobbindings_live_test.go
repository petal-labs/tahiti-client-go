package lifecycle

// BlobBindings against a real Azure storage account. Skipped unless
// TAHITI_LIVE_BLOB_URL is set; it needs the same variables as the Rust live
// test, crates/tahiti-azure/tests/live_blob.rs:
//   - TAHITI_LIVE_BLOB_URL, TAHITI_LIVE_BLOB_CONTAINER;
//   - TAHITI_LIVE_BLOB_TOKEN_FILE, a Blob Storage bearer token;
//   - TAHITI_LIVE_RUN, a suffix that makes this run's blobs unique.

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func liveBlobBindings(t *testing.T, container, token string) *BlobBindings {
	t.Helper()
	store, err := NewBlobBindings(BlobBindingsConfig{
		AccountURL: os.Getenv("TAHITI_LIVE_BLOB_URL"),
		Container:  container,
		Prefix:     "live/" + os.Getenv("TAHITI_LIVE_RUN") + "/bindings",
		Tokens:     fixedToken(token),
		Timeout:    30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestBlobBindingsAgainstAzure(t *testing.T) {
	if os.Getenv("TAHITI_LIVE_BLOB_URL") == "" {
		t.Skip("needs an Azure storage account; see crates/tahiti-azure/tests/live_blob.rs")
	}
	raw, err := os.ReadFile(os.Getenv("TAHITI_LIVE_BLOB_TOKEN_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	token, container := strings.TrimSpace(string(raw)), os.Getenv("TAHITI_LIVE_BLOB_CONTAINER")

	t.Run("contract", func(t *testing.T) {
		bindingStoreContract(t, liveBlobBindings(t, container, token), liveBlobBindings(t, container, token))
	})
	t.Run("concurrent resumes", func(t *testing.T) {
		concurrentResumesProduceOneWriter(t, liveBlobBindings(t, container, token))
	})
	t.Run("missing container fails closed", func(t *testing.T) {
		missing := liveBlobBindings(t, "missing-"+os.Getenv("TAHITI_LIVE_RUN"), token)
		if _, err := missing.Load(context.Background(), "run-a"); !errors.Is(err, ErrBindingStoreUnavailable) {
			t.Fatalf("a missing container must not read as no binding: %v", err)
		}
	})
	t.Run("forged token is refused", func(t *testing.T) {
		forged := liveBlobBindings(t, container, "eyJhbGciOiJub25lIn0.e30.")
		if _, err := forged.Load(context.Background(), "run-a"); !errors.Is(err, ErrBindingStoreUnavailable) {
			t.Fatalf("a forged token: %v", err)
		}
	})
}
