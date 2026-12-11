package lifecycle

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/runtime"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

// tahitiServer is a stateful protocol server: claims by idempotency key,
// deduplicated create, and idempotent release.
type tahitiServer struct {
	mu    sync.Mutex
	live  map[string]string
	calls []string
}

func (s *tahitiServer) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := request.Header.Get("Idempotency-Key")
	s.calls = append(s.calls, request.Method+" "+request.URL.Path)
	var sandboxID, state string
	switch {
	case request.URL.Path == "/v1/sandboxes":
		var spec tahiti.SandboxSpec
		if json.NewDecoder(request.Body).Decode(&spec) != nil {
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		s.live[key] = spec.SandboxId
		sandboxID, state = spec.SandboxId, "ready"
	case strings.HasSuffix(request.URL.Path, "/release"):
		sandboxID = strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, "/v1/sandboxes/"), "/release")
		delete(s.live, key)
		state = "stopped"
	default:
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("Tahiti-Protocol-Version", "1.6")
	reply := map[string]any{"version": map[string]any{"major": 1, "minor": 6}, "sandbox_id": sandboxID, "state": state}
	if request.URL.Path == "/v1/sandboxes" {
		reply["lease_id"], reply["expires_at_unix_ms"] = "lease_01", 1
	}
	_ = json.NewEncoder(writer).Encode(reply)
}

func TestTheGeneratedClientDrivesTheLifecycleThroughAFailedRun(t *testing.T) {
	state := &tahitiServer{live: map[string]string{}}
	server := httptest.NewTLSServer(state)
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := tahiti.New(tahiti.Config{BaseURL: server.URL, TLS: &tls.Config{RootCAs: roots}})
	if err != nil {
		t.Fatal(err)
	}

	g := lifecycleGraph(t, client, func(context.Context, *core.Envelope) (*core.Envelope, error) {
		return nil, errors.New("agent step failed")
	})
	events := &recorder{}
	_, err = guardFor(client).Run(context.Background(), runtime.NewRuntime(), g, nil, options("run-e2e", events))
	if err == nil || !strings.Contains(err.Error(), "agent step failed") {
		t.Fatalf("the run's own error must surface: %v", err)
	}
	if len(state.live) != 0 {
		t.Fatalf("a failed run left live claims: %v", state.live)
	}
	want := []string{"POST /v1/sandboxes", "POST /v1/sandboxes/sbx_01/release"}
	if strings.Join(state.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls: %v", state.calls)
	}
	if acquired := events.kinds(EventAcquired); len(acquired) != 1 || acquired[0].RunID != "run-e2e" {
		t.Fatalf("acquired events: %v", acquired)
	}
}
