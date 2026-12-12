package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every header a client may send; anything else fails the exchange.
var allowedRequestHeaders = map[string]bool{
	"connection":              true,
	"content-type":            true,
	"content-length":          true,
	"tahiti-protocol-version": true,
	"idempotency-key":         true,
	"tahiti-file-write":       true,
	"tahiti-lease-id":         true,
}

// Body keys that would assert identity the server derives from mutual TLS.
var identityKeys = []string{"tenant", "tenant_id", "workspace_id", "principal", "identity", "run_id"}

const secret = "secret-token-value"

type fixture struct {
	Description string          `json:"description"`
	Operation   string          `json:"operation"`
	Input       fixtureInput    `json:"input"`
	Request     *fixtureRequest `json:"request"`
	Response    *struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		JSON    json.RawMessage   `json:"json"`
		Text    *string           `json:"text"`
		Padding int               `json:"padding"`
	} `json:"response"`
	Expect struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Kind   ErrorKind `json:"kind"`
			Status int       `json:"status"`
			Code   ErrorCode `json:"code"`
		} `json:"error"`
	} `json:"expect"`
}

type fixtureInput struct {
	IdempotencyKey string          `json:"idempotency_key"`
	Request        json.RawMessage `json:"request"`
	LeaseID        string          `json:"lease_id"`
	SandboxID      string          `json:"sandbox_id"`
	Content        string          `json:"content"`
}

type fixtureRequest struct {
	Method     string                     `json:"method"`
	Path       string                     `json:"path"`
	Headers    map[string]string          `json:"headers"`
	HeaderJSON map[string]json.RawMessage `json:"header_json"`
	JSON       json.RawMessage            `json:"json"`
	Content    *string                    `json:"content"`
}

type received struct {
	method, path string
	header       http.Header
	body         []byte
	tlsState     tls.ConnectionState
}

func loadFixtures(t *testing.T) map[string]fixture {
	t.Helper()
	paths, err := filepath.Glob("../protocol/fixtures/http/*.json")
	if err != nil || len(paths) < 30 {
		t.Fatalf("golden exchanges are missing: %v", err)
	}
	fixtures := map[string]fixture{}
	for _, path := range paths {
		payload, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var value fixture
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		fixtures[strings.TrimSuffix(filepath.Base(path), ".json")] = value
	}
	return fixtures
}

// fakeServer records each request and answers with the current fixture.
type fakeServer struct {
	*httptest.Server
	mu       sync.Mutex
	current  fixture
	requests []received
}

func newFakeServer(t *testing.T, configure func(*tls.Config)) *fakeServer {
	t.Helper()
	server := &fakeServer{}
	server.Server = httptest.NewUnstartedServer(http.HandlerFunc(server.serve))
	server.TLS = &tls.Config{}
	if configure != nil {
		configure(server.TLS)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func (s *fakeServer) serve(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(request.Body, 17<<20))
	var state tls.ConnectionState
	if request.TLS != nil {
		state = *request.TLS
	}
	s.mu.Lock()
	s.requests = append(s.requests, received{request.Method, request.URL.Path, request.Header.Clone(), body, state})
	response := s.current.Response
	s.mu.Unlock()
	if _, typed := response.Headers["content-type"]; !typed {
		writer.Header()["Content-Type"] = nil
	}
	for name, value := range response.Headers {
		writer.Header().Set(name, value)
	}
	var payload []byte
	switch {
	case response.JSON != nil:
		var compact bytes.Buffer
		_ = json.Compact(&compact, response.JSON)
		payload = compact.Bytes()
	case response.Text != nil:
		payload = []byte(*response.Text)
	}
	payload = append(payload, bytes.Repeat([]byte(" "), response.Padding)...)
	writer.WriteHeader(response.Status)
	_, _ = writer.Write(payload)
}

func (s *fakeServer) set(value fixture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.current = value
	s.requests = nil
}

func (s *fakeServer) taken() []received {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func (s *fakeServer) roots() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return &tls.Config{RootCAs: pool}
}

// strictInput decodes a fixture input into a closed request model, so a
// field the model lacks, such as a tenant, never reaches the client.
func strictInput(raw json.RawMessage, value any) error {
	if decodeStrict(raw, value) != nil {
		return invalidRequest()
	}
	return nil
}

func call(ctx context.Context, c *Client, operation string, input fixtureInput) (any, error) {
	switch operation {
	case "create_sandbox":
		var spec SandboxSpec
		if err := strictInput(input.Request, &spec); err != nil {
			return nil, err
		}
		return c.CreateSandbox(ctx, input.IdempotencyKey, spec)
	case "release_sandbox":
		return c.ReleaseSandbox(ctx, input.IdempotencyKey, input.SandboxID)
	case "exec":
		var request ExecRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		result, err := c.Exec(ctx, input.LeaseID, request)
		if err != nil || result == nil {
			return nil, err
		}
		return *result, nil
	case "read_file":
		var request FileReadRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		return c.ReadFile(ctx, input.LeaseID, request)
	case "list_files":
		var request FileListRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		return c.ListFiles(ctx, input.LeaseID, request)
	case "write_file":
		var request FileWriteRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		return c.WriteFile(ctx, input.LeaseID, request, []byte(input.Content))
	case "create_directory":
		var request DirectoryCreateRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		return c.CreateDirectory(ctx, input.LeaseID, request)
	case "get_lease":
		return c.GetLease(ctx, input.LeaseID)
	case "renew_lease":
		var request LeaseRenewRequest
		if err := strictInput(input.Request, &request); err != nil {
			return nil, err
		}
		return c.RenewLease(ctx, input.LeaseID, request)
	}
	return nil, fmt.Errorf("unknown operation %s", operation)
}

func jsonEqual(t *testing.T, left, right []byte) bool {
	t.Helper()
	var a, b any
	if json.Unmarshal(left, &a) != nil || json.Unmarshal(right, &b) != nil {
		return false
	}
	return reflect.DeepEqual(a, b)
}

func checkRequest(t *testing.T, name string, expected *fixtureRequest, got received) {
	t.Helper()
	if got.method != expected.Method || got.path != expected.Path {
		t.Errorf("%s: sent %s %s", name, got.method, got.path)
	}
	for header, value := range expected.Headers {
		if got.header.Get(header) != value {
			t.Errorf("%s: header %s = %q", name, header, got.header.Get(header))
		}
	}
	for header, value := range expected.HeaderJSON {
		if !jsonEqual(t, []byte(got.header.Get(header)), value) {
			t.Errorf("%s: header %s = %s", name, header, got.header.Get(header))
		}
	}
	for header := range got.header {
		if !allowedRequestHeaders[strings.ToLower(header)] {
			t.Errorf("%s: unexpected header %s", name, header)
		}
	}
	switch {
	case expected.Content != nil:
		if string(got.body) != *expected.Content {
			t.Errorf("%s: content %q", name, got.body)
		}
	case expected.JSON == nil:
		if len(got.body) != 0 {
			t.Errorf("%s: unexpected body", name)
		}
	default:
		if !jsonEqual(t, got.body, expected.JSON) {
			t.Errorf("%s: body %s", name, got.body)
		}
		var object map[string]json.RawMessage
		_ = json.Unmarshal(got.body, &object)
		for _, key := range identityKeys {
			if _, present := object[key]; present {
				t.Errorf("%s: body names %s", name, key)
			}
		}
	}
}

func checkOutcome(t *testing.T, name string, value fixture, result any, err error) {
	t.Helper()
	expected := value.Expect.Error
	if expected == nil {
		if err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
			return
		}
		encoded, _ := json.Marshal(result)
		if !jsonEqual(t, encoded, value.Expect.Result) {
			t.Errorf("%s: result %s", name, encoded)
		}
		return
	}
	var failure *Error
	if !errors.As(err, &failure) {
		t.Errorf("%s: expected %s, got %v", name, expected.Kind, err)
		return
	}
	if failure.Kind != expected.Kind || failure.Status != expected.Status || failure.Code != expected.Code {
		t.Errorf("%s: got %+v, want %+v", name, *failure, *expected)
	}
	text := fmt.Sprintf("%v %+v", err, *failure)
	if strings.Contains(text, secret) || strings.Contains(text, "attacker") {
		t.Errorf("%s: error echoes request or response content", name)
	}
}

func TestGoClientPassesTheSharedGoldenExchanges(t *testing.T) {
	server := newFakeServer(t, nil)
	client, err := New(Config{BaseURL: server.URL, TLS: server.roots()})
	if err != nil {
		t.Fatal(err)
	}
	fixtures := loadFixtures(t)
	names := make([]string, 0, len(fixtures))
	for name := range fixtures {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := fixtures[name]
		server.set(value)
		result, err := call(context.Background(), client, value.Operation, value.Input)
		requests := server.taken()
		if value.Request == nil {
			if len(requests) != 0 {
				t.Errorf("%s: an invalid request was sent", name)
			}
		} else if len(requests) != 1 {
			t.Errorf("%s: sent %d requests", name, len(requests))
			continue
		} else {
			checkRequest(t, name, value.Request, requests[0])
		}
		checkOutcome(t, name, value, result, err)
	}
}

func TestOperationsMatchThePublishedContractAndFixtures(t *testing.T) {
	contract, err := os.ReadFile("../protocol/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	published := map[string]bool{}
	for _, line := range strings.Split(string(contract), "\n") {
		if id, found := strings.CutPrefix(strings.TrimSpace(line), "operationId: "); found {
			published[id] = true
		}
	}
	if len(published) != len(Operations) {
		t.Fatalf("contract has %d operations, client %d", len(published), len(Operations))
	}
	for id := range Operations {
		if !published[id] {
			t.Errorf("client implements unpublished %s", id)
		}
	}
	succeeds := map[string]bool{}
	for _, value := range loadFixtures(t) {
		if value.Expect.Error == nil {
			succeeds[value.Operation] = true
		}
	}
	if len(succeeds) != len(Operations) {
		t.Errorf("operations without a golden success exchange: have %v", succeeds)
	}
}

func TestOnlyHTTPSOriginsWithoutCredentialsOrPathsAreAccepted(t *testing.T) {
	authority, _ := newAuthority(t)
	pool := x509.NewCertPool()
	pool.AddCert(authority)
	for _, base := range []string{
		"http://localhost:8443",
		"https://user:pass@localhost:8443",
		"https://localhost:8443/prefix",
		"https://localhost:8443?tenant=attacker",
		"https://",
		"localhost:8443",
	} {
		_, err := New(Config{BaseURL: base, TLS: &tls.Config{RootCAs: pool}})
		var failure *Error
		if !errors.As(err, &failure) || failure.Kind != KindInvalidRequest {
			t.Errorf("%s: %v", base, err)
		}
		if err != nil && strings.Contains(err.Error(), "attacker") {
			t.Errorf("%s: error echoes the origin", base)
		}
	}
	if _, err := New(Config{BaseURL: "https://localhost:8443"}); err == nil {
		t.Error("a client without TLS roots must be refused")
	}
}

func TestTLSConfigGuardrails(t *testing.T) {
	authority, _ := newAuthority(t)
	pool := x509.NewCertPool()
	pool.AddCert(authority)

	cases := map[string]Config{
		"nil TLS": {
			BaseURL: "https://localhost:8443",
		},
		"nil RootCAs": {
			BaseURL: "https://localhost:8443",
			TLS:     &tls.Config{},
		},
		"InsecureSkipVerify": {
			BaseURL: "https://localhost:8443",
			TLS:     &tls.Config{RootCAs: pool, InsecureSkipVerify: true},
		},
		"MaxVersion below TLS 1.3": {
			BaseURL: "https://localhost:8443",
			TLS:     &tls.Config{RootCAs: pool, MaxVersion: tls.VersionTLS12},
		},
		"MinVersion above TLS 1.3": {
			BaseURL: "https://localhost:8443",
			TLS:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13 + 1},
		},
		"classical-only CurvePreferences without opt-out": {
			BaseURL: "https://localhost:8443",
			TLS:     &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}},
		},
		"classical-only CurvePreferences with explicit hybrid": {
			BaseURL:     "https://localhost:8443",
			TLS:         &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.CurveP384}},
			KeyExchange: KeyExchangeHybrid,
		},
		"unknown KeyExchange policy": {
			BaseURL:     "https://localhost:8443",
			TLS:         &tls.Config{RootCAs: pool},
			KeyExchange: KeyExchangePolicy("legacy"),
		},
		"contradictory hybrid curve under KeyExchangeClassical": {
			BaseURL:     "https://localhost:8443",
			TLS:         &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}},
			KeyExchange: KeyExchangeClassical,
		},
		"contradictory MLKEM curve under KeyExchangeClassical": {
			BaseURL:     "https://localhost:8443",
			TLS:         &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768}},
			KeyExchange: KeyExchangeClassical,
		},
	}

	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := New(cfg)
			var failure *Error
			if !errors.As(err, &failure) || failure.Kind != KindInvalidRequest {
				t.Fatalf("New(%s) = %v, want %s", name, err, KindInvalidRequest)
			}
		})
	}
}

func TestTLS13HybridKeyExchangeAndClassicalFallback(t *testing.T) {
	t.Run("default client negotiates X25519MLKEM768 with mTLS", func(t *testing.T) {
		authority, authorityKey := newAuthority(t)
		server := newFakeServer(t, func(config *tls.Config) {
			pool := x509.NewCertPool()
			pool.AddCert(authority)
			config.MinVersion = tls.VersionTLS13
			config.ClientCAs = pool
			config.ClientAuth = tls.RequireAndVerifyClientCert
		})
		server.set(leaseFixture(t))

		tlsCfg := server.roots()
		tlsCfg.Certificates = []tls.Certificate{newClientCertificate(t, authority, authorityKey)}
		c, err := New(Config{BaseURL: server.URL, TLS: tlsCfg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetLease(context.Background(), "lease_01"); err != nil {
			t.Fatalf("hybrid mTLS call failed: %v", err)
		}
		reqs := server.taken()
		if len(reqs) != 1 {
			t.Fatalf("got %d requests, want 1", len(reqs))
		}
		if reqs[0].tlsState.Version != tls.VersionTLS13 {
			t.Errorf("negotiated version = %#x, want TLS 1.3 (%#x)", reqs[0].tlsState.Version, tls.VersionTLS13)
		}
		if reqs[0].tlsState.CurveID != tls.X25519MLKEM768 {
			t.Errorf("negotiated CurveID = %v, want %v", reqs[0].tlsState.CurveID, tls.X25519MLKEM768)
		}
	})

	t.Run("explicit CurvePreferences including X25519MLKEM768 succeeds", func(t *testing.T) {
		server := newFakeServer(t, func(config *tls.Config) {
			config.MinVersion = tls.VersionTLS13
		})
		server.set(leaseFixture(t))

		tlsCfg := server.roots()
		tlsCfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		c, err := New(Config{BaseURL: server.URL, TLS: tlsCfg})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetLease(context.Background(), "lease_01"); err != nil {
			t.Fatalf("call failed: %v", err)
		}
		reqs := server.taken()
		if len(reqs) != 1 || reqs[0].tlsState.CurveID != tls.X25519MLKEM768 {
			t.Fatalf("negotiated = %+v, want X25519MLKEM768", reqs)
		}
	})

	t.Run("default client falls back cleanly against classical-only server", func(t *testing.T) {
		server := newFakeServer(t, func(config *tls.Config) {
			config.MinVersion = tls.VersionTLS13
			config.CurvePreferences = []tls.CurveID{tls.X25519}
		})
		server.set(leaseFixture(t))

		c, err := New(Config{BaseURL: server.URL, TLS: server.roots()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetLease(context.Background(), "lease_01"); err != nil {
			t.Fatalf("classical fallback call failed: %v", err)
		}
		reqs := server.taken()
		if len(reqs) != 1 {
			t.Fatalf("got %d requests, want 1", len(reqs))
		}
		if reqs[0].tlsState.Version != tls.VersionTLS13 {
			t.Errorf("negotiated version = %#x, want TLS 1.3", reqs[0].tlsState.Version)
		}
		if reqs[0].tlsState.CurveID != tls.X25519 {
			t.Errorf("negotiated CurveID = %v, want %v", reqs[0].tlsState.CurveID, tls.X25519)
		}
	})

	t.Run("KeyExchangeClassical opt-out negotiates classical curve against hybrid server", func(t *testing.T) {
		server := newFakeServer(t, func(config *tls.Config) {
			config.MinVersion = tls.VersionTLS13
		})
		server.set(leaseFixture(t))

		c, err := New(Config{
			BaseURL:     server.URL,
			TLS:         server.roots(),
			KeyExchange: KeyExchangeClassical,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetLease(context.Background(), "lease_01"); err != nil {
			t.Fatalf("classical opt-out call failed: %v", err)
		}
		reqs := server.taken()
		if len(reqs) != 1 {
			t.Fatalf("got %d requests, want 1", len(reqs))
		}
		if reqs[0].tlsState.Version != tls.VersionTLS13 {
			t.Errorf("negotiated version = %#x, want TLS 1.3", reqs[0].tlsState.Version)
		}
		if reqs[0].tlsState.CurveID == tls.X25519MLKEM768 {
			t.Errorf("classical opt-out must not negotiate %v", tls.X25519MLKEM768)
		}
		if reqs[0].tlsState.CurveID != tls.X25519 && reqs[0].tlsState.CurveID != tls.CurveP256 && reqs[0].tlsState.CurveID != tls.CurveP384 {
			t.Errorf("unexpected classical CurveID %v", reqs[0].tlsState.CurveID)
		}
	})

	t.Run("KeyExchangeClassical honors caller classical CurvePreferences", func(t *testing.T) {
		server := newFakeServer(t, func(config *tls.Config) {
			config.MinVersion = tls.VersionTLS13
		})
		server.set(leaseFixture(t))

		tlsCfg := server.roots()
		tlsCfg.CurvePreferences = []tls.CurveID{tls.CurveP384}
		c, err := New(Config{
			BaseURL:     server.URL,
			TLS:         tlsCfg,
			KeyExchange: KeyExchangeClassical,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.GetLease(context.Background(), "lease_01"); err != nil {
			t.Fatalf("classical P-384 call failed: %v", err)
		}
		reqs := server.taken()
		if len(reqs) != 1 || reqs[0].tlsState.CurveID != tls.CurveP384 {
			t.Fatalf("negotiated = %+v, want CurveP384", reqs)
		}
	})

	t.Run("TLS 1.2-only server is rejected under both policies", func(t *testing.T) {
		server := newFakeServer(t, func(config *tls.Config) {
			config.MaxVersion = tls.VersionTLS12
		})
		server.set(leaseFixture(t))

		for _, policy := range []KeyExchangePolicy{KeyExchangeHybrid, KeyExchangeClassical} {
			c, err := New(Config{
				BaseURL:     server.URL,
				TLS:         server.roots(),
				KeyExchange: policy,
			})
			if err != nil {
				t.Fatalf("policy %s: %v", policy, err)
			}
			_, err = c.GetLease(context.Background(), "lease_01")
			var failure *Error
			if !errors.As(err, &failure) || failure.Kind != KindTransport {
				t.Errorf("policy %s against TLS 1.2 server: got %v, want %s", policy, err, KindTransport)
			}
		}
		if len(server.taken()) != 0 {
			t.Errorf("TLS 1.2 server received %d requests, want 0", len(server.taken()))
		}
	})
}

func leaseFixture(t *testing.T) fixture {
	t.Helper()
	return loadFixtures(t)["get-lease"]
}

func TestMutualTLSIdentityIsPresentedAndRequired(t *testing.T) {
	authority, authorityKey := newAuthority(t)
	server := newFakeServer(t, func(config *tls.Config) {
		pool := x509.NewCertPool()
		pool.AddCert(authority)
		config.ClientCAs = pool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	})
	server.set(leaseFixture(t))

	anonymous, err := New(Config{BaseURL: server.URL, TLS: server.roots()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = anonymous.GetLease(context.Background(), "lease_01")
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindTransport {
		t.Fatalf("anonymous call: %v", err)
	}

	withIdentity := server.roots()
	withIdentity.Certificates = []tls.Certificate{newClientCertificate(t, authority, authorityKey)}
	authenticated, err := New(Config{BaseURL: server.URL, TLS: withIdentity})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authenticated.GetLease(context.Background(), "lease_01"); err != nil {
		t.Fatalf("mutual TLS: %v", err)
	}
}

func TestAnUntrustedServerCertificateIsRefused(t *testing.T) {
	server := newFakeServer(t, nil)
	server.set(leaseFixture(t))
	other, _ := newAuthority(t)
	pool := x509.NewCertPool()
	pool.AddCert(other)
	client, err := New(Config{BaseURL: server.URL, TLS: &tls.Config{RootCAs: pool}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.GetLease(context.Background(), "lease_01")
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindTransport || len(server.taken()) != 0 {
		t.Fatalf("untrusted server: %v", err)
	}
}

// hangingServer accepts requests, never answers, and reports when the
// client goes away.
func hangingServer(t *testing.T) (*httptest.Server, chan struct{}, chan struct{}) {
	t.Helper()
	seen, gone := make(chan struct{}, 1), make(chan struct{}, 1)
	signal := func(channel chan struct{}) {
		select {
		case channel <- struct{}{}:
		default:
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		signal(seen)
		<-request.Context().Done()
		signal(gone)
	}))
	t.Cleanup(server.Close)
	return server, seen, gone
}

func waitFor(t *testing.T, signal chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestCancellingTheContextCancelsTheRequestOnTheWire(t *testing.T) {
	server, seen, gone := hangingServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	client, err := New(Config{BaseURL: server.URL, TLS: &tls.Config{RootCAs: pool}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := client.GetLease(ctx, "lease_01")
		result <- err
	}()
	waitFor(t, seen, "the request")
	cancel()
	waitFor(t, gone, "the server to see the cancellation")
	var failure *Error
	if err := <-result; !errors.As(err, &failure) || failure.Kind != KindCancelled {
		t.Fatalf("cancelled call: %v", err)
	}
}

func TestACallPastItsDeadlineFailsWithTimeout(t *testing.T) {
	server, _, gone := hangingServer(t)
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	client, err := New(Config{BaseURL: server.URL, TLS: &tls.Config{RootCAs: pool}, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.GetLease(context.Background(), "lease_01")
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != KindTimeout {
		t.Fatalf("deadline: %v", err)
	}
	waitFor(t, gone, "the timed-out request to close")

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = client.GetLease(ctx, "lease_01")
	if !errors.As(err, &failure) || failure.Kind != KindTimeout {
		t.Fatalf("context deadline: %v", err)
	}
}

func TestStrictDecodingMatchesTheClosedRustModels(t *testing.T) {
	valid := `{"version":{"major":1,"minor":0},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}`
	var lease Lease
	if err := decodeStrict([]byte(valid), &lease); err != nil {
		t.Fatalf("valid lease: %v", err)
	}
	for name, body := range map[string]string{
		"missing field":   `{"version":{"major":1,"minor":0},"lease_id":"lease_01","sandbox_id":"sbx_01"}`,
		"null field":      `{"version":null,"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}`,
		"duplicate field": `{"version":{"major":1,"minor":0},"lease_id":"a","lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}`,
		"other case":      `{"version":{"major":1,"minor":0},"Lease_Id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}`,
		"nested unknown":  `{"version":{"major":1,"minor":0,"patch":1},"lease_id":"lease_01","sandbox_id":"sbx_01","expires_at_unix_ms":1}`,
	} {
		if err := decodeStrict([]byte(body), &lease); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func newAuthority(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tahiti test authority"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func newClientCertificate(t *testing.T, authority *x509.Certificate, authorityKey *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "petalflow.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, authority, &key.PublicKey, authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
