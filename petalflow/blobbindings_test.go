package lifecycle

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fakeBlobToken  = "fake-blob-token-0123456789abcdef"
	blobContainer  = "tahiti-state"
	bindingsPrefix = "petalflow/bindings"
)

// fakeBlob is an Azure Blob service with the semantics BlobBindings relies
// on: entity tags that change on every write, If-None-Match: * and
// If-Match preconditions, BlobNotFound versus ContainerNotFound, and
// bearer authentication. It refuses unconditional writes.
type fakeBlob struct {
	server *httptest.Server

	mu       sync.Mutex
	blobs    map[string][]byte
	etags    map[string]int
	next     int
	fault    string
	race     []byte
	requests atomic.Int64
	writes   atomic.Int64
}

func newFakeBlob(t *testing.T) *fakeBlob {
	t.Helper()
	fake := &fakeBlob{blobs: map[string][]byte{}, etags: map[string]int{}, next: 1}
	fake.server = httptest.NewUnstartedServer(http.HandlerFunc(fake.serve))
	fake.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	fake.server.StartTLS()
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeBlob) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())
	return pool
}

func (f *fakeBlob) setFault(fault string) {
	f.mu.Lock()
	f.fault = fault
	f.mu.Unlock()
}

// raceNextWrite makes another writer replace the blob just before the next
// write is applied.
func (f *fakeBlob) raceNextWrite(content []byte) {
	f.mu.Lock()
	f.race = content
	f.mu.Unlock()
}

func refuseBlob(w http.ResponseWriter, status int, code string) {
	w.Header().Set("x-ms-error-code", code)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "<Error><Code>refused</Code></Error>")
}

func (f *fakeBlob) serve(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	f.mu.Lock()
	fault := f.fault
	f.mu.Unlock()
	switch fault {
	case "stall":
		// The server sees a client hang up only once the body is read.
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
		return
	case "unavailable":
		refuseBlob(w, http.StatusServiceUnavailable, "ServerBusy")
		return
	case "unauthenticated":
		refuseBlob(w, http.StatusForbidden, "AuthenticationFailed")
		return
	case "container":
		refuseBlob(w, http.StatusNotFound, "ContainerNotFound")
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+fakeBlobToken {
		refuseBlob(w, http.StatusForbidden, "AuthenticationFailed")
		return
	}
	if r.Header.Get("x-ms-version") == "" || r.Header.Get("x-ms-date") == "" {
		refuseBlob(w, http.StatusBadRequest, "MissingRequiredHeader")
		return
	}
	container, name, found := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if !found || container != blobContainer {
		refuseBlob(w, http.StatusNotFound, "ContainerNotFound")
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.Method {
	case http.MethodGet:
		content, exists := f.blobs[name]
		if !exists {
			refuseBlob(w, http.StatusNotFound, "BlobNotFound")
			return
		}
		switch fault {
		case "oversized":
			content = []byte(strings.Repeat("x", maxBindingBytes+1))
		case "garbage":
			content = []byte(`{"version":1,"run_id":`)
		}
		if fault != "noetag" {
			w.Header().Set("ETag", fmt.Sprintf(`"0x8DC%012X"`, f.etags[name]))
		}
		_, _ = w.Write(content)
	case http.MethodPut:
		absent := r.Header.Get("If-None-Match") == "*"
		match := r.Header.Get("If-Match")
		if r.Header.Get("x-ms-blob-type") != "BlockBlob" || (!absent && match == "") {
			refuseBlob(w, http.StatusBadRequest, "UnconditionalWriteRefusedByFake")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			refuseBlob(w, http.StatusBadRequest, "InvalidInput")
			return
		}
		if f.race != nil {
			f.blobs[name], f.etags[name], f.next = f.race, f.next, f.next+1
			f.race = nil
		}
		_, exists := f.blobs[name]
		current := fmt.Sprintf(`"0x8DC%012X"`, f.etags[name])
		switch {
		case absent && exists:
			refuseBlob(w, http.StatusConflict, "BlobAlreadyExists")
			return
		case !absent && (!exists || match != current):
			refuseBlob(w, http.StatusPreconditionFailed, "ConditionNotMet")
			return
		}
		f.blobs[name], f.etags[name], f.next = body, f.next, f.next+1
		f.writes.Add(1)
		w.Header().Set("ETag", fmt.Sprintf(`"0x8DC%012X"`, f.etags[name]))
		w.WriteHeader(http.StatusCreated)
	default:
		refuseBlob(w, http.StatusMethodNotAllowed, "UnsupportedHttpVerb")
	}
}

type fixedToken string

func (t fixedToken) Token(context.Context) (string, error) { return string(t), nil }

func blobBindings(t *testing.T, fake *fakeBlob, tokens TokenSource) *BlobBindings {
	t.Helper()
	store, err := NewBlobBindings(BlobBindingsConfig{
		AccountURL: fake.server.URL,
		Container:  blobContainer,
		Prefix:     bindingsPrefix,
		Tokens:     tokens,
		RootCAs:    fake.roots(),
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// bindingStoreContract holds for every BindingStore: first and second are
// two handles on one store, as two workers on two hosts would hold.
func bindingStoreContract(t *testing.T, first, second BindingStore) {
	t.Helper()
	ctx := context.Background()
	if _, err := first.Load(ctx, "run-a"); !errors.Is(err, ErrBindingNotFound) {
		t.Fatalf("missing binding: %v", err)
	}
	initial := Binding{Version: BindingVersion, RunID: "run-a", Generation: 1, Revision: 1}
	if err := first.Create(ctx, initial); err != nil {
		t.Fatal(err)
	}
	if err := second.Create(ctx, initial); !errors.Is(err, ErrBindingExists) {
		t.Fatalf("a second create must be refused: %v", err)
	}
	loaded, err := second.Load(ctx, "run-a")
	if err != nil || loaded.Revision != 1 || loaded.RunID != "run-a" {
		t.Fatalf("load: %+v %v", loaded, err)
	}
	next := loaded.clone()
	next.Generation, next.Revision = 2, 2
	next.Claims = []ClaimRecord{{NodeID: "acquire", SandboxID: "sbx_01", Generation: 2, Wanted: true}}
	if err := second.Swap(ctx, loaded, next); err != nil {
		t.Fatal(err)
	}
	if err := first.Swap(ctx, loaded, next); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("a swap from a stale revision must conflict: %v", err)
	}
	skip := next.clone()
	skip.Revision = 4
	if err := first.Swap(ctx, next, skip); err == nil {
		t.Fatal("a swap must advance exactly one revision")
	}
	if got, err := first.Load(ctx, "run-a"); err != nil || got.Revision != 2 || len(got.Claims) != 1 {
		t.Fatalf("after swap: %+v %v", got, err)
	}
	if err := first.Create(ctx, Binding{Version: BindingVersion, RunID: "", Generation: 1, Revision: 1}); err == nil {
		t.Fatal("an invalid binding was stored")
	}

	// Concurrent swaps from one revision: exactly one wins.
	var wins atomic.Int64
	var wait sync.WaitGroup
	for worker := range 8 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			store := first
			if worker%2 == 1 {
				store = second
			}
			candidate := next.clone()
			candidate.Revision = 3
			candidate.Generation = 3
			if err := store.Swap(ctx, next, candidate); err == nil {
				wins.Add(1)
			} else if !errors.Is(err, ErrBindingConflict) {
				t.Errorf("a losing swap must conflict: %v", err)
			}
		}()
	}
	wait.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent swaps won", wins.Load())
	}
}

func TestEveryBindingStorePassesTheContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store := NewMemoryBindings(16)
		bindingStoreContract(t, store, store)
	})
	t.Run("azure blob", func(t *testing.T) {
		fake := newFakeBlob(t)
		bindingStoreContract(t, blobBindings(t, fake, fixedToken(fakeBlobToken)), blobBindings(t, fake, fixedToken(fakeBlobToken)))
	})
}

func TestConcurrentResumesOverTheBlobStoreProduceOneWriter(t *testing.T) {
	fake := newFakeBlob(t)
	concurrentResumesProduceOneWriter(t, blobBindings(t, fake, fixedToken(fakeBlobToken)))
}

func TestABlobWriteRacedByAnotherWorkerConflicts(t *testing.T) {
	fake := newFakeBlob(t)
	store := blobBindings(t, fake, fixedToken(fakeBlobToken))
	ctx := context.Background()
	initial := Binding{Version: BindingVersion, RunID: "run-race", Generation: 1, Revision: 1}
	if err := store.Create(ctx, initial); err != nil {
		t.Fatal(err)
	}
	other := initial.clone()
	other.Generation, other.Revision = 2, 2
	encoded, err := EncodeBinding(other)
	if err != nil {
		t.Fatal(err)
	}
	// Another worker writes after this one read revision 1 but before its
	// write lands, so the write's entity tag no longer matches.
	fake.raceNextWrite(encoded)
	mine := initial.clone()
	mine.Generation, mine.Revision = 3, 2
	if err := store.Swap(ctx, initial, mine); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("a raced swap must conflict: %v", err)
	}
	if got, _ := store.Load(ctx, "run-race"); got.Generation != 2 {
		t.Fatalf("the raced write overwrote the winner: %+v", got)
	}
	fake.raceNextWrite(encoded)
	if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-race-2", Generation: 1, Revision: 1}); !errors.Is(err, ErrBindingExists) {
		t.Fatalf("a raced create must report the existing binding: %v", err)
	}
}

func TestEveryBlobFaultFailsClosedAndWritesNothing(t *testing.T) {
	fake := newFakeBlob(t)
	store := blobBindings(t, fake, fixedToken(fakeBlobToken))
	ctx := context.Background()
	initial := Binding{Version: BindingVersion, RunID: "run-f", Generation: 1, Revision: 1}
	if err := store.Create(ctx, initial); err != nil {
		t.Fatal(err)
	}
	next := initial.clone()
	next.Generation, next.Revision = 2, 2
	writes := fake.writes.Load() + 3 // the three read-only faults' creates
	for _, fault := range []string{"unavailable", "unauthenticated", "container", "oversized", "garbage", "noetag", "stall"} {
		fake.setFault(fault)
		started := time.Now()
		if _, err := store.Load(ctx, "run-f"); err == nil || errors.Is(err, ErrBindingNotFound) {
			t.Errorf("%s: load must fail closed, got %v", fault, err)
		}
		if err := store.Swap(ctx, initial, next); err == nil || errors.Is(err, ErrBindingConflict) {
			t.Errorf("%s: swap must fail closed, got %v", fault, err)
		}
		// A create reads nothing, so only the faults that reach writes apply.
		readOnly := fault == "oversized" || fault == "garbage" || fault == "noetag"
		if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-new-" + fault, Generation: 1, Revision: 1}); err == nil && !readOnly {
			t.Errorf("%s: create must fail closed", fault)
		}
		if time.Since(started) > 10*time.Second {
			t.Errorf("%s: not bounded", fault)
		}
	}
	fake.setFault("")
	if fake.writes.Load() != writes {
		t.Fatal("a faulted store wrote")
	}
	if got, err := store.Load(ctx, "run-f"); err != nil || got.Revision != 1 {
		t.Fatalf("after recovery: %+v %v", got, err)
	}
}

func TestABlobStoreRefusesUntrustedOrUnauthenticatedBackends(t *testing.T) {
	fake := newFakeBlob(t)
	ctx := context.Background()
	wrong := blobBindings(t, fake, fixedToken("not-the-token"))
	_, err := wrong.Load(ctx, "run-a")
	if !errors.Is(err, ErrBindingStoreUnavailable) || strings.Contains(err.Error(), "not-the-token") {
		t.Fatalf("a refused token: %v", err)
	}
	failing := blobBindings(t, fake, tokenFunc(func(context.Context) (string, error) {
		return "", errors.New("no token")
	}))
	requests := fake.requests.Load()
	if _, err := failing.Load(ctx, "run-a"); !errors.Is(err, ErrBindingStoreUnavailable) {
		t.Fatalf("no token: %v", err)
	}
	if fake.requests.Load() != requests {
		t.Fatal("a request was sent without a token")
	}
	// With roots that do not include the server's issuer, nothing is sent.
	// (Every httptest server shares one certificate, so an empty pool
	// stands in for another authority.)
	requests = fake.requests.Load()
	untrusted, err := NewBlobBindings(BlobBindingsConfig{
		AccountURL: fake.server.URL, Container: blobContainer, Prefix: bindingsPrefix,
		Tokens: fixedToken(fakeBlobToken), RootCAs: x509.NewCertPool(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrusted.Load(ctx, "run-a"); !errors.Is(err, ErrBindingStoreUnavailable) || fake.requests.Load() != requests {
		t.Fatalf("an untrusted server was used: %v", err)
	}
}

func TestABindingStoredUnderAnotherRunsNameIsRefused(t *testing.T) {
	fake := newFakeBlob(t)
	store := blobBindings(t, fake, fixedToken(fakeBlobToken))
	ctx := context.Background()
	if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-victim", Generation: 1, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	// Copy the victim's blob under the attacker's name, as a party with
	// write access to the container could.
	fake.mu.Lock()
	var victim []byte
	for _, content := range fake.blobs {
		victim = content
	}
	attacker := blobName("run-attacker")
	fake.blobs[attacker], fake.etags[attacker], fake.next = victim, fake.next, fake.next+1
	fake.mu.Unlock()
	if _, err := store.Load(ctx, "run-attacker"); err == nil {
		t.Fatal("a binding of another run was accepted")
	}
}

func TestBlobConfigurationIsValidated(t *testing.T) {
	fake := newFakeBlob(t)
	valid := BlobBindingsConfig{AccountURL: fake.server.URL, Container: blobContainer, Prefix: bindingsPrefix, Tokens: fixedToken(fakeBlobToken)}
	for name, mutate := range map[string]func(*BlobBindingsConfig){
		"http":              func(c *BlobBindingsConfig) { c.AccountURL = strings.Replace(c.AccountURL, "https", "http", 1) },
		"path":              func(c *BlobBindingsConfig) { c.AccountURL += "/container" },
		"query":             func(c *BlobBindingsConfig) { c.AccountURL += "?sv=1" },
		"credentials":       func(c *BlobBindingsConfig) { c.AccountURL = "https://user@account.blob.core.windows.net" },
		"short container":   func(c *BlobBindingsConfig) { c.Container = "ab" },
		"upper container":   func(c *BlobBindingsConfig) { c.Container = "Tahiti" },
		"double hyphen":     func(c *BlobBindingsConfig) { c.Container = "tahiti--state" },
		"long container":    func(c *BlobBindingsConfig) { c.Container = strings.Repeat("a", 64) },
		"traversal prefix":  func(c *BlobBindingsConfig) { c.Prefix = "petalflow/../other" },
		"empty prefix":      func(c *BlobBindingsConfig) { c.Prefix = "" },
		"leading slash":     func(c *BlobBindingsConfig) { c.Prefix = "/petalflow" },
		"no tokens":         func(c *BlobBindingsConfig) { c.Tokens = nil },
		"negative deadline": func(c *BlobBindingsConfig) { c.Timeout = -time.Second },
	} {
		config := valid
		mutate(&config)
		if _, err := NewBlobBindings(config); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := NewBlobBindings(valid); err != nil {
		t.Fatal(err)
	}
}

type tokenFunc func(context.Context) (string, error)

func (f tokenFunc) Token(ctx context.Context) (string, error) { return f(ctx) }

func blobName(runID string) string {
	store := &BlobBindings{container: blobContainer, prefix: bindingsPrefix}
	return strings.TrimPrefix(store.objectPath(runID), blobContainer+"/")
}

// fakeAuthority is an Entra token endpoint.
type fakeAuthority struct {
	server   *httptest.Server
	mu       sync.Mutex
	answer   func(http.ResponseWriter)
	requests []url.Values
	paths    []string
}

func newFakeAuthority(t *testing.T) *fakeAuthority {
	t.Helper()
	fake := &fakeAuthority{}
	fake.answer = issueToken(fakeBlobToken, 3600)
	fake.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		fake.mu.Lock()
		fake.requests = append(fake.requests, r.PostForm)
		fake.paths = append(fake.paths, r.URL.Path)
		answer := fake.answer
		fake.mu.Unlock()
		answer(w)
	}))
	fake.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	fake.server.StartTLS()
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *fakeAuthority) setAnswer(answer func(http.ResponseWriter)) {
	f.mu.Lock()
	f.answer = answer
	f.mu.Unlock()
}

func (f *fakeAuthority) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func issueToken(token string, expiresIn int) func(http.ResponseWriter) {
	return rawAnswer(http.StatusOK, fmt.Sprintf(`{"token_type":"Bearer","expires_in":%d,"ext_expires_in":%d,"access_token":%q}`, expiresIn, expiresIn, token))
}

func rawAnswer(status int, body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

const (
	testTenant    = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	testClient    = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
	testAssertion = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2VydmljZWFjY291bnQifQ.c2ln"
)

func workloadIdentity(t *testing.T, authority *fakeAuthority, tokenFile string) *WorkloadIdentity {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(authority.server.Certificate())
	identity, err := NewWorkloadIdentity(WorkloadIdentityConfig{
		TenantID: testTenant, ClientID: testClient, TokenFile: tokenFile,
		Authority: authority.server.URL, Scope: StorageScope, RootCAs: pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	return identity
}

func TestWorkloadIdentityExchangesTheFederatedTokenOnceAndAuthenticatesBlobCalls(t *testing.T) {
	authority, blob := newFakeAuthority(t), newFakeBlob(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(testAssertion+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity := workloadIdentity(t, authority, tokenFile)
	store := blobBindings(t, blob, identity)
	ctx := context.Background()
	if err := store.Create(ctx, Binding{Version: BindingVersion, RunID: "run-wi", Generation: 1, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(ctx, "run-wi"); err != nil {
		t.Fatal(err)
	}
	if authority.count() != 1 {
		t.Fatalf("the token was not cached: %d exchanges", authority.count())
	}
	form, path := authority.requests[0], authority.paths[0]
	if path != "/"+testTenant+"/oauth2/v2.0/token" || form.Get("client_id") != testClient || form.Get("scope") != StorageScope ||
		form.Get("grant_type") != "client_credentials" || form.Get("client_assertion") != testAssertion ||
		form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("token request: %s %v", path, form)
	}
}

func TestWorkloadIdentityFailsClosedAndNeverCachesAFailure(t *testing.T) {
	authority := newFakeAuthority(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	identity := workloadIdentity(t, authority, tokenFile)
	ctx := context.Background()
	if _, err := identity.Token(ctx); err == nil || authority.count() != 0 {
		t.Fatalf("a missing token file must fail before anything is sent: %v", err)
	}
	if err := os.WriteFile(tokenFile, []byte(testAssertion), 0o600); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", maxTokenBytes+1)
	for name, answer := range map[string]func(http.ResponseWriter){
		"refused":      rawAnswer(http.StatusBadRequest, `{"error":"invalid_client"}`),
		"unavailable":  rawAnswer(http.StatusServiceUnavailable, `{}`),
		"not json":     rawAnswer(http.StatusOK, `not json`),
		"no token":     rawAnswer(http.StatusOK, `{"token_type":"Bearer","expires_in":3600}`),
		"wrong type":   rawAnswer(http.StatusOK, `{"token_type":"mac","expires_in":3600,"access_token":"t"}`),
		"no lifetime":  rawAnswer(http.StatusOK, `{"token_type":"Bearer","expires_in":0,"access_token":"t"}`),
		"too long":     rawAnswer(http.StatusOK, `{"token_type":"Bearer","expires_in":999999,"access_token":"t"}`),
		"space":        rawAnswer(http.StatusOK, `{"token_type":"Bearer","expires_in":3600,"access_token":"has space"}`),
		"huge token":   issueToken(long, 3600),
		"huge answer":  rawAnswer(http.StatusOK, strings.Repeat("x", maxTokenResponseBytes+1)),
		"leaky refuse": rawAnswer(http.StatusUnauthorized, `{"error":"`+testAssertion+`"}`),
	} {
		authority.setAnswer(answer)
		token, err := identity.Token(ctx)
		if err == nil || token != "" {
			t.Errorf("%s: a token was accepted", name)
			continue
		}
		if strings.Contains(err.Error(), testAssertion) || strings.Contains(err.Error(), fakeBlobToken) {
			t.Errorf("%s: the error carried a secret: %v", name, err)
		}
	}
	authority.setAnswer(issueToken("recovered", 3600))
	if token, err := identity.Token(ctx); err != nil || token != "recovered" {
		t.Fatalf("recovery: %q %v", token, err)
	}
}

func TestWorkloadIdentityConfigurationIsValidated(t *testing.T) {
	valid := WorkloadIdentityConfig{TenantID: testTenant, ClientID: testClient, TokenFile: "/var/run/secrets/azure/tokens/azure-identity-token",
		Authority: DefaultAuthority, Scope: StorageScope}
	for name, mutate := range map[string]func(*WorkloadIdentityConfig){
		"domain tenant":  func(c *WorkloadIdentityConfig) { c.TenantID = "contoso.onmicrosoft.com" },
		"client":         func(c *WorkloadIdentityConfig) { c.ClientID = "client" },
		"relative file":  func(c *WorkloadIdentityConfig) { c.TokenFile = "tokens/token" },
		"unclean file":   func(c *WorkloadIdentityConfig) { c.TokenFile = "/var/run/../token" },
		"http authority": func(c *WorkloadIdentityConfig) { c.Authority = "http://login.microsoftonline.com" },
		"authority path": func(c *WorkloadIdentityConfig) { c.Authority = DefaultAuthority + "/tenant" },
		"scope":          func(c *WorkloadIdentityConfig) { c.Scope = "storage" },
	} {
		config := valid
		mutate(&config)
		if _, err := NewWorkloadIdentity(config); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := NewWorkloadIdentity(valid); err != nil {
		t.Fatal(err)
	}
}
