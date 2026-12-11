package lifecycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Azure Blob constants.
const (
	// BlobAPIVersion is the Blob service REST version every request names.
	BlobAPIVersion = "2023-11-03"
	// StorageScope is the token scope for Azure Blob Storage.
	StorageScope = "https://storage.azure.com/.default"
	// DefaultAuthority is the Entra authority when AZURE_AUTHORITY_HOST is
	// not set.
	DefaultAuthority = "https://login.microsoftonline.com"
	// DefaultBlobTimeout bounds one store call, token included.
	DefaultBlobTimeout = 30 * time.Second

	maxTokenBytes         = 16 << 10
	maxTokenResponseBytes = 64 << 10
	maxErrorBytes         = 16 << 10
	maxETagBytes          = 256
	minTokenLifetime      = time.Minute
	maxTokenLifetime      = 24 * time.Hour
	refreshMargin         = 5 * time.Minute
)

// ErrBindingStoreUnavailable means the durable binding store could not be
// reached, refused the credential, or answered outside its protocol. The
// operation changed nothing it can confirm; retry it.
var ErrBindingStoreUnavailable = errors.New("tahiti run binding store is unavailable")

var (
	containerPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9]|-[a-z0-9]){2,62}$`)
	prefixPattern    = regexp.MustCompile(`^[a-z0-9_.-]+(/[a-z0-9_.-]+)*$`)
	guidPattern      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// TokenSource supplies bearer tokens for one scope. An error must never
// contain a token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// BlobBindingsConfig configures a BlobBindings store.
type BlobBindingsConfig struct {
	// AccountURL is the storage account's HTTPS origin, such as
	// https://account.blob.core.windows.net.
	AccountURL string
	// Container is the existing container that holds the bindings.
	Container string
	// Prefix names the virtual directory of the bindings, such as
	// "petalflow/bindings".
	Prefix string
	// Tokens authenticates every request.
	Tokens TokenSource
	// RootCAs, when set, are the only roots trusted for the account;
	// otherwise the system roots are.
	RootCAs *x509.CertPool
	// Timeout bounds one store call; DefaultBlobTimeout when zero.
	Timeout time.Duration
}

// BlobBindings is a BindingStore in Azure Blob Storage, shared by every
// worker that names the same container and prefix (ADR-041). Each run's
// binding is one blob named by the SHA-256 of its run ID. Create writes
// with If-None-Match: *, and Swap writes with If-Match on the entity tag
// of the binding it checked, so two workers can never both advance the
// same revision.
//
// Every failure other than the BindingStore sentinels is
// ErrBindingStoreUnavailable, and none carries a token or stored state.
type BlobBindings struct {
	origin    string
	container string
	prefix    string
	tokens    TokenSource
	client    *http.Client
	timeout   time.Duration
}

// NewBlobBindings validates config and returns the store. Nothing is sent.
func NewBlobBindings(config BlobBindingsConfig) (*BlobBindings, error) {
	origin, err := httpsOrigin(config.AccountURL)
	if err != nil || len(config.Container) > 63 || !containerPattern.MatchString(config.Container) ||
		!prefixPattern.MatchString(config.Prefix) || len(config.Prefix) > 128 || dotSegment(config.Prefix) ||
		config.Tokens == nil || config.Timeout < 0 {
		return nil, errors.New("tahiti blob binding store configuration is invalid")
	}
	timeout := config.Timeout
	if timeout == 0 {
		timeout = DefaultBlobTimeout
	}
	return &BlobBindings{
		origin:    origin,
		container: config.Container,
		prefix:    config.Prefix,
		tokens:    config.Tokens,
		client:    tls13Client(config.RootCAs),
		timeout:   timeout,
	}, nil
}

// Load implements BindingStore.
func (b *BlobBindings) Load(ctx context.Context, runID string) (Binding, error) {
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	binding, _, err := b.get(ctx, runID)
	return binding, err
}

// Create implements BindingStore.
func (b *BlobBindings) Create(ctx context.Context, binding Binding) error {
	encoded, err := EncodeBinding(binding)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	switch status, code, err := b.put(ctx, binding.RunID, encoded, "If-None-Match", "*"); {
	case err != nil:
		return err
	case status == http.StatusCreated:
		return nil
	case status == http.StatusPreconditionFailed, status == http.StatusConflict && code == "BlobAlreadyExists":
		return ErrBindingExists
	default:
		return ErrBindingStoreUnavailable
	}
}

// Swap implements BindingStore.
func (b *BlobBindings) Swap(ctx context.Context, previous, next Binding) error {
	if next.RunID != previous.RunID || next.Revision != previous.Revision+1 {
		return errors.New("a binding swap must advance one revision of the same run")
	}
	encoded, err := EncodeBinding(next)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	current, etag, err := b.get(ctx, previous.RunID)
	if err != nil {
		return err
	}
	if current.Revision != previous.Revision {
		return ErrBindingConflict
	}
	switch status, _, err := b.put(ctx, next.RunID, encoded, "If-Match", etag); {
	case err != nil:
		return err
	case status == http.StatusCreated:
		return nil
	case status == http.StatusPreconditionFailed:
		return ErrBindingConflict
	default:
		return ErrBindingStoreUnavailable
	}
}

func (b *BlobBindings) get(ctx context.Context, runID string) (Binding, string, error) {
	response, err := b.send(ctx, http.MethodGet, runID, nil, "", "")
	if err != nil {
		return Binding{}, "", err
	}
	defer response.Body.Close()
	switch {
	case response.StatusCode == http.StatusNotFound && response.Header.Get("x-ms-error-code") == "BlobNotFound":
		return Binding{}, "", ErrBindingNotFound
	case response.StatusCode != http.StatusOK:
		return Binding{}, "", ErrBindingStoreUnavailable
	}
	etag := response.Header.Get("ETag")
	if len(etag) < 2 || len(etag) > maxETagBytes || !graphic(etag) {
		return Binding{}, "", ErrBindingStoreUnavailable
	}
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxBindingBytes+1))
	if err != nil || len(encoded) > maxBindingBytes {
		return Binding{}, "", ErrBindingStoreUnavailable
	}
	binding, err := DecodeBinding(encoded)
	if err != nil {
		return Binding{}, "", err
	}
	// The blob name is the run ID's digest, so a binding of another run
	// under it was written by something other than this store.
	if binding.RunID != runID {
		return Binding{}, "", errors.New("tahiti run binding names another run")
	}
	return binding, etag, nil
}

func (b *BlobBindings) put(ctx context.Context, runID string, encoded []byte, condition, value string) (int, string, error) {
	response, err := b.send(ctx, http.MethodPut, runID, encoded, condition, value)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxErrorBytes))
	return response.StatusCode, response.Header.Get("x-ms-error-code"), nil
}

// objectPath names a run's blob by the SHA-256 of its run ID, so any run
// ID maps to a fixed-length name that needs no escaping.
func (b *BlobBindings) objectPath(runID string) string {
	digest := sha256.Sum256([]byte(runID))
	return fmt.Sprintf("%s/%s/%s.json", b.container, b.prefix, hex.EncodeToString(digest[:]))
}

func (b *BlobBindings) send(ctx context.Context, method, runID string, body []byte, condition, value string) (*http.Response, error) {
	token, err := b.tokens.Token(ctx)
	if err != nil || token == "" || len(token) > maxTokenBytes || !graphic(token) {
		return nil, ErrBindingStoreUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, method, b.origin+"/"+b.objectPath(runID), bytes.NewReader(body))
	if err != nil {
		return nil, ErrBindingStoreUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("x-ms-version", BlobAPIVersion)
	request.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	if method == http.MethodPut {
		request.Header.Set("x-ms-blob-type", "BlockBlob")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(condition, value)
	}
	response, err := b.client.Do(request)
	if err != nil {
		// The transport error can name the URL but never the token; it is
		// dropped anyway, so nothing about the request leaks.
		return nil, ErrBindingStoreUnavailable
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		response.Body.Close()
		return nil, ErrBindingStoreUnavailable
	}
	return response, nil
}

// WorkloadIdentityConfig is the identity a federated token file proves to
// Entra ID: the projected service-account token that AKS workload
// identity mounts.
type WorkloadIdentityConfig struct {
	TenantID  string
	ClientID  string
	TokenFile string
	Authority string
	Scope     string
	RootCAs   *x509.CertPool
}

// WorkloadIdentityFromEnv reads AZURE_TENANT_ID, AZURE_CLIENT_ID,
// AZURE_FEDERATED_TOKEN_FILE, and the optional AZURE_AUTHORITY_HOST, the
// variables the AKS workload identity webhook sets.
func WorkloadIdentityFromEnv(scope string) WorkloadIdentityConfig {
	authority := os.Getenv("AZURE_AUTHORITY_HOST")
	if authority == "" {
		authority = DefaultAuthority
	}
	return WorkloadIdentityConfig{
		TenantID:  os.Getenv("AZURE_TENANT_ID"),
		ClientID:  os.Getenv("AZURE_CLIENT_ID"),
		TokenFile: os.Getenv("AZURE_FEDERATED_TOKEN_FILE"),
		Authority: authority,
		Scope:     scope,
	}
}

// WorkloadIdentity exchanges the federated token for an Entra access token
// and caches it until refreshMargin before it expires. The token file is
// read again on every refresh, so a rotated token is picked up.
type WorkloadIdentity struct {
	endpoint  string
	clientID  string
	scope     string
	tokenFile string
	client    *http.Client

	mu        sync.Mutex
	token     string
	refreshAt time.Time
}

// NewWorkloadIdentity validates config and returns the token source.
func NewWorkloadIdentity(config WorkloadIdentityConfig) (*WorkloadIdentity, error) {
	origin, err := httpsOrigin(config.Authority)
	if err != nil || !guidPattern.MatchString(config.TenantID) || !guidPattern.MatchString(config.ClientID) ||
		!filepath.IsAbs(config.TokenFile) || filepath.Clean(config.TokenFile) != config.TokenFile ||
		!strings.HasPrefix(config.Scope, "https://") || !graphic(config.Scope) {
		return nil, errors.New("tahiti workload identity configuration is invalid")
	}
	return &WorkloadIdentity{
		endpoint:  origin + "/" + config.TenantID + "/oauth2/v2.0/token",
		clientID:  config.ClientID,
		scope:     config.Scope,
		tokenFile: config.TokenFile,
		client:    tls13Client(config.RootCAs),
	}, nil
}

// Token implements TokenSource. One refresh runs at a time, and a failed
// refresh is never cached.
func (w *WorkloadIdentity) Token(ctx context.Context) (string, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.token != "" && time.Now().Before(w.refreshAt) {
		return w.token, nil
	}
	w.token = ""
	token, refreshAt, err := w.refresh(ctx)
	if err != nil {
		return "", err
	}
	w.token, w.refreshAt = token, refreshAt
	return token, nil
}

func (w *WorkloadIdentity) refresh(ctx context.Context) (string, time.Time, error) {
	unavailable := errors.New("tahiti workload identity could not obtain a token")
	assertion, err := readBounded(w.tokenFile, maxTokenBytes)
	if err != nil {
		return "", time.Time{}, unavailable
	}
	form := url.Values{
		"client_id":             {w.clientID},
		"scope":                 {w.scope},
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, w.endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, unavailable
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	started := time.Now()
	response, err := w.client.Do(request)
	if err != nil {
		return "", time.Time{}, unavailable
	}
	defer response.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(response.Body, maxTokenResponseBytes+1))
	if err != nil || response.StatusCode != http.StatusOK || len(encoded) > maxTokenResponseBytes {
		return "", time.Time{}, unavailable
	}
	var answer struct {
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(encoded, &answer); err != nil {
		return "", time.Time{}, unavailable
	}
	lifetime := time.Duration(answer.ExpiresIn) * time.Second
	if !strings.EqualFold(answer.TokenType, "bearer") || lifetime < minTokenLifetime || lifetime > maxTokenLifetime ||
		answer.AccessToken == "" || len(answer.AccessToken) > maxTokenBytes || !graphic(answer.AccessToken) {
		return "", time.Time{}, unavailable
	}
	return answer.AccessToken, started.Add(lifetime - min(refreshMargin, lifetime/2)), nil
}

func readBounded(path string, limit int64) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(content))
	if int64(len(content)) > limit || value == "" || !graphic(value) {
		return "", errors.New("token file is invalid")
	}
	return value, nil
}

// httpsOrigin returns url as scheme://host[:port], refusing anything but an
// HTTPS origin without credentials, path, query, or fragment.
func httpsOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.ForceQuery ||
		parsed.Fragment != "" {
		return "", errors.New("not an https origin")
	}
	return "https://" + parsed.Host, nil
}

func tls13Client(roots *x509.CertPool) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	return &http.Client{
		Transport: transport,
		// A redirect could carry the bearer token to another origin.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func dotSegment(prefix string) bool {
	for _, segment := range strings.Split(prefix, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func graphic(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
