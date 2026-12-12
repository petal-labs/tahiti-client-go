// Package client is the versioned Go client for the public Tahiti protocol
// (ADR-009, ADR-038). It wraps the oapi-codegen client generated from
// protocol/openapi.yaml and adds what generation does not provide:
// validation before sending, bounded and closed-schema response decoding,
// version negotiation checks, stable errors, and HTTPS-only transport with
// TLS 1.3, no redirects, no proxies, and no compression.
//
// No call takes a tenant, workspace, or principal: the server derives
// identity from the client's mutual-TLS certificate. Calls are unary and
// honour context cancellation and deadlines.
package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/petal-labs/tahiti-client-go/client/internal/api"
)

// The protocol version this client requests.
const (
	ProtocolMajor = 1
	ProtocolMinor = 9
)

// LeaseFencedMinor is the first minor whose servers fence data-plane
// operations by lease. A data-plane answer negotiated below it fails with
// KindIncompatibleVersion: that server did not check the lease.
const LeaseFencedMinor = 6

// RenewalMinor is the first minor that serves renewLease. A renewal answer
// negotiated below it fails with KindIncompatibleVersion.
const RenewalMinor = 7

// ExecResultMinor is the first minor whose servers return HTTP 200 with a
// bounded ExecResult from execSandbox instead of HTTP 202 Accepted.
const ExecResultMinor = 9

// DefaultTimeout bounds one call, from connect to the last response byte.
const DefaultTimeout = 30 * time.Second

// Operations maps each published operationId to the client method that
// implements it.
var Operations = map[string]string{
	"createSandbox":   "CreateSandbox",
	"releaseSandbox":  "ReleaseSandbox",
	"execSandbox":     "Exec",
	"readFile":        "ReadFile",
	"listFiles":       "ListFiles",
	"writeFile":       "WriteFile",
	"createDirectory": "CreateDirectory",
	"getLease":        "GetLease",
	"renewLease":      "RenewLease",
}

var versionHeader = fmt.Sprintf("%d.%d", ProtocolMajor, ProtocolMinor)

// KeyExchangePolicy selects the TLS 1.3 key-exchange groups offered by a Client.
type KeyExchangePolicy string

const (
	// KeyExchangeHybrid prefers hybrid post-quantum key exchange
	// (tls.X25519MLKEM768), falling back automatically to classical groups
	// when the server does not support ML-KEM. This is the default when
	// Config.KeyExchange is empty.
	KeyExchangeHybrid KeyExchangePolicy = "hybrid"
	// KeyExchangeClassical restricts key exchange to classical groups only
	// (X25519, P-256, P-384), omitting tls.X25519MLKEM768. Intended only as
	// an explicit opt-out for legacy middleboxes that drop larger hybrid
	// ClientHello records.
	KeyExchangeClassical KeyExchangePolicy = "classical"
)

var (
	defaultHybridCurves    = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	defaultClassicalCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
)

// Config configures a Client.
type Config struct {
	// BaseURL is the server origin, https://host[:port], with no
	// credentials, path, or query.
	BaseURL string
	// TLS supplies the trusted roots (RootCAs, required) and, for mutual TLS,
	// the client certificate. It is cloned; MinVersion is raised to TLS 1.3
	// and ALPN is fixed to HTTP/1.1. InsecureSkipVerify, MaxVersion below
	// TLS 1.3, and classical-only CurvePreferences without KeyExchangeClassical
	// are rejected with KindInvalidRequest.
	TLS *tls.Config
	// KeyExchange controls whether hybrid X25519MLKEM768 is offered. The zero
	// value defaults to KeyExchangeHybrid. Set KeyExchangeClassical only when
	// operating behind a legacy middlebox that drops larger hybrid ClientHello
	// records.
	KeyExchange KeyExchangePolicy
	// Timeout bounds each call; zero means DefaultTimeout.
	Timeout time.Duration
}

// Client calls one Tahiti endpoint. It is safe for concurrent use.
type Client struct {
	api *api.Client
}

// New creates a client.
func New(config Config) (*Client, error) {
	origin, err := url.Parse(config.BaseURL)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil ||
		origin.Opaque != "" || (origin.Path != "" && origin.Path != "/") ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" {
		return nil, invalidRequest()
	}
	tlsConfig, err := buildTLSConfig(config.TLS, config.KeyExchange)
	if err != nil {
		return nil, err
	}
	timeout := config.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:    tlsConfig,
			DisableCompression: true,
			DisableKeepAlives:  true,
			Proxy:              nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       timeout,
	}
	generated, err := api.NewClient("https://"+origin.Host+"/", api.WithHTTPClient(httpClient),
		api.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
			// Present, but empty, suppresses Go's default User-Agent.
			request.Header.Set("User-Agent", "")
			return nil
		}))
	if err != nil {
		return nil, invalidRequest()
	}
	return &Client{api: generated}, nil
}

func buildTLSConfig(base *tls.Config, policy KeyExchangePolicy) (*tls.Config, error) {
	if base == nil || base.RootCAs == nil || base.InsecureSkipVerify {
		return nil, invalidRequest()
	}
	if base.MaxVersion != 0 && base.MaxVersion < tls.VersionTLS13 {
		return nil, invalidRequest()
	}
	if base.MinVersion > tls.VersionTLS13 {
		return nil, invalidRequest()
	}

	tlsConfig := base.Clone()
	tlsConfig.MinVersion = tls.VersionTLS13
	tlsConfig.NextProtos = []string{"http/1.1"}

	switch policy {
	case "", KeyExchangeHybrid:
		if len(tlsConfig.CurvePreferences) == 0 {
			tlsConfig.CurvePreferences = slices.Clone(defaultHybridCurves)
		} else if !slices.Contains(tlsConfig.CurvePreferences, tls.X25519MLKEM768) {
			return nil, invalidRequest()
		}
	case KeyExchangeClassical:
		if len(tlsConfig.CurvePreferences) == 0 {
			tlsConfig.CurvePreferences = slices.Clone(defaultClassicalCurves)
		} else {
			for _, curve := range tlsConfig.CurvePreferences {
				if !isClassicalCurve(curve) {
					return nil, invalidRequest()
				}
			}
		}
	default:
		return nil, invalidRequest()
	}
	return tlsConfig, nil
}

func isClassicalCurve(curve tls.CurveID) bool {
	switch curve {
	case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		return true
	default:
		return false
	}
}

// CreateSandbox acquires a sandbox (createSandbox), deduplicated by the
// workspace-scoped idempotencyKey. The claim names the lease that the
// data-plane operations must present; a replay of the same key returns the
// same lease, even after it was released or expired.
func (c *Client) CreateSandbox(ctx context.Context, idempotencyKey string, spec SandboxSpec) (SandboxClaim, error) {
	var claim SandboxClaim
	spec.Scopes = nonNil(spec.Scopes)
	if !validIdempotencyKey(idempotencyKey) || !validSandboxSpec(spec) {
		return claim, invalidRequest()
	}
	body, err := encode(spec)
	if err != nil {
		return claim, err
	}
	params := &api.CreateSandboxParams{TahitiProtocolVersion: versionHeader, IdempotencyKey: idempotencyKey}
	return claim, decodeJSON(ctx, &claim, validSandboxClaim, 0, func() (*http.Response, error) {
		return c.api.CreateSandboxWithBody(ctx, params, "application/json", bytes.NewReader(body))
	})
}

// ReleaseSandbox releases the claim made by CreateSandbox with the same
// idempotencyKey (releaseSandbox). Release is idempotent: a claim that is
// already released, has expired, or never existed reports stopped.
func (c *Client) ReleaseSandbox(ctx context.Context, idempotencyKey, sandboxID string) (SandboxStatus, error) {
	var status SandboxStatus
	if !validIdempotencyKey(idempotencyKey) || !validIdentifier(sandboxID) {
		return status, invalidRequest()
	}
	params := &api.ReleaseSandboxParams{TahitiProtocolVersion: versionHeader, IdempotencyKey: idempotencyKey}
	return status, decodeJSON(ctx, &status, validSandboxStatus, 0, func() (*http.Response, error) {
		return c.api.ReleaseSandbox(ctx, sandboxID, params)
	})
}

// Exec runs a command (execSandbox) under leaseID. Protocol 1.9+ servers
// wait for completion and return HTTP 200 with a bounded ExecResult; protocol
// 1.6-1.8 servers return HTTP 202 with an empty body, which yields (nil, nil).
func (c *Client) Exec(ctx context.Context, leaseID string, request ExecRequest) (*ExecResult, error) {
	request.Scopes = nonNil(request.Scopes)
	if !validIdentifier(leaseID) || !validExecRequest(request) {
		return nil, invalidRequest()
	}
	body, err := encode(request)
	if err != nil {
		return nil, err
	}
	params := &api.ExecSandboxParams{TahitiProtocolVersion: versionHeader, TahitiLeaseId: leaseID}
	response, err := do(ctx, func() (*http.Response, error) {
		return c.api.ExecSandboxWithBody(ctx, params, "application/json", bytes.NewReader(body))
	})
	if err != nil {
		return nil, err
	}
	return acceptExec(response)
}

// ReadFile reads one bounded byte range (readFile) under leaseID.
func (c *Client) ReadFile(ctx context.Context, leaseID string, request FileReadRequest) (FileReadResult, error) {
	var result FileReadResult
	request.Scopes = nonNil(request.Scopes)
	if !validIdentifier(leaseID) || !validFileReadRequest(request) {
		return result, invalidRequest()
	}
	body, err := encode(request)
	if err != nil {
		return result, err
	}
	params := &api.ReadFileParams{TahitiProtocolVersion: versionHeader, TahitiLeaseId: leaseID}
	return result, decodeJSON(ctx, &result, validFileReadResult, LeaseFencedMinor, func() (*http.Response, error) {
		return c.api.ReadFileWithBody(ctx, params, "application/json", bytes.NewReader(body))
	})
}

// ListFiles lists one directory (listFiles) under leaseID.
func (c *Client) ListFiles(ctx context.Context, leaseID string, request FileListRequest) (FileListing, error) {
	var listing FileListing
	request.Scopes = nonNil(request.Scopes)
	if !validIdentifier(leaseID) || !validFileListRequest(request) {
		return listing, invalidRequest()
	}
	body, err := encode(request)
	if err != nil {
		return listing, err
	}
	params := &api.ListFilesParams{TahitiProtocolVersion: versionHeader, TahitiLeaseId: leaseID}
	return listing, decodeJSON(ctx, &listing, validFileListing, LeaseFencedMinor, func() (*http.Response, error) {
		return c.api.ListFilesWithBody(ctx, params, "application/json", bytes.NewReader(body))
	})
}

// WriteFile atomically writes content (writeFile) under leaseID. The
// content must match the request's declared size and SHA-256.
func (c *Client) WriteFile(ctx context.Context, leaseID string, request FileWriteRequest, content []byte) (FileWriteResult, error) {
	var result FileWriteResult
	request.Scopes = nonNil(request.Scopes)
	digest := sha256.Sum256(content)
	if !validIdentifier(leaseID) || !validFileWriteRequest(request) || uint64(len(content)) != request.Size ||
		hex.EncodeToString(digest[:]) != request.Sha256 {
		return result, invalidRequest()
	}
	if _, err := encode(request); err != nil {
		return result, err
	}
	params := &api.WriteFileParams{TahitiProtocolVersion: versionHeader, TahitiLeaseId: leaseID, TahitiFileWrite: request}
	return result, decodeJSON(ctx, &result, validFileWriteResult, LeaseFencedMinor, func() (*http.Response, error) {
		return c.api.WriteFileWithBody(ctx, params, "application/octet-stream", bytes.NewReader(content))
	})
}

// CreateDirectory creates one directory (createDirectory) under leaseID.
func (c *Client) CreateDirectory(ctx context.Context, leaseID string, request DirectoryCreateRequest) (DirectoryCreateResult, error) {
	var result DirectoryCreateResult
	request.Scopes = nonNil(request.Scopes)
	if !validIdentifier(leaseID) || !validDirectoryCreateRequest(request) {
		return result, invalidRequest()
	}
	body, err := encode(request)
	if err != nil {
		return result, err
	}
	params := &api.CreateDirectoryParams{TahitiProtocolVersion: versionHeader, TahitiLeaseId: leaseID}
	return result, decodeJSON(ctx, &result, validDirectoryCreateResult, LeaseFencedMinor, func() (*http.Response, error) {
		return c.api.CreateDirectoryWithBody(ctx, params, "application/json", bytes.NewReader(body))
	})
}

// GetLease reads one lease (getLease).
func (c *Client) GetLease(ctx context.Context, leaseID string) (Lease, error) {
	var lease Lease
	if !validIdentifier(leaseID) {
		return lease, invalidRequest()
	}
	params := &api.GetLeaseParams{TahitiProtocolVersion: versionHeader}
	return lease, decodeJSON(ctx, &lease, validLease, 0, func() (*http.Response, error) {
		return c.api.GetLease(ctx, leaseID, params)
	})
}

// RenewLease extends leaseID by the server's configured lease duration
// (renewLease). The request names the lease's sandbox and no duration. A
// lease that is released, expired, superseded, or another workload's fails
// as stale_lease.
func (c *Client) RenewLease(ctx context.Context, leaseID string, request LeaseRenewRequest) (Lease, error) {
	var lease Lease
	if !validIdentifier(leaseID) || !validLeaseRenewRequest(request) {
		return lease, invalidRequest()
	}
	body, err := encode(request)
	if err != nil {
		return lease, err
	}
	params := &api.RenewLeaseParams{TahitiProtocolVersion: versionHeader}
	return lease, decodeJSON(ctx, &lease, validLease, RenewalMinor, func() (*http.Response, error) {
		return c.api.RenewLeaseWithBody(ctx, leaseID, params, "application/json", bytes.NewReader(body))
	})
}

// decodeJSON runs send and decodes a 200 JSON body into result, which must
// then satisfy valid; the answer must be negotiated at minMinor or above.
func decodeJSON[T any](ctx context.Context, result *T, valid func(T) bool, minMinor uint64, send func() (*http.Response, error)) error {
	response, err := do(ctx, send)
	if err != nil {
		return err
	}
	body, err := accept(response, http.StatusOK, true, minMinor)
	if err != nil {
		return err
	}
	var decoded T
	if decodeStrict(body, &decoded) != nil || !valid(decoded) {
		return malformed()
	}
	*result = decoded
	return nil
}

// do sends and maps transport failures to stable kinds, without their text.
func do(ctx context.Context, send func() (*http.Response, error)) (*http.Response, error) {
	response, err := send()
	if err == nil {
		return response, nil
	}
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return nil, failure(KindCancelled)
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return nil, failure(KindTimeout)
	case ctx.Err() != nil:
		return nil, failure(KindCancelled)
	default:
		return nil, failure(KindTransport)
	}
}

// readResponse reads one bounded body and maps refusal statuses to errors.
func readResponse(response *http.Response) ([]byte, error) {
	defer response.Body.Close()
	if response.ContentLength > maxMessageBytes {
		return nil, failure(KindResponseTooLarge)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxMessageBytes+1))
	if err != nil {
		return nil, failure(KindTransport)
	}
	if len(body) > maxMessageBytes {
		return nil, failure(KindResponseTooLarge)
	}
	if response.StatusCode == http.StatusUpgradeRequired {
		return nil, failure(KindIncompatibleVersion)
	}
	if response.StatusCode >= 400 && response.StatusCode < 600 {
		var envelope ErrorEnvelope
		if !isJSON(response.Header) || decodeStrict(body, &envelope) != nil || !validErrorEnvelope(envelope) {
			return nil, malformed()
		}
		return nil, &Error{Kind: KindServer, Status: response.StatusCode, Code: envelope.Code}
	}
	return body, nil
}

// accept checks status, negotiated version (at least minMinor), media type,
// and size, maps refusals to their stable error, and returns the success
// body.
func accept(response *http.Response, status int, json bool, minMinor uint64) ([]byte, error) {
	body, err := readResponse(response)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != status {
		return nil, malformed()
	}
	if _, err := negotiated(response.Header, minMinor); err != nil {
		return nil, err
	}
	if json && !isJSON(response.Header) || !json && len(body) != 0 {
		return nil, malformed()
	}
	return body, nil
}

// acceptExec accepts either a protocol 1.9+ 200 OK JSON ExecResult or a
// protocol 1.6-1.8 202 Accepted empty response.
func acceptExec(response *http.Response) (*ExecResult, error) {
	body, err := readResponse(response)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusAccepted {
		return nil, malformed()
	}
	minor, err := negotiated(response.Header, LeaseFencedMinor)
	if err != nil {
		return nil, err
	}
	switch response.StatusCode {
	case http.StatusOK:
		if minor < ExecResultMinor || !isJSON(response.Header) {
			return nil, malformed()
		}
		var result ExecResult
		if decodeStrict(body, &result) != nil || !validExecResult(result) {
			return nil, malformed()
		}
		return &result, nil
	case http.StatusAccepted:
		if minor >= ExecResultMinor || len(body) != 0 {
			return nil, malformed()
		}
		return nil, nil
	default:
		return nil, malformed()
	}
}

// negotiated requires this major and at most this minor: the server selects
// the lower of the two minors. Below minMinor the server lacks a guarantee
// the operation depends on, which is an incompatible version.
func negotiated(header http.Header, minMinor uint64) (uint64, error) {
	values := header.Values("Tahiti-Protocol-Version")
	if len(values) != 1 {
		return 0, malformed()
	}
	major, minor, found := strings.Cut(values[0], ".")
	number := func(text string) (uint64, bool) {
		if text == "" || len(text) > 5 || strings.Trim(text, "0123456789") != "" {
			return 0, false
		}
		value, err := strconv.ParseUint(text, 10, 16)
		return value, err == nil
	}
	majorValue, majorValid := number(major)
	minorValue, minorValid := number(minor)
	if !found || !majorValid || !minorValid {
		return 0, malformed()
	}
	if majorValue != ProtocolMajor {
		return 0, failure(KindIncompatibleVersion)
	}
	if minorValue > ProtocolMinor {
		return 0, malformed()
	}
	if minorValue < minMinor {
		return 0, failure(KindIncompatibleVersion)
	}
	return minorValue, nil
}

func isJSON(header http.Header) bool {
	media, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	return err == nil && media == "application/json"
}

func encode(value any) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil || len(body) > maxMessageBytes {
		return nil, invalidRequest()
	}
	return body, nil
}

func nonNil(scopes []string) []string {
	if scopes == nil {
		return []string{}
	}
	return scopes
}
