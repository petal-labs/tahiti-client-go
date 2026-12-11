package client

import "fmt"

// ErrorKind is a stable failure class, shared with the Rust client by name.
type ErrorKind string

const (
	// KindInvalidRequest: the request failed local validation and was never sent.
	KindInvalidRequest ErrorKind = "invalid_request"
	// KindTransport: the connection, TLS handshake, or HTTP exchange failed.
	KindTransport ErrorKind = "transport"
	// KindTimeout: the call did not finish within its deadline.
	KindTimeout ErrorKind = "timeout"
	// KindCancelled: the caller's context was cancelled.
	KindCancelled ErrorKind = "cancelled"
	// KindIncompatibleVersion: the server speaks another protocol major version.
	KindIncompatibleVersion ErrorKind = "incompatible_version"
	// KindMalformedResponse: the response broke the contract.
	KindMalformedResponse ErrorKind = "malformed_response"
	// KindResponseTooLarge: the response body exceeded the protocol message limit.
	KindResponseTooLarge ErrorKind = "response_too_large"
	// KindServer: the server refused the request with a stable error envelope.
	KindServer ErrorKind = "server"
)

// Error is a client failure. It carries only its kind and, for server
// refusals, the HTTP status and stable error code; never request or
// response content, and never the underlying transport error text.
type Error struct {
	Kind   ErrorKind
	Status int
	Code   ErrorCode
}

func (e *Error) Error() string {
	if e.Kind == KindServer {
		return fmt.Sprintf("server refused the request with status %d", e.Status)
	}
	return string(e.Kind)
}

func failure(kind ErrorKind) *Error {
	return &Error{Kind: kind}
}

func invalidRequest() *Error {
	return failure(KindInvalidRequest)
}

func malformed() *Error {
	return failure(KindMalformedResponse)
}
