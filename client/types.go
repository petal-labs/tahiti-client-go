package client

import "github.com/petal-labs/tahiti-client-go/client/internal/api"

// Protocol models, generated from protocol/openapi.yaml. None of them has a
// tenant, workspace, or principal field: identity comes from mutual TLS.
type (
	DirectoryCreateRequest = api.DirectoryCreateRequest
	DirectoryCreateResult  = api.DirectoryCreateResult
	ErrorCode              = api.ErrorCode
	ErrorEnvelope          = api.ErrorEnvelope
	ExecRequest            = api.ExecRequest
	ExecResult             = api.ExecResult
	ExecTerminationKind    = api.ExecTerminationKind
	FileEntry              = api.FileEntry
	FileKind               = api.FileKind
	FileListRequest        = api.FileListRequest
	FileListing            = api.FileListing
	FileReadRequest        = api.FileReadRequest
	FileReadResult         = api.FileReadResult
	FileWriteRequest       = api.FileWriteRequest
	FileWriteResult        = api.FileWriteResult
	Lease                  = api.Lease
	LeaseRenewRequest      = api.LeaseRenewRequest
	ProtocolVersion        = api.ProtocolVersion
	SandboxClaim           = api.SandboxClaim
	SandboxSpec            = api.SandboxSpec
	SandboxState           = api.SandboxState
	SandboxStatus          = api.SandboxStatus
)

// Sandbox states, file kinds, and exec termination kinds.
const (
	SandboxPending = api.Pending
	SandboxReady   = api.Ready
	SandboxStopped = api.Stopped
	SandboxFailed  = api.Failed

	EntryFile      = api.File
	EntryDirectory = api.Directory
	EntrySymlink   = api.Symlink
	EntryOther     = api.Other

	ExecExited              = api.Exited
	ExecSignaled            = api.Signaled
	ExecTimedOut            = api.TimedOut
	ExecOutputLimitExceeded = api.OutputLimitExceeded
	ExecCancelled           = api.Cancelled
)
