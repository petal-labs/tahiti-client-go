package client

import (
	"math"
	"strings"

	"github.com/petal-labs/tahiti-client-go/client/internal/api"
)

// Limits shared with tahiti-protocol; the Rust models are authoritative.
const (
	maxMessageBytes = 65536
	maxReadBytes    = 32768
	maxListEntries  = 1000
	maxWriteBytes   = 16777216
	maxOffset       = math.MaxInt64
)

func validVersion(version ProtocolVersion) bool {
	return version.Major == ProtocolMajor
}

func validIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, char := range []byte(value) {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func validIdempotencyKey(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, char := range []byte(value) {
		alphanumeric := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
		if !alphanumeric && !strings.ContainsRune("._-", rune(char)) {
			return false
		}
	}
	return true
}

func validScopes(scopes []string) bool {
	if len(scopes) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, scope := range scopes {
		if !validScope(scope) || seen[scope] {
			return false
		}
		seen[scope] = true
	}
	return true
}

func validScope(scope string) bool {
	if len(scope) == 0 || len(scope) > 64 || !(scope[0] >= 'a' && scope[0] <= 'z') {
		return false
	}
	previousSeparator := true
	for _, char := range []byte(scope) {
		separator := strings.ContainsRune("._:-", rune(char))
		value := char >= 'a' && char <= 'z' || char >= '0' && char <= '9'
		if !value && !separator || separator && previousSeparator {
			return false
		}
		previousSeparator = separator
	}
	return !previousSeparator
}

// validEntryName is one path component: not empty, `.`, or `..`, at most
// 255 bytes, without `/` or NUL.
func validEntryName(name string) bool {
	return len(name) > 0 && len(name) <= 255 && name != "." && name != ".." &&
		!strings.ContainsAny(name, "/\x00")
}

func validWorkspacePath(path string) bool {
	if len(path) == 0 || len(path) > 1024 {
		return false
	}
	for _, component := range strings.Split(path, "/") {
		if !validEntryName(component) {
			return false
		}
	}
	return true
}

func validOptionalPath(path *string) bool {
	return path == nil || validWorkspacePath(*path)
}

func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range []byte(value) {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return false
		}
	}
	return true
}

func validImage(image string) bool {
	if len(image) == 0 || len(image) > 512 {
		return false
	}
	for _, char := range []byte(image) {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}

func validArgv(argv []string) bool {
	if len(argv) == 0 || len(argv) > 128 {
		return false
	}
	for _, argument := range argv {
		if len(argument) > 4096 || strings.ContainsRune(argument, 0) {
			return false
		}
	}
	return true
}

func validSandboxSpec(spec SandboxSpec) bool {
	return validVersion(spec.Version) && validIdentifier(spec.SandboxId) &&
		validImage(spec.Image) && validScopes(spec.Scopes)
}

func validExecRequest(request ExecRequest) bool {
	return validVersion(request.Version) && validIdentifier(request.SandboxId) &&
		validArgv(request.Argv) && validOptionalPath(request.Cwd) &&
		request.TimeoutMs >= 1 && request.TimeoutMs <= 300000 && validScopes(request.Scopes)
}

func validFileReadRequest(request FileReadRequest) bool {
	offsetValid := request.Offset == nil || *request.Offset <= maxOffset
	return validVersion(request.Version) && validIdentifier(request.SandboxId) &&
		validWorkspacePath(request.Path) && offsetValid &&
		request.MaxBytes >= 1 && request.MaxBytes <= maxReadBytes && validScopes(request.Scopes)
}

func validFileListRequest(request FileListRequest) bool {
	return validVersion(request.Version) && validIdentifier(request.SandboxId) &&
		validOptionalPath(request.Path) && validScopes(request.Scopes)
}

func validFileWriteRequest(request FileWriteRequest) bool {
	return validVersion(request.Version) && validIdentifier(request.SandboxId) &&
		validWorkspacePath(request.Path) && request.Size <= maxWriteBytes &&
		validSHA256(request.Sha256) && validScopes(request.Scopes)
}

func validDirectoryCreateRequest(request DirectoryCreateRequest) bool {
	return validVersion(request.Version) && validIdentifier(request.SandboxId) &&
		validWorkspacePath(request.Path) && validScopes(request.Scopes)
}

func validSandboxStatus(status SandboxStatus) bool {
	return validVersion(status.Version) && validIdentifier(status.SandboxId) && status.State.Valid()
}

func validSandboxClaim(claim SandboxClaim) bool {
	return validVersion(claim.Version) && validIdentifier(claim.SandboxId) && claim.State.Valid() &&
		validIdentifier(claim.LeaseId) && claim.ExpiresAtUnixMs > 0
}

func validLeaseRenewRequest(request LeaseRenewRequest) bool {
	return validVersion(request.Version) && validIdentifier(request.SandboxId)
}

func validLease(lease Lease) bool {
	return validVersion(lease.Version) && validIdentifier(lease.LeaseId) &&
		validIdentifier(lease.SandboxId) && lease.ExpiresAtUnixMs > 0
}

func validFileListing(listing FileListing) bool {
	if !validVersion(listing.Version) || len(listing.Entries) > maxListEntries {
		return false
	}
	for index, entry := range listing.Entries {
		if !validEntryName(entry.Name) || !entry.Kind.Valid() || entry.Kind != api.File && entry.Size != 0 {
			return false
		}
		if index > 0 && listing.Entries[index-1].Name >= entry.Name {
			return false
		}
	}
	return true
}

func validFileReadResult(result FileReadResult) bool {
	length := uint64(len(result.Data))
	if !validVersion(result.Version) || length > maxReadBytes || result.Offset > maxOffset {
		return false
	}
	end := result.Offset + length
	if end < result.Offset {
		return false
	}
	// An offset at or past the end returns no data and reports eof.
	overrun := length > 0 && end > result.Size
	return !overrun && result.Eof == (end >= result.Size)
}

func validFileWriteResult(result FileWriteResult) bool {
	return validVersion(result.Version) && result.Size <= maxWriteBytes && validSHA256(result.Sha256)
}

func validDirectoryCreateResult(result DirectoryCreateResult) bool {
	return validVersion(result.Version)
}

func validErrorEnvelope(envelope ErrorEnvelope) bool {
	return validVersion(envelope.Version) && envelope.Code.Valid() &&
		len(envelope.Message) > 0 && len(envelope.Message) <= 1024
}

const maxExecStreamBytes = 16384

func validExecResult(result ExecResult) bool {
	if !validVersion(result.Version) || !result.Termination.Valid() ||
		len(result.Stdout) > maxExecStreamBytes || len(result.Stderr) > maxExecStreamBytes {
		return false
	}
	switch result.Termination {
	case api.Exited:
		return result.ExitCode != nil && result.Signal == nil
	case api.Signaled:
		return result.ExitCode == nil && result.Signal != nil && *result.Signal > 0
	case api.TimedOut, api.OutputLimitExceeded, api.Cancelled:
		return result.ExitCode == nil && result.Signal == nil
	default:
		return false
	}
}
