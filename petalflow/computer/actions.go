package computer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/petal-labs/petalflow/core"
	"github.com/petal-labs/petalflow/tool"
	tahiti "github.com/petal-labs/tahiti-client-go/client"
)

type call = func(context.Context, leased) (map[string]any, error)

func version() tahiti.ProtocolVersion {
	return tahiti.ProtocolVersion{Major: tahiti.ProtocolMajor, Minor: tahiti.ProtocolMinor}
}

func classified(level tool.SideEffectLevel, notes string) *tool.SafetyClassification {
	return &tool.SafetyClassification{Level: level, Notes: notes}
}

func field(kind, description string, required bool) tool.FieldSpec {
	return tool.FieldSpec{Type: kind, Description: description, Required: required}
}

func actions() map[string]action {
	callable := true
	path := field("string", "Workspace-relative path of normal components.", true)
	return map[string]action{
		"exec": {spec: tool.ActionSpec{
			Description: "Run an allowed program in the sandbox. Protocol 1.9+ servers return bounded stdout/stderr, exit code, and termination; older servers accept the command without output.",
			Inputs: map[string]tool.FieldSpec{
				"argv":       {Type: "array", Required: true, Description: "Exact absolute program path, then its arguments.", Items: &tool.FieldSpec{Type: "string"}},
				"cwd":        field("string", "Workspace-relative working directory.", false),
				"timeout_ms": field("integer", "Timeout, at most the operator's ceiling.", false),
			},
			Outputs: map[string]tool.FieldSpec{
				"accepted":         field("boolean", "Tahiti accepted the command.", true),
				"termination":      field("string", "How the command ended (protocol 1.9+).", false),
				"exit_code":        field("integer", "Exit status when termination is exited.", false),
				"signal":           field("integer", "Signal number when termination is signaled.", false),
				"stdout":           field("string", "UTF-8 stdout (bounded to 16 KiB).", false),
				"stdout_base64":    field("string", "Non-UTF-8 stdout (bounded to 16 KiB).", false),
				"stderr":           field("string", "UTF-8 stderr (bounded to 16 KiB).", false),
				"stderr_base64":    field("string", "Non-UTF-8 stderr (bounded to 16 KiB).", false),
				"stdout_truncated": field("boolean", "Whether stdout exceeded 16 KiB.", false),
				"stderr_truncated": field("boolean", "Whether stderr exceeded 16 KiB.", false),
				"duration_ms":      field("integer", "Wall-clock duration in milliseconds.", false),
			},
			LLMCallable: &callable,
			Safety:      classified(tool.SideEffectSideEffect, "Runs an operator-allowed program in the sandbox."),
		}, build: buildExec},
		"read_file": {spec: tool.ActionSpec{
			Description: "Read up to 32768 bytes of a workspace file.",
			Inputs: map[string]tool.FieldSpec{
				"path":      path,
				"offset":    field("integer", "Byte offset.", false),
				"max_bytes": field("integer", "Bytes to read, 1 to 32768.", false),
			},
			Outputs: map[string]tool.FieldSpec{
				"text": field("string", "UTF-8 content.", false), "data_base64": field("string", "Non-UTF-8 content.", false),
				"offset": field("integer", "", true), "size": field("integer", "", true), "eof": field("boolean", "", true),
			},
			LLMCallable: &callable,
			Idempotent:  true,
			Safety:      classified(tool.SideEffectReadOnly, "Reads the workspace."),
		}, build: buildRead},
		"list_files": {spec: tool.ActionSpec{
			Description: "List a workspace directory; the root when path is absent.",
			Inputs:      map[string]tool.FieldSpec{"path": field("string", "Workspace-relative directory.", false)},
			Outputs: map[string]tool.FieldSpec{
				"entries": {Type: "array", Required: true, Items: &tool.FieldSpec{Type: "object"}},
				"omitted": field("integer", "", true),
			},
			LLMCallable: &callable,
			Idempotent:  true,
			Safety:      classified(tool.SideEffectReadOnly, "Reads the workspace."),
		}, build: buildList},
		"write_file": {spec: tool.ActionSpec{
			Description: "Atomically write a workspace file.",
			Inputs: map[string]tool.FieldSpec{
				"path":      path,
				"content":   field("string", "Text content.", true),
				"overwrite": field("boolean", "Replace an existing file.", false),
			},
			Outputs: map[string]tool.FieldSpec{
				"size": field("integer", "", true), "sha256": field("string", "", true),
			},
			LLMCallable: &callable,
			Safety:      classified(tool.SideEffectSideEffect, "Writes the workspace."),
		}, build: buildWrite},
		"create_directory": {spec: tool.ActionSpec{
			Description: "Create a workspace directory.",
			Inputs: map[string]tool.FieldSpec{
				"path":    path,
				"parents": field("boolean", "Create missing parents.", false),
			},
			Outputs:     map[string]tool.FieldSpec{"created": field("boolean", "", true)},
			LLMCallable: &callable,
			Idempotent:  true,
			Safety:      classified(tool.SideEffectSideEffect, "Writes the workspace."),
		}, build: buildMkdir},
	}
}

func buildExec(config Config, in inputs) (call, error) {
	if err := in.closed("argv", "cwd", "timeout_ms"); err != nil {
		return nil, err
	}
	argv, err := in.list("argv")
	if err != nil || len(argv) == 0 || len(argv) > 128 {
		return nil, errInvalidInput
	}
	for _, argument := range argv {
		if len(argument) > 4096 || strings.ContainsRune(argument, 0) {
			return nil, errInvalidInput
		}
	}
	if !config.allows(argv) {
		return nil, &Error{Code: CodeCommandNotAllowed}
	}
	cwd, err := in.text("cwd", false)
	if err != nil || cwd != nil && !validPath(*cwd) {
		return nil, errInvalidInput
	}
	timeout, err := in.number("timeout_ms")
	if err != nil || timeout != nil && (*timeout < 1 || *timeout > uint64(config.MaxTimeoutMS)) {
		return nil, errInvalidInput
	}
	request := tahiti.ExecRequest{
		Version: version(), SandboxId: config.SandboxID, Argv: argv, Cwd: cwd,
		TimeoutMs: config.MaxTimeoutMS, Scopes: []string{"process.exec"},
	}
	if timeout != nil {
		request.TimeoutMs = uint32(*timeout)
	}
	return func(ctx context.Context, files leased) (map[string]any, error) {
		result, err := files.Exec(ctx, request)
		if err != nil {
			return nil, err
		}
		outputs := map[string]any{"accepted": true}
		if result != nil {
			outputs["termination"] = string(result.Termination)
			if result.ExitCode != nil {
				outputs["exit_code"] = *result.ExitCode
			}
			if result.Signal != nil {
				outputs["signal"] = *result.Signal
			}
			if utf8.Valid(result.Stdout) {
				outputs["stdout"] = string(result.Stdout)
			} else {
				outputs["stdout_base64"] = base64.StdEncoding.EncodeToString(result.Stdout)
			}
			if utf8.Valid(result.Stderr) {
				outputs["stderr"] = string(result.Stderr)
			} else {
				outputs["stderr_base64"] = base64.StdEncoding.EncodeToString(result.Stderr)
			}
			outputs["stdout_truncated"] = result.StdoutTruncated
			outputs["stderr_truncated"] = result.StderrTruncated
			outputs["duration_ms"] = result.DurationMs
		}
		return outputs, nil
	}, nil
}

func buildRead(config Config, in inputs) (call, error) {
	if err := in.closed("path", "offset", "max_bytes"); err != nil {
		return nil, err
	}
	path, err := in.text("path", true)
	if err != nil || !validPath(*path) {
		return nil, errInvalidInput
	}
	offset, err := in.number("offset")
	if err != nil || offset != nil && *offset > 1<<63-1 {
		return nil, errInvalidInput
	}
	limit, err := in.number("max_bytes")
	if err != nil || limit != nil && (*limit < 1 || *limit > 32768) {
		return nil, errInvalidInput
	}
	request := tahiti.FileReadRequest{
		Version: version(), SandboxId: config.SandboxID, Path: *path, Offset: offset,
		MaxBytes: 32768, Scopes: []string{"fs.read"},
	}
	if limit != nil {
		request.MaxBytes = uint32(*limit)
	}
	return func(ctx context.Context, files leased) (map[string]any, error) {
		result, err := files.ReadFile(ctx, request)
		if err != nil {
			return nil, err
		}
		outputs := map[string]any{"offset": result.Offset, "size": result.Size, "eof": result.Eof}
		if utf8.Valid(result.Data) {
			outputs["text"] = string(result.Data)
		} else {
			outputs["data_base64"] = base64.StdEncoding.EncodeToString(result.Data)
		}
		return outputs, nil
	}, nil
}

func buildList(config Config, in inputs) (call, error) {
	if err := in.closed("path"); err != nil {
		return nil, err
	}
	path, err := in.text("path", false)
	if err != nil || path != nil && !validPath(*path) {
		return nil, errInvalidInput
	}
	request := tahiti.FileListRequest{Version: version(), SandboxId: config.SandboxID, Path: path, Scopes: []string{"fs.read"}}
	return func(ctx context.Context, files leased) (map[string]any, error) {
		listing, err := files.ListFiles(ctx, request)
		if err != nil {
			return nil, err
		}
		entries := make([]map[string]any, 0, len(listing.Entries))
		for _, entry := range listing.Entries {
			entries = append(entries, map[string]any{"name": entry.Name, "kind": string(entry.Kind), "size": entry.Size})
		}
		return map[string]any{"entries": entries, "omitted": listing.Omitted}, nil
	}, nil
}

func buildWrite(config Config, in inputs) (call, error) {
	if err := in.closed("path", "content", "overwrite"); err != nil {
		return nil, err
	}
	path, err := in.text("path", true)
	if err != nil || !validPath(*path) {
		return nil, errInvalidInput
	}
	content, err := in.text("content", true)
	if err != nil || len(*content) > 16777216 {
		return nil, errInvalidInput
	}
	overwrite, err := in.flag("overwrite")
	if err != nil {
		return nil, err
	}
	body := []byte(*content)
	sum := sha256.Sum256(body)
	request := tahiti.FileWriteRequest{
		Version: version(), SandboxId: config.SandboxID, Path: *path, Size: uint64(len(body)),
		Sha256: hex.EncodeToString(sum[:]), Overwrite: overwrite, Scopes: []string{"fs.write"},
	}
	return func(ctx context.Context, files leased) (map[string]any, error) {
		result, err := files.WriteFile(ctx, request, body)
		if err != nil {
			return nil, err
		}
		return map[string]any{"size": result.Size, "sha256": result.Sha256}, nil
	}, nil
}

func buildMkdir(config Config, in inputs) (call, error) {
	if err := in.closed("path", "parents"); err != nil {
		return nil, err
	}
	path, err := in.text("path", true)
	if err != nil || !validPath(*path) {
		return nil, errInvalidInput
	}
	parents, err := in.flag("parents")
	if err != nil {
		return nil, err
	}
	request := tahiti.DirectoryCreateRequest{
		Version: version(), SandboxId: config.SandboxID, Path: *path, Parents: parents, Scopes: []string{"fs.write"},
	}
	return func(ctx context.Context, files leased) (map[string]any, error) {
		result, err := files.CreateDirectory(ctx, request)
		if err != nil {
			return nil, err
		}
		return map[string]any{"created": result.Created}, nil
	}, nil
}

// Manifest implements tool.NativeTool: a native-transport manifest with
// one action per enabled operation, each classified so PetalFlow policy can
// require approval for side effects.
func (t *Tool) Manifest() tool.Manifest {
	manifest := tool.NewManifest(ToolName)
	manifest.Tool.Description = "Governed exec and file operations in a Tahiti sandbox."
	manifest.Transport = tool.NewNativeTransport()
	manifest.Actions = map[string]tool.ActionSpec{}
	for name, selected := range t.actions {
		if t.config.enabled(name) {
			manifest.Actions[name] = selected.spec
		}
	}
	return manifest
}

// PetalTools returns one PetalFlow tool per enabled action, named
// computer.<action>, for LLM and tool nodes. Each runs the full governed
// path.
func (t *Tool) PetalTools() []core.PetalTool {
	names := make([]string, 0, len(t.config.Actions))
	names = append(names, t.config.Actions...)
	sort.Strings(names)
	tools := make([]core.PetalTool, 0, len(names))
	for _, name := range names {
		tools = append(tools, petalTool{computer: t, action: name})
	}
	return tools
}

type petalTool struct {
	computer *Tool
	action   string
}

func (p petalTool) Name() string { return ToolName + "." + p.action }

func (p petalTool) Description() string { return p.computer.actions[p.action].spec.Description }

func (p petalTool) Invoke(ctx context.Context, args map[string]any) (map[string]any, error) {
	return p.computer.Invoke(ctx, p.action, args, nil)
}
