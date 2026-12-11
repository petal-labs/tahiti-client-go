package computer

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
)

// Actions the tool can expose, each mapped to one protocol operation.
var allActions = []string{"create_directory", "exec", "list_files", "read_file", "write_file"}

// interpreters run arbitrary code from their arguments, and build tools run
// code from workspace files the agent can write (build scripts, Makefiles,
// package scripts), so allowing one is broad exec. They need an explicit
// interpreter: true.
var interpreters = []string{
	"ash", "bash", "busybox", "csh", "dash", "doas", "env", "expect", "fish", "ksh", "lua",
	"mksh", "nice", "node", "nodejs", "nohup", "perl", "php", "python", "python2", "python3",
	"ruby", "script", "setsid", "sh", "su", "sudo", "tcsh", "timeout", "xargs", "zsh",
	"bazel", "bundle", "cargo", "cc", "clang", "cmake", "composer", "dotnet", "gcc", "gmake",
	"go", "gradle", "gradlew", "hg", "make", "mvn", "ninja", "npm", "npx", "pip", "pnpm",
	"poetry", "rake", "rustc", "uv", "yarn",
}

// readOnlyGit are git subcommands that neither write git's configuration nor
// fetch code; git can only be declared interpreter: false when its
// subcommands are limited to these, because `git config` can name commands
// (core.fsmonitor, hooks) that later git commands run.
var readOnlyGit = []string{"blame", "diff", "grep", "log", "ls-files", "rev-parse", "show", "status"}

// builtinDeniedArgs are options that make a common tool run configured or
// arbitrary programs, or work outside the workspace. They are refused as
// argument prefixes for the program with that base name, in addition to the
// operator's own deny_args.
var builtinDeniedArgs = map[string][]string{
	"git": {
		"-c", "-C", "--config", "--exec", "--upload-pack", "--receive-pack", "--git-dir",
		"--work-tree", "--namespace", "--super-prefix", "--exec-path", "--template",
	},
	"cargo": {"--config", "-Z"},
}

// Command is one allowed program.
type Command struct {
	// Program is the exact absolute path the model must use as argv[0].
	Program string
	// MaxArgs bounds the arguments after the program, at most 127.
	MaxArgs int
	// Interpreter declares whether Program can run arbitrary code. Every
	// command declares it; see ParseConfig for when false is refused.
	Interpreter bool
	// Subcommands, when set, lists the only values allowed as argv[1].
	Subcommands []string
	// Options lists the only options allowed: an argument starting with "-"
	// must equal one, or be "--option=value" for a listed "--option".
	// Abbreviations and aliases a program would accept are refused.
	Options []string
	// DenyArgs lists argument prefixes that are refused anywhere in argv,
	// together with the built-in ones for the program's base name.
	DenyArgs []string
}

// Config is the operator's configuration. None of it comes from the model:
// the sandbox, the enabled actions, the allowed commands, and the timeout
// ceiling bound every invocation, and scopes follow from the action alone.
type Config struct {
	SandboxID    string
	Actions      []string
	Commands     []Command
	MaxTimeoutMS uint32
}

// DefaultMaxTimeoutMS is the exec timeout ceiling when none is configured.
const DefaultMaxTimeoutMS = 60000

// ParseConfig reads registration config. Its keys are closed, so scopes,
// runtimes, tenants, and policy cannot be configured here at all; broad
// exec (no commands, wildcards, relative or unclean paths, or an
// unacknowledged interpreter) is refused.
func ParseConfig(raw map[string]any) (Config, error) {
	for key := range raw {
		if !slices.Contains([]string{"sandbox_id", "actions", "commands", "max_timeout_ms"}, key) {
			return Config{}, fmt.Errorf("unsupported computer config key %q", key)
		}
	}
	sandboxID, _ := raw["sandbox_id"].(string)
	if !validIdentifier(sandboxID) {
		return Config{}, errors.New("computer config needs a sandbox_id identifier")
	}
	config := Config{SandboxID: sandboxID, MaxTimeoutMS: DefaultMaxTimeoutMS}
	actions, ok := stringList(raw["actions"])
	if !ok || len(actions) == 0 {
		return Config{}, errors.New("computer config needs at least one action")
	}
	for _, action := range actions {
		if !slices.Contains(allActions, action) || slices.Contains(config.Actions, action) {
			return Config{}, fmt.Errorf("unsupported or repeated computer action %q", action)
		}
		config.Actions = append(config.Actions, action)
	}
	if value, present := raw["max_timeout_ms"]; present {
		timeout, ok := whole(value)
		if !ok || timeout < 1 || timeout > 300000 {
			return Config{}, errors.New("max_timeout_ms must be 1 to 300000")
		}
		config.MaxTimeoutMS = uint32(timeout)
	}
	commands, err := parseCommands(raw["commands"])
	if err != nil {
		return Config{}, err
	}
	if slices.Contains(config.Actions, "exec") && len(commands) == 0 {
		return Config{}, errors.New("exec needs at least one allowed command")
	}
	// Files the agent writes can steer any program (configuration, scripts,
	// hooks), so with workspace writes every program is acknowledged as able
	// to run code, rather than trusting a list of names.
	if config.enabled("write_file") || config.enabled("create_directory") {
		for _, command := range commands {
			if !command.Interpreter {
				return Config{}, fmt.Errorf("with workspace writes, %s must declare interpreter: true", path.Base(command.Program))
			}
		}
	}
	config.Commands = commands
	return config, nil
}

func parseCommands(raw any) ([]Command, error) {
	if raw == nil {
		return nil, nil
	}
	entries, ok := raw.([]any)
	if !ok || len(entries) > 64 {
		return nil, errors.New("commands must be a list of at most 64 entries")
	}
	commands := make([]Command, 0, len(entries))
	var err error
	for _, entry := range entries {
		fields, ok := entry.(map[string]any)
		if !ok {
			return nil, errors.New("each command must be an object")
		}
		for key := range fields {
			if !slices.Contains([]string{"program", "max_args", "interpreter", "subcommands", "options", "deny_args"}, key) {
				return nil, fmt.Errorf("unsupported command key %q", key)
			}
		}
		command := Command{}
		command.Program, _ = fields["program"].(string)
		if !validProgram(command.Program) {
			return nil, errors.New("a command program must be a clean absolute path")
		}
		if value, present := fields["max_args"]; present {
			count, ok := whole(value)
			if !ok || count < 0 || count > 127 {
				return nil, errors.New("max_args must be 0 to 127")
			}
			command.MaxArgs = int(count)
		}
		if command.Interpreter, ok = fields["interpreter"].(bool); !ok {
			return nil, errors.New("every command must declare interpreter: true or false")
		}
		if command.Subcommands, err = argumentList(fields, "subcommands", true); err != nil {
			return nil, err
		}
		if command.Options, err = argumentList(fields, "options", false); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(command.Options, func(option string) bool { return !strings.HasPrefix(option, "-") }) {
			return nil, errors.New("options must start with -")
		}
		if command.DenyArgs, err = argumentList(fields, "deny_args", false); err != nil {
			return nil, err
		}
		command.DenyArgs = append(command.DenyArgs, builtinDeniedArgs[path.Base(command.Program)]...)
		if !command.Interpreter && runsCode(command) {
			return nil, fmt.Errorf("%s can run arbitrary code; declare interpreter: true", path.Base(command.Program))
		}
		commands = append(commands, command)
	}
	return commands, nil
}

// argumentList reads an optional list of non-empty arguments; subcommands
// may not be options.
func argumentList(fields map[string]any, key string, subcommands bool) ([]string, error) {
	raw, present := fields[key]
	if !present {
		return nil, nil
	}
	values, ok := stringList(raw)
	if !ok || len(values) > 64 {
		return nil, fmt.Errorf("%s must be a list of at most 64 strings", key)
	}
	for _, value := range values {
		if value == "" || len(value) > 256 || strings.ContainsRune(value, 0) || subcommands && strings.HasPrefix(value, "-") {
			return nil, fmt.Errorf("invalid %s entry", key)
		}
	}
	return values, nil
}

func validProgram(program string) bool {
	return len(program) > 1 && len(program) <= 4096 && path.IsAbs(program) &&
		path.Clean(program) == program && !strings.ContainsAny(program, "*?[\x00")
}

func (c Config) enabled(action string) bool {
	return slices.Contains(c.Actions, action)
}

// allows reports whether argv runs an allowed program with an allowed
// subcommand, within its argument limit, and with no denied option.
func (c Config) allows(argv []string) bool {
	index := slices.IndexFunc(c.Commands, func(command Command) bool { return command.Program == argv[0] })
	if index < 0 {
		return false
	}
	command := c.Commands[index]
	if len(argv)-1 > command.MaxArgs {
		return false
	}
	if len(command.Subcommands) > 0 && (len(argv) < 2 || !slices.Contains(command.Subcommands, argv[1])) {
		return false
	}
	for _, argument := range argv[1:] {
		if strings.HasPrefix(argument, "-") && !command.allowsOption(argument) {
			return false
		}
		for _, denied := range command.DenyArgs {
			if strings.HasPrefix(argument, denied) {
				return false
			}
		}
	}
	return true
}

func (c Command) allowsOption(argument string) bool {
	name, _, _ := strings.Cut(argument, "=")
	return slices.Contains(c.Options, argument) || strings.HasPrefix(argument, "--") && slices.Contains(c.Options, name)
}

// runsCode reports whether a program is known to run code from its
// arguments or from workspace files, matching the program family so that
// versioned names (python3.12, gcc-13, x86_64-linux-gnu-gcc) count too.
func runsCode(command Command) bool {
	base := strings.ToLower(path.Base(command.Program))
	families := []string{family(base)}
	if index := strings.LastIndex(base, "-"); index >= 0 {
		families = append(families, family(base[index+1:]))
	}
	for _, name := range families {
		if slices.Contains(interpreters, name) {
			return true
		}
		if name == "git" {
			readOnly := len(command.Subcommands) > 0 && !slices.ContainsFunc(command.Subcommands, func(subcommand string) bool {
				return !slices.Contains(readOnlyGit, subcommand)
			})
			return !readOnly
		}
	}
	return false
}

// family strips a version suffix: python3.12 is python, gcc-13 is gcc.
func family(name string) string {
	return strings.TrimRight(name, "0123456789.-_")
}
