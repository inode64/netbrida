// Package cli parses the netbrida command line.
package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/buildinfo"
	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/mcpserver"
	"github.com/inode64/netbrida/internal/monitor"
)

// ErrUsage marks a command line netbrida does not accept.
var ErrUsage = errors.New("invalid usage")

// configEnv names the configuration file when -c does not.
const configEnv = "NETBRIDA_CONFIG"

// The commands netbrida takes besides a device name.
const (
	commandVersion    = "version"
	commandHelp       = "help"
	commandFunctions  = "functions"
	commandCompletion = "completion"
	commandDevices    = "devices"
	commandMCP        = "mcp"
	commandMetrics    = "metrics"
	commandMonitor    = "monitor"
	commandNet        = "net"
)

// The parameters the command line itself takes, and completes for the functions that take one of that name.
const (
	paramType   = "type"
	paramTag    = "tag"
	paramClient = "client"
)

const usageText = `Usage:
  netbrida [-c FILE] devices [--type TYPE] [--tag TAG]... [--client NAME]
                                             list the configured devices
  netbrida [-c FILE] functions [TYPE]        list the functions and their parameters
  netbrida [-c FILE] DEVICE FUNCTION [--PARAM VALUE]...
                                             run a function on a device
  netbrida [-c FILE] net FUNCTION [--PARAM VALUE]...
                                             run a function on the network
  netbrida [-c FILE] mcp [--client NAME]     serve the functions over MCP on stdin and stdout
  netbrida [-c FILE] monitor [--once | --test-notify]
                                             run the LAN audits every period and notify problems
  netbrida [-c FILE] metrics                 print what this host keeps as Prometheus metrics
  netbrida completion bash|zsh|fish          print the shell completion script
  netbrida -version                          print the build identity

The configuration is FILE, else $NETBRIDA_CONFIG, else ` + config.DefaultPath + `.
A list parameter can be repeated; when a required one is missing it is read from
standard input, one item per line. DEVICE FUNCTION --help describes a function.
For printer address-book-add, --prompt asks for missing contact fields.

Options:
`

// IO is where a run reads and writes.
type IO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// Run executes netbrida with args, which exclude the program name.
func Run(ctx context.Context, args []string, streams IO) error {
	flags := flag.NewFlagSet("netbrida", flag.ContinueOnError)
	flags.SetOutput(streams.Stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(flags.Output(), usageText) //nolint:errcheck // Usage is best effort.

		flags.PrintDefaults()
	}

	showVersion := flags.Bool("version", false, "print the build identity and exit")
	configPath := flags.String("c", "", "configuration file")

	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	if *showVersion {
		if flags.NArg() > 0 {
			return fmt.Errorf("%w: -version takes no arguments", ErrUsage)
		}

		return printVersion(streams.Stdout)
	}

	if flags.NArg() == 0 {
		flags.Usage()

		return fmt.Errorf("%w: no command", ErrUsage)
	}

	cat, err := catalog.New()
	if err != nil {
		return err
	}

	command := &command{catalog: cat, streams: streams, configPath: *configPath, args: flags.Args()}

	return command.run(ctx, flags)
}

type command struct {
	catalog    *action.Catalog
	streams    IO
	configPath string
	args       []string
}

func (c *command) run(ctx context.Context, flags *flag.FlagSet) error {
	// As --version does, and so that netbrida help TOPIC does not pass for help on it.
	if (c.args[0] == commandVersion || c.args[0] == commandHelp) && len(c.args) > 1 {
		return fmt.Errorf("%w: %s takes no arguments", ErrUsage, c.args[0])
	}

	switch c.args[0] {
	case commandVersion:
		return printVersion(c.streams.Stdout)
	case commandHelp:
		flags.SetOutput(c.streams.Stdout)
		flags.Usage()

		return nil
	case commandFunctions:
		return c.functions()
	case commandCompletion:
		return printCompletion(c.args[1:], c.streams)
	case completeCommand:
		return c.complete(c.args[1:])
	}

	return c.configured(ctx)
}

// configured runs the commands that need the configuration.
func (c *command) configured(ctx context.Context) error {
	cfg, err := c.load()
	if err != nil {
		return err
	}

	switch c.args[0] {
	case commandDevices:
		return devices(cfg, c.args[1:], c.streams)
	case commandMCP:
		return c.serve(ctx, cfg)
	case commandMetrics:
		return c.metrics(ctx, cfg)
	case commandMonitor:
		return c.monitor(ctx, cfg)
	case commandNet:
		return c.invoke(ctx, cfg, "", c.args[1:])
	default:
		return c.invoke(ctx, cfg, c.args[0], c.args[1:])
	}
}

// serve runs the MCP server, for the client --client names if it does.
func (c *command) serve(ctx context.Context, cfg *config.Config) error {
	args, err := parseArgs(mcpParams(), c.args[1:], c.streams.Stdin)
	if err != nil {
		return err
	}

	err = selectClient(cfg, args)
	if err != nil {
		return err
	}

	return mcpserver.Serve(ctx, cfg, c.catalog, buildinfo.Line())
}

// monitor runs the LAN audits until ctx ends, once with --once, or sends a test message with --test-notify.
func (c *command) monitor(ctx context.Context, cfg *config.Config) error {
	args, err := parseArgs(monitorParams(), c.args[1:], c.streams.Stdin)
	if err != nil {
		return err
	}

	if args.Bool(paramTestNotify) {
		if args.Bool(paramOnce) {
			return fmt.Errorf("%w: --once and --test-notify exclude each other", ErrUsage)
		}

		return monitor.SendTest(ctx, cfg, c.streams.Stdout)
	}

	options := &monitor.Options{Log: slog.New(slog.NewTextHandler(c.streams.Stderr, nil)), Once: args.Bool(paramOnce)}

	return monitor.Run(ctx, cfg, c.catalog, options)
}

func (c *command) load() (*config.Config, error) {
	path := c.configPath
	if path == "" {
		path = os.Getenv(configEnv)
	}

	if path == "" {
		path = config.DefaultPath
	}

	cfg, err := config.Load(path)
	if err != nil {
		return nil, err
	}

	err = c.catalog.CheckFamilies(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return cfg, nil
}

func (c *command) invoke(ctx context.Context, cfg *config.Config, device string, rest []string) error {
	if len(rest) == 0 {
		return fmt.Errorf("%w: name a function; netbrida functions lists them", ErrUsage)
	}

	ctx = hostlookup.WithConfig(ctx, cfg)
	kind := config.KindNetwork

	if device != "" {
		name, entry, err := hostlookup.Device(ctx, cfg, device)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}

		device, kind = name, entry.Type
	}

	spec := c.function(kind, rest[0])
	if spec == nil {
		return fmt.Errorf("%w: %s has no function %q; netbrida functions %s lists them", ErrUsage, kind, rest[0], kind)
	}

	if len(rest) > 1 && (rest[1] == "--help" || rest[1] == "-h") {
		return describe(c.streams.Stdout, spec, c.catalog.Implementers(kind, spec.Name))
	}

	words, prompt := contactPrompt(spec, rest[1:])

	args, err := parseArgs(spec.Params, words, c.streams.Stdin)
	if err != nil {
		return err
	}

	if prompt {
		params, fieldsErr := c.contactParams(ctx, cfg, device, spec)
		if fieldsErr != nil {
			return fieldsErr
		}

		err = promptContact(params, args, c.streams)
		if err != nil {
			return err
		}
	}

	// What the function lacks is a mistake of the command line, told before the device is contacted.
	err = spec.Check(args)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	return c.catalog.Run(ctx, &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: c.streams.Stdout, Args: args, Device: device, Function: spec.Name,
		Limit: config.LevelAdmin,
	})
}

func (c *command) function(kind config.Kind, name string) *action.Spec {
	for _, spec := range c.catalog.Functions(kind) {
		if spec.Name == name {
			return spec
		}
	}

	return nil
}

// parseArgs reads --name value, --name=value and, for switches, --name; dashes and underscores in names
// are the same.
func parseArgs(params []action.Param, words []string, stdin io.Reader) (action.Args, error) {
	args := action.NewArgs()

	for index := 0; index < len(words); index++ {
		word := words[index]
		if !strings.HasPrefix(word, "-") {
			return args, fmt.Errorf("%w: unexpected argument %q", ErrUsage, word)
		}

		name, value, hasValue := strings.Cut(strings.TrimLeft(word, "-"), "=")
		name = strings.ReplaceAll(name, "-", "_")

		param, found := action.FindParam(params, name)
		if !found {
			return args, fmt.Errorf("%w: unknown parameter --%s", ErrUsage, name)
		}

		if !hasValue && param.Type != action.Boolean {
			index++
			if index >= len(words) {
				return args, fmt.Errorf("%w: --%s needs a value", ErrUsage, name)
			}

			value = words[index]
		}

		err := setArg(args, param, value, hasValue)
		if err != nil {
			return args, err
		}
	}

	return args, readMissingLines(params, args, stdin)
}

func setArg(args action.Args, param action.Param, value string, hasValue bool) error {
	switch param.Type {
	case action.Boolean:
		enabled := true

		if hasValue {
			var err error

			enabled, err = strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("%w: --%s takes true or false", ErrUsage, param.Name)
			}
		}

		args.Set(param.Name, enabled)
	case action.Integer:
		number, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("%w: --%s takes a whole number", ErrUsage, param.Name)
		}

		args.Set(param.Name, number)
	case action.Lines:
		args.Set(param.Name, append(args.Lines(param.Name), value))
	case action.String, action.Secret:
		args.Set(param.Name, value)
	}

	return nil
}

// readMissingLines reads the first required list that the command line left out from standard input.
func readMissingLines(params []action.Param, args action.Args, stdin io.Reader) error {
	for _, param := range params {
		if param.Type != action.Lines || !param.Required || args.Has(param.Name) {
			continue
		}

		var lines []string

		scanner := bufio.NewScanner(stdin)
		for scanner.Scan() {
			if line := strings.TrimRight(scanner.Text(), "\r"); strings.TrimSpace(line) != "" {
				lines = append(lines, line)
			}
		}

		err := scanner.Err()
		if err != nil {
			return fmt.Errorf("read --%s from standard input: %w", param.Name, err)
		}

		if len(lines) > 0 {
			args.Set(param.Name, lines)
		}

		return nil
	}

	return nil
}

// clientParam names a client of the configuration, whose access level and call log apply instead.
func clientParam() action.Param {
	return action.Param{
		Name: paramClient, Description: "The MCP client of the configuration whose access level applies.",
		Type: action.String, Required: false,
	}
}

// mcpParams are the parameters of the mcp command.
func mcpParams() []action.Param { return []action.Param{clientParam()} }

// Parameters of the monitor command.
const (
	paramOnce       = "once"
	paramTestNotify = "test_notify"
)

// monitorParams are the parameters of the monitor command.
func monitorParams() []action.Param {
	return []action.Param{
		{
			Name: paramOnce, Description: "Run one cycle. Exit 1 if an audit or the final state write fails, " +
				"3 for open problems at or above the notification threshold, otherwise 0.",
			Type: action.Boolean, Required: false,
		},
		{
			Name: paramTestNotify, Description: "Send a test message on every channel and tell how each went.",
			Type: action.Boolean, Required: false,
		},
	}
}

// selectClient selects the client --client names, if any. An empty name, as a wrapper with an unset variable
// gives, is an unknown client: without one, the levels of the whole file would apply.
func selectClient(cfg *config.Config, args action.Args) error {
	if !args.Has(paramClient) {
		return nil
	}

	err := cfg.Select(args.String(paramClient))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}

	return nil
}

// deviceFilters are the parameters of the devices command.
func deviceFilters() []action.Param {
	return []action.Param{
		{Name: paramType, Description: "Only devices of this type.", Type: action.String, Required: false},
		{
			Name:        paramTag,
			Description: "Only devices with every one of these tags.",
			Type:        action.Lines,
			Required:    false,
		},
		clientParam(),
	}
}

func devices(cfg *config.Config, words []string, streams IO) error {
	args, err := parseArgs(deviceFilters(), words, streams.Stdin)
	if err != nil {
		return err
	}

	kind := config.Kind(args.String(paramType))
	if kind != "" && !slices.Contains(config.Kinds(), kind) {
		return fmt.Errorf("%w: type %q is not one of %v", ErrUsage, kind, config.Kinds())
	}

	err = selectClient(cfg, args)
	if err != nil {
		return err
	}

	table := tabwriter.NewWriter(streams.Stdout, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.

	_, err = fmt.Fprintln(table, "NAME\tTYPE\tFAMILY\tADDRESS\tMCP\tTAGS\tDESCRIPTION")

	for _, name := range cfg.Names() {
		if err != nil {
			break
		}

		device, lookupErr := cfg.Device(name)
		if lookupErr != nil {
			return lookupErr
		}

		if kind != "" && device.Type != kind || !device.Tagged(args.Lines(paramTag)) {
			continue
		}

		family := cmp.Or(device.Family, "(detected)")
		tags := cmp.Or(strings.Join(device.Tags, ","), "-")

		_, err = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", name, device.Type, family, device.Address,
			cfg.Access(device), tags, device.Description)
	}

	if err == nil {
		err = table.Flush()
	}

	if err != nil {
		return fmt.Errorf("write devices: %w", err)
	}

	return nil
}

func (c *command) functions() error {
	kinds := append(config.Kinds(), config.KindNetwork)

	types := c.args[1:]

	switch {
	case len(types) > 1:
		return fmt.Errorf("%w: functions takes at most one type", ErrUsage)
	case len(types) == 1 && !slices.Contains(kinds, config.Kind(types[0])):
		return fmt.Errorf("%w: type %q is not one of %v", ErrUsage, types[0], kinds)
	case len(types) == 1:
		kinds = []config.Kind{config.Kind(types[0])}
	}

	for _, kind := range kinds {
		for _, spec := range c.catalog.Functions(kind) {
			err := describe(c.streams.Stdout, spec, c.catalog.Implementers(kind, spec.Name))
			if err != nil {
				return err
			}
		}
	}

	return nil
}

func describe(out io.Writer, spec *action.Spec, families []string) error {
	text := fmt.Appendf(nil, "%s %s (%s access", spec.Kind, spec.Name, spec.Level)
	if top := spec.Top(); top != spec.Level {
		text = fmt.Appendf(text, ", %s to change", top)
	}

	if len(families) > 0 && spec.Kind != config.KindNetwork {
		text = fmt.Appendf(text, "; %s", strings.Join(families, ", "))
	}

	text = fmt.Appendf(text, ")\n    %s\n", spec.Summary)

	for _, param := range spec.Params {
		required := ""
		if param.Required {
			required = " (required)"
		}

		text = fmt.Appendf(text, "    --%s %s%s: %s\n", strings.ReplaceAll(param.Name, "_", "-"),
			typeName(param.Type), required, param.Description)
	}

	_, err := out.Write(append(text, '\n'))
	if err != nil {
		return fmt.Errorf("write functions: %w", err)
	}

	return nil
}

func typeName(kind action.ParamType) string {
	switch kind {
	case action.Integer:
		return "NUMBER"
	case action.Boolean:
		return "[=true|false]"
	case action.Lines:
		return "LINE..."
	case action.String:
		return "TEXT"
	case action.Secret:
		return "SECRET"
	}

	return ""
}

func printVersion(stdout io.Writer) error {
	_, err := fmt.Fprintln(stdout, buildinfo.Line())
	if err != nil {
		return fmt.Errorf("write version: %w", err)
	}

	return nil
}
