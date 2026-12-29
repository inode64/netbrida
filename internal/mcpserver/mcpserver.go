// Package mcpserver offers the catalog functions as MCP tools over stdin and stdout, limited to the access
// level the configuration grants each device and the network.
package mcpserver

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
)

// maxOutput bounds what one call returns; device pages and transcripts rarely come close.
const maxOutput = 1 << 20

const (
	// sessionIdle is how long a session waits for the next call on its device, below the idle timeout of
	// every device seen (five minutes or more); sessionAge is how long one lives at all.
	sessionIdle = 2 * time.Minute
	sessionAge  = 10 * time.Minute
	// heartbeat is how often a call that lasts tells a client that asked for progress that it still runs:
	// some clients give up on a call after a minute without news.
	heartbeat = 15 * time.Second
)

const (
	// devicesTool lists the devices: the only tool that is no function of the catalog.
	devicesTool = "list_devices"
	deviceParam = "device"
	schemaType  = "type"
	typeString  = "string"
	// accessMeta is where the _meta of a tool gives the access level it may need. The annotations cannot tell
	// backup, whose result may hold secrets, from write.
	accessMeta = "io.github.inode64/access"
)

const instructions = "netbrida manages network devices (switches, UPS network cards, server BMCs, radios, cameras, " +
	"printers, NAS, phones and UniFi devices) " +
	"through their web, console, SNMP or SIP. list_devices shows the devices you may use and the access granted on " +
	"each; every other tool is one function, which takes the device by name. The resources device://NAME and " +
	"backup://NAME/latest (with backup access) give the entry of a device and its latest backup without a " +
	"call, and the prompts port_down, maintenance_window, ups_review, server_down, radio_link_check and " +
	"lan_problem are " +
	"read-only procedures. network_monitor_events gives the problems netbrida monitor found on the LAN and " +
	"its latest events. Passwords, tokens and SNMP " +
	"communities are hidden in the output. Functions with admin access can lock out management or reboot a " +
	"device: confirm with the user before running them."

// ErrArguments reports a call with arguments the tool does not take.
var ErrArguments = errors.New("invalid arguments")

// Serve runs the MCP server until the client disconnects or ctx ends. Calls on a device reuse the session
// the last one left while it is fresh: an agent chains several calls, and some devices lock their console
// or web after a few logins.
func Serve(ctx context.Context, cfg *config.Config, catalog *action.Catalog, version string) error {
	return serve(ctx, cfg, catalog, version, new(mcp.StdioTransport))
}

func serve(
	ctx context.Context, cfg *config.Config, catalog *action.Catalog, version string, transport mcp.Transport,
) error {
	catalog.KeepSessions(sessionIdle, sessionAge)
	defer catalog.CloseSessions(context.WithoutCancel(ctx))

	server := NewServer(cfg, catalog, version)
	server.AddReceivingMiddleware(endingWith(ctx))

	err := server.Run(ctx, transport)
	if err != nil {
		return fmt.Errorf("mcp server: %w", err)
	}

	return nil
}

// endingWith ends the requests in progress when ctx ends. The SDK hides that end from them and then waits for them,
// so a signal would neither stop a long call nor get to the logout of the sessions kept.
func endingWith(ctx context.Context) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(request context.Context, method string, req mcp.Request) (mcp.Result, error) {
			request, cancel := context.WithCancel(request)
			defer cancel()

			stop := context.AfterFunc(ctx, cancel)
			defer stop()

			return next(request, method, req)
		}
	}
}

// NewServer registers list_devices, one tool per function that some device, or the network, allows, a
// resource for each device and its latest backup, and the prompts. A configuration read from a file is read
// again when the file changes, before the next request: adding a device needs no new session.
func NewServer(cfg *config.Config, catalog *action.Catalog, version string) *mcp.Server {
	implementation := new(mcp.Implementation)
	implementation.Name = "netbrida"
	implementation.Version = version

	options := new(mcp.ServerOptions)
	options.Instructions = instructions
	// No logging capability: progress goes into each tool result. Resources are announced even without a
	// device to read: a configuration read again may add the first one.
	options.Capabilities = new(mcp.ServerCapabilities)
	options.Capabilities.Resources = new(mcp.ResourceCapabilities)
	options.Capabilities.Resources.ListChanged = true

	server := mcp.NewServer(implementation, options)
	tools := &toolset{
		config: atomic.Pointer[config.Config]{}, catalog: catalog,
		server: server, client: cfg.ClientName(), tools: nil, resources: nil, log: callLog{mu: sync.Mutex{}},
		stamp: config.StampOf(cfg.Path), refused: refusal{reason: "", stamp: config.StampOf("")},
		heartbeat: heartbeat, mu: sync.Mutex{},
	}

	server.AddTool(tool(devicesTool, "List the devices you may use: type, family, address, description, "+
		"access level and the functions that level allows.", config.LevelRead, config.LevelRead, schema(nil, nil)),
		tools.listDevices)

	tools.install(cfg)
	addPrompts(server)
	server.AddReceivingMiddleware(tools.reloading)

	return server
}

type toolset struct {
	// config is the configuration in use, which a reload replaces while calls run.
	config  atomic.Pointer[config.Config]
	catalog *action.Catalog
	server  *mcp.Server
	// client is the client the server was started for, which each reload selects again; empty for none.
	client string
	// tools and resources are the names registered for the configuration in use.
	tools, resources []string
	// refused is the configuration the log already told is not in use, and why.
	refused   refusal
	log       callLog
	stamp     config.Stamp
	heartbeat time.Duration
	// mu serializes reloads.
	mu sync.Mutex
}

func (t *toolset) cfg() *config.Config { return t.config.Load() }

// install puts cfg in use and registers the tools and resources it allows, removing those it no longer
// does; the server tells clients that the lists changed.
func (t *toolset) install(cfg *config.Config) {
	t.config.Store(cfg)

	var tools []string

	for _, spec := range t.catalog.Specs() {
		if !slices.Contains(tools, spec.Tool()) && t.add(spec) {
			tools = append(tools, spec.Tool())
		}
	}

	t.server.RemoveTools(missing(t.tools, tools)...)
	t.tools = tools

	resources := t.addResources(cfg)
	t.server.RemoveResources(missing(t.resources, resources)...)
	t.resources = resources
}

// missing lists the names of before that now lacks.
func missing(before, now []string) []string {
	return slices.DeleteFunc(slices.Clone(before), func(name string) bool { return slices.Contains(now, name) })
}

// add registers the tool of spec when some device of its kind, or the network, allows it.
func (t *toolset) add(spec *action.Spec) bool {
	devices := t.devices(spec)
	if spec.Kind != config.KindNetwork && len(devices) == 0 {
		return false
	}

	if spec.Kind == config.KindNetwork && t.cfg().Access(nil) < spec.Level {
		return false
	}

	description := spec.Summary
	if spec.Kind != config.KindNetwork {
		description += fmt.Sprintf(" Families: %s.",
			strings.Join(t.catalog.Implementers(spec.Kind, spec.Name), ", "))
	}

	t.server.AddTool(tool(spec.Tool(), description, spec.Level, spec.Top(), schema(spec.Params, devices)),
		func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return t.call(ctx, spec, req.Params.Arguments, progressOf(req)), nil
		})

	return true
}

// devices lists the devices of the spec kind whose access reaches its level and whose configured family,
// if any, implements it.
func (t *toolset) devices(spec *action.Spec) []string {
	if spec.Kind == config.KindNetwork {
		return nil
	}

	families := t.catalog.Implementers(spec.Kind, spec.Name)
	cfg := t.cfg()

	var names []string

	for _, name := range cfg.Names() {
		device, err := cfg.Device(name)
		if err != nil || device.Type != spec.Kind || cfg.Access(device) < spec.Level {
			continue
		}

		if device.Family != "" && !slices.Contains(families, device.Family) {
			continue
		}

		names = append(names, name)
	}

	return names
}

func (t *toolset) call(
	ctx context.Context, spec *action.Spec, raw json.RawMessage, progress *reporter,
) *mcp.CallToolResult {
	started := time.Now()
	device, output, err := t.run(ctx, spec, raw, progress)
	t.record(spec.Tool(), device, raw, spec.Params, output, err, started)

	return result(output, err)
}

// run checks the arguments and the access of the call and runs its function, returning the device, if
// any, and the masked output.
func (t *toolset) run(ctx context.Context, spec *action.Spec, raw json.RawMessage, progress *reporter) (
	string, string, error,
) {
	device, args, err := arguments(spec, raw)
	if err != nil {
		return device, "", err
	}

	cfg := t.cfg()
	ctx = hostlookup.WithConfig(ctx, cfg)
	limit := cfg.Access(nil)

	if spec.Kind != config.KindNetwork {
		name, entry, lookupErr := hostlookup.Device(ctx, cfg, device)
		if lookupErr != nil || entry.Type != spec.Kind || cfg.Access(entry) == config.LevelNone {
			return device, "", fmt.Errorf("%w: no %s device called %q is available", ErrArguments, spec.Kind, device)
		}

		device, limit = name, cfg.Access(entry)
	}

	var output limitedBuffer

	invocation := &action.Invocation{
		Config: cfg, Out: &output, Progress: nil, Access: cfg.Access, Args: args, Device: device,
		Function: spec.Name, Limit: limit,
	}

	if progress != nil {
		invocation.Progress = func(line string) { progress.send(ctx, line) }

		stop := progress.beat(ctx, spec.Tool(), t.heartbeat)
		defer stop()
	}

	err = t.catalog.Run(ctx, invocation)

	return device, output.String(), err
}

// arguments splits the device from the function arguments and refuses names the tool does not take.
func arguments(spec *action.Spec, raw json.RawMessage) (string, action.Args, error) {
	object, err := argumentFields(raw)
	if err != nil {
		return "", action.NewArgs(), err
	}

	var device string

	for name, value := range object {
		switch {
		case name == deviceParam && spec.Kind != config.KindNetwork:
			err = json.Unmarshal(value, &device)
			if err != nil {
				return "", action.NewArgs(), fmt.Errorf("%w: device must be a name", ErrArguments)
			}
		case !spec.HasParam(name):
			return "", action.NewArgs(), fmt.Errorf("%w: %s takes no %q", ErrArguments, spec.Tool(), name)
		}
	}

	if spec.Kind != config.KindNetwork && device == "" {
		return "", action.NewArgs(), fmt.Errorf("%w: %s needs a device", ErrArguments, spec.Tool())
	}

	args, err := action.DecodeFields(spec.Params, object)

	return device, args, err
}

// argumentFields splits the arguments of a call by name; a call without arguments has none.
func argumentFields(raw json.RawMessage) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage

	if len(bytes.TrimSpace(raw)) > 0 {
		err := json.Unmarshal(raw, &object)
		if err != nil {
			return nil, fmt.Errorf("%w: arguments must be a JSON object: %w", ErrArguments, err)
		}
	}

	return object, nil
}

func (t *toolset) listDevices(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	started := time.Now()

	var output string

	found, err := t.available(req.Params.Arguments)
	if err == nil {
		output = found.text()
	}

	t.record(devicesTool, "", req.Params.Arguments, nil, output, err, started)

	answer := result(output, err)
	if err == nil {
		answer.StructuredContent = found
	}

	return answer, nil
}

// listing is what list_devices answers: the devices the client may use, and the network when it may run some
// function on it.
type listing struct {
	Network *networkEntry `json:"network,omitempty"`
	Devices []deviceEntry `json:"devices"`
}

type networkEntry struct {
	Access    string   `json:"access"`
	Functions []string `json:"functions"`
}

type deviceEntry struct {
	Name string      `json:"name"`
	Type config.Kind `json:"type"`
	// Family is missing when it is detected on use.
	Family      string   `json:"family,omitempty"`
	Address     string   `json:"address"`
	Access      string   `json:"access"`
	Description string   `json:"description,omitempty"`
	Functions   []string `json:"functions"`
}

// available is the answer of list_devices, which takes no arguments.
func (t *toolset) available(raw json.RawMessage) (*listing, error) {
	object, err := argumentFields(raw)
	if err != nil {
		return nil, err
	}

	for name := range object {
		return nil, fmt.Errorf("%w: %s takes no %q", ErrArguments, devicesTool, name)
	}

	cfg := t.cfg()
	found := &listing{Network: nil, Devices: []deviceEntry{}}

	for _, name := range cfg.Names() {
		device, deviceErr := cfg.Device(name)
		if deviceErr != nil || cfg.Access(device) == config.LevelNone {
			continue
		}

		found.Devices = append(found.Devices, t.describe(cfg, name, device))
	}

	if functions := t.allowedNetwork(cfg); len(functions) > 0 {
		found.Network = &networkEntry{Access: cfg.Access(nil).String(), Functions: functions}
	}

	return found, nil
}

func (l *listing) text() string {
	var text []byte

	for index := range l.Devices {
		text = append(text, l.Devices[index].text()...)
	}

	if l.Network != nil {
		text = fmt.Appendf(text, "network (no device): access %s\n    functions: %s\n", l.Network.Access,
			strings.Join(l.Network.Functions, ", "))
	}

	if len(text) == 0 {
		return "No device is available to MCP clients: set mcp.access in the configuration.\n"
	}

	return string(text)
}

// describe is the entry of list_devices for one device the client may use.
func (t *toolset) describe(cfg *config.Config, name string, device *config.Device) deviceEntry {
	level := cfg.Access(device)

	return deviceEntry{
		Name: name, Type: device.Type, Family: device.Family, Address: device.Address, Access: level.String(),
		Description: device.Description, Functions: t.allowed(device, level),
	}
}

func (e *deviceEntry) text() string {
	text := fmt.Sprintf("%s: %s, family %s, address %s, access %s", e.Name, e.Type,
		cmp.Or(e.Family, "detected on use"), e.Address, e.Access)

	if e.Description != "" {
		text += ", " + e.Description
	}

	return text + "\n    functions: " + strings.Join(e.Functions, ", ") + "\n"
}

func (t *toolset) allowed(device *config.Device, level config.Level) []string {
	names := []string{}

	for _, spec := range t.catalog.Functions(device.Type) {
		families := t.catalog.Implementers(device.Type, spec.Name)
		if spec.Level <= level && (device.Family == "" || slices.Contains(families, device.Family)) {
			names = append(names, spec.Tool())
		}
	}

	return names
}

func (t *toolset) allowedNetwork(cfg *config.Config) []string {
	var names []string

	for _, spec := range t.catalog.Functions(config.KindNetwork) {
		if spec.Level <= cfg.Access(nil) {
			names = append(names, spec.Tool())
		}
	}

	return names
}

// tool describes a function that needs level, or top when its arguments ask for a change; the annotations and
// the metadata follow top, the most the tool can do.
func tool(name, description string, level, top config.Level, inputSchema map[string]any) *mcp.Tool {
	annotations := new(mcp.ToolAnnotations)
	annotations.ReadOnlyHint = top <= config.LevelRead
	destructive := top >= config.LevelAdmin
	annotations.DestructiveHint = &destructive
	openWorld := true
	annotations.OpenWorldHint = &openWorld

	needs := " Needs " + level.String() + " access."
	if top != level {
		needs = " Needs " + level.String() + " access to read and " + top.String() + " to change the device."
	}

	definition := new(mcp.Tool)
	definition.Name = name
	definition.Description = description + needs
	definition.InputSchema = inputSchema
	definition.Annotations = annotations
	definition.Meta = mcp.Meta{accessMeta: top.String()}

	return definition
}

func schema(params []action.Param, devices []string) map[string]any {
	properties := map[string]any{}
	required := []string{}

	if len(devices) > 0 {
		properties[deviceParam] = map[string]any{
			schemaType: typeString, "examples": devices,
			"description": "Configured device name, or an IP/DHCP/DNS name matching exactly one configured device. " +
				"Available names: " + strings.Join(devices, ", ") + ".",
		}
		required = append(required, deviceParam)
	}

	for _, param := range params {
		property := map[string]any{"description": param.Description}

		switch param.Type {
		case action.Integer:
			property[schemaType] = "integer"
		case action.Boolean:
			property[schemaType] = "boolean"
		case action.Lines:
			property[schemaType] = "array"
			property["items"] = map[string]any{schemaType: typeString}
		case action.String, action.Secret:
			property[schemaType] = typeString
		}

		properties[param.Name] = property

		if param.Required {
			required = append(required, param.Name)
		}
	}

	return map[string]any{
		schemaType: "object", "properties": properties, "required": required, "additionalProperties": false,
	}
}

// result answers a call with its output twice: as text and, for programs, as a JSON object.
func result(output string, err error) *mcp.CallToolResult {
	answer := new(mcp.CallToolResult)
	answer.StructuredContent = structured(output, err)

	if err != nil {
		answer.IsError = true

		if output != "" && !strings.HasSuffix(output, "\n") {
			output += "\n"
		}

		output += "error: " + err.Error()
	}

	text := new(mcp.TextContent)
	text.Text = output
	answer.Content = []mcp.Content{text}

	return answer
}

// structured is the JSON object of an output: the one the function wrote, else its text under text. A call that
// failed adds why under error.
func structured(output string, err error) map[string]any {
	object := map[string]any{"text": output}

	// Raw values keep the numbers as the function wrote them.
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(output), &fields) == nil && fields != nil {
		object = make(map[string]any, len(fields)+1)
		for name, value := range fields {
			object[name] = value
		}
	}

	if err != nil {
		object["error"] = err.Error()
	}

	return object
}

// limitedBuffer keeps the first maxOutput bytes and notes that the rest was cut.
type limitedBuffer struct {
	data bytes.Buffer
	cut  bool
}

// Write accepts everything, so the masker in front sees no short write.
func (b *limitedBuffer) Write(data []byte) (int, error) {
	size := len(data)

	room := maxOutput - b.data.Len()
	if room < len(data) {
		b.cut = true
		data = data[:max(room, 0)]
	}

	b.data.Write(data) //nolint:errcheck // bytes.Buffer writes do not fail.

	return size, nil
}

func (b *limitedBuffer) String() string {
	if b.cut {
		return b.data.String() + "\n[output cut]\n"
	}

	return b.data.String()
}
