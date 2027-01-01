package mcpserver_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/mcpserver"
)

func echo(_ context.Context, req *action.Request) error {
	req.Printf("%s %s %v", req.Name, req.Args.String(textParam), req.Args.Lines("items"))

	if key := req.Args.String(keyParam); key != "" {
		req.Printf("key %s", key)
	}

	return nil
}

const (
	ledTool     = "switch_led"
	textParam   = "text"
	keyParam    = "key"
	deviceKey   = "device"
	readDevice  = "sw-read"
	writeDevice = "sw-write"
	showName    = "show"
	showTool    = "switch_show"
	listTool    = "list_devices"
	// reloadLine is what the call log calls the configuration read again.
	reloadLine = "reload"
	hidden     = "sw-hidden"
	failure    = "error"
)

func testCatalog(t *testing.T) *action.Catalog {
	t.Helper()

	params := []action.Param{
		{Name: textParam, Description: "Text.", Type: action.String, Required: true},
		{Name: "items", Description: "Items.", Type: action.Lines, Required: false},
		{Name: keyParam, Description: "Key.", Type: action.Secret, Required: false},
	}

	catalog, err := action.NewCatalog([]action.Kind{
		{Resolve: nil, Kind: config.KindSwitch, Families: []string{"fam-a", "fam-b"}},
	}, []*action.Spec{
		{
			Run: echo, Kind: config.KindSwitch, Name: showName, Summary: "Show.", Families: nil, Params: params,
			Change: nil, Level: config.LevelRead,
		},
		{
			Run: echo, Kind: config.KindSwitch, Name: "reboot", Summary: "Reboot.", Families: nil, Params: nil,
			Change: nil, Level: config.LevelAdmin,
		},
		{
			Run: echo, Kind: config.KindSwitch, Name: "save", Summary: "Save.", Families: []string{"fam-b"},
			Params: nil, Change: nil, Level: config.LevelWrite,
		},
		{
			Run: echo, Kind: config.KindNetwork, Name: "sweep", Summary: "Sweep.", Families: nil, Params: params,
			Change: nil, Level: config.LevelRead,
		},
		{
			Run: echo, Kind: config.KindSwitch, Name: "led", Summary: "LED.", Families: nil, Params: params,
			Level: config.LevelRead, Change: &action.Change{
				Asked: func(args action.Args) bool { return args.String(textParam) != showName },
				Level: config.LevelWrite,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	return catalog
}

func connect(t *testing.T) *mcp.ClientSession {
	t.Helper()

	return connectWith(t, nil)
}

func connectWith(t *testing.T, options *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()

	cfg, err := config.Parse([]byte(`global:
  user: admin
  password: Secret123
  mcp:
    access: read
devices:
  sw-write:
    address: 192.0.2.1
    type: switch
    family: fam-a
    mcp:
      access: write
  sw-read:
    address: 192.0.2.2
    type: switch
    family: fam-b
  sw-paused:
    address: 192.0.2.4
    type: switch
    family: fam-a
    disabled: true
  sw-hidden:
    address: 192.0.2.3
    type: switch
    family: fam-a
    mcp:
      access: none
`))
	if err != nil {
		t.Fatal(err)
	}

	return connectTo(t, mcpserver.NewServer(cfg, testCatalog(t), "test"), options)
}

// connectTo opens a client session with server.
func connectTo(t *testing.T, server *mcp.Server, options *mcp.ClientOptions) *mcp.ClientSession {
	t.Helper()

	serverTransport, clientTransport := mcp.NewInMemoryTransports()

	_, err := server.Connect(t.Context(), serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}

	implementation := new(mcp.Implementation)
	implementation.Name = "test"

	session, err := mcp.NewClient(implementation, options).Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = session.Close() }) //nolint:errcheck // Test cleanup.

	return session
}

func call(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()

	params := new(mcp.CallToolParams)
	params.Name, params.Arguments = name, args

	result, err := session.CallTool(t.Context(), params)
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}

	text, isText := result.Content[0].(*mcp.TextContent)
	if !isText {
		t.Fatalf("CallTool(%s) content is %T", name, result.Content[0])
	}

	return text.Text, result.IsError
}

func TestToolsFollowAccessLevels(t *testing.T) {
	t.Parallel()

	session := connect(t)

	tools, err := session.ListTools(t.Context(), new(mcp.ListToolsParams))
	if err != nil {
		t.Fatal(err)
	}

	devices := map[string][]string{}

	for _, tool := range tools.Tools {
		schema, _ := tool.InputSchema.(map[string]any)         //nolint:errcheck // Checked below.
		properties, _ := schema["properties"].(map[string]any) //nolint:errcheck // Checked below.
		device, _ := properties[deviceKey].(map[string]any)    //nolint:errcheck // Checked below.
		names, _ := device["examples"].([]any)                 //nolint:errcheck // Checked below.

		devices[tool.Name] = nil

		for _, name := range names {
			text, isText := name.(string)
			if !isText {
				t.Fatalf("tool %s lists device %v", tool.Name, name)
			}

			devices[tool.Name] = append(devices[tool.Name], text)
		}
	}

	// reboot needs admin, which no device grants; save is fam-b only and sw-read grants only read.
	want := map[string][]string{
		listTool: nil, showTool: {readDevice, writeDevice}, "network_sweep": nil,
		ledTool: {readDevice, writeDevice},
	}
	if len(devices) != len(want) {
		t.Fatalf("tools = %v; want %v", devices, want)
	}

	for name, names := range want {
		if got, found := devices[name]; !found || !slices.Equal(got, names) {
			t.Fatalf("tool %s devices = %v; want %v", name, got, names)
		}
	}
}

func TestToolsAnnotateTheLevelOfAChange(t *testing.T) {
	t.Parallel()

	tools, err := connect(t).ListTools(t.Context(), new(mcp.ListToolsParams))
	if err != nil {
		t.Fatal(err)
	}

	// A tool that reads unless asked to change the device is annotated as one that changes it.
	for _, tool := range tools.Tools {
		readOnly := tool.Name != ledTool

		level := config.LevelRead
		if !readOnly {
			level = config.LevelWrite
		}

		if got := tool.Meta["io.github.inode64/access"]; got != level.String() {
			t.Errorf("tool %s has the access level %v in its metadata; want %s", tool.Name, got, level)
		}

		if tool.Annotations.ReadOnlyHint != readOnly {
			t.Errorf("tool %s ReadOnlyHint = %t; want %t", tool.Name, tool.Annotations.ReadOnlyHint, readOnly)
		}

		if !readOnly &&
			!strings.HasSuffix(tool.Description, "Needs read access to read and write to change the device.") {
			t.Errorf("tool %s description = %q", tool.Name, tool.Description)
		}
	}
}

func TestCallsCheckDevicesAndArguments(t *testing.T) {
	t.Parallel()

	session := connect(t)

	text, isError := call(t, session, showTool,
		map[string]any{deviceKey: readDevice, textParam: "hi", "items": "a\nb"})
	if isError || text != "sw-read hi [a b]\n" {
		t.Fatalf("switch_show = %q, error %v", text, isError)
	}

	for _, args := range []map[string]any{
		{deviceKey: hidden, textParam: "hi"},
		{deviceKey: "sw-paused", textParam: "hi"},
		{deviceKey: readDevice},
		{deviceKey: readDevice, textParam: "hi", "other": 1},
		{textParam: "hi"},
	} {
		text, isError = call(t, session, showTool, args)
		if !isError || !strings.HasPrefix(text, "error: ") {
			t.Errorf("switch_show(%v) = %q, error %v; want a tool error", args, text, isError)
		}
	}

	text, isError = call(t, session, "network_sweep", map[string]any{textParam: "net"})
	if isError || text != " net []\n" {
		t.Fatalf("network_sweep = %q, error %v", text, isError)
	}

	text, _ = call(t, session, listTool, nil)
	if strings.Contains(text, hidden) || !strings.Contains(text, "sw-write: switch, family fam-a") ||
		!strings.Contains(text, "network (no device): access read") {
		t.Fatalf("list_devices = %q", text)
	}

	text, isError = call(t, session, listTool, map[string]any{"other": 1})
	if !isError || !strings.Contains(text, `list_devices takes no "other"`) {
		t.Fatalf("list_devices with an unknown argument = %q, error %v; want a refusal", text, isError)
	}
}

func TestListDevicesAnswersAnObject(t *testing.T) {
	t.Parallel()

	params := new(mcp.CallToolParams)
	params.Name = listTool

	result, err := connect(t).CallTool(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}

	got, err := json.Marshal(result.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}

	want := `{"devices":[` +
		`{"access":"read","address":"192.0.2.4","description":"[disabled]","family":"fam-a","functions":[],` +
		`"name":"sw-paused","type":"switch"},` +
		`{"access":"read","address":"192.0.2.2","family":"fam-b","functions":["switch_show","switch_led"],` +
		`"name":"sw-read","type":"switch"},` +
		`{"access":"write","address":"192.0.2.1","family":"fam-a","functions":["switch_show","switch_led"],` +
		`"name":"sw-write","type":"switch"}],"network":{"access":"read","functions":["network_sweep"]}}`
	if string(got) != want {
		t.Errorf("list_devices = %s; want %s", got, want)
	}
}

func TestCallsCheckTheLevelOfAChange(t *testing.T) {
	t.Parallel()

	session := connect(t)

	// led reads with read access and changes the device only with write access.
	text, isError := call(t, session, ledTool, map[string]any{deviceKey: readDevice, textParam: showName})
	if isError || text != "sw-read show []\n" {
		t.Fatalf("switch_led show = %q, error %v", text, isError)
	}

	text, isError = call(t, session, ledTool, map[string]any{deviceKey: readDevice, textParam: "on"})
	if !isError || !strings.Contains(text, "needs write access") {
		t.Fatalf("switch_led on with read access = %q, error %v; want a denial", text, isError)
	}

	text, isError = call(t, session, ledTool, map[string]any{deviceKey: writeDevice, textParam: "on"})
	if isError || text != "sw-write on []\n" {
		t.Fatalf("switch_led on with write access = %q, error %v", text, isError)
	}
}

func TestCallsWithAProgressTokenReportEachLine(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var (
			messages []string
			tokens   []any
		)

		options := new(mcp.ClientOptions)
		options.ProgressNotificationHandler = func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			messages = append(messages, req.Params.Message)
			tokens = append(tokens, req.Params.ProgressToken)
		}

		session := connectWith(t, options)

		params := new(mcp.CallToolParams)
		params.Name = showTool
		params.Arguments = map[string]any{deviceKey: readDevice, textParam: "Secret123"}
		params.SetProgressToken("call-1")

		_, err := session.CallTool(t.Context(), params)
		if err != nil {
			t.Fatal(err)
		}

		// Without a token the client gets no notifications.
		call(t, session, showTool, map[string]any{deviceKey: readDevice, textParam: "plain"})

		// Every notification has arrived once nothing else can run.
		synctest.Wait()

		if len(messages) != 1 || len(tokens) != 1 || messages[0] != readDevice+" Secret123 []" ||
			tokens[0] != "call-1" {
			t.Fatalf("progress messages %q, tokens %v", messages, tokens)
		}
	})
}

func TestDeviceAddressAliasesRetainPermissions(t *testing.T) {
	t.Parallel()
	session := connect(t)

	output, failed := call(t, session, showTool, map[string]any{deviceKey: "192.0.2.2", textParam: showName})
	if failed || !strings.HasPrefix(output, readDevice+" ") {
		t.Fatalf("alias did not use configured identity: %s (%v)", output, failed)
	}

	for _, test := range []struct{ tool, address, text string }{
		{tool: showTool, address: "192.0.2.3", text: showName},
		{tool: ledTool, address: "192.0.2.2", text: "off"},
	} {
		output, failed = call(t, session, test.tool, map[string]any{deviceKey: test.address, textParam: test.text})
		if !failed {
			t.Fatalf("alias bypassed permissions: %s", output)
		}
	}
}
