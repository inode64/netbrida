package mcpserver_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/mcpserver"
)

const (
	fixturePassword  = "Secret123"
	fixtureCommunity = "fixture-ro"
	// copyDevice may also take backups, and read them.
	copyDevice = "sw-copy"
	readURI    = "device://" + readDevice
	copyURI    = "device://" + copyDevice
	backupURI  = "backup://" + copyDevice + "/latest"
)

// fileConfig is a configuration read from a file, with a call log and a backups directory in dir.
func fileConfig(dir, extra string) string {
	return "global:\n  user: admin\n  password: " + fixturePassword + "\n  backups: " + filepath.Join(dir, "backups") +
		"\n  snmp:\n    community: " + fixtureCommunity + "\n  mcp:\n    access: read\n    log: " +
		filepath.Join(dir, "calls.log") + "\ndevices:\n  sw-read:\n    address: 192.0.2.2\n    type: switch\n" +
		"    family: fam-b\n  sw-hidden:\n    address: 192.0.2.3\n    type: switch\n    family: fam-a\n" +
		"    mcp:\n      access: none\n" + extra
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// serveFile connects a client to a server on the configuration of fileConfig with extra devices; it returns
// the directory.
func serveFile(t *testing.T, extra string) (*mcp.ClientSession, string) {
	t.Helper()

	return serveFileAs(t, extra, "")
}

// serveFileAs is serveFile for the client of the configuration called client, if not empty; DIR in extra
// stands for the directory.
func serveFileAs(t *testing.T, extra, client string) (*mcp.ClientSession, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "netbrida.yaml")
	writeFile(t, path, fileConfig(dir, strings.ReplaceAll(extra, "DIR", dir)))

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if client != "" {
		err = cfg.Select(client)
		if err != nil {
			t.Fatal(err)
		}
	}

	return connectTo(t, mcpserver.NewServer(cfg, testCatalog(t), "test"), nil), dir
}

func readResource(t *testing.T, session *mcp.ClientSession, uri string) ([]*mcp.ResourceContents, error) {
	t.Helper()

	params := new(mcp.ReadResourceParams)
	params.URI = uri

	result, err := session.ReadResource(t.Context(), params)
	if err != nil {
		return nil, err //nolint:wrapcheck // The test reads the error as the server sent it.
	}

	return result.Contents, nil
}

func resourceURIs(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()

	listed, err := session.ListResources(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}

	uris := make([]string, 0, len(listed.Resources))
	for _, item := range listed.Resources {
		uris = append(uris, item.URI)
	}

	return uris
}

// writeBackups leaves two backups of copyDevice, the newest with a text and a binary file, and one of
// readDevice and of sw-hidden.
func writeBackups(t *testing.T, dir string) {
	t.Helper()

	backups := filepath.Join(dir, "backups")

	err := os.Mkdir(backups, 0o700)
	if err != nil {
		t.Fatal(err)
	}

	writeFile(t, filepath.Join(backups, "sw-copy-20261201-100000.cfg"), "hostname old\n")
	writeFile(t, filepath.Join(backups, "sw-copy-20261205-090000.cfg"), "hostname sw\nsnmp-server community "+
		fixtureCommunity+" ro\nuser admin password "+fixturePassword+"\nwpa.1.psk=linkkey\n"+
		"wpa.2.psk=correct horse battery staple\nusers.1.password=ab;cd,ef\n"+`{"password":"my secret phrase"}`+"\n"+
		"ssh user admin authentication-method password\nend\n\x00")
	writeFile(t, filepath.Join(backups, "sw-copy-20261205-090000.bin"), "\x00\x01config")
	writeFile(t, filepath.Join(backups, "sw-read-20261205-090000.cfg"), "hostname read\n")
	writeFile(t, filepath.Join(backups, "sw-hidden-20261205-090000.cfg"), "hostname hidden\n")
}

// serveBackups serves copyDevice, with backup access, next to the devices of fileConfig, with the backups of
// writeBackups; it returns the directory too.
func serveBackups(t *testing.T) (*mcp.ClientSession, string) {
	t.Helper()

	session, dir := serveFile(t, "  "+copyDevice+":\n    address: 192.0.2.4\n    type: switch\n    family: fam-b\n"+
		"    mcp:\n      access: backup\n")
	writeBackups(t, dir)

	return session, dir
}

func TestResourcesFollowTheAccessLevel(t *testing.T) {
	t.Parallel()

	session, _ := serveBackups(t)

	uris := resourceURIs(t, session)
	slices.Sort(uris)

	if !slices.Equal(uris, []string{backupURI, copyURI, readURI}) {
		t.Fatalf("resources = %q", uris)
	}

	// Read access tells neither the backup nor its name.
	entry, err := readResource(t, session, readURI)
	if err != nil || !strings.Contains(entry[0].Text, "sw-read: switch, family fam-b, address 192.0.2.2") ||
		strings.Contains(entry[0].Text, "latest backup") {
		t.Fatalf("device resource of %s = %v, %v", readDevice, entry, err)
	}

	entry, err = readResource(t, session, copyURI)
	if err != nil ||
		!strings.Contains(entry[0].Text, "latest backup: sw-copy-20261205-090000.bin, sw-copy-20261205-090000.cfg") {
		t.Fatalf("device resource of %s = %v, %v", copyDevice, entry, err)
	}

	for _, uri := range []string{"backup://" + readDevice + "/latest", "device://sw-hidden"} {
		_, err = readResource(t, session, uri)
		if err == nil {
			t.Fatalf("%s was read", uri)
		}
	}
}

func TestBackupResourceReadsAreLogged(t *testing.T) {
	t.Parallel()

	session, dir := serveBackups(t)

	_, err := readResource(t, session, backupURI)
	if err != nil {
		t.Fatal(err)
	}

	err = os.RemoveAll(filepath.Join(dir, "backups"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = readResource(t, session, backupURI)
	if err == nil {
		t.Fatal("a missing backup was read")
	}

	lines := logLines(t, dir)
	if len(lines) != 2 {
		t.Fatalf("call log has %d lines: %v", len(lines), lines)
	}

	output, isText := lines[0]["output"].(string)
	if lines[0]["tool"] != backupURI || lines[0]["device"] != copyDevice || lines[0]["result"] != "ok" ||
		!isText || !strings.Contains(output, "hostname sw\n") ||
		strings.Contains(output, fixturePassword) || strings.Contains(output, "linkkey") {
		t.Fatalf("backup line = %v", lines[0])
	}

	if lines[1]["device"] != copyDevice || lines[1]["result"] != failure || lines[1]["error"] == "" {
		t.Fatalf("failed backup line = %v", lines[1])
	}
}

func TestBackupResourceHidesSecrets(t *testing.T) {
	t.Parallel()

	session, _ := serveBackups(t)

	files, err := readResource(t, session, backupURI)
	if err != nil || len(files) != 2 {
		t.Fatalf("backup resource = %v, %v", files, err)
	}

	if !strings.HasPrefix(files[0].Text, "sw-copy-20261205-090000.bin: 8 bytes, not text; ") {
		t.Fatalf("binary backup = %q", files[0].Text)
	}

	text := files[1].Text
	// A value ends at its quote, after = at the end of the line, and otherwise at a space or punctuation.
	for _, secret := range []string{fixturePassword, fixtureCommunity, "linkkey", "staple", "cd,ef", "phrase"} {
		if strings.Contains(text, secret) {
			t.Fatalf("backup shows %q:\n%s", secret, text)
		}
	}

	if !strings.HasPrefix(text, "hostname sw\n") || !strings.Contains(text, "wpa.1.psk=<HIDDEN>") ||
		!strings.Contains(text, " ro\n") || !strings.Contains(text, `{"password":"<HIDDEN>"}`) ||
		!strings.HasSuffix(text, "authentication-method password\nend\n") {
		t.Fatalf("backup text = %q", text)
	}
}

func TestPromptsNameTheToolsToCall(t *testing.T) {
	t.Parallel()

	session := connect(t)

	listed, err := session.ListPrompts(t.Context(), nil)
	if err != nil || len(listed.Prompts) != 6 {
		t.Fatalf("prompts = %v, %v", listed, err)
	}

	params := new(mcp.GetPromptParams)
	params.Name, params.Arguments = "port_down", map[string]string{deviceKey: readDevice, "port": "7"}

	result, err := session.GetPrompt(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}

	text, isText := result.Messages[0].Content.(*mcp.TextContent)
	if !isText || !strings.Contains(text.Text, "Port 7 of switch sw-read") ||
		!strings.Contains(text.Text, "switch_diagnose_port on sw-read") {
		t.Fatalf("port_down = %#v", result.Messages[0].Content)
	}

	params.Arguments = map[string]string{deviceKey: readDevice}

	_, err = session.GetPrompt(t.Context(), params)
	if err == nil {
		t.Fatal("port_down without a port succeeded")
	}

	params.Name, params.Arguments = "server_down", map[string]string{
		"bmc": "bmc1", "mac": "00:00:5e:00:53:01", "ups": "ups1",
	}

	result, err = session.GetPrompt(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}

	text, isText = result.Messages[0].Content.(*mcp.TextContent)
	if !isText || !strings.Contains(text.Text, "bmc_sensors on bmc1") ||
		!strings.Contains(text.Text, "network_locate with mac 00:00:5e:00:53:01") ||
		!strings.Contains(text.Text, "ups_status on ups1") {
		t.Fatalf("server_down = %#v", result.Messages[0].Content)
	}
}

func TestLANProblemNamesTheAudits(t *testing.T) {
	t.Parallel()

	params := new(mcp.GetPromptParams)
	params.Name, params.Arguments = "lan_problem", map[string]string{"interface": "br0"}

	result, err := connect(t).GetPrompt(t.Context(), params)
	if err != nil {
		t.Fatal(err)
	}

	text, isText := result.Messages[0].Content.(*mcp.TextContent)
	if !isText || !strings.Contains(text.Text, "1. network_monitor_events") ||
		!strings.Contains(text.Text, "network_loop_audit with ports true") ||
		!strings.Contains(text.Text, "network_arp_watch with duration 2m, interface br0") ||
		!strings.Contains(text.Text, "6. network_poison_audit, interface br0: hosts that answer") {
		t.Fatalf("lan_problem = %#v", result.Messages[0].Content)
	}
}

// logLines reads the call log of dir.
func logLines(t *testing.T, dir string) []map[string]any {
	t.Helper()

	return logFile(t, filepath.Join(dir, "calls.log"))
}

// logFile reads the call log at path.
func logFile(t *testing.T, path string) []map[string]any {
	t.Helper()

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("call log %v, %v", info, err)
	}

	data, err := os.ReadFile(path) //nolint:gosec // The test's own directory.
	if err != nil {
		t.Fatal(err)
	}

	var lines []map[string]any

	for line := range strings.Lines(string(data)) {
		var decoded map[string]any

		err = json.Unmarshal([]byte(line), &decoded)
		if err != nil {
			t.Fatalf("call log line %q: %v", line, err)
		}

		lines = append(lines, decoded)
	}

	return lines
}

func TestCallLogHidesSecrets(t *testing.T) {
	t.Parallel()

	session, dir := serveFile(t, "")

	// show echoes its text without reading the password: only the log knows to hide it.
	call(t, session, showTool, map[string]any{deviceKey: readDevice, textParam: fixturePassword + " " +
		fixtureCommunity})
	call(t, session, listTool, nil)
	call(t, session, showTool, map[string]any{deviceKey: hidden, textParam: "x"})

	data, err := os.ReadFile(filepath.Join(dir, "calls.log")) //nolint:gosec // The test's own directory.
	if err != nil || strings.Contains(string(data), fixturePassword) ||
		strings.Contains(string(data), fixtureCommunity) {
		t.Fatalf("call log shows a secret, or fails (%v):\n%s", err, data)
	}

	lines := logLines(t, dir)
	if len(lines) != 3 {
		t.Fatalf("call log has %d lines", len(lines))
	}

	arguments, isMap := lines[0]["arguments"].(map[string]any)
	if lines[0]["tool"] != showTool || lines[0]["device"] != readDevice || lines[0]["result"] != "ok" || !isMap ||
		arguments[textParam] != "<PASSWORD> <COMMUNITY>" || lines[0]["output"] != "sw-read <PASSWORD> <COMMUNITY> []\n" {
		t.Fatalf("show line = %v", lines[0])
	}

	refusal, isText := lines[2]["error"].(string)
	if lines[1]["tool"] != listTool || lines[2]["result"] != failure || !isText ||
		!strings.Contains(refusal, "no switch device called") {
		t.Fatalf("list_devices and refused lines = %v, %v", lines[1], lines[2])
	}
}

func TestCallLogHidesSecretArguments(t *testing.T) {
	t.Parallel()

	session, dir := serveFile(t, "")

	const key = "given-key-value"

	text, failed := call(t, session, showTool, map[string]any{deviceKey: readDevice, textParam: "x", keyParam: key})
	if failed || strings.Contains(text, key) || !strings.Contains(text, "key <SECRET>") {
		t.Fatalf("show with a key answered %q", text)
	}

	data, err := os.ReadFile(filepath.Join(dir, "calls.log")) //nolint:gosec // The test's own directory.
	if err != nil || strings.Contains(string(data), key) {
		t.Fatalf("call log shows the key, or fails (%v):\n%s", err, data)
	}

	lines := logLines(t, dir)
	if len(lines) != 1 {
		t.Fatalf("call log has %d lines", len(lines))
	}

	arguments, isMap := lines[0]["arguments"].(map[string]any)
	if !isMap || arguments[keyParam] != "<SECRET>" || arguments[textParam] != "x" {
		t.Fatalf("logged arguments = %v", arguments)
	}
}

func TestConfigurationChangesWithoutANewSession(t *testing.T) {
	t.Parallel()

	session, dir := serveFile(t, "")
	path := filepath.Join(dir, "netbrida.yaml")

	if text, _ := call(t, session, listTool, nil); strings.Contains(text, "sw-new") {
		t.Fatalf("list_devices before the change:\n%s", text)
	}

	writeFile(t, path, fileConfig(dir, "  sw-new:\n    address: 192.0.2.9\n    type: switch\n    family: fam-a\n"))

	if text, _ := call(t, session, listTool, nil); !strings.Contains(text, "sw-new: switch, family fam-a") {
		t.Fatalf("list_devices after adding sw-new:\n%s", text)
	}

	if text, failed := call(t, session, showTool, map[string]any{deviceKey: "sw-new", textParam: "x"}); failed {
		t.Fatalf("show on sw-new: %s", text)
	}

	if uris := resourceURIs(t, session); !slices.Contains(uris, "device://sw-new") {
		t.Fatalf("resources after adding sw-new = %q", uris)
	}

	// A file saved half way leaves the configuration in use.
	writeFile(t, path, "devices:\n  sw-new: {address: 192.0.2.9, type: router}\n")

	if text, _ := call(t, session, listTool, nil); !strings.Contains(text, "sw-new: switch") {
		t.Fatalf("list_devices after a broken file:\n%s", text)
	}

	var reloads []string

	for _, line := range logLines(t, dir) {
		if line["tool"] == reloadLine {
			outcome, isText := line["result"].(string)
			if !isText {
				t.Fatalf("reload line = %v", line)
			}

			reloads = append(reloads, outcome)
		}
	}

	if !slices.Equal(reloads, []string{"ok", failure}) {
		t.Fatalf("reloads logged = %q", reloads)
	}
}

// A new mode changes neither the time nor the size of the file: a refused one is tried at every request and told once.
func TestAConfigurationRefusedForItsModeIsUsedOnceItIsFixed(t *testing.T) {
	t.Parallel()

	session, dir := serveFile(t, "")
	path := filepath.Join(dir, "netbrida.yaml")
	writeFile(t, path, fileConfig(dir, "  sw-new:\n    address: 192.0.2.9\n    type: switch\n    family: fam-a\n"))

	for _, step := range []struct {
		mode    os.FileMode
		offered bool
	}{{mode: 0o644, offered: false}, {mode: 0o644, offered: false}, {mode: 0o600, offered: true}} {
		err := os.Chmod(path, step.mode)
		if err != nil {
			t.Fatal(err)
		}

		if text, _ := call(t, session, listTool, nil); strings.Contains(text, "sw-new") != step.offered {
			t.Fatalf("with mode %o, sw-new offered: %t\n%s", step.mode, !step.offered, text)
		}
	}

	told := 0

	for _, line := range logLines(t, dir) {
		if line["tool"] == reloadLine && line["result"] == failure {
			told++
		}
	}

	if told != 1 {
		t.Fatalf("the refusal was logged %d times", told)
	}
}

// toolNames lists the tools the server offers.
func toolNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()

	tools, err := session.ListTools(t.Context(), new(mcp.ListToolsParams))
	if err != nil {
		t.Fatal(err)
	}

	names := make([]string, 0, len(tools.Tools))
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}

	slices.Sort(names)

	return names
}

func TestClientHasItsLevelAndLogUntilItIsRemoved(t *testing.T) {
	t.Parallel()

	const client = "helpdesk"

	session, dir := serveFileAs(t, "clients:\n  "+client+":\n    access: admin\n    log: DIR/"+client+".log\n", client)
	path := filepath.Join(dir, "netbrida.yaml")

	// admin everywhere: reboot is offered, and sw-hidden, which the file hides, can be used.
	if names := toolNames(t, session); !slices.Contains(names, "switch_reboot") {
		t.Fatalf("tools of an admin client = %q", names)
	}

	if text, failed := call(t, session, showTool, map[string]any{deviceKey: hidden, textParam: "x"}); failed {
		t.Fatalf("show on sw-hidden: %s", text)
	}

	// The same file without the client: the next request finds nothing left to use.
	writeFile(t, path, fileConfig(dir, ""))

	if names := toolNames(t, session); !slices.Equal(names, []string{listTool}) {
		t.Fatalf("tools after removing the client = %q", names)
	}

	params := new(mcp.CallToolParams)
	params.Name, params.Arguments = showTool, map[string]any{deviceKey: readDevice, textParam: "x"}

	_, err := session.CallTool(t.Context(), params)
	if err == nil {
		t.Fatal("show after removing the client succeeded")
	}

	lines := logFile(t, filepath.Join(dir, client+".log"))
	if len(lines) != 2 || lines[0]["client"] != client || lines[0]["tool"] != showTool ||
		lines[1]["tool"] != reloadLine || lines[1]["result"] != failure {
		t.Fatalf("client log = %v", lines)
	}

	refusal, isText := lines[1]["error"].(string)
	if !isText || !strings.Contains(refusal, "no client called") {
		t.Fatalf("revocation logged as %v", lines[1])
	}
}

// The password file changes in place, as an operator rotates it: the log hides the new password too.
func TestCallLogHidesAPasswordChangedWhileServing(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path, file := filepath.Join(dir, "netbrida.yaml"), filepath.Join(dir, "switches.pass")
	writeFile(t, file, "OldSecret1\n")
	writeFile(t, path, strings.Replace(fileConfig(dir, ""), "password: "+fixturePassword, "password_file: "+file, 1))

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	session := connectTo(t, mcpserver.NewServer(cfg, testCatalog(t), "test"), nil)

	writeFile(t, file, "NewSecret2\n")
	call(t, session, showTool, map[string]any{deviceKey: readDevice, textParam: "NewSecret2"})

	data, err := os.ReadFile(filepath.Join(dir, "calls.log")) //nolint:gosec // The test's own directory.
	if err != nil || !strings.Contains(string(data), showTool) || strings.Contains(string(data), "NewSecret2") {
		t.Fatalf("call log shows the new password, or fails (%v):\n%s", err, data)
	}
}

func TestBackupResourceKeepsDevicesWithOverlappingNamesSeparate(t *testing.T) {
	t.Parallel()

	const hidden = copyDevice + "-20261206-100000"

	session, dir := serveFile(t, "  "+copyDevice+": {address: 192.0.2.4, type: switch, family: fam-b, "+
		"mcp: {access: backup}}\n  "+hidden+": {address: 192.0.2.5, type: switch, family: fam-b, "+
		"mcp: {access: none}}\n")
	writeBackups(t, dir)
	writeFile(t, filepath.Join(dir, "backups", hidden+"-20261207-100000.cfg"), "hostname private\n")

	files, err := readResource(t, session, backupURI)
	if err != nil || len(files) != 2 || !strings.HasPrefix(files[1].Text, "hostname sw\n") {
		t.Errorf("backup of %s did not return its two files, got %d files, %v", copyDevice, len(files), err)
	}

	entry, err := readResource(t, session, copyURI)
	if err != nil || len(entry) != 1 || strings.Contains(entry[0].Text, hidden) {
		t.Errorf("device resource gave the wrong backup for %s, %v", copyDevice, err)
	}
}

func TestBackupResourceChecksFileSizeBeforeTrimmingNULs(t *testing.T) {
	t.Parallel()

	const name = "sw-copy-20261206-100000.cfg"

	session, dir := serveBackups(t)
	writeFile(t, filepath.Join(dir, "backups", name), "x"+strings.Repeat("\x00", 1<<20))

	files, err := readResource(t, session, backupURI)
	if err != nil || len(files) != 1 || !strings.HasPrefix(files[0].Text, name+": 1048577 bytes, too long to show") {
		t.Fatalf("expected a size notice for the oversized file, got %d files, %v", len(files), err)
	}
}

func TestCallLogMasksRejectedDeviceAndArgumentNames(t *testing.T) {
	t.Parallel()

	session, dir := serveFile(t, "")

	const password = "<PASSWORD>"

	for _, args := range []map[string]any{
		{deviceKey: fixturePassword, textParam: false},
		{fixtureCommunity: []any{map[string]any{fixturePassword: "value"}}},
		{textParam: map[string]any{fixturePassword: "first", password: "second"}},
	} {
		_, failed := call(t, session, showTool, args)
		if !failed {
			t.Fatal("accepted invalid arguments")
		}
	}

	lines := logLines(t, dir)
	want := []map[string]any{
		{deviceKey: password, textParam: false},
		{"<COMMUNITY>": []any{map[string]any{password: "value"}}},
		{textParam: map[string]any{password: "<HIDDEN>"}},
	}

	if len(lines) != len(want) || lines[0][deviceKey] != password {
		t.Errorf("logged device missing or unmasked in %d calls", len(lines))
	}

	for index, line := range lines {
		if index >= len(want) || !reflect.DeepEqual(line["arguments"], want[index]) {
			t.Errorf("call %d has incorrect masked arguments", index)
		}
	}
}
