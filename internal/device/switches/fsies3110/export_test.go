package fsies3110

import "github.com/inode64/netbrida/internal/device/uniform"

// PortList exposes portList to the tests.
func PortList(transcript string) ([]uniform.Port, error) { return portList(transcript) }

// System exposes system to the tests.
func System(transcript string) uniform.System { return system(transcript) }

// AgentMode exposes agentMode to the tests.
func AgentMode(transcript string) (string, error) { return agentMode(transcript) }

// PortCommands exposes portCommands to the tests.
func PortCommands(lines []string) ([]string, [][2]string, error) { return portCommands(lines) }

// SNMPCommands exposes snmpCommands to the tests.
func SNMPCommands(enable bool) []string { return snmpCommands(enable) }

// ConsoleErrors exposes consoleErrors to the tests.
func ConsoleErrors(transcript string) error { return consoleErrors(transcript) }

// ReloadError exposes reloadError to the tests.
func ReloadError(transcript string, err error) error { return reloadError(transcript, err) }
