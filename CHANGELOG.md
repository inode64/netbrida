# Changelog

All notable changes to netbrida are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2027-01-01

### Added

- Set `disabled: true` to pause a device while keeping its configuration and backups. The CLI and MCP still list
  the device. Group operations skip it, and `net backup` reports it separately from failures.
- Set `sip.user` for phones that only answer SIP OPTIONS addressed to a registered account.

### Changed

- Long SNMP tables use GETBULK when supported. Incomplete port readings and LAN checks without enough data are
  identified in reports.
- MCP rejects fractional values for integer arguments and null entries in lists of commands.

### Fixed

- A station seen on an uplink keeps its last known access port. Declaring a former access port as an uplink
  no longer causes a false move. Repeated observations of an ongoing ARP problem appear only once in an audit.
- Port saturation uses the measured sampling interval and falls back to the interface speed when needed.
- Device backups are selected by full name and timestamp. Empty files and backups of similarly named devices
  no longer hide a valid copy.
- The monitor retains pending canary connections across listener changes. A failed state save makes
  `monitor --once` fail, and a recovery notice requires a previous notification.
- DHCP history preserves earlier names after a rename. A partial lease file leaves lease checks pending.
- Camera time changes verify the NTP settings and clock rule before reporting success.
- Logins work again on TP-Link switches that omit the login key. APC backups wait for a busy FTP session.

### Security

- Hide secrets in console output, JSON reports and MCP logs. Apply history filters to visible device names
  and enforce the MCP backup size limit before reading the file.

## [0.1.0] - 2026-12-29

The first published version. Until now, netbrida was built from its source.

- Reads and manages switches, UPS network cards, server BMCs, radio links, IP cameras, printers, NAS, UniFi devices and
  IP phones of several makers through their web, console, SNMP or SIP, with nothing installed on them.
- `netbrida mcp` offers the same functions to an AI assistant, up to the access level of each device or client.
- `netbrida net` looks at the whole network: the state of every device, the switch port of an address, and audits of
  ARP, DHCP, loops, open services and the protections that each switch leaves off.
- `netbrida monitor` runs those audits, notifies by Slack and mail when a problem starts and ends, and keeps a history.
- Packages for Debian and Ubuntu, and archives for other distributions, on amd64 and arm64.

[1.0.0]: https://github.com/inode64/netbrida/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/inode64/netbrida/releases/tag/v0.1.0
