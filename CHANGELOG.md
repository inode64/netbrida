# Changelog

All notable changes to netbrida are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-29

The first published version. Until now, netbrida was built from its source.

- Reads and manages switches, UPS network cards, server BMCs, radio links, IP cameras, printers, NAS, UniFi devices and
  IP phones of several makers through their web, console, SNMP or SIP, with nothing installed on them.
- `netbrida mcp` offers the same functions to an AI assistant, up to the access level of each device or client.
- `netbrida net` looks at the whole network: the state of every device, the switch port of an address, and audits of
  ARP, DHCP, loops, open services and the protections that each switch leaves off.
- `netbrida monitor` runs those audits, notifies by Slack and mail when a problem starts and ends, and keeps a history.
- Packages for Debian and Ubuntu, and archives for other distributions, on amd64 and arm64.

[0.1.0]: https://github.com/inode64/netbrida/releases/tag/v0.1.0
