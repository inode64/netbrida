# netbrida

**Find what is wrong in your network with one command, instead of the web page of each device.**

[English](README.md) | [Español](README.es.md)

Every switch, UPS, printer and camera has its own web page, with its own login and its own menus. netbrida reads and
manages [many brands of them](#families) with the same commands, and nothing is installed on the devices. A person, a
script or an AI assistant can use it, and you choose what the assistant may do on each device.

![A terminal session: netbrida net fleet lists five devices and shows that the port of Till 2 is down and that the UPS
needs a battery; a user who cannot read the configuration then reads the state of the UPS through MCP, and is refused
when asking to disable the port of the till](assets/demo.svg)

The devices of this session are simulated; the answers are those of netbrida. The first command, run by the
administrator, finds a till without link and a UPS that needs a new battery, among devices of five brands. The others
are run by a user who cannot read the passwords, with [an MCP client for the terminal](https://github.com/f/mcptools)
that asks netbrida what an AI assistant would. The configuration gives it `read` access, so it sees the UPS and cannot
turn off a port.

## Quick start

On Debian and Ubuntu, on x86-64, with the addresses of your devices and their read-only SNMP community:

```sh
curl -fLO https://github.com/inode64/netbrida/releases/latest/download/netbrida_amd64.deb
sudo apt install ./netbrida_amd64.deb
sudo sh -c 'umask 077; set -C; mkdir -p /etc/netbrida; cat > /etc/netbrida/netbrida.yaml' <<'END'
global:
  user: admin
  snmp: {community: public}
devices:
  sw-office: {address: 192.0.2.10, type: switch}
  ups-rack: {address: 192.0.2.20, type: ups}
  printer-1: {address: 192.0.2.30, type: printer}
END
sudo netbrida net fleet
```

That only reads, and needs no password. A device that does not answer SNMP is listed too, by its web port. The functions
that log in to a device need its password: see [Configuration](#configuration). `netbrida functions switch` lists what
there is for a switch, and [MCP server](#mcp-server) tells how to connect an assistant.

The [releases](https://github.com/inode64/netbrida/releases/latest) also have a package for arm64 and an archive
with the program for other distributions. You can also [install it on Gentoo](#gentoo) or
[build it from source](#building-from-source).

netbrida holds the passwords of your network. They are in its configuration, on the machine where it runs, in files
that it refuses to use if anyone but their owner can read them, and its output shows `<PASSWORD>` in their place. An
assistant that can run commands there as that user could read them, so [give it only the MCP server](#mcp-server).

netbrida is young: its first commit is from 4 December 2026. Its author uses it in production every day, but some
families, and most functions that change a device, have only been tested against simulated devices: see
[Families](#families). The [changelog](CHANGELOG.md) tells what each version changes, and [SECURITY.md](SECURITY.md) how
to report a vulnerability in private.

## Contents

- [Requirements](#requirements)
- [Gentoo](#gentoo)
- [Building from source](#building-from-source)
- [Configuration](#configuration)
- [Command line](#command-line)
- [Monitor](#monitor)
- [History](#history)
- [Metrics](#metrics)
- [MCP server](#mcp-server)
- [Families](#families)
- [Security](#security)
- [Development](#development)
- [License](#license)

## Requirements

- **Go 1.27.5 or later and Make** to build from source. Binaries are built without CGO
  and do not require Go to be installed at runtime.
- **Python 3, Node.js and pnpm 12** only to install the analysis tools used by `make check`.

## Gentoo

The [inode64 overlay](https://github.com/inode64/inode64-overlay), which is in the official list of repositories, has
the latest release. As root (on arm64, write `~arm64`):

```sh
emerge --ask --noreplace app-eselect/eselect-repository dev-vcs/git
eselect repository enable inode64-overlay
emaint sync -r inode64-overlay
echo 'net-analyzer/netbrida ~amd64' >> /etc/portage/package.accept_keywords/netbrida
emerge --ask net-analyzer/netbrida
```

It installs `/usr/bin/netbrida`, the description for other tools and the [monitor](#monitor) services, which it
neither enables nor starts. Write `/etc/netbrida/netbrida.yaml` as in the [quick start](#quick-start): a commented
example is in `/usr/share/doc/netbrida-*`.

That installs the latest release. To build the current `main` branch instead, accept `net-analyzer/netbrida **`.

## Building from source

```sh
git clone https://github.com/inode64/netbrida.git
cd netbrida
make build
sudo make install
```

The binary is written to `bin/netbrida` and installed to `/usr/bin/netbrida`. You can adjust
the destination using `PREFIX` and `BINDIR`; `DESTDIR` supports package staging.

`make install` also puts [`netbrida.yml`](share/mcp-programs/netbrida.yml) in `/usr/share/mcp-programs`
(`DATADIR`): it tells other tools, such as a dashboard or a collector, how to start the [MCP server](#mcp-server)
for a client and how to read the [metrics](#metrics).

Make uses `GOAMD64=v1` by default to maintain compatibility with older x86-64 CPUs.
After `make build VERSION=v1.2.3`, run `bin/netbrida --version` to check that build.
After installation, run `netbrida --version` to check the copy on your path.

## Configuration

netbrida reads `/etc/netbrida/netbrida.yaml`, or the file named by `-c` or `NETBRIDA_CONFIG`.
[`examples/netbrida.yaml`](examples/netbrida.yaml) is a commented example.

```yaml
global:
  user: admin
  password_file: /etc/netbrida/secrets/switches.pass
  mcp:
    access: read
devices:
  core-switch:
    address: 192.0.2.1
    type: switch
    description: Core switch
    tags: [core, rack-1]
    mcp:
      access: write
clients:
  helpdesk:
    access: admin
    log: /var/log/netbrida/mcp-helpdesk.log
```

- **`global`** holds the default `user` and `password` (or `password_file`), the default MCP
  `access` and the MCP call `log`, the `server` address devices use to reach this host (default: the source address of the
  route to each device), the `backups` directory and the `state` directory of the LAN audits (absolute paths; by
  default `/var/lib/netbrida/backups` and `/var/lib/netbrida/state`), the [`history`](#history) database of what they
  found, the `dhcp` lease database and the `dns` resolvers used to look a name up, the SNMP `community` (or
  `community_file`), the `management` addresses allowed after hardening, the `closed_services`, `telnet` and `http`,
  that `management-audit` reports open on any device, and under `lan` what the LAN audits take as normal:
  `expected` lists the `macs` that may hold some `ips` (IPv4 or IPv6 addresses or prefixes), and `uplinks` the
  `switch` and `port` toward this host, `shared_ports` those where several hosts hang on purpose and
  `max_port_macs` how many MAC addresses any other access port may hold, `stp_root` the root of the spanning tree and
  `stp_instance_roots` that of an MSTP instance that has another, `scanners` the hosts
  `arp-watch` lets scan, `hosts` the stations whose address, MAC address and switch port `arp-audit` checks,
  `change_exempt` the hosts whose address or MAC address may change without a finding, `dhcp_ranges` the
  ranges the DHCP server of this host leases and `dhcp_exempt` the hosts that may use them without a lease,
  `known` the hosts never reported as new stations, `dhcp_servers`, `dns_servers`, `ipv6_routers` and
  `dhcpv6_servers` the servers `rogue-audit` allows,
  `gateways` and `prefixes` the routers and the networks those servers may hand hosts, and
  under `monitor` how [`netbrida monitor`](#monitor) runs the LAN audits and notifies.
- **`devices`** has one entry per device: `address` (an IP address or a host name, with the port of its web when
  it is another, such as `192.0.2.1:8443`), `type` (`switch`, `ups`, `bmc`, `radio`, `camera`, `printer`, `nas`,
  `phone` or `unifi`), optional `family` (switches are recognized from their login page when it is missing; a `camera`
  needs it, `dahua`, `hikvision` or `reolink`, and so does a `nas`, `synology` or `qnap`; a `printer` without it
  is `printer-mib`, and `sharp` reads a Sharp through its web; a `phone` without it takes `yealink`,
  `grandstream`, `panasonic` or `sip` from the maker its SIP answer names), `description`, `tags` (words in
  lowercase, such as a rack, site or role, that `--tag` selects on the functions acting on several devices), its
  own `user` and `password`/`password_file`, its own `snmp` with the `community` or `community_file` of a device
  that does not take the global one, its own `mcp.access`, `ssh.known_hosts`, `tls.ca_file` or
  `tls.skip_verify`, `telnet.eol` or `ssh` algorithm overrides for consoles that need them, the `sip.port` of a
  phone that does not answer SIP on 5060 and the `sip.user` of one that answers only to its own, and the
  `open_services` of `closed_services` it may keep open. Printers and NAS are read by SNMP with the community,
  and phones by SIP, without a password; a Sharp printer or a QNAP NAS whose entry has a `password` or
  `password_file` of its own is read through its web instead, and the address book of a Kyocera printer and the
  web functions of a phone need one too. The global password, meant
  for the other types, is never tried on their web.
- Set **`disabled: true`** on a device to pause it. `devices` and MCP list it as `[disabled]`. Device
  commands refuse it, group operations skip it even when named, and backup metrics leave it out. Its
  configuration is still validated and its saved backups remain available. Remove the key or set it to
  `false` to resume. `net backup` lists skipped devices separately. If all matches are disabled it succeeds
  with zero copies. If an enabled device is offline, it saves the others, names the failure and exits with
  status 1 so the scheduler can notify you.
- **`unifi`** lists named UniFi Network connections. Give each the controller HTTPS `address` (host and
  optional port), the internal `site` reference and the absolute `api_key_file` path to an Integration API key.
  For standalone Network set `standalone: true` (omit the UniFi OS prefix) or use a local account with
  `user` and `password_file` instead of a key. Keep these files owner-only. Use `tls.ca_file` for the
  controller CA. `tls.skip_verify` disables identity verification. Each `unifi` device keeps its own address
  and permissions and needs a `family` (`ap`, `switch` or `gateway`), `unifi.controller` and a unique
  `unifi.mac` on that connection. Global credentials never apply. See the [example](examples/netbrida.yaml).
- **`clients`** names the MCP clients that `mcp --client NAME` serves, such as the SSH key of one
  person: its `access`, when set, is the level of the client on every device and on the network
  functions, in place of the global and device levels, and its `log`, when set, replaces the global call
  log. See [MCP server](#mcp-server).
- **Access levels** are `none`, `read`, `backup`, `write` and `admin`, in that order, each including
  the ones before it. `backup` adds the functions that copy configurations and files of the device
  into the backups directory (`backup` and the `download` of UPS cards) and the `backup://` resource:
  those copies hold passwords and keys that `read` never shows. A device without `mcp.access` inherits
  the global one; without either, MCP clients cannot see it. Network functions use the global level.
  A selected client with its own `access` has that level everywhere instead. The command line always
  runs with `admin`.

The configuration and every password or community file must be mode `0600` or `0400`; netbrida
refuses to read them otherwise. An empty `community_file` leaves SNMP unconfigured, for all the devices when it
is that of `global.snmp` or for the one whose entry names it. If a switch has no community, `arp-audit` still
checks the local ARP table and `resolve` skips SNMP neighbor lookup. Both report the omission.
Commands that require SNMP still fail. A missing or unreadable file remains an error.

SSH connections (including SCP) verify the device key against `~/.ssh/known_hosts` of the user running
netbrida. Set `ssh.known_hosts` on a device to use another file, with an absolute path, such as
`/etc/netbrida/known_hosts`. The file uses the OpenSSH format, including hashed host names; entries must
match the device's configured `address`. Missing or malformed files, unknown keys, changed keys and
revoked keys stop the connection before credentials are sent. There is no automatic key enrollment.

Before the first SSH connection, compare the device's host key fingerprint with one obtained through
a trusted channel, such as its local console. Add that verified key to the selected `known_hosts` file.
`ssh-keyscan` can collect a key, but does not authenticate it: do not trust its output without checking
the fingerprint independently. After a factory reset or key rotation, verify the replacement before
updating the entry. Existing installations must register their device keys before using SSH or SCP.

HTTPS verifies the certificate chain, validity dates and the configured `address` against the
certificate's subjectAltName. By default it uses the system trust store. For a private CA or a
self-signed device certificate, set `tls.ca_file` on the device to an absolute path to a PEM file,
such as `/etc/netbrida/certs/bmc.pem`. Only certificates rooted in that file are then trusted for that
device. Obtain the file through a trusted channel or verify its fingerprint independently before
using it. Missing or unusable CA files fail the session; untrusted, expired or wrongly named
certificates fail before HTTPS sends credentials. Renew expired certificates or install certificates
with the correct subjectAltName on the device. Existing installations using self-signed certificates
need to configure this trust before HTTPS will work.

> [!IMPORTANT]
> Some older switches and phones use HTTP. Dahua and Hikvision cameras start with HTTP and try
> HTTPS if the connection fails or the configured port appears to require TLS. Setting `tls.ca_file`
> controls certificate verification when HTTPS is used. It does not force HTTPS.
> Reolink cameras, Yealink T4xU and later phones, Sharp and Kyocera printers, QNAP NAS and Supermicro
> BMCs use HTTPS only. Keep these devices on a trusted management network.
> An old SSH server with only an RSA key may close the connection when offered the full list of
> algorithms. In that case, specify only `ssh-rsa` in `ssh.host_key_algorithms`.

Many old devices keep a self-signed certificate that has expired or does not name their address, such
as the factory certificate of a BMC, and `tls.ca_file` cannot make it valid. For those, and only those,
`tls.skip_verify: true` on the device accepts any certificate: the connection stays encrypted, but
nothing proves that it reaches the device and not someone in between, so it suits only a management
network you trust. It excludes `tls.ca_file`. Prefer renewing the certificate where the device allows it.
On such a device, a handshake the device refuses with an alert is tried once more with TLS 1.1 at most,
which the session keeps: a Yealink T27G with firmware 69.86 refuses the hello Go sends from TLS 1.2 on.
A device whose certificate is verified never falls back.

## Command line

```sh
netbrida devices [--type ups] [--tag rack-1]   # configured devices, families and access levels
netbrida functions [switch|ups|bmc|radio|camera|printer|nas|phone|unifi|network]
netbrida core-switch check               # log in to the web and out again
netbrida core-switch backup              # download the configuration to the backups directory
netbrida core-switch errors              # cumulative error and discard counters
netbrida core-switch errors --interval 10s --saturation 80
netbrida ups-1 download --remote event.txt --via scp
netbrida core-switch console --commands 'show switch' --commands logout
netbrida core-switch time --name core-switch
netbrida core-switch web --help          # parameters of one function
netbrida net snmp-sweep --networks 192.0.2.0/24
netbrida net fleet                       # one line per device
netbrida net check                       # web, console and SNMP logins of every device
netbrida net locate --mac 00:00:5e:00:53:01   # switch port of a MAC, and LLDP neighbors
netbrida net locate --ip 192.0.2.80      # the same for an IP address, through the ARP tables
netbrida net resolve --ip 192.0.2.80     # IP to MAC, with the source of each association
netbrida net resolve --mac 00:53:01      # MAC (or fragment) to every known IP address
netbrida net resolve --name office-pc   # DHCP hostname to IP and MAC addresses
netbrida net resolve --regex '(?i)^office-' --local-only  # search IP, MAC and DHCP hostname
netbrida net arp-audit --strict          # ARP spoofing and changed addresses since the last run
netbrida net loop-audit --ports          # broadcast storms, loops and spanning tree of the switches
netbrida net arp-watch --duration 4m     # listen to ARP and NDP: spoofing, conflicts, redirects
netbrida net arp-learn --duration 24h    # inventory of the stations; then a new one is new-station
netbrida net rogue-audit --strict        # DHCP, DNS and DHCPv6 servers and IPv6 routers not allowed
netbrida net poison-audit --strict       # hosts that answer LLMNR, NBT-NS or mDNS for any name or wpad
netbrida net management-audit --strict   # factory SNMP communities, telnet or HTTP open, changed SSH keys
netbrida net hardening-audit             # protections each switch's saved configuration leaves off
netbrida net canary-audit --strict       # who connected to the ports the monitor listens on as a canary
netbrida net canary-audit --recent 1h --json
netbrida net contain --mac 00:00:5e:00:53:66  # the switch port a device hangs from, and how to turn it off
netbrida net monitor-events --open       # what netbrida monitor found that still lasts
netbrida net history --mac 00:00:5e:00:53:66 --since 720h  # what the LAN audits recorded of a device
netbrida net inventory --tag rack-1      # model, serial, firmware and latest backup
netbrida net clock --type switch --max-drift 5s
netbrida net fleet --json --strict       # exit status 3 when the summary finds a problem
```

Use `--name value` or `--name=value` for function parameters. Dashes and underscores in parameter
names are interchangeable. A flag such as `--json` means true. To turn it off explicitly, use
`--json=false`. Repeat a list parameter once per item. If a required list is missing, netbrida reads
the first such list from standard input, one item per line, skipping blank lines.

```sh
printf '%s\n' '2|Warehouse AP' '9|Uplink' | netbrida core-switch ports
```

netbrida exits with status 0 on success. A command line the parser rejects, such as an unknown option,
returns 2. A function that fails, including one that rejects a value such as `net history --limit 0`,
returns 1. A successful `--strict` run that finds problems returns 3. [Monitor](#monitor) explains
which open problems count for `monitor --once` and `net monitor-events --strict`.

`netbrida completion bash|zsh|fish` prints a completion script for that shell: it completes the commands, the
device names of the configuration, the functions the family of each device offers, their parameters, and the
values of `--type`, `--tag`, `--devices` and `--client`. Load it from the shell's startup file:

```sh
source <(netbrida completion bash)       # ~/.bashrc
source <(netbrida completion zsh)        # ~/.zshrc, after compinit
netbrida completion fish | source        # ~/.config/fish/config.fish
```

## Monitor

`netbrida monitor` runs the selected audits in sequence at the interval set by `global.monitor.every`.
By default it runs `arp-watch`, `arp-audit`, `loop-audit` and `poison-audit`. It adds `unifi-audit`
when UniFi devices are configured and `rogue-audit` when any of `global.lan.dhcp_servers`, `dns_servers`,
`ipv6_routers`, `dhcpv6_servers`, `gateways` or `prefixes` is set, even to an empty list.

A nonempty `global.monitor.audits` replaces that selection. Include `management-audit` there to run it.
Whenever `canary.ports` is set to a nonempty list, `canary-audit` also runs, just after `arp-audit` in
the schedule. The monitor records problems in the owner-only file `monitor.json` in the state directory
and can send Slack and email notifications when they start, persist or end.

```yaml
global:
  monitor:
    every: 5m                    # default; 1m to 24h
    audits:                      # this selection replaces the defaults
      arp-watch: {}
      arp-audit: {}
      loop-audit: {interval: 10s}
      poison-audit: {}
      management-audit: {checks: [snmp, https, services]}   # only when listed
    canary:                      # TCP ports nothing serves: who connects is an alert
      addresses: [192.0.2.250]   # of this host; without it, every address
      ports: [23, 445, 3389]
    severity: alert              # lowest severity notified: alert (default) or warning
    remind: 6h                   # notify again while a problem lasts, 1h at least; 0 (default) never
    retention: 720h              # history kept, 1h to 8760h (default 30 days)
    slack:
      webhook_file: /etc/netbrida/secrets/slack.webhook
    email:
      server: smtp.example.net:587
      security: starttls         # default; tls from the first byte; none for a relay without login
      user: netbrida@example.net
      password_file: /etc/netbrida/secrets/smtp.pass
      from: netbrida <netbrida@example.net>
      to: [ops@example.net]
```

`audits` gives each audit the parameters of the function, with underscores, as an MCP client would. The
monitor reads the JSON object and refuses `json`, `strict`, `warnings`, `stations` and `ports`.
`arp-watch` listens for 80% of the period unless `duration` says otherwise, 30 minutes at most, and
`arp-audit` runs right after it, so what the capture stored is reported at once. `recent` must be at least
twice `every`; when it is not given and the period is longer than half an hour, it becomes twice `every`.

Use `global.monitor.canary` to listen on unused TCP `ports`. The monitor counts connections and
closes them without exchanging data. A connection can indicate a scan, a worm or a misconfigured
client. To restrict the listener, set `addresses` to IP addresses already assigned to this host.
Omitting `addresses` selects all local addresses. Allow the traffic through the host firewall.
Ports below 1024 require root or `CAP_NET_BIND_SERVICE`. If any address or port cannot be opened,
the monitor closes all listeners, reports the reason through `canary-audit` and retries each cycle.

The monitor saves connections in `canary.json` under `global.state` before each `canary-audit`.
When a reload replaces or disables the listeners, or the monitor stops on SIGTERM or SIGINT, it
saves the final batch too. This requires writable state. Stopping does not start another audit.
Use `netbrida net canary-audit --recent 1h --json` to inspect saved connections after a stop.
`netbrida monitor --once` runs the configured audits without opening any listeners.

An alert or warning from `arp-audit`, `canary-audit`, `loop-audit`, `poison-audit`, `rogue-audit`,
`unifi-audit` or `management-audit` opens a problem. The monitor tracks it by its `problem` name.
`arp-audit` reports the findings of `arp-watch`, so the monitor tracks only failures of `arp-watch`.

The monitor sends a notice when a problem reaches `severity` and when it exceeds the highest
severity already reported. A temporary drop from alert to warning and back does not trigger a new
alert. Set `remind` to repeat notices while the problem stays at or above the threshold.

A problem closes after three consecutive runs of its audit that checked for it and did not find it.
A failed run or a device in `unanswered` restarts the count for the audit. An entry in `unchecked`
restarts it for that kind of finding. A signal that interrupts an audit leaves its count unchanged.
The monitor records the resolution even if it never queued a notice for a channel. In that case
it sends no resolution notice. It also reports the first failure in a series and the audit's recovery.

`slack` takes an `https` incoming webhook in `webhook` or, owner-only, in `webhook_file`. `email` sends by
SMTP to `server` (host:port): `starttls` refuses a server that does not offer it, `tls` suits port 465, and
`none` sends in clear to a relay that takes no login. `user` and `password` (or `password_file`) log in,
always encrypted. Every cycle each channel receives one message with its notices, at most 20 lines; a
channel that fails keeps them, up to 500, for the next cycle, and the others do not repeat theirs. The
webhook and the SMTP password are hidden in the log and the history, as the other passwords are.

```sh
netbrida monitor                 # until SIGTERM or SIGINT, for supervise-daemon or systemd
netbrida monitor --once          # run one cycle and save the state
netbrida monitor --test-notify   # a test message on every channel
```

`monitor --once` exits with status 1 if an audit fails or the final write of `monitor.json` fails.
Otherwise it returns 3 if any open problem meets `global.monitor.severity` (default `alert`) and 0
if none does. This threshold applies even without notification channels. The continuous monitor
logs a failed save and tries again on the next cycle.

`netbrida net monitor-events` reads the last run of each audit, open problems and recent events.
MCP clients with `read` access call `network_monitor_events`. Device names outside their access are
hidden in the report, including the last delivery error. Use `--json` for one JSON object or
`--open` to omit the event list. Events appear newest first. Only the event list is subject to
`--since` (default 24h, 1m to 8760h) and `--limit` (default 50, 1 to 500).

`net monitor-events --strict` returns 3 for open problems or failing audits that match the filters.
It also returns 3 if the monitor has never saved its state or the last save was more than two periods
ago. The query includes warnings by default. To check for alerts and audit failures, run
`netbrida net monitor-events --open --severity alert --strict`. Add `--audit loop-audit` to check
only that audit. The check on the age of the state always applies.

The log goes to standard error, one line per run, failure and delivery. One monitor runs per state
directory; `--once` takes the lock too. Before each cycle the monitor reads the configuration file again
if it changed; a file that does not load leaves the one in use, and moving `state` needs a restart.
`arp-watch` and `rogue-audit` need root or `CAP_NET_RAW`. The monitor, the MCP server and any other
monitoring that runs the audits on the same state run together, but as the same user, as the state is
owner-only, and with the same configuration file and `recent`. No device may be named `monitor`.

The [Gentoo package](#gentoo) already installs both services. With any other installation, copy the one you need. Both
examples assume `/usr/bin/netbrida` and `/etc/netbrida/netbrida.yaml`. Check the paths before enabling one of them.

| Service manager | Copy the example to | Enable at boot |
| --- | --- | --- |
| [systemd](examples/netbrida-monitor.service) | `/etc/systemd/system/netbrida-monitor.service` (0644) | `systemctl enable --now netbrida-monitor` also starts it immediately |
| [OpenRC](examples/netbrida-monitor.openrc) | `/etc/init.d/netbrida-monitor` (0755) | `rc-update add netbrida-monitor default`, then `rc-service netbrida-monitor start` to start it now |

## History

Every run of a LAN audit, from the command line, an MCP client or [`netbrida monitor`](#monitor), records
what it found in a SQLite database: alerts, warnings and changes such as a new pairing of an address and a
MAC address, with the switch port. The monitor adds its events: problems opened, become more severe,
reminded and resolved, audits that failed and work again, and notices a channel could not deliver. A
finding reported again within a day of its last report updates its entry, with when it was first and last
seen and how many times it was reported, so a problem that lasts is one entry; one that comes back later is
another. `global.history` sets it up:

```yaml
global:
  history:
    path: /var/lib/netbrida/state/history.db   # default history.db in the state directory
    retention: 8760h                     # how long an entry stays after its last report, 24h to 87600h
    disabled: false                      # true records nothing; what was recorded can still be read
```

The first run that finds something creates the database, owner-only, and writes the findings with the
secrets of the configuration masked, as the output shows them; the monitor, the command line and the MCP
server may write it at once. A run that cannot write it adds a note and still reports.

`netbrida net history` searches the database without creating or changing it. MCP clients with `read`
access can use `network_history`. Results appear newest first. By default the query covers the 24h
before `--until` or, if omitted, before now. `--limit` defaults to 100 entries (1 to 10000).

`--since` and `--until` accept a duration back from now, a local date and time or an RFC 3339 timestamp
with an offset. A date alone means local midnight. The interval includes both ends. A finding matches
when its first sighting is at or before `--until` and its latest report is at or after `--since`.
With `--events` the event itself must fall in the interval.

`--ip` and `--mac` match the current or previous address. `--where` searches for a case-sensitive
substring of the device name or port, so `sw-a` also matches `sw-ab`. For MCP clients only the visible
text counts. A port can match even when the device name is hidden. The limit applies after this check.
`--severity` sets the minimum level (`info`, `warning` or `alert`). Use `--kind` and `--audit` to narrow
the results and `--json` for a single JSON object.

```sh
netbrida net history --mac 00:00:5e:00:53:66 --since 720h   # what one device did in 30 days
netbrida net history --ip 192.0.2.80 --since 2026-12-01 --until "2026-12-02 08:00"
netbrida net history --where sw-a --severity warning        # places containing sw-a, warning or higher
netbrida net history --events --since 168h                  # monitor events in the last week
netbrida net history --events --where gi1 --limit 1 --json # latest event with gi1 in the place
```

`netbrida net monitor-events` still shows the open problems and the latest events the monitor keeps in its
state; the history keeps them for its retention and can be searched.

## Metrics

`netbrida metrics` writes what this host already keeps in the Prometheus text format: the state of
[`netbrida monitor`](#monitor) and the backups directory. It contacts no device and changes nothing, so it can
run every minute, as for the textfile collector of node_exporter:

```sh
netbrida metrics | sponge /var/lib/node_exporter/textfile_collector/netbrida.prom
```

All of them are gauges, and their labels are only names of the configuration and of netbrida, never an address
or a message:

| Metric | Labels | Value |
| --- | --- | --- |
| `netbrida_monitor_last_save_timestamp_seconds` | | When the monitor last saved its state. |
| `netbrida_monitor_period_seconds` | | How often it runs the audits: it is late after two periods. |
| `netbrida_audit_last_run_timestamp_seconds` | `audit` | When the last run started. |
| `netbrida_audit_last_run_duration_seconds` | `audit` | How long it took. |
| `netbrida_audit_failed_runs` | `audit` | Runs that failed in a row. |
| `netbrida_audit_findings` | `audit`, `severity` | Problems the last run found; missing when it failed. |
| `netbrida_audit_unanswered_devices` | `audit` | Devices that did not answer it; missing when it failed. |
| `netbrida_open_problems` | `audit`, `severity` | Problems that last; `arp-audit` has those of `arp-watch`. |
| `netbrida_channel_waiting_notices` | `channel` | Notices yet to deliver. |
| `netbrida_channel_failed_deliveries` | `channel` | Deliveries that failed in a row. |
| `netbrida_backup_last_timestamp_seconds` | `device` | When its latest backup was made; 0 without any. |

The last one covers the devices whose family has `backup`; a phone without a configured `family` appears once it
has a backup. What cannot be read is left out and told on standard error; when nothing can be read, or there is
nothing to tell, the command fails. No device may be named `metrics`.

`metrics`, `net inventory` and `net hardening-audit` each list the backups directory once per run.
Run the command again to include files added after that listing. These commands and MCP pick the newest
backup by the local time in its name, for example `sw1-20260105-101010.cfg`. They group files with the same
device name and timestamp. They skip empty files, symbolic links, invalid dates and times, and files whose
suffix differs from those written by `backup` (`.cfg`, `.bin`, `.swb`, `-config_1.bin`, `-config_2.bin`,
`-startup-config`, `-system.cfg` or `-config.ini`).

## MCP server

`netbrida mcp` serves MCP over standard input and output. Run it on the host that reaches the
devices, directly or through SSH:

```sh
claude mcp add netbrida -- ssh root@gateway.example.net netbrida mcp
```

netbrida cannot tell who connects: the levels are those of the configuration. To give one person other
levels, add them under `clients` and give their SSH key on the host a forced command that names them:

```text
restrict,command="/usr/bin/netbrida mcp --client helpdesk" ssh-ed25519 AAAA… helpdesk
```

The command their MCP client sends is replaced, so its entry stays `ssh … netbrida mcp`. `restrict`
takes away the shell, the terminal and forwarding: without it and `command`, the key opens a shell,
where the command line runs with `admin` and the password files can be read. `devices --client NAME`
shows the levels a client gets. A client removed from the file loses every tool at its next request.

The server offers `list_devices` and one tool per function, named `<type>_<function>` (for example
`switch_backup` or `network_snmp_sweep`). Each tool lists only the devices whose access level
reaches the function's level, and functions no device allows are not offered at all. Tool
annotations mark read-only and destructive tools.

Use the names and types in each tool's `inputSchema`. Send `device` for a device tool and omit
it for network tools. `list_devices` takes no arguments. Use underscores in parameter names and
send lists as arrays of strings. A `null` item is invalid, even where an empty string is allowed.
Integer parameters accept whole numbers such as `3.0` but reject fractions, even those that would
round to an integer. Send numbers and booleans without quotes.

For example, these `params` for `tools/call` ask for up to five findings, just like
`netbrida net history --limit=5 --json`.

```json
{"name": "network_history", "arguments": {"limit": 5, "json": true}}
```

Some functions only read unless their arguments ask for a change, such as `bmc power` with `show` or
with `on`. They are offered at the reading level, and a call that asks for the change needs the
higher level; their annotations and description follow the higher level.

For programs, each tool gives in its `_meta` the highest level it may need, `read`, `backup`, `write` or
`admin`, which the annotations do not tell apart. It only informs the client: the server checks the level
of every call.

```json
{"name": "bmc_power", "_meta": {"io.github.inode64/access": "admin"}}
```

Every result carries its text and, in `structuredContent`, a JSON object: `list_devices` gives `devices` and
`network`; a function that writes a JSON object, as those with a `json` parameter do when it is `true`, gives
that object; and any other gives its output as `{"text": "…"}`. A call that failed adds the reason under
`error`.

Within one `netbrida mcp` process, a call on a device reuses the session the previous call left on it instead of
logging in again. This covers session-based switch web interfaces, the TP-Link console, the Supermicro web that
`backup` uses, the web of the phones and the airOS SSH connection. A session waits two minutes for the next call
and lives ten minutes at most; it is logged out when it expires and when the server ends, and at most one
session per device is kept. Functions at admin level log in on their own and keep nothing, as they end sessions;
`check` logs out the kept session and logs in again, as it must test the password, and keeps the new one as a
read does. A read that fails with a kept session is tried once more with a new login; a change is not. The APC
console, which allows a single session that an operator may need, and the consoles of the other switch families
still log in and out on every call. The command line always logs out.

The server also offers resources and prompts. `device://NAME` needs `read` access and shows the device's
`list_devices` entry. With `backup` access it also lists the files of the [latest backup](#metrics).
`backup://NAME/latest` needs `backup` access and returns one entry per file. Each request checks the directory
again. For binary files and files over 1 MiB, the entry gives the name, size and reason for omitting the
contents. The size includes any trailing NUL bytes.

For text files, netbrida hides the configured passwords and community. As in `console` transcripts, it also
hides values after keys or keywords for passwords, secrets, keys, PSKs and communities, values after the
address in `snmp-server host` and values after `auth`, `md5` or `sha` in `snmp-server user`.

The prompts `port_down` (device and port),
`maintenance_window` (optional devices), `ups_review` (device), `server_down` (BMC, and
optionally the MAC address of the server and its UPS: power, events, sensors, switch port and UPS),
`radio_link_check` (the radios at both ends: the link of each, and the errors and PoE of the switch ports
that feed them) and `lan_problem` (optionally the interface of this host: loops, ARP spoofing and addresses
used twice, DHCP, DNS and DHCPv6 servers and IPv6 routers that are not allowed, hosts that answer for names
they do not hold, with `monitor-events`, `loop-audit`, `arp-audit`, `arp-watch`, `rogue-audit`,
`poison-audit` and the ports they name) are short read-only procedures that name the tools to call in
order.

To log calls, set `global.mcp.log` to an absolute path on the server. A client's own `log` takes
precedence. With neither path set, the server writes no call log. It creates the file with mode
`0600` and appends one JSON line per call, including rejected calls. Each line records the time,
client, tool, device, arguments, result or error, the first 4 KiB of output, its size and the
duration. The log also records reloads and reads of `backup://NAME/latest`, with the URI as the tool.

The log preserves JSON numbers and masks configured secrets in text, including argument names,
client and device names and resource URIs. The [minimum length](#security) applies here too.
If two argument names become identical after masking, the log keeps one entry with the value
`<HIDDEN>`. The log replaces the value of a secret parameter such as `password` in `user-add`
with `<SECRET>` regardless of length. The minimum length still applies to output and errors.

The server reads the configuration file again before a request when the file changed, so a device added to it is
offered without a new session: the lists of tools and resources follow, and the client is told they changed. A
file that does not load, such as one saved half way or with a mode that lets others read it, leaves the
configuration in use and is tried again at the next request. A session kept for a device is not reused after a
reload; the next call logs in again. SIGTERM or SIGINT ends the calls in progress, and the server logs out of
the sessions it keeps before it ends.

A call that carries a progress token receives a notification with each line of output as the function
writes it, and another every 15 seconds while it runs, so a client that gives up after a minute
without news sees `firmware`, `reboot`, `snmp-walk` and `snmp-sweep` advance.

## Families

Switches with web sessions have `detect` (recognize the family from the login page, without logging in),
`check` (log in to the web and out, or to the console with `--via console` on TP-Link new), `save`,
`console` (telnet or SSH), `dialog` (an expect-style telnet script) and `web` (log in and request
pages).

Every device type shares these functions, on the families that support them:

| Function | Access | What it does |
| --- | --- | --- |
| `interfaces` | read | Switches, Supermicro BMCs, airOS: state, speed, description; switches add counters. |
| `uptime` | read | Name, model, firmware and time since the last start. |
| `snmp` | admin | Show the SNMP agent state, or enable or disable it and save; `fs-s3900` only shows it. |
| `ports` | write | Switches: set or clear port descriptions, one `PORT\|text` line per port. |
| `port-state` | read / write | Switches: show, enable or disable one Ethernet port; verify changes without saving. |
| `password` | admin | Change the password to the one in a file (generated when missing), check it, record it. |
| `backup` | backup | Download the startup configuration into the backups directory. |
| `restore` | admin | Load a file of the backups directory; not on `fs-ies3110`. |
| `reboot` | admin | Restart without saving and wait for the device to come back. |
| `clock` | read | Read the device clock and its drift from this host's, with the margin of the request. |
| `check` | read | Log in afresh with the configured credentials, through `--via web` or `--via console`. |

`check` tests the credentials with a new login, never a session an earlier call left. The web is the
default on switches and Supermicro BMCs (a Redfish request, which takes none of the BMC's few web
sessions), and the console on APC cards (SSH when offered, else telnet) and airOS radios (SSH). Cameras
are checked through the HTTP API of their maker, with a single attempt. On switches only TP-Link new
consoles are checked, as the other consoles do not tell a refused login apart; a channel a family cannot
check fails as unsupported.

`clock` is for correlating logs: it shows the device time, the line it was read from, this host's
time and the difference, and the difference between the UTC offsets when the device gives one. A
device that gives no offset is compared as local time of this host, by wall clock, also in the hour
the change of summer time repeats or skips; a date whose day and month order is unclear is read as
the one nearer to today, with a note. TP-Link legacy switches are read through
the web time page, the other switches through the console (`show system-time` on TP-Link new, `show
clock` on DGS-1510 and FS IES3110, the current time of `show version` on FS S3900, `show time` on
DGS-2000 and the System Time line of `show switch` on DGS-1210), APC cards with
`date`, Supermicro BMCs through the Redfish manager, airOS radios with `date` over SSH and cameras
through their HTTP API. `time` sets and saves the clock; `clock` only reads it.

A clock on time says nothing of a wrong summer time until summer time starts or ends. Where the family
reads them, `clock` adds a `rule` line telling whether the time zone and summer time are the Central
European ones `time` sets, or which settings differ: on Dahua cameras `NTP.TimeZone` and the `Locales`
table, on Reolink the `timeZone` and `Dst` of `GetTime`, on DGS-1210 switches the time zone page of the
web, on TP-Link new switches `show system-time ntp` and `show system-time dst`, and on TP-Link legacy
switches the zone of the web time page and the summer time page (`DstConfigRpm.htm`), whose `time`
chooses the European rule the switch predefines.

Every switch family also has five read-only SNMP functions. They use the configured community, so the
switch's SNMP agent must be enabled:

- `poe`: per port, whether PoE is enabled, the detection status, the class and the watts, and the
  power budget. Watts per port come from the TP-Link and D-Link PoE MIBs; POWER-ETHERNET-MIB has none.
  On D-Link DGS-1210 F switches the state, class and watts come from their own PoE table, as their
  POWER-ETHERNET-MIB reports the ports that deliver power as searching.
- `diagnose-port --port IFNAME_OR_INDEX [--interval 1s]`: a read-only diagnosis of one Ethernet
  port, also available as MCP `switch_diagnose_port`. Reports administrative/link state, speed,
  before/after error counters and their growth, VLANs, LLDP, learned MACs, PoE and optics.
  A dash (`-`) marks a missing or invalid counter reading or an unavailable change. Use the
  exact SNMP `ifName` or numeric `ifIndex` (not a front-panel number). The interval defaults to one
  second, the least it accepts, and goes up to five minutes. A reset/discontinuity invalidates the growth; missing
  markers are noted. Optional sections that fail or are unsupported remain explicitly unavailable.
  An empty LLDP table does not prove that no device is connected. MAC entries show the filtering
  database ID (`FDB`), which need not equal a VLAN ID. This is current evidence, not a historical
  explanation of an outage. For example: `netbrida sw1 diagnose-port --port 7 --interval 10s`.
- `errors` shows each Ethernet port's CRC (FCS) errors and input and output errors and discards
  since startup or the last counter reset. With one sample, the summary counts a port only if at
  least one valid counter is positive. Missing or invalid readings appear as `-`.
  With `--interval` it takes two samples (`1s` to `5m`, bare numbers mean seconds). The table shows
  ports where errors or discards increased or traffic reached `--saturation` percent of the link
  speed in either direction (1 to 100, default 80). This threshold applies only with `--interval`.
  Netbrida uses the elapsed time between the starts of the two samples and checks each direction
  separately, before rounding for display. On a 100 Mbit/s link, 80 Mbit/s inbound meets the
  default threshold. A port with 40 Mbit/s in each direction falls below it.
  Each rate needs two valid readings of its counter (`ifHCInOctets` or `ifHCOutOctets`).
  If the second sample lacks a usable link speed, only growing errors or discards can put the
  port in the table. Available rates then appear in Mbit/s without a percentage.
  If Netbrida detects an agent restart, an uptime wrap or a change in a port's discontinuity
  marker, it reports `growth unknown`. Sample that port again.
- `optics`: transceiver diagnostics (DOM/DDM), with temperature, voltage, bias and transmitted and
  received power in dBm, from the TP-Link, D-Link and FS tables.
- `vlans`: each VLAN with its name and how many ports carry it, then each port with its PVID and the
  VLANs it sends untagged and tagged, from Q-BRIDGE-MIB, or on switches that publish none there from
  the VLAN tables of D-Link DGS-1210 F switches (firmware 6.x) or the TP-Link VLAN MIB of JetStream
  switches. The D-Link tables have no published MIB; they were read off switches with only VLAN 1, so
  their tagged ports have not been seen on a real switch.

How the device applies a restored file depends on the family. D-Link DGS-1210 and TP-Link new
switches reboot to apply it. D-Link DGS-1510, DGS-2000 and FS S3900 switches apply it on their next
start: reboot them next, without saving. TP-Link legacy switches apply it at once or reboot.
A TP-Link legacy `backup` is saved only when the answer succeeds and is a configuration, which starts
with `!` and the model. An error page, including one that is not HTML, is refused and nothing is
written. `restore` refuses a file that does not start that way before it logs in, so a page an older
netbrida saved is not sent to the switch.

The switch port listing (`netbrida sw1 interfaces`, also `switch_interfaces` in MCP) includes
`PORT`, `STATUS`, `SPEED`, `CONNECTION`, `CRC`, `IN-ERRORS`, `IN-DISCARDS`, `OUT-ERRORS`,
`OUT-DISCARDS` and `DESCRIPTION`. Native web/console data supplies the names, administrative/link
state, description and current speed. Connection type comes from the device's reported medium or PHY
(such as copper, fiber or 1000BASE-T), with MAU-MIB as a fallback. A speed alone does not identify a
medium; an SFP port is not assumed to be fiber.

SNMP supplements the listing with cumulative counters since reset and missing descriptions/speeds.
It uses the configured community, matches unambiguous interface names and never equates a front-panel
number with `ifIndex`. Combo media sharing an undifferentiated SNMP interface remain unmatched.
Missing, invalid or ambiguous readings show `-`, distinct from a measured zero. For SNMP speeds,
`interfaces`, `diagnose-port` and `errors --interval` use a positive `ifHighSpeed` (Mbit/s) first,
then `ifSpeed` (bit/s). Agents can report the maximum `ifSpeed` value (4294967295) on faster links.
If `ifSpeed` is zero or at that maximum and `ifHighSpeed` is unusable, the speed stays unknown.
If SNMP fails or is not configured, the native listing remains available with a diagnostic note.
Supplemental reads have a total timeout of 15 seconds. The counters are not error rates or evidence of a current fault;
use `errors --interval 10s` for growth over an interval.

Control one port with the exact name printed by `interfaces`:

```sh
netbrida sw1 port-state --port Gi1/0/2
netbrida sw1 port-state --port Gi1/0/2 --state disable
netbrida sw1 port-state --port Gi1/0/2 --state enable
netbrida sw1 save
```

`show` is the default and needs read access; `enable` and `disable` need write access in MCP
(`switch_port_state`). The command changes the administrative state, leaving PoE alone. An enabled
port may have no physical link. It checks the current state, skips an already satisfied request and
verifies the result. Changes apply immediately; `save` is separate and saves the whole running
configuration. Disabling the management uplink can sever access before verification, in which case
netbrida reports an unverified result rather than success.

All seven switch families support the command through their existing web/console credentials.
TP-Link new and the T2600G legacy dialect, DGS-1510 and IES3110 use telnet; DGS-2000 reads through
the web and writes through telnet. TP-Link legacy (2015), DGS-1210 and S3900 use the web.
DGS-1210 stores Disabled as a speed setting: enabling selects Auto negotiation, preserving MDI,
flow control and advertised capabilities. TP-Link legacy LAG members are refused. DGS-2000 ports
whose speed is explicitly Disabled must have their speed corrected in the switch before using
this command. Unknown port states are refused.

Some functions need the console:

- TP-Link new switches use telnet for `interfaces`, `uptime`, `snmp`, `ports` and `port-state`. A switch that only
  offers SSH cannot run them.
- TP-Link legacy switches with the 2015 web do `reboot` through the console. That telnet answers
  "Password required, but none set" and refuses every session, so `reboot` fails on them.
- After several failed logins, TP-Link telnet refuses logins for about five minutes. Connections to
  port 23 that leave without logging in count as failures.
- On D-Link DGS-2000 switches, `disable clipaging` in a console changes the running configuration;
  netbrida does not send it.

The other functions depend on the family:

| Type | Family | Own functions |
| --- | --- | --- |
| switch | `tplink-legacy` | configure, time, firmware, community |
| switch | `tplink-new` | time, json, firmware-tftp, poe-cycle, community |
| switch | `dlink-dgs1510` | time |
| switch | `dlink-dgs1210` | configure, time, security, firmware |
| switch | `dlink-dgs2000` | time, rpc-get |
| switch | `fs-s3900` | |
| switch | `fs-ies3110` | |
| switch | `mikrotik-swos` | check, uptime, backup, firmware |
| ups | `apc-nmc` | console, info, files, download, upload, firmware, status, self-test |
| bmc | `supermicro` | info, name, web, firmware, events, power, uid, sensors, boot, intrusion |
| radio | `airos` | exec, configure, link |
| camera | `dahua` | time |
| camera | `hikvision` | |
| camera | `reolink` | time |
| printer | `printer-mib` | status |
| printer | `sharp` | status, check, uptime, users, user-add, user-edit, user-delete, remote-panel |
| printer | `sharp` | address-book-fields, address-book, address-book-add, address-book-delete |
| printer | `kyocera` | status, address-book-fields, address-book, address-book-add, address-book-delete |
| nas | `synology` | status |
| nas | `qnap` | status, check, uptime |
| phone | `yealink` | sip-options, status, firmware, dns |
| phone | `grandstream` | sip-options, status, firmware, dns |
| phone | `panasonic` | sip-options |
| phone | `sip` | sip-options |
| unifi | `ap` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors, ssids |
| unifi | `ap` | adopt, reboot, poe-cycle, name, locate, firmware |
| unifi | `switch` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors |
| unifi | `switch` | port-profiles, adopt, reboot, poe-cycle, name, locate, firmware |
| unifi | `gateway` | check, status, uptime, interfaces, poe, radio, statistics, clients, uplink, neighbors |
| unifi | `gateway` | port-profiles, adopt, reboot, poe-cycle, name, locate, firmware |

On MikroTik CSS106 switches running SwOS, `detect` recognizes the web interface and `check` and `uptime`
read the switch with HTTP Digest. `backup` saves a `.swb` file for restoration through the web interface.
Download the CSS106 image and its `.bin.sha256` file from MikroTik into the backups directory.
For example, `firmware --hardware CSS106-1G-4P-1S --version 2.20 --image swos-css106-2.20.bin` checks
the board, version and SHA-256, saves a backup and loads primary firmware before uploading the image.
Only newer stable 2.x releases are accepted. Rebooting interrupts service. Netbrida checks that the same
serial returns with the requested version and never repeats the upload.

UniFi uses HTTPS directly without an extra agent. `check` verifies access to the site, the Network
version and the presence of the adopted MAC, even when the device is offline. `status` shows its state,
model, firmware and update availability. `uptime` reads the controller's latest measurement.
All queries require `read` access.

`interfaces` lists the ports or an AP's Ethernet uplink. `poe` reports power state and watts where
available. `radio` lists the band, channel and width. `statistics` reports CPU, memory and uplink rates in
bits per second. `uplink` also gives the parent's MAC when known. `clients` lists only stations the
controller associates directly with this device. `neighbors` reads LLDP from a local session. Available
fields depend on the model and API.

Use `net unifi-discover --controller primary` to list adopted devices before adding them to the
configuration. This requires `admin` on the network and all devices on that connection.
`net fleet`, `net check`, `net inventory` and `net locate` share one inventory per connection per run,
without SNMP for UniFi. They only include readable configured devices. `net locate` also matches
direct clients by MAC or IP.

With a local session, `ssids` lists the SSIDs reported by the AP per radio, with channel, state
and client count. On switches and gateways, `port-profiles` shows explicit port settings and resolves
the assigned profile, native network, VLAN and tagging policy where available. Both queries are
read-only and omit keys and unrelated site profiles.

With a local session and `write` access, `name --name "Room 1"` changes the controller display name.
`locate --state on` enables the locate LED and `locate --state off` disables it on devices reporting
that state. Both functions verify the change. The Netbrida configuration name stays the same.

With `admin` and a local session, `firmware --from VERSION` requests the update offered by the
controller. Use the exact installed version from `status`. Netbrida checks it again and requires an
online device with an available update. The controller chooses the release. This can interrupt service.
Netbrida waits up to 15 minutes for the device to come back online with a different firmware version.

With `admin` access, `adopt` only adopts the configured MAC when pending on that site and waits for it
to come online. `reboot` checks for a shorter uptime. With `write` access, `poe-cycle --port N` requires
a port delivering power and checks for power loss and return. A missed transition or lost response
leaves the change unverified. Netbrida never repeats the command automatically.

On Supermicro BMCs, `events` lists the system event log (SEL) through Redfish, oldest first. `power` shows the
server's power state with read access; `on`, `off` and `cycle` need admin access. `off` asks the operating
system to shut down and waits up to five minutes, and `--force` cuts the power instead. Where the firmware has
no PowerCycle, `cycle` cuts the power and turns it back on, also when the run is cancelled or an answer is lost
in between. `uid` shows the identify light with read access, and `blink`, `on` and `off` need write access.
`reboot` restarts only the BMC; the server stays on. `sensors` shows the temperatures and their thresholds, the
fans, the power supplies with their redundancy and the power the server draws (Redfish Thermal and Power) and
the chassis intrusion sensor, and lists again at the end any reading whose health is not OK and an intrusion.
When none is, it says so and how many sensors give no reading, as those of a server that is off. `boot` shows
the boot override with read access; `--target pxe`, `bios`, `cd`, `hdd`, `usb` or `none` sets it for the next
boot (every boot with `--persistent`) and needs admin access. Nothing restarts: the server takes it at its next
boot. `uid` and `boot` read the value back and fail when the BMC kept the old one.

`intrusion` shows the chassis intrusion sensor of a Supermicro BMC (Redfish Chassis `PhysicalSecurity`)
with read access: `Normal`, or `HardwareIntrusion` once the chassis was opened. The sensor stays asserted
until someone re-arms it, and the health of the chassis stays OK meanwhile: only `intrusion` and `sensors`
tell. `events` lists each opening. `--state reset` re-arms it to `Normal` and needs admin access. The BMC
applies it some seconds later (about 4 on firmware 1.68), so netbrida waits up to 30 seconds for the
sensor to read `Normal`; a chassis that is still open asserts it again, and netbrida then fails saying so.
The entries of `events` stay, with one more for the re-arm.

On TP-Link switches, `community` adds the read-only SNMP community of the `snmp` of its entry, or else of
`global.snmp`, when the switch lacks it, with the default view, keeps the communities it has and saves the startup
configuration; it needs admin access. TP-Link legacy switches take it through the community page of the web (at most
16 characters), and TP-Link new switches and the T2600G through the console (`snmp-server community`). A community of
that name with other access is left as it is, and the community never shows in the output. Without one the switches
answer no SNMP: `fleet`, `poe`, `errors`, `vlans`, `locate` and `inventory` need it.

On TP-Link new switches, `poe-cycle --port Gi1/0/5` turns the PoE of a port off and on again through the
console (5 seconds by default, `--off` up to 60), to restart the camera or access point it feeds, and
needs write access. It refuses a port whose PoE it cannot read as enabled, so it never powers a port that
was off; once the power is off, it turns it back on even when a later step fails or the run is cancelled.
The configuration is not saved. The other families have no `poe-cycle`.

On APC cards, `status` reads the UPS by SNMP with read access: model, serial and firmware, output (on line or on
battery, load, voltage), input voltage, battery (status, charge, temperature, runtime), the last self-test and
the alarms, from PowerNet-MIB and else UPS-MIB. An output that feeds the load from the mains, such as boost,
trim or an economy mode, is no alarm. `self-test` starts a self-test from the card console (`ups -s start`) and
needs write access; `status` shows its result about a minute later. The card's `password_file` holds only the
password: the user comes from `user`.

On APC cards, `files` lists the root directory or the directory given by `--dir` over FTP. With
`backup` access, `download --remote event.txt` saves the file in the backups directory with owner-only
permissions. `upload --file PATH` requires `admin` access and uses the local file name unless you give
`--remote`. Uploading a configuration applies its settings and uploading firmware can restart the card.
Both transfers default to FTP. Use `--via scp` on cards that offer only SCP. To save `config.ini` as a
configuration backup, run `backup`. It checks whether the FTP port responds and uses SCP if it does
not.

`download` saves files as `NAME-download-YYYYMMDD-HHMMSS@FILE`. The `@` keeps them out of `backup://`.
Earlier versions used a hyphen there. Before giving a client backup access to a device called `ups1-download`,
check for old `ups1-download-YYYYMMDD-HHMMSS-config.ini` files. A manual download from `ups1` and a backup
of `ups1-download` had the same naming pattern. Verify their origin and move any manual downloads out of
the backups directory.

On printers, `status` reads the standard Printer-MIB and HOST-RESOURCES-MIB by SNMP with read access,
so it works with printers of any brand: model and serial, whether the printer is idle or printing, the
text of its display, its page counter, the level of each toner, ink or waste container, the errors it
detects (such as low toner or a paper jam) and its active alerts with the tray or supply they concern.
Alerts that only inform, such as a power up or the fuser warming up, are left out. The family is
`printer-mib`, the default.

A printer of the `sharp` family whose entry has a password of its own is read instead through the web of
the printer, over HTTPS only, since its login form carries the password: `status` reads the
identification page (`main.html`: name, location, current state and memo, toner and paper trays), the
firmware page (serial number and firmware bundle) and the first table of the counters page (the total
counts), and prints them as the printer words them, in the language of its web, so it raises no alarms of
its own. `check` logs in and out once and `uptime` shows the model, serial number and firmware. The login
form names its fields with generated identifiers, so netbrida reads them from the page. A Sharp without a
password of its own is read by SNMP, as `printer-mib`, and offers neither `check` nor `uptime`.

Through the same web, `users` lists the user accounts of a Sharp with their number, name, email and authority
group, as the printer words them; the web hides login names and passwords. `user-add`, `user-edit` and
`user-delete` need write access. `user-add` refuses a name already in use and takes the password from an
owner-only file, or directly with `--password`, which on the command line stays in the shell history and shows
in `ps` to the other users of the host. With `--like`, it gives the new user the groups of an existing one:
index, organizations, page limit, authority, favourite operations and authentication; without it, the defaults
of the printer. The login name is the user name unless `--login` gives another. `user-edit` and `user-delete`
need the number and the exact name from `users`. `user-edit` changes the email and, with `--like`, gives the
user the groups and authentication of another; it sends the form as the browser does, so the login name and the
password stay as they are, and reads the form again to check the change. `user-delete` ticks only that row.
`user-add` and `user-delete` read the list again to check the change, and `user-add` the form of the new user
too: it fails when the printer kept another email or other groups. The web has no setting for the quick login
screen of the panel (*Enable Quick Login*), so a user added with `user-add` does not appear there: its icons, up
to 20, are registered only on the touch panel, from that same screen, which asks for a login name, email and
password of its own. A user registered there gets the defaults of the printer, which `user-edit --like` can
bring in line with the others.

```sh
netbrida sharp-printer users
netbrida sharp-printer user-add --name 'Jane Doe' --login jdoe --email jdoe@example.invalid \
  --password-file /root/jdoe.pass --like 'John Roe'
read -rs -p 'Password: ' p; printf '%s' "$p" | netbrida sharp-printer user-add --name 'Jane Doe' \
  --password-file /dev/stdin; unset p
netbrida sharp-printer user-edit --id 17 --name 'Jane Doe' --email jane@example.invalid --like 'John Roe'
netbrida sharp-printer user-delete --id 17 --name 'Jane Doe'
```

The panel of a Sharp offers as destinations to scan to the contacts of its address book, which are apart from
its user accounts: a user added with `user-add` is not among them until it has a contact too. A Sharp with a
password of its own answers the address book functions below through its web. There `address-book` lists the
contacts of the first view of the book, all of kind `contact`, with their ID, search number, name and default
email. `address-book-add` takes only a name and an email address; the printer gives the contact the first free
search number and the defaults of its form, and SMB destinations are refused. With `--frequent` it also ticks
the box of the form that registers the address in *Frequent Use*, the contacts the panel shows first, and
reads the form of the new contact to check it; `address-book-fields` lists `frequent` when the form has the
box. This is not the quick login screen, which shows users. `address-book-delete` needs the ID and the exact
name from `address-book`, and ticks only that row.

```sh
netbrida sharp-printer address-book
netbrida sharp-printer address-book-add --name 'Jane Doe' --email jdoe@example.invalid --frequent
netbrida sharp-printer address-book-delete --id 16 --name 'Jane Doe'
```

Through the same web, `remote-panel` shows, enables or disables the remote operation of the touch panel of a
Sharp by VNC: the operational authority of remote software operation, from a VNC client on any PC, of the
operation from a specific PC, with the PC it names, and of the operation by a user with password, which the
service enables, as the printer words them. `enable` allows remote software operation and `disable` forbids
all three; both need admin access, as `snmp` does, and `show`, the default, read access. The function sends
the form of the operation settings as the browser does, reads it again to check the change, and sends
nothing when the printer already has the state asked. A VNC client then connects to the printer, which
listens on port 5900; Sharp's manual says that someone at the printer accepts each connection on its panel
and that one device operates it at a time. The web numbers the fields of the form, and the function refuses
a form whose remote operation fields are not those of the BP printers.

```sh
netbrida sharp-printer remote-panel
netbrida sharp-printer remote-panel --state enable
netbrida sharp-printer remote-panel --state disable
```

For Kyocera printers with Command Center RX, set `family: kyocera` and the printer's own `user` and
`password_file`. `status` still uses SNMP. Address book operations use HTTPS and the device's configured
TLS trust. `address-book` requires read access and returns all pages as JSON: contact ID, address number,
name, email, SMB host, share path and username. Groups are listed without expanding their members.
Passwords are never returned. Creating and deleting contacts require write access; these operations
do not manage printer login accounts or change authentication settings.

`address-book-fields` reads the selected printer's capabilities and contact form, returning the writable
fields, types, maximum lengths, required fields and destination dependencies as JSON. It describes only
fields implemented by netbrida and actually exposed by that device. SMB is omitted when unavailable;
incomplete or unrecognized forms are refused. `address-book-add` checks this live schema before writing,
and `--prompt` asks only for the supported fields. MCP clients should query `printer_address_book_fields`
before creating a contact. Limits follow the form's UTF-16 length counting, including for passwords.

```sh
netbrida printer1 address-book-fields
netbrida printer1 address-book
netbrida printer1 address-book-add --prompt
netbrida printer1 address-book-add --name 'Office scans' --email scans@example.invalid \
  --host files.example.invalid --user scanner --path scans --password-file /run/secrets/scan-password
netbrida printer1 address-book-delete --id 22 --name 'Office scans'
```

An email destination, an SMB destination, or both may be supplied. SMB needs host, username and share
path; its optional password comes from an owner-only file, never a command-line password. `--prompt`
asks for fields omitted from the command line; leave optional fields empty. The add operation refuses
existing names, chooses a free address number and verifies the stored fields. Deletion requires the
exact ID and name from the listing, refuses groups and verifies absence. Writes are never retried
automatically; if their outcome is uncertain, read the book before retrying. This adapter supports
compatible Command Center RX firmware; address books on Brother and HP are not implemented.

On NAS, `status` reads by SNMP with read access the model, serial and firmware, the general state (status,
temperature, power supplies and fans), each volume with its state and free space, and each disk with its
model, state and temperature, and lists the alarms: a failed fan or power supply, a degraded or crashed
volume, a damaged disk or one in bad health. Synology NAS answer through SYNOLOGY-SYSTEM, DISK and RAID
MIBs; QNAP NAS through the system tables of NAS-MIB, whose volume and SMART states are shown as the NAS
words them, a SMART `Warning` or `Abnormal` being an alarm. Neither family can be told apart by its web or
`sysDescr`, so a `nas` needs `family`.

A QNAP whose entry has a password of its own is read instead through the QTS web API, over HTTPS only,
since QTS sends the password merely in base64: `status` (by `authLogin.cgi`, then `manaRequest.cgi`,
`chartReq.cgi`, `qsmart.cgi` and `sysRequest.cgi`) adds the serial number, the firmware update QTS
offers, the overall health, the CPU and system temperatures with the thresholds QTS sets, and each
system fan; volumes show their RAID type and space, and disks the SMART summary of QTS. `check` logs in
and out once and `uptime` shows the name, model, serial number, firmware and uptime. QTS blocks an
address after several refused logins, so each function logs in once and logs out at the end. Without a
password of its own, `status` reads SNMP and `check` and `uptime` are not offered for that NAS.

On airOS radios, `link` shows the wireless link from `mca-status` over SSH with read access: mode,
ESSID, frequency, channel width, signal, noise and their difference, CCQ, rates, airMAX and the signal of
each chain. On airOS 6 (firmware XM and XW) airMAX shows as off, or on with its quality and capacity in
percent; other firmware shows its airMAX values as they come. Firmware versions name some values
differently: one that is missing shows as `-`, and `--raw` adds every line of `mca-status`.

For a `camera`, set `family` to `dahua`, `hikvision` or `reolink` and provide the device credentials.
All three support `check`, `clock` and `uptime`. The last shows the name, model, serial number and
firmware. These APIs give netbrida no uptime. Dahua and Reolink report local time without a UTC
offset, so `clock` compares their readings with this host's local time.

To try the door camera in [the sample configuration](examples/netbrida.yaml), uncomment `cam1`
under `devices` and adapt its address, credentials and certificate path. Read the clock first.
Only Dahua and Reolink support setting it. Hikvision writes have yet to be tested on a device.

```sh
netbrida cam1 clock
netbrida cam1 time    # Writes the NTP settings, time zone, summer time and clock
```

`time` requires `write` access. It enables NTP on port 123 with `global.server` or, if unset,
the source address of the route to the camera. Make sure that address serves NTP to the camera.
It sets Central European time (UTC+01:00, with summer time from the last Sunday of March to the
last Sunday of October) and copies this host's local time immediately, before the next NTP poll.

Check the `before` and `after` lines. The final `clock set to` line appears only after netbrida
verifies the NTP settings, time zone, summer time and clock. The command exits with status 1 if
verification fails or the absolute drift, rounded to whole seconds, exceeds 10 seconds. A successful
readback confirms the settings and current time. It cannot confirm a later NTP exchange.

Dahua uses `configManager.cgi` and `global.cgi?action=setCurrentTime`. For Reolink, netbrida sends
the original objects with only the requested fields changed via `SetNtp` and `SetTime`. If `GetNtp` and `GetTime`
do not supply all three nonempty objects (`Ntp`, `Time` and `Dst`), netbrida stops before writing.

Dahua (`magicBox.cgi` and `global.cgi`) and Hikvision (ISAPI) use HTTP Digest. For Reolink, netbrida
opens a token session at `/cgi-bin/api.cgi` over HTTPS and logs out when done. Cameras may lock an
account or address after a few failed logins, so netbrida stops at the first refusal.

IP phones and analog telephone adapters (`phone`) are read through SIP: an OPTIONS request over UDP to port
5060, which needs no account and no login, so no password of theirs is needed and phones of any maker
answer. `uptime` shows the model and firmware the phone gives in its User-Agent or Server, and
`sip-options` the whole answer: the status, how long it took, the address it was asked from and the
User-Agent or Server, Allow, Supported, Accept and Contact headers; `--port` asks another port, such as
5062 of the second line of a Grandstream HT812. A phone whose provisioning gave it another port, as some
PBXs give each Fanvil its own, sets it in `sip.port`, and every function asks it there. A Yealink SIP-T42U with
firmware 108.87.0.20 answers only a request addressed to the user of one of its accounts, usually its extension:
`sip.user` gives it. A request without answer is sent again half a second later, then one and two seconds after
that, and netbrida gives up after four seconds. Any final answer, a refusal too, means its SIP stack runs;
whether it is registered only its SIP server knows. A phone that accepts SIP only from its server answers only a
netbrida running there. The families `yealink`, `grandstream` and `panasonic` name the maker, and `sip` any
other; without `family`, netbrida takes it from the maker the answer names.

The web of Yealink phones and Grandstream adapters is managed with the user and the `password` or
`password_file` of the phone's own entry, never the global password, and with a single login attempt, as
Yealink locks its web after a few refused logins. Yealink T2xG phones have a servlet web, over HTTP up to
firmware 69.84 and over HTTPS only from 69.86 on, which netbrida recognizes from its login form, and T4xU
and later phones a JSON API over HTTPS; both certificates are usually self-signed (`tls.skip_verify`), and
both webs encrypt the password as their login page does. Grandstream HT81x adapters are managed over HTTP, or
over HTTPS when they refuse it or their address names that port; from firmware 1.0.39 on, their login
also takes the user and the password in base64, and each change the session's token. Panasonic phones and other
makers have no web functions.

- `check` logs in and out. `status` shows the model, firmware, MAC address, uptime, IPv4 address, whether a call
  is in progress, and each SIP account of a Yealink or each port of an adapter with its user and registration
  state; on a Yealink also the mask, gateway and DNS servers in use and the server of each account. From
  firmware 1.0.39 on, the status page of a Grandstream follows the adapter's language: netbrida reads its
  values, which do not, and shows the port states as the page writes them. A hook state other than On Hook, or
  Conectado in Spanish, counts as a call.
- `dns` shows whether the phone takes its address from DHCP and which DNS servers it uses. With
  `--servers 192.0.2.53,192.0.2.54` it sets them, replacing those of DHCP when the phone takes its address by DHCP, and
  reads the setting back; `--servers dhcp` goes back to those of DHCP. Yealink takes two servers, a Grandstream
  adapter four with DHCP and two with a static address. A Yealink T4xU whose web is version 86 or later applies
  the change at once; an older one, T2xG and Grandstream apply it at their next start, which the output says. On
  Grandstream the function posts the DNS fields alone and fails if any other setting changed.
- `firmware --image FILE` installs a firmware file of this host (a `.rom` of the model for Yealink, a
  `.bin` for Grandstream) as the upgrade page does: in chunks when a T4xU asks for them. It waits for the
  phone to restart and fails if it comes back with the same version.
- `backup` saves the encrypted `config.bin` of a Yealink or the text configuration of a Grandstream, SIP
  passwords included, in the backups directory with owner-only permissions; `restore` loads it, and the
  phone restarts to apply it. `restore` refuses a web page and, on a Grandstream, a file without its P values,
  such as the `.cfg` of a switch.
- `reboot`, `firmware`, `restore` and a `dns` change refuse a phone in a call, and an adapter whose status
  page lists no port to tell; the first three wait until the web port answers again.

They were tested on Yealink SIP-T42U (firmware 108.86.0.70, 108.86.0.90 and 108.87.0.20) and SIP-T27G
(69.84.0.15 and 69.86.0.165) phones and on a Grandstream HT812 adapter (1.0.3.7 and 1.0.39.4); `firmware` took
two T27G from 69.84.0.15 to 69.86.0.165, two T42U to 108.87.0.20 through 108.86.0.118, which Yealink asks for
on the way from V86 by the web, and the HT812 from 1.0.3.7 to 1.0.39.4. Grandstream's notes say an HT812 with
1.0.39.4 or older does not take 1.0.41.2 or later from its web page, only by provisioning over the network. A
T27G with 69.84 closes the connection without an answer once it has the whole image, which netbrida takes as
sent: the wait for its restart and the version it comes back with tell whether it installed it. The HT812
answers its CGI pages with two status lines, the web server's and the page's, and from firmware 1.0.39 on with
an error of the page's shell between them; netbrida skips all before the page's.

The network functions, `netbrida net FUNCTION`, need no device: `sadp` finds Hikvision devices by
multicast, `snmp-sweep` and `snmp-walk` read SNMP agents, by their address, with the community of `global.snmp`, and
`snmprec`, `sanitize`, `snmp-gap` and `snmp-gap-defs` turn walks into snmprec files and compare them,
reading and writing only in the backups directory.

`--devices`, `--tag` and `--type` select the devices of `fleet`, `check`, `clock`, `time-sync`, `backup`
and `inventory`, and `--devices` and `--tag` the switches of `locate`, `resolve`, `arp-audit` and `loop-audit`: a
device must carry every tag given. Through MCP they take only the devices the client
may read.

`fleet` shows reachability, family and uptime on one line per device. `--parallel` sets how many devices
it asks at once (8 by default, at most 32). It asks the controller about UniFi devices. Phones report
their model and firmware by SIP OPTIONS on `sip.port` (default 5060). A phone that does not answer SIP
is down even if its web port is open. For other devices, `fleet` tries SNMP first, then the TCP port in
the address or, if none is given, 443 then 80. It skips the console because some switches count a bare
telnet connection as a failed login. Only SNMP supplies switch port states and UPS alarms (PowerNet-MIB
and UPS-MIB).

On a switch, `fleet` counts Ethernet links up. `ports_down` counts enabled ports with a description
whose links are down. It also includes enabled ports known to be down when the request for their
descriptions failed. The detail gives that count separately.

If a whole SNMP column for the interface type, administrative state or link state is empty or fails
to load, the detail reports `ports not read`. If only individual states are missing, invalid or
unknown, it reports `incomplete port states` with the number of affected Ethernet ports. Those ports
do not contribute to `ports_down`. Other ports still count.

In `netbrida net fleet --json --strict`, an incomplete reading sets `unread` to `true` on the device.
The top-level `unread` counts affected devices, so two incomplete ports on one switch count once.
Unread UPS alarms and unknown UniFi states also count. The command prints the report and exits
with status 3 for these findings. Without `--strict` the same report exits with status 0.

`check` runs the `check` of every configured device through the web and through the console, and asks its SNMP
agent for `sysName` with the configured community; it prints one line per device and then the failures, such as
a refused password or a closed console port. A web without a login check is only probed by TCP, and a console
without one is left alone; a device with no login to check that answers neither by web nor by SNMP, nor by SIP
when it is a phone, is a failure too. Each device takes one or two logins: `--parallel` is 4 by default, at most
16. `fleet` and `check` take `--json`, which prints one JSON object instead of the table, and `--strict`, which
ends with status 3 when the summary finds a problem (a device that does not answer, or not everything it is
asked, a port down, a UPS alarm, a failed login), for monitoring.

`clock` reads each device's clock and sorts the results by the size of the drift from this host.
`--max-drift` takes a duration such as `2m` or a number of seconds. With the default of `5s`, a clock
exactly five seconds ahead or behind is within the limit. The RULE column compares the time zone and
summer time settings with those of Central Europe. It shows `ok` for a match, `wrong` for a difference,
`unread` for a failed reading and `-` when the family does not read the rule.

`time-sync` requires `write` access and runs `time` when the drift exceeds the limit or the rule is
`wrong`. Switches take the time from this host over SNTP and save the configuration. Dahua and Reolink
cameras use NTP and set the clock immediately. A camera within the drift limit with a matching rule
is skipped even if its NTP server is wrong. Use `time` on that camera to set and verify the server.
A `tplink-legacy` switch requests the time every hour, the shortest interval it accepts, because
a TL-SG5428 lost seven seconds an hour between requests.
Switches can take a few minutes to synchronize. Check them again with `clock`.

If a clock or rule reading fails or `time` fails, `time-sync` exits with status 1 after processing the
other devices. With `unread` and excessive drift, it still attempts the correction and returns status 1
even if the correction succeeds. Each failed device counts once. If a device needs correction
and its family lacks `time`, the output lists it for manual adjustment.

`backup` requires `backup` access, saves the requested backups and lists failures and families without
a backup function. If a backup fails, it exits with status 1 after processing the other devices.
For both commands, a family without the function does not count as a failure.

`inventory` lists model, serial and firmware by SNMP (the TP-Link system information,
PowerNet-MIB, ENTITY-MIB, else `sysDescr`) and, with backup access, the date of the latest backup; it takes
`--json`. A device whose agent does not answer, such as a camera or an airOS radio without SNMP, gets the model,
serial and firmware of its `uptime`, which logs in to it, a few devices at a time; one whose agent publishes no
serial, such as a D-Link DGS-1210 switch, gets the serial of its `uptime` (on the DGS-1210, from the device
information of its web).

`locate` answers where a MAC address is and which switches are neighbors, by SNMP.
It reads the forwarding table of each configured switch (Q-BRIDGE-MIB with the VLAN, else
BRIDGE-MIB) and its LLDP-MIB neighbors. With `--mac` (a whole address or part of it, with any
separators) it prints MAC, switch, port and VLAN: first the ports without an LLDP neighbor, where the
device hangs, noting ports that hold several addresses (an unmanaged switch or access point behind), and
then the ports with a neighbor, marked as uplinks. A neighbor whose LLDP chassis ID is the address
asked for, such as a camera or phone that speaks LLDP, is not taken as an uplink. Each line adds the
maker of the address, from the IEEE OUI list of the system (`/usr/share/hwdata/oui.txt`,
`/usr/share/ieee-data/oui.txt` or `nmap-mac-prefixes`), and the state, speed and description of the
port. `--ip` finds the MAC address of an IP address in the ARP table of this host, else in those of the
switches, and goes on as `--mac`. It always ends with the neighbors of each switch and the switches that
did not answer. The switch's SNMP agent must be enabled.

Some switches, such as several TP-Link models, share out the rows of their forwarding table among those who
walk it at once, without an error. The functions that read it (`locate`, `arp-learn`, `arp-audit`,
`loop-audit` and `contain`) take turns on each switch, also between processes, with a lock file per switch
in `locks` inside the `state` directory; one that cannot write there reads without waiting. Another program
that walks the same table at that moment, such as a monitoring poller, can still take rows from it.

All connections use the same name resolution policy: a configured device name first, then current local
DHCP assignments, then DNS. This applies to configured device addresses, `locate --ip`, `wake --ip`,
`resolve --ip`, `snmp-walk --host` and individual hosts in `snmp-sweep --networks`. A device command or
`--devices` selector also accepts an IP or hostname matching exactly one configured device; its family,
credentials and MCP access remain those of that device. HTTP, SSH, SNMP, FTP and Telnet use this resolver.
TLS certificates and SSH host keys are still checked against the original configured address.

Operational commands refuse multiple IP/MAC candidates, including DNS names with several addresses;
use an explicit address or configured device name to disambiguate. DHCP names ignore case and a trailing
dot. The current declaration may be active or expired, which supports offline Wake-on-LAN; an expired one
only counts when the name has no active lease. Superseded or free leases and saved history are never
automatic destinations. An unreadable selected DHCP database fails the operation. One invocation keeps a
DHCP snapshot and reuses each resolved destination.

Configure up to eight DNS servers, as literal IPv4/IPv6 addresses with an optional port:

```yaml
global:
  dns:
    servers: [192.0.2.53, '2001:db8::53', '192.0.2.54:5353']
    timeout: 2s
    disabled: false
```

All configured servers are queried concurrently, each with its own `timeout` (default 2s, allowed
10ms–30s). Answers are combined; identical answers retain every responding server in the detailed
results. An unavailable server does not discard the others' answers. Operational commands reject the
name if the combined answers contain different addresses. With no servers, the system resolver is
used and identified as `system`, since it does not expose the responding endpoint. Explicit servers
replace system DNS servers; the standard resolver still honors the local hosts file and search domains.
Answers obtained locally without contacting DNS have `source: local` and an empty `server`.
`disabled: true` disables forward and reverse DNS, leaving configured IPs and DHCP available.
`--local-only` skips SNMP but permits DNS. Reverse lookups inspect at most 64 IPs, four concurrently,
within a 10s budget; a note reports incomplete results. PTR records are descriptive labels and never
grant access or replace the identity used to authenticate a device. Choose trusted DNS servers and
restrict who can change the DHCP database and configuration.

```sh
netbrida net locate --ip office-pc
netbrida net wake --ip office-pc --broadcast 192.0.2.255 --dry-run
netbrida net snmp-walk --host printer.example.test --oids .1.3.6.1.2.1.1 --print
netbrida net snmp-sweep --networks printer.example.test
netbrida switch-dhcp-name interfaces
```

`resolve` looks up IP addresses, MAC addresses and DHCP hostnames. Choose exactly one selector:

| Selector | Matches |
| --- | --- |
| `--ip ADDRESS` | An IPv4/IPv6 address or configured/DHCP/DNS name; shows all matching addresses |
| `--mac ADDRESS` | A MAC address or fragment, with any separators; returns its IP addresses and known DHCP names |
| `--name NAME` | An exact DHCP hostname, case-insensitive, plus all DNS answers; returns IP and MAC addresses |
| `--regex PATTERN` | A regular expression matching an IP, MAC, DHCP hostname or DNS PTR name |

Name searches combine DHCP leases and their saved history with all configured DNS servers, even when
DHCP already has the name. Both `--name NAME` and `--ip NAME` show conflicting DNS addresses for diagnosis.
Reverse DNS names appear separately in `DNS PTR` and in the JSON `dns` map, keyed by IP; they are not
persisted as DHCP names. The text output also lists each DNS lookup with its server, query, record type,
answers and any error. JSON includes the same details in `dns_responses`, in configuration order for
each query; the existing `dns` map contains the combined PTR names. Empty answers and timeouts remain
visible per server. Name searches preserve multiple addresses and historical names. Regex uses Go's
regular expression syntax: `(?i)` ignores case and `^`/`$` anchor a match. IPs use their canonical form
and MACs use lowercase colon-separated form, such as `00:00:5e:00:53:01`. Empty hostname fields do not
match a regex. Quote patterns in the shell; invalid or empty patterns fail before reading sources.

The command combines Linux IPv4/IPv6 neighbors and local interface
addresses (Netlink), the IPv4 ARP cache, switch neighbor tables by SNMP (IP-MIB), local DHCP leases and
saved observations. Each match includes its source, interface, status, hostname and available dates.
Routes show the selected interface, source IP and gateway separately: a gateway's MAC is never assigned
to a remote destination. The SNMP interface is an `ifIndex`, not the PC's access port; use `locate` for that.
`--local-only` skips SNMP and cannot be combined with `--devices` or `--tag`. DNS queries still run
unless `global.dns.disabled` is true. `--json` returns `matches`, `routes`,
`dhcp`, `dns`, `dns_responses` and `notes`, including unavailable sources. Conflicting associations remain visible.

DHCP defaults to `auto`, inspecting standard ISC DHCP and dnsmasq lease paths. Select the format and
database with `--dhcp-type isc-dhcpd|dnsmasq --dhcp-db /absolute/path`, or persist them in
`global.dhcp.type` and `global.dhcp.db`. `--dhcp-type none` excludes DHCP, including its saved history.
Repeating the configured type keeps its database path. Changing the type clears that path for the
query unless you also supply `--dhcp-db`. Use local text lease files. Remote servers, SQL and binary
databases are unsupported. Netbrida never modifies leases or restarts DHCP.
ISC journal order determines the current declaration. Superseded, free
and expired leases remain searchable. dnsmasq IPv6 DUIDs are not guessed to be MAC addresses.

```sh
netbrida net resolve --ip 192.0.2.80 --local-only
netbrida net resolve --mac 00:53:01 --dhcp-type isc-dhcpd --dhcp-db /var/lib/dhcp/dhcpd.leases
netbrida net resolve --mac 00:53:01 --dhcp-type dnsmasq --dhcp-db /var/lib/misc/dnsmasq.leases --json
netbrida net resolve --name office-pc --local-only
netbrida net resolve --mac 00:00:5e:00:53:01 --local-only --json
netbrida net resolve --regex '(?i)^office-(pc|laptop)[0-9]+$' --local-only
netbrida net resolve --regex '^192\.0\.2\.(5[0-9]|60)$' --local-only --json
netbrida net resolve --regex '^00:00:5e:00:53:' --local-only
```

The MCP tool `network_resolve` accepts the same selectors as string arguments: `ip`, `mac`, `name`
or `regex`. For example, `{"name":"office-pc","local_only":true,"json":true}`.

Local associations are remembered in `global.state/resolve.json` (default `/var/lib/netbrida/state`),
atomically, mode 0600, capped at 16,384 associations and 16 MiB. Lookups also read the LAN audit history
without changing its baseline.

To see a DHCP rename, look up the MAC before and after the change. If `office-pc` becomes `office-pc2`
on the same IP and the old name disappears from the lease file, the MAC query above shows both names.
The saved `office-pc` match has `"historical": true` and `"status": "history"`. Case changes and a
trailing dot do not create new names. `wake` never uses saved names.

If a lease file contains an invalid dnsmasq IP or an unterminated ISC lease field, `resolve` reports
the error in `notes` and omits that file from `dhcp`. Other sources and saved matches remain available.
Historical results retain their original dates. Repeated searches do not refresh their last-seen time.
`latest` marks the newest known observation or transaction per IP, or per MAC in a MAC search,
preserving ties. Name and regex searches also group `latest` by IP.
`last_seen` is a cache observation time or ISC `cltt`
(falling back to `starts`); `observed_at` records when netbrida read the source. dnsmasq lacks a last
transaction time, so that date remains absent. Expiry is not a last-seen time. A lease, cached neighbor
or route does not prove a host is online; no probes are sent. History cannot recover associations
already missing from every source before netbrida observed them. Route lookups are capped at 32 IPs.

`wake` sends one standard [Wake-on-LAN magic packet](https://manpages.debian.org/unstable/wakeonlan/wakeonlan.1.en.html),
independently of `resolve`. Supply either a full unicast MAC or `--ip ADDRESS_OR_NAME`. A DHCP name supplies
its recorded MAC, including an expired current assignment, so a sleeping PC needs no cached ARP entry.
Literal IPs and DNS-only names use local ARP and switch neighbor tables; absent or conflicting mappings
stop the command. Saved history is not used to choose a wake target.
Use `--local-only`, `--devices`, `--tag` and `--parallel` to control IP lookup. MAC fragments are refused.

```sh
netbrida net wake --mac 00:00:5e:00:53:01 --broadcast 192.0.2.255 --dry-run
netbrida net wake --mac 00:00:5e:00:53:01 --broadcast 192.0.2.255
netbrida net wake --ip 192.0.2.80 --local-only
```

The default UDP port is 9; `--port` changes it. With an IP, the default broadcast is computed from the
most specific matching local interface prefix, never an assumed /24. A nonlocal IP needs `--broadcast`.
With a MAC alone the default is 255.255.255.255, routed by the operating system; choose the appropriate
broadcast explicitly on hosts connected to several LANs. `--dry-run` resolves and previews without
sending a wake packet. `--json` reports the MAC, destination, packet size and whether it was sent.
Sending requires write access; simulation requires read access. MCP network permissions come from
`global.mcp.access`. The target must already support and enable Wake-on-LAN in its hardware/OS settings;
netbrida does not change those settings, and a successful send does not confirm that the PC booted.

`arp-audit` watches the ARP table of this host as arpwatch does, read only. Each run reads the complete
entries of `/proc/net/arp` on the interfaces given with `--interface` (by default every one that is up
with a MAC address and an IPv4 address) and, by SNMP, the forwarding table, LLDP neighbors and ARP table
(IP-MIB) of the switches you may read, which tell the switch port each MAC address hangs from. It compares
them with what earlier runs saw, kept in `lan.json` in the `state` directory, owner-only; a file it does
not recognize stops it rather than being replaced. The first run only records a baseline. Then it reports:

- alerts: an address of this host given another MAC address (`gateway-claimed`, the mark of ARP spoofing
  aimed at the router), an address whose MAC address changed while the old one held it within `--recent`
  (`changed`, one hour by default), and one that went back to a MAC address it had (`flip-flop`), in the
  ARP table of this host or in that of a switch;
- warnings: a MAC address holding several addresses (`multi-ip`), a MAC address on an IPv4 address it never
  had while it had another one within `--recent` that it no longer holds (`readdressed`: a host whose address
  was changed by hand, or that took one without asking DHCP), an address the ARP table of a switch gives
  another MAC address than this host's (`conflict`, which may also be a stale entry of the switch), and an
  address of `global.lan.dhcp_ranges` used without a lease (`no-lease`, below);
- info: new stations, marking random MAC addresses, addresses DHCP gave to another device (the old MAC
  address unseen for longer than `--recent`) and MAC addresses that moved to another switch port.

Alerts stay reported for `--recent`, so monitoring that runs it every few minutes with `--strict` sees
each one; `--warnings` makes warnings fail too. `--stations` lists every address with its maker, switch
port and first sighting, and `--json` prints one object. Addresses that share or swap MAC addresses on
purpose go in `global.lan.expected`: a VRRP address and its routers, a hypervisor with several addresses,
a radio that answers ARP for the hosts behind it. Each finding about a change names the switch ports
involved: where the MAC address hangs now, from the forwarding tables, and in its detail where the MAC
address it replaced was last seen; a change in the ARP table of a switch tells both in its detail.
`global.lan.change_exempt` lists, by MAC address or IPv4 or IPv6 address or prefix, the hosts whose changes
are not reported at all (`changed`, `reassigned`, `flip-flop`, `conflict`, `readdressed` and `multi-ip`), such
as a test bench or a pool of virtual machines; an address of this host claimed by another MAC address is
still an alert. From this host it sees ARP spoofing that poisons this
host, which a man in the middle between the LAN and its router needs, but not poisoning between two other
hosts, whose frames never reach it. The ARP tables of the switches that route, kept in `lan.json` apart for
each switch for 30 days, show the poisoning aimed at them, such as a man in the middle that takes the
address of a host in the table of its router, and the changes on networks this host is not on, where a
first sighting is no finding. Without switches, or without a community, it reads only this host's table.

The forwarding tables of the switches also tell the devices this host never talks to. Each MAC address hangs
from the access port that holds the fewest, one without an LLDP neighbor and not in `global.lan.uplinks`, and
`arp-audit` keeps those it saw in `lan.json` for 30 days. The devices for which a listed port holds the fewest,
such as this host and its guests, are not told; of two ports that hold as many, the one that is not listed is
the access port. When only an uplink locates a station, the station has no current access port. The audit
keeps the last access port it knew and reports a move only when it learns a different one.
If you add that port to `uplinks`, the audits forget the saved location but keep the station and its
dates. Learning its first access port after that does not count as a move.
The first run that reads the switches, all of them, records a baseline, since one without a
switch would take the devices behind it for new; later, a MAC address first learned is a warning, `new-device`,
with its port, its maker or that it is random or locally administered, and its address when the ARP table of
this host has it, reported for `--recent`. An access port with more MAC addresses than
`global.lan.max_port_macs` (4 by default) is a warning, `crowded-port`: a small switch, a hub or a host with
virtual machines where one host was expected. A port with at least 256 MAC addresses and more than
`max_port_macs` raises a `mac-flood` alert. A flood of made-up MAC addresses can fill the forwarding
table of a switch, causing it to send traffic for unknown destinations to every port.
`global.lan.shared_ports` lists ports that serve several hosts on purpose, such as an access point.
Those ports can still raise `mac-flood`, but the audit skips `new-device` and `crowded-port` on them.
The audit discards the MAC addresses of a flooded port.
If a switch fails to answer, its devices can appear on the link to it. The audit skips port counts
for that run.

`arp-learn` builds an inventory of the stations, as arpwatch learns its own, and once it exists a MAC
address `arp-audit` or `arp-watch` sees that the inventory does not hold is a warning, `new-station`, with
its address, maker, interface and the switch port it hangs from, reported for `--recent`; the audits add it
to the inventory, so each station is new once. It takes the place of `new-device`, which it covers: it hears
the stations of the ARP table of this host and of the captures too, and a client of a port of
`global.lan.shared_ports`, such as a visitor of an access point, is new as well. Before the first
`arp-learn` no station is new and nothing is kept, so turning it on does not flood the channels: it learns as
known the stations of the ARP table of this host, the MAC addresses the switches learned on access ports
but flooded ones, and those the audits kept in `lan.json` from the last 30 days, and the audits then keep
learning what they see for `--duration` (24h by default, `0s` to 720h), so that a device that is on for only
part of the day is not new the first morning; `arp-audit` notes while they learn. `--macs` learns only the
MAC addresses it lists, such as a new station you accept, without a learning time, `--list` shows the
inventory with when each station was first and last seen, and `--forget` drops it, which turns `new-station`
off. The inventory keeps a station unseen for a year, and 16384 at most. Learning and forgetting need
`write` access, since they decide what is reported; listing needs `read`. `global.lan.known` lists hosts that
are never new, by MAC address or IPv4 or IPv6 address or prefix, such as a guest network; the hosts of
`global.lan.hosts`, the MAC addresses of `global.lan.expected` and this host are never new either.
[`netbrida monitor`](#monitor) follows `new-station` as the other findings of `arp-audit`; as a warning, it
notifies it with `global.monitor.severity: warning`.

```sh
netbrida net arp-learn --duration 24h            # learn the LAN as it is, and for a day what joins
netbrida net arp-learn --macs 00:00:5e:00:53:66  # accept a new station
netbrida net arp-learn --list
```

`global.lan.dhcp_ranges` lists the IPv4 ranges leased by the local DHCP server. Use `first-last`,
a single address or a prefix. Each audit reads the lease files selected by `global.dhcp`. It reports
`no-lease` when a MAC uses an address in those ranges and the files contain no lease for that pair.
For example, a manually assigned address could later be leased to another host. The warning indicates
whether another MAC holds the lease now. Expired leases count because ARP entries can outlast them.
Use `global.lan.dhcp_exempt` to allow exceptions by MAC, IPv4 address or prefix.

If the database is missing or a read or parse error occurs, `arp-audit` and `arp-watch` skip the
ranges, explain why in `notes` and list `no-lease` in `unchecked`. [`netbrida monitor`](#monitor)
keeps existing `no-lease` warnings open during those checks. Setting `global.dhcp.type: none`
deliberately skips the ranges with a note and leaves `no-lease` out of `unchecked`. To receive
notifications for `readdressed` and `no-lease`, set `global.monitor.severity: warning`.

```yaml
global:
  dhcp:
    type: isc-dhcpd
    db: /var/lib/dhcp/dhcpd.leases
  lan:
    change_exempt: ['00:00:5e:00:53:40', 192.0.2.240/28]
    dhcp_ranges: [192.0.2.100-192.0.2.199]
    dhcp_exempt: ['00:00:5e:00:53:41']
```

`global.lan.hosts` lists stations with the address and MAC address they must have, such as a printer, a camera
or a server, and every run checks them as alerts: another MAC address holding the address of one (`host-mac`),
unless `global.lan.expected` allows it; its MAC address holding another address and not its own (`host-ip`);
one unseen for longer than `offline_after` (`host-offline`, 10 minutes by default, 1m to 24h); and, for one
that names the access port it hangs from with `switch` and `port`, its MAC address learned on another port
(`host-port`): a device that takes the MAC address of another hangs elsewhere, and the switch learns it where
it last sent from. Without `switch` and `port` the audit only shows the port. It skips this check if a
switch fails to answer, if the expected switch gives no usable forwarding table or if the MAC address
can only be located on a configured uplink. `watch` limits the checks to any of `ip`, `mac`, `offline`
and `port`. To check who holds each address now, `arp-audit` sends one byte to UDP port 9 (discard)
of each local host and each local address where an ARP table lists its MAC address. The kernel asks
by ARP and the audit waits up to 12 seconds for answers in `ip neigh` without special privileges.
For a host on another network, the audit uses the ARP and forwarding tables of the switches.
It reports the host offline only if every switch answered.
[`netbrida monitor`](#monitor) follows these alerts as the others, so it notifies a host that
changes address or MAC address or goes offline, and when it is back.

`arp-watch` listens to the ARP frames and the IPv6 neighbor discovery that reach this host for
`--duration` (one minute by default, 5s to 30m), on the interfaces of `--interface` (the same default, at
most 16). It opens packet sockets per interface that only receive, which needs root or `CAP_NET_RAW`, and
leaves out the frames this host sends; a filter in the kernel keeps only neighbor discovery and redirects
of the IP traffic. Neighbor solicitations and advertisements claim IPv6 addresses as ARP claims IPv4 ones,
router advertisements and solicitations claim their source, and duplicate address detection probes. It
sees what happens between two runs of `arp-audit`, such as gratuitous ARP or an unsolicited neighbor
advertisement, and reports:

- alerts: another MAC address claiming an address of this host (`gateway-claimed`, saying whether by
  request, reply or gratuitous ARP or by which neighbor discovery message), a second MAC address claiming
  an IPv4 or IPv6 address within a minute (`conflict`) or the first one coming back (`flip-flop`, what ARP
  or neighbor spoofing in progress looks like), a frame of this host coming back on the interface that
  sent it (`own-frames`: a loop, or someone using its MAC address), an interface taking `--storm` ARP
  frames in one second (50 by default; those the kernel dropped because the capture fell behind count in
  the second it tells them), a MAC address asking for more than `--scan` addresses within a minute or
  within `--recent` (`arp-scan`, 100 by default) and an ICMP or ICMPv6 redirect toward a router that
  `global.lan.gateways` (IPv4) or `ipv6_routers` (IPv6) does not list (`redirect`): a redirect moves the
  traffic of this host for a destination to another router, as a man in the middle wants;
- warnings: a MAC address claiming several IPv4 addresses (`multi-ip`; an IPv6 host holds several by
  design) or another one than it had within `--recent` (`readdressed`), an address of
  `global.lan.dhcp_ranges` used without a lease (`no-lease`), a device probing for an address of this host
  (`probe`, about to take it), a redirect while the
  list of its family is not set, and more than 4096 address and MAC address pairs, or more ARP requests
  within a minute than the count of scans holds, after which new ones are not followed (`flood`);
- info: frames whose Ethernet source is not the MAC address they claim for (`mismatch`, as a radio with
  ARP NAT sends), frames of another interface of this host on the same LAN (`shared-lan`), and redirects
  toward a router the list allows or that tell that a destination is on the link.

Each finding appears once, with how many times it happened. At the end what it saw joins the state of
`arp-audit`, IPv6 addresses too, against the earlier runs of both: its alerts and warnings stay as events,
with the switch port earlier runs of `arp-audit` saw each MAC address on, so `arp-audit --strict` reports them
for `--recent`, with the port the switches tell then when the capture knew none. Monitoring can run
`arp-watch` without `--strict` to
feed the state and leave the alerting to `arp-audit`.
Addresses that two routers share by VRRP, IPv4 or IPv6, go in `global.lan.expected` with the MAC addresses
of both:

```yaml
global:
  lan:
    expected:
      - description: VRRP addresses of the two routers
        macs: ['00:00:5e:00:01:01', '00:00:5e:00:02:01', '00:00:5e:00:53:21', '00:00:5e:00:53:22']
        ips: [192.0.2.1, '2001:db8::1', 'fe80::1']
```

A host asks by ARP for the few addresses it talks to; one that asks for many within a minute sweeps the
LAN for hosts, as arp-scan, nmap or netdiscover do before an attack, by requests or by probes without a
sender address. `arp-scan` counts the distinct addresses each MAC address asks for within any minute of the
capture, and adds them up in the state across runs for `--recent`, so a slower scan that asks for more than
`--scan` within that time is an alert too, saying it is slow; the state keeps of each MAC address no more
than one address past `--scan`, with when it last asked for it. Only what the captures hear adds up, not
what happens between runs. Hosts that scan on purpose, such as monitoring, or a router that asks for many
hosts, go in `global.lan.scanners`, by MAC address or IPv4 address or prefix:

```yaml
global:
  lan:
    scanners: [192.0.2.5]
```

While it listens `arp-watch` also hears the DHCP messages that go by and the router advertisements, which
`rogue-audit` only hears for a few seconds: a packet socket per interface whose filter keeps only UDP to the
DHCP ports. The offers and acknowledgements a server broadcasts and every router advertisement are checked
with the lists of `rogue-audit`, below, and their alerts and warnings (`rogue-dhcp`, `rogue-dns`,
`rogue-gateway`, `rogue-prefix`, `rogue-router`, noting that `arp-watch` heard them) join the state, where
`rogue-audit` reports them for its `--recent` and `arp-audit` leaves them out, so monitoring notifies each
once; with no list set nothing is checked. Servers answer most clients by unicast, which never reaches this
host, so only the broadcast answers are heard. The discovers and requests of the clients count too: more than
`--starvation` distinct client MAC addresses asking for an address on an interface within a minute (100 by
default) is an alert, `dhcp-starvation`, what a tool that takes every address of the pool of a server, each
from a made-up MAC address, looks like; many hosts starting at once after a power cut may look like it too.

`loop-audit` looks for network loops by SNMP, read only: it never turns on the spanning tree or the loop
detection of a switch, which changes the topology and is left to you. It reads every switch you may read
twice, `--interval` apart (10s by default, 1s to 5m), and reports:

- alerts: a port taking `--storm` broadcasts a second or more (500 by default), or `--multicast` multicasts
  a second or more (`multicast-storm`, 200 by default: mDNS, SSDP and IGMP floods hurt at fewer frames, since
  every host takes them; the counters do not tell the group); a port without an LLDP
  neighbor that sends back nearly as many broadcasts as it receives, at least `--reflection` a second (10
  by default), which is what a loop behind an access port looks like; a MAC address that keeps moving
  between ports (`mac-flap`); a MAC address of this host learned on a port that is not the way toward it
  (`own-mac`); a change of the spanning tree during the interval; a broken STP port; a root of the
  spanning tree other than `global.lan.stp_root` (`stp-root`); and an LLDP neighbor that advertises the
  bridge or router capability turned on, on a port that `global.lan.uplinks` and `shared_ports` do not list
  (`lldp-bridge`), but the switches it reads and the phones; it names the configured switches that were
  not read, since it may be one of them;
- warnings: STP off on the ports that are up (a port whose link is down reads disabled anyway, and a
  member of a link aggregation on which STP runs is covered by it, as `ifStackTable` or the LAG column of
  TP-Link tells; a TP-Link SG3428 reads STP off on its members), a change of the spanning tree within
  `--recent`, a bridge of this host with STP off and two ports or more, and a `mac-flap` of devices that
  change access point. When a MAC address moved, its switch is read twice more, `--interval` apart and at most
  10s: in a loop the address keeps moving, and after a change of access point it stays. Random or locally
  administered addresses, as those of phones, are a warning without those readings when no other moved, since a
  loop moves the others too. Those of QEMU virtual machines (`52:54:00`) and of the hosts of `global.lan` are an
  alert on the first move, and so is an address that a later reading could not find;
- info: the ports STP blocks, where a loop would be.

A port with an LLDP neighbor counts as a link between switches: no reflection is looked for there, and it may
be the way toward this host. So a switch or a router plugged into an access port, or a device that speaks LLDP
to look like one, is an alert of its own, `lldp-bridge`, with the chassis ID, name, port and capabilities it
advertises (`lldpRemSysCapEnabled`). The switches loop-audit reads are no finding, known by the chassis ID
(`lldpLocChassisId`) or bridge address each gives, and neither is a neighbor that advertises the telephone
capability too, as an IP phone does for the computer plugged into it. Another switch or an access point on
purpose goes in `shared_ports`. A switch whose LLDP neighbors could not be read counts as one that did not
answer: neither reflections nor the ports of this host are looked for on it.

The way toward this host is a port with an LLDP neighbor, a port of `global.lan.uplinks`, or else the port
where the first run found its MAC address, which the state keeps. A first run that finds it on several
ports, as a loop would, keeps none: each of them is then an alert until `global.lan.uplinks` names the
right one. `--ports` lists every bridge port with its state, STP and broadcasts and multicasts a
second in and out. A switch that gives no forwarding table by SNMP, such as the TP-Link TL-SG5428, gets
no MAC flapping check, which the notes tell. Nor does one whose table never names a port-channel that is
up, such as the TP-Link SG3428: it puts the addresses learned there on access ports, so `arp-audit` and
`locate` leave its table out too, with a note. The rates are a sample of a few seconds: a loop that comes and
goes may fall between two runs. The loop detection MIBs of each maker are not read.

Each switch on which STP runs tells the root bridge of its spanning tree, which a note shows with its
priority and the switches that report it. `global.lan.stp_root` names the one that must be root, a switch of
the configuration or the MAC address of its bridge; any other root is an alert, `stp-root`, one per root
whichever switches report it. A host that sends bridge IDs better than the root's, such as yersinia does
with priority 0, becomes root and draws the traffic between the switches through itself; so does a switch
plugged in with a lower priority, which cuts links when the tree changes. A switch of `stp_root` that does
not answer leaves the root unchecked, with a note.

With MSTP each instance has a root of its own, which IEEE8021-MSTP-MIB gives (`ieee8021MstpDesignatedRoot`):
where a switch gives it, a note shows the root of each instance and the switches that report it, and one
other than the root `stp_instance_roots` names for the instance, or else `stp_root`, is an `stp-root` alert
too, as when the instances split the load between two switches. A switch on which STP runs that does not
give that MIB, as one with a spanning tree per VLAN (PVST) or a maker's own MSTP MIB, is noted: only its
common root is read.

```yaml
global:
  lan:
    stp_root: core-switch
    stp_instance_roots: {2: core-switch-b}
```

`rogue-audit` looks for DHCP and DNS servers, IPv6 routers and DHCPv6 servers that `global.lan.dhcp_servers`,
`dns_servers`, `ipv6_routers` and `dhcpv6_servers` do not list. On each interface it audits it broadcasts a DHCP
discover from the MAC address of the interface, as a client looking for an address does, asking the servers
to broadcast their offers, and from its IPv6 link-local address a router solicitation and a DHCPv6 solicit,
and reads the answers for `--duration` (5s by default, 1s to 30s, which leaves room for a server that pings an
address before offering it, as dnsmasq does for 3s); it never requests the address offered, so
no lease is taken, but the servers log the discover and the solicit. A packet socket sends them and reads the
answers, which needs root or `CAP_NET_RAW` and tells the MAC address each came from: a relay's when the
server is on another network. It reads what this host sends too, and broadcasts the discover once more
through the IP stack, so a DHCP server that runs on this host, whose offers go out of the interface and never
come in, is listed and checked as any other, by the MAC address of the interface, whether it reads the wire, as
the ISC server does, or a UDP socket, as dnsmasq does. A router or a DHCPv6 server of this host is not asked
that way: it is heard only if it advertises on its own while the audit listens. A dnsmasq that serves several
of the interfaces audited pings one address after another, so it needs about 3s more of `--duration` for each.
A DHCP offer is checked by its server identifier, and by the MAC address it
came from when its server is on the network: one allowed by address whose offer comes from another MAC
address than the ARP table of this host gives that address is a rogue server that took its identifier or
shares its address, as a home router may. A DHCPv6 answer is checked by the address it came from, the
relay's when relayed. A server on the lists, or one taken over, can still hand hosts another gateway or
resolver, so what the servers announce is checked too: the DNS servers of the offers, of the router
advertisements (RDNSS) and of the DHCPv6 answers against `dns_servers`, the routers of the offers (option 3)
against `gateways`, and the address an offer or a DHCPv6 answer gives and the prefixes a router advertises
against `prefixes`. A DNS query (the name servers of the root) goes to every address of the networks of those
interfaces, about a hundred a second and up to /22 each, to find who answers; an intrusion detector may take
it for a scan.

Its findings are alerts: `rogue-dhcp` for a DHCP server not listed, with what it offers, `rogue-dns` for a
DNS server not listed that answers or that a server announces, `rogue-gateway` for a router not in `gateways`
that an offer announces, `rogue-prefix` for a server the lists allow that gives hosts an address or a prefix
outside `prefixes` (a server not listed already tells what it gives in its own alert), `rogue-router` for a
router not listed that
advertises itself, with the route, prefixes and DNS servers it gives hosts, and `rogue-dhcpv6` for a DHCPv6
server not listed that answers, with the addresses and DNS servers it offers: what mitm6 does to take over
the name server of Windows hosts, which prefer IPv6. A DNS server that only refuses queries, a router that
gives hosts no route, prefix or DNS server and a DHCPv6 server that offers nothing are warnings. Every server
heard is listed, with the gateways the offers announce, with `allowed`, `rogue`, or `unchecked` when its list
is not set, and its MAC address (for a DNS server or a gateway, when the ARP table has it); `netbrida net
locate --mac` then finds its switch port.

`dhcp_servers` takes MAC addresses or IPv4 addresses or prefixes, and a server listed by its MAC address is not
checked against the ARP table, as one that offers from another MAC address than that of its identifier, such
as a router pair sharing a VRRP address, needs; `dns_servers` takes IPv4 and IPv6 addresses or prefixes, so
the IPv6 resolvers the routers announce must be listed there too; `gateways` takes IPv4 addresses or prefixes;
`prefixes` takes IPv4 and IPv6 prefixes, those of the networks and those the routers advertise, so a LAN that
gives IPv6 addresses lists both; `ipv6_routers` and `dhcpv6_servers` take MAC addresses or IPv6 addresses or
prefixes, since routers advertise from link-local addresses, which are often made from the MAC address. A list
that is not set checks nothing; one set but empty allows none, such as `dhcpv6_servers: []` on a LAN without
DHCPv6. An interface without an IPv6 link-local address is asked for DHCP only, with a note. The alerts and
warnings `arp-watch` made of the servers it heard while it listened are reported too for `--recent` (one hour by
default), but those this run already tells, so a server that answers only now and then is not missed.

```yaml
global:
  lan:
    dhcp_servers: [192.0.2.2]
    dns_servers: [192.0.2.2, 192.0.2.3, '2001:db8:1::53']
    gateways: [192.0.2.1]
    prefixes: [192.0.2.0/24, '2001:db8:1::/48']
    ipv6_routers: ['00:00:5e:00:53:01']
    dhcpv6_servers: []
```

`poison-audit` looks for hosts that answer LLMNR, NBT-NS or mDNS queries for names no host holds, as poisoners
such as Responder do: a Windows host that cannot resolve a name by DNS asks the LAN, and the poisoner that
answers draws its connection and the credentials it sends. From the first address of each interface it audits
it asks a random name by LLMNR (224.0.0.252), by mDNS (224.0.0.251, listening on the group as well, where some
poisoners answer) and by NBT-NS, broadcast on its network (not on a /31 or /32), and reads the answers for
`--duration` (2s by default, 1s to 30s). It asks for `wpad` the same ways: a browser or Windows asks for it to
find the web proxy of the LAN, so a poisoner that answers only for it, as Responder can be set to, still draws
the web traffic of the hosts. From the IPv6 link-local address of the interface, when it has one, it asks both
names again by LLMNR (ff02::1:3) and mDNS (ff02::fb), for IPv6 addresses, as hosts that prefer IPv6 do. No host
holds such a name, so every answer is an alert, `name-poison`, with the protocols it came by for each name and
the MAC address of the host, asked by ARP when the ARP table lacks it, or for an IPv6 address read from it when
it was made from the MAC address (EUI-64); a reply that repeats the question and answers with the name of its
own host, as some mDNS responders do to any query, is no answer. A host really named `wpad` answers for it too,
and the hosts take their proxy from it: one that is meant to should be given by DNS or DHCP instead. It needs
no privileges, but a firewall on this host must let the answers in: they come from the host that answers, not
from the multicast or broadcast address asked. mDNS answers sent to the group need port 5353, which an mDNS
responder of this host such as Avahi shares; when it cannot be shared, a note says those answers are not
heard.

`net unifi-audit` reports a disconnected or isolated device or an adoption error as an alert
(`unifi-offline`) and an available firmware update as a warning (`unifi-update`). Each problem follows
the configured device name. If the controller fails, the device is missing or its state is unknown,
`unanswered` records it so the monitor keeps existing problems open. Use `--json` for the report or
`--strict` to exit with status 3 on alerts. Add `--warnings` to include warnings in that decision.

`management-audit` checks, read only, how the configured devices are managed, the devices `--devices`, `--type`
and `--tag` choose, by default every one, `--parallel` at once (8 by default). `--checks` picks among the four
checks, by default all of them:

- `snmp`: it asks the agent of each device for sysObjectID with the factory communities `public` and `private`, a GET
  and nothing else, and reports one it answers as an alert, `factory-community`: anyone on the network can read the
  device with it, and with `private` often change its configuration. The community netbrida reads the device with is
  not asked, with a note when it is one of them. A device counts each community it refuses as a failed SNMP request,
  and may send an `authenticationFailure` trap.
- `services`: telnet (tcp/23) and HTTP (tcp/80) taking connections on a device `global.closed_services` tells
  to keep them closed, but those its `open_services` lists, as a UPS card whose only web is HTTP, are alerts,
  `telnet-open` and `http-open`: their logins cross the network in clear. A port 80 that answers `GET /` only
  with a redirect to `https://` is closed. Telnet is probed only where it must be closed, since TP-Link
  switches count bare telnet connections as failed logins: one left open is probed, and counted, on every run.
- `ssh`: it reads the SSH host key of each device on tcp/22, with the `ssh` algorithms of its configuration,
  and ends the connection within the key exchange, before any login, so the server logs a connection closed
  before authentication. The key is not checked against `known_hosts`, which logins do.
- `https`: it reads the certificate the device presents on the port of its `address`, or else tcp/443,
  without trusting it or not, so a self-signed or expired one is read as any other.

`management.json` in the `state` directory records the first key and certificate each device presents at
its address, with a note naming the devices recorded; a different one later is an alert, `ssh-host-key` or
`https-certificate`, with the fingerprint recorded in `previous`, which stays reported for `--recent` (1 hour
by default) while the new one takes its place: a reset or replaced device, new firmware, a renewed certificate
or a host in the middle. A device whose address changes in the configuration starts again, and a device that
offers several key types may present another one after a firmware update, which is a change too. A device that
answers none of the checks, nor SNMP with the configured community nor TCP on its web port, is listed in
`unanswered`.

```yaml
global:
  closed_services: [telnet, http]
devices:
  rack-ups:
    address: 192.0.2.20
    type: ups
    open_services: [http]        # its only web
```

`canary-audit` reads the saved connections to the [monitor](#monitor) canary. Each source seen
within `--recent` (default 1h, range 1m to 168h) produces one `canary` alert. The detail groups
ports by local address and reports the total connections and the time of the last one. The MAC
comes from the local ARP table or the last pairing recorded by `arp-audit`. `where` gives the
last switch port recorded for that MAC. A source beyond a router normally has neither.

In JSON, `listening` lists the last recorded listeners. It is empty after a clean stop or when
no ports are configured. `hits` contains one record per source, local address and TCP port in each
batch. The same group can appear in several batches. A group stays visible while its last connection
is within `--recent`. Sources allowed by `global.lan.scanners` remain in `hits` but produce a note
instead of an alert. The MCP tool `network_canary_audit` accepts `{"recent":"1h","json":true}`.

Each batch holds up to 1,024 distinct groups. A note reports when further connections were
omitted. `canary.json` keeps at most 4,096 records and drops groups older than seven days on update.

`hardening-audit` tells which protections each switch turns on, without asking any switch: it reads the
newest configuration backup of each, the ones `net backup` saves, of the switches `--devices` and `--tag`
choose, by default every one you have `backup` access to. A protection that is off is a warning. `--checks`
picks among the five, by default all of them:

- `dhcp-snooping`: DHCP snooping, or the DHCP server filter of the switches that have one. Off,
  `no-dhcp-snooping`: a host on any port may serve DHCP.
- `arp-inspection`: dynamic ARP inspection. Off, `no-arp-inspection`: a host on any port may answer ARP for
  the address of another.
- `bpdu-guard`: BPDU guard, or BPDU protection as D-Link calls it. Off, `no-bpdu-guard`: a switch plugged into
  any port may take the root of the spanning tree.
- `storm-control`: a limit on broadcast, multicast or unknown unicast frames. Off, `no-storm-control`: a loop
  or a faulty host floods the whole VLAN.
- `management`: a limit on the addresses that manage the switch. Off, `management-open`: any host reaches its
  web, console and SNMP agent. Where the configuration names the addresses themselves, one
  `global.management` does not list, a prefix or a range is `management-wide`.

It reads the configuration languages of five families, which it recognizes by how each names its ports: `tplink`
(`tplink-legacy` and `tplink-new` write the same one), `dlink-dgs1510`, `dlink-dgs2000`, `fs-s3900` and
`fs-ies3110`. A protection set port by port counts as on when some port has it, and the table tells on how many
ports of the configuration, trunks and uplinks included: no finding says that some access port lacks it. On a
`dlink-dgs1510` or `fs-s3900`, whose management limit is an access list, the addresses are not compared, and one
on the web, the consoles or SNMP alone counts as on. A switch with no backup, one you have no `backup` access
to, and one whose backup is not such a configuration, as the binary one of a `dlink-dgs1210` or a page the
switch sent instead of it, is listed as not read, in `unanswered`, with a note. The audit knows what the backup
held when it was taken, shown in the `BACKUP` column: take new ones first. `--strict` fails on alerts, and these
are warnings: add `--warnings`.

```sh
netbrida net backup --type switch
netbrida net hardening-audit --checks bpdu-guard --checks storm-control --strict --warnings
```

In the JSON object of `arp-audit`, `arp-watch`, `canary-audit`, `loop-audit`, `poison-audit`, `rogue-audit`,
`unifi-audit`, `management-audit` and `hardening-audit`
each finding has a `problem`: a name that stays the same from run to
run while the problem lasts, for monitoring to follow it. It leaves out what changes meanwhile, such as which
of two MAC addresses claimed an address first, the port a flapping MAC address was last seen on or the rates
of a storm, so a loop that moves many MAC addresses is one problem of its switch. `unanswered` lists the
switches that did not answer or that did not give all it reads, such as their LLDP neighbors or the end of a
table, whose findings may be missing; for `loop-audit`, also one that answered the first reading and not the
second, for `management-audit` the devices, and for `hardening-audit` the switches whose configuration it did
not read. `unchecked` lists the kinds of findings the run could not look for: `no-lease` without the DHCP leases,
`host-mac`, `host-ip` and `host-offline` when asking by ARP failed, and `storm`, `multicast-storm` and `reflection`
when the SNMP agent of a switch restarted between the two readings.
When switches are configured but none gives a usable forwarding table, `arp-audit` lists `host-port`,
`new-device`, `crowded-port` and `mac-flood` as unchecked, and `loop-audit` lists `own-mac` and `mac-flap`.
The latter needs two readings of the same switch.
Even when other switches supply tables, `arp-audit` marks `host-port` as `unchecked` if a watched
host can only be located on an uplink or its switch was skipped or gave no usable table. This keeps
open `host-port` problems from counting that run as clean. The audit still reports wrong access
ports it can verify.

`contain` goes from a finding to the switch port. It takes the MAC address a finding of `rogue-audit`,
`poison-audit`, `arp-audit` or `canary-audit` gives (`--mac`), or an address a single MAC address holds
(`--ip`), finds the access port the device hangs from and proposes turning it off. It changes nothing unless
`--confirm` repeats the switch and the port the proposal named: then it runs `port-state` there with
`--state disable`, which needs `write` access to that switch. `port-state` checks the change and does not
save it, so a restart of the switch turns the port on again, as `port-state --state enable` does. Nothing
runs `contain` on its own: the monitor does not, and an MCP client has to ask you first.

It reads by SNMP the forwarding tables of every switch you may read and takes the port without an LLDP
neighbor that holds the fewest MAC addresses, as `arp-audit` does. SNMP and the web or the console of a switch
name the same port in different ways (`gigabitEthernet 1/0/5` and `Gi1/0/5`, `Slot0/5` and `5`), so it asks
the `interfaces` function of that switch and takes a name only when a single port fits. It refuses, and
tells why:

- a port of `global.lan.uplinks` or `shared_ports`, and one that holds more MAC addresses than
  `global.lan.max_port_macs` (4 by default), which may lead to a switch netbrida does not read. The other MAC
  addresses of a port it does propose are listed, since they lose the network too;
- a port that holds as many MAC addresses as one of another switch that learned the device too: one of them
  leads to the other switch, and `global.lan.uplinks` tells which;
- this host, a device of the configuration whose address the ARP table of this host or of a switch, or a lease
  of its DHCP server, gives that MAC address, and a server or a router that `dhcp_servers`, `dns_servers`,
  `gateways`, `ipv6_routers` or `dhcpv6_servers` of `global.lan` allow, by MAC address or by such an address.
  The refusal names the table: a host that answers for the address of a router looks the same there. A device
  configured by a name that does not resolve only gets a warning;
- an address two MAC addresses hold, which is what a host that answers for another leaves: give `--mac`;
- a search where a switch did not answer, since the device may hang behind it, or did not give its ARP table
  whole, since the device may be a router or a server that only that table tells; a MAC address no switch
  learned on a port without an LLDP neighbor; and a port whose name it cannot tell for sure. A switch that
  answers and gives no forwarding table to rely on only gets a warning, as the device may hang from it;
- a `--confirm` that names another port than the one the device hangs from now, as after it moved.

```sh
netbrida net contain --mac 00:00:5e:00:53:66
netbrida net contain --mac 00:00:5e:00:53:66 --confirm "sw1 Gi1/0/5"
netbrida sw1 port-state --port Gi1/0/5 --state enable    # turn it on again
```

These functions have been tested against real devices, read-only unless the table says otherwise (the
switch functions that changed a real device follow it). The rest have only been tested against simulated
devices, including most functions that change a device:

| Family | Tested on devices |
| --- | --- |
| `tplink-legacy` | detect, check, backup, interfaces (web and T2600G console), uptime, snmp show, clock |
| `tplink-new` | detect, check, json (load and read), interfaces, uptime, snmp show, backup, poe, vlans, clock |
| `dlink-dgs1510` | detect, check, console, interfaces, uptime, snmp show, backup |
| `dlink-dgs1210` | detect, check, backup, console, web, interfaces, uptime, snmp show, poe, errors, clock |
| `dlink-dgs2000` | detect, check, rpc-get, interfaces, uptime, snmp show, backup |
| `fs-s3900` | detect, check, interfaces, uptime, snmp show, backup, clock |
| `apc-nmc` | info (telnet and SSH), files (FTP), download (SCP), uptime, snmp show, backup |
| `supermicro` | info, interfaces, uptime, snmp show, backup, sensors, boot (show), intrusion (show and reset) |
| `airos` | exec, interfaces, uptime, snmp show, backup |

`backup` fails on a Supermicro BMC with firmware 3.78.04. The BMC writes the file, but its download
answers "File Not Found" to the same requests that work on firmware 3.89. The firmware tested without
problems are 1.82, 3.89 and 01.74.26. Firmware 3.78.04 also refuses web logins after four within about
20 minutes, even when each one logged out.

Of the network functions, `locate` (with `--mac` and `--ip`), `inventory` and `check --json` have been
tested against real switches. `clock` has been read on a TP-Link SG2210MP 4.20 and on D-Link DGS-1210 F1
switches (firmware 6.33, whose console has no `show time`). `time-sync` has set a TP-Link TL-SG5428
(`tplink-legacy`) seven hours ahead and a TP-Link SG3428 (`tplink-new`) in 2007 on time, and `time` the
European summer time of the TL-SG5428, after which `clock` read both with their `rule` followed.
`community` has added the read-only community to both, which had none, and found it there on a second run.

The LAN audits have been run on a host whose LAN has those two switches, both with STP off. `arp-audit`
recorded a baseline of twelve stations on a Linux bridge and a plain interface, with the switch port of
each, and then found no change. `loop-audit` warned of STP off on both switches, read the broadcast and
multicast rates of every port. The TL-SG5428 gives no forwarding table by SNMP. The SG3428 walks its table
out of order now and then, numbers its ports there without the 49152 of its bridge ports, and puts the
addresses it learns on its port-channel on access ports, not the same ones from one reading to the next:
at first that read as the host's bridge moving between two ports (`mac-flap` and `own-mac`). netbrida takes
the first two and leaves out the table of a switch that never names a port-channel that is up, with a
note. `arp-watch` listened on both interfaces for two minutes.

`hardening-audit` has read configurations saved from real switches of the five languages, twenty of them, and
recognized the language of each; the two protections those switches had on, DHCP snooping and the DHCP filter
of TP-Link, are read from them. The lines that turn on the others come from the command references of the
manufacturers: no real configuration with them has been read.

The canary of `netbrida monitor` has only listened on a development host, and `contain` has only run against
simulated switches: it has turned off no port of a real one. The names SNMP gives the ports, which it matches
with those of `interfaces`, were read on real switches of seven families.

`fleet` has been run on real networks. `clock` on the other families, `optics`, `events`, `power`, `uid`,
`status`, `self-test`, `poe-cycle`, setting `boot`, the reuse of sessions and the progress notifications have
only been tested against simulated devices. The console answers of `show system-time`, `show clock`,
`show version` and `show time` are read by a generic date reader; only the FS IES3110, FS S3900, TP-Link
SG2210MP and DGS-1210 formats come from real switches, so
`clock` shows the line it read for checking.

Printer `status` has been run on ten real printers, nine Kyocera and an HP Designjet; the `sharp` family
(`check`, `uptime`, `status`, `users`, `user-add` and `user-delete` through the web) on a real Sharp BP-50C26
with firmware 03.01, and `users`, `user-add`, `user-delete` and the four address book functions on it and on a
BP-50M26 with firmware 05.13, as `remote-panel`, which enabled and disabled remote software operation on both
and left the other settings of the form as they were; `user-edit` only against a simulated printer. The NAS
families have only been tested by SNMP against simulated agents built from their MIBs; the QTS web API
(`check`, `uptime` and `status`), on a real QNAP TS-431XeU with QTS 4.5.4. `check`, `uptime` and
`clock` have been run on real Dahua cameras (firmware 2.820 and 2.622) and Reolink cameras (RLC-820A 3.1
and Duo 2 PoE 3.0), and `time` on a Dahua with firmware 2.622 left in the year 2000 and an RLC-820A 3.1
29 minutes behind: both ended on this host's clock. Summer time has been set but not yet seen in effect,
which needs March. The `rule` line has been read on a TP-Link SG2210MP 4.20, D-Link DGS-1210 F1 switches
and those cameras: the Dahua 2.820 came with summer time set by the dates of one year, most from late May to
the end of October, and the Reolink with it off. Hikvision has only been tested against simulated cameras; its
answer without credentials (the Digest challenge) comes from a real one.

`netbrida functions` lists the parameters and access level of each function.

## Security

- Netbrida replaces passwords, session tokens and SNMP communities in output and error messages with
  `<PASSWORD>`, `<TOKEN>` and `<COMMUNITY>`. This includes URL, JSON and HTML encodings and values wrapped
  across lines in a console table. Values shorter than three bytes after trimming whitespace stay visible.
- JSON reports mask text values and dynamic keys before encoding. Fixed field names, numbers and booleans
  keep their meaning even when they match a secret. If two keys become identical, the command fails
  before printing the object. Use a JSON parser to read the labels, as angle brackets may be escaped.
- netbrida reads passwords from the configuration or from owner-only files, not from the command line. The one
  exception is `--password` of the Sharp `user-add`, which `--password-file` avoids.
- The canary of `netbrida monitor` opens the ports `global.monitor.canary` lists and serves nothing on them:
  it closes each connection without reading or writing a byte, and keeps a bounded count of who connected.
- `arp-learn` decides which stations are known, so learning or forgetting needs `write` access: with `read`
  only an MCP client could make a device of its own known. It changes nothing on the devices.
- The [history](#history) keeps the addresses and MAC addresses of the LAN for its retention, owner-only,
  with the secrets of the configuration masked before they are written.
- `contain` turns a switch port off only when `--confirm` names the port it found, with `write` access to
  that switch, and never a port of `global.lan.uplinks` or `shared_ports`; neither the monitor nor an audit
  runs it.
- SSH host keys are verified against `known_hosts` before authentication, including SCP transfers.
  `management-audit` reads host keys and certificates without verifying them, to compare them with those it
  recorded, and logs in nowhere; the CodeQL finding on reading certificates carries a `codeql[...]` comment.
- HTTPS verifies certificates against the system trust store or the device's `tls.ca_file`, except on
  devices whose configuration sets `tls.skip_verify`. The CodeQL finding on that setting carries a
  `codeql[...]` comment recording that review.
  Legacy TLS versions and cipher suites remain enabled for older firmware, and only those devices retry a
  refused handshake with TLS 1.1 at most. Use netbrida only on management networks you trust.
- airOS password changes retain the device's legacy MD5-crypt format (`$1$`), which is weak password
  storage. The two CodeQL hashing findings refer to this same compatibility requirement, not two
  independent algorithms; a `codeql[...]` comment on each line records that review.
  [airOS automation guidance](https://forum.unimus.net/viewtopic.php?t=1372)
  warns that other hash formats can prevent login. A stronger scheme needs verified firmware support;
  netbrida refuses to replace a non-MD5-crypt hash in `system.cfg` with MD5-crypt. Protect backups
  containing hashes and use long, unique random passwords; these measures do not make MD5-crypt modern.
- On D-Link DGS-1210 switches some form handlers change the device even on `GET`, and one left a
  switch without its web until it rebooted. netbrida only posts to handlers; when using the `web`
  function, request only pages and the data scripts they load.
- Functions that can lock out management (`security`), reboot a device or replace its firmware need
  `admin` access.

## Development

| Command | Purpose |
| --- | --- |
| `make tools` | Install the pinned analysis tools into `bin/` (versions in `tools/versions.mk`). |
| `make check` | Static analysis, security checks, build, and tests; the same gate CI runs. |
| `make deadcode` | Find unreachable functions, unused test helpers and production functions reached only by tests. |
| `make lint-production` | Check unused declarations and parameters without test callers. |
| `make fmt` | Format the Go code. |
| `make test` | Run the tests with the race detector and write coverage to `bin/coverage.out`. |
| `make fuzz FUZZ_PACKAGE=./internal/x FUZZ_TARGET=FuzzX` | Fuzz one target. |

`make check` runs four steps at once, or one by one with `GATE_JOBS=1`, and installs the tools again
when their versions change.

The native [Go fuzz targets](https://go.dev/doc/security/fuzz/) cover console transcripts, device clocks, SNMP
octets/walk conversion, sanitizing, captured ARP frames and IP packets, and secret masking across writes. Seed
cases run with `make test`; `make fuzz-smoke FUZZ_TIME=5s` discovers and fuzzes every target separately. For a
longer run: `make fuzz FUZZ_PACKAGE=./internal/secret FUZZ_TARGET=FuzzMaskerWrites FUZZ_TIME=5m`. Session expiry,
camera clock settings and periodic MCP notifications use [synctest](https://pkg.go.dev/testing/synctest) with
simulated time. The ordinary suite also builds the executable and checks MCP over stdio. It also checks both READMEs: their
configurations must load, their commands and the table of the families must match the function catalog, and the
translation must keep the outline.

Optional independent labs install into `bin/`, without adding runtime dependencies:

```sh
make tools-lab
make test-snmpsim
make test-inspector
make test-toxiproxy
make test-mitmproxy
make test-netem
```

- [snmpsim](https://docs.lextudio.com/snmpsim/): serves the synthetic
  `tools/fixtures/snmp/public.snmprec` over UDP and checks GET, missing objects, Counter64, GETBULK
  and the full port diagnosis, using an agent independent of gosnmp. Add sanitized model/firmware
  recordings alongside it to explore other responses; the automated expectations use `public`.
  Device writes still need hardware validation.
- [MCP Inspector](https://github.com/modelcontextprotocol/inspector): independently enumerates the
  executable's tools and calls `list_devices` using a temporary configuration. Pinned Inspector v2
  needs Node `^22.23.4`, `^24.22.1` or `>=26.12.1`.
- [Toxiproxy](https://github.com/Shopify/toxiproxy): checks HTTP through a TCP proxy before, during
  and after latency and connection resets. The production web transport must cancel a delayed
  request and recover after fault removal.
- [mitmproxy](https://docs.mitmproxy.org/stable/overview/features/): replays a native flow generated
  from `tools/fixtures/http.json` through the production HTTP transport. `tools/http-replay.py`
  converts reviewed JSON records (method, relative path, status, content type and body) to native
  replay files; unexpected fields are rejected. Private captures stay outside this repository.
  Strip credentials, cookies, tokens, identifiers and private addresses from paths and bodies
  before creating fixtures, then run the privacy and secret checks. The converter does not sanitize
  arbitrary captures. Netbrida ignores proxy environment variables, so use a reverse proxy address
  in a temporary device configuration when investigating a manufacturer's web interface.
- [netem](https://man7.org/linux/man-pages/man8/NetEm.8.html): starts a private user/network namespace,
  checks snmpsim, introduces 100% UDP loss, verifies cancellation and checks recovery after removing
  the fault. Requires Linux, `unshare`, `ip`, `tc`, user namespaces and the kernel's netem support.
  It changes only the disposable namespace's loopback interface. Missing prerequisites fail the lab
  explicitly; they do not silently skip validation.

The labs bind loopback, use temporary data and stop their child processes on exit. Run them as an
unprivileged user. They are opt-in and separate from `make check`; their Go tests skip when no lab
endpoint is supplied. No production device or host network is needed.

The code is organized by device type and family: `internal/device/<type>/<family>/` holds the
functions of one family, `internal/transport/` the protocols, `internal/action` the function
catalog shared by `internal/cli` and `internal/mcpserver`.

## License

netbrida is free software licensed under **GPL-3.0-or-later**. You can redistribute
and modify it under version 3 of the GNU General Public License or any later version.
It is distributed without warranty. See [LICENSE](LICENSE).
