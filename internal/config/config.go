// Package config loads the netbrida YAML file: global defaults, the devices and their MCP access levels.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// DefaultPath is read when neither -c nor NETBRIDA_CONFIG names another file.
const DefaultPath = "/etc/netbrida/netbrida.yaml"

// maxSize bounds the configuration read into memory.
const maxSize = 1 << 20

// MaxPort is the highest TCP or UDP port.
const MaxPort = 65535

// Kind is the type of a device, which decides the functions and families it can have.
type Kind string

// Device types.
const (
	KindSwitch Kind = "switch"
	KindUPS    Kind = "ups"
	KindBMC    Kind = "bmc"
	KindRadio  Kind = "radio"
	// KindCamera is an IP camera or recorder, read through the HTTP API of its maker.
	KindCamera Kind = "camera"
	// KindPrinter and KindNAS use SNMP for status; some families also expose web management.
	KindPrinter Kind = "printer"
	KindNAS     Kind = "nas"
	// KindPhone is an IP phone or analog telephone adapter, read through SIP.
	KindPhone Kind = "phone"
	// KindUniFi is managed by a UniFi Network controller.
	KindUniFi Kind = "unifi"
	// KindNetwork names functions that act on the network rather than on one device.
	KindNetwork Kind = "network"
)

// Kinds lists the device types a configuration may use, in display order.
func Kinds() []Kind {
	return []Kind{KindSwitch, KindUPS, KindBMC, KindRadio, KindCamera, KindPrinter, KindNAS, KindPhone, KindUniFi}
}

// ErrInvalid marks a configuration that does not follow the documented format.
var ErrInvalid = errors.New("invalid configuration")

// ErrEmptySecret distinguishes an unprovisioned secret from a file that cannot be read safely.
var ErrEmptySecret = errors.New("secret file is empty")

// reservedNames are CLI words that cannot also name a device.
func reservedNames() []string {
	return []string{"completion", "devices", "functions", "help", "mcp", "metrics", "monitor", "net", "version"}
}

var deviceName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// sipUser leaves out what would end the user of a SIP address or its line.
var sipUser = regexp.MustCompile(`^[A-Za-z0-9._+*-]+$`)

// Credentials are a user and a password, given inline or read from an owner-only file.
type Credentials struct {
	User         string `yaml:"user"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
}

// MCP holds the access level granted to MCP clients; nil inherits it.
type MCP struct {
	Access *Level `yaml:"access"`
}

// GlobalMCP is the MCP section of global: the default access and the call log of the server.
type GlobalMCP struct {
	MCP `yaml:",inline"`

	// Log is an absolute path where the MCP server appends one line per call, with secrets hidden; empty
	// records nothing.
	Log string `yaml:"log"`
}

// Client is an MCP client that the server is started for by name, as the forced command of the SSH key
// of one person: netbrida itself cannot tell who connects.
type Client struct {
	// Access is the level of the client on every device and on the network, in place of the global and
	// device levels; nil keeps those.
	Access *Level `yaml:"access"`
	// Log is an absolute path for the call log of the client; empty uses global.mcp.log.
	Log string `yaml:"log"`
}

// SNMP holds the read-only community devices are given and sweeps use.
type SNMP struct {
	Community     string `yaml:"community"`
	CommunityFile string `yaml:"community_file"`
}

// SSH selects the trusted host keys and algorithms for one device; empty values keep the defaults.
type SSH struct {
	// KnownHosts is an absolute path to an OpenSSH known_hosts file; empty uses ~/.ssh/known_hosts.
	KnownHosts        string   `yaml:"known_hosts"`
	HostKeyAlgorithms []string `yaml:"host_key_algorithms"`
	KeyExchanges      []string `yaml:"key_exchanges"`
	Ciphers           []string `yaml:"ciphers"`
}

// TLS selects the trust store for the management web of one device.
type TLS struct {
	// CAFile is an absolute path to PEM certificates; empty uses the system trust store.
	CAFile string `yaml:"ca_file"`
	// SkipVerify accepts any certificate, for old devices whose self-signed one has expired or does not name
	// their address.
	SkipVerify bool `yaml:"skip_verify"`
}

// Telnet overrides the line ending one device expects: lf, crlf or cr.
type Telnet struct {
	EOL string `yaml:"eol"`
}

// SIP moves the port a phone answers SIP on from 5060, as provisioning does when it gives each phone its own, and
// names the user of one of its accounts for a phone that answers no request without it.
type SIP struct {
	User string `yaml:"user"`
	Port int    `yaml:"port"`
}

func (s SIP) validate(kind Kind) error {
	if s.Port < 0 || s.Port > MaxPort {
		return fmt.Errorf("%w: sip port must be from 1 to %d", ErrInvalid, MaxPort)
	}

	if s.User != "" && !sipUser.MatchString(s.User) {
		return fmt.Errorf("%w: sip user takes letters, digits, dots, dashes, underscores, + and *", ErrInvalid)
	}

	if s != (SIP{User: "", Port: 0}) && kind != KindPhone {
		return fmt.Errorf("%w: sip is for phones only", ErrInvalid)
	}

	return nil
}

// Global holds the defaults shared by every device and the settings of the network.
type Global struct {
	Credentials Credentials `yaml:",inline"`
	SNMP        SNMP        `yaml:"snmp"`
	DHCP        DHCP        `yaml:"dhcp"`
	MCP         GlobalMCP   `yaml:"mcp"`
	// Server is the address devices use for syslog, NTP and TFTP; empty uses the route source.
	Server string `yaml:"server"`
	// Backups is the directory where backup functions store device configurations.
	Backups string `yaml:"backups"`
	// State is the directory where LAN audits and address lookups keep their observations.
	State string `yaml:"state"`
	LAN   LAN    `yaml:"lan"`
	// Management lists the addresses allowed to manage devices, this host first.
	Management []string `yaml:"management"`
	// ClosedServices are the management services, telnet and http, every device must keep closed:
	// management-audit reports one that takes connections.
	ClosedServices []string `yaml:"closed_services"`
	DNS            DNS      `yaml:"dns"`
	History        History  `yaml:"history"`
	Monitor        Monitor  `yaml:"monitor"`
}

// LAN holds what the LAN audits take as normal on the networks of this host.
type LAN struct {
	// STPRoot is the root bridge of the spanning tree, a switch of the configuration or the MAC address of its
	// bridge: loop-audit reports any other root the switches know.
	STPRoot string `yaml:"stp_root"`
	// STPInstanceRoots names the root of an MSTP instance, by its number, where it is not STPRoot, as when the
	// instances split the load between two switches.
	STPInstanceRoots map[int]string `yaml:"stp_instance_roots"`
	// Expected lists addresses that share or swap MAC addresses on purpose.
	Expected []Expected `yaml:"expected"`
	// Uplinks are the switch ports toward this host, where the switches may learn its MAC addresses.
	Uplinks []Uplink `yaml:"uplinks"`
	// SharedPorts are the switch ports where several hosts hang on purpose, such as an access point, a small
	// switch or a host with virtual machines: arp-audit reports neither their new devices nor how many MAC
	// addresses they hold, but a flood.
	SharedPorts []Uplink `yaml:"shared_ports"`
	// Hosts are stations whose address and MAC address arp-audit checks on every run.
	Hosts []Host `yaml:"hosts"`
	// DHCPServers are the MAC addresses, or the addresses or prefixes, of the DHCP servers that may offer
	// addresses: rogue-audit reports any other that answers. A list that is set but empty allows none; one that
	// is not set checks nothing.
	DHCPServers []string `yaml:"dhcp_servers"`
	// DNSServers are those of the DNS servers that may answer on the LAN and that DHCP, IPv6 routers and DHCPv6
	// servers may announce, by IPv4 or IPv6 address or prefix.
	DNSServers []string `yaml:"dns_servers"`
	// Gateways are the IPv4 routers DHCP servers may announce, by address or prefix.
	Gateways []string `yaml:"gateways"`
	// Prefixes are the IPv4 and IPv6 prefixes hosts may take addresses from: those DHCP and DHCPv6 servers offer
	// and those IPv6 routers advertise.
	Prefixes []string `yaml:"prefixes"`
	// IPv6Routers are the routers that may advertise themselves, and DHCPv6Servers the DHCPv6 servers that may
	// answer, by MAC address or IPv6 address or prefix.
	IPv6Routers   []string `yaml:"ipv6_routers"`
	DHCPv6Servers []string `yaml:"dhcpv6_servers"`
	// Scanners are the hosts that may ask by ARP for many addresses, such as monitoring, by MAC address or
	// IPv4 address or prefix: arp-watch reports any other as a scan.
	Scanners []string `yaml:"scanners"`
	// ChangeExempt are the hosts whose pairings may change without a finding, by MAC address or IPv4 or IPv6
	// address or prefix: an address taking another MAC address, and a MAC address taking another address or
	// holding several.
	ChangeExempt []string `yaml:"change_exempt"`
	// DHCPRanges are the IPv4 ranges the DHCP server of this host leases, as first-last, an address or a
	// prefix: the ARP audits report an address of them that a host uses without a lease, such as a fixed one.
	DHCPRanges []string `yaml:"dhcp_ranges"`
	// DHCPExempt are the hosts that may use an address of DHCPRanges without a lease, by MAC address or IPv4
	// address or prefix.
	DHCPExempt []string `yaml:"dhcp_exempt"`
	// Known are hosts the ARP audits never report as new stations, by MAC address or IPv4 or IPv6 address or
	// prefix, besides those arp-learn recorded: a guest network, or a device before it arrives.
	Known []string `yaml:"known"`
	// MaxPortMACs is how many MAC addresses any other access port may hold before arp-audit reports it; 0 is
	// the default of arp-audit.
	MaxPortMACs int `yaml:"max_port_macs"`
}

// Uplink is a port of a configured switch, by its name or number as loop-audit shows it.
type Uplink struct {
	Switch string `yaml:"switch"`
	Port   string `yaml:"port"`
}

// Expected pairs addresses with the MAC addresses that may hold them, such as a VRRP address and its routers,
// a hypervisor with several addresses, or a radio that answers ARP for the hosts behind it.
type Expected struct {
	Description string `yaml:"description"`
	// MACs are MAC addresses in any notation net.ParseMAC reads.
	MACs []string `yaml:"macs"`
	// IPs are IPv4 or IPv6 addresses or prefixes, such as 192.0.2.128/26 for the hosts behind a radio or the
	// IPv6 address two VRRP routers share.
	IPs []string `yaml:"ips"`
}

// Prefixes are the addresses of IPs, a single address as a full-length prefix.
func (e *Expected) Prefixes() ([]netip.Prefix, error) { return ipPrefixes(e.IPs) }

// ipv4Prefixes reads IPv4 addresses or prefixes, a single address as a full-length prefix.
func ipv4Prefixes(texts []string) ([]netip.Prefix, error) {
	return readEach(texts, "an IPv4 address or prefix", func(text string) (netip.Prefix, bool) {
		prefix, isPrefix := addressOrPrefix(text)

		return prefix.Masked(), isPrefix && prefix.Addr().Is4()
	})
}

// ipPrefixes reads IPv4 and IPv6 addresses or prefixes, a single address as a full-length prefix. An
// IPv4-mapped IPv6 address is refused: no host on a LAN holds one.
func ipPrefixes(texts []string) ([]netip.Prefix, error) {
	return readEach(texts, "an IPv4 or IPv6 address or prefix", func(text string) (netip.Prefix, bool) {
		prefix, isPrefix := addressOrPrefix(text)

		return prefix.Masked(), isPrefix && !prefix.Addr().Is4In6()
	})
}

// MACAddresses are MACs in the form net.HardwareAddr writes, lower case with colons.
func (e *Expected) MACAddresses() ([]string, error) {
	return readEach(e.MACs, "a MAC address", EthernetMAC)
}

// readEach reads each of texts with read, which tells whether the text is one of what it reads, named by what;
// the first that is not is the error.
func readEach[T any](texts []string, what string, read func(text string) (T, bool)) ([]T, error) {
	items := make([]T, 0, len(texts))

	for _, text := range texts {
		item, valid := read(text)
		if !valid {
			return nil, fmt.Errorf("%w: %q is not %s", ErrInvalid, text, what)
		}

		items = append(items, item)
	}

	return items, nil
}

// macLength is the length of an Ethernet MAC address; net.ParseMAC also reads longer ones.
const macLength = 6

// EthernetMAC reads an Ethernet MAC address in any notation net.ParseMAC reads and writes it as
// net.HardwareAddr does, lower case with colons, so that any two notations of one address compare equal.
func EthernetMAC(text string) (string, bool) {
	hardware, err := net.ParseMAC(text)
	if err != nil || len(hardware) != macLength {
		return "", false
	}

	return hardware.String(), true
}

func (l *LAN) validate() error {
	if l.MaxPortMACs < 0 {
		return fmt.Errorf("%w: lan max_port_macs %d is negative", ErrInvalid, l.MaxPortMACs)
	}

	for index := range l.Expected {
		entry := &l.Expected[index]
		if len(entry.MACs) == 0 || len(entry.IPs) == 0 {
			return fmt.Errorf("%w: lan expected %d needs macs and ips", ErrInvalid, index+1)
		}

		_, err := entry.Prefixes()
		if err == nil {
			_, err = entry.MACAddresses()
		}

		if err != nil {
			return fmt.Errorf("lan expected %d: %w", index+1, err)
		}
	}

	err := l.validateAllowed()
	if err != nil {
		return err
	}

	return l.validateHosts()
}

// Device is one managed device.
type Device struct {
	UniFi       *UniFiDevice `yaml:"unifi"`
	MCP         MCP          `yaml:"mcp"`
	Credentials Credentials  `yaml:",inline"`

	Address     string `yaml:"address"`
	Type        Kind   `yaml:"type"`
	Family      string `yaml:"family"`
	Description string `yaml:"description"`
	// Tags group devices, such as by rack, site or role, for the functions that act on several.
	Tags []string `yaml:"tags"`
	// OpenServices are the services of global.closed_services the device may keep open, as one whose only
	// web is HTTP.
	OpenServices []string `yaml:"open_services"`
	Telnet       Telnet   `yaml:"telnet"`
	TLS          TLS      `yaml:"tls"`
	SSH          SSH      `yaml:"ssh"`
	// SNMP is the community of a device that does not take the one of global.snmp.
	SNMP     SNMP `yaml:"snmp"`
	SIP      SIP  `yaml:"sip"`
	Disabled bool `yaml:"disabled"`
}

// DisplayDescription marks paused devices in the inventory without changing their configured description.
func (d *Device) DisplayDescription() string {
	if d.Disabled {
		return strings.TrimSpace("[disabled] " + d.Description)
	}

	return d.Description
}

// HostPort separates the host of the address, without the brackets of an IPv6 one, from the port of its web, port
// when the address names none.
func (d *Device) HostPort(port string) (string, string) {
	host, named, err := net.SplitHostPort(d.Address)
	if err != nil {
		return strings.TrimSuffix(strings.TrimPrefix(d.Address, "["), "]"), port
	}

	return host, named
}

// OwnPassword reports whether the device sets a password of its own rather than taking the global one. Printers,
// NAS and phones log in to their web only with one: the global password is the switches'.
func (d *Device) OwnPassword() bool {
	return d.Credentials.Password != "" || d.Credentials.PasswordFile != ""
}

// OwnCommunity reports whether the device sets an SNMP community of its own rather than taking the global one.
func (d *Device) OwnCommunity() bool {
	return d.SNMP.Community != "" || d.SNMP.CommunityFile != ""
}

// Tagged reports whether the device carries every one of tags.
func (d *Device) Tagged(tags []string) bool {
	for _, tag := range tags {
		if !slices.Contains(d.Tags, tag) {
			return false
		}
	}

	return true
}

// Config is a loaded configuration file.
type Config struct {
	UniFi   map[string]*Controller `yaml:"unifi"`
	Devices map[string]*Device     `yaml:"devices"`
	// Clients are the MCP clients that Select chooses from.
	Clients map[string]*Client `yaml:"clients"`
	// client is the selected client, named clientName; nil serves every client the levels of the file.
	client *Client
	// Path is the file the configuration was read from, which password changes rewrite.
	Path       string `yaml:"-"`
	clientName string
	Global     Global `yaml:"global"`
}

// Load reads and validates the configuration at path, which must not be readable by group or others.
func Load(path string) (*Config, error) {
	data, err := readPrivate(path, maxSize)
	if err != nil {
		return nil, err
	}

	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	cfg.Path = path

	return cfg, nil
}

// Parse decodes and validates a configuration document.
func Parse(data []byte) (*Config, error) {
	cfg := new(Config)

	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)

	err := decoder.Decode(cfg)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}

	var extra any

	err = decoder.Decode(&extra)
	if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: it must contain one YAML document", ErrInvalid)
	}

	err = cfg.validate()
	if err != nil {
		return nil, err
	}

	return cfg, nil
}

// Names returns the device names in sorted order.
func (c *Config) Names() []string {
	names := make([]string, 0, len(c.Devices))
	for name := range c.Devices {
		names = append(names, name)
	}

	slices.Sort(names)

	return names
}

// Device returns the device called name.
func (c *Config) Device(name string) (*Device, error) {
	device, found := c.Devices[name]
	if !found {
		return nil, fmt.Errorf("%w: no device called %q", ErrInvalid, name)
	}

	// A name with nothing after it in the YAML file.
	if device == nil {
		return nil, fmt.Errorf("%w: device %s has an empty definition", ErrInvalid, name)
	}

	return device, nil
}

// User is the user of device, else the global one.
func (c *Config) User(device *Device) string {
	if device != nil && device.Credentials.User != "" {
		return device.Credentials.User
	}

	return c.Global.Credentials.User
}

// Password reads the password of device, else the global one.
func (c *Config) Password(device *Device) (string, error) {
	if device != nil && (device.Credentials.Password != "" || device.Credentials.PasswordFile != "") {
		return secretValue(device.Credentials.Password, device.Credentials.PasswordFile)
	}

	if c.Global.Credentials.Password == "" && c.Global.Credentials.PasswordFile == "" {
		return "", fmt.Errorf("%w: no password for the device or in global", ErrInvalid)
	}

	return secretValue(c.Global.Credentials.Password, c.Global.Credentials.PasswordFile)
}

// Select serves the configuration to the client called name. An unknown name is an error and leaves the
// configuration with no access at all, so that a server which reloads a file without its client stops
// serving it at once instead of keeping the levels it had.
func (c *Config) Select(name string) error {
	c.clientName = name

	client, found := c.Clients[name]
	if found {
		c.client = client

		return nil
	}

	none := LevelNone
	c.client = &Client{Access: &none, Log: ""}

	return fmt.Errorf("%w: no client called %q", ErrInvalid, name)
}

// ClientName is the name given to Select, empty when none was.
func (c *Config) ClientName() string { return c.clientName }

// CallLog is the file of the MCP call log: the one of the selected client, else global.mcp.log; empty
// records nothing.
func (c *Config) CallLog() string {
	if c.client != nil && c.client.Log != "" {
		return c.client.Log
	}

	return c.Global.MCP.Log
}

// Access is the MCP level of the selected client, else of device, else the global one; none when none of
// them sets it.
func (c *Config) Access(device *Device) Level {
	if c.client != nil && c.client.Access != nil {
		return *c.client.Access
	}

	if device != nil && device.MCP.Access != nil {
		return *device.MCP.Access
	}

	if c.Global.MCP.Access != nil {
		return *c.Global.MCP.Access
	}

	return LevelNone
}

// Community reads the SNMP community of device, else the global one, empty when none is configured.
func (c *Config) Community(device *Device) (string, error) {
	if device != nil && device.OwnCommunity() {
		return secretValue(device.SNMP.Community, device.SNMP.CommunityFile)
	}

	return secretValue(c.Global.SNMP.Community, c.Global.SNMP.CommunityFile)
}

func secretValue(inline, file string) (string, error) {
	if file == "" {
		return inline, nil
	}

	return SecretFile(file)
}

// SecretFile reads the secret an owner-only file holds, without its line end.
func SecretFile(file string) (string, error) {
	data, err := readPrivate(file, maxSize)
	if err != nil {
		return "", err
	}

	value := strings.TrimRight(string(data), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%w: %s: %w", ErrInvalid, file, ErrEmptySecret)
	}

	return value, nil
}

func (c *Config) validate() error {
	err := c.Global.validate()
	if err == nil {
		err = c.validateSwitches()
	}

	if err != nil {
		return fmt.Errorf("global: %w", err)
	}

	for _, name := range c.Names() {
		device, err := c.Device(name)
		if err != nil {
			return err
		}

		err = validateDevice(name, device)
		if err != nil {
			return fmt.Errorf("device %s: %w", name, err)
		}

		// UniFi authenticates at the controller. SNMP and SIP need no user either.
		if c.User(device) == "" &&
			!slices.Contains([]Kind{KindRadio, KindPrinter, KindNAS, KindPhone, KindUniFi}, device.Type) {
			return fmt.Errorf("device %s: %w: no user for the device or in global", name, ErrInvalid)
		}
	}

	validationErr := c.validateUniFi()
	if validationErr != nil {
		return validationErr
	}

	return c.validateClients()
}

// mostMSTInstance is the highest MSTP instance identifier (IEEE 802.1Q).
const mostMSTInstance = 4094

// validateSwitches checks that the ports and the roots of the spanning tree of global.lan name configured
// switches.
func (c *Config) validateSwitches() error {
	roots := map[string]string{}
	if root := c.Global.LAN.STPRoot; root != "" {
		roots["stp_root"] = root
	}

	for instance, root := range c.Global.LAN.STPInstanceRoots {
		if instance < 1 || instance > mostMSTInstance {
			return fmt.Errorf("%w: lan stp_instance_roots: %d is not an MSTP instance", ErrInvalid, instance)
		}

		roots[fmt.Sprintf("stp_instance_roots %d", instance)] = root
	}

	for name, root := range roots {
		device, err := c.Device(root)
		_, isMAC := EthernetMAC(root)

		if (err != nil || device.Type != KindSwitch) && !isMAC {
			return fmt.Errorf("%w: lan %s %q is neither a configured switch nor a MAC address", ErrInvalid, name,
				root)
		}
	}

	for _, uplink := range slices.Concat(c.Global.LAN.Uplinks, c.Global.LAN.SharedPorts, c.Global.LAN.hostPorts()) {
		device, err := c.Device(uplink.Switch)
		if err != nil || device.Type != KindSwitch || uplink.Port == "" {
			return fmt.Errorf("%w: lan port %q of switch %q is not a port of a configured switch", ErrInvalid,
				uplink.Port, uplink.Switch)
		}
	}

	return nil
}

func (c *Config) validateClients() error {
	for _, name := range slices.Sorted(maps.Keys(c.Clients)) {
		err := validateClient(name, c.Clients[name])
		if err != nil {
			return fmt.Errorf("client %s: %w", name, err)
		}
	}

	return nil
}

func validateClient(name string, client *Client) error {
	if !deviceName.MatchString(name) {
		return fmt.Errorf("%w: names use lowercase letters, digits, dots, dashes and underscores", ErrInvalid)
	}

	// A name with nothing after it would grant nothing different, which is not what it reads as.
	if client == nil {
		return fmt.Errorf("%w: empty definition", ErrInvalid)
	}

	if client.Log != "" && !filepath.IsAbs(client.Log) {
		return fmt.Errorf("%w: log %q is not an absolute path", ErrInvalid, client.Log)
	}

	return nil
}

// ClosedOn are the services of global.closed_services the device must keep closed.
func (g *Global) ClosedOn(device *Device) []string {
	return slices.DeleteFunc(slices.Clone(g.ClosedServices), func(service string) bool {
		return slices.Contains(device.OpenServices, service)
	})
}

func (g *Global) validate() error {
	err := g.Credentials.validate()
	if err != nil {
		return err
	}

	err = g.SNMP.validate()
	if err != nil {
		return err
	}

	for _, path := range []struct{ key, value string }{
		{key: "mcp log", value: g.MCP.Log}, {key: "backups", value: g.Backups}, {key: "state", value: g.State},
	} {
		if path.value != "" && !filepath.IsAbs(path.value) {
			return fmt.Errorf("%w: %s %q is not an absolute path", ErrInvalid, path.key, path.value)
		}
	}

	for _, section := range []func() error{
		g.LAN.validate, g.DHCP.Validate, g.DNS.validate, g.Monitor.validate, g.History.validate,
	} {
		err = section()
		if err != nil {
			return err
		}
	}

	if g.Server != "" && net.ParseIP(g.Server) == nil {
		return fmt.Errorf("%w: server %q is not an IP address", ErrInvalid, g.Server)
	}

	for _, address := range g.Management {
		if net.ParseIP(address) == nil {
			return fmt.Errorf("%w: management address %q is not an IP address", ErrInvalid, address)
		}
	}

	return validateServices("closed_services", g.ClosedServices)
}

// Management services global.closed_services and open_services name.
const (
	ServiceTelnet = "telnet"
	ServiceHTTP   = "http"
)

// Services are the management services a device may be told to keep closed.
func Services() []string { return []string{ServiceTelnet, ServiceHTTP} }

func validateServices(field string, services []string) error {
	for _, service := range services {
		if !slices.Contains(Services(), service) {
			return fmt.Errorf("%w: %s: %q is not one of %s", ErrInvalid, field, service,
				strings.Join(Services(), ", "))
		}
	}

	return nil
}

func (c *Credentials) validate() error {
	if c.Password != "" && c.PasswordFile != "" {
		return fmt.Errorf("%w: both password and password_file are set", ErrInvalid)
	}

	return nil
}

func (s *SNMP) validate() error {
	if s.Community != "" && s.CommunityFile != "" {
		return fmt.Errorf("%w: snmp sets both community and community_file", ErrInvalid)
	}

	return nil
}

// validateTrust checks how the device's SSH host keys and HTTPS certificates are trusted, and which services
// it may keep open.
func validateTrust(device *Device) error {
	if device.SSH.KnownHosts != "" && !filepath.IsAbs(device.SSH.KnownHosts) {
		return fmt.Errorf("%w: ssh known_hosts %q is not an absolute path", ErrInvalid, device.SSH.KnownHosts)
	}

	err := validateServices("open_services", device.OpenServices)
	if err != nil {
		return err
	}

	return device.TLS.validate()
}

func (trust *TLS) validate() error {
	if trust.CAFile != "" && !filepath.IsAbs(trust.CAFile) {
		return fmt.Errorf("%w: tls ca_file %q is not an absolute path", ErrInvalid, trust.CAFile)
	}

	if trust.CAFile != "" && trust.SkipVerify {
		return fmt.Errorf("%w: tls ca_file and skip_verify exclude each other", ErrInvalid)
	}

	return nil
}

func validateDevice(name string, device *Device) error {
	if !deviceName.MatchString(name) || slices.Contains(reservedNames(), name) {
		return fmt.Errorf("%w: names use lowercase letters, digits, dots, dashes and underscores, "+
			"and cannot be %s", ErrInvalid, strings.Join(reservedNames(), ", "))
	}

	if device.Address == "" || strings.ContainsAny(device.Address, " /\\@") {
		return fmt.Errorf("%w: address must be an IP address or host name", ErrInvalid)
	}

	err := validateTrust(device)
	if err != nil {
		return err
	}

	if !slices.Contains(Kinds(), device.Type) {
		return fmt.Errorf("%w: type %q is not one of %v", ErrInvalid, device.Type, Kinds())
	}

	for _, tag := range device.Tags {
		if !deviceName.MatchString(tag) {
			return fmt.Errorf("%w: tag %q: tags use lowercase letters, digits, dots, dashes and underscores",
				ErrInvalid, tag)
		}
	}

	switch device.Telnet.EOL {
	case "", "lf", "crlf", "cr":
	default:
		return fmt.Errorf("%w: telnet eol must be lf, crlf or cr", ErrInvalid)
	}

	err = device.SIP.validate(device.Type)
	if err == nil {
		err = device.SNMP.validate()
	}

	if err != nil {
		return err
	}

	return device.Credentials.validate()
}

// readPrivate reads a file holding secrets, refusing one that group or others can access.
func readPrivate(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // Operators name these files in their own configuration.
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}

	defer file.Close() //nolint:errcheck // Read-only; a close error cannot lose data.

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}

	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: %s holds secrets and must be mode 0600 or 0400, not %04o",
			ErrInvalid, path, info.Mode().Perm())
	}

	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", ErrInvalid, path, limit)
	}

	return data, nil
}
