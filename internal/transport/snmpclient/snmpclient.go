// Package snmpclient reads SNMP v2c agents: a GET of a few objects and walks of subtrees, with the values in
// the snmprec form of snmpsim (type tag and value), so callers never see the SNMP library.
package snmpclient

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"

	"github.com/inode64/netbrida/internal/hostlookup"
)

// Port is the standard SNMP agent port.
const Port = 161

// snmprec type tags; an x suffix means the value is in hexadecimal.
const (
	TagInteger   = "2"
	TagString    = "4"
	TagHexString = "4x"
	TagOID       = "6"
	TagIPAddress = "64"
	TagCounter32 = "65"
	TagGauge32   = "66"
	TagTimeTicks = "67"
	TagOpaque    = "68x"
	TagCounter64 = "70"
)

// Errors from the agent answers.
var (
	ErrValue = errors.New("unexpected SNMP value")
	ErrAgent = errors.New("snmp agent error")
	// ErrUnauthorized is the ErrAgent of an agent that does not let the community read.
	ErrUnauthorized = fmt.Errorf("%w: AuthorizationError", ErrAgent)
)

// Variable is one object instance: its numeric OID without a leading dot, its snmprec type tag and its
// value as snmprec writes it.
type Variable struct {
	OID, Type, Value string
}

// Snmprec is the variable as one line of a snmprec file.
func (v Variable) Snmprec() string { return v.OID + "|" + v.Type + "|" + v.Value }

// Display is the value for people: text strings decoded and on one line.
func (v Variable) Display() string {
	if v.Type != TagHexString {
		return v.Value
	}

	data, err := hex.DecodeString(v.Value)
	if err != nil || !printable(data) {
		return v.Value
	}

	return strings.Join(strings.Fields(string(data)), " ")
}

// Text is the value as text, like Display, but also decoding hexadecimal strings that are UTF-8 text:
// net-snmp, and so Display, leave in hexadecimal any string with a byte outside ASCII, such as an accent.
func (v Variable) Text() string {
	data := v.Bytes()
	if v.Type != TagHexString || !utf8.Valid(data) {
		return v.Display()
	}

	text := string(data)
	for _, char := range text {
		if !unicode.IsPrint(char) && !unicode.IsSpace(char) {
			return v.Display()
		}
	}

	return strings.Join(strings.Fields(text), " ")
}

// Bytes are the octets of a string value, decoded from hexadecimal when it is in it; other values give the
// bytes of their text.
func (v Variable) Bytes() []byte {
	if v.Type == TagHexString {
		data, err := hex.DecodeString(v.Value)
		if err == nil {
			return data
		}
	}

	return []byte(v.Value)
}

// Options are the community and the patience for one agent.
type Options struct {
	Community string
	// Timeout is the wait for each request; Retries the requests sent again after one goes unanswered.
	Timeout time.Duration
	Retries int
	// Port is the agent port; zero means 161.
	Port uint16
}

// Client talks to one agent. Each request opens its own socket, so a client can be shared.
type Client struct {
	host    string
	options Options
}

// New prepares a client for host, without the port of its web if it carries one; nothing is sent until the first
// request.
func New(host string, options *Options) *Client {
	name, _, err := net.SplitHostPort(host)
	if err == nil {
		host = name
	}

	// An IPv6 address may come in brackets without a port too.
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")

	return &Client{host: host, options: *options}
}

// Agent is what the device functions read by SNMP through: Client, which tests replace with fakes.
type Agent interface {
	Get(ctx context.Context, oids ...string) ([]Variable, error)
	Walker
}

// Connect opens the agent of host; the device functions keep one so tests can pass fakes.
type Connect func(host string, options *Options) Agent

// Open is the Connect of Client.
//
//nolint:ireturn // Agent lets tests replace Client.
func Open(host string, options *Options) Agent {
	return New(host, options)
}

// ReadText returns trimmed text keyed by OID with its leading dot. Missing objects stay absent.
func ReadText(ctx context.Context, client Agent, oids ...string) (map[string]string, error) {
	variables, err := client.Get(ctx, oids...)
	if err != nil {
		return nil, err
	}

	values := make(map[string]string, len(variables))
	for _, variable := range variables {
		values["."+variable.OID] = strings.TrimSpace(variable.Text())
	}

	return values, nil
}

// Get reads oids; objects the agent does not have are left out of the result.
func (c *Client) Get(ctx context.Context, oids ...string) ([]Variable, error) {
	var snmp gosnmp.GoSNMP

	c.configure(&snmp)
	snmp.Context = ctx

	host, err := hostlookup.Host(ctx, c.host)
	if err != nil {
		return nil, err
	}

	snmp.Target = host

	err = snmp.Connect()
	if err != nil {
		return nil, fmt.Errorf("snmp %s: %w", c.host, err)
	}

	defer snmp.Conn.Close() //nolint:errcheck // UDP; nothing is lost on close.

	packet, err := snmp.Get(oids)
	if err != nil {
		return nil, fmt.Errorf("snmp get %s: %w", c.host, err)
	}

	if packet.Error == gosnmp.AuthorizationError {
		return nil, fmt.Errorf("get %s: %w", c.host, ErrUnauthorized)
	}

	if packet.Error != gosnmp.NoError {
		return nil, fmt.Errorf("%w: get %s: %s", ErrAgent, c.host, packet.Error)
	}

	variables := make([]Variable, 0, len(packet.Variables))

	for _, pdu := range packet.Variables {
		variable, found, err := convert(pdu)
		if err != nil {
			return nil, err
		}

		if found {
			variables = append(variables, variable)
		}
	}

	return variables, nil
}

// Walk reads the subtree under root, calling each for every instance. GETNEXT is the default because some
// agents, such as several TP-Link switches, do not answer GETBULK; a long subtree tries it all the same, and goes on
// by GETNEXT when it fails.
func (c *Client) Walk(ctx context.Context, root string, bulk bool, each func(Variable) error) error {
	return c.walk(ctx, root, bulk, false, each)
}

// A faulty unordered agent must not grow the visited set without bound.
const mostUnorderedObjects = 1 << 16

var errRepeated = errors.New("unordered walk repeated an OID")

// walkUnordered walks root taking indexes out of order. A table that changes during such a walk can make the
// agent go back to an index it gave, as a TP-Link SG3428 does now and then with its forwarding table: one more
// walk usually goes through. A D-Link DGS-1510 answers nothing after some index of its LLDP table, and gives the
// whole table by GETBULK from its start. After a second walk each may have seen an instance twice.
func (c *Client) walkUnordered(ctx context.Context, root string, each func(Variable) error) error {
	err := c.walk(ctx, root, false, true, each)
	if errors.Is(err, errRepeated) || errors.Is(err, errStopped) {
		err = c.walk(ctx, root, errors.Is(err, errStopped), true, each)
	}

	return err
}

func (c *Client) walk(ctx context.Context, root string, bulk, unordered bool, each func(Variable) error) error {
	var snmp gosnmp.GoSNMP

	c.configure(&snmp)
	snmp.Context = ctx

	var seen map[string]bool

	if unordered {
		seen = map[string]bool{}
	}

	host, err := hostlookup.Host(ctx, c.host)
	if err != nil {
		return err
	}

	snmp.Target = host

	err = snmp.Connect()
	if err != nil {
		return fmt.Errorf("snmp %s: %w", c.host, err)
	}

	defer snmp.Conn.Close() //nolint:errcheck // UDP; nothing is lost on close.

	visit := func(pdu gosnmp.SnmpPDU) error {
		switch {
		case !unordered:
		case seen[pdu.Name]:
			return fmt.Errorf("%w: %w %s", ErrAgent, errRepeated, pdu.Name)
		case len(seen) >= mostUnorderedObjects:
			return fmt.Errorf("%w: unordered walk exceeded %d objects", ErrAgent, mostUnorderedObjects)
		default:
			seen[pdu.Name] = true
		}

		variable, found, convertErr := convert(pdu)
		if convertErr != nil || !found {
			return convertErr
		}

		return each(variable)
	}

	table := &subtree{
		snmp: &snmp, visit: visit, root: "." + strings.TrimPrefix(root, "."), bulk: bulk, ordered: !unordered,
	}

	err = table.walk()
	if err != nil {
		return fmt.Errorf("snmp walk %s %s: %w", c.host, root, err)
	}

	return nil
}

// configure fills in a session for one request. The context is set by the caller, on its own variable:
// gosnmp keeps it in the session for the duration of the request.
func (c *Client) configure(snmp *gosnmp.GoSNMP) {
	snmp.Target = c.host
	snmp.Port = c.options.Port
	snmp.Community = c.options.Community
	snmp.Version = gosnmp.Version2c
	snmp.Timeout = c.options.Timeout
	snmp.Retries = c.options.Retries
	snmp.MaxOids = gosnmp.MaxOids

	if snmp.Port == 0 {
		snmp.Port = Port
	}
}

// convert turns a PDU into a variable; exceptions such as noSuchObject, and null values, are not variables.
func convert(pdu gosnmp.SnmpPDU) (Variable, bool, error) {
	variable := Variable{OID: strings.TrimPrefix(pdu.Name, "."), Type: "", Value: ""}

	if pdu.Value == nil {
		return variable, false, nil
	}

	switch pdu.Type {
	case gosnmp.Integer:
		variable.Type, variable.Value = TagInteger, fmt.Sprint(pdu.Value)
	case gosnmp.Counter32:
		variable.Type, variable.Value = TagCounter32, fmt.Sprint(pdu.Value)
	case gosnmp.Gauge32, gosnmp.Uinteger32:
		variable.Type, variable.Value = TagGauge32, fmt.Sprint(pdu.Value)
	case gosnmp.TimeTicks:
		variable.Type, variable.Value = TagTimeTicks, fmt.Sprint(pdu.Value)
	case gosnmp.Counter64:
		variable.Type, variable.Value = TagCounter64, fmt.Sprint(pdu.Value)
	case gosnmp.IPAddress:
		variable.Type, variable.Value = TagIPAddress, fmt.Sprint(pdu.Value)
	case gosnmp.ObjectIdentifier:
		variable.Type, variable.Value = TagOID, strings.TrimPrefix(fmt.Sprint(pdu.Value), ".")
	case gosnmp.OctetString, gosnmp.BitString, gosnmp.Opaque:
		data, isBytes := pdu.Value.([]byte)
		if !isBytes {
			return variable, false, fmt.Errorf("%w: %s is %T", ErrValue, variable.OID, pdu.Value)
		}

		variable.Type, variable.Value = octets(data)
		if pdu.Type == gosnmp.Opaque {
			variable.Type, variable.Value = TagOpaque, hex.EncodeToString(data)
		}
	// Exceptions (noSuchObject and the like) are not instances; snmprec has no tag for the rest, and gosnmp
	// decodes opaque floats into numbers, losing their encoding.
	case gosnmp.EndOfContents, gosnmp.Boolean, gosnmp.Null, gosnmp.ObjectDescription, gosnmp.NsapAddress,
		gosnmp.OpaqueFloat, gosnmp.OpaqueDouble, gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView:
		return variable, false, nil
	default:
		return variable, false, nil
	}

	return variable, true, nil
}

// octets encodes a string as net-snmp prints it and walk2snmprec stores it: as text when every byte is
// printable ASCII, in hexadecimal otherwise, and also when it holds a line break or a "|", which would break
// the line format.
func octets(data []byte) (string, string) {
	text := string(data)
	if printable(data) && !strings.ContainsAny(text, "\r\n|") {
		return TagString, text
	}

	return TagHexString, hex.EncodeToString(data)
}

// printable reports whether every byte is ASCII text or white space, as net-snmp decides between STRING
// and Hex-STRING.
func printable(data []byte) bool {
	for _, char := range data {
		if (char < ' ' || char > '~') && char != '\t' && char != '\n' && char != '\r' {
			return false
		}
	}

	return true
}
