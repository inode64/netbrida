package network

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/hostlookup"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// The parameters of snmp-walk.
const (
	paramHost  = "host"
	paramOIDs  = "oids"
	paramBulk  = "bulk"
	paramFile  = "file"
	paramPrint = "print"
)

const (
	walkRequestTimeout = 5 * time.Second
	walkRetries        = 1
	// subtreeLimit bounds each subtree, as a slow agent can take minutes over a large table.
	subtreeLimit = 15 * time.Minute
	// walkStatusEvery is how many OIDs a walk reads between two progress messages.
	walkStatusEvery = 1000
)

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// target splits an agent address, an IP address or a host name with an optional :port.
func target(value string) (string, uint16, error) {
	host, port := value, uint64(0)

	name, number, splitErr := net.SplitHostPort(value)
	if splitErr == nil {
		host = name

		var err error

		port, err = strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 {
			return "", 0, fmt.Errorf("%w: bad port in %q", action.ErrArguments, value)
		}
	}

	_, addressErr := netip.ParseAddr(host)
	if addressErr != nil && !hostName.MatchString(host) {
		return "", 0, fmt.Errorf("%w: %q is not an IP address or host name", action.ErrArguments, value)
	}

	return host, uint16(port), nil
}

func (f *functions) walkSpec() *action.Spec {
	return spec("snmp-walk", "Walk subtrees of an SNMP v2c agent, read only, with the community of the "+
		"configuration, and save them as a snmprec (OID|type|value, sorted, for snmpsim) in the backups "+
		"directory. Uses GETNEXT, and tries GETBULK after 500 objects, unless bulk is set: some agents, such as "+
		"several TP-Link switches, do not answer GETBULK. Each subtree gets at most 15 minutes.", f.walk,
		param(paramHost, action.String, true, "Agent address: an IP address or host name, with :port when not 161."),
		param(paramOIDs, action.Lines, true, "Subtrees to walk, one per line, such as .1.3.6.1.2.1.1."),
		param(paramBulk, action.Boolean, false, "Walk with GETBULK."),
		param(paramFile, action.String, false, "snmprec file to create in the backups directory "+
			"(default snmp-HOST-DATE.snmprec)."),
		param(paramPrint, action.Boolean, false, "Show the snmprec lines instead of saving them."))
}

func (f *functions) walk(ctx context.Context, req *action.Request) error {
	host, port, err := target(req.Args.String(paramHost))
	if err != nil {
		return err
	}

	ctx = hostlookup.WithConfig(ctx, req.LookupConfig(host))
	roots := make([]string, 0, len(req.Args.Lines(paramOIDs)))

	for _, value := range req.Args.Lines(paramOIDs) {
		root, oidErr := checkOID(value)
		if oidErr != nil {
			return oidErr
		}

		roots = append(roots, root)
	}

	secret, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	client := f.connect(host, &snmpclient.Options{
		Community: secret, Timeout: walkRequestTimeout, Retries: walkRetries, Port: port,
	})

	read := func() (map[string]string, error) {
		return walkRoots(ctx, req, client, roots)
	}

	if !req.Args.Bool(paramPrint) {
		return walkInto(req, read)
	}

	lines, err := read()
	if err != nil {
		return err
	}

	_, err = req.Write([]byte(sortedLines(lines)))

	return err
}

// walkInto saves what read walks. A walk may take many minutes, so a file that could not be written stops it first.
func walkInto(req *action.Request, read func() (map[string]string, error)) error {
	files, err := backups.Open(req)
	if err != nil {
		return err
	}

	defer files.Close() //nolint:errcheck // The file itself is closed by create.

	name := req.Args.String(paramFile)
	if name == "" {
		name = "snmp-" + strings.ReplaceAll(req.Args.String(paramHost), ":", "_") + "-" +
			time.Now().Format(backups.StampLayout) + ".snmprec"
	}

	err = files.Free(name)
	if err != nil {
		return err
	}

	lines, err := read()
	if err != nil {
		return err
	}

	path, err := files.Create(name, []byte(sortedLines(lines)))
	if err != nil {
		return err
	}

	req.Printf("%d OIDs -> %s", len(lines), path)

	return nil
}

// walkRoots walks each subtree in turn. A subtree that fails is reported and the walk goes on, as a part
// of a walk is still useful; only a walk that got nothing fails. With print, the output is the snmprec: only a
// subtree that failed adds a line to it.
func walkRoots(ctx context.Context, req *action.Request, client snmpclient.Agent, roots []string) (
	map[string]string, error,
) {
	bulk, walked := req.Args.Bool(paramBulk), req.Printf
	if req.Args.Bool(paramPrint) {
		walked = req.Statusf
	}

	lines := map[string]string{}

	var failure error

	for _, root := range roots {
		start, count := time.Now(), 0
		subtree, cancel := context.WithTimeout(ctx, subtreeLimit)

		err := client.Walk(subtree, root, bulk, func(variable snmpclient.Variable) error {
			lines[variable.OID] = variable.Snmprec()
			count++

			if count%walkStatusEvery == 0 {
				req.Statusf("%s: %d OIDs so far (%s)", root, count, time.Since(start).Round(time.Second))
			}

			return nil
		})

		cancel()

		if err != nil {
			failure = err
			req.Printf("%s: %d OIDs, then %v", root, count, err)

			if ctx.Err() != nil {
				return nil, fmt.Errorf("walk: %w", ctx.Err())
			}

			continue
		}

		walked("%s: %d OIDs in %s", root, count, time.Since(start).Round(time.Second))
	}

	if len(lines) == 0 && failure != nil {
		return nil, failure
	}

	return lines, nil
}
