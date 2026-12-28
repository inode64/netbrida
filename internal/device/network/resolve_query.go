package network

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup"
)

const (
	paramName  = "name"
	paramRegex = "regex"
)

type resolveQuery struct {
	addr      netip.Addr
	forward   map[string]bool
	ptr       map[string][]string
	pattern   *regexp.Regexp
	mac       string
	name      string
	responses []hostlookup.DNSResponse
}

func parseResolveQuery(req *action.Request) (resolveQuery, error) {
	var query resolveQuery

	selected := 0

	for _, name := range []string{paramIP, paramMAC, paramName, paramRegex} {
		if req.Args.Has(name) {
			selected++

			if strings.TrimSpace(req.Args.String(name)) == "" {
				return query, fmt.Errorf("%w: %s must not be empty", action.ErrArguments, name)
			}
		}
	}

	if selected != 1 {
		return query, fmt.Errorf("%w: give exactly one of ip, mac, name or regex", action.ErrArguments)
	}

	var err error

	query.mac, err = macQuery(req.Args.String(paramMAC))
	if err != nil {
		return query, err
	}

	query.name = req.Args.String(paramName)
	if req.Args.Has(paramIP) {
		err = query.parseIPName(req)
		if err != nil {
			return query, err
		}
	}

	if req.Args.Has(paramRegex) {
		query.pattern, err = regexp.Compile(req.Args.String(paramRegex))
		if err != nil {
			return query, fmt.Errorf("%w: invalid regex: %w", action.ErrArguments, err)
		}
	}

	return query, nil
}

func (q *resolveQuery) matches(entry resolvedAddress) bool {
	switch {
	case q.addr.IsValid():
		return entry.IP == q.addr.String()
	case q.mac != "":
		return strings.Contains(strings.ReplaceAll(entry.MAC, ":", ""), q.mac)
	case q.name != "":
		return strings.EqualFold(strings.TrimSuffix(entry.Hostname, "."), strings.TrimSuffix(q.name, ".")) ||
			q.forward[entry.IP]
	case q.pattern != nil:
		for _, value := range []string{entry.IP, entry.MAC, entry.Hostname} {
			if value != "" && q.pattern.MatchString(value) {
				return true
			}
		}

		if slices.ContainsFunc(q.ptr[entry.IP], q.pattern.MatchString) {
			return true
		}
	}

	return false
}

func (q *resolveQuery) parseIPName(req *action.Request) error {
	given := req.Args.String(paramIP)

	name, err := hostlookup.ConfiguredHost(req.LookupConfig(given), given)
	if err != nil {
		return fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	q.name = name

	addr, parseErr := netip.ParseAddr(name)
	if parseErr == nil {
		q.addr, q.name = addr.Unmap(), ""
	}

	return nil
}
