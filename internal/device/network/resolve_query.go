package network

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
)

const (
	paramName  = "name"
	paramRegex = "regex"
)

type resolveQuery struct {
	forward map[string]bool
	ptr     map[string][]string
	addr    netip.Addr
	pattern *regexp.Regexp
	mac     string
	name    string
}

func parseResolveQuery(ctx context.Context, req *action.Request) (resolveQuery, error) {
	var query resolveQuery

	selected := 0

	for _, name := range []string{"ip", paramMAC, paramName, paramRegex} {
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

	query.mac, query.addr, err = locateQuery(ctx, req)
	if err != nil {
		return query, err
	}

	query.name = req.Args.String(paramName)
	if req.Args.Has(paramRegex) {
		query.pattern, err = regexp.Compile(req.Args.String(paramRegex))
		if err != nil {
			return query, fmt.Errorf("%w: invalid regex: %w", action.ErrArguments, err)
		}
	}

	return query, nil
}

func (q resolveQuery) matches(entry resolvedAddress) bool {
	switch {
	case q.addr.IsValid():
		return entry.IP == q.addr.String()
	case q.mac != "":
		return strings.Contains(strings.ReplaceAll(entry.MAC, ":", ""), q.mac)
	case q.name != "":
		return strings.EqualFold(entry.Hostname, q.name) || q.forward[entry.IP]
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
