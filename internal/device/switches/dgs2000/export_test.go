package dgs2000

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
)

// Accepted exposes the check of a console transcript of changes.
func Accepted(output string, count int, err error) error { return accepted(output, count, err) }

// SNMPResult exposes the save and check that follow an SNMP change.
func (s *Session) SNMPResult(ctx context.Context, req *action.Request, state string) error {
	return s.snmpResult(ctx, req, state)
}

// SummerTime exposes the web half of time.
func SummerTime(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error { return session.summerTime(ctx, req) })
}

// Refused exposes the check of the console half of time.
func Refused(output string, err error) error { return refused(output, err) }
