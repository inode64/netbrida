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
