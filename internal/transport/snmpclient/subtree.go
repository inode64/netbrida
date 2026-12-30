package snmpclient

import (
	"errors"
	"fmt"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// bulkRows is how many instances each GETBULK asks for.
const bulkRows = 50

// patience is how many rows a walk takes one by one before it tries GETBULK. An FS IES3110 has an interface for each
// of its 4095 VLANs and takes 10 ms for each row: 41 seconds a column, which GETBULK reads in one and a half. The
// forwarding tables of TP-Link switches, some of which do not answer GETBULK, are usually shorter.
const patience = 250

// errStopped comes before the OID an agent answered nothing after.
var errStopped = errors.New("no answer after")

// subtree walks the instances under root. The walk of gosnmp ends without an error when the agent answers with
// one, as it does at the end of the table, so half a table would pass for the whole one.
type subtree struct {
	snmp  *gosnmp.GoSNMP
	visit func(gosnmp.SnmpPDU) error
	root  string
	bulk  bool
	// ordered refuses an agent that does not go forward.
	ordered bool
}

func (s *subtree) walk() error {
	hurry := false

	for asked, oid := 0, s.root; oid != ""; asked++ {
		var (
			rows []gosnmp.SnmpPDU
			err  error
		)

		if hurry || asked == patience && !s.bulk {
			rows = s.many(oid)
			hurry = len(rows) > 0
		}

		if len(rows) == 0 {
			rows, err = s.after(oid)
			if err != nil {
				return err
			}
		}

		oid, err = s.take(oid, rows)
		if err != nil {
			return err
		}
	}

	return nil
}

// many asks by GETBULK for what follows oid in a walk by GETNEXT, and gives nothing when the agent does not answer
// it well: the walk then goes on by GETNEXT, which tells whether something is wrong.
func (s *subtree) many(oid string) []gosnmp.SnmpPDU {
	response, err := s.snmp.GetBulk([]string{oid}, 0, bulkRows)
	if err != nil || response.Error != gosnmp.NoError {
		return nil
	}

	return response.Variables
}

// after asks for what follows oid; nothing does at the end of what the agent has.
func (s *subtree) after(oid string) ([]gosnmp.SnmpPDU, error) {
	var (
		response *gosnmp.SnmpPacket
		err      error
	)

	if s.bulk {
		response, err = s.snmp.GetBulk([]string{oid}, 0, bulkRows)
	} else {
		response, err = s.snmp.GetNext([]string{oid})
	}

	switch {
	case err != nil && oid == s.root:
		return nil, fmt.Errorf("nothing read: %w", err)
	case err != nil:
		return nil, fmt.Errorf("%w %s: %w", errStopped, oid, err)
	case response.Error == gosnmp.NoError:
		return response.Variables, nil
	case response.Error == gosnmp.NoSuchName || oid == s.root:
		// Some agents answer with an error for a table they do not have.
		return nil, nil
	default:
		return nil, fmt.Errorf("%w: %s after %s", ErrAgent, response.Error, oid)
	}
}

// take visits the rows that follow oid and returns the last one, empty when the subtree ended before it.
func (s *subtree) take(oid string, rows []gosnmp.SnmpPDU) (string, error) {
	if len(rows) == 0 {
		return "", nil
	}

	for _, pdu := range rows {
		switch {
		case pdu.Type == gosnmp.EndOfMibView || pdu.Type == gosnmp.NoSuchObject || pdu.Type == gosnmp.NoSuchInstance:
			return "", nil
		case strings.HasPrefix(pdu.Name, s.root+"."):
		case oid == s.root:
			return "", s.instance()
		default:
			return "", nil
		}

		if s.ordered && CompareOIDs(oid, pdu.Name) >= 0 {
			return "", fmt.Errorf("%w: OID not increasing: %s >= %s", ErrAgent, oid, pdu.Name)
		}

		err := s.visit(pdu)
		if err != nil {
			return "", err
		}

		oid = pdu.Name
	}

	return oid, nil
}

// instance visits root itself, which has nothing under it when it is an instance.
func (s *subtree) instance() error {
	response, err := s.snmp.Get([]string{s.root})
	if err != nil {
		return fmt.Errorf("get %s: %w", s.root, err)
	}

	if response.Error != gosnmp.NoError || len(response.Variables) != 1 || response.Variables[0].Name != s.root {
		return nil
	}

	return s.visit(response.Variables[0])
}
