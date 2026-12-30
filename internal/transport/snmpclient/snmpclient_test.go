package snmpclient_test

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const community = "fixture-ro"

// mib is the agent content, in OID order.
func mib() []gosnmp.SnmpPDU {
	return []gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.1.0", Type: gosnmp.OctetString, Value: []byte("Switch\nrev 2")},
		{Name: ".1.3.6.1.2.1.1.2.0", Type: gosnmp.ObjectIdentifier, Value: ".1.3.6.1.4.1.99999.1"},
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(4200)},
		{Name: ".1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: []byte("sw-test")},
		{Name: ".1.3.6.1.2.1.2.2.1.6.1", Type: gosnmp.OctetString, Value: []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e}},
		{Name: ".1.3.6.1.2.1.4.20.1.1.192.0.2.10", Type: gosnmp.IPAddress, Value: "192.0.2.10"},
		{Name: ".1.3.6.1.2.1.31.1.1.1.6.1", Type: gosnmp.Counter64, Value: uint64(1) << 40},
	}
}

// next returns the first variable after oid, or endOfMibView.
func next(oid string) gosnmp.SnmpPDU {
	for _, pdu := range mib() {
		if snmpclient.CompareOIDs(pdu.Name, oid) > 0 {
			return pdu
		}
	}

	return gosnmp.SnmpPDU{Name: oid, Type: gosnmp.EndOfMibView, Value: nil}
}

func answer(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
	var variables []gosnmp.SnmpPDU

	for _, asked := range request.Variables {
		switch request.PDUType {
		case gosnmp.GetRequest:
			index := slices.IndexFunc(mib(), func(pdu gosnmp.SnmpPDU) bool { return pdu.Name == asked.Name })
			if index < 0 {
				variables = append(variables, gosnmp.SnmpPDU{Name: asked.Name, Type: gosnmp.NoSuchObject, Value: nil})
			} else {
				variables = append(variables, mib()[index])
			}
		case gosnmp.GetNextRequest:
			variables = append(variables, next(asked.Name))
		case gosnmp.GetBulkRequest:
			oid := asked.Name
			for range request.MaxRepetitions {
				pdu := next(oid)
				variables = append(variables, pdu)

				if pdu.Type == gosnmp.EndOfMibView {
					break
				}

				oid = pdu.Name
			}
		case gosnmp.Sequence, gosnmp.GetResponse, gosnmp.SetRequest, gosnmp.Trap, gosnmp.InformRequest,
			gosnmp.SNMPv2Trap, gosnmp.Report:
		}
	}

	return variables
}

// agent answers SNMP v2c requests with the right community on a random local port.
func agent(t *testing.T) uint16 {
	t.Helper()

	return agentWith(t, answer)
}

func agentWith(t *testing.T, respond func(*gosnmp.SnmpPacket) []gosnmp.SnmpPDU) uint16 {
	t.Helper()

	return agentFilling(t, func(request, response *gosnmp.SnmpPacket) { response.Variables = respond(request) })
}

// agentFilling lets fill write the whole response, its error too.
func agentFilling(t *testing.T, fill func(request, response *gosnmp.SnmpPacket)) uint16 {
	t.Helper()

	var config net.ListenConfig

	conn, err := config.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { conn.Close() }) //nolint:errcheck,gosec // Test cleanup.

	go func() {
		decoder := new(gosnmp.GoSNMP)
		decoder.Version = gosnmp.Version2c
		buffer := make([]byte, 65535)

		for {
			size, peer, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				return
			}

			request, decodeErr := decoder.SnmpDecodePacket(buffer[:size])
			if decodeErr != nil || request.Community != community {
				continue
			}

			response := new(gosnmp.SnmpPacket)
			response.Version, response.Community = gosnmp.Version2c, request.Community
			response.PDUType, response.RequestID = gosnmp.GetResponse, request.RequestID
			fill(request, response)

			data, marshalErr := response.MarshalMsg()
			if marshalErr == nil {
				_, _ = conn.WriteTo(data, peer) //nolint:errcheck // A lost answer fails the test by timeout.
			}
		}
	}()

	_, port, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}

	return uint16(number)
}

func dial(port uint16, secret string) *snmpclient.Client {
	return snmpclient.New("127.0.0.1", &snmpclient.Options{
		Community: secret, Timeout: 500 * time.Millisecond, Retries: 0, Port: port,
	})
}

func TestGetConvertsValuesAndSkipsMissingObjects(t *testing.T) {
	t.Parallel()

	client := dial(agent(t), community)

	variables, err := client.Get(t.Context(), ".1.3.6.1.2.1.1.2.0", ".1.3.6.1.2.1.1.5.0", ".1.3.6.1.2.1.1.1.0",
		".1.3.6.1.2.1.1.9.0")
	if err != nil {
		t.Fatal(err)
	}

	lines := make([]string, 0, len(variables))
	for _, variable := range variables {
		lines = append(lines, variable.Snmprec())
	}

	want := []string{
		"1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.99999.1", nameLine,
		"1.3.6.1.2.1.1.1.0|4x|5377697463680a7265762032",
	}
	if !slices.Equal(lines, want) {
		t.Fatalf("Get() = %q; want %q", lines, want)
	}

	if variables[2].Display() != "Switch rev 2" {
		t.Fatalf("Display() = %q", variables[2].Display())
	}
}

// nameLine is the sysName of mib as a snmprec line.
const nameLine = "1.3.6.1.2.1.1.5.0|4|sw-test"

// walked is what a walk of root gives, as snmprec lines.
func walked(t *testing.T, port uint16, root string, bulk bool) ([]string, error) {
	t.Helper()

	var lines []string

	err := dial(port, community).Walk(t.Context(), root, bulk, func(variable snmpclient.Variable) error {
		lines = append(lines, variable.Snmprec())

		return nil
	})

	return lines, err
}

func TestWalkWithGetNextAndGetBulk(t *testing.T) {
	t.Parallel()

	port := agent(t)

	for _, bulk := range []bool{false, true} {
		lines, err := walked(t, port, ".1.3.6.1.2.1", bulk)
		if err != nil {
			t.Fatalf("Walk(bulk %v) error = %v", bulk, err)
		}

		want := []string{
			"1.3.6.1.2.1.1.1.0|4x|5377697463680a7265762032", "1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.99999.1",
			"1.3.6.1.2.1.1.3.0|67|4200", nameLine, "1.3.6.1.2.1.2.2.1.6.1|4x|001a2b3c4d5e",
			"1.3.6.1.2.1.4.20.1.1.192.0.2.10|64|192.0.2.10", "1.3.6.1.2.1.31.1.1.1.6.1|70|1099511627776",
		}
		if !slices.Equal(lines, want) {
			t.Fatalf("Walk(bulk %v) = %q; want %q", bulk, lines, want)
		}
	}
}

// failingAfter answers with rows instances of column, one for each request, and then with an error.
func failingAfter(t *testing.T, column string, rows int) uint16 {
	t.Helper()

	return agentFilling(t, func(request, response *gosnmp.SnmpPacket) {
		asked := request.Variables[0].Name
		for row := 1; row <= rows; row++ {
			if instance := column + "." + strconv.Itoa(row); snmpclient.CompareOIDs(instance, asked) > 0 {
				response.Variables = []gosnmp.SnmpPDU{{Name: instance, Type: gosnmp.Integer, Value: 1}}

				return
			}
		}

		response.Error, response.ErrorIndex = gosnmp.GenErr, 1
		response.Variables = []gosnmp.SnmpPDU{{Name: asked, Type: gosnmp.Null, Value: nil}}
	})
}

// An agent whose table fails halfway answers with an error instead of the next instance: what came before is not
// the whole table. One that fails at once does not have the table, as some answer instead of going on to the next.
func TestWalkTellsTheErrorOfTheAgent(t *testing.T) {
	t.Parallel()

	const column = ".1.3.6.1.2.1.2.2.1.8"

	for name, rows := range map[string]int{"after two rows": 2, "before any": 0} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			port := failingAfter(t, column, rows)

			for _, bulk := range []bool{false, true} {
				lines, err := walked(t, port, column, bulk)
				if len(lines) != rows || errors.Is(err, snmpclient.ErrAgent) != (rows > 0) {
					t.Fatalf(
						"Walk(bulk %v) = %q, %v; want %d rows and an error only after a row",
						bulk,
						lines,
						err,
						rows,
					)
				}
			}
		})
	}
}

// The agent of a D-Link DGS-1510 answers no request that starts at some index of its LLDP table, and gives the
// rows after it to a GETBULK from the start of the table.
func TestUnorderedWalkTakesByGetBulkWhatGetNextDoesNotGive(t *testing.T) {
	t.Parallel()

	const root = ".1.3.6.1.2.1"

	port := agentFilling(t, func(request, response *gosnmp.SnmpPacket) {
		if request.Variables[0].Name == mib()[2].Name {
			response.RequestID++ // The client leaves out what answers no request of its own.
		}

		response.Variables = answer(request)
	})

	_, err := walked(t, port, root, false)
	if err == nil {
		t.Fatal("the agent answers after every index")
	}

	want, err := walked(t, port, root, true)
	if err != nil {
		t.Fatal(err)
	}

	var lines []string

	err = snmpclient.Unordered(dial(port, community)).Walk(t.Context(), root, false,
		func(variable snmpclient.Variable) error {
			if line := variable.Snmprec(); !slices.Contains(lines, line) {
				lines = append(lines, line)
			}

			return nil
		})
	if err != nil || !slices.Equal(lines, want) {
		t.Fatalf("Walk() = %q, %v; want %q", lines, err, want)
	}
}

const (
	typeColumn = ".1.3.6.1.2.1.2.2.1.3"
	typeRows   = 1200
)

// longAgent has typeRows interfaces and counts the requests in asked; bulk writes its answers to GETBULK, which it
// answers well without one.
func longAgent(t *testing.T, asked *atomic.Int32, bulk func(response *gosnmp.SnmpPacket)) uint16 {
	t.Helper()

	return agentFilling(t, func(request, response *gosnmp.SnmpPacket) {
		asked.Add(1)

		count := uint32(1)

		if request.PDUType == gosnmp.GetBulkRequest {
			if bulk != nil {
				bulk(response)

				return
			}

			count = request.MaxRepetitions
		}

		response.Variables = rowsAfter(request.Variables[0].Name, typeColumn, typeRows, count)
	})
}

// An FS IES3110 has an interface for each of its 4095 VLANs, too many to ask for one by one. An agent that does not
// answer GETBULK, or answers it with an error or with nothing, is asked by GETNEXT to the end.
func TestALongWalkTriesGetBulk(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		bulk func(response *gosnmp.SnmpPacket)
		most int32
	}{
		"answered": {bulk: nil, most: 520},
		"silent":   {bulk: func(response *gosnmp.SnmpPacket) { response.RequestID++ }, most: typeRows + 2},
		"refused":  {bulk: func(response *gosnmp.SnmpPacket) { response.Error = gosnmp.TooBig }, most: typeRows + 2},
		"empty":    {bulk: func(*gosnmp.SnmpPacket) {}, most: typeRows + 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var asked atomic.Int32

			client := dial(longAgent(t, &asked, test.bulk), community)
			for _, walker := range []snmpclient.Agent{client, snmpclient.Unordered(client)} {
				asked.Store(0)

				table := map[string]bool{}

				err := walker.Walk(t.Context(), typeColumn, false, func(variable snmpclient.Variable) error {
					table[variable.OID] = true

					return nil
				})
				if err != nil || len(table) != typeRows || asked.Load() > test.most {
					t.Errorf("walk of %d rows gave %d in %d requests, %v; want at most %d", typeRows, len(table),
						asked.Load(), err, test.most)
				}
			}
		})
	}
}

// rowsAfter answers with up to count of the rows of column that follow the OID asked, and with the end of the MIB
// after the last one.
func rowsAfter(asked, column string, rows int, count uint32) []gosnmp.SnmpPDU {
	last := 0
	if index, found := strings.CutPrefix(asked, column+"."); found {
		last, _ = strconv.Atoi(index) //nolint:errcheck // The client asks for the rows it got.
	}

	var variables []gosnmp.SnmpPDU

	for row := last + 1; row <= rows && len(variables) < int(count); row++ {
		variables = append(variables, gosnmp.SnmpPDU{
			Name: column + "." + strconv.Itoa(row), Type: gosnmp.Integer, Value: 135,
		})
	}

	if len(variables) < int(count) {
		variables = append(variables, gosnmp.SnmpPDU{Name: asked, Type: gosnmp.EndOfMibView, Value: nil})
	}

	return variables
}

// The walk of an instance gives the instance, as that of net-snmp does.
func TestWalkOfAnInstance(t *testing.T) {
	t.Parallel()

	port := agent(t)

	for _, bulk := range []bool{false, true} {
		for oid, want := range map[string][]string{
			"1.3.6.1.2.1.1.5.0":     {nameLine},
			".1.3.6.1.2.1.1.9":      nil,
			".1.3.6.1.2.1.31.1.1.2": nil,
		} {
			lines, err := walked(t, port, oid, bulk)
			if err != nil || !slices.Equal(lines, want) {
				t.Errorf("Walk(%s, bulk %v) = %q, %v; want %q", oid, bulk, lines, err, want)
			}
		}
	}
}

func TestWrongCommunityTimesOut(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	_, err := dial(agent(t), "wrong").Get(ctx, ".1.3.6.1.2.1.1.5.0")
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Get() with a wrong community error = %v; want an SNMP timeout", err)
	}
}

func TestTextDecodesUTF8AndBytesKeepsOctets(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		variable snmpclient.Variable
		text     string
		bytes    []byte
	}{
		// "Bandeja vacía" in UTF-8, which net-snmp writes in hexadecimal.
		{
			variable: snmpclient.Variable{OID: "1", Type: snmpclient.TagHexString, Value: "42616e64656a6120766163c3ad61"},
			text:     "Bandeja vacía", bytes: []byte("Bandeja vacía"),
		},
		// A MAC address is not text: it stays in hexadecimal.
		{
			variable: snmpclient.Variable{OID: "2", Type: snmpclient.TagHexString, Value: "001a2b3c4d5e"},
			text:     "001a2b3c4d5e", bytes: []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e},
		},
		// A bit string whose only byte is printable arrives as text: a space is the third bit set.
		{
			variable: snmpclient.Variable{OID: "3", Type: snmpclient.TagString, Value: " "},
			text:     " ", bytes: []byte{0x20},
		},
	} {
		if got := test.variable.Text(); got != test.text {
			t.Errorf("Text of %s = %q, want %q", test.variable.OID, got, test.text)
		}

		if got := test.variable.Bytes(); !slices.Equal(got, test.bytes) {
			t.Errorf("Bytes of %s = %x, want %x", test.variable.OID, got, test.bytes)
		}
	}
}

func TestCompareOIDsOrdersArcsAsNumbers(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		left, right string
		want        int
	}{
		{left: "1.3.6.1.9", right: "1.3.6.1.10", want: -1},
		{left: ".1.3.6.1.2", right: "1.3.6.1.2", want: 0},
		{left: "1.3.6", right: "1.3.6.1", want: -1},
		{left: "1.007", right: "1.7", want: 0},
		// An arc beyond int64, as in some vendor tables.
		{left: "1.99999999999999999999", right: "1.100000000000000000000", want: -1},
		{left: "2", right: "1.3", want: 1},
	} {
		if got := snmpclient.CompareOIDs(test.left, test.right); got != test.want {
			t.Errorf("CompareOIDs(%q, %q) = %d, want %d", test.left, test.right, got, test.want)
		}
	}
}

func TestOutOfOrderLLDPTable(t *testing.T) {
	t.Parallel()

	const root = ".1.0.8802.1.1.2.1.4.1.1"

	values := []gosnmp.SnmpPDU{
		{Name: root + ".9.200.1.1", Type: gosnmp.OctetString, Value: []byte("camera-a")},
		{Name: root + ".9.100.2.1", Type: gosnmp.OctetString, Value: []byte("camera-b")},
	}
	port := agentWith(t, func(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
		asked := request.Variables[0].Name
		if asked == root {
			return values[:1]
		}

		if asked == values[0].Name {
			return values[1:]
		}

		return []gosnmp.SnmpPDU{{Name: asked, Type: gosnmp.EndOfMibView, Value: nil}}
	})

	table, err := snmpclient.ReadTable(t.Context(), snmpclient.Unordered(dial(port, community)), root)
	if err != nil {
		t.Fatal(err)
	}

	if table.Text("200.1.1", "9") != "camera-a" || table.Text("100.2.1", "9") != "camera-b" {
		t.Fatalf("lost LLDP rows: %v", table)
	}
}

// A forwarding table walked out of order, as a TP-Link SG3428 does now and then, through the wrappers the
// network functions put around the client.
func TestUnorderedAgentTakesAForwardingTableOutOfOrder(t *testing.T) {
	t.Parallel()

	const root = ".1.3.6.1.2.1.17.7.1.2.2.1.2"

	values := []gosnmp.SnmpPDU{
		{Name: root + ".1.64.141.92.214.14.4", Type: gosnmp.Integer, Value: 9},
		{Name: root + ".1.12.196.122.157.24.129", Type: gosnmp.Integer, Value: 5},
	}
	port := agentWith(t, func(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
		switch request.Variables[0].Name {
		case root:
			return values[:1]
		case values[0].Name:
			return values[1:]
		default:
			return []gosnmp.SnmpPDU{{Name: request.Variables[0].Name, Type: gosnmp.EndOfMibView, Value: nil}}
		}
	})

	var seen []string

	err := snmpclient.Refreshed(snmpclient.Unordered(dial(port, community))).Walk(t.Context(), root, false,
		func(variable snmpclient.Variable) error {
			seen = append(seen, variable.Value)

			return nil
		})
	if err != nil || !slices.Equal(seen, []string{"9", "5"}) {
		t.Fatalf("unordered walk = %v, %v", seen, err)
	}
}

// The forwarding table changes during the first walk, whose agent goes back to the index it just gave; the
// second walk takes it whole.
func TestUnorderedWalkTakesAgainATableThatChanged(t *testing.T) {
	t.Parallel()

	const root = ".1.3.6.1.2.1.17.7.1.2.2.1.2"

	values := []gosnmp.SnmpPDU{
		{Name: root + ".1.64.141.92.214.14.4", Type: gosnmp.Integer, Value: 9},
		{Name: root + ".1.12.196.122.157.24.129", Type: gosnmp.Integer, Value: 5},
	}

	var walks atomic.Int32

	port := agentWith(t, func(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
		switch request.Variables[0].Name {
		case root:
			walks.Add(1)

			return values[:1]
		case values[0].Name:
			if walks.Load() == 1 {
				return values[:1]
			}

			return values[1:]
		default:
			return []gosnmp.SnmpPDU{{Name: request.Variables[0].Name, Type: gosnmp.EndOfMibView, Value: nil}}
		}
	})

	seen := map[string]bool{}

	err := snmpclient.Unordered(dial(port, community)).Walk(t.Context(), root, false,
		func(variable snmpclient.Variable) error {
			seen[variable.Value] = true

			return nil
		})
	if err != nil || len(seen) != len(values) || walks.Load() != 2 {
		t.Fatalf("walk of a table that changed = %v, %v after %d walks", seen, err, walks.Load())
	}
}

func TestUnorderedWalkRefusesCyclesAndPreservesOrderedChecks(t *testing.T) {
	t.Parallel()

	const root = ".1.0.8802.1.1.2.1.4.1.1"

	values := []gosnmp.SnmpPDU{
		{Name: root + ".9.200.1.1", Type: gosnmp.OctetString, Value: []byte("camera-a")},
		{Name: root + ".9.100.2.1", Type: gosnmp.OctetString, Value: []byte("camera-b")},
	}
	port := agentWith(t, func(request *gosnmp.SnmpPacket) []gosnmp.SnmpPDU {
		if request.Variables[0].Name == values[0].Name {
			return values[1:]
		}

		return values[:1]
	})
	client := dial(port, community)

	_, err := snmpclient.ReadTable(t.Context(), snmpclient.Unordered(client), root)
	if !errors.Is(err, snmpclient.ErrAgent) {
		t.Fatalf("cycle error = %v", err)
	}

	_, err = snmpclient.ReadTable(t.Context(), client, root)
	if err == nil {
		t.Fatal("ordinary walks must still reject non-increasing OIDs")
	}
}

// sleepyTable stands for a TP-Link SG2210MP 4.20 that sat idle: the first walk of its forwarding table gets
// the last row only; the walks after it get every row.
type sleepyTable struct {
	rows  []snmpclient.Variable
	walks int
}

func (*sleepyTable) Get(context.Context, ...string) ([]snmpclient.Variable, error) { return nil, nil }

func (s *sleepyTable) Walk(_ context.Context, _ string, _ bool, each func(snmpclient.Variable) error) error {
	s.walks++

	rows := s.rows
	if s.walks == 1 {
		rows = rows[len(rows)-1:]
	}

	for _, row := range rows {
		err := each(row)
		if err != nil {
			return err
		}
	}

	return nil
}

func TestRefreshedWalksAfterAskingOnce(t *testing.T) {
	t.Parallel()

	const root = ".1.3.6.1.2.1.17.7.1.2.2.1.2"

	agent := &sleepyTable{rows: []snmpclient.Variable{
		{OID: root[1:] + ".1.0.0.94.0.83.1", Type: snmpclient.TagInteger, Value: "1"},
		{OID: root[1:] + ".1.0.0.94.0.83.2", Type: snmpclient.TagInteger, Value: "2"},
		{OID: root[1:] + ".1.0.0.94.0.83.3", Type: snmpclient.TagInteger, Value: "9"},
	}, walks: 0}

	var seen []string

	err := snmpclient.Refreshed(agent).Walk(t.Context(), root, false, func(variable snmpclient.Variable) error {
		seen = append(seen, variable.Value)

		return nil
	})
	if err != nil || !slices.Equal(seen, []string{"1", "2", "9"}) || agent.walks != 2 {
		t.Fatalf("refreshed walk = %q, %v after %d walks; want every row after a first request", seen, err,
			agent.walks)
	}
}

// The address of a device may carry the port of its web, which is not that of its agent.
func TestAnAddressWithAPortIsAskedAtThatOfTheAgent(t *testing.T) {
	t.Parallel()

	client := snmpclient.New("127.0.0.1:8443", &snmpclient.Options{
		Community: community, Timeout: 500 * time.Millisecond, Retries: 0, Port: agent(t),
	})

	variables, err := client.Get(t.Context(), ".1.3.6.1.2.1.1.5.0")
	if err != nil || len(variables) != 1 {
		t.Fatalf("Get = %v, %v", variables, err)
	}
}

// An IPv6 address may come in brackets, with the port of the web or without one.
func TestAnIPv6AddressMayComeInBrackets(t *testing.T) {
	t.Parallel()

	for _, host := range []string{"::1", "[::1]", "[::1]:8443"} {
		client := snmpclient.New(host, &snmpclient.Options{
			Community: community, Timeout: 50 * time.Millisecond, Retries: 0, Port: 1,
		})

		// Nothing answers there: what is wrong must not be the address.
		_, err := client.Get(t.Context(), ".1.3.6.1.2.1.1.5.0")
		if err == nil || strings.Contains(err.Error(), "lookup") || strings.Contains(err.Error(), "too many colons") ||
			strings.Contains(err.Error(), "missing port") {
			t.Errorf("Get of %s = %v", host, err)
		}
	}
}
