package network

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	poisonAuditFn = "poison-audit"
	testPoisoner  = "192.0.2.66"
	// testFarPoisoner answers from beyond the networks of this host, where ARP does not reach.
	testFarPoisoner = "198.51.100.7"
	nameAnswerWait  = 300 * time.Millisecond
)

func (a *audit) poison(args map[string]any) (string, error) {
	a.t.Helper()

	return a.function(poisonAuditFn, args)
}

func TestPoisonAuditReportsHostsThatAnswerForAnyName(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.answers = []string{"192.0.2.50 00:00:5e:00:53:01 eth0", testPoisoner + " " + testRogueMAC + " eth0"}

	poisoner, far := netip.MustParseAddr(testPoisoner), netip.MustParseAddr(testFarPoisoner)
	audit.probe.answers = []nameAnswer{
		{iface: testInterface, protocol: protocolMDNS, from: poisoner},
		{iface: testInterface, protocol: protocolLLMNR, from: poisoner},
		{iface: testInterface, protocol: protocolNBTNS, from: poisoner},
		{iface: testInterface, protocol: protocolLLMNR, from: far},
	}
	audit.probe.notes = []string{"eth0: mDNS answers sent to the group are not heard: address already in use"}

	output, err := audit.poison(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	var report poisonReport

	err = json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}

	findings := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		findings = append(findings, strings.Join([]string{item.Severity, item.Problem, item.MAC, item.Detail}, " "))
	}

	want := []string{
		"alert name-poison|192.0.2.66 " + testRogueMAC + " answers LLMNR, NBT-NS and mDNS queries for names no " +
			"host holds",
		"alert name-poison|198.51.100.7  answers LLMNR queries for names no host holds",
	}
	if !slices.Equal(findings, want) || report.Alerts != 2 {
		t.Errorf("findings = %q; want %q\n%s", findings, want, output)
	}

	// Only the poisoner on the network of this host is asked by ARP; the sources are this host's address.
	wantSource := nameSource{
		iface: testInterface, addr: netip.MustParseAddr(testOwnAddress), broadcast: netip.MustParseAddr("192.0.2.255"),
	}
	if !slices.Equal(audit.knocked, []netip.Addr{poisoner}) || !slices.Equal(audit.sources, []nameSource{wantSource}) {
		t.Errorf("knocked %v, asked from %+v", audit.knocked, audit.sources)
	}

	if !slices.Equal(report.Notes, []string{
		"eth0: names no host holds asked by LLMNR, NBT-NS and mDNS from 192.0.2.1", audit.probe.notes[0],
	}) {
		t.Errorf("notes = %q", report.Notes)
	}

	// Now that the ARP table holds the poisoner, nobody is asked by ARP again.
	output, err = audit.poison(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || len(audit.knocked) != 1 ||
		!strings.Contains(output, "alert     name-poison  192.0.2.66    "+testRogueMAC) {
		t.Fatalf("strict = %v, knocked %v\n%s", err, audit.knocked, output)
	}
}

func TestPoisonAuditFindsNothingWhereNobodyAnswers(t *testing.T) {
	t.Parallel()

	// A /32 has no broadcast address to ask by NBT-NS.
	audit := newAudit(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{
		name: "eth2", mac: testOtherMAC, addrs: addrList("198.51.100.1"),
		nets: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")},
	}}

	output, err := audit.poison(map[string]any{paramStrict: true})
	if err != nil || audit.knocked != nil || len(audit.sources) != 2 || audit.sources[1].broadcast.IsValid() ||
		!strings.Contains(output, "eth2: names no host holds asked by LLMNR and mDNS from 198.51.100.1") ||
		!strings.Contains(output, "no finding") {
		t.Fatalf("clean LAN = %v, knocked %v, sources %+v\n%s", err, audit.knocked, audit.sources, output)
	}

	_, err = audit.poison(map[string]any{paramDuration: "31s"})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("duration 31s = %v", err)
	}
}

func TestNetbiosEncodeFollowsRFC1001(t *testing.T) {
	t.Parallel()

	// The example of RFC 1001, 14.1: FRED padded with spaces, for the file server service.
	if got := netbiosEncode("FRED"); got != "EGFCEFEECACACACACACACACACACACACA" {
		t.Errorf("netbiosEncode(FRED) = %s", got)
	}
}

// response is a response with the counts of questions and answer records given, and the body that follows
// the header.
func response(questions, records uint16, body ...[]byte) []byte {
	message := nameHeader(0, dnsResponse)
	binary.BigEndian.PutUint16(message[offsetQuestions:], questions)
	binary.BigEndian.PutUint16(message[offsetAnswers:], records)

	return slices.Concat(append([][]byte{message}, body...)...)
}

// addressRecord ends an answer record that gives the poisoner's address, after its name.
func addressRecord() []byte {
	addr := netip.MustParseAddr(testPoisoner).As4()

	return append([]byte{0, dnsTypeA, 0, dnsClassIN, 0, 0, 0, 120, 0, net.IPv4len}, addr[:]...)
}

// fakeResponder answers the first query it gets as a poisoner does, with an answer record for the name the
// question asks, sent to where reply says. It also sends to the group the query it got, as multicast loops it
// back, which is no answer.
func fakeResponder(t *testing.T, reply func(from net.Addr) net.Addr, group net.Addr) (net.PacketConn, chan []byte) {
	t.Helper()

	conn, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // Test cleanup.

	got := make(chan []byte, 1)

	go func() {
		buffer := make([]byte, mdnsLongest)

		size, from, readErr := conn.ReadFrom(buffer)
		if readErr != nil {
			close(got)

			return
		}

		query := slices.Clone(buffer[:size])
		got <- query

		answer := response(1, 1, query[dnsHeader:], []byte{namePointer, dnsHeader}, addressRecord())

		// What is too short to be a response is no answer either.
		_, _ = conn.WriteTo(query, group)                      //nolint:errcheck // Test server.
		_, _ = conn.WriteTo(answer[:dnsHeader-1], reply(from)) //nolint:errcheck // Test server.
		_, _ = conn.WriteTo(answer, reply(from))               //nolint:errcheck // Test server.
	}()

	return conn, got
}

func TestNameAskerHearsWhoAnswersForTheNames(t *testing.T) {
	t.Parallel()

	group, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = group.Close() }) //nolint:errcheck // Test cleanup; the asker closes it first.

	back := func(from net.Addr) net.Addr { return from }
	llmnr, llmnrQuery := fakeResponder(t, back, group.LocalAddr())
	nbns, nbnsSent := fakeResponder(t, back, group.LocalAddr())
	// The mDNS responder answers to the group, as Responder does, not to the port that asked.
	mdns, mdnsSent := fakeResponder(t, func(net.Addr) net.Addr { return group.LocalAddr() }, group.LocalAddr())

	loopback := netip.MustParseAddr("127.0.0.1")
	asker := &nameAsker{
		wait: sleep.For, group: func(string) (net.PacketConn, error) { return group, nil },
		llmnr: addrPort(t, llmnr), mdns: addrPort(t, mdns), nbns: addrPort(t, nbns).Port(),
	}

	probe, err := asker.ask(t.Context(), []nameSource{{iface: "lo", addr: loopback, broadcast: loopback}},
		nameAnswerWait)
	if err != nil {
		t.Fatal(err)
	}

	want := []nameAnswer{
		{iface: "lo", protocol: protocolLLMNR, from: loopback},
		{iface: "lo", protocol: protocolNBTNS, from: loopback},
		{iface: "lo", protocol: protocolMDNS, from: loopback},
	}

	slices.SortFunc(
		probe.answers,
		func(left, right nameAnswer) int { return strings.Compare(left.protocol, right.protocol) },
	)

	if !slices.Equal(probe.answers, want) || probe.notes != nil {
		t.Errorf("answers = %+v, notes %q; want %+v", probe.answers, probe.notes, want)
	}

	checkQueries(t, <-llmnrQuery, <-nbnsSent, <-mdnsSent)
}

// checkQueries checks the queries as the poisoners read them: Responder answers an LLMNR query whose flags
// are 0, an NBT-NS query whose flags are 0x0110, and queries that end with type A and class IN.
func checkQueries(t *testing.T, llmnr, nbns, mdns []byte) {
	t.Helper()

	typeAClassIN := []byte{0, dnsTypeA, 0, dnsClassIN}

	if len(llmnr) != dnsHeader+1+nameLength+1+len(typeAClassIN) ||
		binary.BigEndian.Uint16(llmnr[offsetDNSFlag:]) != 0 || llmnr[dnsHeader] != nameLength ||
		!bytes.HasSuffix(llmnr, typeAClassIN) {
		t.Errorf("LLMNR query = %q", llmnr)
	}

	if binary.BigEndian.Uint16(nbns[offsetDNSFlag:]) != nbnsQueryFlags || nbns[dnsHeader] != netbiosEncoded ||
		!bytes.HasSuffix(nbns, []byte{0, 0, nbnsTypeNB, 0, dnsClassIN}) {
		t.Errorf("NBT-NS query = %q", nbns)
	}

	if binary.BigEndian.Uint16(mdns) != 0 || !bytes.HasSuffix(mdns, append([]byte(mdnsDomain), typeAClassIN...)) {
		t.Errorf("mDNS query = %q", mdns)
	}
}

func addrPort(t *testing.T, conn net.PacketConn) netip.AddrPort {
	t.Helper()

	addr, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	return addr
}

func TestNameAskerGoesOnWithoutTheGroup(t *testing.T) {
	t.Parallel()

	nobody := netip.MustParseAddrPort("127.0.0.1:9")
	asker := &nameAsker{
		wait: sleep.For, group: func(string) (net.PacketConn, error) { return nil, errNoCapture },
		llmnr: nobody, mdns: nobody, nbns: nobody.Port(),
	}

	probe, err := asker.ask(t.Context(), []nameSource{
		{iface: "lo", addr: netip.MustParseAddr("127.0.0.1"), broadcast: netip.Addr{}},
	}, nameAnswerWait)
	if err != nil || probe.answers != nil || len(probe.notes) != 1 ||
		!strings.HasPrefix(probe.notes[0], "lo: mDNS answers sent to the group are not heard: ") {
		t.Fatalf("without the group = %+v, %v", probe, err)
	}
}

func TestMatchAnswersNeedsARecordForTheName(t *testing.T) {
	t.Parallel()

	name := randomName()
	asked := []askedName{{iface: testInterface, protocol: protocolMDNS, owner: name + ".local"}}
	question := nameQuestion(0, name, mdnsDomain)[dnsHeader:]
	owner := question[:len(question)-questionTail]
	from := netip.MustParseAddr(testPoisoner)

	for text, message := range map[string][]byte{
		"a pointer to the question":      response(1, 1, question, []byte{namePointer, dnsHeader}, addressRecord()),
		"the name copied, in upper case": response(0, 1, bytes.ToUpper(owner), addressRecord()),
	} {
		answers := matchAnswers(asked, []heardReply{{from: from, message: message}})
		if !slices.Equal(answers, []nameAnswer{{iface: testInterface, protocol: protocolMDNS, from: from}}) {
			t.Errorf("%s: answers = %+v", text, answers)
		}
	}

	// Some mDNS responders answer any query with their own name, repeating the question.
	for text, message := range map[string][]byte{
		"its own name":         response(1, 1, question, []byte("\x0aprinter-a1\x05local\x00"), addressRecord()),
		"the question alone":   response(1, 0, question),
		"a pointer that loops": response(1, 1, []byte{namePointer, dnsHeader}),
		"a record cut short":   response(1, 1, question, owner),
		"no header":            question,
	} {
		if answers := matchAnswers(asked, []heardReply{{from: from, message: message}}); answers != nil {
			t.Errorf("%s: answers = %+v", text, answers)
		}
	}
}
