package network

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	poisonAuditFn = "poison-audit"
	testPoisoner  = "192.0.2.66"
	// testPoisoner6 is the link-local address of the poisoner, made from its MAC address, testRogueMAC.
	testPoisoner6 = "fe80::200:5eff:fe00:5366"
	// testFarPoisoner answers from beyond the networks of this host, where ARP does not reach.
	testFarPoisoner = "198.51.100.7"
	nameAnswerWait  = 300 * time.Millisecond
	// The parts of a DNS message (RFC 1035, 4.1): the counts of questions and answer records in the header, the
	// type and class that end a question, and the first byte of a pointer to a name earlier in the message.
	offsetQuestions = 4
	offsetAnswers   = 6
	questionTail    = 4
	namePointer     = 0xc0
	dnsTypeA        = byte(dnsmessage.TypeA)
	dnsTypeAAAA     = byte(dnsmessage.TypeAAAA)
	dnsClassIN      = byte(dnsmessage.ClassINET)
	// nbnsQueryFlags are those of the broadcast name query Windows sends, with recursion desired (RFC 1002).
	nbnsQueryFlags = 0x0110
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

	poisoner := netip.MustParseAddr(testPoisoner)
	audit.probe.answers = poisonAnswers()
	audit.probe.notes = []string{"eth0: IPv4 mDNS answers sent to the group are not heard: address already in use"}

	output, err := audit.poison(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	var report lanReport

	decode(t, output, &report)

	findings := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		findings = append(findings, strings.Join([]string{item.Severity, item.Problem, item.MAC, item.Detail}, " "))
	}

	wpadDetail := " queries for wpad, which draws the web traffic of the hosts that take it as their proxy"

	want := []string{
		"alert name-poison|192.0.2.66 " + testRogueMAC + " answers LLMNR, NBT-NS and mDNS queries for names no " +
			"host holds; answers NBT-NS" + wpadDetail,
		"alert name-poison|198.51.100.7  answers LLMNR queries for names no host holds",
		"alert name-poison|" + testPoisoner6 + " " + testRogueMAC + " answers LLMNR" + wpadDetail,
	}
	if !slices.Equal(findings, want) || report.Alerts != 3 {
		t.Errorf("findings = %q; want %q\n%s", findings, want, output)
	}

	// Only the poisoner on the network of this host is asked by ARP; the sources are this host's address and
	// its link-local address.
	wantSources := []nameSource{
		{
			iface: testInterface, addr: netip.MustParseAddr(testOwnAddress),
			broadcast: netip.MustParseAddr("192.0.2.255"),
		},
		{iface: testInterface, addr: netip.MustParseAddr(testOwnLink + "%" + testInterface), broadcast: netip.Addr{}},
	}
	if !slices.Equal(audit.knocked, []netip.Addr{poisoner}) || !slices.Equal(audit.sources, wantSources) {
		t.Errorf("knocked %v, asked from %+v", audit.knocked, audit.sources)
	}

	if !slices.Equal(report.Notes, []string{
		"eth0: names no host holds and wpad asked by LLMNR, NBT-NS and mDNS from 192.0.2.1",
		"eth0: names no host holds and wpad asked by LLMNR and mDNS from fe80::fe%eth0", audit.probe.notes[0],
	}) {
		t.Errorf("notes = %q", report.Notes)
	}

	// Now that the ARP table holds the poisoner, nobody is asked by ARP again.
	output, err = audit.poison(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || len(audit.knocked) != 1 ||
		!strings.Contains(output, "alert     name-poison  192.0.2.66                "+testRogueMAC) {
		t.Fatalf("strict = %v, knocked %v\n%s", err, audit.knocked, output)
	}
}

// poisonAnswers are the answers of a poisoner on the network of this host, also over IPv6 from a link-local
// address made from its MAC address, and of one beyond it.
func poisonAnswers() []nameAnswer {
	poisoner, far := netip.MustParseAddr(testPoisoner), netip.MustParseAddr(testFarPoisoner)
	poisoner6 := netip.MustParseAddr(testPoisoner6)

	return []nameAnswer{
		{iface: testInterface, protocol: protocolMDNS, from: poisoner, wpad: false},
		{iface: testInterface, protocol: protocolLLMNR, from: poisoner, wpad: false},
		{iface: testInterface, protocol: protocolNBTNS, from: poisoner, wpad: false},
		{iface: testInterface, protocol: protocolNBTNS, from: poisoner, wpad: true},
		{iface: testInterface, protocol: protocolLLMNR, from: far, wpad: false},
		{iface: testInterface, protocol: protocolLLMNR, from: poisoner6, wpad: true},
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
	if err != nil || audit.knocked != nil || len(audit.sources) != 3 || audit.sources[2].broadcast.IsValid() ||
		!strings.Contains(output, "eth2: names no host holds and wpad asked by LLMNR and mDNS from 198.51.100.1") ||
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
	message := make([]byte, dnsHeader)
	binary.BigEndian.PutUint16(message[offsetDNSFlag:], dnsResponse)
	binary.BigEndian.PutUint16(message[offsetQuestions:], questions)
	binary.BigEndian.PutUint16(message[offsetAnswers:], records)

	return slices.Concat(append([][]byte{message}, body...)...)
}

// packedQuestion is the question of a message that asks for the records of kind of name.
func packedQuestion(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()

	message := nameQuestion(name, kind)

	packed, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}

	return packed[dnsHeader:]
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
		wait: sleep.For, group: func(string, string) (net.PacketConn, error) { return group, nil },
		llmnr: addrPort(t, llmnr), mdns: addrPort(t, mdns), nbns: addrPort(t, nbns).Port(),
		llmnr6: netip.AddrPort{}, mdns6: netip.AddrPort{},
	}

	probe, err := asker.ask(t.Context(), []nameSource{{iface: "lo", addr: loopback, broadcast: loopback}},
		nameAnswerWait)
	if err != nil {
		t.Fatal(err)
	}

	want := []nameAnswer{
		{iface: "lo", protocol: protocolLLMNR, from: loopback, wpad: false},
		{iface: "lo", protocol: protocolNBTNS, from: loopback, wpad: false},
		{iface: "lo", protocol: protocolMDNS, from: loopback, wpad: false},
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

	if binary.BigEndian.Uint16(mdns) != 0 || !bytes.HasSuffix(mdns, append([]byte("\x05local\x00"), typeAClassIN...)) {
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
		wait: sleep.For, group: func(string, string) (net.PacketConn, error) { return nil, errNoCapture },
		llmnr: nobody, mdns: nobody, nbns: nobody.Port(), llmnr6: nobody, mdns6: nobody,
	}

	probe, err := asker.ask(t.Context(), []nameSource{
		{iface: "lo", addr: netip.MustParseAddr("127.0.0.1"), broadcast: netip.Addr{}},
	}, nameAnswerWait)
	if err != nil || probe.answers != nil || len(probe.notes) != 1 ||
		!strings.HasPrefix(probe.notes[0], "lo: IPv4 mDNS answers sent to the group are not heard: ") {
		t.Fatalf("without the group = %+v, %v", probe, err)
	}
}

func TestMatchAnswersNeedsARecordForTheName(t *testing.T) {
	t.Parallel()

	name := randomName()
	asked := []askedName{{iface: testInterface, protocol: protocolMDNS, owner: name + ".local", wpad: false}}
	question := packedQuestion(t, name+mdnsDomain, dnsmessage.TypeA)
	owner := question[:len(question)-questionTail]
	from := netip.MustParseAddr(testPoisoner)

	for text, message := range map[string][]byte{
		"a pointer to the question":      response(1, 1, question, []byte{namePointer, dnsHeader}, addressRecord()),
		"the name copied, in upper case": response(0, 1, bytes.ToUpper(owner), addressRecord()),
	} {
		answers := matchAnswers(asked, []heardReply{{from: from, iface: "eth9", message: message}})
		if !slices.Equal(answers, []nameAnswer{
			{iface: testInterface, protocol: protocolMDNS, from: from, wpad: false},
		}) {
			t.Errorf("%s: answers = %+v", text, answers)
		}
	}

	// A name the parser refuses does not hide the record after it.
	dotted := []byte("\x0aprinter.a1\x05local\x00")
	message := response(1, 2, question, dotted, addressRecord(), owner, addressRecord())

	if answers := matchAnswers(asked, []heardReply{{from: from, iface: "eth9", message: message}}); len(answers) != 1 {
		t.Errorf("after a name with a dot in a label: answers = %+v", answers)
	}

	// Some mDNS responders answer any query with their own name, repeating the question.
	for text, message := range map[string][]byte{
		"its own name":         response(1, 1, question, []byte("\x0aprinter-a1\x05local\x00"), addressRecord()),
		"the question alone":   response(1, 0, question),
		"a pointer that loops": response(1, 1, []byte{namePointer, dnsHeader}),
		"a record cut short":   response(1, 1, question, owner),
		"no header":            question,
	} {
		reply := heardReply{from: from, iface: testInterface, message: message}
		if answers := matchAnswers(asked, []heardReply{reply}); answers != nil {
			t.Errorf("%s: answers = %+v", text, answers)
		}
	}
}

// Every interface asks for wpad, so an answer for it counts only on the interface that heard it.
func TestMatchAnswersTakesWpadOnTheInterfaceThatHeardIt(t *testing.T) {
	t.Parallel()

	const otherInterface = "eth1"

	asked := []askedName{
		{iface: testInterface, protocol: protocolLLMNR, owner: wpadName, wpad: true},
		{iface: otherInterface, protocol: protocolLLMNR, owner: wpadName, wpad: true},
	}
	question := packedQuestion(t, wpadName, dnsmessage.TypeAAAA)
	from := netip.MustParseAddr(testPoisoner6)
	reply := heardReply{
		from:    from,
		iface:   otherInterface,
		message: response(1, 1, question, []byte{namePointer, dnsHeader}, addressRecord()),
	}

	answers := matchAnswers(asked, []heardReply{reply})
	if !slices.Equal(answers, []nameAnswer{{iface: otherInterface, protocol: protocolLLMNR, from: from, wpad: true}}) {
		t.Errorf("answers = %+v", answers)
	}
}

func TestEUI64MACReadsTheMACAddressOfAnIPv6Address(t *testing.T) {
	t.Parallel()

	for addr, want := range map[string]string{
		testPoisoner6:                  testRogueMAC,
		"2001:db8::200:5eff:fe00:5366": testRogueMAC,
		"fe80::1":                      "",
		"fe80::a1b2:c3d4:e5f6:789":     "",
		testPoisoner:                   "",
	} {
		if got := eui64MAC(netip.MustParseAddr(addr)); got != want {
			t.Errorf("eui64MAC(%s) = %q; want %q", addr, got, want)
		}
	}
}

// From an IPv6 source the asker asks the IPv6 groups by LLMNR and mDNS for IPv6 addresses, and never by
// NBT-NS; a responder that answers for wpad answers.
func TestNameAskerAsksOverIPv6(t *testing.T) {
	t.Parallel()

	loopback := netip.MustParseAddr("::1")

	responder, err := new(net.ListenConfig).ListenPacket(t.Context(), udp6, "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}

	t.Cleanup(func() { _ = responder.Close() }) //nolint:errcheck // Test cleanup.

	go answerWpad(responder)

	nobody := netip.MustParseAddrPort("127.0.0.1:9")
	asker := &nameAsker{
		wait: sleep.For, group: func(string, string) (net.PacketConn, error) { return nil, errNoCapture },
		llmnr: nobody, mdns: nobody, nbns: nobody.Port(), llmnr6: addrPort(t, responder),
		mdns6: netip.AddrPortFrom(loopback, 9),
	}

	probe, err := asker.ask(t.Context(), []nameSource{{iface: "lo", addr: loopback, broadcast: netip.Addr{}}},
		nameAnswerWait)
	if err != nil || !slices.Equal(probe.answers, []nameAnswer{
		{iface: "lo", protocol: protocolLLMNR, from: loopback, wpad: true},
	}) || len(probe.notes) != 1 || !strings.HasPrefix(probe.notes[0], "lo: IPv6 mDNS answers") {
		t.Fatalf("over IPv6 = %+v, %v", probe, err)
	}
}

// answerWpad answers the queries for wpad, of IPv6 addresses, that reach conn, until it closes.
func answerWpad(conn net.PacketConn) {
	buffer := make([]byte, mdnsLongest)

	for {
		size, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return
		}

		query := buffer[:size]
		if size <= dnsHeader || !bytes.HasSuffix(query, []byte{0, dnsTypeAAAA, 0, dnsClassIN}) ||
			!bytes.Contains(query, []byte("\x04wpad\x00")) {
			continue
		}

		answer := response(1, 1, query[dnsHeader:], []byte{namePointer, dnsHeader}, addressRecord())
		_, _ = conn.WriteTo(answer, from) //nolint:errcheck // Test server.
	}
}

// An IPv4 link-local address comes before the IPv6 one, which is the address to ask over IPv6 from.
func TestPoisonAuditAsksOverIPv6WithAnIPv4LinkLocalAddress(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{
		name: "eth3", mac: "00:00:5e:00:53:fd", addrs: addrList("169.254.7.7", "fe80::fd"),
		nets: []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16")},
	}}

	output, err := audit.poison(map[string]any{})
	if err != nil {
		t.Fatalf("poison-audit = %v\n%s", err, output)
	}

	if !slices.ContainsFunc(audit.sources, func(source nameSource) bool {
		return source.iface == "eth3" && source.addr.Is6()
	}) {
		t.Fatalf("sources = %+v; want fe80::fd of eth3", audit.sources)
	}
}
