package network

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// The protocols poison-audit asks names by.
const (
	protocolLLMNR = "LLMNR"
	protocolNBTNS = "NBT-NS"
	protocolMDNS  = "mDNS"
)

const (
	llmnrPort = 5355
	mdnsPort  = 5353
	nbnsPort  = 137
	// nameLength random characters make each name asked: no host holds such a name, so whoever answers for it
	// would answer for any.
	nameLength = 12
	// mdnsDomain ends the names asked by mDNS, as the labels of a DNS message.
	mdnsDomain = "\x05local\x00"
	// The broadcast name query Windows sends, with recursion desired (RFC 1002), for the file server service
	// of a name, which a host asks for when it opens a share.
	nbnsQueryFlags = 0x0110
	nbnsTypeNB     = 0x0020
	netbiosPadded  = 15
	netbiosServer  = 0x20
	netbiosEncoded = 32
	halfByte       = 4
	halfByteMask   = 0x0f
	dnsTypeA       = 1
	// mdnsLongest is the longest mDNS message (RFC 6762), longer than any LLMNR or NBT-NS answer.
	mdnsLongest = 9000
	// The parts of a DNS message an answer is read from (RFC 1035, 4.1): the counts of questions and answer
	// records in the header, the type and class that end a question, and the type, class, time to live and
	// data length that follow the name of a record.
	offsetQuestions = 4
	offsetAnswers   = 6
	questionTail    = 4
	recordHead      = 10
	offsetDataSize  = 8
	// A label is at most 63 bytes; a length with both top bits set points to a name earlier in the message,
	// and maxPointers bounds how many a name follows, against a message whose pointers loop.
	longestLabel = 63
	namePointer  = 0xc0
	pointerSize  = 2
	pointerMask  = 0x3fff
	maxPointers  = 16
)

// nameSource is an address of this host poison-audit asks from, and the broadcast address of its network,
// invalid when the network has none.
type nameSource struct {
	addr      netip.Addr
	broadcast netip.Addr
	iface     string
}

// nameAnswer is an address that answered by protocol for a name asked from an interface.
type nameAnswer struct {
	from            netip.Addr
	iface, protocol string
}

// nameProbe is what asking found: the answers, and notes on what could not be heard.
type nameProbe struct {
	answers []nameAnswer
	notes   []string
}

// nameAsker asks by LLMNR, NBT-NS and mDNS for names no host holds; tests send the queries to fake responders.
type nameAsker struct {
	wait func(ctx context.Context, pause time.Duration) error
	// group opens the mDNS group on an interface: a responder may answer there, as Responder does, rather
	// than to the port that asked.
	group       func(iface string) (net.PacketConn, error)
	llmnr, mdns netip.AddrPort
	nbns        uint16
}

// askedName is a name asked by a protocol from an interface, as the owner of an answer record writes it, in
// lower case.
type askedName struct {
	iface, protocol, owner string
}

// nameQuery is a query of a name and where it goes.
type nameQuery struct {
	to      netip.AddrPort
	asked   askedName
	message []byte
}

// heardReply is a response and the address it came from.
type heardReply struct {
	from    netip.Addr
	message []byte
}

// realAsker asks the multicast groups and the NetBIOS port of the LAN.
func realAsker(wait func(ctx context.Context, pause time.Duration) error) *nameAsker {
	return &nameAsker{
		wait: wait, group: listenMDNS, nbns: nbnsPort,
		llmnr: netip.AddrPortFrom(netip.MustParseAddr("224.0.0.252"), llmnrPort),
		mdns:  netip.AddrPortFrom(netip.MustParseAddr("224.0.0.251"), mdnsPort),
	}
}

// listenMDNS joins the mDNS group on an interface. The port is shared with an mDNS responder of this host that
// allows it, as Avahi does.
func listenMDNS(name string) (net.PacketConn, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("listen to mDNS: %w", err)
	}

	group := netip.AddrPortFrom(netip.MustParseAddr("224.0.0.251"), mdnsPort)

	conn, err := net.ListenMulticastUDP("udp4", iface, net.UDPAddrFromAddrPort(group))
	if err != nil {
		return nil, fmt.Errorf("listen to mDNS: %w", err)
	}

	return conn, nil
}

// ask sends the queries from every source at once, reads the replies for wait and tells who answered for a
// name asked. Binding a socket to the address of a source makes the kernel send its multicast queries out of
// the interface of that address.
func (a *nameAsker) ask(ctx context.Context, sources []nameSource, wait time.Duration) (*nameProbe, error) {
	probe := &nameProbe{answers: nil, notes: nil}

	senders, listeners, err := a.open(ctx, sources, probe)
	if err != nil {
		return nil, fmt.Errorf("ask names: %w", err)
	}

	conns := slices.Concat(senders, listeners)
	heard := make([][]heardReply, len(conns))

	var group sync.WaitGroup

	for index, conn := range conns {
		group.Go(func() { heard[index] = readReplies(conn) })
	}

	asked, err := a.send(senders, sources)
	if err == nil {
		err = a.wait(ctx, wait)
	}

	err = errors.Join(err, closeAll(conns))

	group.Wait()

	if err != nil {
		return nil, fmt.Errorf("ask names: %w", err)
	}

	probe.answers = matchAnswers(asked, slices.Concat(heard...))

	return probe, nil
}

// open opens a socket on the address of each source and, where it can, the mDNS group of its interface.
func (a *nameAsker) open(
	ctx context.Context, sources []nameSource, probe *nameProbe,
) ([]net.PacketConn, []net.PacketConn, error) {
	senders := make([]net.PacketConn, 0, len(sources))
	listeners := make([]net.PacketConn, 0, len(sources))

	for _, source := range sources {
		conn, err := new(net.ListenConfig).ListenPacket(ctx, "udp4", netip.AddrPortFrom(source.addr, 0).String())
		if err != nil {
			return nil, nil, errors.Join(err, closeAll(slices.Concat(senders, listeners)))
		}

		senders = append(senders, conn)

		listener, err := a.group(source.iface)
		if err != nil {
			probe.notes = append(probe.notes, fmt.Sprintf("%s: mDNS answers sent to the group are not heard: %v",
				source.iface, err))

			continue
		}

		listeners = append(listeners, listener)
	}

	return senders, listeners, nil
}

func closeAll(conns []net.PacketConn) error {
	var err error

	for _, conn := range conns {
		err = errors.Join(err, conn.Close())
	}

	return err
}

// send asks from each source names of its own, one by protocol, so that a reply tells what it answers.
func (a *nameAsker) send(senders []net.PacketConn, sources []nameSource) ([]askedName, error) {
	var random [2]byte

	_, err := rand.Read(random[:])
	if err != nil {
		return nil, fmt.Errorf("query identifier: %w", err)
	}

	queryID := binary.BigEndian.Uint16(random[:])
	asked := make([]askedName, 0, len(sources))

	for index, source := range sources {
		for _, query := range a.queries(source, queryID) {
			_, err = senders[index].WriteTo(query.message, net.UDPAddrFromAddrPort(query.to))
			if err != nil {
				return nil, fmt.Errorf("%s: send %s query: %w", source.iface, query.asked.protocol, err)
			}

			asked = append(asked, query.asked)
		}
	}

	return asked, nil
}

// queries are the queries of a source: NBT-NS only where its network has a broadcast address.
func (a *nameAsker) queries(source nameSource, queryID uint16) []nameQuery {
	llmnr, mdns := randomName(), randomName()
	queries := []nameQuery{
		{
			asked:   askedName{iface: source.iface, protocol: protocolLLMNR, owner: llmnr},
			message: nameQuestion(queryID, llmnr, "\x00"), to: a.llmnr,
		},
		// Multicast queries carry the identifier 0 (RFC 6762).
		{
			asked:   askedName{iface: source.iface, protocol: protocolMDNS, owner: mdns + ".local"},
			message: nameQuestion(0, mdns, mdnsDomain), to: a.mdns,
		},
	}

	if source.broadcast.IsValid() {
		encoded := netbiosEncode(strings.ToUpper(randomName()))
		queries = append(queries, nameQuery{
			asked:   askedName{iface: source.iface, protocol: protocolNBTNS, owner: strings.ToLower(encoded)},
			message: nbnsQuery(queryID, encoded), to: netip.AddrPortFrom(source.broadcast, a.nbns),
		})
	}

	return queries
}

// randomName is a name of letters and digits no host holds.
func randomName() string { return strings.ToLower(rand.Text()[:nameLength]) }

// nameHeader starts a message of one question.
func nameHeader(queryID, flags uint16) []byte {
	message := binary.BigEndian.AppendUint16(nil, queryID)
	message = binary.BigEndian.AppendUint16(message, flags)
	message = binary.BigEndian.AppendUint16(message, dnsQuestions)

	return append(message, make([]byte, dnsHeader-len(message))...)
}

// nameQuestion asks for the IPv4 address of a name of one label in a domain, as LLMNR (RFC 4795) and mDNS do.
func nameQuestion(queryID uint16, name, domain string) []byte {
	message := append(nameHeader(queryID, 0), nameLength)
	message = append(message, name...)
	message = append(message, domain...)
	message = binary.BigEndian.AppendUint16(message, dnsTypeA)

	return binary.BigEndian.AppendUint16(message, dnsClassIN)
}

// nbnsQuery asks for a NetBIOS name, already encoded.
func nbnsQuery(queryID uint16, encoded string) []byte {
	message := append(nameHeader(queryID, nbnsQueryFlags), netbiosEncoded)
	message = append(message, encoded...)
	message = append(message, 0)
	message = binary.BigEndian.AppendUint16(message, nbnsTypeNB)

	return binary.BigEndian.AppendUint16(message, dnsClassIN)
}

// netbiosEncode writes a NetBIOS name in the first level encoding (RFC 1001, 14.1): padded with spaces to 15
// characters, then the suffix of the file server service, and each half byte as a letter from A.
func netbiosEncode(name string) string {
	padded := append([]byte(fmt.Sprintf("%-*s", netbiosPadded, name)), netbiosServer)
	encoded := make([]byte, 0, netbiosEncoded)

	for _, char := range padded {
		encoded = append(encoded, 'A'+char>>halfByte, 'A'+char&halfByteMask)
	}

	return string(encoded)
}

// readReplies reads the responses that reach conn until it closes.
func readReplies(conn net.PacketConn) []heardReply {
	var replies []heardReply

	buffer := make([]byte, mdnsLongest)

	for {
		size, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return replies
		}

		peer, isUDP := from.(*net.UDPAddr)
		if !isUDP || size < dnsHeader || binary.BigEndian.Uint16(buffer[offsetDNSFlag:])&dnsResponse == 0 {
			continue
		}

		replies = append(
			replies,
			heardReply{from: peer.AddrPort().Addr().Unmap(), message: slices.Clone(buffer[:size])},
		)
	}
}

// matchAnswers tells who answered for each name asked, once each: a reply answers for a name when one of its
// answer records holds it, whatever the identifier, which a responder answering by multicast may leave at 0.
// A responder that repeats the question and answers with its own name, as some mDNS responders do to any
// query, answers for nothing asked.
func matchAnswers(asked []askedName, replies []heardReply) []nameAnswer {
	var answers []nameAnswer

	for _, reply := range replies {
		owners := answerOwners(reply.message)

		for _, name := range asked {
			found := nameAnswer{iface: name.iface, protocol: name.protocol, from: reply.from}
			if slices.Contains(owners, name.owner) && !slices.Contains(answers, found) {
				answers = append(answers, found)
			}
		}
	}

	return answers
}

// answerOwners are the names the answer records of a message hold, in lower case, as far as it can be read.
func answerOwners(message []byte) []string {
	if len(message) < dnsHeader {
		return nil
	}

	questions := int(binary.BigEndian.Uint16(message[offsetQuestions:]))
	records := int(binary.BigEndian.Uint16(message[offsetAnswers:]))
	offset := dnsHeader

	for range questions {
		_, next, isName := readName(message, offset)
		if !isName {
			return nil
		}

		offset = next + questionTail
	}

	var owners []string

	for range records {
		owner, next, isName := readName(message, offset)
		if !isName || next+recordHead > len(message) {
			return owners
		}

		owners = append(owners, owner)
		offset = next + recordHead + int(binary.BigEndian.Uint16(message[next+offsetDataSize:]))
	}

	return owners
}

// readName reads the name at offset, in lower case, following compression pointers (RFC 1035, 4.1.4), and
// returns the offset after it.
func readName(message []byte, offset int) (string, int, bool) {
	var labels []string

	next, jumps := 0, 0

	for offset < len(message) {
		size := int(message[offset])

		switch {
		case size == 0:
			if jumps == 0 {
				next = offset + 1
			}

			return strings.ToLower(strings.Join(labels, ".")), next, true
		case size&namePointer == namePointer:
			if offset+1 >= len(message) || jumps == maxPointers {
				return "", 0, false
			}

			if jumps == 0 {
				next = offset + pointerSize
			}

			offset = int(binary.BigEndian.Uint16(message[offset:]) & pointerMask)
			jumps++
		case size > longestLabel || offset+1+size > len(message):
			return "", 0, false
		default:
			labels = append(labels, string(message[offset+1:offset+1+size]))
			offset += 1 + size
		}
	}

	return "", 0, false
}
