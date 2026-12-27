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

	"golang.org/x/net/dns/dnsmessage"

	"github.com/inode64/netbrida/internal/transport/packetsock"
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
	// mdnsDomain ends the names asked by mDNS.
	mdnsDomain = ".local"
	// namesAsked is how many queries a source sends at most: a name of its own and wpad by three protocols.
	namesAsked = 6
	// socketsPerSource are its own socket and that of the mDNS group of its interface.
	socketsPerSource = 2
	udp4             = "udp4"
	udp6             = "udp6"
	// wpadName is the name a browser or Windows asks for to find the web proxy of the LAN (WPAD); one that
	// answers for it draws the web traffic of the hosts, as Responder does, even when it answers no other.
	wpadName = "wpad"
	// nbnsTypeNB is the type of a NetBIOS name (RFC 1002).
	nbnsTypeNB     = 0x0020
	netbiosPadded  = 15
	netbiosServer  = 0x20
	netbiosEncoded = 32
	halfByte       = 4
	halfByteMask   = 0x0f
	// mdnsLongest is the longest mDNS message (RFC 6762), longer than any LLMNR or NBT-NS answer.
	mdnsLongest = 9000
)

// nameSource is an address of this host poison-audit asks from, and the broadcast address of its network,
// invalid when the network has none.
type nameSource struct {
	addr      netip.Addr
	broadcast netip.Addr
	iface     string
}

// nameAnswer is an address that answered by protocol for a name asked from an interface: one no host holds,
// or wpad.
type nameAnswer struct {
	from            netip.Addr
	iface, protocol string
	wpad            bool
}

// nameProbe is what asking found: the answers, and notes on what could not be heard.
type nameProbe struct {
	answers []nameAnswer
	notes   []string
}

// nameAsker asks by LLMNR, NBT-NS and mDNS for names no host holds and for wpad; tests send the queries to fake
// responders.
type nameAsker struct {
	wait func(ctx context.Context, pause time.Duration) error
	// group opens the mDNS group of the network, udp4 or udp6, on an interface: a responder may answer there,
	// as Responder does, rather than to the port that asked.
	group func(iface, network string) (net.PacketConn, error)
	// llmnr and mdns are the groups asked from IPv4 addresses, and llmnr6 and mdns6 from IPv6 ones.
	llmnr, mdns, llmnr6, mdns6 netip.AddrPort
	nbns                       uint16
}

// askedName is a name asked by a protocol from an interface, as the owner of an answer record writes it, in
// lower case, and whether it is wpad.
type askedName struct {
	iface, protocol, owner string
	wpad                   bool
}

// nameConn is a socket answers are read on, and the interface it reads them from.
type nameConn struct {
	conn  net.PacketConn
	iface string
}

// nameQuery is a query of a name and where it goes.
type nameQuery struct {
	to      netip.AddrPort
	asked   askedName
	message dnsmessage.Message
}

// heardReply is a response, the address it came from and the interface it was heard on.
type heardReply struct {
	from    netip.Addr
	iface   string
	message []byte
}

// realAsker asks the multicast groups and the NetBIOS port of the LAN.
func realAsker(wait func(ctx context.Context, pause time.Duration) error) *nameAsker {
	return &nameAsker{
		wait: wait, group: listenMDNS, nbns: nbnsPort,
		llmnr:  netip.AddrPortFrom(netip.MustParseAddr("224.0.0.252"), llmnrPort),
		mdns:   netip.AddrPortFrom(netip.MustParseAddr("224.0.0.251"), mdnsPort),
		llmnr6: netip.AddrPortFrom(netip.MustParseAddr("ff02::1:3"), llmnrPort),
		mdns6:  netip.AddrPortFrom(netip.MustParseAddr("ff02::fb"), mdnsPort),
	}
}

// listenMDNS joins the mDNS group of network, udp4 or udp6, on an interface. The port is shared with an mDNS
// responder of this host that allows it, as Avahi does.
func listenMDNS(name, network string) (net.PacketConn, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("listen to mDNS: %w", err)
	}

	group := netip.AddrPortFrom(netip.MustParseAddr("224.0.0.251"), mdnsPort)
	if network == udp6 {
		group = netip.AddrPortFrom(netip.MustParseAddr("ff02::fb"), mdnsPort)
	}

	conn, err := net.ListenMulticastUDP(network, iface, net.UDPAddrFromAddrPort(group))
	if err != nil {
		return nil, fmt.Errorf("listen to mDNS: %w", err)
	}

	err = packetsock.OwnGroupsOnly(conn, network == udp6)
	if err != nil {
		return nil, fmt.Errorf("listen to mDNS: %w", errors.Join(err, conn.Close()))
	}

	return conn, nil
}

// ask sends the queries from every source at once, reads the replies for wait and tells who answered for a
// name asked. Binding a socket to the address of a source makes the kernel send its multicast queries out of
// the interface of that address.
func (a *nameAsker) ask(ctx context.Context, sources []nameSource, wait time.Duration) (*nameProbe, error) {
	probe := &nameProbe{answers: nil, notes: nil}

	senders, readers, err := a.open(ctx, sources, probe)
	if err != nil {
		return nil, fmt.Errorf("ask names: %w", err)
	}

	heard := make([][]heardReply, len(readers))

	var group sync.WaitGroup

	for index, reader := range readers {
		group.Go(func() { heard[index] = readReplies(reader) })
	}

	asked, err := a.send(senders, sources)
	if err == nil {
		err = a.wait(ctx, wait)
	}

	err = errors.Join(err, closeAll(readers))

	group.Wait()

	if err != nil {
		return nil, fmt.Errorf("ask names: %w", err)
	}

	probe.answers = matchAnswers(asked, slices.Concat(heard...))

	return probe, nil
}

// open opens a socket on the address of each source and, where it can, the mDNS group of its interface. It
// returns the sockets of the sources, and all those answers are read on.
func (a *nameAsker) open(
	ctx context.Context, sources []nameSource, probe *nameProbe,
) ([]net.PacketConn, []nameConn, error) {
	senders := make([]net.PacketConn, 0, len(sources))
	readers := make([]nameConn, 0, socketsPerSource*len(sources))

	for _, source := range sources {
		network, family := udp4, "IPv4"
		if source.addr.Is6() {
			network, family = udp6, "IPv6"
		}

		conn, err := new(net.ListenConfig).ListenPacket(ctx, network, netip.AddrPortFrom(source.addr, 0).String())
		if err != nil {
			return nil, nil, errors.Join(err, closeAll(readers))
		}

		senders = append(senders, conn)
		readers = append(readers, nameConn{conn: conn, iface: source.iface})

		listener, err := a.group(source.iface, network)
		if err != nil {
			probe.notes = append(probe.notes, fmt.Sprintf("%s: %s mDNS answers sent to the group are not heard: %v",
				source.iface, family, err))

			continue
		}

		readers = append(readers, nameConn{conn: listener, iface: source.iface})
	}

	return senders, readers, nil
}

func closeAll(readers []nameConn) error {
	var err error

	for _, reader := range readers {
		err = errors.Join(err, reader.conn.Close())
	}

	return err
}

// send asks from each source names of its own, one by protocol, so that a reply tells what it answers.
func (a *nameAsker) send(senders []net.PacketConn, sources []nameSource) ([]askedName, error) {
	identifier := queryID()
	asked := make([]askedName, 0, len(sources))

	for index, source := range sources {
		for _, query := range a.queries(source, identifier) {
			message, err := query.message.Pack()
			if err == nil {
				_, err = senders[index].WriteTo(message, net.UDPAddrFromAddrPort(query.to))
			}

			if err != nil {
				return nil, fmt.Errorf("%s: send %s query: %w", source.iface, query.asked.protocol, err)
			}

			asked = append(asked, query.asked)
		}
	}

	return asked, nil
}

// queries are the queries of a source, of names of their own and of wpad: NBT-NS only where its network has a
// broadcast address, which an IPv6 one has not. An IPv6 source asks for IPv6 addresses.
func (a *nameAsker) queries(source nameSource, queryID uint16) []nameQuery {
	llmnrTo, mdnsTo, kind := a.llmnr, a.mdns, dnsmessage.TypeA
	if source.addr.Is6() {
		llmnrTo, mdnsTo, kind = zoned(a.llmnr6, source.iface), zoned(a.mdns6, source.iface), dnsmessage.TypeAAAA
	}

	queries := make([]nameQuery, 0, namesAsked)

	for _, wpad := range []bool{false, true} {
		llmnr, mdns, nbns := randomName(), randomName(), randomName()
		if wpad {
			llmnr, mdns, nbns = wpadName, wpadName, wpadName
		}

		// An mDNS query carries the identifier 0 (RFC 6762).
		llmnrMessage, mdnsMessage := nameQuestion(llmnr, kind), nameQuestion(mdns+mdnsDomain, kind)
		llmnrMessage.ID = queryID

		queries = append(queries, nameQuery{
			asked:   askedName{iface: source.iface, protocol: protocolLLMNR, owner: llmnr, wpad: wpad},
			message: llmnrMessage, to: llmnrTo,
		}, nameQuery{
			asked:   askedName{iface: source.iface, protocol: protocolMDNS, owner: mdns + mdnsDomain, wpad: wpad},
			message: mdnsMessage, to: mdnsTo,
		})

		if source.broadcast.IsValid() {
			encoded := netbiosEncode(strings.ToUpper(nbns))

			// The query Windows sends when it opens a share. The bit that disables checking in DNS is the one of
			// a broadcast in NBT-NS (RFC 1002).
			nbnsMessage := nameQuestion(encoded, nbnsTypeNB)
			nbnsMessage.ID, nbnsMessage.RecursionDesired, nbnsMessage.CheckingDisabled = queryID, true, true

			queries = append(queries, nameQuery{
				asked: askedName{
					iface: source.iface, protocol: protocolNBTNS, owner: strings.ToLower(encoded), wpad: wpad,
				},
				message: nbnsMessage, to: netip.AddrPortFrom(source.broadcast, a.nbns),
			})
		}
	}

	return queries
}

// zoned is group on the interface iface, which a link-local multicast address needs to leave by it.
func zoned(group netip.AddrPort, iface string) netip.AddrPort {
	if !group.Addr().IsLinkLocalMulticast() {
		return group
	}

	return netip.AddrPortFrom(group.Addr().WithZone(iface), group.Port())
}

// randomName is a name of letters and digits no host holds.
func randomName() string { return strings.ToLower(rand.Text()[:nameLength]) }

// nameQuestion asks for the records of kind of a name.
func nameQuestion(name string, kind dnsmessage.Type) dnsmessage.Message {
	var message dnsmessage.Message

	message.Questions = []dnsmessage.Question{
		{Name: dnsmessage.MustNewName(name + "."), Type: kind, Class: dnsmessage.ClassINET},
	}

	return message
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

// readReplies reads the responses that reach a socket until it closes.
func readReplies(reader nameConn) []heardReply {
	var replies []heardReply

	buffer := make([]byte, mdnsLongest)

	for {
		size, from, err := reader.conn.ReadFrom(buffer)
		if err != nil {
			return replies
		}

		peer, isUDP := from.(*net.UDPAddr)
		if !isUDP || size < dnsHeader || binary.BigEndian.Uint16(buffer[offsetDNSFlag:])&dnsResponse == 0 {
			continue
		}

		// The interface tells the zone of a link-local address.
		replies = append(replies, heardReply{
			from: peer.AddrPort().Addr().Unmap().WithZone(""), iface: reader.iface,
			message: slices.Clone(buffer[:size]),
		})
	}
}

// matchAnswers tells who answered for each name asked, once each: a reply answers for a name when one of its
// answer records holds it, whatever the identifier, which a responder answering by multicast may leave at 0.
// Every interface asks for wpad, so a reply answers for it only on the interface that heard it. A responder
// that repeats the question and answers with its own name, as some mDNS responders do to any query, answers
// for nothing asked.
func matchAnswers(asked []askedName, replies []heardReply) []nameAnswer {
	var answers []nameAnswer

	for _, reply := range replies {
		owners := answerOwners(reply.message)

		for _, name := range asked {
			found := nameAnswer{iface: name.iface, protocol: name.protocol, from: reply.from, wpad: name.wpad}
			if slices.Contains(owners, name.owner) && (!name.wpad || reply.iface == name.iface) &&
				!slices.Contains(answers, found) {
				answers = append(answers, found)
			}
		}
	}

	return answers
}

// answerOwners are the names the answer records of a message hold, in lower case, as far as it can be read.
func answerOwners(message []byte) []string {
	var (
		parser dnsmessage.Parser
		owners []string
	)

	_, err := parser.Start(message)
	if err == nil {
		err = parser.SkipAllQuestions()
	}

	for err == nil {
		// The parser refuses some names, such as one with a dot in a label, which hide no record after them.
		record, headerErr := parser.AnswerHeader()
		if headerErr == nil {
			owners = append(owners, strings.ToLower(strings.TrimSuffix(record.Name.String(), ".")))
		}

		err = parser.SkipAnswer()
	}

	return owners
}
