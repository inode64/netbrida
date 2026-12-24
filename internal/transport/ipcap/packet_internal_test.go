package ipcap

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/inode64/netbrida/internal/transport/ipcap/ipcaptest"
	"github.com/inode64/netbrida/internal/transport/packetsock"
)

const (
	testMAC    = "00:00:5e:00:53:66"
	testRouter = "fe80::1"
	testHost   = "2001:db8::50"
)

func TestParseReadsNeighborDiscoveryAndRedirects(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		frame []byte
		want  Packet
	}{
		"advertisement": {
			frame: ipcaptest.NeighborAdvertisement(testMAC, "fe80::66", testHost, "00:00:5e:00:53:01"),
			want: Packet{
				Source: netip.MustParseAddr("fe80::66"), Target: netip.MustParseAddr(testHost), Gateway: netip.Addr{},
				EtherSource: testMAC, LinkAddress: "00:00:5e:00:53:01", Kind: NeighborAdvertisement,
			},
		},
		"probe": {
			frame: ipcaptest.NeighborSolicitation(testMAC, "::", testHost),
			want: Packet{
				Source: netip.IPv6Unspecified(), Target: netip.MustParseAddr(testHost), Gateway: netip.Addr{},
				EtherSource: testMAC, LinkAddress: "", Kind: NeighborSolicitation,
			},
		},
		"router": {
			frame: ipcaptest.RouterAdvertisement(testMAC, testRouter),
			want: Packet{
				Source: netip.MustParseAddr(testRouter), Target: netip.Addr{}, Gateway: netip.Addr{},
				EtherSource: testMAC, LinkAddress: testMAC, Kind: RouterAdvertisement,
			},
		},
		"redirect6": {
			frame: ipcaptest.Redirect6(testMAC, testRouter, "fe80::66", "2001:db8:5::1", testMAC),
			want: Packet{
				Source: netip.MustParseAddr(testRouter), Target: netip.MustParseAddr("2001:db8:5::1"),
				Gateway: netip.MustParseAddr("fe80::66"), EtherSource: testMAC, LinkAddress: testMAC, Kind: Redirect,
			},
		},
		"DHCP": {
			frame: ipcaptest.DHCPDiscover(testMAC),
			want: Packet{
				Source: netip.IPv4Unspecified(), Target: netip.Addr{}, Gateway: netip.Addr{}, EtherSource: testMAC,
				LinkAddress: "", Kind: DHCP,
			},
		},
		"redirect4": {
			frame: ipcaptest.Redirect4(testMAC, "192.0.2.1", "192.0.2.66", "198.51.100.7"),
			want: Packet{
				Source: netip.MustParseAddr("192.0.2.1"), Target: netip.MustParseAddr("198.51.100.7"),
				Gateway: netip.MustParseAddr("192.0.2.66"), EtherSource: testMAC, LinkAddress: "", Kind: Redirect,
			},
		},
	} {
		packet, err := Parse(test.frame)
		if err != nil || packet != test.want {
			t.Errorf("%s: Parse() = %+v, %v; want %+v", name, packet, err, test.want)
		}

		if filtered(t, test.frame) == 0 {
			t.Errorf("%s: the filter drops it", name)
		}
	}
}

func TestParseRefusesWhatHostsDoNotTake(t *testing.T) {
	t.Parallel()

	advertisement := ipcaptest.NeighborAdvertisement(testMAC, "fe80::66", testHost, testMAC)
	echo := append([]byte{}, advertisement...)
	echo[etherHeader+ipv6Header] = 128

	for name, test := range map[string]struct {
		want  error
		frame []byte
	}{
		"forwarded": {frame: ipcaptest.WithHops(advertisement, 64), want: ErrNotControl},
		"echo":      {frame: echo, want: ErrNotControl},
		"short":     {frame: advertisement[:etherHeader+ipv6Header+4], want: ErrNotControl},
		"empty":     {frame: []byte{}, want: ErrNotIP},
		"ARP":       {frame: append(advertisement[:typeOffset:typeOffset], 0x08, 0x06), want: ErrNotIP},
	} {
		_, err := Parse(test.frame)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: Parse() error = %v; want %v", name, err, test.want)
		}
	}

	if filtered(t, echo) != 0 {
		t.Error("the filter keeps an echo request")
	}

	// The filter keeps no IPv4 packet but a redirect, nor a fragment of one.
	redirect := ipcaptest.Redirect4(testMAC, "192.0.2.1", "192.0.2.66", "198.51.100.7")
	unreachable, fragment := append([]byte{}, redirect...), append([]byte{}, redirect...)
	unreachable[etherHeader+ipv4Header] = 3
	binary.BigEndian.PutUint16(fragment[etherHeader+offsetFragment:], 1)

	// Nor UDP to another port than DHCP's.
	query := ipcaptest.DHCPDiscover(testMAC)
	binary.BigEndian.PutUint16(query[etherHeader+ipv4Header+2:], 53)

	if filtered(t, unreachable) != 0 || filtered(t, fragment) != 0 || filtered(t, query) != 0 {
		t.Error("the filter keeps an unreachable, a fragment or a DNS query")
	}

	_, err := Parse(query)
	if !errors.Is(err, ErrNotControl) {
		t.Errorf("DNS query: Parse() error = %v; want ErrNotControl", err)
	}
}

func TestListenNamesAnInterfaceThatIsNotThere(t *testing.T) {
	t.Parallel()

	for _, listen := range []func(string) (*packetsock.Listener, error){Listen4, Listen6} {
		_, err := listen("no-such-interface0")
		if err == nil {
			t.Fatal("listening on a missing interface succeeded")
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(ipcaptest.NeighborAdvertisement(testMAC, "fe80::66", testHost, testMAC))
	f.Add(ipcaptest.Redirect4(testMAC, "192.0.2.1", "192.0.2.66", "198.51.100.7"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		packet, err := Parse(data)
		if err != nil {
			return
		}

		if packet.Kind < RouterSolicitation || packet.Kind > Redirect || !packet.Source.IsValid() ||
			packet.Kind == Redirect && !packet.Gateway.IsValid() {
			t.Fatalf("Parse(%x) = %+v", data, packet)
		}
	})
}

// The probes read what the frames of every EtherType carry, without their Ethernet header.
func TestAnswerFiltersKeepWhatServersAndRoutersAnswer(t *testing.T) {
	t.Parallel()

	offer := ipcaptest.DHCPOffer(testMAC, "192.0.2.3", testMAC, "192.0.2.100", "192.0.2.1", "192.0.2.3")[etherHeader:]
	advertisement := ipcaptest.RouterAdvertisement(testMAC, "fe80::1")[etherHeader:]
	solicitation := ipcaptest.NeighborSolicitation(testMAC, "fe80::66", testHost)[etherHeader:]

	fragment := slices.Clone(offer)
	binary.BigEndian.PutUint16(fragment[offsetFragment:], 1)

	// A DHCPv6 server answers to the client port, and a client asks the port after it.
	answer := make([]byte, ipv6Header+udpHeader)
	answer[0], answer[offsetNext] = ipv6Version<<versionShift, protocolUDP
	binary.BigEndian.PutUint16(answer[ipv6Header+offsetUDPDest:], dhcpv6Client)

	asked := slices.Clone(answer)
	binary.BigEndian.PutUint16(asked[ipv6Header+offsetUDPDest:], dhcpv6Client+1)

	for name, test := range map[string]struct {
		program []packetsock.Instruction
		packet  []byte
		vlan    uint32
		kept    bool
	}{
		"DHCP offer":                 {program: Answers4(), packet: offer, vlan: 0, kept: true},
		"fragment of an offer":       {program: Answers4(), packet: fragment, vlan: 0, kept: false},
		"IPv6 on the IPv4 socket":    {program: Answers4(), packet: advertisement, vlan: 0, kept: false},
		"ARP on the IPv4 socket":     {program: Answers4(), packet: make([]byte, len(offer)), vlan: 0, kept: false},
		"router advertisement":       {program: Answers6(), packet: advertisement, vlan: 0, kept: true},
		"DHCPv6 answer":              {program: Answers6(), packet: answer, vlan: 0, kept: true},
		"DHCPv6 question":            {program: Answers6(), packet: asked, vlan: 0, kept: false},
		"neighbor solicitation":      {program: Answers6(), packet: solicitation, vlan: 0, kept: false},
		"IPv4 on the IPv6 socket":    {program: Answers6(), packet: offer, vlan: 0, kept: false},
		"short packet on the IPv6":   {program: Answers6(), packet: answer[:offsetNext], vlan: 0, kept: false},
		"router of a VLAN":           {program: Answers6(), packet: advertisement, vlan: 20, kept: false},
		"offer in a VLAN":            {program: Answers4(), packet: offer, vlan: 0x2014, kept: false},
		"router with a priority tag": {program: Answers6(), packet: advertisement, vlan: 0xe000, kept: true},
		"nothing on the IPv4 socket": {program: Answers4(), packet: nil, vlan: 0, kept: false},
	} {
		if kept := run(t, test.program, test.packet, test.vlan) != 0; kept != test.kept {
			t.Errorf("%s: kept %t, want %t", name, kept, test.kept)
		}
	}
}

// filtered runs the filter of the family of frame on it, as the kernel would, and returns how much it keeps.
func filtered(t *testing.T, frame []byte) uint32 {
	t.Helper()

	program := filter4(etherHeader)
	if binary.BigEndian.Uint16(frame[typeOffset:]) == etherIPv6 {
		program = filter6()
	}

	return run(t, program, frame, 0)
}

// run is a classic BPF machine for the instructions the filters use, on a frame the kernel took the tag vlan off;
// a load past the frame keeps nothing.
func run(t *testing.T, program []packetsock.Instruction, frame []byte, vlan uint32) uint32 {
	t.Helper()

	machine := &bpfMachine{frame: frame, vlan: vlan, accumulator: 0, index: 0}

	for step := 0; step < len(program); step++ {
		code := program[step]
		if code.Code == accept {
			return code.K
		}

		taken, jumps, ran := machine.execute(code)

		switch {
		case !ran:
			return 0
		case jumps && taken:
			step += int(code.True)
		case jumps:
			step += int(code.False)
		}
	}

	t.Fatal("the program ends without returning")

	return 0
}

// bpfMachine is the state of a classic BPF program running on frame.
type bpfMachine struct {
	frame                    []byte
	vlan, accumulator, index uint32
}

// execute runs a load or a jump and tells whether code jumps and whether the jump is taken; false for a load
// past the frame or an opcode the filters do not use.
func (m *bpfMachine) execute(code packetsock.Instruction) (bool, bool, bool) {
	switch code.Code {
	case loadByte:
		return false, false, m.load(code.K, 1)
	case loadHalf:
		return false, false, m.load(code.K, 2)
	case loadByteAfter:
		return false, false, m.load(m.index+code.K, 1)
	case loadHalfAfter:
		return false, false, m.load(m.index+code.K, 2)
	case loadHeader:
		if int(code.K) >= len(m.frame) {
			return false, false, false
		}

		m.index = uint32(m.frame[code.K]&ihlMask) * ipv4Length

		return false, false, true
	case jumpEqual:
		return m.accumulator == code.K, true, true
	case jumpAbove:
		return m.accumulator > code.K, true, true
	case jumpFrom:
		return m.accumulator >= code.K, true, true
	case jumpAnySet:
		return m.accumulator&code.K != 0, true, true
	default:
		return false, false, false
	}
}

// load reads size bytes of the frame at offset into the accumulator; false past the frame.
func (m *bpfMachine) load(offset, size uint32) bool {
	if offset == takenTag {
		m.accumulator = m.vlan

		return true
	}

	if int(offset+size) > len(m.frame) {
		return false
	}

	m.accumulator = uint32(m.frame[offset])
	if size == 2 {
		m.accumulator = uint32(binary.BigEndian.Uint16(m.frame[offset:]))
	}

	return true
}
