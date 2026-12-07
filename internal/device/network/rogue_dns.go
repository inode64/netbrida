package network

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	dnsPort = 53
	// dnsBurst queries every dnsPause make about a hundred a second: the addresses the kernel still asks by
	// ARP, for three seconds when nobody holds them, stay far below the size of its neighbour table.
	dnsBurst = 10
	dnsPause = 100 * time.Millisecond
	// dnsSettle is how long the answers to the last queries may take.
	dnsSettle = 2 * time.Second
	// dnsLongest is the longest DNS message over UDP without EDNS.
	dnsLongest = 512
)

// The DNS messages of the sweep, RFC 1035: a recursive query for the name servers of the root.
const (
	dnsHeader     = 12
	dnsResponse   = 0x8000
	dnsRecursion  = 0x0100
	dnsCodeMask   = 0x000f
	dnsRefused    = 5
	dnsTypeNS     = 2
	dnsClassIN    = 1
	offsetDNSFlag = 2
	dnsQuestions  = 1
)

// dnsSweeper asks addresses whether they answer DNS; tests give it the port of a fake server.
type dnsSweeper struct {
	wait   func(ctx context.Context, pause time.Duration) error
	settle time.Duration
	port   uint16
}

// ask sends a query to every target and returns the response code of each address that answered.
func (s *dnsSweeper) ask(ctx context.Context, targets []netip.Addr) (map[netip.Addr]int, error) {
	var random [2]byte

	_, err := rand.Read(random[:])
	if err != nil {
		return nil, fmt.Errorf("ask DNS: %w", err)
	}

	conn, err := new(net.ListenConfig).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return nil, fmt.Errorf("ask DNS: %w", err)
	}

	answers := make(chan map[netip.Addr]int, 1)

	go func() { answers <- readAnswers(conn, binary.BigEndian.Uint16(random[:])) }()

	err = s.send(ctx, conn, dnsQuery(random), targets)
	if err == nil {
		err = s.wait(ctx, s.settle)
	}

	closeErr := conn.Close()
	found := <-answers

	if err != nil {
		return nil, fmt.Errorf("ask DNS: %w", err)
	}

	if closeErr != nil {
		return nil, fmt.Errorf("ask DNS: %w", closeErr)
	}

	return found, nil
}

// send sends query to the targets at the pace of the sweep. An address the kernel cannot reach only answers
// nothing; a socket that sends nothing at all fails.
func (s *dnsSweeper) send(ctx context.Context, conn net.PacketConn, query []byte, targets []netip.Addr) error {
	var (
		failed error
		sent   int
	)

	for index, addr := range targets {
		_, err := conn.WriteTo(query, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, s.port)))
		if err == nil {
			sent++
		} else if failed == nil {
			failed = err
		}

		if (index+1)%dnsBurst == 0 {
			err = s.wait(ctx, dnsPause)
			if err != nil {
				return err
			}
		}
	}

	if sent == 0 && failed != nil {
		return failed
	}

	return nil
}

// dnsQuery asks recursively for the name servers of the root, which every resolver knows.
func dnsQuery(queryID [2]byte) []byte {
	query := append([]byte{}, queryID[:]...)
	query = binary.BigEndian.AppendUint16(query, dnsRecursion)
	query = binary.BigEndian.AppendUint16(query, dnsQuestions)
	query = append(query, make([]byte, dnsHeader-len(query))...)
	query = append(query, 0)
	query = binary.BigEndian.AppendUint16(query, dnsTypeNS)

	return binary.BigEndian.AppendUint16(query, dnsClassIN)
}

// readAnswers reads the answers to query queryID until the socket closes, by the address each came from.
func readAnswers(conn net.PacketConn, queryID uint16) map[netip.Addr]int {
	codes := map[netip.Addr]int{}
	buffer := make([]byte, dnsLongest)

	for {
		size, from, err := conn.ReadFrom(buffer)
		if err != nil {
			return codes
		}

		peer, isUDP := from.(*net.UDPAddr)
		if !isUDP || size < dnsHeader || binary.BigEndian.Uint16(buffer) != queryID {
			continue
		}

		flags := binary.BigEndian.Uint16(buffer[offsetDNSFlag:])
		if flags&dnsResponse != 0 {
			codes[peer.AddrPort().Addr().Unmap()] = int(flags & dnsCodeMask)
		}
	}
}
