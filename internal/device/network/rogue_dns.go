package network

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	dnsPort = 53
	// dnsBurst queries every dnsPause make about a hundred a second: the addresses the kernel still asks by
	// ARP, for three seconds when nobody holds them, stay far below the size of its neighbour table.
	dnsBurst = 10
	dnsPause = 100 * time.Millisecond
	// dnsSettle is how long the answers to the last queries may take.
	dnsSettle = 2 * time.Second
)

// The header of the answers to the sweep, RFC 1035.
const (
	dnsHeader     = 12
	dnsResponse   = 0x8000
	dnsCodeMask   = 0x000f
	dnsRefused    = 5
	offsetDNSFlag = 2
)

// dnsSweeper asks addresses whether they answer DNS; tests give it the port of a fake server.
type dnsSweeper struct {
	wait   func(ctx context.Context, pause time.Duration) error
	settle time.Duration
	port   uint16
}

// ask sends a query to every target and returns the response code of each address that answered.
func (s *dnsSweeper) ask(ctx context.Context, targets []netip.Addr) (map[netip.Addr]int, error) {
	conn, err := new(net.ListenConfig).ListenPacket(ctx, udp4, ":0")
	if err != nil {
		return nil, fmt.Errorf("ask DNS: %w", err)
	}

	identifier := queryID()
	answers := make(chan map[netip.Addr]int, 1)

	go func() { answers <- readAnswers(conn, identifier) }()

	// Every resolver knows the name servers of the root.
	message := nameQuestion("", dnsmessage.TypeNS)
	message.ID, message.RecursionDesired = identifier, true

	query, err := message.Pack()
	if err == nil {
		err = s.send(ctx, conn, query, targets)
	}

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

// readAnswers reads the answers to query identifier until the socket closes, by the address each came from.
func readAnswers(conn net.PacketConn, identifier uint16) map[netip.Addr]int {
	codes := map[netip.Addr]int{}

	for _, reply := range readReplies(nameConn{conn: conn, iface: ""}) {
		if binary.BigEndian.Uint16(reply.message) == identifier {
			codes[reply.from] = int(binary.BigEndian.Uint16(reply.message[offsetDNSFlag:]) & dnsCodeMask)
		}
	}

	return codes
}

// queryID draws the identifier of queries, so that answers to the queries of other hosts are left out.
func queryID() uint16 {
	var random [2]byte

	_, _ = rand.Read(random[:]) //nolint:errcheck // crypto/rand does not fail.

	return binary.BigEndian.Uint16(random[:])
}
