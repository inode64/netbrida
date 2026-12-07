// Package dnsfake serves isolated A, AAAA and PTR answers for resolver integration tests.
package dnsfake

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
)

const (
	headerSize        = 12
	answerCountOffset = 6
	typeA             = 1
	typeAAAA          = 28
	typePTR           = 12
	classIN           = 1
	answerFlags       = 0x8180
	nameError         = 3
	questionPointer   = 0xc00c
	ttl               = 60
)

// Serve returns a loopback UDP endpoint; records maps question names to addresses or PTR names.
func Serve(t *testing.T, records map[string][]string) string {
	t.Helper()

	var listen net.ListenConfig

	conn, err := listen.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	finished := make(chan struct{})

	t.Cleanup(func() {
		_ = conn.Close() //nolint:errcheck // Test cleanup unblocks the UDP reader.

		<-finished
	})

	go func() {
		defer close(finished)

		const maxPacket = 4096

		buffer := make([]byte, maxPacket)
		for {
			size, peer, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				return
			}

			packet := answer(buffer[:size], records)
			if len(packet) > 0 {
				_, _ = conn.WriteTo(packet, peer) //nolint:errcheck // A cancelled query may have closed its socket.
			}
		}
	}()

	return conn.LocalAddr().String()
}

func answer(query []byte, records map[string][]string) []byte {
	if len(query) <= headerSize {
		return nil
	}

	index := headerSize

	var labels []string

	for index < len(query) && query[index] != 0 {
		size := int(query[index])

		index++
		if index+size >= len(query) {
			return nil
		}

		labels = append(labels, string(query[index:index+size]))
		index += size
	}

	const questionTail = 5 // Zero label, type and class.
	if index+questionTail > len(query) {
		return nil
	}

	kind := binary.BigEndian.Uint16(query[index+1:])
	values, found := records[strings.ToLower(strings.Join(labels, "."))]

	flags := uint16(answerFlags)
	if !found {
		flags |= nameError
	}

	packet := append([]byte(nil), query[:2]...)
	for _, value := range []uint16{flags, 1, 0, 0, 0} {
		packet = binary.BigEndian.AppendUint16(packet, value)
	}

	packet = append(packet, query[headerSize:index+questionTail]...)

	var count uint16

	for _, value := range values {
		data := recordData(kind, value)
		if len(data) == 0 {
			continue
		}

		count++

		for _, field := range []uint16{questionPointer, kind, classIN} {
			packet = binary.BigEndian.AppendUint16(packet, field)
		}

		packet = binary.BigEndian.AppendUint32(packet, ttl)
		packet = binary.BigEndian.AppendUint16(packet, uint16(len(data))) //nolint:gosec // Small test records.
		packet = append(packet, data...)
	}

	binary.BigEndian.PutUint16(packet[answerCountOffset:], count)

	return packet
}

func recordData(kind uint16, value string) []byte {
	if kind == typePTR {
		var data []byte

		for label := range strings.SplitSeq(strings.TrimSuffix(value, "."), ".") {
			const maxLabel = 63
			if len(label) > maxLabel {
				return nil
			}

			data = append(data, byte(len(label)&maxLabel))
			data = append(data, label...)
		}

		return append(data, 0)
	}

	addr, err := netip.ParseAddr(value)
	if err == nil && ((kind == typeA && addr.Is4()) || (kind == typeAAAA && addr.Is6())) {
		return addr.AsSlice()
	}

	return nil
}
