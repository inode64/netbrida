package arpcap_test

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/inode64/netbrida/internal/transport/arpcap"
	"github.com/inode64/netbrida/internal/transport/arpcap/arpcaptest"
)

const (
	testMAC    = "00:00:5e:00:53:01"
	testOther  = "00:00:5e:00:53:02"
	testSender = "192.0.2.50"
	testTarget = "192.0.2.1"
)

func TestParseReadsRequestsRepliesAndTags(t *testing.T) {
	t.Parallel()

	request, err := arpcap.Parse(arpcaptest.Request(testMAC, testSender, testTarget))
	if err != nil || request.Op != arpcap.OpRequest || request.SenderMAC != testMAC ||
		request.EtherSource != testMAC || request.EtherTarget != "ff:ff:ff:ff:ff:ff" ||
		request.SenderIP != netip.MustParseAddr(testSender) || request.TargetIP != netip.MustParseAddr(testTarget) ||
		request.VLAN != 0 {
		t.Errorf("request = %+v, %v", request, err)
	}

	reply, err := arpcap.Parse(arpcaptest.Tagged(
		arpcaptest.FromOther(arpcaptest.Reply(testMAC, testSender, testOther, testTarget), testOther), 10,
	))
	if err != nil || reply.Op != arpcap.OpReply || reply.VLAN != 10 || reply.EtherSource != testOther ||
		reply.SenderMAC != testMAC || reply.TargetMAC != testOther {
		t.Errorf("tagged reply = %+v, %v", reply, err)
	}
}

func TestParseRefusesWhatIsNoARPForIPv4(t *testing.T) {
	t.Parallel()

	good := arpcaptest.Request(testMAC, testSender, testTarget)

	for name, change := range map[string]func([]byte){
		"IPv4 ethertype":    func(frame []byte) { frame[13] = 0x00 },
		"hardware type":     func(frame []byte) { frame[15] = 6 },
		"protocol type":     func(frame []byte) { frame[16] = 0x86 },
		"hardware length":   func(frame []byte) { frame[18] = 8 },
		"protocol length":   func(frame []byte) { frame[19] = 16 },
		"RARP operation":    func(frame []byte) { frame[21] = 3 },
		"operation 0":       func(frame []byte) { frame[21] = 0 },
		"two VLAN tags":     func(frame []byte) { frame[12], frame[13] = 0x88, 0xa8 },
		"truncated, tagged": func(frame []byte) { frame[12], frame[13] = 0x81, 0x00 },
	} {
		frame := append([]byte(nil), good[:42]...)
		change(frame)

		_, err := arpcap.Parse(frame)
		if !errors.Is(err, arpcap.ErrNotARP) {
			t.Errorf("%s: error = %v; want ErrNotARP", name, err)
		}
	}

	_, err := arpcap.Parse(good[:41])
	if !errors.Is(err, arpcap.ErrNotARP) {
		t.Errorf("short frame error = %v; want ErrNotARP", err)
	}
}

func TestListenNamesAnInterfaceThatIsNotThere(t *testing.T) {
	t.Parallel()

	_, err := arpcap.Listen("no-such-interface0")
	if err == nil {
		t.Fatal("listening on a missing interface succeeded")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(arpcaptest.Request(testMAC, testSender, testTarget))
	f.Add(arpcaptest.Tagged(arpcaptest.Reply(testMAC, testSender, testOther, testTarget), 4095))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := arpcap.Parse(data)
		if err != nil {
			return
		}

		if frame.Op != arpcap.OpRequest && frame.Op != arpcap.OpReply || !frame.SenderIP.Is4() ||
			!frame.TargetIP.Is4() || frame.VLAN < 0 || frame.VLAN > 4095 || len(frame.SenderMAC) != 17 {
			t.Fatalf("Parse(%x) = %+v", data, frame)
		}
	})
}
