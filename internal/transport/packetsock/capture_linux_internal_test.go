package packetsock

import (
	"net"
	"slices"
	"syscall"
	"testing"
)

func TestOfVLANKnowsAFrameOfAnotherNetworkByItsMark(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}
	other := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
	broadcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	for name, test := range map[string]struct {
		mac, target net.HardwareAddr
		kind        uint8
		vlan        bool
	}{
		"broadcast":                {mac: mac, target: broadcast, kind: syscall.PACKET_BROADCAST, vlan: false},
		"broadcast of a VLAN":      {mac: mac, target: broadcast, kind: syscall.PACKET_OTHERHOST, vlan: true},
		"for this host":            {mac: mac, target: mac, kind: syscall.PACKET_HOST, vlan: false},
		"for this host, of a VLAN": {mac: mac, target: mac, kind: syscall.PACKET_OTHERHOST, vlan: true},
		"for another host":         {mac: mac, target: other, kind: syscall.PACKET_OTHERHOST, vlan: false},
		"without a MAC address":    {mac: nil, target: nil, kind: syscall.PACKET_OTHERHOST, vlan: false},
	} {
		frame := slices.Concat(test.target, mac)
		if name == "without a MAC address" {
			frame = nil
		}

		if vlan := ofVLAN(frame, test.kind, test.mac); vlan != test.vlan {
			t.Errorf("%s: of a VLAN %t, want %t", name, vlan, test.vlan)
		}
	}
}
