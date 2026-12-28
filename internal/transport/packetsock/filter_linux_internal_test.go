package packetsock

import "testing"

// frameFor is the start of a frame for a destination whose first byte is first.
func frameFor(first byte) []byte { return []byte{first, 0, 0x5e, 0, 0x53, 1} }

func TestOwnNetworkLeavesTheGroupsOfAVLANInTheKernel(t *testing.T) {
	t.Parallel()

	const host, broadcast, otherHost = 0, 1, 3

	for name, test := range map[string]struct {
		frame []byte
		kind  uint32
		kept  bool
	}{
		"broadcast":           {frame: frameFor(0xff), kind: broadcast, kept: true},
		"broadcast of a VLAN": {frame: frameFor(0xff), kind: otherHost, kept: false},
		"multicast of a VLAN": {frame: frameFor(0x01), kind: otherHost, kept: false},
		"for this host":       {frame: frameFor(0), kind: host, kept: true},
		// Nothing tells its network: ofVLAN reads the rest of the address.
		"for another host": {frame: frameFor(0), kind: otherHost, kept: true},
	} {
		if kept := keeps(t, ownNetwork(nil), test.frame, test.kind); kept != test.kept {
			t.Errorf("%s: kept %t, want %t", name, kept, test.kept)
		}
	}

	refuse := []Instruction{{Code: result, True: 0, False: 0, K: 0}}
	if keeps(t, ownNetwork(refuse), frameFor(0xff), broadcast) {
		t.Error("the program of the capture is not run")
	}
}

// keeps runs program, as the kernel would, on a frame that came in as kind.
func keeps(t *testing.T, program []Instruction, frame []byte, kind uint32) bool {
	t.Helper()

	accumulator := uint32(0)

	for step := 0; step < len(program); step++ {
		code := program[step]
		jump := false

		switch code.Code {
		case loadByte:
			accumulator = kind
			if code.K != packetType {
				accumulator = uint32(frame[code.K])
			}

			continue
		case jumpEqual:
			jump = accumulator == code.K
		case jumpAnySet:
			jump = accumulator&code.K != 0
		case result:
			return code.K != 0
		default:
			t.Fatalf("unknown opcode %#x", code.Code)
		}

		if jump {
			step += int(code.True)
		} else {
			step += int(code.False)
		}
	}

	t.Fatal("the program ends without returning")

	return false
}
