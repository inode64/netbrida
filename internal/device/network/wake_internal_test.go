package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

func wakeFixture(t *testing.T) (*wakeFunctions, *config.Config, *[][]byte) {
	t.Helper()

	network, cfg := resolveFixture(t)
	packets := new([][]byte)
	wake := &wakeFunctions{network: network, subnets: func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}, nil
	}, send: func(_ context.Context, _ netip.AddrPort, packet []byte) error {
		*packets = append(*packets, slices.Clone(packet))

		return nil
	}}

	return wake, cfg, packets
}

func runWake(
	t *testing.T,
	wake *wakeFunctions,
	cfg *config.Config,
	args map[string]any,
	level config.Level,
) (string, error) {
	t.Helper()

	catalog, err := action.NewCatalog(nil, []*action.Spec{wake.spec()})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Device: "", Function: "wake", Args: testArgs(args),
		Limit: level, Access: cfg.Access, Out: &out, Progress: nil,
	})

	return out.String(), err
}

func TestWakePacketAndIPResolution(t *testing.T) {
	t.Parallel()

	for _, args := range []map[string]any{
		{paramMAC: "00-00-5E-00-53-02", paramBroadcast: "192.0.2.255", paramJSON: true},
		{"ip": resolveIP, paramDevices: []string{resolveSwitchB}, paramJSON: true},
	} {
		wake, cfg, packets := wakeFixture(t)

		out, err := runWake(t, wake, cfg, args, config.LevelWrite)
		if err != nil {
			t.Fatal(err)
		}

		var report wakeReport

		err = json.Unmarshal([]byte(out), &report)
		if err != nil || !report.Sent || report.MAC != resolveMAC || report.Destination != "192.0.2.255:9" ||
			len(*packets) != 1 {
			t.Fatalf("wake result: %s (%v)", out, err)
		}

		packet := (*packets)[0]
		hardware := []byte{0, 0, 0x5e, 0, 0x53, 2}

		if len(packet) != 102 || !bytes.Equal(packet[:6], bytes.Repeat([]byte{0xff}, 6)) {
			t.Fatalf("invalid magic packet: %x", packet)
		}

		if !bytes.Equal(packet[6:], bytes.Repeat(hardware, 16)) {
			t.Fatal("magic packet does not contain 16 copies of the target MAC")
		}
	}
}

func TestWakeDryRunAndAccess(t *testing.T) {
	t.Parallel()

	wake, cfg, packets := wakeFixture(t)
	args := map[string]any{paramMAC: resolveMAC, paramDryRun: true, paramJSON: true}

	out, err := runWake(t, wake, cfg, args, config.LevelRead)
	if err != nil || len(*packets) != 0 || !strings.Contains(out, `"sent": false`) ||
		!strings.Contains(out, "255.255.255.255:9") {
		t.Fatalf("dry run: %s (%v)", out, err)
	}

	args[paramDryRun] = false

	_, err = runWake(t, wake, cfg, args, config.LevelRead)
	if !errors.Is(err, action.ErrDenied) || len(*packets) != 0 {
		t.Fatalf("read-only caller sent a wake packet: %v", err)
	}

	wake.send = func(context.Context, netip.AddrPort, []byte) error { return errFixture }

	out, err = runWake(t, wake, cfg, args, config.LevelWrite)
	if !errors.Is(err, errFixture) || strings.Contains(out, `"sent": true`) {
		t.Fatalf("failed send reported success: %s (%v)", out, err)
	}
}

func TestWakeRejectsInvalidOrAmbiguousTargets(t *testing.T) {
	t.Parallel()

	for _, args := range []map[string]any{
		{},
		{paramMAC: "53:02"},
		{paramMAC: "00:00:00:00:00:00"},
		{paramMAC: "ff:ff:ff:ff:ff:ff"},
		{paramMAC: "01:00:5e:00:53:02"},
		{paramMAC: "00:00:5e:00:53:02:01:02"},
		{paramMAC: "not-a-mac"},
		{paramMAC: resolveMAC, "ip": testPrinter},
		{paramMAC: resolveMAC, "port": 0},
		{paramMAC: resolveMAC, "port": 65536},
		{paramMAC: resolveMAC, paramBroadcast: "ff02::1"},
		{paramMAC: resolveMAC, paramBroadcast: "0.0.0.0"},
		{paramMAC: resolveMAC, paramLocalOnly: true},
		{"ip": "bad"},
		{"ip": "0.0.0.0"},
		{"ip": testPrinter},
		{"ip": "192.0.2.199"},
		{"ip": "198.51.100.1"},
	} {
		wake, cfg, packets := wakeFixture(t)

		_, err := runWake(t, wake, cfg, args, config.LevelWrite)
		if !errors.Is(err, action.ErrArguments) || len(*packets) != 0 {
			t.Fatalf("invalid target %v was not rejected before sending: %v", args, err)
		}
	}
}

func TestWakeSubnetBroadcastAndLocalResolution(t *testing.T) {
	t.Parallel()

	wake, cfg, packets := wakeFixture(t)
	wake.subnets = func() ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/23"), netip.MustParsePrefix("192.0.2.65/26")}, nil
	}

	destination, err := wake.destination(netip.MustParseAddr("192.0.2.80"), "")
	if err != nil || destination.String() != "192.0.2.127" {
		t.Fatalf("most specific subnet: %s (%v)", destination, err)
	}

	out, err := runWake(
		t,
		wake,
		cfg,
		map[string]any{"ip": testPrinter, paramLocalOnly: true, paramJSON: true},
		config.LevelWrite,
	)
	if err != nil || len(*packets) != 1 || !strings.Contains(out, "192.0.3.255:9") ||
		!strings.Contains(out, testPrinterMAC) {
		t.Fatalf("local-only wake: %s (%v)", out, err)
	}

	wake.subnets = func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}, nil }

	_, err = wake.destination(netip.MustParseAddr("192.0.2.1"), "")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("/32 used as broadcast: %v", err)
	}
}

func TestMagicPacketReachesUDPSocket(t *testing.T) {
	t.Parallel()

	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0, Zone: ""})
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // Test socket cleanup.

	endpoint, err := netip.ParseAddrPort(listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	hardware, err := wakeMAC(resolveMAC)
	if err != nil {
		t.Fatal(err)
	}

	want := magicPacket(hardware)

	err = sendMagicPacket(t.Context(), endpoint, want)
	if err != nil {
		t.Fatal(err)
	}

	err = listener.SetReadDeadline(time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	buffer := make([]byte, 200)

	count, _, err := listener.ReadFromUDP(buffer)
	if err != nil || !bytes.Equal(buffer[:count], want) {
		t.Fatalf("received wrong packet: %x (%v)", buffer[:count], err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err = sendMagicPacket(ctx, endpoint, want)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled send: %v", err)
	}
}
