package snmpclient_test

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

func TestNetemCancellation(t *testing.T) {
	t.Parallel()

	endpoint := os.Getenv("NETBRIDA_SNMP_SIMULATOR")
	if endpoint == "" {
		t.Skip("make test-netem starts an isolated UDP loss lab")
	}

	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}

	portNumber, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}

	client := snmpclient.New(
		host,
		&snmpclient.Options{
			Community: "public",
			Port:      uint16(portNumber),
			Timeout:   100 * time.Millisecond,
			Retries:   10,
		},
	)

	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()

	started := time.Now()

	_, err = client.Get(ctx, ".1.3.6.1.2.1.1.1.0")
	if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("loss did not cancel: %v", err)
	}

	if time.Since(started) > time.Second {
		t.Fatalf("cancellation took %s", time.Since(started))
	}
}
