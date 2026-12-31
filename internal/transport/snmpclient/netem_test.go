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

	deadline, _ := ctx.Deadline()
	started := time.Now()

	_, err = client.Get(ctx, ".1.3.6.1.2.1.1.1.0")
	finished := time.Now()

	// The socket can reach the context deadline before the context timer publishes ctx.Err().
	if !errors.Is(err, context.DeadlineExceeded) || finished.Before(deadline) {
		t.Fatalf("expected the context deadline under loss, got %v after %s", err, finished.Sub(started))
	}

	if elapsed := finished.Sub(started); elapsed > time.Second {
		t.Fatalf("cancellation took %s", elapsed)
	}
}
