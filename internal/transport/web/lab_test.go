package web_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/web"
)

func TestLabHTTP(t *testing.T) {
	t.Parallel()

	endpoint := os.Getenv("NETBRIDA_HTTP_LAB")
	if endpoint == "" {
		t.Skip("make test-toxiproxy or test-mitmproxy starts the HTTP lab")
	}

	session := web.New(endpoint)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	response, err := session.Get(ctx, "/status")

	failure := os.Getenv("NETBRIDA_HTTP_FAILURE")
	if failure != "" {
		if err == nil {
			t.Fatal("fault injection did not fail the request")
		}

		if failure == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("latency did not cancel: %v", err)
		}

		if failure == "reset" && ctx.Err() != nil {
			t.Fatalf("reset waited for deadline: %v", err)
		}

		return
	}

	if err != nil {
		t.Fatal(err)
	}

	if response.Status != 200 || response.Text() != `{"model":"lab-switch","status":"ok"}` {
		t.Fatalf("replay: %+v", response)
	}
}
