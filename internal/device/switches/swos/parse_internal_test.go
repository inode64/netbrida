package swos

import (
	"context"
	"errors"
	"testing"

	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

func FuzzSystem(f *testing.F) {
	f.Add("{upt:0x1770,sid:'6162',brd:'4353533130362d31472d34502d3153',id:'737731',ver:'322e3139'}")
	f.Add("{brd:'0'}")
	f.Fuzz(func(t *testing.T, body string) {
		info, err := parseSystem(body)
		if err == nil && (info.Serial == "" || info.Model == "" || info.Firmware == "" || info.Uptime == "") {
			t.Fatal("incomplete identity")
		}
	})
}

func TestCancelledVerification(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	conn := &client{web: web.New("192.0.2.1"), user: "admin", password: ""}

	var before uniform.System

	err := conn.verify(ctx, before, "2.20")
	if !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}
