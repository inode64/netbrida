package camera

import (
	"context"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Calls of the Dahua HTTP API (DAHUA HTTP API FOR IPC 1.40, sections 9.2.1 and 9.8), each answering
// key=value lines.
const (
	dahuaType    = "/cgi-bin/magicBox.cgi?action=getDeviceType"
	dahuaName    = "/cgi-bin/magicBox.cgi?action=getMachineName"
	dahuaVersion = "/cgi-bin/magicBox.cgi?action=getSoftwareVersion"
	// dahuaTime answers "result=2011-7-3 21:02:32", the local time of the camera.
	dahuaTime = "/cgi-bin/global.cgi?action=getCurrentTime"
)

// dahua reads a Dahua camera or recorder, which asks for HTTP Digest on every call.
type dahua struct {
	req *action.Request
}

func (d *dahua) check(ctx context.Context) error {
	_, err := digestGet(ctx, d.req, dahuaType)

	return err
}

func (d *dahua) system(ctx context.Context) (uniform.System, error) {
	values := map[string]string{}

	// The device type comes first: a refused password stops there, after a single attempt.
	for _, path := range []string{dahuaType, dahuaName, dahuaVersion} {
		text, err := digestGet(ctx, d.req, path)
		if err != nil {
			return uniform.System{}, err
		}

		for line := range strings.Lines(text) {
			key, value, found := strings.Cut(line, "=")
			if found {
				values[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
	}

	return uniform.System{Name: values["name"], Model: values["type"], Firmware: values["version"], Uptime: ""}, nil
}

func (d *dahua) clock(ctx context.Context) (uniform.Answer, error) {
	text, err := digestGet(ctx, d.req, dahuaTime)
	if err != nil {
		return uniform.Answer{}, err
	}

	return uniform.FindClock(text, time.Now())
}
