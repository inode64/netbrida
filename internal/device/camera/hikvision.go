package camera

import (
	"context"
	"encoding/xml"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Calls of the Hikvision ISAPI, which answer XML.
const (
	hikvisionInfo = "/ISAPI/System/deviceInfo"
	hikvisionTime = "/ISAPI/System/time"
)

// hikvision reads a Hikvision camera or recorder, which asks for HTTP Digest on every call.
type hikvision struct {
	req *action.Request
}

// deviceInfo is the part of the DeviceInfo answer the uptime function shows.
type deviceInfo struct {
	DeviceName      string `xml:"deviceName"`
	Model           string `xml:"model"`
	SerialNumber    string `xml:"serialNumber"`
	FirmwareVersion string `xml:"firmwareVersion"`
}

func (h *hikvision) check(ctx context.Context) error {
	_, err := h.system(ctx)

	return err
}

func (h *hikvision) system(ctx context.Context) (uniform.System, error) {
	text, err := digestGet(ctx, h.req, hikvisionInfo)
	if err != nil {
		return uniform.System{}, err
	}

	var info deviceInfo

	err = xml.Unmarshal([]byte(text), &info)
	if err != nil {
		return uniform.System{}, fmt.Errorf("%w: %s: %w", errUnexpected, hikvisionInfo, err)
	}

	if info == (deviceInfo{DeviceName: "", Model: "", SerialNumber: "", FirmwareVersion: ""}) {
		return uniform.System{}, fmt.Errorf("%w: %s described no device", errUnexpected, hikvisionInfo)
	}

	return uniform.System{
		Name: info.DeviceName, Model: info.Model, Serial: info.SerialNumber, Firmware: info.FirmwareVersion, Uptime: "",
	}, nil
}

// clock reads the date and time wherever the Time answer gives it, so it does not depend on its element
// names; its UTC offset is taken when given.
func (h *hikvision) clock(ctx context.Context) (uniform.Answer, error) {
	return digestClock(ctx, h.req, hikvisionTime)
}
