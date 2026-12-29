package unificlient

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/filipowm/go-unifi/v2/unifi/official"

	"github.com/inode64/netbrida/internal/config"
)

// ErrMissing distinguishes a missing MAC from a failed site read.
var ErrMissing = errors.New("device not found on UniFi site")

// Device is the public part of one adopted device. The original controller
// objects also hold secrets, even on a read-only account.
type Device struct {
	Measurements

	Locating  *bool
	objectID  string
	IP        string
	Firmware  string
	Parent    string
	State     string
	Serial    string
	MAC       string
	Model     string
	Name      string
	WLANs     []WLAN
	overrides []override
	Ports     []Port
	Radios    []Radio
	Neighbors []Neighbor
	parentID  [16]byte
	id        [16]byte
	Upgrade   bool
}

func (d *localDevice) device() *Device {
	state := "UNKNOWN"
	if d.State != nil {
		state = map[int]string{
			0: "OFFLINE", 1: "ONLINE", 2: "PENDING_ADOPTION", 4: "UPDATING", 5: "GETTING_READY",
			6: "CONNECTION_INTERRUPTED", 7: "ADOPTING", 9: "ADOPTION_ERROR", 11: "ISOLATED",
		}[*d.State]
		if state == "" {
			state = "UNKNOWN"
		}
	}

	dev := &Device{
		WLANs: d.WLANs, overrides: d.Overrides,
		objectID: d.ID, Locating: d.Locating,
		Uptime: d.Uptime, CPU: "", Memory: "", RX: "", TX: "",
		Ports: nil, Radios: nil, Neighbors: nil, Parent: "", parentID: [16]byte{},
		MAC:      d.MAC,
		IP:       d.IP,
		Name:     d.Name,
		Model:    d.Model,
		Serial:   d.Serial,
		Firmware: d.Version,
		State:    state,
		Upgrade:  d.Upgrade,
		id:       [16]byte{},
	}
	d.fill(dev)

	return dev
}

// Devices fails on a truncated page or duplicate MAC, so a partial inventory cannot prove absence.
func (c *Client) Devices(ctx context.Context) (map[string]*Device, error) {
	if c.api == nil {
		return c.localDevices(ctx)
	}

	devices := map[string]*Device{}
	ids := map[[16]byte]bool{}

	err := sitePages(ctx, c.api.Devices().ListAdoptedPage, c.site, func(item official.AdoptedDeviceOverview) error {
		if item.Id == [16]byte{} || item.State == "" || ids[item.Id] {
			return ErrUnexpected
		}

		ids[item.Id] = true
		dev := &Device{
			WLANs: nil, overrides: nil,
			objectID: "", Locating: nil,
			Uptime: nil, CPU: "", Memory: "", RX: "", TX: "",
			Ports: nil, Radios: nil, Neighbors: nil, Parent: "", parentID: [16]byte{},
			MAC:      item.MacAddress,
			IP:       item.IpAddress,
			Name:     item.Name,
			Model:    item.Model,
			Serial:   "",
			Firmware: text(item.FirmwareVersion),
			State:    string(item.State),
			Upgrade:  item.FirmwareUpdatable,
			id:       item.Id,
		}

		return addDevice(devices, dev)
	})
	if err != nil {
		return nil, err
	}

	return devices, nil
}

func (c *Client) localDevices(ctx context.Context) (map[string]*Device, error) {
	devices := map[string]*Device{}

	rows, err := readRows[localDevice](ctx, c, "/stat/device")
	if err != nil {
		return nil, err
	}

	ids := map[string]bool{}

	for index := range rows {
		if key := strings.ToLower(rows[index].ID); key != "" {
			if ids[key] {
				return nil, ErrUnexpected
			}

			ids[key] = true
		}

		if rows[index].Adopted == nil || !*rows[index].Adopted {
			continue
		}

		err = addDevice(devices, rows[index].device())
		if err != nil {
			return nil, err
		}
	}

	return devices, nil
}

// Device returns just the configured MAC even when the API returns the whole site.
func (c *Client) Device(ctx context.Context, mac string) (*Device, error) {
	all, err := c.Devices(ctx)
	if err != nil {
		return nil, err
	}

	dev := all[mac]
	if dev == nil {
		return nil, ErrMissing
	}

	return dev, nil
}

// Statistics adds the latest measurements available for this device.
func (c *Client) Statistics(ctx context.Context, dev *Device) error {
	if c.api == nil {
		return nil
	}

	stats, err := c.api.Devices().GetAdoptedLatestStatistics(ctx, c.site, dev.id)
	if err != nil {
		return fmt.Errorf("UniFi statistics: %w", err)
	}

	dev.Uptime = stats.UptimeSec
	dev.CPU = value(stats.CpuUtilizationPct)

	dev.Memory = value(stats.MemoryUtilizationPct)
	if stats.Uplink != nil {
		dev.RX = value(stats.Uplink.RxRateBps)
		dev.TX = value(stats.Uplink.TxRateBps)
	}

	return nil
}

func addDevice(devices map[string]*Device, dev *Device) error {
	mac, ok := config.EthernetMAC(dev.MAC)
	if !ok || devices[mac] != nil {
		return fmt.Errorf("%w: missing or duplicate device MAC", ErrUnexpected)
	}

	dev.MAC = mac
	dev.Name = strings.Join(strings.Fields(dev.Name), " ")
	devices[mac] = dev

	return nil
}

func text(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

func sitePages[T any, ID ~[16]byte](
	ctx context.Context,
	fetch func(context.Context, ID, *official.ListOptions) (official.Page[T], error),
	site [16]byte,
	visit func(T) error,
) error {
	return pages(ctx, func(ctx context.Context, opts *official.ListOptions) (official.Page[T], error) {
		return fetch(ctx, ID(site), opts)
	}, visit)
}

func pages[T any](
	ctx context.Context,
	fetch func(context.Context, *official.ListOptions) (official.Page[T], error),
	visit func(T) error,
) error {
	opts := &official.ListOptions{Offset: 0, Limit: 0, Filter: ""}
	total := -1

	for {
		page, err := fetch(ctx, opts)
		if err != nil {
			return fmt.Errorf("UniFi page: %w", err)
		}

		if total < 0 {
			total = page.TotalCount
		}

		if incomplete(page, opts.Offset, total) {
			return fmt.Errorf("%w: incomplete page", ErrUnexpected)
		}

		for _, item := range page.Items {
			err = visit(item)
			if err != nil {
				return err
			}
		}

		opts.Offset += page.Count
		if opts.Offset == total {
			return nil
		}
	}
}

func incomplete[T any](page official.Page[T], offset, total int) bool {
	return page.Items == nil || page.TotalCount != total || page.Offset != offset ||
		len(page.Items) != page.Count ||
		page.Count+offset > total ||
		(page.Count == 0 && offset < total)
}
