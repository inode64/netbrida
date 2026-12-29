// Package unificlient reads UniFi Network sites over HTTPS. A key uses the
// Integration API. A local account uses the standalone controller's sessions.
package unificlient

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"

	"github.com/filipowm/go-unifi/v2/unifi/official"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

// ErrUnexpected means the controller did not give enough information to identify or verify the device.
var ErrUnexpected = errors.New("unexpected UniFi response")

// Client is bound to one site for its lifetime.
type Client struct {
	api  official.Client
	wire *transport
	path string
	site [16]byte
}

type transport struct {
	session *web.Session
	key     string
	csrf    string
}

// Open never tries a second authentication method after a refusal.
func Open(ctx context.Context, cfg *config.Controller, masker *secret.Masker) (*Client, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: missing UniFi controller", config.ErrInvalid)
	}

	value, err := cfg.Secret()
	if err != nil {
		return nil, err
	}

	masker.Add(value, "<UNIFI_SECRET>")

	session, err := web.NewWithTLS(cfg.Address, cfg.TLS.CAFile, cfg.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	session.UseHTTPS()
	wire := &transport{session: session, key: "", csrf: ""}

	client := &Client{api: nil, wire: wire, path: "/api/s/" + cfg.Site, site: [16]byte{}}
	if cfg.APIKeyFile == "" {
		err = client.login(ctx, cfg.User, value, masker)
		if err != nil {
			return nil, err
		}

		return client, nil
	}

	wire.key = value

	base := "/integration/v1"
	if !cfg.Standalone {
		base = "/proxy/network" + base
	}

	client.api = official.New(wire, base, nil)

	err = client.selectSite(ctx, cfg.Site)
	if err != nil {
		return nil, fmt.Errorf("UniFi site: %w", err)
	}

	return client, nil
}

// Close releases a local console session. API keys have no session.
func (c *Client) Close(ctx context.Context) error {
	if c.api != nil {
		return nil
	}

	return c.wire.Post(ctx, "/api/logout", struct{}{}, nil)
}

// Version reports the running Network application version, not the device firmware.
func (c *Client) Version(ctx context.Context) (string, error) {
	if c.api != nil {
		info, err := c.api.Info().Get(ctx)
		if err != nil {
			return "", fmt.Errorf("UniFi info: %w", err)
		}

		if info.ApplicationVersion == "" {
			return "", ErrUnexpected
		}

		return info.ApplicationVersion, nil
	}

	rows, err := readRows[struct {
		Version string `json:"version"`
	}](ctx, c, "/stat/sysinfo")
	if err != nil {
		return "", err
	}

	if len(rows) != 1 || rows[0].Version == "" {
		return "", ErrUnexpected
	}

	return rows[0].Version, nil
}

// selectSite validates the complete list before trusting the reference for a write.
func (c *Client) selectSite(ctx context.Context, name string) error {
	ids := map[[16]byte]bool{}

	err := pages(ctx, c.api.Sites().ListPage, func(item official.SiteOverview) error {
		if item.ID == [16]byte{} || ids[item.ID] {
			return ErrUnexpected
		}

		ids[item.ID] = true
		if item.InternalReference == name {
			if c.site != [16]byte{} {
				return ErrUnexpected
			}

			c.site = item.ID
		}

		return nil
	})
	if err != nil {
		return err
	}

	if c.site == [16]byte{} {
		return official.ErrSiteNotFound
	}

	return nil
}

func (c *Client) login(ctx context.Context, user, password string, masker *secret.Masker) error {
	credentials := map[string]string{"username": user, "password": password}

	err := c.wire.Post(ctx, "/api/login", credentials, nil)
	if err != nil {
		return err
	}

	masker.Add(c.wire.csrf, "<TOKEN>")

	for _, name := range []string{"unifises", "csrf_token", "TOKEN"} {
		masker.Add(c.wire.session.Cookie(name), "<TOKEN>")
	}

	return nil
}

func (w *transport) Get(ctx context.Context, path string, _, output any) error {
	return w.request(ctx, http.MethodGet, path, nil, output)
}

func (w *transport) Post(ctx context.Context, path string, input, output any) error {
	return w.request(ctx, http.MethodPost, path, input, output)
}

// The SDK requires every verb even for the device group, which uses only GET and POST.
func (*transport) Put(context.Context, string, any, any) error    { return errors.ErrUnsupported }
func (*transport) Patch(context.Context, string, any, any) error  { return errors.ErrUnsupported }
func (*transport) Delete(context.Context, string, any, any) error { return errors.ErrUnsupported }

func (w *transport) request(ctx context.Context, method, path string, input, output any) error {
	var (
		body []byte
		err  error
	)
	if input != nil {
		body, err = json.Marshal(input)
		if err != nil {
			return fmt.Errorf("encode UniFi request: %w", err)
		}
	}

	options := []web.Option{web.Header("Accept", "application/json")}
	if w.key != "" {
		options = append(options, web.Header("X-API-Key", w.key))
	}

	if w.csrf != "" {
		options = append(options, web.Header("X-CSRF-Token", w.csrf))
	}

	resp, err := w.session.Do(ctx, method, path, "application/json", body, options...)
	if err != nil {
		return err
	}

	if resp.Status < http.StatusOK || resp.Status >= http.StatusMultipleChoices {
		return fmt.Errorf("%w: UniFi %s HTTP %d", ErrUnexpected, method, resp.Status)
	}

	if w.key == "" {
		if token := resp.Header.Get("X-Csrf-Token"); token != "" {
			w.csrf = token
		}

		return decodeLocal(resp.Body, output)
	}

	if output == nil {
		return nil
	}
	// Errors from JSON decoders may include values from the private response.
	err = json.Unmarshal(resp.Body, output)
	if err != nil {
		return fmt.Errorf("%w: invalid Integration API JSON", ErrUnexpected)
	}

	return nil
}

func decodeLocal(data []byte, output any) error {
	var reply struct {
		Meta struct {
			RC string `json:"rc"`
		} `json:"meta"`
		Data jsontext.Value `json:"data"`
	}

	err := json.Unmarshal(data, &reply)
	if err != nil || reply.Meta.RC != "ok" {
		return fmt.Errorf("%w: local API refused the request or returned invalid JSON", ErrUnexpected)
	}

	if output == nil {
		return nil
	}

	if reply.Data.Kind() != '[' {
		return ErrUnexpected
	}

	err = json.Unmarshal(reply.Data, output)
	if err != nil {
		return fmt.Errorf("%w: invalid local API data", ErrUnexpected)
	}

	return nil
}

func readRows[T any](ctx context.Context, c *Client, path string) ([]T, error) {
	var rows []T

	err := c.wire.Get(ctx, c.path+path, nil, &rows)

	return rows, err
}
