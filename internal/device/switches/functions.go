package switches

import (
	"context"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Set holds the families with a web implementation.
type Set struct {
	families map[string]*Family
}

// NewSet registers families.
func NewSet(families ...*Family) *Set {
	set := &Set{families: make(map[string]*Family, len(families))}
	for _, family := range families {
		set.families[family.Name] = family
	}

	return set
}

// Kind describes the switch device type for the catalog.
func (*Set) Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindSwitch, Families: Names()}
}

// Family returns the web implementation of a family.
func (s *Set) Family(name string) (*Family, error) {
	family, found := s.families[name]
	if !found {
		return nil, fmt.Errorf("%w: family %s has no web implementation", action.ErrUnsupported, name)
	}

	return family, nil
}

// Specs returns the functions every switch family shares.
func (s *Set) Specs() []*action.Spec {
	webFamilies := s.implemented()

	return []*action.Spec{
		{
			Run: detect, Kind: config.KindSwitch, Name: "detect", Families: nil, Params: nil,
			Summary: "Recognize the switch family from its web login page.", Change: nil, Level: config.LevelRead,
		},
		uniform.CheckSpec(config.KindSwitch, webFamilies, " Switches: the web (default) of every family; the "+
			"console only on TP-Link new switches, whose console tells a refused login, by telnet.", s.check),
		{
			Run: s.save, Kind: config.KindSwitch, Name: "save", Families: webFamilies, Params: nil,
			Summary: "Save the running configuration as the startup one.", Change: nil, Level: config.LevelWrite,
		},
		s.passwordSpec(webFamilies),
		consoleSpec(),
		dialogSpec(),
		{
			Run:      s.webGet,
			Kind:     config.KindSwitch,
			Name:     "web",
			Families: webFamilies,
			Change:   nil,
			Level:    config.LevelAdmin,
			Summary: "Log in and GET each path, showing the pages with passwords and tokens hidden. " +
				"TOKEN in a path becomes the session token. Only GET pages and data scripts: some " +
				"D-Link DGS-1210 form handlers change the switch even on GET.",
			Params: []action.Param{
				{Name: "paths", Description: "Paths to request, one per line.", Type: action.Lines, Required: true},
				{
					Name: "width", Description: "Cut lines to this many characters (default 220).",
					Type: action.Integer, Required: false,
				},
			},
		},
	}
}

// resolve detects the family of a device that does not set one. A page no family recognizes resolves to
// Unknown rather than failing, so detect can say so and the console still works; functions that need a
// family then refuse it.
func resolve(ctx context.Context, _ *config.Config, _ string, device *config.Device) (string, error) {
	session, err := web.NewWithTLS(device.Address, device.TLS.CAFile, device.TLS.SkipVerify)
	if err != nil {
		return "", err
	}

	return Detect(ctx, session)
}

func (s *Set) implemented() []string {
	names := make([]string, 0, len(s.families))
	for _, name := range Names() {
		if _, found := s.families[name]; found {
			names = append(names, name)
		}
	}

	return names
}

func detect(ctx context.Context, req *action.Request) error {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return err
	}

	family, err := Detect(ctx, session)
	if err != nil {
		return err
	}

	scheme := "http"
	if session.HTTPS() {
		scheme = "https"
	}

	req.Printf("%s: %s (%s)", req.Name, family, scheme)

	return nil
}

func (s *Set) check(ctx context.Context, req *action.Request) error {
	family, err := s.Family(req.Family)
	if err != nil {
		return err
	}

	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	// The point is a login: a session an earlier call left proves nothing about the password.
	req.Release(ctx)

	if via == uniform.ViaConsole {
		if family.CheckConsole == nil {
			return uniform.NoCheck(req, via)
		}

		err = family.CheckConsole(ctx, req)
		if err != nil {
			return err
		}

		req.Printf("%s (%s): console login as %s accepted", req.Name, family.Name, req.User())

		return nil
	}

	return With(ctx, req, family, func(*Conn) error {
		req.Printf("%s (%s): login as %s accepted", req.Name, family.Name, req.User())

		return nil
	})
}

// SaveConfiguration reports success only after the switch stores the running configuration.
func SaveConfiguration(ctx context.Context, req *action.Request, session Session) error {
	err := session.Save(ctx)
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}

	req.Printf("%s: configuration saved", req.Name)

	return nil
}

func (s *Set) save(ctx context.Context, req *action.Request) error {
	family, err := s.Family(req.Family)
	if err != nil {
		return err
	}

	return With(ctx, req, family, func(conn *Conn) error {
		err := conn.Session.Save(ctx)
		if err != nil {
			return fmt.Errorf("save: %w", err)
		}

		req.Printf("%s (%s): configuration saved", req.Name, family.Name)

		return nil
	})
}

const defaultWidth = 220

func (s *Set) webGet(ctx context.Context, req *action.Request) error {
	family, err := s.Family(req.Family)
	if err != nil {
		return err
	}

	width := req.Args.Int("width")
	if width <= 0 {
		width = defaultWidth
	}

	return With(ctx, req, family, func(conn *Conn) error {
		for _, path := range req.Args.Lines("paths") {
			response, err := conn.Web.Get(ctx, strings.ReplaceAll(path, "TOKEN", conn.Session.Token()))
			if err != nil {
				return err
			}

			req.Printf("===== %s (HTTP %d)", path, response.Status)

			// Pages carry form tokens of their own besides the session one, such as the per-page Gambits of
			// D-Link DGS-1210 switches.
			page := longHex.ReplaceAllString(strings.ReplaceAll(response.Text(), "\r", ""), "<TOKEN>")

			for line := range strings.SplitSeq(page, "\n") {
				if strings.TrimSpace(line) != "" {
					req.Printf("%s", Cut(line, width))
				}
			}
		}

		return nil
	})
}

// Cut returns at most the first width characters of line.
func Cut(line string, width int) string {
	runes := []rune(line)
	if len(runes) <= width {
		return line
	}

	return string(runes[:width])
}
