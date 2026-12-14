// Package sharp reads Sharp multifunction printers through their web, with the password of the device: the
// pages the web shows an administrator, read as tables and printed as the printer words them, since their
// words follow the language of the web. A Sharp without a password of its own is read by SNMP, as any printer.
// Through the same web it lists, adds, changes and deletes the user accounts of the printer, lists, adds and
// deletes the contacts of its address book, and allows or forbids the remote operation of its panel by VNC.
package sharp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/device/printer/printermib"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Pages of the web. The login page names the page to open after it in its query.
const (
	loginPage    = "/login.html?/main.html"
	logoutPage   = "/login.html?logoffSubmit"
	mainPage     = "/main.html"
	firmwarePage = "/firmware_version.html"
	countPage    = "/total_count.html"
	// loginButton is the button whose name the login form sends as its action.
	loginButton = "loginbtn"
	// Types of the fields of the login form.
	fieldText     = "text"
	fieldPassword = "password"
	fieldHidden   = "hidden"
)

var (
	// errLogin reports credentials the printer refused.
	errLogin = errors.New("login refused")
	// errUnexpected reports a page this package does not understand.
	errUnexpected = errors.New("unexpected answer from the printer")

	loginForm  = regexp.MustCompile(`(?is)<form[^>]*name="login"[^>]*>(.*?)</form>`)
	formField  = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>|<input\b([^>]*)>`)
	attribute  = regexp.MustCompile(`(?is)\b(name|type|value|maxlength)\s*=\s*"([^"]*)"`)
	firstValue = regexp.MustCompile(`(?is)<option[^>]*value="([^"]*)"`)
	mainArea   = regexp.MustCompile(`(?is)<div id="main"[^>]*>(.*)`)
	block      = regexp.MustCompile(`(?is)<h2[^>]*>(.*?)</h2>|<table([^>]*)>(.*?)</table>`)
	// dataTable is the class of the tables that hold readings; others lay out forms or the page.
	dataTable = regexp.MustCompile(`class="[^"]*\b(matrix|mimicTable)\b`)
	row       = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	cell      = regexp.MustCompile(`(?is)<(td|th)[^>]*>(.*?)</t[dh]>`)
	tag       = regexp.MustCompile(`(?s)<[^>]*>`)
	title     = regexp.MustCompile(`(?is)<title>(.*?)</title>`)
	serial    = regexp.MustCompile(`S/N:\s*(\S+)`)
	bundle    = regexp.MustCompile(`BUNDLE\s+(\S+)`)
)

// Specs returns the Sharp functions.
func Specs() []*action.Spec {
	families := []string{printer.Sharp}

	return append([]*action.Spec{
		{
			Run: status, Kind: config.KindPrinter, Name: "status", Families: families, Change: nil,
			Level: config.LevelRead, Params: nil,
			Summary: "Show the state of the printer, read only. A Sharp whose entry has a password of its own is " +
				"read through its web over HTTPS: model, serial number, firmware, its identification and current " +
				"state, toner and paper trays, and the total counters, as the printer words them; otherwise by " +
				"SNMP, as the printer-mib family.",
		},
		uniform.CheckSpec(config.KindPrinter, families, " Printers: the web, only for a Sharp whose entry has a "+
			"password of its own; a single attempt.", check),
		uniform.UptimeSpec(config.KindPrinter, families, " Sharp: model, serial number and firmware from its web, "+
			"only for a printer whose entry has a password of its own; the web shows no uptime.", uptime),
	}, slices.Concat(userSpecs(families), contactSpecs(families), []*action.Spec{remoteSpec(families)})...)
}

// section is a table of a page with its heading.
type section struct {
	heading string
	rows    [][]string
	// identity marks the table of name and value pairs that identifies the printer.
	identity bool
}

// session is a login on the web of one printer.
type session struct {
	req *action.Request
	web *web.Session
}

// withSession logs in, runs work and logs out, also when work fails.
func withSession(ctx context.Context, req *action.Request, work func(login *session) error) error {
	if !req.Device.OwnPassword() {
		return fmt.Errorf("%w: %s logs in to its web only with a password of its own in the configuration",
			action.ErrUnsupported, req.Name)
	}

	login := &session{req: req, web: nil}

	err := login.login(ctx)
	if err != nil {
		return err
	}

	err = work(login)
	_, logout := login.web.Get(ctx, logoutPage)

	return errors.Join(err, logout)
}

// login sends the login form as the page does, over HTTPS only since it carries the password: the names of
// its fields are generated, so they are read from the page.
func (s *session) login(ctx context.Context) error {
	password, err := s.req.Password()
	if err != nil {
		return err
	}

	s.web, err = web.NewWithTLS(s.req.Address(), s.req.Device.TLS.CAFile, s.req.Device.TLS.SkipVerify)
	if err != nil {
		return err
	}

	s.web.UseHTTPS()

	page, err := s.page(ctx, loginPage)
	if err != nil {
		return err
	}

	form, err := fillLogin(page, s.req.User(), password)
	if err != nil {
		return err
	}

	response, err := s.web.Post(ctx, loginPage, form, web.Referer(s.web.URL(loginPage)))
	if err != nil {
		return err
	}

	// The printer sends an accepted login on to the main page and shows a refused one the form again.
	if response.Status != http.StatusFound || !strings.HasSuffix(response.Location, mainPage) {
		return fmt.Errorf("%w: %s (%s) refused %s and its password", errLogin, s.req.Name, s.req.Family,
			s.req.User())
	}

	return nil
}

// fillLogin builds the login form from its fields in page order: the text field takes the user, the password
// field the password, a list its first choice, action the login button, and hidden fields keep their value.
func fillLogin(page, user, password string) (web.Form, error) {
	match := loginForm.FindStringSubmatch(page)
	if match == nil {
		return nil, fmt.Errorf("%w: no login form", errUnexpected)
	}

	form := web.Form{}

	kinds := map[string]int{}

	for _, field := range formField.FindAllStringSubmatch(match[1], -1) {
		attributes := map[string]string{}
		for _, pair := range attribute.FindAllStringSubmatch(field[1]+field[3], -1) {
			attributes[strings.ToLower(pair[1])] = html.UnescapeString(pair[2])
		}

		kind := attributes["type"]
		if field[1] != "" {
			kind = "select"
		}

		value, sent := fieldValue(kind, attributes["name"], attributes["value"], field[2], user, password)
		if sent {
			form.Add(attributes["name"], value)

			kinds[kind]++
		}
	}

	if kinds[fieldText] != 1 || kinds[fieldPassword] != 1 {
		return nil, fmt.Errorf("%w: the login form has %d user and %d password fields", errUnexpected,
			kinds[fieldText], kinds[fieldPassword])
	}

	return form, nil
}

// fieldValue is what the login form sends for one field, and whether it sends it: buttons and fields
// without a name are left out.
func fieldValue(kind, name, value, options, user, password string) (string, bool) {
	if name == "" {
		return "", false
	}

	switch kind {
	case "select":
		choice := firstValue.FindStringSubmatch(options)
		if choice == nil {
			return "", false
		}

		return choice[1], true
	case fieldText:
		return user, true
	case fieldPassword:
		return password, true
	case fieldHidden:
		switch name {
		case "action":
			return loginButton, true
		case "ordinate":
			// The page sends how far it was scrolled.
			return "0", true
		default:
			return value, true
		}
	default:
		return "", false
	}
}

// page asks for path and returns its text, refusing anything but a page.
func (s *session) page(ctx context.Context, path string) (string, error) {
	response, err := s.web.Get(ctx, path)
	if err != nil {
		return "", err
	}

	if response.Status != http.StatusOK {
		return "", fmt.Errorf("%w: %s answered %d", errUnexpected, path, response.Status)
	}

	return response.Text(), nil
}

// text is the visible text of a piece of page, in one line, without the bidirectional controls the web puts
// around sizes.
func text(piece string) string {
	visible := strings.Map(func(char rune) rune {
		switch char {
		case '\u202a', '\u202c':
			return -1
		case '\u00a0':
			return ' '
		default:
			return char
		}
	}, html.UnescapeString(tag.ReplaceAllString(piece, " ")))

	return strings.Join(strings.Fields(visible), " ")
}

// sections reads the tables of the main area of a page, each with the heading before it, or else with its
// own first header cell.
func sections(page string) []section {
	area := mainArea.FindStringSubmatch(page)
	if area == nil {
		return nil
	}

	var (
		found   []section
		heading string
	)

	for _, match := range block.FindAllStringSubmatch(area[1], -1) {
		if match[1] != "" {
			heading = text(match[1])

			continue
		}

		current := section{heading: heading, rows: nil, identity: strings.Contains(match[2], "mimicTable")}
		heading = ""

		if dataTable.MatchString(match[2]) {
			found = append(found, readRows(current, match[3]))
		}
	}

	return found
}

// readRows adds the rows of a table with text to table; a header row names the table if nothing did.
func readRows(table section, body string) section {
	for _, line := range row.FindAllStringSubmatch(body, -1) {
		var cells []string

		header := false

		for _, piece := range cell.FindAllStringSubmatch(line[1], -1) {
			header = header || strings.EqualFold(piece[1], "th")

			if value := text(piece[2]); value != "" {
				cells = append(cells, value)
			}
		}

		switch {
		case len(cells) == 0:
		case header:
			table.heading = cmp.Or(table.heading, cells[0])
		default:
			table.rows = append(table.rows, cells)
		}
	}

	return table
}

// identity is what the printer tells of itself.
type identity struct {
	model, serial, firmware string
}

func (s *session) identity(ctx context.Context, main string) (identity, error) {
	firmware, err := s.page(ctx, firmwarePage)
	if err != nil {
		return identity{}, err
	}

	found := identity{model: "", serial: "", firmware: ""}

	// The title reads "Page - MODEL".
	if match := title.FindStringSubmatch(main); match != nil {
		_, model, ok := strings.Cut(text(match[1]), " - ")
		if ok {
			found.model = model
		}
	}

	if match := serial.FindStringSubmatch(text(firmware)); match != nil {
		found.serial = match[1]
	}

	if match := bundle.FindStringSubmatch(text(firmware)); match != nil {
		found.firmware = match[1]
	}

	return found, nil
}

func check(ctx context.Context, req *action.Request) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	err = withSession(ctx, req, func(*session) error { return nil })
	if err != nil {
		return err
	}

	req.Printf("%s (%s): web login as %s accepted", req.Name, req.Family, req.User())

	return nil
}

func uptime(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		main, err := login.page(ctx, mainPage)
		if err != nil {
			return err
		}

		found, err := login.identity(ctx, main)
		if err != nil {
			return err
		}

		uniform.PrintSystem(req, uniform.System{
			Name: "", Model: found.model, Serial: found.serial, Firmware: found.firmware, Uptime: "",
		})

		return nil
	})
}

// status reads the web of a Sharp with a password of its own, and the others by SNMP.
func status(ctx context.Context, req *action.Request) error {
	if !req.Device.OwnPassword() {
		return printermib.Status(ctx, req)
	}

	return withSession(ctx, req, func(login *session) error {
		main, err := login.page(ctx, mainPage)
		if err != nil {
			return err
		}

		found, err := login.identity(ctx, main)
		if err != nil {
			return err
		}

		counters, err := login.page(ctx, countPage)
		if err != nil {
			return err
		}

		tables := sections(main)
		// The first table of the counters page holds the totals; the others split them by job.
		if counted := sections(counters); len(counted) > 0 {
			tables = append(tables, counted[0])
		}

		printStatus(req, found, tables)

		return nil
	})
}

func printStatus(req *action.Request, found identity, tables []section) {
	heading := cmp.Or(found.model, "printer")
	if found.serial != "" {
		heading += ", serial " + found.serial
	}

	if found.firmware != "" {
		heading += ", firmware " + found.firmware
	}

	req.Printf("%s: %s", req.Name, heading)

	for _, table := range tables {
		if table.identity {
			printIdentity(req, found, table)
		} else {
			printTable(req, table)
		}
	}
}

// printIdentity writes the name and value pairs the printer identifies itself with, but for the model and the
// serial number, already in the heading.
func printIdentity(req *action.Request, found identity, table section) {
	for _, line := range table.rows {
		if len(line) == 2 && line[1] != found.model && line[1] != found.serial {
			req.Printf("  %s %s", line[0], line[1])
		}
	}
}

// printTable writes a table under its heading, with the first column aligned.
func printTable(req *action.Request, table section) {
	if len(table.rows) == 0 {
		return
	}

	req.Printf("  %s", cmp.Or(table.heading, "-"))

	width := 0
	for _, line := range table.rows {
		width = max(width, len([]rune(line[0])))
	}

	for _, line := range table.rows {
		padding := strings.Repeat(" ", width-len([]rune(line[0])))
		req.Printf("    %s%s  %s", line[0], padding, strings.Join(line[1:], ", "))
	}
}
