package sharp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Pages and forms of the user accounts. The forms post to the page that shows them: the user form, opened
// from the list, posts to the list.
const (
	userListPage  = "/account_userlist.html"
	userEntryPage = "/account_user_entry.html?userid="
	userListForm  = "accuserlist"
	userEntryForm = "accountuserentry"
	// Buttons, sent as the action of their form.
	previousButton = "prevbtn"
	nextButton     = "nextbtn"
	addButton      = "addbtn"
	deleteButton   = "deletebtn"
	submitButton   = "submitbtn"
	actionField    = "action"
	// Fields of the user form, numbered by the web as its own script checks them; keyField and keyAgainField
	// take the password of the user and its confirmation.
	userNameField  = "ggt_textbox(1)"
	loginNameField = "ggt_textbox(6)"
	keyField       = "ggt_textbox(7)"
	keyAgainField  = "ggt_textbox(49)"
	emailField     = "ggt_textbox(8)"
	authorityField = "ggt_select(13)"
	// rowField is the check box of a row of the list; its value is the row on the page and the user number.
	rowField = "ggt_table(4,0)"
	// selectionField marks, a bit per user, the users chosen on other pages of the list.
	selectionField = "ggt_hidden(10)"
	// maxListPages bounds the walk through a list, of ten users or fifty contacts a page.
	maxListPages = 200
	// Kinds of form controls besides the types of inputs.
	kindSelect   = "select"
	kindCheckbox = "checkbox"
	kindRadio    = "radio"
	// Parameters.
	idParam       = "id"
	nameParam     = "name"
	loginParam    = "login"
	emailParam    = "email"
	passwordParam = "password_file"
	// secretParam takes the password of the user directly.
	secretParam = "password"
	likeParam   = "like"
)

var (
	// errRefused reports a change the printer did not make.
	errRefused = errors.New("refused by the printer")

	control    = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>|<input\b([^>]*)>`)
	option     = regexp.MustCompile(`(?is)<option\b([^>]*)>([^<]*)`)
	quoted     = regexp.MustCompile(`"[^"]*"`)
	userLink   = regexp.MustCompile(`(?is)<a\b[^>]*href="[^"]*userid=(\d+)"[^>]*>(.*?)</a>`)
	errorBlock = regexp.MustCompile(`(?is)<(\w+)\b[^>]*\b(?:class|id)="[^"]*err[^"]*"[^>]*>(.*?)</`)
)

// listing is a list of the web shown a page at a time, with a check box per row, whose buttons post its form
// back to it.
type listing struct {
	path, form string
	// row is the check box of a row; its value starts with the row on the page and the id of the entry.
	row string
	// chosen are the fields that keep the entries chosen on other pages: zeros when there are none.
	chosen []string
}

// userList is the list of the user accounts.
func userList() listing {
	return listing{path: userListPage, form: userListForm, row: rowField, chosen: []string{selectionField}}
}

// account is a user of the printer.
type account struct {
	id, name, email, authority string
}

// formControl is one control of a form, with what the browser would send for it.
type formControl struct {
	kind, name, value string
	options           [][2]string
	// maxLength is the length the browser lets a text field take, 0 without a limit.
	maxLength         int
	checked, disabled bool
}

// webSpec is a function of the family done through the web of the printer.
func webSpec(families []string, name string, level config.Level, run func(context.Context, *action.Request) error,
	summary string, params ...action.Param,
) *action.Spec {
	return &action.Spec{
		Run: run, Kind: config.KindPrinter, Name: name, Families: families, Change: nil, Level: level,
		Params: params, Summary: summary,
	}
}

func userSpecs(families []string) []*action.Spec {
	return []*action.Spec{
		webSpec(families, "users", config.LevelRead, listUsers,
			"List the user accounts of a Sharp through its web, only for an entry with a password of its own: "+
				"number, name, email and authority group, as the printer words them. The web hides login names "+
				"and passwords."),
		webSpec(families, "user-add", config.LevelWrite, addUser,
			"Add a user account to a Sharp through its web, and check it in the list. An existing name is "+
				"refused. With like, the new user takes the groups and authentication of that user; otherwise the "+
				"defaults of the printer. The web cannot put the user on the quick login screen of the panel: "+
				"its icons are registered only on the touch panel.",
			addUserParams()...),
		webSpec(families, "user-edit", config.LevelWrite, editUser,
			"Change one user account of a Sharp through its web after matching its number and name: its email, "+
				"and with like the groups and authentication of that user. The form is sent as the browser does, "+
				"so the login name and the password stay as they are; then the form is read again to check the "+
				"change. Useful for a user registered on the quick login screen of the panel, which gets the "+
				"defaults of the printer.",
			action.Param{
				Name: idParam, Type: action.String, Required: true,
				Description: "Number of the user, as users lists it.",
			},
			action.Param{
				Name: nameParam, Type: action.String, Required: true,
				Description: "Exact name of the user, to guard against changing another.",
			},
			action.Param{
				Name: emailParam, Type: action.String, Required: false,
				Description: "New email address of the user.",
			},
			action.Param{
				Name: likeParam, Type: action.String, Required: false,
				Description: "Exact name of a user whose groups (index, organizations, page limit, authority, " +
					"favourite operations) and authentication the user takes.",
			}),
		webSpec(families, "user-delete", config.LevelWrite, deleteUser,
			"Delete one user account of a Sharp after matching its number and name, then check it is gone from "+
				"the list.",
			action.Param{
				Name: idParam, Type: action.String, Required: true,
				Description: "Number of the user, as users lists it.",
			},
			action.Param{
				Name: nameParam, Type: action.String, Required: true,
				Description: "Exact name of the user, to guard against deleting another.",
			}),
	}
}

func addUserParams() []action.Param {
	return []action.Param{
		{
			Name: nameParam, Type: action.String, Required: true,
			Description: "User name, up to 255 characters.",
		},
		{
			Name: loginParam, Type: action.String, Required: false,
			Description: "Login name; the user name when empty.",
		},
		{
			Name: passwordParam, Type: action.String, Required: false,
			Description: "Owner-only file with the password of the user; this or password is required.",
		},
		{
			Name: secretParam, Type: action.Secret, Required: false,
			Description: "Password of the user, given directly instead of password_file. Typed on the command " +
				"line it stays in the shell history and shows in ps to the other users of the host.",
		},
		{
			Name: emailParam, Type: action.String, Required: false,
			Description: "Email address of the user.",
		},
		{
			Name: likeParam, Type: action.String, Required: false,
			Description: "Exact name of a user whose groups (index, organizations, page limit, authority, " +
				"favourite operations) and authentication the new user takes.",
		},
	}
}

func listUsers(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		users, err := login.users(ctx)
		if err != nil {
			return err
		}

		for index := range users {
			users[index], err = login.details(ctx, users[index])
			if err != nil {
				return err
			}
		}

		// The web orders the list its own way; by number reads better.
		slices.SortFunc(users, func(a, b account) int { return cmp.Compare(number(a.id), number(b.id)) })
		req.Printf("%s: %d users", req.Name, len(users))
		printUsers(req, users)

		return nil
	})
}

func printUsers(req *action.Request, users []account) {
	idWidth, nameWidth, emailWidth := 0, 0, 0
	for _, user := range users {
		idWidth = max(idWidth, len(user.id))
		nameWidth = max(nameWidth, len([]rune(user.name)))
		emailWidth = max(emailWidth, len([]rune(cmp.Or(user.email, "-"))))
	}

	for _, user := range users {
		req.Printf("  %*s  %s%s  %s%s  %s", idWidth, user.id, user.name, pad(user.name, nameWidth),
			cmp.Or(user.email, "-"), pad(cmp.Or(user.email, "-"), emailWidth), cmp.Or(user.authority, "-"))
	}
}

// number is the user number, listed as digits.
func number(id string) int {
	value, err := strconv.Atoi(id)
	if err != nil {
		return 0
	}

	return value
}

func pad(value string, width int) string {
	return strings.Repeat(" ", width-len([]rune(value)))
}

// listed is a name as the lists of the printer show it, with its runs of spaces as one: sent otherwise, a new
// entry would not be found by its name.
func listed(name string) string { return strings.Join(strings.Fields(name), " ") }

func addUser(ctx context.Context, req *action.Request) error {
	user := account{id: "", name: listed(req.Args.String(nameParam)), email: "", authority: ""}
	user.email = strings.TrimSpace(req.Args.String(emailParam))
	loginName := cmp.Or(strings.TrimSpace(req.Args.String(loginParam)), user.name)
	like := strings.TrimSpace(req.Args.String(likeParam))

	if user.name == "" {
		return fmt.Errorf("%w: the user needs a name", action.ErrArguments)
	}

	password, err := userPassword(req)
	if err != nil {
		return err
	}

	return withSession(ctx, req, func(login *session) error {
		model, err := login.prepareAdd(ctx, user.name, like)
		if err != nil {
			return err
		}

		controls, err := login.openUserForm(ctx)
		if err != nil {
			return err
		}

		err = fillUser(controls, user, loginName, password, model)
		if err != nil {
			return err
		}

		err = login.submitUser(ctx, controls)
		if err != nil {
			return err
		}

		return login.reportAdded(ctx, req, user.name, asked(controls, model))
	})
}

// userPassword is the password of the new user, given directly or read from its owner-only file.
func userPassword(req *action.Request) (string, error) {
	path, given := req.Args.String(passwordParam), req.Args.String(secretParam)

	switch {
	case path != "" && given != "":
		return "", fmt.Errorf("%w: give password or password_file, not both", action.ErrArguments)
	case given != "":
		req.Masker.Add(given, "<USER_PASSWORD>")

		return given, nil
	case path == "":
		return "", fmt.Errorf("%w: the user needs password or password_file", action.ErrArguments)
	}

	password, err := config.SecretFile(path)
	if err != nil {
		return "", fmt.Errorf("user password: %w", err)
	}

	req.Masker.Add(password, "<USER_PASSWORD>")

	return password, nil
}

// prepareAdd refuses a name already in use and returns the form of the user to copy, nil without one.
func (s *session) prepareAdd(ctx context.Context, name, like string) ([]formControl, error) {
	users, err := s.users(ctx)
	if err != nil {
		return nil, err
	}

	if slices.ContainsFunc(users, func(user account) bool { return strings.EqualFold(user.name, name) }) {
		return nil, fmt.Errorf("%w: %s already has a user called %q", action.ErrArguments, s.req.Name, name)
	}

	return s.modelForm(ctx, users, like)
}

// modelForm returns the form of the user of users called like, whose groups another user takes; nil without
// one.
func (s *session) modelForm(ctx context.Context, users []account, like string) ([]formControl, error) {
	if like == "" {
		return nil, nil
	}

	index := slices.IndexFunc(users, func(user account) bool { return user.name == like })
	if index < 0 {
		return nil, fmt.Errorf("%w: %s has no user called %q to copy", action.ErrArguments, s.req.Name, like)
	}

	return s.userForm(ctx, users[index].id)
}

// openUserForm asks the list for a new user and returns the empty form.
func (s *session) openUserForm(ctx context.Context) ([]formControl, error) {
	list, err := s.page(ctx, userListPage)
	if err != nil {
		return nil, err
	}

	page, err := s.press(ctx, userList(), list, addButton)
	if err != nil {
		return nil, err
	}

	return formControls(page, userEntryForm)
}

// fillUser writes the user into the empty form, with the groups of model when there is one.
func fillUser(controls []formControl, user account, loginName, password string, model []formControl) error {
	for _, field := range []struct{ name, kind, value string }{
		{userNameField, fieldText, user.name},
		{loginNameField, fieldText, loginName},
		{keyField, fieldPassword, password},
		{keyAgainField, fieldPassword, password},
		{emailField, fieldText, user.email},
	} {
		index := slices.IndexFunc(controls, func(c formControl) bool { return c.name == field.name })
		if index < 0 || controls[index].kind != field.kind {
			return fmt.Errorf("%w: the user form has no %s field %s", errUnexpected, field.kind, field.name)
		}

		controls[index].value = field.value
	}

	takeGroups(controls, model)

	return nil
}

// takeGroups sets in controls the choices of the lists and radios of model, the form of another user.
func takeGroups(controls, model []formControl) {
	for _, copied := range model {
		if copied.disabled || (copied.kind != kindSelect && (copied.kind != kindRadio || !copied.checked)) {
			continue
		}

		choose(controls, copied)
	}
}

// choose sets in controls the choice copied made in its select or radio group, when the form offers it.
func choose(controls []formControl, copied formControl) {
	for index := range controls {
		target := &controls[index]
		if target.name != copied.name || target.kind != copied.kind || target.disabled {
			continue
		}

		switch copied.kind {
		case kindSelect:
			if slices.ContainsFunc(target.options, func(choice [2]string) bool { return choice[0] == copied.value }) {
				target.value = copied.value
			}
		case kindRadio:
			target.checked = target.value == copied.value
		}
	}
}

// submitUser sends the filled form; the printer shows the form again when it refuses it.
func (s *session) submitUser(ctx context.Context, controls []formControl) error {
	setValue(controls, actionField, submitButton)

	response, err := s.web.Post(ctx, userListPage, submission(controls), web.Referer(s.web.URL(userListPage)))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: the user form answered %d", errUnexpected, response.Status)
	}

	if hasForm(response.Text(), userEntryForm) {
		return fmt.Errorf("%w: %s did not add the user: %s", errRefused, s.req.Name, refusal(response.Text()))
	}

	return nil
}

// asked are the settings of the filled form of a new user that were chosen for it: the email and the groups it takes
// from model. The printer sets the rest.
func asked(controls, model []formControl) map[string]string {
	chosen, taken := settings(controls), settings(model)
	maps.DeleteFunc(chosen, func(name, _ string) bool {
		_, copied := taken[name]

		return !copied && name != emailField
	})

	return chosen
}

// reportAdded finds the new user in the list, checks that its form holds wanted and prints it as users does.
func (s *session) reportAdded(ctx context.Context, req *action.Request, name string, wanted map[string]string) error {
	users, err := s.users(ctx)
	if err != nil {
		return err
	}

	index := slices.IndexFunc(users, func(user account) bool { return user.name == name })
	if index < 0 {
		return fmt.Errorf("%w: %s accepted the user but does not list %q", errRefused, s.req.Name, name)
	}

	controls, err := s.userForm(ctx, users[index].id)
	if err != nil {
		return err
	}

	if reason := difference(settings(controls), wanted); reason != "" {
		return fmt.Errorf("%w: %s added user %s otherwise: %s", errRefused, s.req.Name, users[index].id, reason)
	}

	req.Printf("%s: user added", req.Name)
	printUsers(req, []account{describe(users[index], controls)})

	return nil
}

func editUser(ctx context.Context, req *action.Request) error {
	target := account{
		id: strings.TrimSpace(req.Args.String(idParam)), name: req.Args.String(nameParam),
		email: strings.TrimSpace(req.Args.String(emailParam)), authority: "",
	}
	like := strings.TrimSpace(req.Args.String(likeParam))

	if !identified(target) {
		return fmt.Errorf("%w: give the number and the exact name of the user", action.ErrArguments)
	}

	if target.email == "" && like == "" {
		return fmt.Errorf("%w: give email, like or both", action.ErrArguments)
	}

	return withSession(ctx, req, func(login *session) error {
		model, err := login.prepareEdit(ctx, target, like)
		if err != nil {
			return err
		}

		controls, err := login.userForm(ctx, target.id)
		if err != nil {
			return err
		}

		err = fillEdit(controls, target, model)
		if err != nil {
			return err
		}

		// The form of a user opened from its link posts back to its own page.
		path := userEntryPage + target.id

		response, err := login.web.Post(ctx, path, submission(controls), web.Referer(login.web.URL(path)))
		if err != nil {
			return err
		}

		if !response.Success() {
			return fmt.Errorf("%w: the user form answered %d", errUnexpected, response.Status)
		}

		return login.reportEdited(ctx, req, target, settings(controls), response.Text())
	})
}

// identified reports whether user has a name and a number made of digits.
func identified(user account) bool {
	return user.id != "" && strings.Trim(user.id, "0123456789") == "" && user.name != ""
}

// prepareEdit checks that user target.id is called target.name and returns the form of the user to copy, nil
// without one.
func (s *session) prepareEdit(ctx context.Context, target account, like string) ([]formControl, error) {
	users, err := s.users(ctx)
	if err != nil {
		return nil, err
	}

	index := slices.IndexFunc(users, func(user account) bool { return user.id == target.id })

	switch {
	case index < 0:
		return nil, fmt.Errorf("%w: %s has no user %s called %q", action.ErrArguments, s.req.Name, target.id,
			target.name)
	case users[index].name != target.name:
		return nil, fmt.Errorf("%w: user %s of %s is %q, not %q", action.ErrArguments, target.id, s.req.Name,
			users[index].name, target.name)
	}

	return s.modelForm(ctx, users, like)
}

// fillEdit writes into the form of user target its new email and the groups of model, when there is one. The
// login name stays masked and the passwords empty, as the browser sends them when only other fields change.
func fillEdit(controls []formControl, target account, model []formControl) error {
	name := slices.IndexFunc(controls, func(c formControl) bool { return c.name == userNameField })
	if name < 0 || listed(controls[name].value) != target.name {
		return fmt.Errorf("%w: the form of user %s is not the one of %q", errUnexpected, target.id, target.name)
	}

	if target.email != "" {
		email := slices.IndexFunc(controls, func(c formControl) bool { return c.name == emailField })
		if email < 0 || controls[email].kind != fieldText {
			return fmt.Errorf("%w: the user form has no %s field %s", errUnexpected, fieldText, emailField)
		}

		controls[email].value = target.email
	}

	takeGroups(controls, model)
	setValue(controls, actionField, submitButton)

	return nil
}

// settings are what a form holds that user-edit may change: the email and the choice of each list and group of
// radios.
func settings(controls []formControl) map[string]string {
	held := map[string]string{}

	for _, current := range controls {
		switch {
		case current.disabled:
		case current.name == emailField, current.kind == kindSelect, current.kind == kindRadio && current.checked:
			held[current.name] = current.value
		}
	}

	return held
}

// difference tells the first of the settings wanted that held does not have; empty when it has them all.
func difference(held, wanted map[string]string) string {
	for _, name := range slices.Sorted(maps.Keys(wanted)) {
		if held[name] != wanted[name] {
			return fmt.Sprintf("%s holds %q, not %q", name, held[name], wanted[name])
		}
	}

	return ""
}

// reportEdited reads the form of target again, checks that it holds wanted and prints the user as users does.
// answer is the page the printer showed after the change, whose message tells why it refused one.
func (s *session) reportEdited(ctx context.Context, req *action.Request, target account,
	wanted map[string]string, answer string,
) error {
	controls, err := s.userForm(ctx, target.id)
	if err != nil {
		return err
	}

	if reason := difference(settings(controls), wanted); reason != "" {
		if hasForm(answer, userEntryForm) {
			reason = refusal(answer)
		}

		return fmt.Errorf("%w: %s did not change user %s: %s", errRefused, s.req.Name, target.id, reason)
	}

	req.Printf("%s: user %s %s changed", req.Name, target.id, target.name)
	printUsers(req, []account{describe(target, controls)})

	return nil
}

func deleteUser(ctx context.Context, req *action.Request) error {
	target := account{
		id: strings.TrimSpace(req.Args.String(idParam)), name: req.Args.String(nameParam), email: "", authority: "",
	}

	if !identified(target) {
		return fmt.Errorf("%w: give the number and the exact name of the user", action.ErrArguments)
	}

	return withSession(ctx, req, func(login *session) error {
		found, err := login.deleteListed(ctx, target)
		if err != nil {
			return err
		}

		if !found {
			return fmt.Errorf("%w: %s has no user %s called %q", action.ErrArguments, req.Name, target.id, target.name)
		}

		users, err := login.users(ctx)
		if err != nil {
			return err
		}

		if slices.ContainsFunc(users, func(user account) bool { return user.id == target.id }) {
			return fmt.Errorf("%w: %s still lists user %s", errRefused, req.Name, target.id)
		}

		req.Printf("%s: user %s %s deleted", req.Name, target.id, target.name)

		return nil
	})
}

// deleteListed finds target in the list and deletes it when its name matches, reporting whether it was listed.
func (s *session) deleteListed(ctx context.Context, target account) (bool, error) {
	found := false

	err := s.walk(ctx, userList(), func(page string) (bool, error) {
		listed := listedUsers(page)

		index := slices.IndexFunc(listed, func(user account) bool { return user.id == target.id })
		if index < 0 {
			return false, nil
		}

		if listed[index].name != target.name {
			return true, fmt.Errorf("%w: user %s of %s is %q, not %q", action.ErrArguments, target.id, s.req.Name,
				listed[index].name, target.name)
		}

		found = true

		return true, s.deleteRow(ctx, userList(), page, target.id)
	})

	return found, err
}

// deleteRow ticks the row of entry target on page of list, and only that row, and presses delete.
func (s *session) deleteRow(ctx context.Context, list listing, page, target string) error {
	controls, err := formControls(page, list.form)
	if err != nil {
		return err
	}

	ticked := 0

	for index := range controls {
		current := &controls[index]

		switch {
		case slices.Contains(list.chosen, current.name) && strings.Trim(current.value, "0,") != "":
			return fmt.Errorf("%w: entries of other pages are already chosen in the list", errUnexpected)
		case current.name == list.row && current.kind == kindCheckbox:
			fields := strings.Split(current.value, ",")

			current.checked = len(fields) > 1 && fields[1] == target
			if current.checked {
				ticked++
			}
		}
	}

	if ticked != 1 {
		return fmt.Errorf("%w: entry %s has %d rows on its page", errUnexpected, target, ticked)
	}

	setValue(controls, actionField, deleteButton)

	response, err := s.web.Post(ctx, list.path, submission(controls), web.Referer(s.web.URL(list.path)))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: delete answered %d", errUnexpected, response.Status)
	}

	return nil
}

// users reads every page of the list.
func (s *session) users(ctx context.Context) ([]account, error) {
	var users []account

	err := s.walk(ctx, userList(), func(page string) (bool, error) {
		users = append(users, listedUsers(page)...)

		return false, nil
	})

	return users, err
}

// walk shows visit each page of list from the first, until visit is done or the list ends. The web keeps the
// page of a list in the session, so it goes back to the first one before.
func (s *session) walk(ctx context.Context, list listing, visit func(page string) (bool, error)) error {
	page, err := s.page(ctx, list.path)
	if err != nil {
		return err
	}

	for range maxListPages {
		if !buttonEnabled(page, previousButton) {
			break
		}

		page, err = s.press(ctx, list, page, previousButton)
		if err != nil {
			return err
		}
	}

	for range maxListPages {
		// The absence of an entry means nothing in a page without the list, such as a notice.
		if !hasForm(page, list.form) {
			return fmt.Errorf("%w: %s answered a page without its list", errUnexpected, list.path)
		}

		done, err := visit(page)
		if err != nil || done || !buttonEnabled(page, nextButton) {
			return err
		}

		page, err = s.press(ctx, list, page, nextButton)
		if err != nil {
			return err
		}
	}

	return fmt.Errorf("%w: the list %s has more than %d pages", errUnexpected, list.path, maxListPages)
}

// press sends the form of list shown in page with button as its action and returns the page the printer
// answers.
func (s *session) press(ctx context.Context, list listing, page, button string) (string, error) {
	controls, err := formControls(page, list.form)
	if err != nil {
		return "", err
	}

	setValue(controls, actionField, button)

	response, err := s.web.Post(ctx, list.path, submission(controls), web.Referer(s.web.URL(list.path)))
	if err != nil {
		return "", err
	}

	if response.Status != http.StatusOK {
		return "", fmt.Errorf("%w: %s answered %d", errUnexpected, button, response.Status)
	}

	return response.Text(), nil
}

// userForm reads the form of user id.
func (s *session) userForm(ctx context.Context, id string) ([]formControl, error) {
	return s.form(ctx, userEntryPage+id, userEntryForm)
}

// form reads the controls of the form called name of the page at path.
func (s *session) form(ctx context.Context, path, name string) ([]formControl, error) {
	page, err := s.page(ctx, path)
	if err != nil {
		return nil, err
	}

	return formControls(page, name)
}

// details adds to user the email and the authority group of its form.
func (s *session) details(ctx context.Context, user account) (account, error) {
	controls, err := s.userForm(ctx, user.id)
	if err != nil {
		return user, err
	}

	return describe(user, controls), nil
}

// describe adds to user the email and the authority group of its form.
func describe(user account, controls []formControl) account {
	for _, current := range controls {
		switch current.name {
		case emailField:
			user.email = current.value
		case authorityField:
			for _, choice := range current.options {
				if choice[0] == current.value {
					user.authority = choice[1]
				}
			}
		}
	}

	return user
}

// listedUsers reads the users of one page of the list from the links to their forms.
func listedUsers(page string) []account {
	area := mainArea.FindStringSubmatch(page)
	if area == nil {
		return nil
	}

	var users []account

	for _, link := range userLink.FindAllStringSubmatch(area[1], -1) {
		users = append(users, account{id: link[1], name: text(link[2]), email: "", authority: ""})
	}

	return users
}

// formControls reads the controls of the form called name, in page order.
func formControls(page, name string) ([]formControl, error) {
	form := regexp.MustCompile(`(?is)<form\b[^>]*\bname\s*=\s*"` + regexp.QuoteMeta(name) + `"[^>]*>(.*?)</form>`)

	match := form.FindStringSubmatch(page)
	if match == nil {
		return nil, fmt.Errorf("%w: no %s form", errUnexpected, name)
	}

	var controls []formControl

	for _, found := range control.FindAllStringSubmatch(match[1], -1) {
		attributes := found[1] + found[3]
		current := formControl{
			kind: cmp.Or(strings.ToLower(attributeValue(attributes, "type")), fieldText),
			name: attributeValue(attributes, "name"), value: attributeValue(attributes, "value"), options: nil,
			checked: flagged(attributes, "checked"), disabled: flagged(attributes, "disabled"), maxLength: 0,
		}

		// A missing or broken limit leaves the field unlimited, as the browser does.
		current.maxLength, _ = strconv.Atoi(attributeValue(attributes, "maxlength")) //nolint:errcheck // Unlimited.

		if found[1] != "" {
			current.kind, current.value = kindSelect, ""

			// A list without a chosen option sends its first one.
			for index, choice := range option.FindAllStringSubmatch(found[2], -1) {
				value := attributeValue(choice[1], "value")
				current.options = append(current.options, [2]string{value, text(choice[2])})

				if index == 0 || flagged(choice[1], "selected") {
					current.value = value
				}
			}
		}

		if current.name != "" {
			controls = append(controls, current)
		}
	}

	return controls, nil
}

func attributeValue(attributes, name string) string {
	for _, pair := range attribute.FindAllStringSubmatch(attributes, -1) {
		if strings.EqualFold(pair[1], name) {
			return html.UnescapeString(pair[2])
		}
	}

	return ""
}

// flagged reports an attribute such as checked, written bare or with a value, outside the quoted values.
func flagged(attributes, name string) bool {
	words := strings.FieldsFunc(strings.ToLower(quoted.ReplaceAllString(attributes, " ")), func(char rune) bool {
		return char == '=' || char == '/' || char == ' ' || char == '\t' || char == '\n' || char == '\r'
	})

	return slices.Contains(words, name)
}

// submission is what the browser sends for controls: enabled fields with a value, checked boxes and choices,
// and no buttons.
func submission(controls []formControl) web.Form {
	form := web.Form{}

	for _, current := range controls {
		switch {
		case current.disabled:
		case current.kind == kindCheckbox || current.kind == kindRadio:
			if current.checked {
				form.Add(current.name, current.value)
			}
		case current.kind == "button" || current.kind == "submit" || current.kind == "image" ||
			current.kind == "file" || current.kind == "reset":
		default:
			form.Add(current.name, current.value)
		}
	}

	return form
}

// setValue sets the first control called name.
func setValue(controls []formControl, name, value string) {
	for index := range controls {
		if controls[index].name == name {
			controls[index].value = value

			return
		}
	}
}

func hasForm(page, name string) bool {
	_, err := formControls(page, name)

	return err == nil
}

// buttonEnabled reports whether page has the button called name and it is not disabled.
func buttonEnabled(page, name string) bool {
	for _, found := range control.FindAllStringSubmatch(page, -1) {
		if attributeValue(found[3], "name") == name {
			return !flagged(found[3], "disabled")
		}
	}

	return false
}

// refusal is the message of a page the printer showed again, or a description of it when it has none.
func refusal(page string) string {
	return cmp.Or(message(page), "it showed the form again")
}

// message is the error message a page shows, empty without one.
func message(page string) string {
	if match := errorBlock.FindStringSubmatch(page); match != nil {
		return text(match[2])
	}

	return ""
}
