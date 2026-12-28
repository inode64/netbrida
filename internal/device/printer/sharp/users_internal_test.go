package sharp

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/printer"
)

const (
	testUserKey  = "fixture-user-key"
	testListMark = "fixture-list-token"
	// Users of the fixture.
	modelName = "Ana Abello"
	roomName  = "Sala"
	newName   = "Neus Romero"
	// editedEmail is the address user-edit gives.
	editedEmail = "sala2@example.invalid"
)

// fakeUser is one account of the fake printer.
type fakeUser struct {
	name, login, email, key, index, authority, auth string
	id                                              int
}

// fakeUsers is the user list of a Sharp: pages of perPage users, the page shown kept in the session, the user
// form opened from the list and posted back to it, and the form of a user opened from its link and posted back
// to its own page.
type fakeUsers struct {
	selection string
	users     []fakeUser
	deleted   []string
	page      int
	perPage   int
	nextID    int
	adds      int
	edits     int
}

func newFakeUsers() *fakeUsers {
	return &fakeUsers{
		selection: "00,00,", deleted: nil, page: 1, perPage: 2, nextID: 13, adds: 0, edits: 0,
		users: []fakeUser{
			{
				id: 1, name: "Carlos Gil", login: "Carlos Gil", email: "cgil@example.invalid", key: "k1",
				index: "1", authority: "0", auth: "0",
			},
			{
				id: 12, name: "Zoe", login: "Zoe", email: "", key: "k4", index: "1", authority: "2", auth: "0",
			},
			{
				id: 2, name: modelName, login: modelName, email: "", key: "k2", index: "32", authority: "4",
				auth: "1",
			},
			{
				id: 10, name: roomName, login: roomName, email: "sala@example.invalid", key: "k3", index: "1",
				authority: "2", auth: "0",
			},
		},
	}
}

func (f *fakeUsers) serve(writer http.ResponseWriter, request *http.Request) {
	_ = request.ParseForm() //nolint:errcheck // A broken form is answered as an unknown one.
	form := request.PostForm

	switch {
	case request.Method == http.MethodGet && request.URL.Path == userListPage:
		writeText(writer, f.listPage())
	case request.Method == http.MethodGet && request.URL.Path == "/account_user_entry.html":
		id, _ := strconv.Atoi(request.URL.Query().Get("userid")) //nolint:errcheck // Unknown users are empty.
		writeText(writer, entryPage(f.user(id), ""))
	case request.URL.Path == userListPage && form.Has("accuserlistwebchange") &&
		form.Get("token1") == testListMark:
		f.listAction(writer, form)
	case form.Has("accountuserentrywebchange") && form.Get("action") == submitButton:
		f.submitEntry(writer, request, form)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// submitEntry answers the user form: posted to the list it adds a user, posted to the page of a user it changes
// that user.
func (f *fakeUsers) submitEntry(writer http.ResponseWriter, request *http.Request, form url.Values) {
	switch {
	case request.URL.Path == userListPage:
		f.submit(writer, form)
	case request.Method == http.MethodPost && request.URL.Path == "/account_user_entry.html":
		id, _ := strconv.Atoi(request.URL.Query().Get("userid")) //nolint:errcheck // Unknown users are not found.
		f.edit(writer, id, form)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeUsers) listAction(writer http.ResponseWriter, form url.Values) {
	switch form.Get("action") {
	case previousButton:
		f.page = max(f.page-1, 0)
	case nextButton:
		f.page = min(f.page+1, f.pages()-1)
	case addButton:
		writeText(writer, entryPage(fakeUser{
			id: 0, name: "", login: "", email: "", key: "", index: "1", authority: "2", auth: "0",
		}, ""))

		return
	case deleteButton:
		f.deleted = append(f.deleted, form["ggt_table(4,0)"]...)
		for _, row := range form["ggt_table(4,0)"] {
			_, id, _ := strings.Cut(row, ",")
			f.users = slices.DeleteFunc(f.users, func(user fakeUser) bool { return strconv.Itoa(user.id) == id })
		}

		f.page = min(f.page, f.pages()-1)
	}

	writeText(writer, f.listPage())
}

// submit adds the user of form, refusing a login name in use as the printer does: with the form again.
func (f *fakeUsers) submit(writer http.ResponseWriter, form url.Values) {
	user := fakeUser{
		id: f.nextID, name: form.Get(userNameField), login: form.Get(loginNameField), email: form.Get(emailField),
		key: form.Get(keyField), index: form.Get("ggt_select(4)"), authority: form.Get(authorityField),
		auth: form.Get("ggt_radio(9)"),
	}

	if slices.ContainsFunc(f.users, func(other fakeUser) bool { return other.login == user.login }) ||
		user.key != form.Get(keyAgainField) {
		writeText(writer, entryPage(user, `<div class="errorMessage">This login name is already in use.</div>`))

		return
	}

	f.nextID++
	f.adds++
	f.users = append(f.users, user)

	redirect(writer, userListPage)
}

// edit changes user id as the printer does with the form of an existing user: a login name still masked and
// empty passwords keep the ones it has, and an email without @ is refused with the form again.
func (f *fakeUsers) edit(writer http.ResponseWriter, id int, form url.Values) {
	index := slices.IndexFunc(f.users, func(user fakeUser) bool { return user.id == id })
	if index < 0 {
		writer.WriteHeader(http.StatusNotFound)

		return
	}

	f.edits++
	user := &f.users[index]

	if email := form.Get(emailField); email != "" && !strings.Contains(email, "@") {
		writeText(writer, entryPage(*user, `<div class="errorMessage">Invalid e-mail address.</div>`))

		return
	}

	if login := form.Get(loginNameField); login != strings.Repeat("*", len(user.login)) {
		user.login = login
	}

	if key := form.Get(keyField); key != "" {
		user.key = key
	}

	user.name, user.email, user.index = form.Get(userNameField), form.Get(emailField), form.Get("ggt_select(4)")
	user.authority, user.auth = form.Get(authorityField), form.Get("ggt_radio(9)")

	redirect(writer, userListPage)
}

func (f *fakeUsers) pages() int { return max(1, (len(f.users)+f.perPage-1)/f.perPage) }

func (f *fakeUsers) user(number int) fakeUser {
	for _, user := range f.users {
		if user.id == number {
			return user
		}
	}

	return fakeUser{id: number, name: "", login: "", email: "", key: "", index: "", authority: "", auth: ""}
}

func (f *fakeUsers) listPage() string {
	first := f.page * f.perPage
	shown := f.users[first:min(first+f.perPage, len(f.users))]
	rows := make([]string, 0, len(shown))

	for row, user := range shown {
		rows = append(rows, fmt.Sprintf(
			`<tr><td><input type="hidden" name ="accuserlistseluser(%[1]d)" value="%[2]d">`+
				`<input name="ggt_table(4,0)" type="checkbox" id="element4_%[1]d" value="%[1]d,%[2]d" >`+
				`<label for="element4_%[1]d"><input type="hidden" name ="chkloginname(%[1]d)" value="%[3]s">`+
				`<a href="&#x2F;account_user_entry.html?userid=%[2]d">&nbsp;%[4]s</a></label></td><td>%[2]d</td></tr>`,
			row,
			user.id,
			html.EscapeString(user.name),
			strings.ReplaceAll(html.EscapeString(user.name), " ", "&nbsp;"),
		))
	}

	return page("User List", `<form name="accuserlist" action="#" method="post">`+
		`<input type="hidden" name="accuserlistwebchange" value="">`+
		`<select name="ggt_select(3)" size="1" onChange="validate(this.name)"><option value="1" selected="selected">`+
		`10</option><option value="2" >20</option></select>`+
		`<input type="hidden" name="ggt_hidden(10)" value="`+f.selection+`">`+
		`<table class="matrix"><tbody>`+strings.Join(rows, "")+`</tbody></table>`+
		button(previousButton, f.page > 0)+button(nextButton, f.page < f.pages()-1)+
		button(addButton, true)+button(deleteButton, true)+
		`<input type="hidden" name="action" value=""><input type="hidden" name="token1" value="`+testListMark+`">`+
		`<input type="hidden" name="ordinate" value=""></form>`+
		`<table class="layout"><tr><td>Total Users: `+strconv.Itoa(len(f.users))+`</td></tr></table>`)
}

func button(name string, enabled bool) string {
	if enabled {
		return `<input name="` + name + `" type="button" value="` + name + `" class="designBtn1 pie" >`
	}

	return `<input name="` + name + `" type="button" value="` + name + `" class="designDisableBtn1 pie" ` +
		`disabled="disabled">`
}

func entryPage(user fakeUser, notice string) string {
	choice := func(value, current, label string) string {
		selected := ""
		if value == current {
			selected = ` selected="selected"`
		}

		return `<option value="` + value + `"` + selected + `>` + label + `</option>`
	}
	radio := func(value string) string {
		checked := ""
		if value == user.auth {
			checked = " checked"
		}

		return `<input type="radio" name="ggt_radio(9)" value="` + value + `"` + checked + `>`
	}
	login := strings.Repeat("*", len(user.login))

	return page("User Registration", notice+`<form method="post" name="accountuserentry"  action="#">`+
		`<input type="hidden" name="accountuserentrywebchange" value="">`+
		`<input type="text" name="ggt_textbox(1)" value="`+html.EscapeString(user.name)+`">`+
		`<input type="checkbox" name="ggt_checkbox(2)" value="1">`+
		`<select name="ggt_select(4)" size="1">`+choice("1", user.index, "Us1")+choice("32", user.index, "Us32")+
		`</select><input type="text" name="ggt_textbox(6)" value="`+login+`">`+
		`<input type="password" name="ggt_textbox(7)" value=""><input type="password" name="ggt_textbox(49)" value="">`+
		`<input type="text" name="ggt_textbox(8)" value="`+html.EscapeString(user.email)+`">`+
		`<input name="globalSearchBtn" type="button" value="Search">`+radio("0")+radio("1")+
		`<select name="ggt_select(13)" size="1">`+choice("0", user.authority, "Administrator")+
		choice("2", user.authority, "User")+choice("4", user.authority, "Color&nbsp;prohibited")+`</select>`+
		`<input type="hidden" name="ggt_radio(17)" value="0">`+
		`<input type="radio" name="ggt_radio(17)" value="0" checked disabled>`+
		`<input type="radio" name="ggt_radio(17)" value="1" disabled>`+
		`<input name="submitbtn" type="button" value="Submit(U)"><input type="hidden" name="action" value="">`+
		`<input type="hidden" name="token1" value="entry-token"></form>`)
}

// userRequest is a request to the fake printer with its user list and args.
func userRequest(t *testing.T, args map[string]string) (*fakeSharp, *action.Request, *bytes.Buffer) {
	t.Helper()

	fake := newSharp(t)
	fake.users = newFakeUsers()
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	for name, value := range args {
		req.Args.Set(name, value)
	}

	return fake, req, out
}

func TestUsersListsEveryPageFromTheFirst(t *testing.T) {
	t.Parallel()

	fake, req, out := userRequest(t, nil)

	err := listUsers(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := "imp1: 4 users\n" +
		"   1  Carlos Gil  cgil@example.invalid  Administrator\n" +
		"   2  Ana Abello  -                     Color prohibited\n" +
		"  10  Sala        sala@example.invalid  User\n" +
		"  12  Zoe         -                     User\n"
	if out.String() != want {
		t.Fatalf("users\n%s\nwant\n%s", out.String(), want)
	}

	if fake.count("POST "+loginPage) != 1 || fake.count("GET "+logoutPage) != 1 {
		t.Fatalf("requests %v; want one login and one logout", fake.requests)
	}
}

func TestUserAddTakesTheGroupsOfAnotherUser(t *testing.T) {
	t.Parallel()

	fake, req, out := userRequest(t, map[string]string{
		nameParam: newName, loginParam: "nromero", emailParam: "nromero@example.invalid",
		passwordParam: keyFile(t, testUserKey+"\n"), likeParam: modelName,
	})

	err := addUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	added := fake.users.user(13)

	want := fakeUser{
		id: 13, name: newName, login: "nromero", email: "nromero@example.invalid", key: testUserKey,
		index: "32", authority: "4", auth: "1",
	}
	if added != want {
		t.Fatalf("added %+v; want %+v", added, want)
	}

	if out.String() != "imp1: user added\n  13  Neus Romero  nromero@example.invalid  Color prohibited\n" {
		t.Fatalf("output %q", out.String())
	}
}

func TestUserAddWithoutAModelKeepsTheDefaultsAndTheNameAsLogin(t *testing.T) {
	t.Parallel()

	fake, req, _ := userRequest(t, map[string]string{
		nameParam: newName, passwordParam: keyFile(t, testUserKey),
	})

	err := addUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	added := fake.users.user(13)
	if added.login != newName || added.index != "1" || added.authority != "2" || added.auth != "0" ||
		added.email != "" {
		t.Fatalf("added %+v; want the name as login and the defaults of the form", added)
	}
}

func TestUserAddRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args map[string]string
		want error
		name string
	}{
		{name: "name in use", want: action.ErrArguments, args: map[string]string{nameParam: "carlos gil"}},
		{name: "unknown model", want: action.ErrArguments, args: map[string]string{
			nameParam: newName, likeParam: "Nobody",
		}},
		{name: "login in use", want: errRefused, args: map[string]string{
			nameParam: newName, loginParam: roomName,
		}},
		{name: "no name", want: action.ErrArguments, args: map[string]string{nameParam: " "}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			test.args[passwordParam] = keyFile(t, testUserKey)
			fake, req, out := userRequest(t, test.args)

			err := addUser(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("user-add: %v; want %v", err, test.want)
			}

			if fake.users.adds != 0 || len(fake.users.users) != 4 {
				t.Fatalf("users %+v; want none added", fake.users.users)
			}

			if strings.Contains(out.String()+err.Error(), testUserKey) {
				t.Fatalf("the password of the user shows: %q, %v", out.String(), err)
			}
		})
	}
}

func TestUserAddShowsTheMessageOfTheRefusal(t *testing.T) {
	t.Parallel()

	_, req, _ := userRequest(t, map[string]string{
		nameParam: newName, loginParam: roomName, passwordParam: keyFile(t, testUserKey),
	})

	err := addUser(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "This login name is already in use.") {
		t.Fatalf("user-add with a login in use: %v; want the message of the printer", err)
	}
}

func TestUserAddTakesThePasswordDirectly(t *testing.T) {
	t.Parallel()

	fake, req, out := userRequest(t, map[string]string{nameParam: newName, secretParam: testUserKey})

	err := addUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	if added := fake.users.user(13); added.key != testUserKey {
		t.Fatalf("added %+v; want the password given", added)
	}

	if strings.Contains(out.String(), testUserKey) {
		t.Fatalf("the password of the user shows: %q", out.String())
	}
}

func TestUserAddNeedsOnePassword(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args map[string]string
		name string
	}{
		{name: "none", args: map[string]string{nameParam: newName}},
		{name: "both", args: map[string]string{
			nameParam: newName, secretParam: testUserKey, passwordParam: keyFile(t, testUserKey),
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := userRequest(t, test.args)

			err := addUser(t.Context(), req)
			if !errors.Is(err, action.ErrArguments) || len(fake.requests) != 0 {
				t.Fatalf("user-add: %v, requests %v; want refused before connecting", err, fake.requests)
			}
		})
	}
}

func TestUserEditTakesTheEmailAndTheGroupsOfAnotherUser(t *testing.T) {
	t.Parallel()

	fake, req, out := userRequest(t, map[string]string{
		idParam: "10", nameParam: roomName, emailParam: editedEmail, likeParam: modelName,
	})

	err := editUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	// The login name and the password are the ones the room had.
	want := fakeUser{
		id: 10, name: roomName, login: roomName, email: editedEmail, key: "k3", index: "32",
		authority: "4", auth: "1",
	}
	if edited := fake.users.user(10); edited != want {
		t.Fatalf("edited %+v; want %+v", edited, want)
	}

	if out.String() != "imp1: user 10 Sala changed\n  10  Sala  sala2@example.invalid  Color prohibited\n" {
		t.Fatalf("output %q", out.String())
	}

	if fake.count("POST /account_user_entry.html?userid=10") != 1 {
		t.Fatalf("requests %v; want the form posted once to the page of the user", fake.requests)
	}
}

func TestUserEditOnlyTheEmailKeepsTheGroups(t *testing.T) {
	t.Parallel()

	fake, req, _ := userRequest(t, map[string]string{
		idParam: "2", nameParam: modelName, emailParam: editedEmail,
	})

	err := editUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := fakeUser{
		id: 2, name: modelName, login: modelName, email: editedEmail, key: "k2", index: "32",
		authority: "4", auth: "1",
	}
	if edited := fake.users.user(2); edited != want {
		t.Fatalf("edited %+v; want %+v", edited, want)
	}
}

func TestUserEditRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args  map[string]string
		want  error
		name  string
		posts int
	}{
		{name: "name of another user", want: action.ErrArguments, posts: 0, args: map[string]string{
			idParam: "2", nameParam: roomName, emailParam: editedEmail,
		}},
		{name: "unknown number", want: action.ErrArguments, posts: 0, args: map[string]string{
			idParam: "7", nameParam: roomName, emailParam: editedEmail,
		}},
		{name: "not a number", want: action.ErrArguments, posts: 0, args: map[string]string{
			idParam: "x", nameParam: roomName, emailParam: editedEmail,
		}},
		{name: "nothing to change", want: action.ErrArguments, posts: 0, args: map[string]string{
			idParam: "10", nameParam: roomName,
		}},
		{name: "unknown model", want: action.ErrArguments, posts: 0, args: map[string]string{
			idParam: "10", nameParam: roomName, likeParam: "Nobody",
		}},
		{name: "email refused", want: errRefused, posts: 1, args: map[string]string{
			idParam: "10", nameParam: roomName, emailParam: "sala", likeParam: modelName,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := userRequest(t, test.args)

			err := editUser(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("user-edit: %v; want %v", err, test.want)
			}

			if fake.users.edits != test.posts || !slices.Equal(fake.users.users, newFakeUsers().users) {
				t.Fatalf("%d edits, users %+v; want %d and none changed", fake.users.edits, fake.users.users,
					test.posts)
			}
		})
	}
}

func TestUserEditShowsTheMessageOfTheRefusal(t *testing.T) {
	t.Parallel()

	_, req, _ := userRequest(t, map[string]string{idParam: "10", nameParam: roomName, emailParam: "sala"})

	err := editUser(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "Invalid e-mail address.") {
		t.Fatalf("user-edit with a broken email: %v; want the message of the printer", err)
	}
}

func TestUserDeleteTicksOnlyItsRow(t *testing.T) {
	t.Parallel()

	fake, req, out := userRequest(t, map[string]string{idParam: "10", nameParam: roomName})

	err := deleteUser(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(fake.users.deleted, []string{"1,10"}) || len(fake.users.users) != 3 {
		t.Fatalf("deleted %v, left %+v; want only row 1,10", fake.users.deleted, fake.users.users)
	}

	if out.String() != "imp1: user 10 Sala deleted\n" {
		t.Fatalf("output %q", out.String())
	}
}

func TestUserDeleteRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args      map[string]string
		want      error
		name      string
		selection string
	}{
		{
			name: "other name", want: action.ErrArguments, selection: "",
			args: map[string]string{idParam: "2", nameParam: roomName},
		},
		{
			name: "unknown", want: action.ErrArguments, selection: "",
			args: map[string]string{idParam: "7", nameParam: roomName},
		},
		{
			name: "not a number", want: action.ErrArguments, selection: "",
			args: map[string]string{idParam: "x", nameParam: roomName},
		},
		{
			name: "chosen elsewhere", want: errUnexpected, selection: "80,00,",
			args: map[string]string{idParam: "10", nameParam: roomName},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := userRequest(t, test.args)
			if test.selection != "" {
				fake.users.selection = test.selection
			}

			err := deleteUser(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("user-delete: %v; want %v", err, test.want)
			}

			if len(fake.users.deleted) != 0 || len(fake.users.users) != 4 {
				t.Fatalf("deleted %v; want nothing", fake.users.deleted)
			}
		})
	}
}

func TestFormControlsSendWhatTheBrowserSends(t *testing.T) {
	t.Parallel()

	controls, err := formControls(entryPage(fakeUser{
		id: 2, name: "Ana & Co", login: "ana", email: "", key: "", index: "32", authority: "", auth: "1",
	}, ""), userEntryForm)
	if err != nil {
		t.Fatal(err)
	}

	form := submission(controls)
	got := form.Encode()

	want := "accountuserentrywebchange=&ggt_textbox%281%29=Ana+%26+Co&ggt_select%284%29=32&" +
		"ggt_textbox%286%29=%2A%2A%2A&ggt_textbox%287%29=&ggt_textbox%2849%29=&ggt_textbox%288%29=&" +
		"ggt_radio%289%29=1&ggt_select%2813%29=0&ggt_radio%2817%29=0&action=&token1=entry-token"
	if got != want {
		t.Fatalf("submission\n%s\nwant\n%s", got, want)
	}
}

func keyFile(t *testing.T, key string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "user.key")

	err := os.WriteFile(path, []byte(key), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

// The lists of the printer show a run of spaces as one: the name is added and looked for that way.
func TestANameWithTwoSpacesIsFoundAfterAddingIt(t *testing.T) {
	t.Parallel()

	const name = "Neus  Romero"

	users, req, _ := userRequest(t, map[string]string{
		nameParam: name, passwordParam: keyFile(t, testUserKey+"\n"),
	})

	err := addUser(t.Context(), req)
	if err != nil {
		t.Fatalf("users added %d, but user-add fails: %v", users.users.adds, err)
	}

	contacts, req, _ := contactRequest(t, map[string]string{
		printer.ContactName: name, printer.ContactEmail: newEmail,
	})
	before := len(contacts.contacts.contacts)

	first := addContact(t.Context(), req)
	second := addContact(t.Context(), req)

	if added := len(contacts.contacts.contacts) - before; first != nil || second == nil || added != 1 {
		t.Fatalf("first %v; second %v; contacts added %d, want 1", first, second, added)
	}
}

// The printer takes the form and keeps neither the email nor, in the second, the index of the model.
func TestUserAddTellsWhatThePrinterKept(t *testing.T) {
	t.Parallel()

	for field, value := range map[string]string{emailField: "", "ggt_select(4)": "1"} {
		fake, req, out := userRequest(t, map[string]string{
			nameParam: newName, emailParam: editedEmail, passwordParam: keyFile(t, testUserKey), likeParam: modelName,
		})
		web := fake.server.Config.Handler
		fake.server.Config.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			err := request.ParseForm()
			if err == nil && request.PostForm.Has(emailField) {
				request.PostForm.Set(field, value)
			}

			web.ServeHTTP(writer, request)
		})

		err := addUser(t.Context(), req)
		if !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "added user 13 otherwise: "+field) {
			t.Errorf("user-add that keeps %s %q = %v\n%s", field, value, err, out.String())
		}
	}
}
