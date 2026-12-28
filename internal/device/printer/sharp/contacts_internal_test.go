package sharp

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/printer"
)

const (
	testContactMark = "fixture-contact-token"
	// Contacts of the fixture.
	roomContact = "Sala Reunion"
	newEmail    = "nromero@example.invalid"
	// refusedEmail is an address the fake printer refuses.
	refusedEmail = "refused@example.invalid"
)

// fakeContact is one entry of the address book of the fake printer.
type fakeContact struct {
	name, email string
	id, number  int
	frequent    bool
}

// fakeContacts is the address book of a Sharp: pages of perPage contacts ordered by name, the page shown kept
// in the session, and the contact form, a page of its own that posts to itself.
type fakeContacts struct {
	posted    url.Values
	selection string
	count     string
	contacts  []fakeContact
	deleted   []string
	page      int
	perPage   int
	nextID    int
	// noFrequent leaves the box of frequent use out of the form; dropFrequent ignores it when ticked.
	noFrequent, dropFrequent bool
}

func newFakeContacts() *fakeContacts {
	return &fakeContacts{
		posted: nil, selection: "00,00,", count: "0", deleted: nil, page: 1, perPage: 2, nextID: 16,
		noFrequent: false, dropFrequent: false,
		contacts: []fakeContact{
			{id: 1, number: 1, name: "Luis Lopez", email: "llopez@example.invalid", frequent: true},
			{id: 5, number: 5, name: "Ana Abelló", email: "aabello@example.invalid", frequent: false},
			{id: 14, number: 7, name: "Alba Alcazar", email: "aalcazar@example.invalid", frequent: false},
			{id: 15, number: 123, name: roomContact, email: "", frequent: false},
		},
	}
}

func (f *fakeContacts) serve(writer http.ResponseWriter, request *http.Request) {
	_ = request.ParseForm() //nolint:errcheck // A broken form is answered as an unknown one.
	form := request.PostForm

	switch {
	case request.Method == http.MethodGet && request.URL.Path == contactListPage:
		writeText(writer, f.listPage())
	case request.Method == http.MethodGet && request.URL.Path == contactEntryPage:
		writeText(writer, f.entryPage(request.URL.Query().Get("profid"), "ok", ""))
	case request.URL.Path == contactListPage && form.Has("addressbook2Webchange") &&
		form.Get("token1") == testContactMark:
		f.listAction(writer, form)
	case request.URL.Path == contactEntryPage && form.Has("addrbook_entryWebchange") &&
		form.Get("action") == submitButton:
		f.submit(writer, form)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeContacts) listAction(writer http.ResponseWriter, form url.Values) {
	switch form.Get("action") {
	case previousButton:
		f.page = max(f.page-1, 0)
	case nextButton:
		f.page = min(f.page+1, f.pages()-1)
	case deleteButton:
		f.deleted = append(f.deleted, form[contactRowField]...)
		for _, ticked := range form[contactRowField] {
			id := strings.Split(ticked, ",")[1]
			f.contacts = slices.DeleteFunc(f.contacts, func(entry fakeContact) bool {
				return strconv.Itoa(entry.id) == id
			})
		}

		f.page = min(f.page, f.pages()-1)
	}

	writeText(writer, f.listPage())
}

// submit adds the contact of form with the first free search number. Either way it shows the form again, as
// the printer does, with a message whose class tells whether it took it.
func (f *fakeContacts) submit(writer http.ResponseWriter, form url.Values) {
	f.posted = form

	if form.Get(contactEmailField) == refusedEmail {
		writeText(writer, f.entryPage("", "err", "Enter a valid address."))

		return
	}

	entry := fakeContact{
		id: f.nextID, number: 1, name: form.Get(contactNameField), email: form.Get(contactEmailField),
		frequent: form.Has(contactFrequentField) && !f.dropFrequent,
	}
	for slices.ContainsFunc(f.contacts, func(other fakeContact) bool { return other.number == entry.number }) {
		entry.number++
	}

	f.nextID++
	f.contacts = append(f.contacts, entry)

	writeText(writer, f.entryPage("", "ok", "Your request has been processed successfully."))
}

// entryPage is the form of contact id, or the empty one, after a message of class kind.
func (f *fakeContacts) entryPage(id, kind, message string) string {
	entry := fakeContact{id: 0, number: 0, name: "", email: "", frequent: false}

	for _, listed := range f.contacts {
		if strconv.Itoa(listed.id) == id {
			entry = listed
		}
	}

	text := contactEntryHTML(kind, message)
	box := `<input name="ggt_checkbox(24)" type="checkbox" value="1"   >`

	switch {
	case f.noFrequent:
		text = strings.Replace(text, box, "", 1)
	case entry.frequent:
		text = strings.Replace(text, box, strings.Replace(box, "  >", ` checked="checked">`, 1), 1)
	}

	name := `maxlength="36" value="`

	return strings.Replace(text, name, name+html.EscapeString(entry.name), 1)
}

func (f *fakeContacts) pages() int { return max(1, (len(f.contacts)+f.perPage-1)/f.perPage) }

func (f *fakeContacts) listPage() string {
	sorted := slices.SortedFunc(slices.Values(f.contacts), func(a, b fakeContact) int {
		return cmp.Compare(a.name, b.name)
	})
	first := f.page * f.perPage
	shown := sorted[first:min(first+f.perPage, len(sorted))]
	rows := make([]string, 0, len(shown))

	for index, entry := range shown {
		name := strings.ReplaceAll(html.EscapeString(entry.name), " ", "&nbsp;")
		rows = append(rows, fmt.Sprintf(
			`<tr><td><input type="hidden" name="addressbook_adrlistprofid(%[2]d)" value="%[2]d">`+
				`<input name="ggt_table(11,0)" type="checkbox" id="element11_%[1]d" value="%[1]d,%[2]d,%[3]s" >`+
				`<label for="element11_%[1]d"><a href="&#x2F;addressbook_entry.html?profid=%[2]d">%[3]s</a></label>`+
				`</td><td>Contacts</td><td>%[4]s</td><td>------</td><td>%[5]d</td></tr>`,
			index, entry.id, name, cmp.Or(html.EscapeString(entry.email), "------"), entry.number,
		))
	}

	return page("Address Book", `<form method="post" name="adrbook" action="#">`+
		`<input type="hidden" name="addressbook2Webchange" value="">`+
		`<select name="ggt_select(5)" size="1"><option value="0">All</option>`+
		`<option value="1" selected="selected">Contacts</option></select>`+
		`<table class="matrix"><thead><tr><th>Address Name</th><th>Type</th><th>E-mail Address</th>`+
		`<th>Scanner Address</th><th>No.</th></tr></thead><tbody>`+strings.Join(rows, "")+`</tbody></table>`+
		button(previousButton, f.page > 0)+button(nextButton, f.page < f.pages()-1)+
		`<input name="addbtn" type="button" value="Add" onclick="location.href='addressbook_entry.html'">`+
		button(deleteButton, true)+
		`<input type="hidden" name="action" value=""><input type="hidden" name="ordinate" value="">`+
		`<input type="hidden" name="token1" value="`+testContactMark+`">`+
		`<input type="hidden" name="ggt_hidden(27)" value="`+f.selection+`">`+
		`<input type="hidden" name="addressbook2_seladrcnt" value="`+f.count+`"></form>`+
		`<table class="layout"><tr><td>Total Addresses: `+strconv.Itoa(len(f.contacts))+`</td></tr></table>`)
}

// contactEntryHTML is the empty contact form after a message of class kind, empty for a new form.
func contactEntryHTML(kind, message string) string {
	return page("Address Registration", `<p class="`+kind+`" id="err_msg" >`+message+`</p>`+
		`<form method="post" name="addressentry" action="#">`+
		`<input type="hidden" name="addrbook_entryWebchange" value="">`+
		`<input type="hidden" name="action" value=""><input type="hidden" name="ordinate" value="">`+
		`<input type="hidden" name="token1" value="entry-token">`+
		`<select name="ggt_select(7)" size="1"><option value="1" selected="selected">Contacts</option></select>`+
		`<input name="ggt_textbox(11)" type="text" maxlength="4" value="">`+
		`<input name="ggt_textbox(14)" id="element14" type="text" size="32" maxlength="36" value="">`+
		`<input name="ggt_textbox(17)" type="text" maxlength="10" value="">`+
		`<select name="ggt_select(23)" size="1"><option value="1" selected="selected">Category1</option>`+
		`<option value="2">Category2</option></select>`+
		`<input name="ggt_checkbox(24)" type="checkbox" value="1"   >`+
		`<input type="radio" name="ggt_radio(26)" value="1" checked><input type="radio" name="ggt_radio(26)" value="0">`+
		`<input name="ggt_checkbox(215)" type="checkbox" value="1" disabled="disabled">`+
		`<select name="ggt_select(49)" size="1"><option value="0" selected="selected">New address</option></select>`+
		`<input name="ggt_textbox(50)" type="text" maxlength="255" value="">`+
		`<input name="ggt_checkbox(54)" type="checkbox" value="1"   checked="checked">`+
		`<input name="addrbook_emailadd_btn" type="button" value="Add this address">`+
		`<input name="submitbtn" type="button" value="Submit(U)"></form>`)
}

// contactRequest is a request to the fake printer with its address book and args.
func contactRequest(t *testing.T, args map[string]string) (*fakeSharp, *action.Request, *bytes.Buffer) {
	t.Helper()

	fake := newSharp(t)
	fake.contacts = newFakeContacts()
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	for name, value := range args {
		req.Args.Set(name, value)
	}

	return fake, req, out
}

func TestAddressBookListsEveryPageByNumber(t *testing.T) {
	t.Parallel()

	fake, req, out := contactRequest(t, nil)

	err := listContacts(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := `[{"id":"1","number":"1","kind":"contact","name":"Luis Lopez","email":"llopez@example.invalid",` +
		`"host":"","path":"","user":""},` +
		`{"id":"5","number":"5","kind":"contact","name":"Ana Abelló","email":"aabello@example.invalid",` +
		`"host":"","path":"","user":""},` +
		`{"id":"14","number":"7","kind":"contact","name":"Alba Alcazar","email":"aalcazar@example.invalid",` +
		`"host":"","path":"","user":""},` +
		`{"id":"15","number":"123","kind":"contact","name":"Sala Reunion","email":"","host":"","path":"",` +
		`"user":""}]` + "\n"
	if out.String() != want {
		t.Fatalf("address-book\n%s\nwant\n%s", out.String(), want)
	}

	if fake.count("POST "+loginPage) != 1 || fake.count("GET "+logoutPage) != 1 {
		t.Fatalf("requests %v; want one login and one logout", fake.requests)
	}
}

func TestAddressBookFieldsDescribesTheForm(t *testing.T) {
	t.Parallel()

	_, req, out := contactRequest(t, nil)

	err := contactFields(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	var fields printer.ContactFields

	err = json.Unmarshal(out.Bytes(), &fields)
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(fields.Fields))
	for _, field := range fields.Fields {
		got = append(got, fmt.Sprintf("%s/%s/%d/%t", field.Name, field.Destination, field.MaxLength, field.Required))
	}

	want := []string{"name/contact/36/true", "email/email/255/true", "frequent/contact/0/false"}
	if !slices.Equal(got, want) || len(fields.Requirements) == 0 {
		t.Fatalf("fields %v, requirements %v; want %v from the form", got, fields.Requirements, want)
	}
}

func TestAddressBookAddFrequent(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		want                     error
		prepare                  func(fake *fakeContacts)
		name                     string
		frequent, added, checked bool
	}{
		{name: "frequent", want: nil, frequent: true, added: true, checked: true, prepare: func(*fakeContacts) {}},
		{name: "not frequent", want: nil, frequent: false, added: true, checked: false, prepare: func(*fakeContacts) {}},
		{
			name: "form without it", want: action.ErrUnsupported, frequent: true, added: false, checked: false,
			prepare: func(fake *fakeContacts) { fake.noFrequent = true },
		},
		{
			name: "form without it, not asked", want: nil, frequent: false, added: true, checked: false,
			prepare: func(fake *fakeContacts) { fake.noFrequent = true },
		},
		{
			name: "dropped by the printer", want: errRefused, frequent: true, added: true, checked: false,
			prepare: func(fake *fakeContacts) { fake.dropFrequent = true },
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := contactRequest(t, map[string]string{
				printer.ContactName: newName, printer.ContactEmail: newEmail,
			})
			req.Args.Set(printer.ContactFrequent, test.frequent)
			test.prepare(fake.contacts)

			err := addContact(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("address-book-add: %v; want %v", err, test.want)
			}

			contacts := fake.contacts.contacts
			last := contacts[len(contacts)-1]

			if (last.name == newName) != test.added || (last.name == newName && last.frequent != test.checked) {
				t.Fatalf("last contact %+v; want added %t, frequent %t", last, test.added, test.checked)
			}

			// The box is sent only when asked, as the browser sends it.
			if sent := fake.contacts.posted.Get(contactFrequentField); (sent == "1") != (test.frequent && test.added) {
				t.Fatalf("sent %q for frequent use; asked %t", sent, test.frequent)
			}
		})
	}
}

func TestAddressBookAddSendsTheFormAsTheBrowserDoes(t *testing.T) {
	t.Parallel()

	fake, req, out := contactRequest(t, map[string]string{
		printer.ContactName: " " + newName + " ", printer.ContactEmail: newEmail,
	})

	err := addContact(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	// The defaults of the form stay; the disabled box, the buttons and the box left clear are not sent.
	want := url.Values{
		"action": {submitButton}, "addrbook_entryWebchange": {""}, "ordinate": {""}, "token1": {"entry-token"},
		"ggt_select(7)": {"1"}, "ggt_textbox(11)": {""}, contactNameField: {newName}, "ggt_textbox(17)": {""},
		"ggt_select(23)": {"1"}, "ggt_radio(26)": {"1"}, "ggt_select(49)": {"0"}, contactEmailField: {newEmail},
		"ggt_checkbox(54)": {"1"},
	}
	if fake.contacts.posted.Encode() != want.Encode() {
		t.Fatalf("posted\n%s\nwant\n%s", fake.contacts.posted.Encode(), want.Encode())
	}

	added := `{"id":"16","number":"2","kind":"contact","name":"Neus Romero","email":"` + newEmail + `",` +
		`"host":"","path":"","user":""}` + "\n"
	if out.String() != added {
		t.Fatalf("output %q; want %q", out.String(), added)
	}
}

func TestAddressBookAddRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args     map[string]string
		want     error
		name     string
		requests bool
	}{
		{name: "name in use", want: action.ErrArguments, requests: true, args: map[string]string{
			printer.ContactName: "ana abelló", printer.ContactEmail: newEmail,
		}},
		{name: "long name", want: action.ErrArguments, requests: true, args: map[string]string{
			printer.ContactName: strings.Repeat("ñ", 37), printer.ContactEmail: newEmail,
		}},
		{name: "refused by the printer", want: errRefused, requests: true, args: map[string]string{
			printer.ContactName: newName, printer.ContactEmail: refusedEmail,
		}},
		{name: "SMB", want: action.ErrUnsupported, requests: false, args: map[string]string{
			printer.ContactName: newName, printer.ContactHost: "files.example.invalid",
		}},
		{name: "bad email", want: action.ErrArguments, requests: false, args: map[string]string{
			printer.ContactName: newName, printer.ContactEmail: "Neus <" + newEmail + ">",
		}},
		{name: "no email", want: action.ErrArguments, requests: false, args: map[string]string{
			printer.ContactName: newName, printer.ContactEmail: " ",
		}},
		{name: "no name", want: action.ErrArguments, requests: false, args: map[string]string{
			printer.ContactName: " ", printer.ContactEmail: newEmail,
		}},
		{name: "control character", want: action.ErrArguments, requests: false, args: map[string]string{
			printer.ContactName: "Neus\tRomero", printer.ContactEmail: newEmail,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := contactRequest(t, test.args)

			err := addContact(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("address-book-add: %v; want %v", err, test.want)
			}

			if len(fake.contacts.contacts) != 4 || (len(fake.requests) != 0) != test.requests {
				t.Fatalf("contacts %+v, requests %v; want none added", fake.contacts.contacts, fake.requests)
			}
		})
	}
}

func TestAddressBookAddShowsTheMessageOfTheRefusal(t *testing.T) {
	t.Parallel()

	_, req, _ := contactRequest(t, map[string]string{
		printer.ContactName: newName, printer.ContactEmail: refusedEmail,
	})

	err := addContact(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "Enter a valid address.") {
		t.Fatalf("address-book-add with a refused address: %v; want the message of the printer", err)
	}
}

func TestAddressBookDeleteTicksOnlyItsRow(t *testing.T) {
	t.Parallel()

	fake, req, out := contactRequest(t, map[string]string{printer.ContactID: "15", printer.ContactName: roomContact})

	err := deleteContact(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	// The browser sends the value of the box as the page has it, with its no-break space.
	if !slices.Equal(fake.contacts.deleted, []string{"1,15,Sala Reunion"}) || len(fake.contacts.contacts) != 3 {
		t.Fatalf("deleted %q, left %+v; want only the row of Sala Reunion", fake.contacts.deleted,
			fake.contacts.contacts)
	}

	if out.String() != "Deleted contact 15 (Sala Reunion); absence verified.\n" {
		t.Fatalf("output %q", out.String())
	}
}

func TestAddressBookDeleteRefusals(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args             map[string]string
		want             error
		name             string
		selection, count string
	}{
		{
			name: "other name", want: action.ErrArguments, selection: "", count: "",
			args: map[string]string{printer.ContactID: "5", printer.ContactName: roomContact},
		},
		{
			name: "unknown", want: action.ErrArguments, selection: "", count: "",
			args: map[string]string{printer.ContactID: "9", printer.ContactName: roomContact},
		},
		{
			name: "not an ID", want: action.ErrArguments, selection: "", count: "",
			args: map[string]string{printer.ContactID: "123 ", printer.ContactName: roomContact},
		},
		{
			name: "marked elsewhere", want: errUnexpected, selection: "80,00,", count: "",
			args: map[string]string{printer.ContactID: "15", printer.ContactName: roomContact},
		},
		{
			name: "counted elsewhere", want: errUnexpected, selection: "", count: "1",
			args: map[string]string{printer.ContactID: "15", printer.ContactName: roomContact},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := contactRequest(t, test.args)
			fake.contacts.selection = cmp.Or(test.selection, fake.contacts.selection)
			fake.contacts.count = cmp.Or(test.count, fake.contacts.count)

			err := deleteContact(t.Context(), req)
			if !errors.Is(err, test.want) {
				t.Fatalf("address-book-delete: %v; want %v", err, test.want)
			}

			if len(fake.contacts.deleted) != 0 || len(fake.contacts.contacts) != 4 {
				t.Fatalf("deleted %v; want nothing", fake.contacts.deleted)
			}
		})
	}
}

// An empty address book is an empty list, not null.
func TestAnEmptyAddressBookIsAnEmptyList(t *testing.T) {
	t.Parallel()

	fake, req, out := contactRequest(t, nil)
	fake.contacts.contacts, fake.contacts.page = nil, 0

	err := listContacts(t.Context(), req)
	if err != nil || out.String() != "[]\n" {
		t.Fatalf("address-book of an empty book = %q, %v; want []", out.String(), err)
	}
}

// notice answers the pages of path with a notice, and no list, from the request on that from picks.
func (f *fakeSharp) notice(path string, from func(form url.Values) bool) {
	inner, busy := f.server.Config.Handler, false

	f.server.Config.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == path {
			_ = request.ParseForm() //nolint:errcheck // A broken form is no delete.

			busy = busy || from(request.PostForm)
			if busy {
				writeText(writer, page("Address Book", `<p class="err">The function cannot be used now.</p>`))

				return
			}
		}

		inner.ServeHTTP(writer, request)
	})
}

// A page without the list tells nothing about its entries: a delete is not verified by it, and nobody has no
// contacts or users because of it.
func TestAPageWithoutTheListIsNoEmptyList(t *testing.T) {
	t.Parallel()

	always := func(url.Values) bool { return true }

	contacts, contactReq, contactOut := contactRequest(t, nil)
	contacts.notice(contactListPage, always)

	err := listContacts(t.Context(), contactReq)
	if !errors.Is(err, errUnexpected) || contactOut.Len() != 0 {
		t.Errorf("address-book of a notice: %v, output %q; want %v", err, contactOut.String(), errUnexpected)
	}

	users, userReq, userOut := userRequest(t, nil)
	users.notice(userListPage, always)

	err = listUsers(t.Context(), userReq)
	if !errors.Is(err, errUnexpected) || userOut.Len() != 0 {
		t.Errorf("users of a notice: %v, output %q; want %v", err, userOut.String(), errUnexpected)
	}

	deleted, deleteReq, deleteOut := contactRequest(t,
		map[string]string{printer.ContactID: "15", printer.ContactName: roomContact})
	deleted.notice(contactListPage, func(form url.Values) bool { return form.Get("action") == deleteButton })

	err = deleteContact(t.Context(), deleteReq)
	if !errors.Is(err, errUnexpected) || deleteOut.Len() != 0 {
		t.Errorf("address-book-delete answered with a notice: %v, output %q; want %v", err, deleteOut.String(),
			errUnexpected)
	}
}
