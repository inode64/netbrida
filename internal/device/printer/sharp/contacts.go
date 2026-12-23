package sharp

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Pages, forms and fields of the address book, whose contacts the panel offers as destinations to scan to. The
// contact form is a page of its own and posts to itself.
const (
	contactListPage  = "/addressbook.html"
	contactEntryPage = "/addressbook_entry.html"
	// contactFormPage is the form of a listed contact, by its id.
	contactFormPage  = contactEntryPage + "?profid="
	contactListForm  = "adrbook"
	contactEntryForm = "addressentry"
	// Fields of the contact form. The email field is the new address of the form, which the printer adds to the
	// contact, as its default one, when the form is sent.
	contactNameField  = "ggt_textbox(14)"
	contactEmailField = "ggt_textbox(50)"
	// contactFrequentField is the check box that also shows the contact in the Frequent Use tab of the panel.
	contactFrequentField = "ggt_checkbox(24)"
	// contactRowField is the check box of a row of the list; its value is the row on the page, the id of the
	// contact and its name.
	contactRowField = "ggt_table(11,0)"
	// The list keeps the contacts chosen on other pages as a mark per contact and as their count.
	contactSelectionField = "ggt_hidden(27)"
	contactCountField     = "addressbook2_seladrcnt"
	// Cells of a row of the list: name, type, email address, scanner address and search number.
	contactCells = 5
	// contactKind is the kind of every entry the list shows: its first view holds the personal contacts only.
	contactKind = "contact"
	// Destinations of the fields, as address-book-fields names them.
	contactDestination = "contact"
	emailDestination   = "email"
)

var (
	contactLink = regexp.MustCompile(`(?is)<a\b[^>]*href="[^"]*addressbook_entry\.html\?profid=(\d+)"`)
	// doneMessage is the message of a form the printer took and shows again, empty for a new form; a refusal
	// comes in the same place with another class.
	doneMessage = regexp.MustCompile(`(?is)<p\b[^>]*\bclass="ok"[^>]*>([^<]*\S[^<]*)</p>`)
)

// contact is an entry of the address book, written as JSON as for every family: ID is the one of its form,
// Number the search number the panel shows. A Sharp is read and written here with email only, so Host, Path and
// User stay empty.
type contact struct {
	ID     string `json:"id"`
	Number string `json:"number"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	User   string `json:"user"`
}

// contactList is the list of the address book.
func contactList() listing {
	return listing{
		path: contactListPage, form: contactListForm, row: contactRowField,
		chosen: []string{contactSelectionField, contactCountField},
	}
}

func contactSpecs(families []string) []*action.Spec {
	return printer.AddressBookSpecs(families, printer.AddressBook{
		Fields: contactFields, List: listContacts, Add: addContact, Delete: deleteContact,
	})
}

func contactFields(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		_, fields, err := login.contactForm(ctx)
		if err != nil {
			return err
		}

		return output(req, fields)
	})
}

// contactForm reads the empty contact form and describes the fields netbrida writes in it.
func (s *session) contactForm(ctx context.Context) ([]formControl, printer.ContactFields, error) {
	fields := printer.ContactFields{Fields: []printer.ContactField{}, Requirements: []string{
		"name and email are required: netbrida adds email destinations only to a Sharp",
		"max_length counts UTF-16 code units, as in the printer's web form",
	}}

	page, err := s.page(ctx, contactEntryPage)
	if err != nil {
		return nil, fields, err
	}

	controls, err := formControls(page, contactEntryForm)
	if err != nil {
		return nil, fields, err
	}

	// The parameters netbrida writes in the form, with their field and destination.
	inputs := map[string][2]string{
		printer.ContactName:  {contactNameField, contactDestination},
		printer.ContactEmail: {contactEmailField, emailDestination},
	}

	for _, param := range printer.AddressBookAddParams() {
		if param.Name == printer.ContactFrequent && hasFrequent(controls) {
			fields.Fields = append(fields.Fields, printer.ContactField{
				Name: param.Name, Description: param.Description, Type: "boolean", Destination: contactDestination,
				Requires: nil, MaxLength: 0, Required: false,
			})

			continue
		}

		input, written := inputs[param.Name]
		if !written {
			continue
		}

		current, found := findControl(controls, input[0])
		if !found || current.kind != fieldText || current.disabled || current.maxLength < 1 {
			return nil, fields, fmt.Errorf("%w: the contact form has no limited text field %s", errUnexpected,
				input[0])
		}

		fields.Fields = append(fields.Fields, printer.ContactField{
			Name: param.Name, Description: param.Description, Type: "string", Destination: input[1],
			Requires: nil, MaxLength: current.maxLength, Required: true,
		})
	}

	return controls, fields, nil
}

// hasFrequent reports whether the contact form lets the browser tick the box of the frequently used addresses.
func hasFrequent(controls []formControl) bool {
	box, found := findControl(controls, contactFrequentField)

	return found && box.kind == kindCheckbox && !box.disabled
}

// findControl returns the control called name.
func findControl(controls []formControl, name string) (formControl, bool) {
	for _, current := range controls {
		if current.name == name {
			return current, true
		}
	}

	return formControl{kind: "", name: "", value: "", options: nil, maxLength: 0, checked: false, disabled: false},
		false
}

func listContacts(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		contacts, err := login.contacts(ctx)
		if err != nil {
			return err
		}

		// The web orders the list by name; the panel finds a contact by its number too.
		slices.SortStableFunc(contacts, func(a, b contact) int {
			return cmp.Compare(number(a.Number), number(b.Number))
		})

		return output(req, contacts)
	})
}

func output(req *action.Request, value any) error {
	err := json.NewEncoder(req).Encode(value)
	if err != nil {
		return fmt.Errorf("write address book: %w", err)
	}

	return nil
}

func addContact(ctx context.Context, req *action.Request) error {
	entry := contact{
		ID: "", Number: "", Kind: contactKind, Name: strings.TrimSpace(req.Args.String(printer.ContactName)),
		Email: strings.TrimSpace(req.Args.String(printer.ContactEmail)), Host: "", Path: "", User: "",
	}

	frequent := req.Args.Bool(printer.ContactFrequent)

	err := checkContact(req.Args, entry)
	if err != nil {
		return err
	}

	return withSession(ctx, req, func(login *session) error {
		controls, err := login.prepareContact(ctx, entry, frequent)
		if err != nil {
			return err
		}

		setValue(controls, contactNameField, entry.Name)
		setValue(controls, contactEmailField, entry.Email)

		err = login.submitContact(ctx, controls)
		if err != nil {
			return err
		}

		added, err := login.findContact(ctx, func(listed contact) bool { return listed.Name == entry.Name })
		if err != nil {
			return err
		}

		if added.Email != entry.Email {
			return fmt.Errorf("%w: %s added %q with the address %q", errRefused, req.Name, entry.Name, added.Email)
		}

		if frequent {
			err = login.checkFrequent(ctx, added)
			if err != nil {
				return err
			}
		}

		return output(req, added)
	})
}

// checkFrequent reads the form of the contact just added, since the list does not tell the frequently used ones.
func (s *session) checkFrequent(ctx context.Context, added contact) error {
	page, err := s.page(ctx, contactFormPage+added.ID)
	if err != nil {
		return fmt.Errorf("contact %s was added; check its frequent use: %w", added.ID, err)
	}

	controls, err := formControls(page, contactEntryForm)
	if err != nil {
		return fmt.Errorf("contact %s was added; check its frequent use: %w", added.ID, err)
	}

	if box, found := findControl(controls, contactFrequentField); !found || !box.checked {
		return fmt.Errorf("%w: %s added %q as contact %s, but not to the frequently used addresses", errRefused,
			s.req.Name, added.Name, added.ID)
	}

	return nil
}

// checkContact refuses, before connecting, a contact netbrida does not add to a Sharp.
func checkContact(args action.Args, entry contact) error {
	smb := []string{printer.ContactHost, printer.ContactUser, printer.ContactPath, printer.ContactPasswordFile}
	for _, name := range smb {
		if args.String(name) != "" {
			return fmt.Errorf("%w: netbrida adds email destinations only to a Sharp, not %s; query "+
				"address-book-fields", action.ErrUnsupported, name)
		}
	}

	if strings.ContainsFunc(entry.Name+entry.Email, unicode.IsControl) {
		return fmt.Errorf("%w: the name or the email contains control characters", action.ErrArguments)
	}

	if entry.Name == "" || entry.Email == "" {
		return fmt.Errorf("%w: a Sharp contact needs a name and an email", action.ErrArguments)
	}

	address, err := mail.ParseAddress(entry.Email)
	if err != nil || address.Address != entry.Email {
		return fmt.Errorf("%w: email must be a single bare email address", action.ErrArguments)
	}

	return nil
}

// prepareContact refuses a name already in the address book or longer than its field, and frequent use on a
// printer without it, and returns the empty form, with the box of frequent use ticked when asked.
func (s *session) prepareContact(ctx context.Context, entry contact, frequent bool) ([]formControl, error) {
	contacts, err := s.contacts(ctx)
	if err != nil {
		return nil, err
	}

	index := slices.IndexFunc(contacts, func(other contact) bool { return strings.EqualFold(other.Name, entry.Name) })
	if index >= 0 {
		return nil, fmt.Errorf("%w: %s already has a contact called %q", action.ErrArguments, s.req.Name,
			contacts[index].Name)
	}

	controls, fields, err := s.contactForm(ctx)
	if err != nil {
		return nil, err
	}

	for _, field := range fields.Fields {
		value := map[string]string{printer.ContactName: entry.Name, printer.ContactEmail: entry.Email}[field.Name]
		if field.MaxLength > 0 && len(utf16.Encode([]rune(value))) > field.MaxLength {
			return nil, fmt.Errorf("%w: %s exceeds this printer's limit of %d", action.ErrArguments, field.Name,
				field.MaxLength)
		}
	}

	if frequent {
		if !hasFrequent(controls) {
			return nil, fmt.Errorf("%w: the contact form of %s has no frequent use; query address-book-fields",
				action.ErrUnsupported, s.req.Name)
		}

		for index := range controls {
			if controls[index].name == contactFrequentField {
				controls[index].checked = true
			}
		}
	}

	return controls, nil
}

// submitContact sends the filled form. The printer shows the form again either way, with a message whose class
// tells whether it took it.
func (s *session) submitContact(ctx context.Context, controls []formControl) error {
	setValue(controls, actionField, submitButton)

	response, err := s.web.Post(ctx, contactEntryPage, submission(controls),
		web.Referer(s.web.URL(contactEntryPage)))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: the contact form answered %d", errUnexpected, response.Status)
	}

	if hasForm(response.Text(), contactEntryForm) && !doneMessage.MatchString(response.Text()) {
		return fmt.Errorf("%w: %s did not add the contact: %s", errRefused, s.req.Name, refusal(response.Text()))
	}

	return nil
}

// findContact returns the listed contact that matches, refused when there is none.
func (s *session) findContact(ctx context.Context, match func(contact) bool) (contact, error) {
	contacts, err := s.contacts(ctx)
	if err != nil {
		return contact{}, err
	}

	index := slices.IndexFunc(contacts, match)
	if index < 0 {
		return contact{}, fmt.Errorf("%w: %s accepted the contact but does not list it", errRefused, s.req.Name)
	}

	return contacts[index], nil
}

func deleteContact(ctx context.Context, req *action.Request) error {
	target := req.Args.String(printer.ContactID)
	name := req.Args.String(printer.ContactName)

	if target == "" || strings.Trim(target, "0123456789") != "" || strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: a contact ID from address-book and its exact name are required", action.ErrArguments)
	}

	return withSession(ctx, req, func(login *session) error {
		found, err := login.deleteListedContact(ctx, target, name)
		if err != nil {
			return err
		}

		if !found {
			return fmt.Errorf("%w: %s has no contact %s called %q", action.ErrArguments, req.Name, target, name)
		}

		contacts, err := login.contacts(ctx)
		if err != nil {
			return err
		}

		if slices.ContainsFunc(contacts, func(entry contact) bool { return entry.ID == target }) {
			return fmt.Errorf("%w: %s still lists contact %s", errRefused, req.Name, target)
		}

		req.Printf("Deleted contact %s (%s); absence verified.", target, name)

		return nil
	})
}

// deleteListedContact finds contact target in the list and deletes it when its name matches, reporting whether
// it was listed.
func (s *session) deleteListedContact(ctx context.Context, target, name string) (bool, error) {
	found := false

	err := s.walk(ctx, contactList(), func(page string) (bool, error) {
		listed := listedContacts(page)

		index := slices.IndexFunc(listed, func(entry contact) bool { return entry.ID == target })
		if index < 0 {
			return false, nil
		}

		if listed[index].Name != name {
			return true, fmt.Errorf("%w: contact %s of %s is %q, not %q", action.ErrArguments, target, s.req.Name,
				listed[index].Name, name)
		}

		found = true

		return true, s.deleteRow(ctx, contactList(), page, target)
	})

	return found, err
}

// contacts reads every page of the address book.
func (s *session) contacts(ctx context.Context) ([]contact, error) {
	var contacts []contact

	err := s.walk(ctx, contactList(), func(page string) (bool, error) {
		contacts = append(contacts, listedContacts(page)...)

		return false, nil
	})

	return contacts, err
}

// listedContacts reads the contacts of one page of the list: the rows with a link to the form of a contact.
func listedContacts(page string) []contact {
	area := mainArea.FindStringSubmatch(page)
	if area == nil {
		return nil
	}

	var contacts []contact

	for _, line := range row.FindAllStringSubmatch(area[1], -1) {
		link := contactLink.FindStringSubmatch(line[1])
		cells := cell.FindAllStringSubmatch(line[1], -1)

		if link == nil || len(cells) != contactCells {
			continue
		}

		contacts = append(contacts, contact{
			ID: link[1], Number: text(cells[4][2]), Kind: contactKind, Name: text(cells[0][2]),
			Email: noDashes(text(cells[2][2])), Host: "", Path: "", User: "",
		})
	}

	return contacts
}

// noDashes is value, empty when the list fills a missing address with dashes.
func noDashes(value string) string {
	if strings.Trim(value, "-") == "" {
		return ""
	}

	return value
}
