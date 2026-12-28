package printer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// Parameters of the address book functions. Every family that keeps an address book offers the same functions
// with the same parameters, so the CLI and MCP give one tool for all; address-book-fields tells which of them a
// printer takes.
const (
	ContactID           = "id"
	ContactName         = "name"
	ContactEmail        = "email"
	ContactHost         = "host"
	ContactUser         = "user"
	ContactPath         = "path"
	ContactPasswordFile = "password_file"
	ContactFrequent     = "frequent"
)

// Contact is an entry of the address book of a printer, the same JSON for every family.
type Contact struct {
	ID     string `json:"id"`
	Number string `json:"number"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	User   string `json:"user"`
}

// CheckEmail refuses anything but one bare email address, such as one with a display name.
func CheckEmail(email string) error {
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return fmt.Errorf("%w: email must be a single bare email address", action.ErrArguments)
	}

	return nil
}

// AddressBook is how a family reads and changes the address book of a printer.
type AddressBook struct {
	Fields, List, Add, Delete func(ctx context.Context, req *action.Request) error
}

// AddressBookSpecs returns the address book functions of families, done as book does them.
func AddressBookSpecs(families []string, book AddressBook) []*action.Spec {
	return []*action.Spec{
		{
			Run: book.Fields, Kind: config.KindPrinter, Name: "address-book-fields", Families: families,
			Level: config.LevelRead, Change: nil, Params: nil,
			Summary: "Read this printer's address book form and capabilities. Return the parameters netbrida can " +
				"add, their length limits and destination requirements as JSON. Query before address-book-add; " +
				"fields vary by device.",
		},
		{
			Run: book.List, Kind: config.KindPrinter, Name: "address-book", Families: families,
			Level: config.LevelRead, Change: nil, Params: nil,
			Summary: "List every machine address book contact as JSON, with its email and, on Kyocera, its SMB " +
				"destination and the groups: the destinations the panel offers to scan to. Through the printer's web over HTTPS " +
				"with its own credentials; passwords are never listed.",
		},
		{
			Run: book.Add, Kind: config.KindPrinter, Name: "address-book-add", Families: families,
			Level: config.LevelWrite, Change: nil, Params: AddressBookAddParams(),
			Summary: "Add one address book contact with email and/or SMB, and verify it by reading it back. " +
				"Does not create a printer login account. Existing names are refused. CLI: --prompt asks for " +
				"missing fields.",
		},
		{
			Run: book.Delete, Kind: config.KindPrinter, Name: "address-book-delete", Families: families,
			Level: config.LevelWrite, Change: nil,
			Summary: "Delete one contact after matching its ID and name, then verify its absence. Groups are " +
				"refused.",
			Params: []action.Param{
				{
					Name: ContactID, Type: action.String, Required: true,
					Description: "Exact contact ID from address-book, not its display number.",
				},
				{
					Name: ContactName, Type: action.String, Required: true,
					Description: "Exact current display name, to guard against deleting another contact.",
				},
			},
		},
	}
}

// AddressBookAddParams returns the parameters of address-book-add.
func AddressBookAddParams() []action.Param {
	return []action.Param{
		{
			Name: ContactName, Type: action.String, Required: true,
			Description: "Contact display name; query address-book-fields for this printer's length limit.",
		},
		{
			Name: ContactEmail, Type: action.String, Required: false,
			Description: "Email destination; optional with an SMB host.",
		},
		{
			Name: ContactHost, Type: action.String, Required: false,
			Description: "SMB server hostname or IP (port 445); optional with email.",
		},
		{
			Name: ContactUser, Type: action.String, Required: false,
			Description: "SMB username, required with host; not a printer account.",
		},
		{
			Name: ContactPath, Type: action.String, Required: false,
			Description: "SMB share and folder, required with host.",
		},
		{
			Name: ContactPasswordFile, Type: action.String, Required: false,
			Description: "Owner-only file containing the SMB password; optional for a passwordless share.",
		},
		{
			Name: ContactFrequent, Type: action.Boolean, Required: false,
			Description: "Also show the contact among the frequently used addresses of the panel, true or false; " +
				"only on a printer whose address-book-fields lists it.",
		},
	}
}

// WriteAddressBook prints entries or fields of an address book as one line of JSON.
func WriteAddressBook(req *action.Request, value any) error {
	err := json.NewEncoder(req).Encode(value)
	if err != nil {
		return fmt.Errorf("write address book: %w", err)
	}

	return nil
}
