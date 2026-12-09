package kyocera

import (
	"context"
	"encoding/json"
	"fmt"
	"net/mail"
	"strings"
	"unicode"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
)

const (
	nameField         = printer.ContactName
	emailField        = printer.ContactEmail
	hostField         = printer.ContactHost
	userField         = printer.ContactUser
	pathField         = printer.ContactPath
	passwordFileField = printer.ContactPasswordFile
	smbDestination    = "smb"
)

// Specs exposes the address book of Command Center RX to the CLI and MCP.
func Specs() []*action.Spec {
	return printer.AddressBookSpecs([]string{printer.Kyocera}, printer.AddressBook{
		Fields: contactFields, List: listContacts, Add: addContact, Delete: deleteContact,
	})
}

func listContacts(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		entries, err := login.list(ctx)
		if err != nil {
			return err
		}

		for index, entry := range entries {
			entries[index], err = login.detail(ctx, entry)
			if err != nil {
				return err
			}
		}

		return output(req, entries)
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
		ID:     "",
		Number: "",
		Kind:   "",
		Name:   strings.TrimSpace(req.Args.String(nameField)),
		Email:  strings.TrimSpace(req.Args.String(emailField)),
		Host: strings.TrimSpace(
			req.Args.String(hostField),
		),
		Path: req.Args.String(pathField),
		User: req.Args.String(userField),
	}

	err := validateContact(entry, req.Args.String(passwordFileField))
	if err != nil {
		return err
	}

	return withSession(ctx, req, func(login *session) error {
		password, prepareErr := login.prepareContact(ctx, req)
		if prepareErr != nil {
			return prepareErr
		}

		added, addErr := login.add(ctx, entry, password)
		if addErr != nil {
			return addErr
		}

		return output(req, added)
	})
}

func destinationPassword(req *action.Request) (string, error) {
	path := req.Args.String(passwordFileField)
	if path == "" {
		return "", nil
	}

	destination := new(config.Device)
	destination.Credentials.PasswordFile = path

	password, err := req.Config.Password(destination)
	if err != nil {
		return "", fmt.Errorf("SMB password: %w", err)
	}

	req.Masker.Add(password, "<SMB_PASSWORD>")

	return password, nil
}

func validateContact(entry contact, passwordFile string) error {
	for _, field := range []struct {
		name, value string
	}{
		{nameField, entry.Name},
		{emailField, entry.Email},
		{hostField, entry.Host},
		{pathField, entry.Path},
		{userField, entry.User},
	} {
		if strings.ContainsFunc(field.value, unicode.IsControl) {
			return fmt.Errorf("%w: %s contains control characters", action.ErrArguments, field.name)
		}
	}

	if entry.Name == "" || (entry.Email == "" && entry.Host == "") {
		return fmt.Errorf("%w: name and at least one of email or host are required", action.ErrArguments)
	}

	if entry.Email != "" {
		address, err := mail.ParseAddress(entry.Email)
		if err != nil || address.Address != entry.Email {
			return fmt.Errorf("%w: email must be a single bare email address", action.ErrArguments)
		}
	}

	return validateSMB(entry, passwordFile)
}

func validateSMB(entry contact, passwordFile string) error {
	if entry.Host == "" {
		if entry.User != "" || entry.Path != "" || passwordFile != "" {
			return fmt.Errorf("%w: SMB user, path and password_file require host", action.ErrArguments)
		}

		return nil
	}

	if entry.User == "" || entry.Path == "" || strings.ContainsAny(entry.Host, "/\\@?# \t") {
		return fmt.Errorf("%w: SMB requires a hostname or IP, user and share path", action.ErrArguments)
	}

	return nil
}

func deleteContact(ctx context.Context, req *action.Request) error {
	identifier, name := req.Args.String(printer.ContactID), req.Args.String(nameField)
	if !validID(identifier) || strings.TrimSpace(name) == "" {
		return fmt.Errorf("%w: a positive contact ID and its exact name are required", action.ErrArguments)
	}

	return withSession(ctx, req, func(login *session) error {
		err := login.delete(ctx, identifier, name)
		if err != nil {
			return err
		}

		req.Printf("Deleted contact %s (%s); absence verified.", identifier, name)

		return req.Err()
	})
}
