package kyocera

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/printer"
)

const longSupported = "long-supported"

func TestFieldsFollowDeviceAndForm(t *testing.T) {
	t.Parallel()

	fake, req, out := newPrinter(t)
	fake.capabilities = strings.Replace(
		fake.capabilities,
		literal("f_SMB_Support", "1"),
		literal("f_SMB_Support", "0"),
		1,
	)
	fake.form = strings.Replace(fake.form, `maxlength="32"`, `maxlength="64"`, 1)

	err := contactFields(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	var fields printer.ContactFields

	err = json.Unmarshal(out.Bytes(), &fields)
	if err != nil || len(fields.Fields) != 2 || fields.Fields[0].Name != nameField || fields.Fields[0].MaxLength != 64 {
		t.Fatalf("device fields: %s, %v", out, err)
	}

	if fake.writes != 0 || fake.logouts != 1 {
		t.Fatal("fields lookup wrote to the printer or did not log out")
	}
}

func TestAddUsesLiveLimitsAndRejectsUnsupportedFields(t *testing.T) {
	t.Parallel()

	for _, scenario := range []string{
		longSupported, "long-rejected", "unsupported-smb", "unsupported-frequent", "missing-form", "utf16",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := newPrinter(t)
			req.Args.Set(nameField, strings.Repeat("a", 40))
			req.Args.Set(emailField, "scan@example.invalid")

			switch scenario {
			case longSupported:
				fake.form = strings.Replace(fake.form, `maxlength="32"`, `maxlength="64"`, 1)
			case "unsupported-smb":
				req.Args.Set(nameField, "Contact")
				req.Args.Set(hostField, "files.example.invalid")
				req.Args.Set(userField, "scanner")
				req.Args.Set(pathField, "scans")

				fake.capabilities = strings.ReplaceAll(fake.capabilities, literal("f_SMB_Support", "1"), "")
			case "unsupported-frequent":
				req.Args.Set(nameField, "Contact")
				req.Args.Set(printer.ContactFrequent, true)
			case "missing-form":
				fake.form = "<html>Login</html>"
			case "utf16":
				req.Args.Set(nameField, strings.Repeat("😀", 17))
			}

			err := addContact(t.Context(), req)
			if scenario == longSupported {
				if err != nil || fake.writes != 1 {
					t.Fatalf("valid longer name: %v", err)
				}
			} else if err == nil || fake.writes != 0 {
				t.Fatalf("unsupported data was written: %v", err)
			}
		})
	}
}

func TestDisabledAndMalformedFields(t *testing.T) {
	t.Parallel()

	fake, _, _ := newPrinter(t)

	device, err := parseAssignments(fake.capabilities)
	if err != nil {
		t.Fatal(err)
	}

	data := model{values: map[string]string{nameField: "", "emailAddress": ""}, rows: nil}
	page := `<input name='arg07_Name' type='text' maxlength='20'>
<input name='arg08_Email' type='text' maxlength='256' disabled>`

	fields, err := describeFields(device, data, page)
	if !errors.Is(err, action.ErrUnsupported) ||
		slices.ContainsFunc(fields.Fields, func(field printer.ContactField) bool { return field.Name == emailField }) {
		t.Fatalf("disabled field was advertised: %+v, %v", fields, err)
	}

	_, err = describeFields(device, data, `<input name='arg07_Name' type='text'>`)
	if !errors.Is(err, errModel) {
		t.Fatalf("missing length accepted: %v", err)
	}

	device.values["f_address_book_support"] = "0"

	_, err = describeFields(device, data, page)
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("missing machine book accepted: %v", err)
	}
}
