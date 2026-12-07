package kyocera

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/transport/web"
)

const deviceModel = "/js/jssrc/model/startwlm/Device_Config.model.htm"

var (
	inputTag       = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	inputAttribute = regexp.MustCompile(`(?i)\b(name|maxlength|type)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	disabledInput  = regexp.MustCompile(`(?i)\sdisabled(?:\s|=|/?>)`)
)

func fieldsSpec() *action.Spec {
	return &action.Spec{
		Run: contactFields, Kind: config.KindPrinter, Name: "address-book-fields", Families: []string{printer.Kyocera},
		Params: nil, Change: nil, Level: config.LevelRead,
		Summary: "Read this printer's address book form and capabilities. Return the parameters netbrida can add, " +
			"their length limits and destination requirements as JSON. Query before address-book-add; fields vary by device.",
	}
}

func contactFields(ctx context.Context, req *action.Request) error {
	return withSession(ctx, req, func(login *session) error {
		fields, err := login.fields(ctx)
		if err != nil {
			return err
		}

		return output(req, fields)
	})
}

func (s *session) fields(ctx context.Context) (printer.ContactFields, error) {
	capabilities, err := s.web.Get(ctx, deviceModel, web.Referer(s.web.URL(startPage)))
	if err != nil {
		return printer.ContactFields{}, err
	}

	device, err := parseAssignments(capabilities.Text())
	if err != nil || capabilities.Status != http.StatusOK {
		return printer.ContactFields{}, fmt.Errorf("%w: cannot read device capabilities", errModel)
	}

	pagePath := strings.Replace(detailPath(""), modelPrefix, "/basic/", 1)
	pagePath = strings.Replace(pagePath, ".model.htm", ".htm", 1)

	page, err := s.web.Get(ctx, pagePath, web.Referer(s.web.URL(startPage)))
	if err != nil {
		return printer.ContactFields{}, err
	}

	if page.Status != http.StatusOK {
		return printer.ContactFields{}, fmt.Errorf("%w: contact form HTTP %d", errModel, page.Status)
	}

	data, err := s.model(ctx, detailPath(""))
	if err != nil {
		return printer.ContactFields{}, err
	}

	return describeFields(device, data, page.Text())
}

func formInputs(page string) map[string]map[string]string {
	inputs := map[string]map[string]string{}

	for _, tag := range inputTag.FindAllString(page, -1) {
		if disabledInput.MatchString(tag) {
			continue
		}

		attributes := map[string]string{}
		for _, match := range inputAttribute.FindAllStringSubmatch(tag, -1) {
			attributes[strings.ToLower(match[1])] = html.UnescapeString(match[2] + match[3])
		}

		if attributes["type"] != "hidden" && attributes["name"] != "" {
			inputs[attributes["name"]] = attributes
		}
	}

	return inputs
}

type fieldMapping struct {
	parameter, input, property, destination string
}

func fieldMappings() []fieldMapping {
	return []fieldMapping{
		{nameField, "arg07_Name", nameField, "contact"},
		{emailField, "arg08_Email", "emailAddress", emailField},
		{hostField, "arg09_SMBAddress", "smbHostName", smbDestination},
		{userField, "arg11_SMBLoginName", "smbLoginName", smbDestination},
		{pathField, "arg10_SMBPathName", "smbPath", smbDestination},
		{passwordFileField, "SMBPassword", "smbLoginName", smbDestination},
	}
}

func describeFields(device, data model, page string) (printer.ContactFields, error) {
	result := printer.ContactFields{Fields: []printer.ContactField{}, Requirements: []string{
		"name and at least one of email or host are required",
		"SMB requires host, user and path; its password_file is optional",
		"max_length counts UTF-16 code units, as in the printer's web form",
	}}
	if device.values["f_address_book_support"] != "1" || device.values["f_Machine_Address_book"] != "1" {
		return result, fmt.Errorf("%w: device does not advertise a machine address book", action.ErrUnsupported)
	}

	inputs := formInputs(page)

	params := map[string]action.Param{}
	for _, param := range addParams() {
		params[param.Name] = param
	}

	for _, mapping := range fieldMappings() {
		input, present := inputs[mapping.input]

		_, property := data.values[mapping.property]
		if !present || !property || (mapping.destination == smbDestination && device.values["f_SMB_Support"] != "1") {
			continue
		}

		field, err := describeField(mapping, params[mapping.parameter], input, device)
		if err != nil {
			return result, err
		}

		result.Fields = append(result.Fields, field)
	}

	if !slices.ContainsFunc(result.Fields, func(field printer.ContactField) bool { return field.Name == nameField }) {
		return result, fmt.Errorf("%w: no editable contact name", errModel)
	}

	return usableFields(result)
}

func usableFields(result printer.ContactFields) (printer.ContactFields, error) {
	names := map[string]bool{}
	for _, field := range result.Fields {
		names[field.Name] = true
	}

	smb := names[hostField] && names[userField] && names[pathField]
	if !smb {
		result.Fields = slices.DeleteFunc(result.Fields, func(field printer.ContactField) bool {
			return field.Destination == smbDestination
		})
	}

	if !names[emailField] && !smb {
		return result, fmt.Errorf("%w: no writable email or SMB destination", action.ErrUnsupported)
	}

	for index := range result.Fields {
		field := &result.Fields[index]
		if (field.Name == emailField && !smb) ||
			(field.Destination == smbDestination && !names[emailField] && field.Name != passwordFileField) {
			field.Required = true
		}
	}

	return result, nil
}

func describeField(
	mapping fieldMapping,
	param action.Param,
	input map[string]string,
	device model,
) (printer.ContactField, error) {
	field := printer.ContactField{
		Name: param.Name, Description: param.Description, Required: param.Required,
		Type: "string", Destination: mapping.destination, MaxLength: 0, Requires: nil,
	}
	if mapping.destination == smbDestination {
		field.Requires = []string{hostField, userField, pathField}
		field.Requires = slices.DeleteFunc(field.Requires, func(name string) bool { return name == field.Name })
	}

	if param.Name == passwordFileField {
		field.Type = "secret_file"
		field.Description += " The length limit applies to the password, not the file path."

		field.MaxLength = 128
		if device.values["change_password_spec_supported"] == "1" {
			field.MaxLength = 256
		}

		return field, nil
	}

	maximum, err := strconv.Atoi(input["maxlength"])
	if err != nil || maximum <= 0 {
		return field, fmt.Errorf("%w: missing length limit for %s", errModel, param.Name)
	}

	field.MaxLength = maximum

	return field, nil
}

func checkFields(fields printer.ContactFields, args action.Args, password string) error {
	byName := map[string]printer.ContactField{}
	for _, field := range fields.Fields {
		byName[field.Name] = field
	}

	for _, param := range addParams() {
		value := args.String(param.Name)
		if value == "" {
			continue
		}

		field, exists := byName[param.Name]
		if !exists {
			return fmt.Errorf(
				"%w: this printer does not expose %s; query address-book-fields",
				action.ErrUnsupported,
				param.Name,
			)
		}

		if param.Name == passwordFileField {
			value = password
		}

		if len(utf16.Encode([]rune(value))) > field.MaxLength {
			return fmt.Errorf(
				"%w: %s exceeds this printer's limit of %d",
				action.ErrArguments,
				param.Name,
				field.MaxLength,
			)
		}
	}

	return nil
}

func (s *session) prepareContact(ctx context.Context, req *action.Request) (string, error) {
	fields, err := s.fields(ctx)
	if err != nil {
		return "", err
	}

	err = checkFields(fields, req.Args, "")
	if err != nil {
		return "", err
	}

	password, err := destinationPassword(req)
	if err != nil {
		return "", err
	}

	return password, checkFields(fields, req.Args, password)
}
