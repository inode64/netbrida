package kyocera

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	contactLabel = "contact"
	groupLabel   = "group"
	maxContacts  = 10000
	contactKind  = "1"
	groupKind    = "2"
	resultAdd    = "/basic/Contact_BasicRslt.htm"
	resultDelete = "/basic/Contact_BasicDelRslt.htm"
	resultError  = "/basic/Contact_BasicErr.htm"
)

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

func listPath(page int) string {
	return modelPrefix + listModel + "?arg1=" + strconv.Itoa(
		page,
	) + "&arg2=0&arg3=&arg4=1&arg5=&arg6=&arg7=&arg8=&arg9=&arg50="
}

func detailPath(identifier string) string {
	mode := "1"
	if identifier == "" {
		mode = "0"
	}

	return modelPrefix + contactModel + "?arg1=1&arg2=0&arg3=&arg4=" + mode + "&arg5=" + url.QueryEscape(
		identifier,
	) + "&arg6=1&arg50=0"
}

func (s *session) list(ctx context.Context) ([]contact, error) {
	contacts := []contact{}
	seen := map[string]bool{}
	total := -1

	for page := 1; ; page++ {
		data, err := s.model(ctx, listPath(page))
		if err != nil {
			return nil, err
		}

		count, err := pageCount(data, total, len(contacts))
		if err != nil {
			return nil, err
		}

		total = count

		for _, row := range data.rows {
			entry, err := listEntry(row, seen)
			if err != nil {
				return nil, err
			}

			contacts = append(contacts, entry)
		}

		if len(contacts) == total {
			return contacts, nil
		}
	}
}

func pageCount(data model, previous, read int) (int, error) {
	total, err := data.number("h_getAbpTotalCount")
	if err != nil {
		return 0, err
	}

	count, err := data.number("h_getAbpListCount")
	if err != nil {
		return 0, err
	}

	if total > maxContacts || (previous >= 0 && total != previous) || count != len(data.rows) ||
		count != min(pageSize, total-read) {
		return 0, fmt.Errorf("%w: inconsistent address book pagination; retry the read", errModel)
	}

	return total, nil
}

func listEntry(row map[string]string, seen map[string]bool) (contact, error) {
	identifier := row["AddrNumber"]

	kind := row["AddrwlmType"]
	if !validID(identifier) || seen[identifier] || (kind != contactKind && kind != groupKind) {
		return contact{}, fmt.Errorf("%w: invalid or repeated address book entry", errModel)
	}

	seen[identifier] = true

	label := contactLabel
	if kind == groupKind {
		label = groupLabel
	}

	var entry contact

	entry.ID, entry.Name, entry.Kind = identifier, row["AddrType"], label

	return entry, nil
}

func validID(identifier string) bool {
	value, err := strconv.Atoi(identifier)

	return err == nil && value > 0 && value <= maxContacts && strconv.Itoa(value) == identifier
}

func (s *session) detail(ctx context.Context, entry contact) (contact, error) {
	if entry.Kind == groupLabel {
		return entry, nil
	}

	data, err := s.model(ctx, detailPath(entry.ID))
	if err != nil {
		return contact{}, err
	}

	if data.values["name"] != entry.Name || data.values["number"] == "" {
		return contact{}, fmt.Errorf("%w: contact changed while reading", errModel)
	}

	entry.Number = data.values["number"]
	entry.Email = data.values["emailAddress"]
	entry.Host = data.values["smbHostName"]
	entry.Path = data.values["smbPath"]
	entry.User = data.values["smbLoginName"]

	return entry, nil
}

func (s *session) add(ctx context.Context, wanted contact, password string) (contact, error) {
	before, err := s.list(ctx)
	if err != nil {
		return contact{}, err
	}

	for _, entry := range before {
		if strings.EqualFold(entry.Name, wanted.Name) {
			return contact{}, fmt.Errorf("%w: a contact or group already has that name", errModel)
		}
	}

	data, err := s.model(ctx, detailPath(""))
	if err != nil {
		return contact{}, err
	}

	number, _, _ := strings.Cut(data.values["emptyMemoryId"], "/")

	parsed, err := strconv.Atoi(number)
	if err != nil || parsed <= 0 || parsed > maxContacts {
		return contact{}, fmt.Errorf("%w: no free address book number", errModel)
	}

	wanted.Number = number

	err = s.submit(ctx, addForm(wanted, password, s.token), resultAdd)
	if err != nil {
		return contact{}, err
	}

	after, err := s.list(ctx)
	if err != nil {
		return contact{}, fmt.Errorf("verify added contact; do not repeat the write blindly: %w", err)
	}

	added, err := addedEntry(before, after, wanted.Name)
	if err != nil {
		return contact{}, err
	}

	added, err = s.detail(ctx, added)
	if err != nil {
		return contact{}, err
	}

	wanted.ID = added.ID

	wanted.Kind = added.Kind
	if added != wanted {
		return contact{}, fmt.Errorf(
			"%w: added contact does not match the requested destination; inspect before retrying",
			errModel,
		)
	}

	return added, nil
}

func addedEntry(before, after []contact, name string) (contact, error) {
	old := indexEntries(before)

	var added []contact

	for _, entry := range after {
		previous, exists := old[entry.ID]
		if !exists {
			added = append(added, entry)
		} else if entry != previous {
			return contact{}, fmt.Errorf("%w: another entry changed during the write", errModel)
		}
	}

	if len(after) != len(before)+1 || len(added) != 1 || added[0].Name != name || added[0].Kind != contactLabel {
		return contact{}, fmt.Errorf("%w: could not verify the new contact; inspect before retrying", errModel)
	}

	return added[0], nil
}

func indexEntries(entries []contact) map[string]contact {
	result := make(map[string]contact, len(entries))
	for _, entry := range entries {
		result[entry.ID] = entry
	}

	return result
}

func (s *session) delete(ctx context.Context, identifier, name string) error {
	before, err := s.list(ctx)
	if err != nil {
		return err
	}

	old := indexEntries(before)

	target, exists := old[identifier]
	if !exists || target.Name != name || target.Kind != contactLabel {
		return fmt.Errorf("%w: ID and name must match an existing contact, not a group", errModel)
	}

	form := web.Values("okhtmfile", resultDelete, "failhtmfile", resultError,
		"func", "deleteAbpPersonalGroup", "arg01_PageNum", "1", "arg02_Sort", "0", "arg03_Search", "",
		"arg04_MemoryIDNum", "1", "arg05_AllID", "0", "arg16_ID", identifier, "arg17_Filtertype", "", "hidden", s.token)

	err = s.submit(ctx, form, resultDelete)
	if err != nil {
		return err
	}

	after, err := s.list(ctx)
	if err != nil {
		return fmt.Errorf("verify deleted contact; do not repeat the write blindly: %w", err)
	}

	delete(old, identifier)

	if len(after) != len(old) {
		return fmt.Errorf("%w: deletion not verified; inspect the address book", errModel)
	}

	for _, entry := range after {
		if entry != old[entry.ID] {
			return fmt.Errorf("%w: deletion not verified or another entry changed", errModel)
		}
	}

	return nil
}

func (s *session) submit(ctx context.Context, form web.Form, success string) error {
	response, err := s.web.Post(ctx, setCGI, form, web.Referer(s.web.URL(startPage)))
	if err != nil {
		return fmt.Errorf("write outcome unknown; inspect the address book before retrying: %w", err)
	}

	// Some firmware renders the result page directly, including on failure. The caller must read back
	// the book and verify the exact change before reporting success.
	if response.Status == http.StatusOK {
		return nil
	}

	location, err := url.Parse(response.Location)
	if err != nil || !response.Success() || location.Path != success {
		return fmt.Errorf(
			"%w: write did not return its success page (HTTP %d); inspect before retrying",
			errModel,
			response.Status,
		)
	}

	return nil
}

func addForm(entry contact, password, token string) web.Form {
	form := web.Form{
		{Name: "okhtmfile", Value: resultAdd},
		{Name: "failhtmfile", Value: resultError},
		{Name: "func", Value: "addAbpPersonal"},
		{Name: "arg01_PageNum", Value: "1"},
		{Name: "arg02_Sort", Value: "0"},
		{Name: "arg03_Search", Value: ""},
		{Name: "arg04_pageType", Value: "0"},
		{Name: "arg05_MemoryID", Value: ""},
		{Name: "arg06_sID", Value: entry.Number},
		{Name: "arg07_Name", Value: entry.Name},
		{Name: "arg08_Email", Value: entry.Email},
		{Name: "arg09_SMBAddress", Value: entry.Host},
		{Name: "arg38", Value: "445"},
		{Name: "arg10_SMBPathName", Value: entry.Path},
		{Name: "arg11_SMBLoginName", Value: entry.User},
		{Name: "arg13_FTPAddress", Value: ""},
		{Name: "arg39", Value: "21"},
		{Name: "arg14_FTPPathName", Value: ""},
		{Name: "arg15_FTPLoginName", Value: ""},
		{Name: "arg17_FAXNumber", Value: ""},
		{Name: "arg18_BaudRate", Value: "0"},
		{Name: "arg19_ECM", Value: "1"},
		{Name: "arg20_FCodeSubAddr", Value: ""},
		{Name: "arg22_EncryptionKey", Value: "0"},
		{Name: "arg23_EncBox", Value: "0"},
		{Name: "arg24_EncBoxNo", Value: "0000"},
		{Name: "arg25_furi", Value: ""},
		{Name: "arg26_iFAXaddr", Value: ""},
		{Name: "arg27_CM", Value: "1"},
		{Name: "arg29_compr", Value: ""},
		{Name: "arg35", Value: "1"},
		{Name: "arg40_ViaServer", Value: "1"},
		{Name: "arg41", Value: "0"},
		{Name: "arg50", Value: "0"},
		{Name: "arg51", Value: "0"},
		{Name: "hidden", Value: token},
	}
	if password != "" {
		form.Add("SMBPassword", password)
		form.Add("arg12_SMBPassword", password)
	}

	return form
}
