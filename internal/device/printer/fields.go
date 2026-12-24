package printer

import (
	"fmt"
	"unicode/utf16"

	"github.com/inode64/netbrida/internal/action"
)

// ContactField describes an address-book parameter supported by one device, not the entire family.
type ContactField struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Destination string   `json:"destination"`
	Requires    []string `json:"requires,omitempty"`
	MaxLength   int      `json:"max_length,omitempty"`
	Required    bool     `json:"required"`
}

// CheckLength refuses a value longer than the form of the printer takes, in UTF-16 units as its web counts; a
// field without a limit takes any.
func (f *ContactField) CheckLength(value string) error {
	if f.MaxLength > 0 && len(utf16.Encode([]rune(value))) > f.MaxLength {
		return fmt.Errorf("%w: %s exceeds this printer's limit of %d", action.ErrArguments, f.Name, f.MaxLength)
	}

	return nil
}

// ContactFields is a live description of the fields netbrida can write on a printer.
type ContactFields struct {
	Fields       []ContactField `json:"fields"`
	Requirements []string       `json:"requirements"`
}
