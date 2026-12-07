package printer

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

// ContactFields is a live description of the fields netbrida can write on a printer.
type ContactFields struct {
	Fields       []ContactField `json:"fields"`
	Requirements []string       `json:"requirements"`
}
