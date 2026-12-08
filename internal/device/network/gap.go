package network

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/transport/snmpclient"

	"github.com/inode64/netbrida/internal/action"
)

// The analyses below compare what an agent publishes with what a poller such as LibreNMS reads, to find
// objects worth adding to it. Both work on files: collecting what LibreNMS reads (lnms dev:collect-snmprec)
// needs LibreNMS itself and is left to the operator.

// The parameters of snmp-gap and snmp-gap-defs.
const (
	paramWalk        = "walk"
	paramIndex       = "index"
	paramUsed        = "used"
	paramPrefix      = "prefix"
	paramDefinitions = "definitions"
)

const (
	sampleCount  = 4
	sampleLength = 28
	unnamedCount = 12
	// vendorDepth is how far below the prefix ancestors stop counting as mentions, so the vendor node,
	// named in every definition, never matches.
	vendorDepth = 2
	// unnamedDepth is how far below the prefix OIDs no MIB names are counted together.
	unnamedDepth = 3
)

var snmprecTag = regexp.MustCompile(`^\d+x?$`)

// oidIndex maps numeric OIDs, without a leading dot, to names, from the output of snmptranslate -Tz:
// lines with the name and the OID in double quotes. The first name of an OID wins.
type oidIndex map[string]string

func parseIndex(lines []string) oidIndex {
	index := oidIndex{}

	for _, line := range lines {
		parts := strings.Split(line, `"`)
		if len(parts) < 4 { //nolint:mnd // Name and OID, each between quotes.
			continue
		}

		oid := strings.TrimPrefix(parts[3], ".")
		if _, seen := index[oid]; !seen {
			index[oid] = parts[1]
		}
	}

	return index
}

// object returns the longest prefix of oid the index names: the column or scalar of an instance.
func (i oidIndex) object(oid string) (string, bool) {
	for prefix := oid; prefix != ""; prefix = parent(prefix) {
		if _, known := i[prefix]; known {
			return prefix, true
		}
	}

	return "", false
}

func arcs(oid string) int { return strings.Count(oid, ".") + 1 }

// parent drops the last arc; a single arc has no parent.
func parent(oid string) string {
	before, _, found := strings.CutLast(oid, ".")
	if !found {
		return ""
	}

	return before
}

// walkValues reads a walk as snmprec (OID|type|value) or as OID|value lines, keyed by OID without a dot.
func walkValues(lines []string) map[string]string {
	values := map[string]string{}

	for _, line := range lines {
		oid, rest, found := strings.Cut(line, "|")
		if !found {
			continue
		}

		if tag, value, isSnmprec := strings.Cut(rest, "|"); isSnmprec && snmprecTag.MatchString(tag) {
			rest = value
		}

		values[strings.TrimPrefix(oid, ".")] = rest
	}

	return values
}

// samples shows a few distinct useful values of an object.
func samples(values, empty []string, length int) string {
	set := map[string]bool{}

	for _, value := range values {
		if !slices.Contains(empty, value) {
			set[string([]rune(value)[:min(len([]rune(value)), length)])] = true
		}
	}

	shown := slices.Sorted(maps.Keys(set))

	return strings.Join(shown[:min(len(shown), sampleCount)], ", ")
}

func describeObject(name string, values, empty []string, length int) string {
	shown := samples(values, empty, length)
	if shown == "" {
		return fmt.Sprintf("    %s [%d] (empty/0)", name, len(values))
	}

	return fmt.Sprintf("    %s [%d] = %s", name, len(values), shown)
}

type unread struct {
	oid, name string
	values    []string
}

// gapUsed lists the objects of walk no instance of which the poller read (used), grouped under the nearest
// named ancestor.
func gapUsed(index oidIndex, walk map[string]string, used []string) []string {
	read := map[string]bool{}

	for _, oid := range used {
		oid = strings.TrimPrefix(oid, ".")
		if object, known := index.object(oid); known {
			read[object] = true
		} else {
			read[oid] = true
		}
	}

	objects := map[string]*unread{}

	for oid, value := range walk {
		object, known := index.object(oid)
		name := index[object]

		if !known {
			object, name = oid, "?"+oid
		}

		if read[object] {
			continue
		}

		if objects[object] == nil {
			objects[object] = &unread{oid: object, name: name, values: nil}
		}

		objects[object].values = append(objects[object].values, value)
	}

	header := fmt.Sprintf("%d OIDs published, %d read by the poller, %d objects unread",
		len(walk), len(used), len(objects))

	groups := map[string][]*unread{}

	for _, object := range objects {
		group := "?"
		if ancestor, known := index.object(parent(object.oid)); known {
			group = index[ancestor]
		}

		groups[group] = append(groups[group], object)
	}

	return append([]string{header}, render(groups, []string{"", "0", "0.0", `""`}, sampleLength)...)
}

// render prints the groups in the order of their first OID, and their objects in OID order.
func render(groups map[string][]*unread, empty []string, length int) []string {
	for _, members := range groups {
		slices.SortFunc(members, func(left, right *unread) int { return snmpclient.CompareOIDs(left.oid, right.oid) })
	}

	names := slices.SortedFunc(maps.Keys(groups), func(left, right string) int {
		return cmp.Or(snmpclient.CompareOIDs(groups[left][0].oid, groups[right][0].oid), strings.Compare(left, right))
	})

	lines := make([]string, 0, len(groups)*2) //nolint:mnd // A heading and usually one object at least.

	for _, name := range names {
		lines = append(lines, "  ["+name+"]")

		for _, object := range groups[name] {
			lines = append(lines, describeObject(object.name, object.values, empty, length))
		}
	}

	return lines
}

// mentions tells whether definition files name an object. An object counts when its numeric OID appears
// (not followed by another digit), or when the name of it or of an ancestor (a table or entry walked
// whole) appears as a word. Ancestors stop two arcs below the prefix so the vendor node never matches.
type mentions struct {
	index oidIndex
	cache map[string]bool
	// words holds the identifiers of the text, so names are looked up instead of searched for in megabytes
	// of definitions once per object.
	words  map[string]bool
	text   string
	prefix string
}

var (
	identifier = regexp.MustCompile(`\w+`)
	wholeWord  = regexp.MustCompile(`^\w+$`)
)

func newMentions(index oidIndex, text, prefix string) *mentions {
	words := map[string]bool{}
	for _, word := range identifier.FindAllString(text, -1) {
		words[word] = true
	}

	return &mentions{index: index, cache: map[string]bool{}, words: words, text: text, prefix: prefix}
}

func (m *mentions) named(object string) bool {
	if known, cached := m.cache[object]; cached {
		return known
	}

	found := m.numeric(object)

	for ancestor := object; !found && arcs(ancestor) > arcs(m.prefix)+vendorDepth; ancestor = parent(ancestor) {
		found = m.word(m.index[ancestor])
	}

	m.cache[object] = found

	return found
}

func (m *mentions) word(name string) bool {
	switch {
	case name == "":
		return false
	case wholeWord.MatchString(name):
		return m.words[name]
	default:
		return regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(m.text)
	}
}

func (m *mentions) numeric(oid string) bool {
	for start := 0; ; {
		at := strings.Index(m.text[start:], oid)
		if at < 0 {
			return false
		}

		end := start + at + len(oid)
		if end == len(m.text) || m.text[end] < '0' || m.text[end] > '9' {
			return true
		}

		start = end
	}
}

// gapDefinitions lists the objects under prefix of a snmprec walk that no definition file mentions,
// grouped under their table (two arcs up), and the most frequent subtrees no MIB names. It approximates what
// a poller without module-by-module collection does not use.
func gapDefinitions(index oidIndex, walk []string, prefix, definitions string) []string {
	prefix = strings.TrimPrefix(prefix, ".")
	checker := newMentions(index, definitions, prefix)
	objects := map[string]*unread{}
	unnamed := map[string]int{}

	for _, line := range walk {
		oid, rest, _ := strings.Cut(line, "|")

		// By arcs: the original compared text, so .1.3.6.1.4.1.9 also took in .1.3.6.1.4.1.99999.
		oid = strings.TrimPrefix(oid, ".")
		if !under(oid, []string{prefix}) {
			continue
		}

		_, value, _ := strings.Cut(rest, "|")

		object, known := index.object(oid)
		if !known || len(object) <= len(prefix) {
			parts := strings.Split(oid, ".")
			unnamed[strings.Join(parts[:min(len(parts), arcs(prefix)+unnamedDepth)], ".")]++

			continue
		}

		if checker.named(object) {
			continue
		}

		if objects[object] == nil {
			objects[object] = &unread{oid: object, name: index[object], values: nil}
		}

		objects[object].values = append(objects[object].values, value)
	}

	groups := map[string][]*unread{}

	for _, object := range objects {
		table := parent(parent(object.oid))

		group := table
		if name := index[table]; name != "" {
			group = name
		}

		groups[group] = append(groups[group], object)
	}

	lines := render(groups, []string{"", "0", "0.0"}, sampleLength+2) //nolint:mnd // As the original script.

	subtrees := slices.SortedFunc(maps.Keys(unnamed), func(left, right string) int {
		return cmp.Or(cmp.Compare(unnamed[right], unnamed[left]), snmpclient.CompareOIDs(left, right))
	})

	for _, subtree := range subtrees[:min(len(subtrees), unnamedCount)] {
		lines = append(lines, fmt.Sprintf("  ?%s (no MIB) [%d]", subtree, unnamed[subtree]))
	}

	return lines
}

func (f *functions) gapSpecs() []*action.Spec {
	return []*action.Spec{
		spec("snmp-gap", "Compare a walk of what an agent publishes (snmprec from snmp-walk, or OID|value "+
			"lines) with what LibreNMS reads from it (the snmprec of lnms dev:collect-snmprec) and list the "+
			"objects nobody reads, grouped by parent, with instance counts and sample values: ideas to "+
			"improve LibreNMS. Objects are named by the longest prefix in an index made with snmptranslate "+
			"-Tz over the LibreNMS MIBs. Walk .1.3.6.1.4.1 and the standard sensor, PoE, UPS, host and entity "+
			"MIBs (.1.3.6.1.2.1.99, .105, .33, .25, .47). All files live in the backups directory.", f.gapUsed,
			param(paramWalk, action.String, true, "Walk of the agent."),
			param(paramUsed, action.String, true, "snmprec of what LibreNMS reads."),
			param(paramIndex, action.String, true, "snmptranslate -Tz output.")),
		spec("snmp-gap-defs", "Without module-by-module collection (older LibreNMS), approximate what it "+
			"does not use: list the objects of a snmprec walk under prefix that no definition file (OS "+
			"yaml, OS class, sensor includes) mentions by numeric OID or by its name or a table's, grouped by "+
			"table, plus the subtrees no MIB names. All files live in the backups directory.", f.gapDefinitions,
			param(paramWalk, action.String, true, "snmprec walk of the agent."),
			param(paramIndex, action.String, true, "snmptranslate -Tz output."),
			param(paramPrefix, action.String, true, "OID prefix to study, such as the vendor tree .1.3.6.1.4.1.11863."),
			param(paramDefinitions, action.Lines, true, "Definition files, one per line.")),
	}
}

func (*functions) gapUsed(_ context.Context, req *action.Request) error {
	files, err := backups.Open(req)
	if err != nil {
		return err
	}

	defer files.Close() //nolint:errcheck // Read-only.

	contents, err := readAll(files, req.Args.String(paramIndex), req.Args.String(paramWalk), req.Args.String(paramUsed))
	if err != nil {
		return err
	}

	lines := textLines(contents[2])
	used := make([]string, 0, len(lines))

	for _, line := range lines {
		oid, _, _ := strings.Cut(line, "|")
		used = append(used, oid)
	}

	for _, line := range gapUsed(parseIndex(textLines(contents[0])), walkValues(textLines(contents[1])), used) {
		req.Printf("%s", line)
	}

	return nil
}

func (*functions) gapDefinitions(_ context.Context, req *action.Request) error {
	prefix, err := checkOID(req.Args.String(paramPrefix))
	if err != nil {
		return err
	}

	files, err := backups.Open(req)
	if err != nil {
		return err
	}

	defer files.Close() //nolint:errcheck // Read-only.

	contents, err := readAll(files, append([]string{req.Args.String(paramIndex), req.Args.String(paramWalk)},
		req.Args.Lines(paramDefinitions)...)...)
	if err != nil {
		return err
	}

	var definitions strings.Builder

	for _, content := range contents[2:] {
		// A line break keeps the last word of one file from joining the first of the next.
		definitions.Write(content)  //nolint:errcheck // strings.Builder writes do not fail.
		definitions.WriteByte('\n') //nolint:errcheck // strings.Builder writes do not fail.
	}

	lines := gapDefinitions(parseIndex(textLines(contents[0])), textLines(contents[1]), prefix,
		definitions.String())
	for _, line := range lines {
		req.Printf("%s", line)
	}

	return nil
}

func readAll(files *backups.Store, names ...string) ([][]byte, error) {
	contents := make([][]byte, 0, len(names))

	for _, name := range names {
		data, err := files.Read(name)
		if err != nil {
			return nil, err
		}

		contents = append(contents, data)
	}

	return contents, nil
}
