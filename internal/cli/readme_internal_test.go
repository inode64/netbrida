package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
)

const repository = "../.."

// readmes are the document and its translation, which must teach the same commands.
func readmes() []string { return []string{"README.md", "README.es.md"} }

// document is what the tests check of a README: its code blocks, its outline and its text.
type document struct {
	text    string
	outline []string
	blocks  []block
}

type block struct {
	language, body string
	line           int
}

func readDocument(t *testing.T, name string) document {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(repository, name)) //nolint:gosec // A document of this repository.
	if err != nil {
		t.Fatal(err)
	}

	doc := document{text: string(data), outline: nil, blocks: nil}

	open, inside := block{language: "", body: "", line: 0}, false

	for index, line := range strings.Split(doc.text, "\n") {
		language, fence := strings.CutPrefix(line, "```")

		switch {
		case fence && !inside:
			open, inside = block{language: language, body: "", line: index + 1}, true
			doc.outline = append(doc.outline, "block "+language)
		case fence:
			doc.blocks = append(doc.blocks, open)
			inside = false
		case inside:
			open.body += line + "\n"
		case strings.HasPrefix(line, "#"):
			level, _, _ := strings.Cut(line, " ")
			doc.outline = append(doc.outline, level)
		case strings.HasPrefix(line, "|"):
			doc.outline = append(doc.outline, "row")
		}
	}

	if inside {
		t.Fatalf("%s:%d: the block is not closed", name, open.line)
	}

	return doc
}

// written returns the code blocks in one language.
func (d document) written(language string) []block {
	return slices.DeleteFunc(slices.Clone(d.blocks), func(b block) bool { return b.language != language })
}

func TestREADMETranslationKeepsTheOutline(t *testing.T) {
	t.Parallel()

	names := readmes()
	original, translation := readDocument(t, names[0]), readDocument(t, names[1])

	if !slices.Equal(original.outline, translation.outline) {
		t.Errorf("%s has headings, code blocks or table rows %s does not:\n%v\n%v",
			names[0], names[1], original.outline, translation.outline)
	}
}

func TestREADMELinksToFilesOfTheRepository(t *testing.T) {
	t.Parallel()

	link := regexp.MustCompile(`\]\(([^)#:]+)\)`)

	for _, name := range readmes() {
		for _, match := range link.FindAllStringSubmatch(readDocument(t, name).text, -1) {
			_, err := os.Stat(filepath.Join(repository, match[1]))
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}

func TestREADMEConfigurationsAreAccepted(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range readmes() {
		for _, block := range readDocument(t, name).written("yaml") {
			cfg, err := config.Parse([]byte(completed(block.body)))
			if err == nil {
				err = functions.CheckFamilies(cfg)
			}

			if err != nil {
				t.Errorf("%s:%d: %v", name, block.line, err)
			}
		}
	}
}

// completed adds to a configuration example what it leaves to the rest of the file: the default user and the
// switches it names.
func completed(example string) string {
	if !strings.Contains(example, "\n  user:") {
		example = strings.Replace(example, "global:\n", "global:\n  user: admin\n  password: example\n", 1)
	}

	if !strings.Contains(example, "\ndevices:\n") {
		example += "devices:\n  core-switch: {address: 192.0.2.1, type: switch}\n" +
			"  core-switch-b: {address: 192.0.2.2, type: switch}\n"
	}

	return example
}

// The table of the families lists, in each row, the type, the family and the functions only it has.
func TestREADMEFamiliesHaveTheirFunctions(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	row := regexp.MustCompile("(?m)^\\| (\\w+) \\| `([^`]+)` \\| (.*) \\|$")

	for _, name := range readmes() {
		rows := row.FindAllStringSubmatch(readDocument(t, name).text, -1)
		if len(rows) == 0 {
			t.Errorf("%s: the table of the families is missing", name)
		}

		for _, cells := range rows {
			for function := range strings.SplitSeq(cells[3], ", ") {
				if function != "" && !slices.ContainsFunc(functions.Specs(), func(spec *action.Spec) bool {
					return spec.Name == function && string(spec.Kind) == cells[1] && spec.Supports(cells[2])
				}) {
					t.Errorf("%s: %s %s has no function %q", name, cells[1], cells[2], function)
				}
			}
		}
	}
}

func TestREADMENamesEveryFunction(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range readmes() {
		words := regexp.MustCompile(`[a-z][a-z0-9-]*`).FindAllString(readDocument(t, name).text, -1)

		for _, spec := range functions.Specs() {
			if !slices.Contains(words, spec.Name) {
				t.Errorf("%s does not name %s %s", name, spec.Kind, spec.Name)
			}
		}
	}
}

func TestREADMECommandsAreAccepted(t *testing.T) {
	t.Parallel()

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range readmes() {
		checked := 0

		for _, block := range readDocument(t, name).written("sh") {
			for _, words := range netbridaCommands(block.body) {
				checked++

				err := acceptCommand(functions, words)
				if err != nil {
					t.Errorf("%s:%d: %q: %v", name, block.line, words, err)
				}
			}
		}

		if checked == 0 {
			t.Errorf("%s: no command found", name)
		}
	}
}

// Other tools run the commands the description of the program gives them.
func TestProgramDescriptionCommandsAreAccepted(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile(filepath.Join(repository, "share", "mcp-programs", "netbrida.yml"))
	if err != nil {
		t.Fatal(err)
	}

	functions, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	commands := regexp.MustCompile(`(?m)^(actions|metrics): \[(.*)\]`).FindAllStringSubmatch(string(data), -1)
	if len(commands) != 2 {
		t.Fatalf("commands = %q; want actions and metrics", commands)
	}

	for _, command := range commands {
		words := strings.Split(strings.ReplaceAll(command[2], `"`, ""), ", ")

		err = acceptCommand(functions, words)
		if err != nil {
			t.Errorf("%s: %q: %v", command[1], words, err)
		}
	}
}

// netbridaCommands returns the arguments of each netbrida command line of a shell example.
func netbridaCommands(script string) [][]string {
	token := regexp.MustCompile(`'[^']*'|"[^"]*"|#.*|[|;()\n]|[^\s|;()'"]+`)
	commands := [][]string{}
	inside := false

	for _, word := range token.FindAllString(strings.ReplaceAll(script, "\\\n", " "), -1) {
		switch {
		case strings.ContainsAny(word[:1], "|;()\n#"):
			inside = false
		case word == "netbrida":
			commands = append(commands, []string{})
			inside = true
		case inside:
			last := len(commands) - 1
			commands[last] = append(commands[last], strings.Trim(word, `'"`))
		}
	}

	// Commands of other programs, such as git clone and claude mcp add, may take netbrida as an argument.
	return slices.DeleteFunc(commands, func(words []string) bool { return len(words) == 0 || words[0] == "--" })
}

// acceptCommand reports why the command line would refuse the words of an example, without a configuration.
func acceptCommand(functions *action.Catalog, words []string) error {
	stdin := strings.NewReader("a line\n")

	switch words[0] {
	case commandDevices, commandFunctions, commandCompletion:
		return nil
	case commandMCP:
		_, err := parseArgs(mcpParams(), words[1:], stdin)

		return err
	case commandMetrics:
		_, err := parseArgs(nil, words[1:], stdin)

		return err
	case commandMonitor:
		_, err := parseArgs(monitorParams(), words[1:], stdin)

		return err
	}

	err := fmt.Errorf("%w: no function %q", ErrUsage, words[1:])

	for _, spec := range functions.Specs() {
		if spec.Name != words[1] || (spec.Kind == config.KindNetwork) != (words[0] == commandNet) {
			continue
		}

		rest, _ := contactPrompt(spec, slices.DeleteFunc(words[2:], func(word string) bool { return word == "--help" }))

		_, err = parseArgs(spec.Params, rest, stdin)
		if err == nil {
			return nil
		}
	}

	return err
}
