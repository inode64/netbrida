package mcpserver

import (
	"regexp"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/catalog"
)

// toolMention is a tool name in a prompt, such as switch_errors.
var toolMention = regexp.MustCompile(`\b(?:switch|ups|bmc|radio|network)_[a-z_]+\b`)

func TestPromptsNameOnlyToolsThatExist(t *testing.T) {
	t.Parallel()

	cat, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	tools := map[string]bool{}
	mentions := 0

	for _, spec := range cat.Specs() {
		tools[spec.Tool()] = true
	}

	for _, item := range prompts() {
		arguments := map[string]string{}
		for _, wanted := range item.arguments {
			arguments[wanted.Name] = "x1"
		}

		for _, mention := range toolMention.FindAllString(item.text(arguments), -1) {
			mentions++

			if !tools[mention] {
				t.Errorf("prompt %s names %s, which no function provides", item.name, mention)
			}
		}
	}

	if mentions == 0 {
		t.Fatal("no tool named in any prompt")
	}
}

func TestHideSecretsKnowsTheTypesOfAConsoleAndThePValues(t *testing.T) {
	t.Parallel()

	const value = "0123456789abcdef"

	for _, line := range []string{
		"username admin privilege 15 password encrypted " + value,
		"username admin password 7 " + value,
		"enable password level 15 7 " + value,
		`enable password level 15 "` + value + `"`,
		"snmp-server community " + value + " rw",
		"P34=" + value,
		`{"password":"a\"` + value + `"}`,
		"password=5 " + value,
	} {
		if got := hideSecrets(line); strings.Contains(got, value) {
			t.Errorf("hideSecrets(%s) = %s", line, got)
		}
	}
}
