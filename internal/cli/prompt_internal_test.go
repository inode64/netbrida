package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/printer/kyocera"
)

func TestContactPrompt(t *testing.T) {
	t.Parallel()

	spec := kyocera.Specs()[2]

	words, prompt := contactPrompt(spec, []string{"--name", "Existing value", promptFlag})
	if !prompt || len(words) != 2 {
		t.Fatalf("prompt flag: %v, %v", words, prompt)
	}

	valueWords, valuePrompt := contactPrompt(spec, []string{"--name", promptFlag})
	if valuePrompt || len(valueWords) != 2 {
		t.Fatal("a contact field value was interpreted as the prompt option")
	}

	args := action.NewArgs()
	args.Set("name", "Existing value")

	var out, prompts bytes.Buffer

	err := promptContact(spec.Params, args, IO{
		Stdin:  strings.NewReader("scan@example.invalid\nfiles.example.invalid\nscanner\nscans\n\ntrue\n"),
		Stdout: &out, Stderr: &prompts,
	})
	if err != nil || args.String("name") != "Existing value" || args.String("user") != "scanner" ||
		args.String("host") != "files.example.invalid" || args.Has("password_file") || !args.Bool("frequent") ||
		out.Len() != 0 {
		t.Fatalf("contact prompt: %v, %s", err, prompts.String())
	}

	if strings.Contains(prompts.String(), "name —") || !strings.Contains(prompts.String(), "email —") {
		t.Fatalf("prompts did not honor supplied fields: %s", prompts.String())
	}
}

func TestContactPromptRequiresCompleteInput(t *testing.T) {
	t.Parallel()

	for _, input := range []string{"", "\n", "Name\n"} {
		var out bytes.Buffer

		err := promptContact(kyocera.Specs()[2].Params, action.NewArgs(), IO{
			Stdin: strings.NewReader(input), Stdout: &out, Stderr: &out,
		})
		if err == nil {
			t.Fatalf("accepted incomplete input %q", input)
		}
	}
}

func TestContactPromptSwitch(t *testing.T) {
	t.Parallel()

	words, prompt := contactPrompt(kyocera.Specs()[2], []string{"--frequent", promptFlag})
	if !prompt || len(words) != 1 {
		t.Fatalf("a switch hid the prompt option: %v, %v", words, prompt)
	}

	var out bytes.Buffer

	param, _ := action.FindParam(kyocera.Specs()[2].Params, "frequent")

	err := promptContact([]action.Param{param}, action.NewArgs(), IO{
		Stdin: strings.NewReader("perhaps\n"), Stdout: &out, Stderr: &out,
	})
	if !errors.Is(err, ErrUsage) {
		t.Fatalf("frequent took %q: %v; want a usage error", "perhaps", err)
	}
}

func TestContactParamsUseLiveFields(t *testing.T) {
	t.Parallel()

	params, err := contactParams(kyocera.Specs()[2], []byte(`{"fields":[
{"name":"name","description":"Display name","required":true,"max_length":20},
{"name":"email","description":"Email","required":false,"max_length":256}]}`))
	if err != nil || len(params) != 2 || !strings.Contains(params[0].Description, "20") || !params[0].Required {
		t.Fatalf("live parameters: %+v, %v", params, err)
	}
}
