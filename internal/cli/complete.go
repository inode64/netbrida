package cli

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// completeCommand is the hidden command the completion scripts call with the words typed so far, the last
// one being the word to complete; it prints the candidates, one per line.
const completeCommand = "__complete"

// completionScripts are the scripts netbrida completion prints. Each passes the words after the program
// name, up to the cursor, to netbrida __complete; with no candidate, bash and fish complete file names, as
// after -c.
func completionScripts() map[string]string {
	return map[string]string{
		"bash": `# bash completion for netbrida: source <(netbrida completion bash)
_netbrida() {
    local IFS=$'\n'
    COMPREPLY=($(netbrida __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null))
}
complete -o default -F _netbrida netbrida
`,
		"zsh": `#compdef netbrida
# zsh completion for netbrida: source <(netbrida completion zsh), after compinit
_netbrida() {
    local -a candidates
    candidates=("${(@f)$(netbrida __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
    if (( ${#candidates} )) && [[ -n ${candidates[1]} ]]; then
        compadd -- "${candidates[@]}"
    else
        _files
    fi
}
compdef _netbrida netbrida
`,
		"fish": `# fish completion for netbrida: netbrida completion fish | source
function __netbrida_complete
    set -l words (commandline -opc) (commandline -ct)
    netbrida __complete $words[2..-1] 2>/dev/null
end
complete -c netbrida -f -a '(__netbrida_complete)'
`,
	}
}

func printCompletion(words []string, streams IO) error {
	scripts := completionScripts()

	if len(words) != 1 || scripts[words[0]] == "" {
		return fmt.Errorf("%w: completion takes bash, zsh or fish", ErrUsage)
	}

	_, err := fmt.Fprint(streams.Stdout, scripts[words[0]])
	if err != nil {
		return fmt.Errorf("write completion: %w", err)
	}

	return nil
}

// complete prints the candidates for the last of words; a configuration it cannot read only takes the
// device names away.
func (c *command) complete(words []string) error {
	if len(words) == 0 {
		words = []string{""}
	}

	current, before := words[len(words)-1], words[:len(words)-1]

	path, before, fileNext := configOption(c.configPath, before)
	if fileNext {
		return nil
	}

	c.configPath = path

	// Without a readable configuration there are no device names, tags or families to offer.
	cfg, _ := c.load() //nolint:errcheck // See above.

	var found []string

	for _, candidate := range c.candidates(cfg, before) {
		if strings.HasPrefix(candidate, current) {
			found = append(found, candidate)
		}
	}

	_, err := fmt.Fprint(c.streams.Stdout, strings.Join(found, "\n")+cutNewline(found))
	if err != nil {
		return fmt.Errorf("write candidates: %w", err)
	}

	return nil
}

func cutNewline(found []string) string {
	if len(found) == 0 {
		return ""
	}

	return "\n"
}

// configOption takes -c FILE from the front of words, as Run does, and reports whether the word to
// complete is that FILE.
func configOption(path string, words []string) (string, []string, bool) {
	for len(words) > 0 && strings.HasPrefix(words[0], "-") {
		switch option := strings.TrimLeft(words[0], "-"); {
		case option == "c" && len(words) == 1:
			return path, nil, true
		case option == "c":
			path, words = words[1], words[2:]
		case strings.HasPrefix(option, "c="):
			path, words = strings.TrimPrefix(option, "c="), words[1:]
		default:
			words = words[1:]
		}
	}

	return path, words, false
}

// candidates lists what may follow before: commands and devices, functions, parameters or their values.
func (c *command) candidates(cfg *config.Config, before []string) []string {
	if len(before) == 0 {
		return append([]string{
			commandCompletion, commandDevices, commandFunctions, commandHelp, commandMCP, commandMetrics,
			commandMonitor, commandNet, commandVersion,
		}, deviceNames(cfg)...)
	}

	switch before[0] {
	case commandCompletion:
		return onlyFirst(before, slices.Sorted(maps.Keys(completionScripts())))
	case commandFunctions:
		return onlyFirst(before, append(kindNames(), string(config.KindNetwork)))
	case commandDevices:
		return parameters(cfg, deviceFilters(), before[1:])
	case commandMCP:
		return parameters(cfg, mcpParams(), before[1:])
	case commandMonitor:
		return parameters(cfg, monitorParams(), before[1:])
	case commandHelp, commandMetrics, commandVersion:
		return nil
	case commandNet:
		return c.functionWords(cfg, config.KindNetwork, "", before[1:])
	}

	if cfg == nil {
		return nil
	}

	device, err := cfg.Device(before[0])
	if err != nil {
		return nil
	}

	return c.functionWords(cfg, device.Type, device.Family, before[1:])
}

// functionWords lists the functions of kind that family offers, or the parameters of the one named first.
func (c *command) functionWords(cfg *config.Config, kind config.Kind, family string, words []string) []string {
	if len(words) == 0 {
		var names []string

		for _, spec := range c.catalog.Functions(kind) {
			if family == "" || slices.Contains(c.catalog.Implementers(kind, spec.Name), family) {
				names = append(names, spec.Name)
			}
		}

		return names
	}

	spec := c.function(kind, words[0])
	if spec == nil {
		return nil
	}

	return parameters(cfg, spec.Params, words[1:])
}

// parameters lists the options of params, or the values of the option words ends with.
func parameters(cfg *config.Config, params []action.Param, words []string) []string {
	if len(words) > 0 {
		name, isOption := strings.CutPrefix(words[len(words)-1], "--")
		param, known := action.FindParam(params, strings.ReplaceAll(name, "-", "_"))

		if isOption && known && param.Type != action.Boolean {
			return values(cfg, param.Name)
		}
	}

	options := make([]string, 0, len(params))
	for _, param := range params {
		options = append(options, "--"+strings.ReplaceAll(param.Name, "_", "-"))
	}

	return options
}

// values lists what the configuration offers for a parameter, by its name.
func values(cfg *config.Config, name string) []string {
	switch name {
	case paramType:
		return kindNames()
	case action.ParamDevices, "device":
		return deviceNames(cfg)
	case paramClient:
		if cfg == nil {
			return nil
		}

		return slices.Sorted(maps.Keys(cfg.Clients))
	case paramTag:
		if cfg == nil {
			return nil
		}

		var tags []string

		for _, item := range cfg.Names() {
			device, err := cfg.Device(item)
			if err == nil {
				tags = append(tags, device.Tags...)
			}
		}

		slices.Sort(tags)

		return slices.Compact(tags)
	default:
		return nil
	}
}

func deviceNames(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}

	return cfg.Names()
}

func kindNames() []string {
	names := make([]string, 0, len(config.Kinds()))
	for _, kind := range config.Kinds() {
		names = append(names, string(kind))
	}

	return names
}

// onlyFirst offers choices for the first word after a command and nothing after it.
func onlyFirst(before, choices []string) []string {
	if len(before) > 1 {
		return nil
	}

	return choices
}
