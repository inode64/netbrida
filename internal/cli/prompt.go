package cli

import (
	"bufio"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

func contactPrompt(spec *action.Spec, words []string) ([]string, bool) {
	if spec.Kind != config.KindPrinter || spec.Name != "address-book-add" {
		return words, false
	}

	// An explicit flag keeps unattended commands from waiting for terminal input.
	for index := 0; index < len(words); index++ {
		word := words[index]
		if word == "--prompt" {
			result := append([]string{}, words[:index]...)
			result = append(result, words[index+1:]...)

			return result, true
		}

		// Contact fields take string values, which may themselves be named "--prompt".
		if strings.HasPrefix(word, "-") && !strings.Contains(word, "=") {
			index++
		}
	}

	return words, false
}

func promptContact(params []action.Param, args action.Args, streams IO) error {
	scanner := bufio.NewScanner(streams.Stdin)

	for _, param := range params {
		if args.Has(param.Name) {
			continue
		}

		_, err := fmt.Fprintf(streams.Stderr, "%s — %s: ", param.Name, param.Description)
		if err != nil {
			return fmt.Errorf("write contact prompt: %w", err)
		}

		if !scanner.Scan() {
			if scanner.Err() != nil {
				return fmt.Errorf("read contact field: %w", scanner.Err())
			}

			return fmt.Errorf("%w: input ended before %s", ErrUsage, param.Name)
		}

		value := strings.TrimSpace(scanner.Text())
		if value == "" && param.Required {
			return fmt.Errorf("%w: %s cannot be empty", ErrUsage, param.Name)
		}

		if value != "" {
			args.Set(param.Name, value)
		}
	}

	return nil
}
