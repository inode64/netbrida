package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
)

func (c *command) contactParams(
	ctx context.Context,
	cfg *config.Config,
	device string,
	spec *action.Spec,
) ([]action.Param, error) {
	var out bytes.Buffer

	err := c.catalog.Run(ctx, &action.Invocation{
		Config: cfg, Device: device, Function: "address-book-fields",
		Args: action.NewArgs(), Out: &out, Limit: config.LevelRead, Access: nil, Progress: nil,
	})
	if err != nil {
		return nil, err
	}

	return contactParams(spec, out.Bytes())
}

func contactParams(spec *action.Spec, data []byte) ([]action.Param, error) {
	var fields printer.ContactFields

	err := json.Unmarshal(data, &fields)
	if err != nil {
		return nil, fmt.Errorf("decode printer fields: %w", err)
	}

	params := make([]action.Param, 0, len(fields.Fields))
	for _, field := range fields.Fields {
		param, found := action.FindParam(spec.Params, field.Name)
		if !found {
			return nil, fmt.Errorf("%w: unknown printer field %s", ErrUsage, field.Name)
		}

		param.Description = field.Description
		if field.MaxLength > 0 {
			param.Description += fmt.Sprintf(" Maximum length: %d.", field.MaxLength)
		}

		param.Required = field.Required
		params = append(params, param)
	}

	return params, nil
}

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
