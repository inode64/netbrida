package telnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/sleep"
)

// Step is one exchange of a dialog: wait for Pattern, then send Send; NoSend only waits.
type Step struct {
	Pattern *regexp.Regexp
	Send    string
	Timeout time.Duration
	NoSend  bool
}

// sendPause lets consoles that print the prompt before reading the line catch up.
const sendPause = 700 * time.Millisecond

// ParseDialog reads a dialog: one step per line, the expression to wait for, the text to send and the
// seconds to wait, separated by tabs. Lines starting with ";;" are comments; a text "-" sends nothing.
// Each @NAME@ is replaced by variables[NAME] before compiling, and an unknown one is an error, so a
// dialog never stops halfway through a configuration mode.
func ParseDialog(text string, variables map[string]string) ([]Step, error) {
	var steps []Step

	for number, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, ";;") {
			continue
		}

		expanded, err := substitute(line, variables)
		if err != nil {
			return nil, fmt.Errorf("dialog line %d: %w", number+1, err)
		}

		fields := strings.Split(expanded, "\t")
		if len(fields) != 3 { //nolint:mnd // Expression, text and seconds.
			return nil, fmt.Errorf("dialog line %d: %w: want three tab-separated fields", number+1, ErrSyntax)
		}

		// Prompts are matched across lines, as Python re.DOTALL does.
		pattern, err := regexp.Compile("(?s)" + fields[0])
		if err != nil {
			return nil, fmt.Errorf("dialog line %d: %w", number+1, err)
		}

		seconds, err := strconv.ParseFloat(fields[2], 64)
		if err != nil || seconds <= 0 {
			return nil, fmt.Errorf("dialog line %d: %w: bad seconds %q", number+1, ErrSyntax, fields[2])
		}

		steps = append(steps, Step{
			Pattern: pattern, Send: fields[1], Timeout: time.Duration(seconds * float64(time.Second)),
			NoSend: fields[1] == "-",
		})
	}

	return steps, nil
}

// ErrSyntax reports a malformed dialog.
var ErrSyntax = errors.New("dialog syntax error")

var variable = regexp.MustCompile(`@([A-Z_][A-Z0-9_]*)@`)

func substitute(line string, variables map[string]string) (string, error) {
	var missing string

	line = variable.ReplaceAllStringFunc(line, func(match string) string {
		name := match[1 : len(match)-1]

		value, found := variables[name]
		if !found {
			missing = name

			return match
		}

		return value
	})

	if missing != "" {
		return "", fmt.Errorf("%w: @%s@ has no value", ErrSyntax, missing)
	}

	return line, nil
}

// RunDialog connects to host and plays steps, copying what the console prints to out.
func RunDialog(ctx context.Context, host, eol string, steps []Step, out io.Writer) error {
	console, err := Dial(ctx, host, eol)
	if err != nil {
		return err
	}

	err = play(ctx, console, steps, out)
	if err == nil {
		err = sleep.For(ctx, time.Second)
	}

	writeErr := emit(out, console.Drain())
	if err == nil {
		err = writeErr
	}

	closeErr := console.Close()
	if err == nil {
		err = closeErr
	}

	return err
}

func play(ctx context.Context, console *Conn, steps []Step, out io.Writer) error {
	for _, step := range steps {
		text, err := console.Expect(ctx, step.Pattern, step.Timeout)
		writeErr := emit(out, text)

		if err != nil {
			return err
		}

		if writeErr != nil {
			return writeErr
		}

		if step.NoSend {
			continue
		}

		err = sleep.For(ctx, sendPause)
		if err != nil {
			return err
		}

		err = console.Send(step.Send)
		if err != nil {
			return err
		}
	}

	return nil
}

func emit(out io.Writer, text string) error {
	_, err := io.WriteString(out, strings.ReplaceAll(text, "\r", ""))
	if err != nil {
		return fmt.Errorf("write output: %w", err)
	}

	return nil
}
