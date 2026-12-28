package switches

import (
	"testing"
	"time"
)

// Twenty ports take sixty commands, more than the limit of a short session.
func TestSessionLimitGrowsWithTheCommands(t *testing.T) {
	t.Parallel()

	const pause = 3 * time.Second

	if limit := sessionLimit(1, pause); limit != consoleTimeout {
		t.Errorf("limit of a command = %s; want %s", limit, consoleTimeout)
	}

	if limit := sessionLimit(65, pause); limit < 65*pause+sessionMargin {
		t.Errorf("limit of 65 commands = %s; want them all to fit", limit)
	}
}
