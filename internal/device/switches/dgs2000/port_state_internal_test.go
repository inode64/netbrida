package dgs2000

import (
	"errors"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

func TestPortAdminKeepsComboMediaSeparateAndRejectsUnknown(t *testing.T) {
	t.Parallel()

	answer := `{"result":[{"portCtrlIndex":"25","portCtrlMediumType":"1","portCtrlAdminState":"1","portCtrlSpeed":"5"},
 {"portCtrlIndex":"25","portCtrlMediumType":"2","portCtrlAdminState":"2","portCtrlSpeed":"5"},
 {"portCtrlIndex":"26","portCtrlMediumType":"2","portCtrlAdminState":"1","portCtrlSpeed":"7"}]}`
	for name, want := range map[string]bool{"25(C)": true, "25(F)": false} {
		got, err := portAdmin(answer, name)
		if err != nil || got != want {
			t.Fatalf("%s: %v, %v", name, got, err)
		}
	}

	for name, want := range map[string]error{"25": action.ErrArguments, "26(F)": switches.ErrUnexpected} {
		_, err := portAdmin(answer, name)
		if !errors.Is(err, want) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
