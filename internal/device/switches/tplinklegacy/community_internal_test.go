package tplinklegacy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
)

const testCommunity = "fixture-ro"

// runCommunity runs the community function with community in the configuration and returns its output.
func runCommunity(t *testing.T, address, community string) (string, error) {
	t.Helper()

	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())
	req.Config.Global.SNMP.Community = community

	err := switchtest.Run(t, Specs(), req, "community")

	return out.String(), err
}

func TestCommunityIsAddedReadOnlyKeepingTheOthersAndSaved(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)

	out, err := runCommunity(t, address, testCommunity)
	if err != nil {
		t.Fatalf("community error = %v; output %s", err, out)
	}

	want := "_tid_=" + testTID + "&txt_comname=" + testCommunity + "&comRight=1&comView=0&button=Add"
	if got := fake.query(communityPage); !slices.Contains(got, want) {
		t.Fatalf("community queries = %q; want %q", got, want)
	}

	if len(fake.query(saveRequest)) != 1 || len(fake.communities) != 2 ||
		!strings.Contains(out, "community added, read-only") || !strings.Contains(out, "configuration saved") ||
		strings.Contains(out, testCommunity) {
		t.Fatalf("communities %q, output %q; want ours added and saved, public kept and ours hidden",
			fake.communities, out)
	}
}

func TestCommunityAlreadyThereOrWithOtherAccessIsLeftAlone(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		entry string
		fails bool
	}{
		{`"` + testCommunity + `", 1, "viewDefault"`, false},
		{`"` + testCommunity + `", 2, "viewDefault"`, true},
	} {
		fake, address := newFakeSwitch(t, flatUsers)
		fake.communities = append(fake.communities, test.entry)

		out, err := runCommunity(t, address, testCommunity)
		if (err != nil) != test.fails || len(fake.query(communityPage)) != 1 || len(fake.query(saveRequest)) != 0 {
			t.Fatalf("community %s: error %v, queries %q, output %q; want no change", test.entry, err,
				fake.query(communityPage), out)
		}
	}
}

func TestCommunityIsCheckedBeforeConnecting(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		want      error
		community string
	}{
		{action.ErrNoCommunity, ""},
		{action.ErrArguments, "seventeen-chars-x"},
		{action.ErrArguments, "with space"},
	} {
		fake, address := newFakeSwitch(t, flatUsers)

		_, err := runCommunity(t, address, test.community)
		if !errors.Is(err, test.want) || len(fake.query("/")) != 0 {
			t.Fatalf("community %q: error %v after %d logins; want %v before connecting", test.community, err,
				len(fake.query("/")), test.want)
		}
	}
}
