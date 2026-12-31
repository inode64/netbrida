package action_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

var errProbe = errors.New("probe failed")

const (
	checkName = "check"
	ledName   = "led"
	device    = "sw1"
	famA      = "fam-a"
	saveName  = "save"
	sweepName = "sweep"
)

func resolveToB(context.Context, *config.Config, string, *config.Device) (string, error) {
	return "fam-b", nil
}

func testCatalog(t *testing.T, extra ...*action.Spec) *action.Catalog {
	t.Helper()

	specs := append([]*action.Spec{
		{
			Kind: config.KindSwitch, Name: checkName, Summary: "Check.", Families: nil, Params: nil,
			Change: nil, Level: config.LevelRead,
			Run: func(_ context.Context, req *action.Request) error {
				password, err := req.Password()
				if err != nil {
					return err
				}

				req.Printf("%s (%s) answers to %s", req.Name, req.Family, password)

				return fmt.Errorf("%w with %s", errProbe, password)
			},
		},
		{
			Kind: config.KindSwitch, Name: saveName, Summary: "Save.", Families: []string{famA}, Params: nil,
			Change: nil, Level: config.LevelWrite, Run: func(context.Context, *action.Request) error { return nil },
		},
		{
			Kind:     config.KindNetwork,
			Name:     sweepName,
			Summary:  "Sweep.",
			Families: nil,
			Change:   nil,
			Level:    config.LevelRead,
			Params:   []action.Param{{Name: "cidr", Description: "Range.", Type: action.String, Required: true}},
			Run: func(_ context.Context, req *action.Request) error {
				req.Printf("sweeping %s", req.Args.String("cidr"))

				return nil
			},
		},
	}, extra...)

	catalog, err := action.NewCatalog([]action.Kind{
		{Resolve: resolveToB, Kind: config.KindSwitch, Families: []string{famA, "fam-b"}},
	}, specs)
	if err != nil {
		t.Fatal(err)
	}

	return catalog
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Secret123\n" +
		"devices:\n  sw1:\n    address: 192.0.2.1\n    type: switch\n"))
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

func TestRunResolvesFamilyChecksLevelAndMasks(t *testing.T) {
	t.Parallel()

	catalog, cfg := testCatalog(t), testConfig(t)

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: action.NewArgs(), Device: device,
		Function: checkName, Limit: config.LevelRead,
	})
	if !errors.Is(err, errProbe) || strings.Contains(err.Error(), "Secret123") {
		t.Fatalf("check error = %v; want errProbe with the password hidden", err)
	}

	if out.String() != "sw1 (fam-b) answers to <PASSWORD>\n" {
		t.Fatalf("check output = %q", out.String())
	}

	for _, test := range []struct {
		want     error
		function string
		limit    config.Level
	}{
		{want: action.ErrDenied, function: checkName, limit: config.LevelNone},
		{want: action.ErrUnsupported, function: saveName, limit: config.LevelAdmin},
		{want: action.ErrUnsupported, function: "missing", limit: config.LevelAdmin},
	} {
		err = catalog.Run(t.Context(), &action.Invocation{
			Progress: nil, Access: nil, Config: cfg, Out: &out, Args: action.NewArgs(), Device: device,
			Function: test.function, Limit: test.limit,
		})
		if !errors.Is(err, test.want) {
			t.Errorf("%s with %s error = %v; want %v", test.function, test.limit, err, test.want)
		}
	}
}

func TestRunHidesSecretArguments(t *testing.T) {
	t.Parallel()

	const key = "given-key-value"

	catalog := testCatalog(t, &action.Spec{
		Kind: config.KindSwitch, Name: "enroll", Summary: "Enroll.", Families: nil, Change: nil,
		Level:  config.LevelWrite,
		Params: []action.Param{{Name: "key", Description: "Key.", Type: action.Secret, Required: true}},
		Run: func(_ context.Context, req *action.Request) error {
			req.Printf("enrolled with %s", req.Args.String("key"))

			return fmt.Errorf("%w with %s", errProbe, req.Args.String("key"))
		},
	})

	args := action.NewArgs()
	args.Set("key", key)

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: testConfig(t), Out: &out, Args: args, Device: device,
		Function: "enroll", Limit: config.LevelWrite,
	})
	if !errors.Is(err, errProbe) || strings.Contains(err.Error(), key) {
		t.Fatalf("enroll error = %v; want errProbe with the key hidden", err)
	}

	if out.String() != "enrolled with <SECRET>\n" {
		t.Fatalf("enroll output = %q", out.String())
	}
}

func TestRunChecksNetworkArguments(t *testing.T) {
	t.Parallel()

	catalog, cfg := testCatalog(t), testConfig(t)

	var out bytes.Buffer

	args := action.NewArgs()

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "", Function: sweepName,
		Limit: config.LevelRead,
	})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("sweep without cidr error = %v; want ErrArguments", err)
	}

	args.Set("cidr", "192.0.2.0/24")

	err = catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "", Function: sweepName,
		Limit: config.LevelRead,
	})
	if err != nil || out.String() != "sweeping 192.0.2.0/24\n" {
		t.Fatalf("sweep = %q, %v", out.String(), err)
	}

	args.Set("extra", true)

	err = catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "", Function: sweepName,
		Limit: config.LevelRead,
	})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("sweep with an unknown argument error = %v; want ErrArguments", err)
	}
}

func TestNewCatalogRejectsDisagreeingFunctions(t *testing.T) {
	t.Parallel()

	_, err := action.NewCatalog(nil, []*action.Spec{
		{
			Run: nil, Kind: config.KindSwitch, Name: saveName, Summary: "", Families: []string{"a"}, Params: nil,
			Change: nil, Level: config.LevelWrite,
		},
		{
			Run: nil, Kind: config.KindSwitch, Name: saveName, Summary: "", Families: []string{"b"}, Params: nil,
			Change: nil, Level: config.LevelAdmin,
		},
	})
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("NewCatalog error = %v; want ErrUnsupported", err)
	}
}

func TestDecodeJSONAcceptsListsAsText(t *testing.T) {
	t.Parallel()

	params := []action.Param{
		{Name: "lines", Description: "", Type: action.Lines, Required: true},
		{Name: "count", Description: "", Type: action.Integer, Required: false},
		{Name: "flag", Description: "", Type: action.Boolean, Required: false},
	}

	args, err := action.DecodeJSON(params, []byte(`{"lines":"a\nb\n","count":3,"flag":true,"device":"x"}`))
	if err != nil || strings.Join(args.Lines("lines"), ",") != "a,b" || args.Int("count") != 3 || !args.Bool("flag") {
		t.Fatalf("DecodeJSON = %v, %v", args, err)
	}

	_, err = action.DecodeJSON(params, []byte(`{"count":2.5}`))
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("fractional count error = %v; want ErrArguments", err)
	}
}

func TestRunAsksMoreAccessOnlyForAChange(t *testing.T) {
	t.Parallel()

	led := &action.Spec{
		Kind: config.KindSwitch, Name: ledName, Summary: "LED.", Families: nil, Level: config.LevelRead,
		Params: []action.Param{{Name: "state", Description: "State.", Type: action.String, Required: false}},
		Change: &action.Change{
			Asked: func(args action.Args) bool { return args.String("state") != "" },
			Level: config.LevelWrite,
		},
		Run: func(_ context.Context, req *action.Request) error {
			req.Printf("led %q", req.Args.String("state"))

			return nil
		},
	}
	catalog, cfg := testCatalog(t, led), testConfig(t)

	if led.Top() != config.LevelWrite || led.Needs(action.NewArgs()) != config.LevelRead {
		t.Fatalf("led Top = %s, Needs without arguments = %s", led.Top(), led.Needs(action.NewArgs()))
	}

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: action.NewArgs(), Device: device,
		Function: ledName, Limit: config.LevelRead,
	})
	if err != nil || out.String() != "led \"\"\n" {
		t.Fatalf("led show = %q, %v", out.String(), err)
	}

	args := action.NewArgs()
	args.Set("state", "on")

	err = catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: device, Function: ledName,
		Limit: config.LevelRead,
	})
	if !errors.Is(err, action.ErrDenied) || !strings.Contains(err.Error(), "with these arguments needs write") {
		t.Fatalf("led on with read access error = %v; want ErrDenied naming write", err)
	}

	out.Reset()

	err = catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: device, Function: ledName,
		Limit: config.LevelWrite,
	})
	if err != nil || out.String() != "led \"on\"\n" {
		t.Fatalf("led on with write access = %q, %v", out.String(), err)
	}
}

func TestNetworkFunctionsCallDevicesWithTheCallerAccess(t *testing.T) {
	t.Parallel()

	catalog, cfg := testCatalog(t, &action.Spec{
		Kind: config.KindNetwork, Name: "all", Summary: "All.", Families: nil, Params: nil, Change: nil,
		Level: config.LevelRead,
		Run: func(ctx context.Context, req *action.Request) error {
			var out bytes.Buffer

			err := req.Call(ctx, device, checkName, action.NewArgs(), &out)
			req.Printf("%s|%v", strings.TrimSpace(out.String()), err)

			return nil
		},
	}), testConfig(t)

	for _, test := range []struct {
		want  string
		level config.Level
	}{
		{want: "sw1 (fam-b) answers to <PASSWORD>|probe failed with <PASSWORD>\n", level: config.LevelRead},
		{want: "|access denied: check needs read access and sw1 allows none\n", level: config.LevelNone},
	} {
		level, want := test.level, test.want

		var out bytes.Buffer

		err := catalog.Run(t.Context(), &action.Invocation{
			Config: cfg, Out: &out, Progress: nil, Args: action.NewArgs(), Device: "", Function: "all",
			Limit:  config.LevelAdmin,
			Access: func(*config.Device) config.Level { return level },
		})
		if err != nil || out.String() != want {
			t.Errorf("with %s access on %s: %q, %v; want %q", level, device, out.String(), err, want)
		}
	}
}

// chosen is a network function that prints the devices it was given.
const chosen = "chosen"

func chosenSpec() *action.Spec {
	return &action.Spec{
		Kind:     config.KindNetwork,
		Name:     chosen,
		Summary:  "Chosen.",
		Families: nil,
		Change:   nil,
		Params: []action.Param{
			{Name: action.ParamDevices, Description: "Devices.", Type: action.Lines, Required: true},
		},
		Level: config.LevelRead,
		Run: func(_ context.Context, req *action.Request) error {
			req.Printf("%s", strings.Join(req.Args.Lines(action.ParamDevices), " "))

			return nil
		},
	}
}

// A name the caller gives for a device out of its reach, such as its address, is not answered with the name the
// configuration has for it.
func TestSelectionsKeepTheNamesOfDevicesOutOfReach(t *testing.T) {
	t.Parallel()

	catalog, cfg := testCatalog(t, chosenSpec()), testConfig(t)

	entry, found := cfg.Devices[device]
	if !found || entry == nil {
		t.Fatalf("no device %s", device)
	}

	address := entry.Address

	for _, test := range []struct {
		want  string
		level config.Level
	}{
		{want: device, level: config.LevelRead},
		{want: address, level: config.LevelNone},
	} {
		args := action.NewArgs()
		args.Set(action.ParamDevices, []string{address})

		var out bytes.Buffer

		err := catalog.Run(t.Context(), &action.Invocation{
			Config: cfg, Out: &out, Progress: nil, Args: args, Device: "", Function: chosen, Limit: config.LevelAdmin,
			Access: func(*config.Device) config.Level { return test.level },
		})
		if err != nil || out.String() != test.want+"\n" {
			t.Errorf("with %s access, %s is %q, %v; want %q", test.level, address, out.String(), err, test.want)
		}
	}
}

// The function answers the same of a device out of reach, so the reason of the lookup would tell them apart.
func TestSelectionsTellAClientNoReasonForAMissingDevice(t *testing.T) {
	t.Parallel()

	catalog := testCatalog(t, chosenSpec())
	missing := &action.Invocation{
		Config: testConfig(t), Out: io.Discard, Progress: nil, Args: action.NewArgs(), Device: "", Function: chosen,
		Limit: config.LevelAdmin, Access: func(*config.Device) config.Level { return config.LevelNone },
	}
	missing.Args.Set(action.ParamDevices, []string{"192.0.2.99"})

	err := catalog.Run(t.Context(), missing)
	if err == nil || !strings.HasSuffix(err.Error(), `no device called "192.0.2.99" is available`) {
		t.Errorf("a client asking for a device that does not exist = %v; want no reason", err)
	}

	missing.Access = nil

	err = catalog.Run(t.Context(), missing)
	if err == nil || !strings.Contains(err.Error(), "no configured device matches") {
		t.Errorf("the command line asking for a device that does not exist = %v; want the reason", err)
	}
}

func TestDecodeJSONRequiresExactWholeNumbers(t *testing.T) {
	t.Parallel()

	const name = "limit"

	params := []action.Param{{Name: name, Description: "", Type: action.Integer, Required: false}}
	for _, value := range []string{
		"1.0000000000000001", "0.99999999999999999", "1e-500", "-1e-999999999",
		"2147483647.0000001", "2147483648", "-2147483648", "2.5", "1e999999999", `"2"`,
	} {
		args, err := action.DecodeJSON(params, []byte(`{"limit":`+value+`}`))
		if !errors.Is(err, action.ErrArguments) || args.Has(name) {
			t.Errorf("limit %s = %v, %v; want ErrArguments", value, args, err)
		}
	}

	for value, want := range map[string]int{
		"3.0": 3, "3.10e1": 31, "1e2": 100, "-20E-1": -2, "0.00100e4": 10, "-0e-500": 0,
		"2147483647": 2147483647, "-2147483647": -2147483647,
	} {
		args, err := action.DecodeJSON(params, []byte(`{"limit":`+value+`}`))
		if err != nil || !args.Has(name) || args.Int(name) != want {
			t.Errorf("limit %s = %v, %v; want %d", value, args, err, want)
		}
	}
}

func TestDecodeJSONDistinguishesNullFromAnEmptyLine(t *testing.T) {
	t.Parallel()

	const name = "commands"

	params := []action.Param{{Name: name, Description: "", Type: action.Lines, Required: true}}

	args, err := action.DecodeJSON(params, []byte(`{"commands":["first",null,"last"]}`))
	if !errors.Is(err, action.ErrArguments) || args.Has(name) {
		t.Errorf("null command = %v, %v; want ErrArguments", args, err)
	}

	args, err = action.DecodeJSON(params, []byte(`{"commands":["first","","last"]}`))
	if err != nil || strings.Join(args.Lines(name), ",") != "first,,last" {
		t.Errorf("empty line = %v, %v; want the three lines", args, err)
	}
}
