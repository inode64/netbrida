package action

import (
	"context"
	"fmt"
	"io"
	"slices"
	"sync"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/secret"
)

// ParamDevices is the parameter that names the devices a function takes: the catalog turns each name the
// caller gives, such as one of DNS, into the one of the configuration.
const ParamDevices = "devices"

// Resolver finds the family of a device whose configuration does not name one, such as a switch whose
// web login page tells its family.
type Resolver func(ctx context.Context, cfg *config.Config, name string, device *config.Device) (string, error)

// Catalog holds every function and runs them.
type Catalog struct {
	resolvers map[config.Kind]Resolver
	// families lists the families each kind accepts in a configuration.
	families map[config.Kind][]string
	locks    map[string]*sync.Mutex
	// sessions keeps logged-in sessions between runs; nil when every run logs out.
	sessions *sessions
	specs    []*Spec
	mu       sync.Mutex
}

// Kind registers the families of one device type and how to resolve a device without one.
type Kind struct {
	Resolve  Resolver
	Kind     config.Kind
	Families []string
}

// NewCatalog checks that functions sharing a kind and a name agree on their level and parameters, which
// the MCP server publishes once for all of their families.
func NewCatalog(kinds []Kind, specs []*Spec) (*Catalog, error) {
	catalog := &Catalog{
		resolvers: make(map[config.Kind]Resolver), families: make(map[config.Kind][]string),
		locks: map[string]*sync.Mutex{}, specs: specs, sessions: nil, mu: sync.Mutex{},
	}

	for _, kind := range kinds {
		catalog.resolvers[kind.Kind] = kind.Resolve
		catalog.families[kind.Kind] = kind.Families
	}

	first := map[string]*Spec{}

	for _, spec := range specs {
		key := spec.Tool()

		previous, seen := first[key]
		if !seen {
			first[key] = spec

			continue
		}

		if previous.Level != spec.Level || previous.Top() != spec.Top() || !slices.Equal(previous.Params, spec.Params) {
			return nil, fmt.Errorf("%w: the %s functions disagree on level or parameters", ErrUnsupported, key)
		}
	}

	return catalog, nil
}

// Specs returns every function, one per family group, in registration order.
func (c *Catalog) Specs() []*Spec { return c.specs }

// Functions returns one function per name for kind, the first registered, in registration order.
func (c *Catalog) Functions(kind config.Kind) []*Spec {
	var functions []*Spec

	for _, spec := range c.specs {
		if spec.Kind == kind && !slices.ContainsFunc(functions, func(s *Spec) bool { return s.Name == spec.Name }) {
			functions = append(functions, spec)
		}
	}

	return functions
}

// Function returns the first registration for a kind and name, or nil if there is none.
// Its parameters are shared by all families. Run selects the implementation for the device.
func (c *Catalog) Function(kind config.Kind, name string) *Spec {
	for _, spec := range c.specs {
		if spec.Kind == kind && spec.Name == name {
			return spec
		}
	}

	return nil
}

// Implementers lists the families that implement the named function of kind.
func (c *Catalog) Implementers(kind config.Kind, name string) []string {
	var families []string

	for _, spec := range c.specs {
		if spec.Kind != kind || spec.Name != name {
			continue
		}

		if len(spec.Families) == 0 {
			return c.families[kind]
		}

		families = append(families, spec.Families...)
	}

	return families
}

// CheckFamilies verifies that every configured family exists for its device type.
func (c *Catalog) CheckFamilies(cfg *config.Config) error {
	for _, name := range cfg.Names() {
		device, err := cfg.Device(name)
		if err != nil {
			return err
		}

		if device.Family != "" && !slices.Contains(c.families[device.Type], device.Family) {
			return fmt.Errorf("device %s: %w: family %q is not one of %v",
				name, config.ErrInvalid, device.Family, c.families[device.Type])
		}
	}

	return nil
}

// Invocation is one request to run a function.
type Invocation struct {
	Config *config.Config
	Out    io.Writer
	// Progress receives each line of output and each status, masked, as the run goes; nil when nobody shows
	// progress. Functions that ask many devices at once call it from several goroutines.
	Progress func(line string)
	// Access is the access of the caller on each device, which a network function that looks at many
	// devices, such as fleet, respects; nil allows every device.
	Access func(device *config.Device) config.Level
	Args   Args
	// Device is empty for network functions.
	Device   string
	Function string
	// Limit is the highest level allowed: the device access for MCP, admin for the command line.
	Limit config.Level
}

// Run resolves the device family, checks access and arguments and runs the function. Runs on the same
// device wait for each other: several devices allow a single management session.
func (c *Catalog) Run(ctx context.Context, inv *Invocation) error {
	ctx = hostlookup.WithConfig(ctx, inv.Config)
	copyInvocation := *inv

	inv = &copyInvocation
	if inv.Device != "" {
		name, device, err := hostlookup.Device(ctx, inv.Config, inv.Device)
		if err != nil {
			return err
		}

		inv.Device = name
		if inv.Access != nil {
			inv.Limit = min(inv.Limit, inv.Access(device))
		}
	}

	masker := secret.NewMasker(inv.Out)

	err := c.run(ctx, inv, masker)

	flushErr := masker.Flush()
	if err == nil {
		err = flushErr
	}

	return masker.Error(err)
}

func (c *Catalog) run(ctx context.Context, inv *Invocation, masker *secret.Masker) error {
	kind, device, err := resolveTarget(inv)
	if err != nil {
		return err
	}

	request := NewRequest(inv.Config, inv.Device, device, inv.Args, masker)
	request.progress, request.access, request.sessions = inv.Progress, inv.Access, c.sessions
	request.resolve = c.resolve
	request.call = func(ctx context.Context, name, function string, args Args, out io.Writer) error {
		return c.Run(ctx, &Invocation{
			Config: inv.Config, Out: out, Progress: nil, Access: inv.Access, Args: args, Device: name,
			Function: function, Limit: inv.Limit,
		})
	}

	if device != nil {
		lock := c.lock(inv.Device)
		lock.Lock()

		defer lock.Unlock()

		request.Family, err = c.family(ctx, inv, device)
		if err != nil {
			return err
		}
	}

	spec, err := c.find(kind, inv.Function, request.Family)
	if err != nil {
		return err
	}

	hideSecrets(masker, spec, inv.Args)

	if needs := spec.Needs(inv.Args); needs > inv.Limit {
		what := spec.Name
		if needs != spec.Level {
			what += " with these arguments"
		}

		return fmt.Errorf("%w: %s needs %s access and %s allows %s",
			ErrDenied, what, needs, target(inv.Device), inv.Limit)
	}

	err = request.check(ctx, spec)
	if err != nil {
		return err
	}

	request.needs = spec.Needs(inv.Args)
	if request.needs >= config.LevelAdmin {
		// A reboot, a restore or a password change ends the sessions of the device, and a device with a
		// single session slot needs it free.
		request.Release(ctx)
	}

	err = spec.Run(ctx, request)
	if err != nil {
		return err
	}

	return request.Err()
}

// hideSecrets registers in masker the secrets that args give to spec, as the configured ones are.
func hideSecrets(masker *secret.Masker, spec *Spec, args Args) {
	for _, param := range spec.Params {
		if param.Type == Secret {
			masker.Add(args.String(param.Name), "<SECRET>")
		}
	}
}

func resolveTarget(inv *Invocation) (config.Kind, *config.Device, error) {
	if inv.Device == "" {
		return config.KindNetwork, nil, nil
	}

	device, err := inv.Config.Device(inv.Device)
	if err != nil {
		return "", nil, err
	}

	if device.Disabled {
		return "", nil, fmt.Errorf("%w: device %s is disabled", ErrDenied, inv.Device)
	}

	return device.Type, device, nil
}

func (c *Catalog) family(ctx context.Context, inv *Invocation, device *config.Device) (string, error) {
	if device.Family != "" {
		return device.Family, nil
	}

	return c.resolve(ctx, inv.Config, inv.Device, device)
}

// resolve finds the family of a device whose configuration names none. A process that keeps sessions
// resolves each device once: it may hold a session the answer would depend on.
func (c *Catalog) resolve(ctx context.Context, cfg *config.Config, name string, device *config.Device) (
	string, error,
) {
	if c.sessions != nil {
		if family, found := c.sessions.family(name, device); found {
			return family, nil
		}
	}

	resolve := c.resolvers[device.Type]
	if resolve == nil {
		return "", fmt.Errorf("%w: device %s needs a family", config.ErrInvalid, name)
	}

	family, err := resolve(ctx, cfg, name, device)
	if err != nil {
		return "", fmt.Errorf("family of %s: %w", name, err)
	}

	if c.sessions != nil && slices.Contains(c.families[device.Type], family) {
		c.sessions.remember(name, device, family)
	}

	return family, nil
}

func (c *Catalog) find(kind config.Kind, name, family string) (*Spec, error) {
	known := false

	for _, spec := range c.specs {
		if spec.Kind != kind || spec.Name != name {
			continue
		}

		known = true

		if spec.Supports(family) {
			return spec, nil
		}
	}

	if !known {
		return nil, fmt.Errorf("%w: %s has no function %q", ErrUnsupported, kind, name)
	}

	return nil, fmt.Errorf("%w: %s %s is implemented for %v, not for %s",
		ErrUnsupported, kind, name, c.Implementers(kind, name), family)
}

func (c *Catalog) lock(device string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()

	lock, found := c.locks[device]
	if !found {
		lock = new(sync.Mutex)
		c.locks[device] = lock
	}

	return lock
}

func target(device string) string {
	if device == "" {
		return "the network"
	}

	return device
}

func (r *Request) resolveSelections(ctx context.Context) error {
	if !r.Args.Has(ParamDevices) {
		return nil
	}

	names := slices.Clone(r.Args.Lines(ParamDevices))
	for index, name := range names {
		canonical, device, err := hostlookup.Device(ctx, r.Config, name)
		if err != nil && r.access != nil {
			// The reason would tell a client the devices it may not see from those that do not exist.
			return fmt.Errorf("%w: no device called %q is available", ErrArguments, name)
		}

		if err != nil {
			return fmt.Errorf("%w: no device called %q is available: %w", ErrArguments, name, err)
		}

		// The function refuses a device out of reach of the caller by its name: the one the caller gave.
		if r.Reads(device) {
			names[index] = canonical
		}
	}

	r.Args = r.Args.Clone()
	r.Args.Set(ParamDevices, names)

	return nil
}

func (r *Request) check(ctx context.Context, spec *Spec) error {
	err := spec.Check(r.Args)
	if err != nil {
		return err
	}

	if r.Device == nil {
		return r.resolveSelections(ctx)
	}

	return nil
}
