// Package monitor runs the LAN audits of netbrida on its own, every few minutes: it follows the problems
// they find, notifies them by Slack and mail when they start, last and end, and keeps a history that the
// command line and MCP clients read.
package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/canary"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/filelock"
	historydb "github.com/inode64/netbrida/internal/history"
	"github.com/inode64/netbrida/internal/notify"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/sleep"
)

// Parameters the monitor sets itself, which the configuration may not give an audit: it reads the JSON
// object, and keeps lists and failures to itself.
func ownParams() []string { return []string{paramJSON, paramStrict, "warnings", "stations", "ports"} }

// Parameters of the audits the monitor reads in the configuration.
const (
	paramDuration = "duration"
	paramRecent   = "recent"
	// watchShare is the part of the period arp-watch listens by default, leaving the rest to the audits.
	watchShare = 0.8
	mostWatch  = 30 * time.Minute
	// recentPeriods is how many periods recent must span at least.
	recentPeriods = 2
	// auditRecent is the recent of arp-audit and loop-audit when none is given.
	auditRecent = time.Hour
)

// Errors of the monitor.
var (
	ErrAuditsFailed = errors.New("audits failed")
	ErrNotDelivered = errors.New("not delivered")
	errPlan         = errors.New("invalid monitor configuration")
	errStateMoved   = errors.New("the state directory changed: restart the monitor to use it")
	errNoChannel    = errors.New("no notification channel is configured: set global.monitor.slack or email")
	errParameter    = errors.New("not a parameter the monitor can give")
	errRecent       = errors.New("recent must be a duration of at least twice every")
)

// sender delivers messages on one channel.
type sender interface {
	Name() string
	Send(ctx context.Context, message *notify.Message) error
}

// Options are how `netbrida monitor` runs.
type Options struct {
	// Log receives a line per run, failure and delivery that failed.
	Log *slog.Logger
	// Once runs the audits once, delivers and returns, instead of running until ctx ends.
	Once bool
}

// plan is what a configuration asks the monitor to do.
type plan struct {
	audits  []audit
	senders []sender
	rules   policy
	every   time.Duration
	kept    time.Duration
}

// audit is one audit to run, with its parameters.
type audit struct {
	args action.Args
	name string
}

// trap is the canary: the ports the monitor listens on, and who connected to them.
type trap interface {
	Take() ([]canary.Hit, int)
	Listening() []string
	Close()
}

type daemon struct {
	catalog *action.Catalog
	cfg     *config.Config
	masker  *secret.Masker
	state   *state
	log     *slog.Logger
	now     func() time.Time
	wait    func(ctx context.Context, pause time.Duration) error
	// senders builds the channels of a configuration; tests put their own.
	senders func(monitor *config.Monitor) ([]sender, error)
	// listen opens the canary; tests put their own.
	listen func(ctx context.Context, settings *config.Canary) (trap, error)
	// canary is the open canary, with the settings it was opened with; unheard, why the one of the
	// configuration does not listen.
	canary   trap
	dir      string
	host     string
	unheard  string
	watching config.Canary
	// hits and missed are the connections to the canary its state could not take yet, and told whether the state
	// tells where the canary listens.
	hits []canary.Hit
	// refused is the configuration the log already told is not in use, and why.
	refused refusal
	stamp   config.Stamp
	missed  int
	told    bool
}

// refusal is why the configuration file with stamp could not be put in use.
type refusal struct {
	reason string
	stamp  config.Stamp
}

// Run runs the monitor until ctx ends, or once with Options.Once.
func Run(ctx context.Context, cfg *config.Config, catalog *action.Catalog, options *Options) error {
	return newDaemon(cfg, catalog, options.Log).serve(ctx, options.Once)
}

func newDaemon(cfg *config.Config, catalog *action.Catalog, log *slog.Logger) *daemon {
	return &daemon{
		catalog: catalog, cfg: cfg, masker: cfg.Masker(), state: nil, log: log, now: time.Now, wait: sleep.For,
		senders: channels, listen: openCanary, canary: nil, dir: action.StateDir(cfg), host: hostname(), unheard: "",
		watching: config.Canary{Addresses: nil, Ports: nil}, stamp: config.StampOf(cfg.Path), hits: nil, missed: 0,
		told: true, refused: refusal{reason: "", stamp: config.StampOf("")},
	}
}

//nolint:ireturn // The hook of the daemon, which tests replace, returns the interface.
func openCanary(ctx context.Context, settings *config.Canary) (trap, error) {
	return canary.Open(ctx, settings.Addresses, settings.Ports)
}

// hostname names this host in the notices; one without a name still sends them.
func hostname() string {
	host, err := os.Hostname()
	if err != nil {
		return "localhost"
	}

	return host
}

// serve takes the state directory for this monitor alone and runs the audits every period.
func (d *daemon) serve(ctx context.Context, once bool) error {
	current, err := d.plan(d.cfg)
	if err != nil {
		return err
	}

	err = os.MkdirAll(d.dir, filelock.StateDirMode)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}

	release, err := filelock.TryLock(filepath.Join(d.dir, lockFile))
	if err != nil {
		return fmt.Errorf("another netbrida monitor may use %s: %w", d.dir, err)
	}

	defer release()

	d.state, err = loadState(filepath.Join(d.dir, stateFile), true)
	if err != nil {
		return err
	}

	d.log.Info("monitor started", "audits", current.names(), "every", current.every.String(), "state", d.dir)

	// A single cycle would close the canary before anyone connects.
	if once {
		return d.once(ctx, d.reload(current))
	}

	defer d.unwatch()

	for {
		started := d.now()
		current = d.reload(current)

		d.watch(ctx)

		err = d.cycle(ctx, current)
		if err != nil {
			d.log.Error("monitor state not saved", "error", err.Error())
		}

		err = d.wait(ctx, started.Add(current.every).Sub(d.now()))
		if err != nil {
			d.log.Info("monitor stopped")

			return nil
		}
	}
}

func (d *daemon) once(ctx context.Context, current *plan) error {
	err := d.cycle(ctx, current)
	if ctx.Err() != nil {
		return fmt.Errorf("monitor stopped: %w", ctx.Err())
	}

	if err != nil {
		return err
	}

	return d.outcome(current)
}

// plan reads what the configuration asks: the audits with their parameters, the channels and the policy.
func (d *daemon) plan(cfg *config.Config) (*plan, error) {
	settings := &cfg.Global.Monitor

	senders, err := d.senders(settings)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errPlan, err)
	}

	names := make([]string, 0, len(senders))
	for _, out := range senders {
		names = append(names, out.Name())
	}

	result := &plan{
		audits: nil, senders: senders, every: settings.Period(), kept: settings.Kept(),
		rules: policy{threshold: settings.Threshold(), channels: names, remind: settings.Remind},
	}

	for name := range settings.Audits {
		if !slices.Contains(audits(), name) {
			return nil, fmt.Errorf("%w: %s is not one of the audits %s", errPlan, name, auditList())
		}

		if name == auditCanaryAudit && len(settings.Canary.Ports) == 0 {
			return nil, fmt.Errorf("%w: %s needs the ports of global.monitor.canary", errPlan, name)
		}
	}

	for _, name := range audits() {
		values, listed := settings.Audits[name]
		if !runs(cfg, name, listed) {
			continue
		}

		args, err := d.args(name, values, result.every)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", errPlan, name, err)
		}

		result.audits = append(result.audits, audit{args: args, name: name})
	}

	return result, nil
}

// args turns the parameters the configuration gives an audit into the values of a run, as those of an MCP
// call: YAML keeps their types.
func (d *daemon) args(name string, values map[string]any, every time.Duration) (action.Args, error) {
	spec := d.function(name)
	if spec == nil {
		return action.Args{}, fmt.Errorf("%w: no such network function", errPlan)
	}

	given := map[string]any{}

	for key, value := range values {
		if !spec.HasParam(key) || slices.Contains(ownParams(), key) {
			return action.Args{}, fmt.Errorf("%w: %s", errParameter, key)
		}

		given[key] = value
	}

	defaults(spec, given, every)

	err := checkRecent(given, every)
	if err != nil {
		return action.Args{}, err
	}

	raw, err := json.Marshal(given)
	if err != nil {
		return action.Args{}, fmt.Errorf("parameters: %w", err)
	}

	return action.DecodeJSON(spec.Params, raw)
}

// defaults fills what the period decides: arp-watch listens for most of it, so little passes unheard, and a
// long period stretches recent so alerts do not leave the report between two runs.
func defaults(spec *action.Spec, given map[string]any, every time.Duration) {
	if _, set := given[paramDuration]; spec.Name == auditARPWatch && !set {
		given[paramDuration] = min(time.Duration(watchShare*float64(every)), mostWatch).String()
	}

	if _, set := given[paramRecent]; spec.HasParam(paramRecent) && !set && recentPeriods*every > auditRecent {
		given[paramRecent] = (recentPeriods * every).String()
	}
}

// checkRecent refuses a recent shorter than two periods: an address that changed MAC address between two
// runs would be a reassignment rather than an alert, and an alert would leave the report before a run saw it.
func checkRecent(given map[string]any, every time.Duration) error {
	value, set := given[paramRecent]
	if !set {
		return nil
	}

	text, _ := value.(string) //nolint:errcheck // Not text is refused below.

	recent, err := time.ParseDuration(text)
	if err != nil || recent < recentPeriods*every {
		return fmt.Errorf("%w: %s", errRecent, recentPeriods*every)
	}

	return nil
}

func (d *daemon) function(name string) *action.Spec {
	for _, spec := range d.catalog.Functions(config.KindNetwork) {
		if spec.Name == name {
			return spec
		}
	}

	return nil
}

// running lists the audits of the plan.
func (p *plan) running() []string {
	names := make([]string, 0, len(p.audits))
	for _, item := range p.audits {
		names = append(names, item.name)
	}

	return names
}

func (p *plan) names() string { return strings.Join(p.running(), ",") }

// channels builds the channels the configuration sets up: Slack, mail, both or none.
func channels(settings *config.Monitor) ([]sender, error) {
	senders := []sender{}

	webhook, err := settings.SlackWebhook()
	if err != nil {
		return nil, fmt.Errorf("slack: %w", err)
	}

	if webhook != "" {
		senders = append(senders, notify.NewSlack(webhook))
	}

	if settings.Email.Server != "" {
		password, err := settings.Email.Password()
		if err != nil {
			return nil, fmt.Errorf("email: %w", err)
		}

		senders = append(senders, notify.NewEmail(&settings.Email, password))
	}

	return senders, nil
}

// reload puts the configuration file in use again when it changed. A file that does not load, or that
// moves the state directory, leaves the one in use, and the log tells once: it is tried again every time, as what is
// wrong may be another file it names, such as the one of a password.
func (d *daemon) reload(current *plan) *plan {
	path := d.cfg.Path

	stamp := config.StampOf(path)
	if path == "" || stamp == d.stamp {
		return current
	}

	cfg, err := config.Load(path)
	if err == nil {
		err = d.catalog.CheckFamilies(cfg)
	}

	if err == nil && action.StateDir(cfg) != d.dir {
		err = errStateMoved
	}

	var next *plan
	if err == nil {
		next, err = d.plan(cfg)
	}

	if err != nil {
		refused := refusal{reason: d.masker.Mask(err.Error()), stamp: stamp}
		if refused != d.refused {
			d.log.Error("configuration not reloaded: the previous one stays in use", "path", path,
				"error", refused.reason)
		}

		d.refused = refused

		return current
	}

	d.stamp = stamp

	d.cfg, d.masker = cfg, cfg.Masker()
	d.log.Info("configuration reloaded", "path", path, "audits", next.names())

	return next
}

// cycle returns the final save error. A successful final save covers any failed intermediate saves.
// A run that ctx ends is neither a result nor a failure.
func (d *daemon) cycle(ctx context.Context, current *plan) error {
	for _, item := range current.audits {
		if ctx.Err() != nil {
			break
		}

		if item.name == auditCanaryAudit {
			d.collect()
		}

		started := d.now()
		found, err := d.audit(ctx, item)

		if ctx.Err() != nil {
			break
		}

		if err != nil {
			d.failed(item.name, started, err, current)
		} else {
			d.succeeded(item.name, started, &found, current)
		}

		d.save()
	}

	now := d.now()
	d.state.retire(current.running(), &current.rules, now)
	d.deliver(ctx, current)
	d.state.prune(now, current.kept)
	d.state.EverySeconds = current.every.Seconds()
	err := d.state.save(d.dir, d.now())
	d.record(ctx)

	return err
}

// record copies the events of the cycle to the history database. Those it cannot take wait for the next
// cycle, the latest mostEvents of them; monitor-events still shows them meanwhile.
func (d *daemon) record(ctx context.Context) {
	waiting := d.state.unrecorded
	if len(waiting) == 0 {
		return
	}

	// Events of a cycle that a stop cut short are still worth keeping, and writing them takes a moment.
	err := historydb.KeepEvents(context.WithoutCancel(ctx), d.cfg, waiting, d.now())
	if err != nil {
		d.log.Error("history not written", "events", len(waiting), "error", d.masker.Mask(err.Error()))

		if extra := len(waiting) - mostEvents; extra > 0 {
			d.state.unrecorded = slices.Delete(waiting, 0, extra)
		}

		return
	}

	d.state.unrecorded = nil
}

// watch opens the canary of the configuration in use, again when its settings changed or it could not listen
// before, and closes one the configuration no longer asks for. The state directory tells canary-audit where
// it listens, or why it does not.
func (d *daemon) watch(ctx context.Context) {
	settings := d.cfg.Global.Monitor.Canary
	wanted := len(settings.Ports) > 0
	same := slices.Equal(settings.Ports, d.watching.Ports) && slices.Equal(settings.Addresses, d.watching.Addresses)

	if wanted && d.canary != nil && same || !wanted && d.canary == nil && d.unheard == "" {
		if !d.told {
			d.tell()
		}

		return
	}

	d.unwatch()

	reason := ""

	if wanted {
		opened, err := d.listen(ctx, &settings)
		if err != nil {
			reason = d.masker.Mask(err.Error())
		} else {
			d.canary = opened
			d.log.Info("canary listening", "on", strings.Join(opened.Listening(), ","))
		}
	}

	// A port that stays taken is tried every cycle and logged once.
	if reason != "" && reason != d.unheard {
		d.log.Error("canary not listening", "error", reason)
	}

	d.unheard, d.watching = reason, settings
	d.tell()
}

// tell writes in the state where the canary listens, or why it does not.
func (d *daemon) tell() {
	listening := []string{}
	if d.canary != nil {
		listening = d.canary.Listening()
	}

	d.told = d.keep(d.now(), func(kept *canary.State) { kept.Listening, kept.Error = listening, d.unheard })
}

// keep updates the state of the canary, which canary-audit reads, and tells whether it did. One that cannot be
// saved is logged and tried again at the next cycle, as the state of the monitor is.
func (d *daemon) keep(now time.Time, change func(*canary.State)) bool {
	err := canary.Update(d.dir, now, change)
	if err != nil {
		d.log.Error("canary state not saved", "error", err.Error())
	}

	return err == nil
}

func (d *daemon) unwatch() {
	if d.canary != nil {
		d.canary.Close()
		d.canary = nil
	}
}

// collect records the connections the canary took since the last cycle, for canary-audit to report.
func (d *daemon) collect() {
	if d.canary == nil {
		return
	}

	hits, missed := d.canary.Take()
	now := d.now()

	for _, hit := range hits {
		d.log.Warn("canary connection", "source", hit.Source, "port", hit.Port, "count", hit.Count)
	}

	d.hits, d.missed = append(d.hits, hits...), d.missed+missed

	saved := d.keep(now, func(kept *canary.State) {
		kept.Hits = append(kept.Hits, d.hits...)

		if d.missed > 0 {
			kept.Missed, kept.MissedAt = kept.Missed+d.missed, now
		}
	})
	if saved {
		d.hits, d.missed = nil, 0

		return
	}

	// The state would keep no more than these either.
	d.hits = d.hits[max(len(d.hits)-canary.MostHits, 0):]
}

// audit runs one audit and reads its JSON object.
func (d *daemon) audit(ctx context.Context, item audit) (report, error) {
	args := item.args.Clone()
	args.Set(paramJSON, true)

	var out bytes.Buffer

	err := d.catalog.Run(ctx, &action.Invocation{
		Config: d.cfg, Out: &out, Progress: nil, Access: nil, Args: args, Device: "", Function: item.name,
		Limit: config.LevelAdmin,
	})
	found := report{Notes: nil, Findings: nil, Unanswered: nil, Unchecked: nil}

	if err != nil {
		return found, err
	}

	err = json.Unmarshal(out.Bytes(), &found)
	if err != nil {
		return found, fmt.Errorf("read the JSON of %s: %w", item.name, err)
	}

	return found, nil
}

func (d *daemon) failed(name string, started time.Time, err error, current *plan) {
	reason := d.masker.Mask(err.Error())
	d.state.failed(name, started, d.now(), reason, &current.rules)
	d.log.Error("audit failed", "audit", name, "error", reason)
}

func (d *daemon) succeeded(name string, started time.Time, found *report, current *plan) {
	last := d.state.succeeded(name, started, d.now(), found, &current.rules)
	d.log.Info("audit ran", "audit", name, "seconds", last.Seconds, "alerts", last.Alerts,
		"warnings", last.Warnings, "unanswered", len(last.Unanswered), "open", d.openOf(name))
}

func (d *daemon) openOf(name string) int {
	count := 0

	for _, open := range d.state.Open {
		if open.Audit == name {
			count++
		}
	}

	return count
}

// deliver sends each channel one message with the notices waiting for it. A channel that fails keeps them
// for the next cycle; the history tells the first failure in a row, the log every one.
func (d *daemon) deliver(ctx context.Context, current *plan) {
	for _, out := range current.senders {
		box := d.state.channel(out.Name())
		if len(box.Pending) == 0 {
			continue
		}

		err := out.Send(ctx, compose(d.host, box))
		if err != nil && ctx.Err() != nil {
			return
		}

		if err != nil && errors.Is(err, notify.ErrPartial) {
			d.log.Warn("notification refused for some recipients", "channel", out.Name(),
				"error", d.masker.Mask(err.Error()))

			err = nil
		}

		if err != nil {
			reason := d.masker.Mask(err.Error())
			box.Failures++
			box.Error = reason

			if box.Failures == 1 {
				d.state.note(&event{
					At: d.now(), Type: eventUndelivered, Audit: "", Channel: out.Name(), Problem: "", Detail: reason,
					Finding: nil, Opened: time.Time{},
				}, &current.rules, false)
			}

			d.log.Warn("notification not delivered", "channel", out.Name(), "pending", len(box.Pending),
				"error", reason)

			continue
		}

		d.log.Info("notification delivered", "channel", out.Name(), "notices", len(box.Pending))
		box.Pending, box.Dropped, box.Failures, box.Error = []event{}, 0, 0, ""
	}
}

func (d *daemon) save() {
	err := d.state.save(d.dir, d.now())
	if err != nil {
		d.log.Error("monitor state not saved", "error", err.Error())
	}
}

// outcome is the error of a single cycle: audits that failed, else open problems of a severity it
// notifies, which make the command line exit with status 3.
func (d *daemon) outcome(current *plan) error {
	failed := []string{}

	for _, item := range current.audits {
		if last := d.state.Runs[item.name]; last != nil && last.Failures > 0 {
			failed = append(failed, item.name)
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("%w: %s", ErrAuditsFailed, strings.Join(failed, ", "))
	}

	count := 0

	for _, open := range d.state.Open {
		if current.rules.notifies(open.Finding.Severity) {
			count++
		}
	}

	if count > 0 {
		return fmt.Errorf("%w: %d open problems", action.ErrFindings, count)
	}

	return nil
}

// SendTest sends a test message on every channel the configuration sets up and writes how each went.
func SendTest(ctx context.Context, cfg *config.Config, out io.Writer) error {
	senders, err := channels(&cfg.Global.Monitor)
	if err != nil {
		return err
	}

	if len(senders) == 0 {
		return errNoChannel
	}

	host := hostname()
	message := &notify.Message{
		Subject: "netbrida " + host + ": test message",
		Body:    "This message tests the notifications of netbrida monitor on " + host + ".",
	}
	hidden := cfg.Masker()
	failed := []string{}

	for _, channel := range senders {
		result := "sent"

		err := channel.Send(ctx, message)
		if err != nil {
			result = "failed: " + hidden.Mask(err.Error())

			failed = append(failed, channel.Name())
		}

		_, err = fmt.Fprintf(out, "%s: %s\n", channel.Name(), result)
		if err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}

	if len(failed) > 0 {
		return fmt.Errorf("%w: %s", ErrNotDelivered, strings.Join(failed, ", "))
	}

	return nil
}
