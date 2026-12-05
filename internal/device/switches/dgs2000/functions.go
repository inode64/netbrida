package dgs2000

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	// showTime shows the clock on the classic D-Link console, with Boot Time and Current Time lines.
	showTime     = "show time"
	loginWait    = 3 * time.Second
	consolePause = 4 * time.Second
	// sessionMargin covers the login and the close of a console session.
	sessionMargin = 30 * time.Second
	answerLength  = 500
	// summerOffset is the summer time shift in minutes.
	summerOffset = 60
)

var (
	terminalControl = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	consoleWord     = regexp.MustCompile(`^[\x21-\x7e]+$`)
	shownLines      = regexp.MustCompile(`(?:^Command:)|Success|Fail|rror`)
	failedLines     = regexp.MustCompile(`Fail|rror`)
)

// Specs returns the DGS-2000 functions.
func Specs() []*action.Spec {
	return []*action.Spec{
		switches.TimeSpec(switches.DGS2000, setTime),
		switches.ClockSpec(switches.DGS2000, func(ctx context.Context, req *action.Request) error {
			return switches.ConsoleClock(ctx, req, showTime, func(ctx context.Context) (string, error) {
				return console(ctx, req, []string{showTime, "logout"})
			})
		}),
		switches.InterfacesSpec(switches.DGS2000, interfaces),
		switches.UptimeSpec(switches.DGS2000, uptime),
		switches.SNMPSpec(switches.DGS2000, snmp),
		switches.PortsSpec(switches.DGS2000, ports),
		switches.BackupSpec(switches.DGS2000, backup),
		switches.RestoreSpec(switches.DGS2000, restore),
		switches.RebootSpec(switches.DGS2000, reboot),
		{
			Run: rpcGet, Kind: config.KindSwitch, Name: "rpc-get", Families: []string{switches.DGS2000},
			Change: nil, Level: config.LevelRead,
			Summary: "Read templates of the web with the CommonGet RPC, as its pages do (for example " +
				"sysSNTPSettingGroup), showing each answer with the session token hidden.",
			Params: []action.Param{{
				Name: "templates", Description: "Templates to read, one per line.", Type: action.Lines,
				Required: true,
			}},
		},
	}
}

// errConsole reports console commands the switch did not accept.
var errConsole = errors.New("the console reported a failure")

// setTime takes the time by SNTP from this host every 720 s with zone UTC+01:00, and sets the name when given,
// through the telnet console; summer time goes through the web RPC because the console accepts
// "s_week last" but stores it as "first". Then it saves, as the original script did even after a console
// failure, and reports that failure at the end.
func setTime(ctx context.Context, req *action.Request) error {
	name := req.Args.String("name")
	if name != "" && !consoleWord.MatchString(name) {
		return fmt.Errorf("%w: the name goes into a console command: printable characters without spaces",
			action.ErrArguments)
	}

	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	output, consoleErr := console(ctx, req, Commands(server, name))

	for line := range strings.Lines(output) {
		if shownLines.MatchString(line) {
			req.Printf("%s", strings.TrimRight(line, "\n"))
		}
	}

	if consoleErr == nil && failedLines.MatchString(output) {
		consoleErr = errConsole
	}

	err = with(ctx, req, func(session *Session) error {
		return session.summerTime(ctx, req)
	})
	if err != nil {
		return err
	}

	if consoleErr != nil {
		return fmt.Errorf("%w: %w", switches.ErrUnexpected, consoleErr)
	}

	return nil
}

func (s *Session) summerTime(ctx context.Context, req *action.Request) error {
	// Summer time from the last Sunday of March at 02:00 to the last Sunday of October at 03:00.
	answer, err := s.Post(ctx, []any{map[string]any{
		"sntpDSTState": 1, "sntpDSTOffset": summerOffset, "sntpGMTMinutes": "+60", "orisntpDSTState": "1",
		"sntpDSTStartTime": "Last-Sun-Mar,02:00", "sntpDSTEndTime": "Last-Sun-Oct,03:00", funcName: "Sntp_cfg",
	}})
	if err != nil {
		return err
	}

	req.Printf("%s: summer time: %s", req.Name, cut(answer, answerLength))

	now, err := s.Read(ctx, "sysSNTPSettingGroup")
	if err != nil {
		return err
	}

	req.Printf("%s: now: %s", req.Name, cut(now, answerLength))

	err = s.Save(ctx)
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}

	req.Printf("%s: configuration saved", req.Name)

	return nil
}

// Commands are the console commands for SNTP, zone and name. A "?" after a free-text parameter is taken as
// its value, so nothing here asks the console for help.
func Commands(server, name string) []string {
	commands := []string{
		"config sntp primary " + server + " poll-interval 720",
		"enable sntp",
		"config time_zone operator + hour 1 min 0",
	}

	if name != "" {
		commands = append(commands, "config snmp system_name "+name)
	}

	return append(commands, "logout")
}

// console sends commands with a pause after each and returns the transcript without terminal control codes.
func console(ctx context.Context, req *action.Request, commands []string) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	transcript, err := telnet.Session(ctx, req.Address(), &telnet.SessionOptions{
		User: req.User(), Password: password, EOL: switches.EOL(req), Commands: commands,
		LoginWait: loginWait, Pause: consolePause,
		Timeout: sessionMargin + time.Duration(len(commands))*consolePause,
	})

	return terminalControl.ReplaceAllString(transcript, ""), err
}

// rpcGet reads each template with CommonGet.
func rpcGet(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		for _, template := range req.Args.Lines("templates") {
			answer, err := session.Read(ctx, template)
			if err != nil {
				return err
			}

			req.Printf("== %s: %s", template, cut(answer, answerLength))
		}

		return nil
	})
}
