// Package phone describes the phone device type: IP phones and analog telephone adapters, read through SIP. An
// OPTIONS request needs no account and no login, and phones name their maker, model and firmware in the answer,
// so those functions work whoever made the phone. The ones of its web, in web.go, are only for Yealink and
// Grandstream.
package phone

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/sipclient"
)

// Phone families: the makers netbrida recognizes in an answer, and sip for any other.
const (
	Yealink     = "yealink"
	Grandstream = "grandstream"
	Panasonic   = "panasonic"
	// SIP is the family of a phone of another maker.
	SIP = "sip"
)

// paramPort is the SIP port sip-options asks.
const paramPort = "port"

// macLength is the length of a MAC address written without separators.
const macLength = 12

// tookPrecision rounds how long an answer took: a phone on the LAN answers in a few milliseconds.
const tookPrecision = 100 * time.Microsecond

// errAnonymous reports a phone that answers without naming its model, as one told to hide its User-Agent.
var errAnonymous = errors.New("the SIP answer names no model")

func families() []string { return []string{Yealink, Grandstream, Panasonic, SIP} }

// ask sends OPTIONS to user at host on port and returns the final answer; tests replace it.
type ask func(ctx context.Context, host, port, user string) (*sipclient.Answer, error)

type phones struct {
	options ask
	open    open
	bounce  bounce
}

func onNetwork() *phones { return &phones{options: sipclient.Options, open: openWeb, bounce: waitBack} }

// Kind describes the phone type for the catalog: a phone without family takes it from the maker its answer to
// OPTIONS names.
func Kind() action.Kind {
	return action.Kind{Resolve: onNetwork().resolve, Kind: config.KindPhone, Families: families()}
}

// Specs lists the phone functions.
func Specs() []*action.Spec { return onNetwork().specs() }

func (p *phones) specs() []*action.Spec {
	return append([]*action.Spec{
		uniform.UptimeSpec(config.KindPhone, families(), " Phones: the model and firmware they name in their "+
			"answer to a SIP OPTIONS on port "+sipclient.Port+" or their sip.port, without logging in; SIP tells no "+
			"uptime.", p.uptime),
		{
			Run: p.sipOptions, Kind: config.KindPhone, Name: "sip-options", Families: families(), Change: nil,
			Level: config.LevelRead,
			Params: []action.Param{{
				Name: paramPort, Type: action.Integer, Required: false,
				Description: "SIP port (default the sip.port of the phone, else " + sipclient.Port + "), such as " +
					"that of the second line of an adapter.",
			}},
			Summary: "Ask the phone by SIP OPTIONS over UDP whether its SIP stack answers, without an account or " +
				"a login, and show the answer: status, time, the address of this host it was asked from and the " +
				"User-Agent or Server (maker, model and firmware), Allow, Supported, Accept and Contact headers. " +
				"Any final answer, a refusal too, means the stack runs; whether the phone is registered only its " +
				"SIP server tells. A phone that accepts SIP only from its server answers only on that server, and " +
				"one that answers only to its own user needs it in its sip.user.",
		},
	}, p.webSpecs()...)
}

func (p *phones) resolve(ctx context.Context, _ *config.Config, name string, device *config.Device) (string, error) {
	host, _ := device.HostPort("")

	answer, err := p.options(ctx, host, sipclient.PortOr(device.SIP.Port), device.SIP.User)
	if err != nil {
		return "", fmt.Errorf("family of %s, from its SIP answer: %w", name, err)
	}

	return familyOf(answer.Agent()), nil
}

// familyOf names the family of the phone that calls itself agent in SIP.
func familyOf(agent string) string {
	lower := strings.ToLower(agent)

	for _, family := range []string{Yealink, Grandstream, Panasonic} {
		if strings.HasPrefix(lower, family) {
			return family
		}
	}

	return SIP
}

func (p *phones) uptime(ctx context.Context, req *action.Request) error {
	answer, err := p.options(ctx, req.Host(), sipclient.PortOr(req.Device.SIP.Port), req.Device.SIP.User)
	if err != nil {
		return err
	}

	agent := answer.Agent()
	if agent == "" {
		return fmt.Errorf("%w: %s answered %d %s without User-Agent or Server", errAnonymous, req.Name,
			answer.Status, answer.Reason)
	}

	model, firmware := product(agent)
	uniform.PrintSystem(req, uniform.System{Name: "", Model: model, Serial: "", Firmware: firmware, Uptime: ""})

	return nil
}

// product splits the agent a phone names itself with into its model, maker included, and its firmware. Phones
// write it as "Maker Model Firmware", as Yealink and Grandstream do, Fanvil with its MAC address after, or as
// "Maker Model/Firmware" followed by a comment or ";" and the MAC address, as Panasonic, which joins maker and
// model with a dash, and Gigaset do; an agent in neither form is all model.
func product(agent string) (string, string) {
	if name, rest, found := strings.Cut(agent, "/"); found {
		if !strings.Contains(name, " ") {
			name = strings.Replace(name, "-", " ", 1)
		}

		if end := strings.IndexAny(rest, " ;("); end >= 0 {
			rest = rest[:end]
		}

		return strings.TrimSpace(name), rest
	}

	fields := strings.Fields(agent)
	if last := len(fields) - 1; last > 0 && macDigits(fields[last]) {
		fields = fields[:last]
	}

	if last := len(fields) - 1; last > 0 && strings.Trim(fields[last], "0123456789.") == "" {
		return strings.Join(fields[:last], " "), fields[last]
	}

	return strings.Join(fields, " "), ""
}

// macDigits reports whether field is a MAC address written as 12 hexadecimal digits.
func macDigits(field string) bool {
	return len(field) == macLength && strings.Trim(strings.ToLower(field), "0123456789abcdef") == ""
}

func (p *phones) sipOptions(ctx context.Context, req *action.Request) error {
	port := sipclient.PortOr(req.Device.SIP.Port)

	if req.Args.Has(paramPort) {
		number := req.Args.Int(paramPort)
		if number < 1 || number > config.MaxPort {
			return fmt.Errorf("%w: port must be from 1 to %d, not %d", action.ErrArguments, config.MaxPort, number)
		}

		port = strconv.Itoa(number)
	}

	answer, err := p.options(ctx, req.Host(), port, req.Device.SIP.User)
	if err != nil {
		return err
	}

	requests := "1 request"
	if answer.Sent > 1 {
		requests = strconv.Itoa(answer.Sent) + " requests"
	}

	req.Printf("%s: %d %s in %s (%s from %s to port %s)", req.Name, answer.Status, answer.Reason,
		answer.Took.Round(tookPrecision), requests, answer.Local, port)

	for _, header := range []string{"user-agent", "server", "allow", "supported", "accept", "contact"} {
		if value := answer.Headers[header]; value != "" {
			req.Printf("  %s: %s", header, value)
		}
	}

	return nil
}
