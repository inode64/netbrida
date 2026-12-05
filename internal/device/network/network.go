// Package network holds the functions that act on the network rather than on one configured device:
// discovery of Hikvision devices, SNMP sweeps and walks, and offline work on walks (snmprec conversion,
// sanitizing for public fixtures, and what LibreNMS does not read). Every file they read or write lives in
// the backups directory.
package network

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// ErrNoCommunity reports SNMP functions run without a community in the configuration.
var ErrNoCommunity = errors.New("no SNMP community: set global.snmp.community or community_file")

// agent is the SNMP access the functions need; tests replace snmpclient with a fake.
type agent interface {
	Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error)
	Walk(ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error) error
}

type functions struct {
	connect func(host string, options *snmpclient.Options) agent
	// probe reports whether a host accepts TCP connections on a port; tests replace it.
	probe func(ctx context.Context, host, port string) bool
	// arp is the ARP table of this host, as /proc/net/arp writes it.
	arp string
	// vendorFiles are the OUI files that name the makers of MAC addresses, the first one present winning.
	vendorFiles []string
}

// Specs returns the network functions.
func Specs() []*action.Spec {
	return (&functions{
		connect: connectSNMP, probe: reach.Probe, arp: "/proc/net/arp", vendorFiles: DefaultVendorFiles(),
	}).specs()
}

//nolint:ireturn // Tests swap the SNMP client through the agent interface.
func connectSNMP(host string, options *snmpclient.Options) agent {
	return snmpclient.New(host, options)
}

func (f *functions) specs() []*action.Spec {
	return append([]*action.Spec{
		f.fleetSpec(),
		f.checkSpec(),
		f.clockSpec(),
		f.timeSyncSpec(),
		f.backupSpec(),
		f.locateSpec(),
		f.inventorySpec(),
		f.sadpSpec(),
		f.sweepSpec(),
		f.walkSpec(),
		f.snmprecSpec(),
		f.sanitizeSpec(),
	}, f.gapSpecs()...)
}

// spec describes a network function. Every one reads devices, and files only in the backups directory,
// without replacing any, unless it sets a higher level: backup takes backups and time-sync sets clocks.
func spec(name, summary string, run func(context.Context, *action.Request) error, params ...action.Param) *action.Spec {
	return &action.Spec{
		Run: run, Kind: config.KindNetwork, Name: name, Summary: summary, Families: nil, Params: params,
		Change: nil, Level: config.LevelRead,
	}
}

func param(name string, kind action.ParamType, required bool, description string) action.Param {
	return action.Param{Name: name, Description: description, Type: kind, Required: required}
}

// statusSteps is how many progress messages a function that asks many addresses or devices sends.
const statusSteps = 20

// forEach calls do for each index below count from up to workers goroutines, stopping to hand out indexes
// when ctx ends.
func forEach(ctx context.Context, count, workers int, visit func(index int)) {
	jobs := make(chan int)

	var group sync.WaitGroup

	for range min(workers, count) {
		group.Go(func() {
			for index := range jobs {
				visit(index)
			}
		})
	}

	for index := range count {
		if ctx.Err() != nil {
			break
		}

		jobs <- index
	}

	close(jobs)
	group.Wait()
}

// community reads the configured community, which SNMP functions need.
func community(req *action.Request) (string, error) {
	value, err := req.Community()
	if err != nil {
		return "", err
	}

	if value == "" {
		return "", ErrNoCommunity
	}

	return value, nil
}

// bounded returns the integer parameter name, fallback when absent, refusing values outside 1..high.
func bounded(req *action.Request, name string, fallback, high int) (int, error) {
	if !req.Args.Has(name) {
		return fallback, nil
	}

	value := req.Args.Int(name)
	if value < 1 || value > high {
		return 0, fmt.Errorf("%w: %s must be between 1 and %d", action.ErrArguments, name, high)
	}

	return value, nil
}
