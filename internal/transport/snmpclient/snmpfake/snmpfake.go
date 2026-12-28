// Package snmpfake is an SNMP agent for tests: it answers Get and Walk from the objects it holds, as an agent
// does, so the functions that read by SNMP are tested without a network.
package snmpfake

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// ErrTimeout is what a silent agent answers, worded as snmpclient reports an agent that does not answer.
var ErrTimeout = errors.New("request timeout")

// Agent holds objects and answers for them.
type Agent struct {
	err error
	// Variables are the objects the agent holds, which Walk gives in this order.
	Variables []snmpclient.Variable
	// mu guards largest: the network functions ask several agents, or one agent, from several goroutines.
	mu      sync.Mutex
	largest int
}

// Silent is an agent that does not answer: every request fails with ErrTimeout.
func Silent() *Agent {
	return &Agent{Variables: nil, err: ErrTimeout, mu: sync.Mutex{}, largest: 0}
}

// Refusing is an agent that answers every request with err.
func Refusing(err error) *Agent {
	return &Agent{Variables: nil, err: err, mu: sync.Mutex{}, largest: 0}
}

// With holds values by OID, in OID order: a value in single or double quotes is a string, one that starts
// with 0x octets in hexadecimal, and any other an integer.
func With(values map[string]string) *Agent {
	agent := &Agent{Variables: nil, err: nil, mu: sync.Mutex{}, largest: 0}

	for oid, value := range values {
		agent.Variables = append(agent.Variables, variable(oid, value))
	}

	slices.SortFunc(agent.Variables, func(left, right snmpclient.Variable) int {
		return snmpclient.CompareOIDs(left.OID, right.OID)
	})

	return agent
}

// Lines holds the objects of "OID value" lines, in their order, with values written as for With.
func Lines(lines ...string) *Agent {
	agent := &Agent{Variables: nil, err: nil, mu: sync.Mutex{}, largest: 0}

	for _, line := range lines {
		oid, value, _ := strings.Cut(line, " ")
		agent.Variables = append(agent.Variables, variable(oid, value))
	}

	return agent
}

func variable(oid, value string) snmpclient.Variable {
	found := snmpclient.Variable{OID: strings.TrimPrefix(oid, "."), Type: snmpclient.TagInteger, Value: value}

	switch {
	case len(value) >= 2 && strings.ContainsAny(value[:1], `'"`) && value[len(value)-1] == value[0]:
		found.Type, found.Value = snmpclient.TagString, value[1:len(value)-1]
	case strings.HasPrefix(value, "0x"):
		found.Type, found.Value = snmpclient.TagHexString, strings.TrimPrefix(value, "0x")
	}

	return found
}

// Get answers the objects it holds of oids, in the order asked, and leaves the others out.
func (a *Agent) Get(_ context.Context, oids ...string) ([]snmpclient.Variable, error) {
	if a.err != nil {
		return nil, a.err
	}

	a.mu.Lock()
	a.largest = max(a.largest, len(oids))
	a.mu.Unlock()

	var found []snmpclient.Variable

	for _, oid := range oids {
		for _, held := range a.Variables {
			if held.OID == strings.TrimPrefix(oid, ".") {
				found = append(found, held)
			}
		}
	}

	return found, nil
}

// Walk gives each object at root or under it.
func (a *Agent) Walk(_ context.Context, root string, _ bool, each func(snmpclient.Variable) error) error {
	if a.err != nil {
		return a.err
	}

	root = strings.TrimPrefix(root, ".")

	for _, held := range a.Variables {
		if held.OID == root || strings.HasPrefix(held.OID, root+".") {
			err := each(held)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// Largest is the most objects one Get has asked for.
func (a *Agent) Largest() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.largest
}

// Set changes the value of the object oid, as a device does between two readings.
func (a *Agent) Set(oid, value string) {
	for index := range a.Variables {
		if a.Variables[index].OID == strings.TrimPrefix(oid, ".") {
			a.Variables[index].Value = value
		}
	}
}
