package snmpports

import (
	"bytes"
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

func TestSNMPSimulator(t *testing.T) {
	t.Parallel()

	endpoint := os.Getenv("NETBRIDA_SNMP_SIMULATOR")
	if endpoint == "" {
		t.Skip("make test-snmpsim starts an independent agent")
	}

	host, portText, err := net.SplitHostPort(endpoint)
	if err != nil {
		t.Fatal(err)
	}

	portNumber, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		t.Fatal(err)
	}

	client := snmpclient.New(
		host,
		&snmpclient.Options{Community: "public", Port: uint16(portNumber), Timeout: time.Second, Retries: 0},
	)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	variables, err := client.Get(ctx, ifHCInOctets+".7", ifName+".999")
	if err != nil || len(variables) != 1 || variables[0].Type != snmpclient.TagCounter64 ||
		variables[0].Value != "4294967300" {
		t.Fatalf("GET: %+v, %v", variables, err)
	}

	var names []string

	err = client.Walk(
		ctx,
		ifName,
		true,
		func(variable snmpclient.Variable) error {
			names = append(names, variable.Display())

			return nil
		},
	)
	if err != nil || strings.Join(names, ",") != "Gi7" {
		t.Fatalf("GETBULK: %v, %v", names, err)
	}

	checkSimulatorDiagnosis(ctx, t, client)
}

func checkSimulatorDiagnosis(ctx context.Context, t *testing.T, client *snmpclient.Client) {
	t.Helper()

	cfg, err := config.Parse(
		[]byte(
			"global:\n  user: admin\n  snmp:\n    community: public\ndevices:\n" +
				"  lab-switch:\n    address: 127.0.0.1\n    type: switch\n",
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	args := action.NewArgs()
	args.Set("port", "7")
	args.Set("interval", "1")

	var output bytes.Buffer

	req := action.NewRequest(cfg, "lab-switch", cfg.Devices["lab-switch"], args, secret.NewMasker(&output))
	functions := &functions{
		connect: func(string, *snmpclient.Options) snmpclient.Agent { return client },
		wait:    func(context.Context, time.Duration) error { return nil },
	}

	err = functions.diagnose(ctx, req)
	if err != nil {
		t.Fatal(err)
	}

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"Gi7 (ifIndex 7)", "1000 Mbit/s", "+0", "PVID=20",
		"camera-a", "FDB=99", "watts=4.3", "RX=no light",
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("missing %q: %s", want, output.String())
		}
	}
}
