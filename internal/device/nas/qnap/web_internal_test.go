package qnap

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const (
	testPassword = "fixture-nas-pass"
	testSID      = "fixturesid01"
	// envelope is what QTS sends with every answer.
	envelope = `<model><modelName><![CDATA[TS-X31XU]]></modelName>` +
		`<displayModelName><![CDATA[TS-431XeU]]></displayModelName></model>` +
		`<firmware><version><![CDATA[4.5.4]]></version><number><![CDATA[2374]]></number>` +
		`<build><![CDATA[20230416]]></build></firmware><hostname><![CDATA[NAS01]]></hostname>`
)

// qtsPages are the answers of a NAS with a failed fan, a degraded volume, a disk with bad SMART and an empty
// bay, by path and the query that tells the calls on one path apart.
func qtsPages() map[string]string {
	return map[string]string{
		manaReq + "?hd": `<root><server_name>NAS01</server_name><serial_number>Q000TEST0001</serial_number>` +
			`<uptime_day>3</uptime_day><uptime_hour>4</uptime_hour><uptime_min>5</uptime_min>` +
			`<uptime_sec>6</uptime_sec><cpu_tempc>47</cpu_tempc><CPUTempWarnT>80</CPUTempWarnT>` +
			`<sys_tempc>61</sys_tempc><SysTempWarnT>60</SysTempWarnT><sysfan_count>2</sysfan_count>` +
			`<sysfan1>1560</sysfan1><sysfan_fail1>0</sysfan_fail1><sysfan2>0</sysfan2>` +
			`<sysfan_fail2>1</sysfan_fail2></root>`,
		manaReq + "?sysHealth": `<sysHealth><status><![CDATA[warning]]></status></sysHealth>`,
		chartReq: `<volumeList><volume><volumeStat><![CDATA[mirror]]></volumeStat>` +
			`<volumeStatus><![CDATA[-2]]></volumeStatus><volumeValue><![CDATA[1]]></volumeValue>` +
			`<volumeLabel><![CDATA[DataVol1]]></volumeLabel></volume></volumeList><volumeUseList><volumeUse>` +
			`<volumeValue>1</volumeValue><total_size>15630090379264</total_size>` +
			`<free_size>4385258917888</free_size></volumeUse></volumeUseList>`,
		qsmart: `<HDTempWarnT>55</HDTempWarnT><Disk_Info>` +
			`<entry><Disk_Status>0</Disk_Status><HDNo>0:1</HDNo><Health>OK</Health>` +
			`<Capacity>14.55 TB</Capacity><Temperature><oC>35</oC></Temperature><temp_alert>0</temp_alert>` +
			`<Model>ST16000NM001G</Model></entry>` +
			`<entry><Disk_Status>0</Disk_Status><HDNo>0:2</HDNo><Health>Abnormal</Health>` +
			`<Capacity>14.55 TB</Capacity><Temperature><oC>56</oC></Temperature><temp_alert>0</temp_alert>` +
			`<Model>ST16000NM001G</Model></entry>` +
			`<entry><Disk_Status>-5</Disk_Status><HDNo>0:3</HDNo><Health>OK</Health></entry>` +
			`</Disk_Info>`,
		sysReq: `<newVersion><![CDATA[5.0.1.2376 Build 20230421]]></newVersion>`,
	}
}

// qts is a fake QTS web API that records the calls it answers.
type qts struct {
	pages  map[string]string
	server *httptest.Server
	calls  []string
	mutex  sync.Mutex
}

func newQTS(t *testing.T) *qts {
	t.Helper()

	fake := &qts{pages: qtsPages(), server: nil, calls: nil, mutex: sync.Mutex{}}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(fake.server.Close)

	return fake
}

func (q *qts) serve(writer http.ResponseWriter, request *http.Request) {
	q.mutex.Lock()
	q.calls = append(q.calls, request.URL.Path)
	q.mutex.Unlock()

	body := ""

	switch request.URL.Path {
	case authLogin:
		passed := request.PostFormValue("pwd") == base64.StdEncoding.EncodeToString([]byte(testPassword))
		body = `<authPassed><![CDATA[0]]></authPassed>`

		if passed && request.PostFormValue("user") == "admin" {
			body = `<authPassed><![CDATA[1]]></authPassed><authSid><![CDATA[` + testSID + `]]></authSid>`
		}
	case authLogout:
	default:
		if request.URL.Query().Get("sid") != testSID {
			body = `<authPassed><![CDATA[0]]></authPassed>`

			break
		}

		body = `<authPassed><![CDATA[1]]></authPassed>` + envelope + q.page(request)

		// Volumes and disks come at the top level, the rest inside func.
		if request.URL.Path != chartReq && request.URL.Path != qsmart {
			body = `<authPassed><![CDATA[1]]></authPassed>` + envelope + `<func><ownContent>` +
				q.page(request) + `</ownContent></func>`
		}
	}

	document := `<?xml version="1.0" encoding="UTF-8" ?><QDocRoot version="1.0">` + body + `</QDocRoot>`
	_, _ = writer.Write([]byte(document)) //nolint:errcheck // Test server.
}

func (q *qts) page(request *http.Request) string {
	for key, page := range q.pages {
		path, query, _ := strings.Cut(key, "?")
		if path == request.URL.Path && (query == "" || request.URL.Query().Has(query)) {
			return page
		}
	}

	return ""
}

// logins counts the logins and the logouts the fake answered.
func (q *qts) logins() (int, int) {
	q.mutex.Lock()
	defer q.mutex.Unlock()

	return countOf(q.calls, authLogin), countOf(q.calls, authLogout)
}

func countOf(calls []string, path string) int {
	count := 0

	for _, call := range calls {
		if call == path {
			count++
		}
	}

	return count
}

// request is a request for the fake NAS; credentials go into its entry, none means it has no password of
// its own.
func (q *qts) request(t *testing.T, credentials string) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: switches-pass\n" +
		"  snmp:\n    community: fixture-ro\n" +
		"devices:\n  nas1:\n    address: " + strings.TrimPrefix(q.server.URL, "https://") + "\n" +
		"    type: nas\n    family: qnap\n    tls:\n      skip_verify: true\n" + credentials))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "nas1", cfg.Devices["nas1"], action.NewArgs(), secret.NewMasker(&out))
	req.Family = nas.QNAP

	return req, &out
}

func status(ctx context.Context, req *action.Request, fake *snmpfake.Agent) error {
	connect := func(string, *snmpclient.Options) snmpclient.Agent { return fake }

	return nas.StatusSpec(nas.QNAP, connect, Read, ReadWeb).Run(ctx, req)
}

func TestWebStatusReadsQTSAndRaisesItsAlarms(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	err := status(t.Context(), req, snmpfake.With(nil))
	if err != nil {
		t.Fatal(err)
	}

	want := "nas1: TS-431XeU, serial Q000TEST0001, QTS 4.5.4.2374 Build 20230416 " +
		"(update available: 5.0.1.2376 Build 20230421)\n" +
		"  system:   warning, CPU 47 °C, system 61 °C, fan 1 1560 RPM, fan 2 failed\n" +
		"  volumes:\n" +
		"    DataVol1  mirror, state -2, 4.0 TiB free of 14.2 TiB\n" +
		"  disks:\n" +
		"    disk 0:1  ST16000NM001G 14.55 TB, ready, SMART OK, 35 °C\n" +
		"    disk 0:2  ST16000NM001G 14.55 TB, ready, SMART Abnormal, 56 °C\n" +
		"  alarms:   system warning; system at 61 °C; fan 2 failed; DataVol1 in state -2; " +
		"disk 0:2 SMART Abnormal; disk 0:2 at 56 °C\n"
	if out.String() != want {
		t.Fatalf("status\n%s\nwant\n%s", out.String(), want)
	}

	if logins, logouts := fake.logins(); logins != 1 || logouts != 1 {
		t.Fatalf("%d logins and %d logouts; want one of each", logins, logouts)
	}
}

func TestWebStatusNeedsAPasswordOfItsOwn(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	req, out := fake.request(t, "")

	err := status(t.Context(), req, snmpfake.With(map[string]string{
		".1.3.6.1.4.1.24681.1.2.12.0": "'TS-431XeU'",
	}))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasPrefix(out.String(), "nas1: TS-431XeU\n") || len(fake.calls) != 0 {
		t.Fatalf("status without a password of its own read %q and called the web %v; want SNMP only",
			out.String(), fake.calls)
	}

	for _, run := range []func(context.Context, *action.Request) error{check, uptime} {
		err = run(t.Context(), req)
		if !errors.Is(err, action.ErrUnsupported) || len(fake.calls) != 0 {
			t.Fatalf("web function without a password of its own: %v, calls %v; want unsupported", err, fake.calls)
		}
	}
}

func TestWebCheckAndUptime(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	err := check(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	err = uptime(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := "nas1 (qnap): web login as admin accepted\nname: NAS01\nmodel: TS-431XeU\nserial: Q000TEST0001\n" +
		"firmware: QTS 4.5.4.2374 Build 20230416\nuptime: 3 days, 04:05:06\n"
	if out.String() != want {
		t.Fatalf("check and uptime\n%s\nwant\n%s", out.String(), want)
	}

	if logins, logouts := fake.logins(); logins != 2 || logouts != 2 {
		t.Fatalf("%d logins and %d logouts; want two of each", logins, logouts)
	}
}

func TestWebLoginRefusedOnce(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	req, out := fake.request(t, "    password: wrong-pass\n")

	err := check(t.Context(), req)
	if err == nil || !errors.Is(err, errLogin) {
		t.Fatalf("check with a wrong password: %v; want errLogin", err)
	}

	if logins, _ := fake.logins(); logins != 1 || strings.Contains(out.String()+err.Error(), "wrong-pass") {
		t.Fatalf("%d logins, output %q; want one attempt and the password hidden", logins, out.String())
	}
}

// What was read is shown although the connection drops at the logout.
func TestStatusSurvivesALostLogout(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	fake.server.Close()
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == authLogout {
			panic(http.ErrAbortHandler)
		}

		fake.serve(writer, request)
	}))
	t.Cleanup(fake.server.Close)

	req, out := fake.request(t, "    password: "+testPassword+"\n")

	err := status(t.Context(), req, snmpfake.With(nil))
	if err != nil || !strings.Contains(out.String(), "alarms:") || !strings.Contains(out.String(), "logout failed") {
		t.Fatalf("status = %v, output %q", err, out.String())
	}
}

func TestCancelledWorkStillLogsOut(t *testing.T) {
	t.Parallel()

	fake := newQTS(t)
	req, _ := fake.request(t, "    password: "+testPassword+"\n")
	ctx, cancel := context.WithCancel(t.Context())

	err := withAPI(ctx, req, func(*api) error {
		cancel()

		return ctx.Err()
	})

	if logins, logouts := fake.logins(); !errors.Is(err, context.Canceled) || logins != 1 || logouts != 1 {
		t.Fatalf("cancelled run: %d logins and %d logouts, error %v", logins, logouts, err)
	}
}
