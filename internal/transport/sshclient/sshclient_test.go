package sshclient_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/inode64/netbrida/internal/transport/sshclient"
)

const (
	testUser     = "admin"
	testPassword = "Secret1"
)

var errDenied = errors.New("denied")

// device is a minimal SSH server: a line-echoing shell, commands and the legacy SCP protocol on files kept
// in memory, as device consoles and UPS cards offer.
type device struct {
	files      map[string][]byte
	key        ssh.PublicKey
	knownHosts string
	authCalls  atomic.Int32
	mu         sync.Mutex
	// silent leaves global requests unanswered, as a device that rebooted behind a half-open connection.
	silent bool
}

// startDevice starts a device whose Ed25519 key is in its known_hosts file, with others besides.
func startDevice(t *testing.T, others ...crypto.Signer) (*device, string) {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}

	fake := new(device)
	fake.files = map[string][]byte{"/config.ini": []byte("[System]\nName=ups\n")}
	fake.key = signer.PublicKey()

	config := new(ssh.ServerConfig)
	config.PasswordCallback = func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		fake.authCalls.Add(1)

		if meta.User() == testUser && string(password) == testPassword &&
			string(meta.ClientVersion()) == sshclient.ClientVersion {
			return new(ssh.Permissions), nil
		}

		return nil, errDenied
	}
	config.AddHostKey(signer)

	for _, other := range others {
		second, otherErr := ssh.NewSignerFromSigner(other)
		if otherErr != nil {
			t.Fatal(otherErr)
		}

		config.AddHostKey(second)
	}

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // Test cleanup.

	fake.knownHosts = writeKnownHosts(t, knownhosts.Line([]string{listener.Addr().String()}, fake.key))

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}

			go fake.serve(conn, config)
		}
	}()

	return fake, listener.Addr().String()
}

func (d *device) serve(conn net.Conn, config *ssh.ServerConfig) {
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}

	d.mu.Lock()
	silent := d.silent
	d.mu.Unlock()

	if !silent {
		go ssh.DiscardRequests(requests)
	}

	for newChannel := range channels {
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}

		go d.session(channel, channelRequests)
	}
}

func (d *device) session(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close() //nolint:errcheck // Test server.

	for request := range requests {
		switch request.Type {
		case "pty-req":
			_ = request.Reply(true, nil) //nolint:errcheck // Test server.
		case "shell":
			_ = request.Reply(true, nil) //nolint:errcheck // Test server.

			shell(channel)

			return
		case "exec":
			_ = request.Reply(true, nil) //nolint:errcheck // Test server.

			d.exec(channel, string(request.Payload[4:]))

			return
		default:
			_ = request.Reply(false, nil) //nolint:errcheck // Test server.
		}
	}
}

// shell echoes each line, as a console prompt does, until "exit".
func shell(channel ssh.Channel) {
	_, _ = io.WriteString(channel, "device> ") //nolint:errcheck // Test server.

	scanner := bufio.NewScanner(channel)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "exit" {
			return
		}

		_, _ = fmt.Fprintf(channel, "%s\r\nran %s\r\ndevice> ", line, line) //nolint:errcheck // Test server.
	}
}

func (d *device) exec(channel ssh.Channel, command string) {
	status := uint32(0)

	switch {
	// Like APC NMC cards, the paths are taken literally: quotes would be part of the name.
	case strings.HasPrefix(command, "scp -f "):
		status = d.source(channel, strings.TrimPrefix(command, "scp -f "))
	case strings.HasPrefix(command, "scp -t "):
		status = d.sink(channel, strings.TrimPrefix(command, "scp -t "))
	default:
		data, _ := io.ReadAll(channel)                       //nolint:errcheck // Test server.
		_, _ = fmt.Fprintf(channel, "%s: %s", command, data) //nolint:errcheck // Test server.
	}

	exitStatus := binary.BigEndian.AppendUint32(nil, status)
	_, _ = channel.SendRequest("exit-status", false, exitStatus) //nolint:errcheck // Test server.
}

func (d *device) source(channel ssh.Channel, path string) uint32 {
	d.mu.Lock()
	data, found := d.files[path]
	d.mu.Unlock()

	reader := bufio.NewReader(channel)
	if _, err := reader.ReadByte(); err != nil || !found { //nolint:noinlineerr // Test server.
		_, _ = io.WriteString(channel, "\x01scp: no such file\n") //nolint:errcheck // Test server.

		return 1
	}

	_, _ = fmt.Fprintf(channel, "C0644 %d config.ini\n", len(data)) //nolint:errcheck // Test server.
	_, _ = reader.ReadByte()                                        //nolint:errcheck // Test server.
	_, _ = channel.Write(append(bytes.Clone(data), 0))              //nolint:errcheck // Test server.
	_, _ = reader.ReadByte()                                        //nolint:errcheck // Test server.

	return 0
}

func (d *device) sink(channel ssh.Channel, path string) uint32 {
	reader := bufio.NewReader(channel)

	_, _ = channel.Write([]byte{0}) //nolint:errcheck // Test server.

	header, err := reader.ReadString('\n')
	fields := strings.Fields(header)

	if err != nil || len(fields) != 3 {
		return 1
	}

	size, _ := strconv.Atoi(fields[1]) //nolint:errcheck // Test server.

	_, _ = channel.Write([]byte{0}) //nolint:errcheck // Test server.

	data := make([]byte, size+1)
	if _, err := io.ReadFull(reader, data); err != nil { //nolint:noinlineerr // Test server.
		return 1
	}

	d.mu.Lock()
	d.files[path] = data[:size]
	d.mu.Unlock()

	_, _ = channel.Write([]byte{0}) //nolint:errcheck // Test server.

	return 0
}

func writeKnownHosts(t *testing.T, contents string) string {
	t.Helper()

	file := filepath.Join(t.TempDir(), "known_hosts")

	err := os.WriteFile(file, []byte(contents+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return file
}

func dial(t *testing.T, address, password, knownHosts string) (*sshclient.Client, error) {
	t.Helper()

	return sshclient.DialAddress(t.Context(), address, &sshclient.Options{
		User: testUser, Password: password, KnownHosts: knownHosts,
		HostKeyAlgorithms: nil, KeyExchanges: nil, Ciphers: nil,
	})
}

func TestShellRunAndRefusedPassword(t *testing.T) {
	t.Parallel()

	fake, address := startDevice(t)

	_, err := dial(t, address, "wrong", fake.knownHosts)
	if !errors.Is(err, sshclient.ErrAuth) {
		t.Fatalf("a wrong password: error = %v; want ErrAuth", err)
	}

	client, err := dial(t, address, testPassword, fake.knownHosts)
	if err != nil {
		t.Fatal(err)
	}

	defer client.Close() //nolint:errcheck // Test cleanup.

	transcript, err := client.Shell(t.Context(), []string{"show version", "exit"}, 0, 50*time.Millisecond)
	if err != nil || !strings.Contains(transcript, "ran show version\ndevice> ") ||
		strings.Contains(transcript, "\r") {
		t.Fatalf("Shell = %q, %v", transcript, err)
	}

	output, err := client.Run("echo", strings.NewReader("input"))
	if err != nil || output != "echo: input" {
		t.Fatalf("Run = %q, %v", output, err)
	}
}

func TestLegacySCPCopiesBothWays(t *testing.T) {
	t.Parallel()

	fake, address := startDevice(t)

	client, err := dial(t, address, testPassword, fake.knownHosts)
	if err != nil {
		t.Fatal(err)
	}

	defer client.Close() //nolint:errcheck // Test cleanup.

	var got bytes.Buffer

	size, err := client.Get("/config.ini", &got)
	if err != nil || size != 18 || got.String() != "[System]\nName=ups\n" {
		t.Fatalf("Get = %d %q, %v", size, got.String(), err)
	}

	err = client.Put("/upload.ini", strings.NewReader("new"), 3)
	if err != nil {
		t.Fatal(err)
	}

	fake.mu.Lock()
	uploaded := string(fake.files["/upload.ini"])
	fake.mu.Unlock()

	if uploaded != "new" {
		t.Fatalf("uploaded %q", uploaded)
	}

	_, err = client.Get("/missing", &got)
	if !errors.Is(err, sshclient.ErrSCP) {
		t.Fatalf("Get of a missing file error = %v; want ErrSCP", err)
	}
}

func TestQuoteLeavesPlainPathsBare(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		"config.ini":     "config.ini",
		"/ssl/cert.p15":  "/ssl/cert.p15",
		"a b":            "'a b'",
		"-r":             "'-r'",
		"it's":           `'it'\''s'`,
		"logs/data.txt;": "'logs/data.txt;'",
	} {
		got := sshclient.Quote(path)
		if got != want {
			t.Errorf("Quote(%q) = %q; want %q", path, got, want)
		}
	}
}

func TestAliveTellsWhetherTheServerAnswers(t *testing.T) {
	t.Parallel()

	fake, address := startDevice(t)

	client, err := dial(t, address, testPassword, fake.knownHosts)
	if err != nil {
		t.Fatal(err)
	}

	if !client.Alive(t.Context()) {
		t.Fatal("a live connection is not alive")
	}

	// A kept connection runs one command per channel.
	for range 2 {
		output, runErr := client.Run("echo", strings.NewReader("again"))
		if runErr != nil || output != "echo: again" {
			t.Fatalf("Run = %q, %v", output, runErr)
		}
	}

	err = client.Close()
	if err != nil || client.Alive(t.Context()) {
		t.Fatalf("a closed connection: close error %v, alive %t", err, client.Alive(t.Context()))
	}

	fake, address = startDevice(t)
	fake.mu.Lock()
	fake.silent = true
	fake.mu.Unlock()

	silent, err := dial(t, address, testPassword, fake.knownHosts)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	if silent.Alive(ctx) {
		t.Fatal("a connection that never answers is alive")
	}
}

// A server that takes the connection and never answers, as a card whose only session is taken, must not hold
// the dial past the end of the run: the handshake watches no context of its own.
func TestDialEndsWithTheRunOnASilentServer(t *testing.T) {
	t.Parallel()

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // Test cleanup.

	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // Test cleanup.
		}
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err = sshclient.DialAddress(ctx, listener.Addr().String(), &sshclient.Options{
		User: testUser, Password: testPassword, KnownHosts: writeKnownHosts(t, ""),
		HostKeyAlgorithms: nil, KeyExchanges: nil, Ciphers: nil,
	})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("Dial() to a silent server = %v after %s; want the end of the run", err, time.Since(start))
	}

	ctx, cancel = context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()

	start = time.Now()

	_, err = sshclient.ReadHostKeyAddress(ctx, listener.Addr().String(), new(sshclient.Options))
	if !errors.Is(err, sshclient.ErrNoHostKey) || !errors.Is(err, context.DeadlineExceeded) ||
		time.Since(start) > 2*time.Second {
		t.Fatalf("ReadHostKey() of a silent server = %v after %s; want the end of the run", err, time.Since(start))
	}
}

func TestDialRejectsUntrustedHostKeysBeforeAuthentication(t *testing.T) {
	t.Parallel()

	other, _ := startDevice(t)

	for _, name := range []string{"unknown", "changed", "wrong host", "revoked"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, address := startDevice(t)

			var entry string

			switch name {
			case "unknown":
			case "changed":
				entry = knownhosts.Line([]string{address}, other.key)
			case "wrong host":
				entry = knownhosts.Line([]string{"other.example"}, fake.key)
			case "revoked":
				entry = "@revoked " + knownhosts.Line([]string{address}, fake.key)
			}

			client, err := dial(t, address, testPassword, writeKnownHosts(t, entry))
			if client != nil {
				defer client.Close() //nolint:errcheck // Test cleanup.
			}

			if err == nil || errors.Is(err, sshclient.ErrAuth) || fake.authCalls.Load() != 0 {
				t.Fatalf("Dial with %s key = %v, authentication calls = %d; want rejection before authentication",
					name, err, fake.authCalls.Load())
			}

			var keyError *knownhosts.KeyError

			var revokedError *knownhosts.RevokedError

			if !errors.As(err, &keyError) && !errors.As(err, &revokedError) {
				t.Fatalf("Dial with %s key = %v; want a host key error", name, err)
			}
		})
	}
}

func TestDialRejectsUnavailableKnownHosts(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"missing", "malformed"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, address := startDevice(t)
			file := filepath.Join(t.TempDir(), "missing")

			if name == "malformed" {
				file = writeKnownHosts(t, "not a host key")
			}

			client, err := dial(t, address, testPassword, file)
			if client != nil {
				defer client.Close() //nolint:errcheck // Test cleanup.
			}

			if err == nil || !strings.Contains(err.Error(), file) || fake.authCalls.Load() != 0 {
				t.Fatalf("Dial with %s known_hosts = %v, authentication calls = %d; want failure with file path",
					name, err, fake.authCalls.Load())
			}
		})
	}
}

func TestDialUsesDefaultKnownHostsWithHashedNames(t *testing.T) {
	fake, address := startDevice(t)
	home := t.TempDir()
	t.Setenv("HOME", home)

	err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(home, ".ssh", "known_hosts")
	entry := knownhosts.Line([]string{knownhosts.HashHostname(knownhosts.Normalize(address))}, fake.key)

	err = os.WriteFile(file, []byte(entry+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	client, err := dial(t, address, testPassword, "")
	if err != nil {
		t.Fatal(err)
	}

	defer client.Close() //nolint:errcheck // Test cleanup.

	err = os.Remove(file)
	if err != nil {
		t.Fatal(err)
	}

	unexpected, err := dial(t, address, testPassword, "")
	if unexpected != nil {
		defer unexpected.Close() //nolint:errcheck // Test cleanup.
	}

	if !errors.Is(err, os.ErrNotExist) || fake.authCalls.Load() != 1 {
		t.Fatalf("Dial with missing default known_hosts = %v, authentication calls = %d; want no second login",
			err, fake.authCalls.Load())
	}
}

func TestReadHostKeyLogsInNowhere(t *testing.T) {
	t.Parallel()

	fake, address := startDevice(t)

	options := new(sshclient.Options)

	key, err := sshclient.ReadHostKeyAddress(t.Context(), address, options)
	if err != nil || key.Type != ssh.KeyAlgoED25519 || key.Fingerprint != ssh.FingerprintSHA256(fake.key) ||
		fake.authCalls.Load() != 0 {
		t.Fatalf("ReadHostKey = %+v, %v after %d logins", key, err, fake.authCalls.Load())
	}

	// A server without a key of the algorithms asked for gives none.
	options.HostKeyAlgorithms = []string{ssh.KeyAlgoRSA}

	_, err = sshclient.ReadHostKeyAddress(t.Context(), address, options)
	if !errors.Is(err, sshclient.ErrNoHostKey) {
		t.Fatalf("ReadHostKey with ssh-rsa only = %v", err)
	}

	// A port that takes no connection is no server, not one without a key.
	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	closed := listener.Addr().String()
	_ = listener.Close() //nolint:errcheck // Only its port is wanted, closed.

	_, err = sshclient.ReadHostKeyAddress(t.Context(), closed, new(sshclient.Options))
	if err == nil || errors.Is(err, sshclient.ErrNoHostKey) {
		t.Fatalf("ReadHostKey on a closed port = %v", err)
	}
}

// stalling forwards to address until stalled is set: then it swallows what the device answers and keeps the
// connection open, as a device whose console hangs after the login.
func stalling(t *testing.T, address string) (string, *atomic.Bool) {
	t.Helper()

	var listenConfig net.ListenConfig

	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // Test cleanup.

	stalled := new(atomic.Bool)

	go func() {
		client, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}

		server, dialErr := new(net.Dialer).DialContext(t.Context(), "tcp", address)
		if dialErr != nil {
			return
		}

		t.Cleanup(func() { _ = client.Close() }) //nolint:errcheck // Test cleanup.
		t.Cleanup(func() { _ = server.Close() }) //nolint:errcheck // Test cleanup.

		go func() { _, _ = io.Copy(server, client) }() //nolint:errcheck // Until the test ends.

		buffer := make([]byte, 64<<10)

		for {
			size, readErr := server.Read(buffer)
			if readErr != nil {
				return
			}

			if !stalled.Load() {
				_, _ = client.Write(buffer[:size]) //nolint:errcheck // The client tells.
			}
		}
	}()

	return listener.Addr().String(), stalled
}

func TestShellEndsWithTheRunOnADeviceThatHangsAfterTheLogin(t *testing.T) {
	t.Parallel()

	fake, address := startDevice(t)
	proxy, stalled := stalling(t, address)

	client, err := dial(t, proxy, testPassword, writeKnownHosts(t, knownhosts.Line([]string{proxy}, fake.key)))
	if err != nil {
		t.Fatal(err)
	}

	defer client.Close() //nolint:errcheck // Test cleanup.

	stalled.Store(true)

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err = client.Shell(ctx, []string{"show version"}, 0, 0)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("Shell() on a console that hangs = %v after %s; want the end of the run", err, time.Since(start))
	}
}

// known_hosts has the Ed25519 key of a server that also has an ECDSA one, which comes first among the algorithms.
func TestDialAsksForTheKeyKnownHostsHas(t *testing.T) {
	t.Parallel()

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	fake, address := startDevice(t, other)

	client, err := dial(t, address, testPassword, fake.knownHosts)
	if err != nil {
		t.Fatalf("the key in known_hosts is the server's: %v", err)
	}

	err = client.Close()
	if err != nil {
		t.Fatal(err)
	}

	// The key of another server is still refused.
	stranger, _ := startDevice(t)

	_, err = dial(t, address, testPassword, writeKnownHosts(t, knownhosts.Line([]string{address}, stranger.key)))

	var mismatch *knownhosts.KeyError
	if !errors.As(err, &mismatch) || len(mismatch.Want) != 1 {
		t.Fatalf("a changed key = %v; want a key mismatch", err)
	}
}
