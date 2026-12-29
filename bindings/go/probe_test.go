//go:build !kmipkit_no_probe

package kmipkit_test

// The probe from Go, against the server of the Rust tests that departs from
// KMIP: it finds what every language finds
// (crates/kmipkit-probe/tests/scenarios), and the server is afterwards as it
// was, however the run ended.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var probeTests = filepath.Join("..", "..", "crates", "kmipkit-probe", "tests")

// probeServer starts a server that departs from KMIP as words say (the line
// `server` of a scenario): the options of a probe of it.
func (s *testServer) probeServer(t *testing.T, words string) *kmipkit.ProbeOptions {
	t.Helper()
	var tls, https uint16
	answer := s.ask(t, "probe "+words)
	if _, err := fmt.Sscanf(answer, "probe %d %d", &tls, &https); err != nil {
		t.Fatalf("%q: %v", answer, err)
	}
	return &kmipkit.ProbeOptions{
		Connection: &kmipkit.Options{
			Host:            "127.0.0.1",
			ServerName:      "localhost",
			CAFile:          s.file("ca.pem"),
			CertificateFile: s.file("client.pem"),
			KeyFile:         s.file("client.key"),
		},
		TLSPort:   tls,
		HTTPSPort: https,
	}
}

// state is what one of those servers holds: whether the objects of others
// are untouched, how many of the probe's can be used, how many records of
// destroyed ones there are, and what it was asked.
func (s *testServer) state(t *testing.T, options *kmipkit.ProbeOptions) string {
	t.Helper()
	return strings.TrimPrefix(s.ask(t, fmt.Sprint("state ", options.TLSPort)), "state ")
}

func (s *testServer) stateIs(t *testing.T, options *kmipkit.ProbeOptions, start string) {
	t.Helper()
	if state := s.state(t, options); !strings.HasPrefix(state, start) {
		t.Errorf("the server is %q, not %q", state, start)
	}
}

// canonical is a result as the README of the scenarios writes it.
func canonical(result *kmipkit.ProbeResult, state string) string {
	var out strings.Builder
	line := func(parts ...any) {
		for i, part := range parts {
			if i > 0 {
				out.WriteByte('\t')
			}
			fmt.Fprint(&out, part)
		}
		out.WriteByte('\n')
	}
	line("exit", uint32(result.Exit))
	line("stopped", map[bool]string{true: "yes", false: "no"}[result.Stopped])
	line("run", result.Run)
	for _, problem := range result.Problems {
		line("problem", problem)
	}
	line("identity", result.VendorIdentification, result.ServerName, result.ProductName,
		result.ServerVersion)
	numbers := func(evidence []uint32) string {
		var texts []string
		for _, number := range evidence {
			texts = append(texts, strconv.Itoa(int(number)))
		}
		return strings.Join(texts, ",")
	}
	for _, found := range result.Findings {
		line("finding", found.Setting, uint32(found.Outcome), found.Value, found.Why, found.Text,
			numbers(found.Evidence), strings.Join(found.Details, " / "))
	}
	for _, seen := range result.Observations {
		line("observation", seen.Subject, uint32(seen.Transport), seen.Version, uint32(seen.Verdict),
			numbers(seen.Evidence), seen.Text)
	}
	for _, object := range result.Objects {
		line("object", object.UniqueIdentifier, object.Name, object.Kind, uint32(object.Remains),
			object.RemainsText, object.Destroyed)
	}
	for _, lost := range result.Lost {
		line("lost", strings.Join(lost.Names, ","), lost.Why)
	}
	line("server", state)
	if result.Profile != "" {
		line("profile")
		out.WriteString(result.Profile)
	}
	return regexp.MustCompile(`kmipkit-probe \d+\.\d+\.\d+`).
		ReplaceAllString(out.String(), "kmipkit-probe X.Y.Z")
}

func TestCommonProbeWithAConnectionForEachRequest(t *testing.T) {
	options := &kmipkit.ProbeOptions{TLSPort: 1, HTTPSPort: 1,
		Connection: &kmipkit.Options{Host: "127.0.0.1", Connection: kmipkit.ConnectionPerRequest}}
	result, err := kmipkit.Probe(t.Context(), options)
	expect(t, err == nil && result.Exit == kmipkit.ProbeExitFailed, fmt.Sprint(err))
	options.Connection.MaskNames = kmipkit.MaskNamesNumber
	_, err = kmipkit.Probe(t.Context(), options)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument && strings.Contains(err.Error(), "mask_names"), fmt.Sprint(err))
}

func TestCommonProbeScenarios(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join(probeTests, "scenarios", "*.txt"))
	if len(files) < 6 {
		t.Fatal("the scenarios are not here")
	}
	for _, file := range files {
		t.Run(strings.TrimSuffix(filepath.Base(file), ".txt"), func(t *testing.T) {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			asked, expected, _ := strings.Cut(strings.ReplaceAll(string(text), "\r\n", "\n"), "\nexpect\n")
			lines := strings.Split(asked, "\n")
			server := needServer(t)
			options := server.probeServer(t, strings.TrimPrefix(lines[0], "server "))
			options.Run, options.Date = "ab12cd34", "2026-12-10"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			work, stopped := kmipkit.Probe, false
			for _, line := range lines[1:] {
				name, value, _ := strings.Cut(line, " ")
				switch name {
				case "vendor":
					options.Vendor = value
				case "product":
					options.Product = value
				case "product-version":
					options.ProductVersion = value
				case "product-vendor":
					options.ProductVendor = value
				case "read-only":
					options.ReadOnly = true
				case "transports":
					for _, number := range strings.Split(value, ",") {
						transport, _ := strconv.Atoi(number)
						options.Transports = append(options.Transports, kmipkit.ProbeTransport(transport))
					}
				case "stop":
					stopped = true
					options.Progress = func(_ uint64, what string) {
						if strings.HasPrefix(what, value) {
							cancel()
						}
					}
				case "cleanup":
					work = kmipkit.ProbeCleanup
				default:
					t.Fatalf("not a line of a scenario: %s", line)
				}
			}
			result, err := work(ctx, options)
			if stopped != errors.Is(err, context.Canceled) || (err != nil && !stopped) {
				t.Fatalf("error: %v", err)
			}
			if got := canonical(result, server.state(t, options)); got != expected {
				t.Errorf("got:\n%s\nwant:\n%s", got, expected)
			}
			if !strings.HasPrefix(result.Report, "# ") || result.Transcript != "" ||
				result.ReplayMismatch != "" {
				t.Error("the report, the transcript or the mismatch is not as asked")
			}
		})
	}
}

func TestProbeNamesWhatItFound(t *testing.T) {
	server := needServer(t)
	options := server.probeServer(t, "cosmian")
	options.Record = true
	var last uint64
	options.Progress = func(number uint64, _ string) {
		if number <= last {
			t.Errorf("%d after %d", number, last)
		}
		last = number
		if number == 5 {
			// Dropped, and it stops nothing.
			panic("mine")
		}
	}
	result, err := kmipkit.Probe(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if result.Exit != kmipkit.ProbeExitDone || len(result.Run) != 8 || last < 100 {
		t.Errorf("exit %d, run %q, %d requests", result.Exit, result.Run, last)
	}
	outcomes := map[string]kmipkit.ProbeOutcome{}
	for _, found := range result.Findings {
		outcomes[found.Setting] = found.Outcome
	}
	if outcomes["mask_names"] != kmipkit.ProbeOutcomeNeeds ||
		outcomes["tag_names"] != kmipkit.ProbeOutcomeStandardWorks {
		t.Errorf("found %v", outcomes)
	}
	if len(result.Objects) != 1 || result.Objects[0].Remains != kmipkit.ProbeRemainsRecord {
		t.Errorf("objects %+v", result.Objects)
	}
	if result.Transcript == "" || strings.Contains(result.Transcript, "PRIVATE KEY") {
		t.Error("the transcript")
	}
	if err := kmipkit.ValidateProfile(result.Profile); err != nil {
		t.Error(err)
	}
	server.stateIs(t, options, "untouched 0 1 ")
}

func TestTheLimitsOfTheConnectionCountInAProbe(t *testing.T) {
	options := needServer(t).probeServer(t, "cosmian")
	options.Connection.MaxMessageSize, options.Connection.MaxDepth = 40, 8
	result, err := kmipkit.Probe(context.Background(), options)
	// No answer fits.
	if err != nil || result.Exit != kmipkit.ProbeExitFailed {
		t.Errorf("%+v, %v", result, err)
	}
}

func TestProbeRefusesWhatCannotBe(t *testing.T) {
	ctx := context.Background()
	// Nothing listens there: it is refused before anything is sent.
	base := func() *kmipkit.ProbeOptions {
		return &kmipkit.ProbeOptions{
			Connection: &kmipkit.Options{Host: "127.0.0.1"}, TLSPort: 1, HTTPSPort: 1,
		}
	}
	for said, change := range map[string]func(*kmipkit.ProbeOptions){
		"no options": func(o *kmipkit.ProbeOptions) { o.Connection = nil },
		"connection.port is not for a probe": func(o *kmipkit.ProbeOptions) {
			o.Connection.Port = 5696
		},
		"connection.mask_names is not for a probe": func(o *kmipkit.ProbeOptions) {
			o.Connection.MaskNames = kmipkit.MaskNamesNumber
		},
		"connection.trace is not for a probe": func(o *kmipkit.ProbeOptions) {
			o.Connection.Trace = func(kmipkit.Event) {}
		},
		"5 is not one of ProbeTransportTTLVTLS to ProbeTransportXMLHTTPS": func(o *kmipkit.ProbeOptions) {
			o.Transports = []kmipkit.ProbeTransport{5}
		},
		"vendor acme":                 func(o *kmipkit.ProbeOptions) { o.Vendor = "acme" },
		"run a/b: letters and digits": func(o *kmipkit.ProbeOptions) { o.Run = "a/b" },
		"date today: YYYY-MM-DD":      func(o *kmipkit.ProbeOptions) { o.Date = "today" },
		"Replay: ":                    func(o *kmipkit.ProbeOptions) { o.Replay = "not a transcript" },
		"a zero byte":                 func(o *kmipkit.ProbeOptions) { o.Product = "a\x00b" },
	} {
		options := base()
		change(options)
		_, err := kmipkit.Probe(ctx, options)
		if !errors.Is(err, kmipkit.StatusInvalidArgument) || !strings.Contains(err.Error(), said) {
			t.Errorf("not %q: %v", said, err)
		}
	}
	if _, err := kmipkit.Probe(ctx, nil); !errors.Is(err, kmipkit.StatusInvalidArgument) {
		t.Errorf("nil options: %v", err)
	}
	_, err := kmipkit.ProbeCleanup(ctx, base())
	if err == nil || !strings.Contains(err.Error(), "neither a ledger") {
		t.Errorf("a cleanup of nothing: %v", err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if result, err := kmipkit.ProbeCleanup(ended, base()); result != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("an ended context: %v, %v", result, err)
	}
	if _, err := kmipkit.Probe(ended, nil); !errors.Is(err, kmipkit.StatusInvalidArgument) {
		t.Errorf("nil options and an ended context: %v", err)
	}

	// A server that is not there, and a ledger that cannot be written, are
	// results.
	result, err := kmipkit.Probe(ctx, base())
	if err != nil || result.Exit != kmipkit.ProbeExitFailed || len(result.Problems) == 0 ||
		result.Profile != "" {
		t.Errorf("a server that is not there: %+v, %v", result, err)
	}
	options := base()
	options.Ledger = filepath.Join(t.TempDir(), "missing", "ledger")
	result, err = kmipkit.Probe(ctx, options)
	if err != nil || !strings.Contains(strings.Join(result.Problems, " "), "cannot write the ledger") {
		t.Errorf("no place for the ledger: %+v, %v", result, err)
	}
}

// The end of the context from another goroutine: the run ends, and what it
// had made is destroyed before Probe returns.
func TestProbeStoppedFromAnotherGoroutine(t *testing.T) {
	server := needServer(t)
	options := server.probeServer(t, "cosmian")
	ctx, cancel := context.WithCancel(context.Background())
	measuring := make(chan struct{})
	options.Progress = func(number uint64, _ string) {
		if number == 40 {
			close(measuring)
		}
	}
	go func() {
		<-measuring
		cancel()
	}()
	result, err := kmipkit.Probe(ctx, options)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error: %v", err)
	}
	if result.Exit != kmipkit.ProbeExitFailed || len(result.Objects) != 1 ||
		!strings.Contains(strings.Join(result.Problems, " "), "interrupted") {
		t.Errorf("result: %+v", result)
	}
	server.stateIs(t, options, "untouched 0 1 Create,Destroy")
}

// The end of the context at any moment, of a server slow to accept a
// connection and to make a key: before the call, while it connects, while a
// request is answered and from the progress function.
func TestProbeStoppedAtAnyMoment(t *testing.T) {
	for _, moment := range []string{"before", "connecting", "creating", "progress"} {
		t.Run(moment, func(t *testing.T) {
			server := needServer(t)
			options := server.probeServer(t, "slow")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			later := func() { time.AfterFunc(100*time.Millisecond, cancel) }
			var told []string
			options.Progress = func(_ uint64, what string) {
				told = append(told, what)
				if moment == "progress" {
					cancel()
				} else if strings.HasPrefix(what, "Create") {
					later()
				}
			}
			switch moment {
			case "before":
				cancel()
			case "connecting":
				later()
			}
			result, err := kmipkit.Probe(ctx, options)
			if !errors.Is(err, context.Canceled) || result == nil {
				t.Fatalf("%+v, %v", result, err)
			}
			if !result.Stopped || result.Exit != kmipkit.ProbeExitFailed || result.Profile != "" {
				t.Errorf("result: %+v", result)
			}
			objects, requests, state := 0, 0, "untouched 0 0"
			switch moment {
			case "creating":
				objects, requests, state = 1, len(told), "untouched 0 1 Create,Destroy"
				if !strings.HasPrefix(told[len(told)-1], "Create") {
					t.Errorf("told %v", told)
				}
			case "progress":
				requests = 1
			}
			if len(result.Objects) != objects || len(told) != requests {
				t.Errorf("made %v, told %v", result.Objects, told)
			}
			server.stateIs(t, options, state)
			if found := strings.TrimSpace(server.state(t, options)); objects == 0 && found != state {
				t.Errorf("it asked for something: %q", found)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// The command
// ---------------------------------------------------------------------------

// A context that had ended: nothing is sent.
func TestProbeCommandStoppedBefore(t *testing.T) {
	server := needServer(t)
	options := server.probeServer(t, "slow")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	code, err := kmipkit.ProbeCommand(ctx, []string{
		"--host", "127.0.0.1", "--server-name", "localhost",
		"--tls-port", fmt.Sprint(options.TLSPort), "--https-port", fmt.Sprint(options.HTTPSPort),
		"--ca", options.Connection.CAFile, "--cert", options.Connection.CertificateFile,
		"--key", options.Connection.KeyFile, "--out", t.TempDir(),
	})
	if err != nil || code != 1 {
		t.Errorf("%d, %v", code, err)
	}
	if found := strings.TrimSpace(server.state(t, options)); found != "untouched 0 0" {
		t.Errorf("it asked for something: %q", found)
	}
}

// probeProgram builds a program of this module, once for each test that
// needs it.
func probeProgram(t *testing.T, directory string) string {
	t.Helper()
	program := filepath.Join(t.TempDir(), "program")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	build := exec.Command("go", "build", "-o", program, "./"+directory)
	if said, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, said)
	}
	return program
}

// Played back, the command writes byte for byte what the Rust library gives
// for the same transcript.
func TestProbeCommandWritesTheFilesOfEveryLanguage(t *testing.T) {
	server := needServer(t)
	program := probeProgram(t, "cmd/kmipkit-probe")
	transcript, err := filepath.Abs(filepath.Join(probeTests, "transcripts", "cosmian-kms-5.30.0.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	expected, directory := t.TempDir(), t.TempDir()
	if answer := server.ask(t, "replay "+expected); answer != "replayed" {
		t.Fatal(answer)
	}
	command := exec.Command(program, "--host", "localhost", "--vendor", "cosmian",
		"--run", "interop5300", "--date", "2026-12-16", "--replay", transcript)
	command.Dir = directory
	if said, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	for _, name := range []string{"profile.yaml", "report.md"} {
		want, err := os.ReadFile(filepath.Join(expected, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(directory, "cosmian-kms-5.30.0-"+name))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not that of Rust (%v)", name, err)
		}
	}

	help, err := exec.Command(program, "--help").Output()
	if err != nil || !bytes.Contains(help, []byte("--read-only")) {
		t.Errorf("--help: %v\n%s", err, help)
	}
	said, err := exec.Command(program).CombinedOutput()
	var ended *exec.ExitError
	if !errors.As(err, &ended) || ended.ExitCode() != 1 || !bytes.Contains(said, []byte("--host")) {
		t.Errorf("no arguments: %v\n%s", err, said)
	}
}

// Ctrl-C and SIGTERM: the command cleans up and ends with 1. Killed: its
// ledger is what --cleanup needs.
func TestProbeCommandToldToEndOrKilled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no signals to send")
	}
	server := needServer(t)
	program := probeProgram(t, "cmd/kmipkit-probe")
	for _, signal := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGKILL} {
		t.Run(signal.String(), func(t *testing.T) {
			options := server.probeServer(t, "cosmian")
			directory := t.TempDir()
			arguments := []string{
				"--host", "127.0.0.1", "--server-name", "localhost",
				"--tls-port", fmt.Sprint(options.TLSPort), "--https-port", fmt.Sprint(options.HTTPSPort),
				"--ca", options.Connection.CAFile, "--cert", options.Connection.CertificateFile,
				"--key", options.Connection.KeyFile, "--out", directory,
			}
			var said bytes.Buffer
			command := exec.Command(program, arguments...)
			command.Stderr = &said
			if err := command.Start(); err != nil {
				t.Fatal(err)
			}
			// The ledger has the key once the server has answered with it.
			end := time.Now().Add(time.Minute)
			for made := false; !made; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatal("it made nothing")
				}
				ledgers, _ := filepath.Glob(filepath.Join(directory, "*.ledger"))
				for _, ledger := range ledgers {
					text, _ := os.ReadFile(ledger)
					made = made || bytes.Contains(text, []byte("fake-"))
				}
			}
			if err := command.Process.Signal(signal); err != nil {
				t.Fatal(err)
			}
			if signal != syscall.SIGKILL {
				// As many times as wanted: the cleanup is not cut.
				for range 5 {
					time.Sleep(10 * time.Millisecond)
					_ = command.Process.Signal(signal)
				}
			}
			_ = command.Wait()
			code := command.ProcessState.ExitCode()
			if signal == syscall.SIGKILL {
				if code != -1 {
					t.Errorf("killed, it ended with %d", code)
				}
				server.stateIs(t, options, "untouched 1 0 ")
				cleaned, err := exec.Command(program, append(arguments, "--cleanup")...).CombinedOutput()
				if err != nil {
					t.Fatalf("%v\n%s", err, cleaned)
				}
			} else if code != 1 || !strings.Contains(said.String(), "interrupted") {
				t.Errorf("it ended with %d: %s", code, said.String())
			}
			server.stateIs(t, options, "untouched 0 1 ")
		})
	}
}

// probeExample is the example, to run in a folder of its own.
func probeExample(t *testing.T, options *kmipkit.ProbeOptions) *exec.Cmd {
	t.Helper()
	command := exec.Command(probeProgram(t, "examples/probe"))
	command.Dir = t.TempDir()
	command.Env = append(os.Environ(),
		"KMIP_HOST=localhost",
		"KMIP_PORT="+fmt.Sprint(options.TLSPort),
		"KMIP_HTTPS_PORT="+fmt.Sprint(options.HTTPSPort),
		"KMIP_CA="+options.Connection.CAFile,
		"KMIP_CERT="+options.Connection.CertificateFile,
		"KMIP_KEY="+options.Connection.KeyFile,
	)
	return command
}

// A run that only reads leaves the ledger of an earlier one, which says what
// that one left on the server.
func TestProbeExampleLeavesTheLedgerOfAnother(t *testing.T) {
	options := needServer(t).probeServer(t, "cosmian")
	command := probeExample(t, options)
	command.Env = append(command.Env, "KMIP_PROBE_READ_ONLY=1")
	ledger := filepath.Join(command.Dir, "kmipkit-probe.ledger")
	if err := os.WriteFile(ledger, []byte("an earlier run"), 0o600); err != nil {
		t.Fatal(err)
	}
	if said, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	if _, err := os.Stat(ledger); err != nil {
		t.Error(err)
	}
}

// The example, told to end while it connects: it says so.
func TestProbeExampleInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no signals to send")
	}
	server := needServer(t)
	options := server.probeServer(t, "slow")
	command := probeExample(t, options)
	var said bytes.Buffer
	command.Stdout, command.Stderr = &said, &said
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	// The ledger is there once the run has begun.
	end := time.Now().Add(time.Minute)
	for {
		if _, err := os.Stat(filepath.Join(command.Dir, "kmipkit-probe.ledger")); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("it did not begin")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = command.Process.Signal(os.Interrupt)
	_ = command.Wait()
	if code := command.ProcessState.ExitCode(); code != 1 || !strings.Contains(said.String(), "interrupted") {
		t.Errorf("it ended with %d: %s", code, said.String())
	}
}

func TestProbeExample(t *testing.T) {
	server := needServer(t)
	options := server.probeServer(t, "cosmian")
	command := probeExample(t, options)
	said, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	for _, line := range []string{"Cosmian KMS 5.30.0", "  mask_names: number", "and destroyed it\n"} {
		if !bytes.Contains(said, []byte(line)) {
			t.Errorf("not %q in:\n%s", line, said)
		}
	}
	profile, err := os.ReadFile(filepath.Join(command.Dir, "profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := kmipkit.ValidateProfile(string(profile)); err != nil {
		t.Error(err)
	}
	if ledgers, _ := filepath.Glob(filepath.Join(command.Dir, "*.ledger")); len(ledgers) != 0 {
		t.Errorf("it left %v", ledgers)
	}
	server.stateIs(t, options, "untouched 0 1 ")
}

func TestTheOptionsOfTheProbePrintNoSecret(t *testing.T) {
	options := kmipkit.ProbeOptions{Connection: &kmipkit.Options{Host: "localhost", Password: marker,
		KeyPassphrase: marker, PKCS12Password: marker, KeyPEM: kmipkit.Secret(marker), PKCS12: kmipkit.Secret(marker),
		HTTPSPath: "/kmip?token=" + marker, Credentials: []*kmipkit.Item{secretItem()}}}
	mustNotLeak(t, "ProbeOptions", options)
	mustNotLeak(t, "*ProbeOptions", &options)
}
