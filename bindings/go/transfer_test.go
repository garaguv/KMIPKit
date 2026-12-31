package kmipkit_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The objects of a server moved to another (docs/transfer.md), between two of the
// test server.

// transferServers starts a source, with objects to move, and a target that has
// Import ("import") or not ("register"), and gives their ports.
func transferServers(t *testing.T, how string) (*testServer, string, string) {
	t.Helper()
	s := needServer(t)
	answer := strings.Fields(s.ask(t, "transfer "+how))
	return s, answer[1], answer[2]
}

func connectTo(t *testing.T, s *testServer, port string) *kmipkit.Client {
	t.Helper()
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options := s.options()
	options.Port = uint16(number)
	return s.connect(t, options)
}

func transferred(t *testing.T, report *kmipkit.TransferReport, id string) kmipkit.TransferredObject {
	t.Helper()
	for _, object := range report.Objects {
		if object.SourceID == id {
			return object
		}
	}
	t.Fatalf("%s is not in the report:\n%s", id, report.Text)
	return kmipkit.TransferredObject{}
}

func TestTheObjectsAreMoved(t *testing.T) {
	for how, way := range map[string]kmipkit.TransferWay{
		"import": kmipkit.TransferImport, "register": kmipkit.TransferRegister,
	} {
		s, from, to := transferServers(t, how)
		source, target := connectTo(t, s, from), connectTo(t, s, to)
		journal := filepath.Join(t.TempDir(), "old.journal")
		run := func(options kmipkit.TransferOptions) *kmipkit.TransferReport {
			t.Helper()
			options.WrappingKeyInSource, options.WrappingKeyInTarget = kmipkit.TextID("kek-source"), kmipkit.TextID("kek-target")
			report, err := kmipkit.Transfer(source, target, "old", journal, &options)
			if err != nil {
				t.Fatalf("%s: %v", how, err)
			}
			return report
		}

		rehearsal := run(kmipkit.TransferOptions{DryRun: true, Everything: true})
		if got := transferred(t, rehearsal, "aes").Outcome; got != kmipkit.TransferWouldMove || !rehearsal.DryRun {
			t.Errorf("%s: %v", how, got)
		}
		if _, err := os.Stat(journal); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: a rehearsal wrote the journal: %v", how, err)
		}
		if got := s.ask(t, "holds "+to); got != "holds 1" {
			t.Errorf("%s: a rehearsal: %s", how, got)
		}

		report := run(kmipkit.TransferOptions{Everything: true})
		if report.Source != "old" || report.Stopped != "" || report.Complete {
			t.Errorf("%s: %+v", how, report)
		}
		aes := transferred(t, report, "aes")
		if aes.Outcome != kmipkit.TransferMoved || aes.Way != way || aes.Material != kmipkit.TransferWrapped ||
			aes.ObjectType != "Symmetric Key" || len(aes.Compared) < 4 {
			t.Errorf("%s: %+v", how, aes)
		}
		if got := transferred(t, report, "rsa-public").Material; got != kmipkit.TransferPublic {
			t.Errorf("%s: %v", how, got)
		}
		hsm := transferred(t, report, "hsm-only")
		if hsm.Outcome != kmipkit.TransferNotMoved || hsm.TargetID != "" || hsm.Way != 0 || hsm.Reason == "" ||
			!strings.Contains(report.Text, hsm.Reason) {
			t.Errorf("%s: %+v", how, hsm)
		}
		if !strings.Contains(report.CSV, "\r\naes,"+aes.TargetID+",Symmetric Key,") ||
			!strings.Contains(report.JSON, `"outcome": "moved"`) {
			t.Errorf("%s: %s\n%s", how, report.CSV, report.JSON)
		}

		held := s.ask(t, "holds "+to)
		again := run(kmipkit.TransferOptions{Only: []string{"aes"}})
		if got := transferred(t, again, "aes").Outcome; got != kmipkit.TransferAlreadyThere || !again.Complete {
			t.Errorf("%s: again: %v", how, got)
		}
		if got := s.ask(t, "holds "+to); got != held {
			t.Errorf("%s: again: %s, not %s", how, got, held)
		}
		none := run(kmipkit.TransferOptions{Only: []string{}})
		if len(none.Objects) != 0 {
			t.Errorf("%s: a list of none moved %d", how, len(none.Objects))
		}
		if !slices.Contains(none.Notes, "no object was chosen, so nothing is moved") {
			t.Errorf("%s: a list of none does not say so: %q", how, none.Notes)
		}
	}
}

func TestWhatNoObjectCanGoWithoutIsAnError(t *testing.T) {
	s, from, to := transferServers(t, "import")
	source, target := connectTo(t, s, from), connectTo(t, s, to)
	journal := filepath.Join(t.TempDir(), "old.journal")
	all := &kmipkit.TransferOptions{Everything: true}
	for _, wrong := range []struct {
		name    string
		target  *kmipkit.Client
		options *kmipkit.TransferOptions
		kind    kmipkit.Status
	}{
		{"a b", target, all, kmipkit.StatusConfiguration},
		{"old", source, all, kmipkit.StatusInvalidArgument},
		{"old", nil, all, kmipkit.StatusInvalidArgument},
		{"old", target, &kmipkit.TransferOptions{Everything: true, WrappingKeyInSource: kmipkit.TextID("aes")}, kmipkit.StatusInvalidArgument},
		{"old", target, &kmipkit.TransferOptions{Everything: true, WrappingKeyInSource: kmipkit.ReferenceID("aes"), WrappingKeyInTarget: kmipkit.TextID("kek-target")},
			kmipkit.StatusInvalidArgument},
		// Two texts that are empty are not no key.
		{"old", target, &kmipkit.TransferOptions{Everything: true, WrappingKeyInSource: kmipkit.TextID(""), WrappingKeyInTarget: kmipkit.TextID(""), AllowClearMaterial: true},
			kmipkit.StatusConfiguration},
		{"old", target, &kmipkit.TransferOptions{Everything: true, WrappingKeyInSource: kmipkit.TextID("aes"), WrappingKeyInTarget: kmipkit.TextID("kek-target")},
			kmipkit.StatusConfiguration},
	} {
		report, err := kmipkit.Transfer(source, wrong.target, wrong.name, journal, wrong.options)
		if kind := kindOf(err); kind != wrong.kind || report != nil {
			t.Errorf("%v: %v", err, kind)
		}
	}
}

// TestTransfersInOppositeDirections: two at once do not wait for each other.
func TestTransfersInOppositeDirections(t *testing.T) {
	s, from, to := transferServers(t, "import")
	a, b := connectTo(t, s, from), connectTo(t, s, to)
	done := make(chan error)
	for _, clients := range [][2]*kmipkit.Client{{a, b}, {b, a}} {
		go func() {
			for range 5000 {
				// A name that is refused, before anything is asked.
				if _, err := kmipkit.Transfer(clients[0], clients[1], "a b", "old.journal", &kmipkit.TransferOptions{Everything: true}); kindOf(err) != kmipkit.StatusConfiguration {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Minute):
			// And not a failure: the cleanups close the clients, which would wait too.
			fmt.Fprintln(os.Stderr, "the transfers wait for each other")
			os.Exit(1)
		}
	}
}

// calling is a transport that calls a function in each exchange.
type calling struct {
	loopBack
	call func()
}

func (c *calling) Exchange(request []byte) ([]byte, error) {
	c.call()
	return c.loopBack.Exchange(request)
}

// TestATransferInACallbackOfAClient is refused at once, and does not wait for
// the other client, whichever is the first to be taken.
func TestATransferInACallbackOfAClient(t *testing.T) {
	var transports [2]*calling
	var clients [2]*kmipkit.Client
	for n := range clients {
		transports[n] = &calling{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		client, err := kmipkit.ClientOver(transports[n], kmipkit.Version21)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clients[n] = client
	}
	for in := range clients {
		held, done, answered := make(chan struct{}), make(chan struct{}), make(chan struct{})
		transports[1-in].call = func() {
			close(held)
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Error("it waits for the other client")
			}
		}
		transports[in].call = func() {
			for from := range clients {
				_, err := kmipkit.Transfer(clients[from], clients[1-from], "old", "old.journal", nil)
				if kindOf(err) != kmipkit.StatusInvalidArgument || !strings.Contains(err.Error(), "is in a call") {
					t.Errorf("not refused: %v", err)
				}
			}
			close(done)
		}
		go func() {
			defer close(answered)
			if _, err := clients[1-in].Query(ctx, &kmipkit.QueryRequest{}); err != nil {
				t.Error(err)
			}
		}()
		<-held
		if _, err := clients[in].Query(ctx, &kmipkit.QueryRequest{}); err != nil {
			t.Error(err)
		}
		<-answered
	}
}

func TestTheExampleMovesAKey(t *testing.T) {
	s, from, to := transferServers(t, "import")
	dir := t.TempDir()
	if out, err := goCommand(t, "", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/transfer").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "transfer", "KMIP_HOST=localhost", "KMIP_PORT="+from, "KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"), "KMIP_KEY="+s.file("client.key"), "KMIP_TARGET_PORT="+to,
		"KMIP_WRAPPING_KEY=kek-source", "KMIP_TARGET_WRAPPING_KEY=kek-target").Output()
	if err != nil || !strings.Contains(string(out), "1 would move") || !strings.Contains(string(out), "1 moved") {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := s.ask(t, "holds "+to); got != "holds 1" {
		t.Error(got)
	}
}
