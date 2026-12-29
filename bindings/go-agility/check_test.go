package agility_test

// What a KMS can do of a policy: asked by the program, by a central server
// and through its state folder.

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

const asked = `format: 1
name: asked
recipes:
  dek:
    object_type: Symmetric Key
    attributes: {Cryptographic Algorithm: AES, Cryptographic Length: 256}
  signing:
    object_type: Key Pair
    attributes: {Cryptographic Algorithm: ML-DSA-65}
`

func TestEachReportHasItsJSON(t *testing.T) {
	const report = `{"kmip":"2.1","measured":null,"recipes":[],"server":"a <b> & c"}`
	text := `{"cn":"a","connection":1,"trouble":false,"outcome":{"state":"checked","connections":[` +
		strings.Replace(report, `,"recipes"`, `,"name":"main","recipes"`, 1) + `]}}`
	var answer agility.CheckAnswer
	check(t, json.Unmarshal([]byte(text), &answer))
	if answer.JSON != text || answer.CN != "a" || answer.Outcome.Connections[0].Report.JSON != report {
		t.Errorf("%+v %+v", answer, answer.Outcome.Connections[0].Report)
	}
	text = `{"number":1,"identity":"CN=a","address":null,"connected":true,"listening":false,"policies":null,"deliveries":[]}`
	var client agility.ClientReport
	check(t, json.Unmarshal([]byte(text), &client))
	if client.JSON != text || client.Number != 1 || !client.Connected {
		t.Errorf("%+v", client)
	}
}

// The fake server does not say what it is: AES is not known, and KMIP 2.1
// does not have ML-DSA-65.
func checkReport(t *testing.T, report *agility.KMSReport) {
	t.Helper()
	if report == nil || report.Version != kmipkit.Version21 || report.Measured != nil || len(report.Recipes) != 2 {
		t.Fatalf("report %+v", report)
	}
	dek, signing := report.Recipes[0], report.Recipes[1]
	if dek.Recipe != "dek" || dek.Can != agility.CapabilityUnknown || dek.Why == "" ||
		signing.Recipe != "signing" || signing.Can != agility.CapabilityNo || signing.Why == "" {
		t.Fatalf("recipes %+v", report.Recipes)
	}
}

// The Query names no key: it is not waited for.
func TestCommonAgilityCancelledCheckEndsItsRequest(t *testing.T) {
	policy := must(agility.PolicyFromYAML(asked))
	defer policy.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan struct{})
	pool := must(kmipkit.NewAsyncPool(needServer(t).options(func(*kmipkit.Item) kmipkit.Verdict {
		cancel()
		select {
		case <-ended:
		case <-time.After(20 * time.Second):
		}
		return kmipkit.Send()
	}), 1))
	defer pool.Close()
	_, err := policy.CheckAsync(ctx, pool)
	close(ended)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

// The answer of a Query the program sent itself says the same.
func TestAnAnswerTheProgramHas(t *testing.T) {
	ctx, s := context.Background(), needServer(t)
	policy := must(agility.PolicyFromYAML(asked))
	defer policy.Close()
	client := must(kmipkit.Connect(s.options(nil)))
	defer client.Close()
	pool := must(kmipkit.NewAsyncPool(s.options(nil), 1))
	defer pool.Close()
	answer := must(pool.SendRaw(ctx, &kmipkit.QueryRequest{QueryFunctions: agility.CheckAsks()}, nil))
	report := must(policy.CheckAnswer(answer, pool.Version()))
	checkReport(t, report)
	if sent := must(policy.Check(ctx, client)); !reflect.DeepEqual(sent, report) {
		t.Fatalf("%+v is not %+v", report, sent)
	}
	if sent := must(policy.CheckAsync(ctx, pool)); !reflect.DeepEqual(sent, report) {
		t.Fatalf("over the pool: %+v is not %+v", report, sent)
	}
	if _, err := policy.CheckAsync(ctx, nil); kindOf(err) != agility.StatusInvalidArgument {
		t.Fatalf("no pool: %v", err)
	}
	// The version is that of the call.
	if newer := must(policy.CheckAnswer(answer, kmipkit.Version30)); newer.Version != kmipkit.Version30 {
		t.Fatalf("over KMIP 3.0: %+v", newer)
	}
	var failure *agility.Error
	if _, err := policy.CheckAnswer(kmipkit.Text(kmipkit.TagNameValue, "x"), kmipkit.Version21); !errors.As(err, &failure) {
		t.Fatalf("not an answer: %v", err)
	}
	if _, err := policy.CheckAnswer(nil, kmipkit.Version21); !is(err, agility.StatusInvalidArgument) {
		t.Fatalf("no answer: %v", err)
	}
	policy.Close()
	if _, err := policy.CheckAnswer(answer, kmipkit.Version21); !errors.Is(err, agility.ErrClosed) {
		t.Fatalf("a closed policy: %v", err)
	}
}

func TestWhetherAKMSCanMakeTheKeys(t *testing.T) {
	s := needServer(t)
	folder := t.TempDir()
	central, store := centralAndStore(t, folder)
	kms, gone := s.connection(s.port), s.connection(1) // nothing listens on port 1

	policy := must(agility.PolicyFromYAML(asked))
	defer policy.Close()
	client := must(kmipkit.Connect(s.options(nil)))
	defer client.Close()
	checkReport(t, must(policy.Check(context.Background(), client)))
	// The request passes the hook of the client, and its error is the client's.
	check(t, client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Refuse("not now") }))
	if _, err := policy.Check(context.Background(), client); !errors.Is(err, kmipkit.StatusRefused) || kindOf(err) != 0 {
		t.Fatalf("refused by the hook: %v", err)
	}
	// A policy closed meanwhile is checked to the end; a closed one sends nothing.
	closed, sent := must(agility.PolicyFromYAML(asked)), 0
	check(t, client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict {
		sent++
		closed.Close()
		return kmipkit.Send()
	}))
	checkReport(t, must(closed.Check(context.Background(), client)))
	if _, err := closed.Check(context.Background(), client); !errors.Is(err, agility.ErrClosed) || sent != 1 {
		t.Fatalf("a closed policy: %v, %d sent", err, sent)
	}

	guard := must(store.Guard(agility.ModeEnforce))
	defer guard.Close()
	// The program listens a moment after its first guard is made.
	var answers []agility.CheckAnswer
	for range 100 {
		answers = must(central.Check(asked, "client", 10*time.Second))
		if len(answers) != 1 || answers[0].Outcome.State != agility.CheckNotConnected {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(answers) != 1 || answers[0].Outcome.State != agility.CheckNoConnections || answers[0].HasTrouble {
		t.Fatalf("none registered: %+v", answers)
	}

	check(t, store.CheckWith("main", kms))
	check(t, store.CheckWith("gone", gone))
	for _, answers := range [][]agility.CheckAnswer{
		must(central.Check(asked, "cli*", 10*time.Second)),
		must(agility.CheckWithServer(filepath.Join(folder, ".state"), asked, "*", 10*time.Second)),
	} {
		if len(answers) != 1 || answers[0].CN != "client" || answers[0].Connection == 0 || !answers[0].HasTrouble ||
			answers[0].Outcome.State != agility.CheckDone || len(answers[0].Outcome.Connections) != 2 {
			t.Fatalf("answers %+v", answers)
		}
		first, second := answers[0].Outcome.Connections[0], answers[0].Outcome.Connections[1]
		if first.Name != "main" || first.Failure != "" || second.Name != "gone" || second.Failure != "could not connect, or the connection was lost" || second.Report != nil {
			t.Fatalf("connections %+v", answers[0].Outcome.Connections)
		}
		checkReport(t, first.Report)
	}
	// A function gives the connection of each check: the host, and whether there is one.
	const secret = "hunter2"
	var calls, ended atomic.Int32
	slow := make(chan struct{})
	check(t, store.CheckWithFunc("gone", func() (agility.Connection, error) {
		switch calls.Add(1) {
		case 1:
			return gone, nil
		case 2:
			return kms, nil
		case 3:
			return kms, errors.New(secret)
		}
		close(slow)
		time.Sleep(500 * time.Millisecond)
		ended.Add(1)
		return kms, nil
	}))
	// Not what the program says of it: that is its own.
	for _, failure := range []string{"could not connect, or the connection was lost", "",
		"the connection's settings are not valid"} {
		answers := must(central.Check(asked, "client", 10*time.Second))
		if found := answers[0].Outcome.Connections[1]; found.Failure != failure {
			t.Fatalf("%q is not %q", found.Failure, failure)
		}
	}
	// Replaced while it runs: that waits, and it is called no more.
	must(central.Check(asked, "client", 100*time.Millisecond))
	<-slow
	if ended.Load() != 0 {
		t.Fatal("it did not wait")
	}
	check(t, store.CheckWith("gone", gone))
	if ended.Load() != 1 {
		t.Fatal("replaced while it runs")
	}

	if none := must(central.Check(asked, "nobody", 0)); len(none) != 0 {
		t.Fatalf("nobody: %+v", none)
	}

	// What cannot be asked.
	state := filepath.Join(folder, ".state")
	for what, want := range map[string]struct {
		kind agility.Status
		call func() error
	}{
		"a policy that is not valid": {agility.StatusInvalidPolicy, func() error {
			_, err := central.Check("format: 2\n", "*", time.Second)
			return err
		}},
		"the same, through the state folder": {agility.StatusFailed, func() error {
			_, err := agility.CheckWithServer(state, "format: 2\n", "*", 2*time.Second)
			return err
		}},
		"a negative wait": {agility.StatusInvalidArgument, func() error {
			_, err := central.Check(asked, "*", -time.Second)
			return err
		}},
		"a negative wait, through the state folder": {agility.StatusInvalidArgument, func() error {
			_, err := agility.CheckWithServer(state, asked, "*", -time.Second)
			return err
		}},
		"a name with a zero byte": {agility.StatusInvalidArgument, func() error {
			return store.CheckWith("main\x00", kms)
		}},
		"a Common Name with a zero byte": {agility.StatusInvalidArgument, func() error {
			_, err := central.Check(asked, "\x00", time.Second)
			return err
		}},
		"a connection without a certificate": {agility.StatusInvalidArgument, func() error {
			return store.CheckWith("bare", agility.Connection{Host: "localhost"})
		}},
		"no client": {agility.StatusInvalidArgument, func() error {
			_, err := policy.Check(context.Background(), nil)
			return err
		}},
	} {
		if err := want.call(); kindOf(err) != want.kind {
			t.Errorf("%s: %v", what, err)
		}
	}
}
