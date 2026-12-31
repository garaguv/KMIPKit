package kmipkit_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The events of a call carry the context it was given, or that of WithContext:
// what the span of a call has its parent from (docs/go/telemetry.md).

type taskKey struct{}

// task is a context with a name, which taskOf reads.
func task(name string) context.Context {
	return context.WithValue(context.Background(), taskKey{}, name)
}

func taskOf(ctx context.Context) string {
	if ctx == nil {
		return "none"
	}
	return fmt.Sprint(ctx.Value(taskKey{}))
}

// told are the calls told to a trace since the last look, each with its task.
type told struct {
	mu    sync.Mutex
	calls []string
	waits []string
	other map[string]int
}

func (o *told) trace(event kmipkit.Event) {
	o.mu.Lock()
	defer o.mu.Unlock()
	of := taskOf(event.Context)
	switch event.Kind {
	case kmipkit.EventCall:
		failed := ""
		if event.ErrorKind != 0 {
			failed = " " + event.ErrorKind.String()
		}
		o.calls = append(o.calls, of+": "+event.Operation+failed)
	case kmipkit.EventPoolWaited:
		o.waits = append(o.waits, of)
	default:
		if o.other == nil {
			o.other = map[string]int{}
		}
		o.other[of]++
	}
}

func (o *told) taken() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	calls := o.calls
	o.calls = nil
	return calls
}

// all checks that there were calls, all of them of the task.
func (o *told) all(t *testing.T, what, name string) {
	t.Helper()
	calls := o.taken()
	expect(t, len(calls) > 0, what+": no call was told")
	for _, call := range calls {
		if want := name + ": "; len(call) < len(want) || call[:len(want)] != want {
			t.Errorf("%s: %q is not of %q", what, call, name)
		}
	}
}

func TestTheEventsOfACallHaveItsContext(t *testing.T) {
	s := needServer(t)
	events := &told{}
	options := s.options()
	options.Trace = events.trace
	client := s.connect(t, options)
	view := client.WithContext(task("view"))
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	batch := func(client *kmipkit.Client) *kmipkit.Batch {
		b := client.NewBatch()
		added(b.Add(query, nil))
		return b
	}
	raw := func(client *kmipkit.Client, ctx context.Context) error {
		_, err := client.SendRaw(ctx, query, nil)
		return err
	}
	vendor := func(client *kmipkit.Client, ctx context.Context) error {
		_, err := client.SendOperation(ctx, 0x80000001, nil, nil)
		return err
	}
	together := func(client *kmipkit.Client, ctx context.Context) error {
		_, err := batch(client).Send(ctx)
		return err
	}
	retired := func(client *kmipkit.Client, ctx context.Context) error {
		made, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
		if err != nil {
			return err
		}
		reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
		_, err = client.Retire(ctx, made.UniqueIdentifier, reason)
		return err
	}
	for name, call := range map[string]func(*kmipkit.Client, context.Context) error{
		"send":  func(client *kmipkit.Client, ctx context.Context) error { return client.Send(ctx, query, nil) },
		"raw":   raw,
		"batch": together, "retire": retired, "operation": vendor,
	} {
		expect(t, call(client, task("given")) == nil, name)
		events.all(t, name+" with a context", "given")
		expect(t, call(client, nil) == nil, name)
		events.all(t, name+" without one", "none")
		expect(t, call(view, nil) == nil, name)
		events.all(t, name+" of a view", "view")
		// The one given to the call wins.
		expect(t, call(view, task("given")) == nil, name)
		events.all(t, name+" of a view with a context", "given")
		expect(t, call(view.WithContext(task("again")), nil) == nil, name)
		events.all(t, name+" of a view of a view", "again")
	}
	// Every event of the call, not only its end.
	expect(t, events.other["given"] > 0 && events.other["view"] > 0, fmt.Sprint("others: ", events.other))

	// One that ended sends nothing; the client goes on.
	ended, cancel := context.WithCancel(task("ended"))
	cancel()
	of := client.WithContext(ended)
	expect(t, errors.Is(of.Send(nil, query, nil), context.Canceled), "ended")
	_, err := of.DetectProfile()
	expect(t, errors.Is(err, context.Canceled), "ended, without a context of its own")
	expect(t, len(events.taken()) == 0, "nothing sent")
	expect(t, of.Send(task("given"), query, nil) == nil, "the one given wins")
	events.all(t, "ended view", "given")
	expect(t, together(of, task("given")) == nil, "a batch made by it too")
	events.all(t, "batch of an ended view", "given")

	// Many goroutines, each with its view of the one client.
	var wait sync.WaitGroup
	for i := range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := client.WithContext(task(fmt.Sprint(i))).Send(nil, query, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	wait.Wait()
	seen := map[string]bool{}
	for _, call := range events.taken() {
		seen[call] = true
	}
	expect(t, len(seen) == 20, fmt.Sprint("each its own: ", seen))

	// A view closes the client it is of.
	expect(t, view.Close() == nil && client.Closed() && view.Closed(), "closed")
	expect(t, client.Send(nil, query, nil) != nil, "a closed client")
}

func TestTheCallsOfWhatTakesAClientHaveItsContext(t *testing.T) {
	s := needServer(t)
	events := &told{}
	view := task("view")

	options := acmeOptions(s)
	options.Trace = events.trace
	client := s.connect(t, options)
	envelope := newEnvelope(t, kmsKey(t, client))
	index := newIndexKey(t, envelope, client)
	events.taken()
	sealed, err := envelope.Seal(client.WithContext(view), []byte("data"), nil)
	expect(t, err == nil, "seal")
	events.all(t, "seal", "view")
	expect(t, envelope.OpenStream(client.WithContext(view), bytes.NewReader(sealed), io.Discard, nil) == nil, "open")
	events.all(t, "open", "view")
	_, err = kmipkit.OpenBlindIndex(envelope, client.WithContext(view), index, []byte("a.b"))
	expect(t, err == nil, "blind index")
	events.all(t, "blind index", "view")
	_, err = client.WithContext(view).DetectProfile()
	expect(t, err == nil, "detect")
	events.all(t, "detect", "view")

	_, signer := signingClient(t)
	expect(t, signer.SetTrace(events.trace) == nil, "trace")
	private, public := signingPair(t, signer, kmipkit.CryptographicAlgorithmEC, 256)
	events.taken()
	key, err := kmipkit.ReadJWSKey(signer.WithContext(view), kmipkit.TextID(public), "")
	expect(t, err == nil, "read")
	events.all(t, "read a key of JWS", "view")
	_, err = key.Sign(signer.WithContext(view), kmipkit.TextID(private), []byte("a.b"))
	expect(t, err == nil, "sign")
	events.all(t, "sign a JWS", "view")

	w, port, cloud := wrappingServer(t, "well")
	wrapper, wrapped := wrappingClient(t, w, port)
	expect(t, wrapper.SetTrace(events.trace) == nil, "trace")
	_, err = kmipkit.BYOKWrap(wrapper.WithContext(view), kmipkit.TextID(wrapped), kmipkit.CloudAWS, cloud, "")
	expect(t, err == nil, "wrap")
	events.all(t, "wrap for a cloud", "view")

	x, from, to := transferServers(t, "import")
	source, target := connectTo(t, x, from), connectTo(t, x, to)
	expect(t, source.SetTrace(events.trace) == nil && target.SetTrace(events.trace) == nil, "trace")
	for i, of := range [][2]*kmipkit.Client{
		{source.WithContext(view), target},
		{source, target.WithContext(view)},
		{source.WithContext(view), target.WithContext(task("other"))},
	} {
		_, err = kmipkit.Transfer(of[0], of[1], "old", filepath.Join(t.TempDir(), "journal"), &kmipkit.TransferOptions{
			Everything:          true,
			WrappingKeyInSource: kmipkit.TextID("kek-source"), WrappingKeyInTarget: kmipkit.TextID("kek-target"), DryRun: true})
		expect(t, err == nil, fmt.Sprint("transfer: ", err))
		events.all(t, fmt.Sprint("transfer ", i), "view")
	}
}

func TestTheCallsOfAPoolHaveTheirContext(t *testing.T) {
	s := needServer(t)
	events := &told{}
	options := s.options()
	options.Trace = events.trace
	options.PoolWait = 50 * time.Millisecond
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	expect(t, pool.Send(task("given"), query, nil) == nil, "given")
	events.all(t, "send", "given")
	view := pool.WithContext(task("view"))
	expect(t, view.Send(nil, query, nil) == nil, "view")
	events.all(t, "send of a view", "view")
	lent, err := view.Acquire(nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, lent.Send(nil, query, nil) == nil, "lent")
	events.all(t, "send of what a view lends", "view")
	// The wait for a connection is of the call that waits.
	_, err = pool.Acquire(task("waits"))
	expect(t, kindOf(err) == kmipkit.StatusPoolTimeout, "waits")
	_, err = view.Acquire(nil)
	expect(t, kindOf(err) == kmipkit.StatusPoolTimeout, "waits")
	expect(t, fmt.Sprint(events.waits) == "[waits view]", fmt.Sprint("waits: ", events.waits))
	lent.Close()

	// The view does not leave its context on the connection it gave back.
	expect(t, pool.Send(nil, query, nil) == nil, "none")
	events.all(t, "send without one", "none")
	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err = pool.WithContext(ended).TryAcquire()
	expect(t, errors.Is(err, context.Canceled), "ended")
	// The mistakes of a view are those of what it is a view of.
	err = view.Send(nil, &kmipkit.CreateRequest{}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && !errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
	expect(t, view.Close() == nil && pool.Closed() && view.Closed(), "closed")
	expect(t, errors.Is(view.Send(nil, query, nil), kmipkit.ErrClosed), "used after its Close")
}

func TestTheCallsOfASigningKeyHaveItsContext(t *testing.T) {
	s, port := signingServer(t)
	events := &told{}
	options := s.options()
	options.Trace = events.trace
	_, _ = fmt.Sscan(port, &options.Port)
	pool, err := kmipkit.NewPool(options, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	private, public := signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmEC, 256)
	events.taken()
	reading, cancel := context.WithCancel(task("read"))
	key, err := kmipkit.ReadSigningKey(pool.WithContext(reading), kmipkit.TextID(private), kmipkit.TextID(public))
	if err != nil {
		t.Fatal(err)
	}
	events.all(t, "read", "read")
	cancel()
	digest := sha256.Sum256([]byte("message"))
	// The key outlives the context it was read with.
	_, err = key.Sign(nil, digest[:], crypto.SHA256)
	expect(t, err == nil, fmt.Sprint("sign: ", err))
	events.all(t, "sign", "none")
	_, err = key.WithContext(task("view")).Sign(nil, digest[:], crypto.SHA256)
	expect(t, err == nil, fmt.Sprint("sign: ", err))
	events.all(t, "sign of a view", "view")
	pool.Close()
	_, err = key.WithContext(task("view")).Sign(nil, digest[:], crypto.SHA256)
	expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint("the pool is closed: ", err))
	expect(t, (&kmipkit.SigningKey{}).WithContext(ctx) != nil, "a key that was not read")
}
