//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func userCredential(name string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeUsernameAndPassword),
		kmipkit.Structure(kmipkit.TagCredentialValue, kmipkit.Text(kmipkit.TagUsername, name)))
}

func openAsync(t *testing.T, options *kmipkit.Options, size int) *kmipkit.AsyncPool {
	t.Helper()
	pool, err := kmipkit.NewAsyncPool(options, size)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func overAsync(t *testing.T, transport kmipkit.Transport, version kmipkit.Version) *kmipkit.AsyncPool {
	t.Helper()
	pool, err := kmipkit.AsyncPoolOver(transport, version)
	if err != nil {
		t.Fatalf("asynchronous pool over: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

// What is changed on the pool is in the next request the server reads.
func TestAnAsyncPoolIsChangedWhileItIsUsed(t *testing.T) {
	s := needServer(t)
	pool := openAsync(t, echoOptions(s, kmipkit.EncodingJSON), 2)
	expect(t, !strings.Contains(sent(t, pool, nil), "anastasia"), "no credential yet")
	expect(t, pool.AddCredential(userCredential("anastasia")) == nil, "add")
	contains(t, sent(t, pool, nil), "anastasia")
	for _, expected := range []bool{true, false} {
		removed, err := pool.RemoveCredential(userCredential("anastasia"))
		expect(t, removed == expected && err == nil, fmt.Sprint("remove: ", removed, err))
	}
	expect(t, !strings.Contains(sent(t, pool, nil), "anastasia"), "removed")
	expect(t, pool.AddCredential(nil) != nil, "no credential")

	contains(t, sent(t, pool, nil), maskNames)
	expect(t, pool.SetSettings(kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber}) == nil, "settings")
	contains(t, sent(t, pool, nil), maskNumber)
	expect(t, pool.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}) == nil, "unreadable")
	settings, err := pool.Settings()
	expect(t, err == nil && settings == kmipkit.Settings{MaskNames: kmipkit.MaskNamesNumber,
		UnreadableAttributes: kmipkit.UnreadableAttributesKeep}, fmt.Sprint("settings: ", settings, err))
	expect(t, errors.Is(pool.SetSettings(kmipkit.Settings{TextReading: 7}), kmipkit.StatusInvalidArgument), "wrong setting")

	// The names of a vendor are written once it is told.
	tag, _ := kmipkit.VendorTag(cosmianKMS, "CertificateAttributes")
	vendors := &kmipkit.CallOptions{Extensions: []*kmipkit.Item{kmipkit.Structure(tag)},
		ExtensionNames: kmipkit.ExtensionNamesByName}
	expect(t, !strings.Contains(sent(t, pool, vendors), "CertificateAttributes"), "vendor not told yet")
	expect(t, pool.AddVendor(kmipkit.Vendor{Product: cosmianKMS}) == nil, "vendor")
	contains(t, sent(t, pool, vendors), "CertificateAttributes")
	expect(t, pool.AddVendor(kmipkit.Vendor{Product: "nobody we know"}) != nil, "unknown vendor")
	expect(t, pool.AddVendor(kmipkit.Vendor{Product: "a\x00b"}) != nil, "a vendor with a zero byte")

	pool.Close()
	expect(t, pool.AddCredential(userCredential("ana")) != nil, "closed: credential")
	expect(t, pool.SetTrace(nil) != nil, "closed: trace")
}

// Attributes the library cannot read are kept once the pool is told so.
func TestAnAsyncPoolKeepsUnreadableAttributesOnceTold(t *testing.T) {
	s := needServer(t)
	pool := openAsync(t, s.options(), 1)
	key, err := pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, err := pool.Destroy(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: key.UniqueIdentifier})
		expect(t, err == nil, fmt.Sprint("destroy: ", err))
	}()
	request := &kmipkit.GetAttributesRequest{UniqueIdentifier: key.UniqueIdentifier}
	_, err = pool.GetAttributes(ctx, request)
	expect(t, err != nil, "unreadable")
	expect(t, pool.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}) == nil, "keep")
	read, err := pool.GetAttributes(ctx, request)
	expect(t, err == nil && len(read.UnreadAttributes) == 1, fmt.Sprint("kept: ", err))
}

// A trace changed while requests run: none is called after it was replaced
// and the requests before the change were answered, and each is let go.
func TestTheTraceOfAnAsyncPoolChangesWhileRequestsRun(t *testing.T) {
	const changes = 60
	s := needServer(t)
	var first atomic.Int64
	options := s.options()
	options.Trace = func(kmipkit.Event) { first.Add(1) }
	pool := openAsync(t, options, 2)
	_, err := pool.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil && first.Load() > 0, "the trace of the options")

	stop := make(chan struct{})
	var requests sync.WaitGroup
	for range 4 {
		requests.Add(1)
		go func() {
			defer requests.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := pool.DiscoverVersions(ctx, serverCall); err != nil {
					t.Errorf("a request: %v", err)
					return
				}
			}
		}()
	}
	var freed atomic.Int64
	var last *atomic.Int64
	for range changes {
		// Too big to share a block of memory with freed, which Go refuses:
		// the cleanup would keep what it waits for.
		block := new([3]atomic.Int64)
		events := &block[0]
		runtime.AddCleanup(block, func(struct{}) { freed.Add(1) }, struct{}{})
		expect(t, pool.SetTrace(func(kmipkit.Event) { grow(); events.Add(1) }) == nil, "set trace")
		last = events
		runtime.GC()
	}
	// With requests always in flight, those replaced go all the same.
	waitFor(t, "the replaced traces are let go", func() bool { runtime.GC(); return freed.Load() == changes-1 })
	waitFor(t, "the last trace is called", func() bool { return last.Load() > 0 })
	close(stop)
	requests.Wait()
	seen := first.Load()
	expect(t, pool.SetTrace(nil) == nil, "no trace")
	waitFor(t, "in flight", func() bool { return pool.InFlight() == 0 })
	before := last.Load()
	_, err = pool.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil && last.Load() == before && first.Load() == seen, "no trace is called")
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never: %s", what)
		}
	}
}

// heldTransport answers when told, or when it is closed.
type heldTransport struct {
	loopBack
	asked  chan struct{}
	answer chan struct{}
}

func newHeld() *heldTransport {
	return &heldTransport{loopBack{handler: &kmipkit.Handler{}}, make(chan struct{}, 1), make(chan struct{})}
}

func (h *heldTransport) Exchange(request []byte) ([]byte, error) {
	h.asked <- struct{}{}
	<-h.answer
	return h.loopBack.Exchange(request)
}

// A context that ends abandons a request the server does not answer, and
// Cancel one that waits for the connection.
func TestARequestInFlightIsCancelled(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	ctx, cancel := context.WithCancel(context.Background())
	underWay := make(chan error, 1)
	go func() { underWay <- pool.Send(ctx, serverQuery, nil) }()
	<-transport.asked
	waiting, err := pool.Go(serverQuery, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, waiting.Cancel(), "in flight")
	var failure *kmipkit.Error
	expect(t, errors.As((<-waiting.Done).Err, &failure) && failure.Kind == kmipkit.StatusCancelled && failure.NothingWasSent,
		fmt.Sprint("waiting: ", waiting.Err))
	expect(t, !waiting.Cancel(), "answered")

	cancel()
	expect(t, errors.Is(<-underWay, context.Canceled), "under way")
	// The answer is not waited for: the pool has nothing in flight without it.
	waitFor(t, "nothing in flight", func() bool { return pool.InFlight() == 0 })
	close(transport.answer)
}

func TestARequestInFlightKeepsTheTraceItHad(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	var old, changed atomic.Int64
	expect(t, pool.SetTrace(func(kmipkit.Event) { old.Add(1) }) == nil, "set trace")
	pending, err := pool.Go(serverQuery, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-transport.asked
	before := old.Load()
	expect(t, pool.SetTrace(func(kmipkit.Event) { changed.Add(1) }) == nil, "set trace")
	for range 3 {
		runtime.GC()
	}
	close(transport.answer)
	expect(t, (<-pending.Done).Err == nil, fmt.Sprint("answered: ", pending.Err))
	expect(t, old.Load() > before && changed.Load() == 0, fmt.Sprint("traced: ", before, old.Load(), changed.Load()))
}

// The trace runs on the thread of the pool: it may change the pool, also
// while Close waits for the request it is told of, and may not close it.
func TestTheTraceOfAnAsyncPoolMayChangeIt(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	var closing atomic.Bool
	var refused, changed, late atomic.Int64
	expect(t, pool.SetTrace(func(kmipkit.Event) {
		if pool.Close() != nil {
			refused.Add(1)
		}
		err := pool.AddCredential(userCredential("ana"))
		if closing.Load() && err != nil {
			late.Add(1)
		} else if err == nil {
			changed.Add(1)
		}
	}) == nil, "set trace")
	pending, err := pool.Go(serverQuery, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-transport.asked
	closing.Store(true)
	closed := make(chan struct{})
	go func() { pool.Close(); close(closed) }()
	waitFor(t, "closing", func() bool {
		return pool.SetSettings(kmipkit.Settings{UnreadableAttributes: kmipkit.UnreadableAttributesKeep}) != nil
	})
	close(transport.answer)
	<-closed
	expect(t, (<-pending.Done).Err == nil, "answered")
	expect(t, refused.Load() > 0 && changed.Load() > 0 && late.Load() > 0,
		fmt.Sprint("refused, changed, late: ", refused.Load(), changed.Load(), late.Load()))
	expect(t, transport.closed == 1, "closed once")
}

// At once or later, the version asked or told.
// Data in parts and a client outlive their pool; what the transport needs does not have to.
func TestATransportIsClosedWithItsPoolWhateverIsKept(t *testing.T) {
	sha256 := kmipkit.Structure(kmipkit.TagCryptographicParameters,
		kmipkit.Enumeration(kmipkit.TagHashingAlgorithm, uint32(kmipkit.HashingAlgorithmSHA256)))
	for _, givenBack := range []string{"parts, client", "client, parts", "collector"} {
		transport := &loopBack{handler: &kmipkit.Handler{}}
		pool := overAsync(t, transport, kmipkit.Version21)
		client := must(pool.Acquire(t.Context()))
		parts := must(client.HashParts(t.Context(), &kmipkit.HashRequest{CryptographicParameters: sha256}, nil))
		if err := parts.Add(t.Context(), []byte("one")); err != nil {
			t.Fatal(err)
		}
		_ = pool.Close()
		if transport.closed != 1 {
			t.Fatal(givenBack, "closed", transport.closed)
		}
		if _, err := parts.Finish(t.Context()); err == nil {
			t.Fatal("the pool is closed")
		}
		switch givenBack {
		case "parts, client":
			_ = parts.Close()
			_ = client.Close()
		case "client, parts":
			_ = client.Close()
			_ = parts.Close()
		}
		parts, client = nil, nil
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		if transport.closed != 1 {
			t.Fatal(givenBack, "closed", transport.closed)
		}
	}
	// All of it left to the collector, which chooses the order.
	closed := make(chan struct{}, 2)
	func() {
		pool := must(kmipkit.AsyncPoolOver(tellsClosed{closed}, kmipkit.Version21))
		client := must(pool.Acquire(t.Context()))
		parts := must(client.HashParts(t.Context(), &kmipkit.HashRequest{CryptographicParameters: sha256}, nil))
		if err := parts.Add(t.Context(), []byte("one")); err != nil {
			t.Fatal(err)
		}
	}()
	for range 500 {
		runtime.GC()
		select {
		case <-closed:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("the transport was never closed")
}

// tellsClosed is a transport that is only closed.
type tellsClosed struct{ closed chan struct{} }

func (tellsClosed) Exchange([]byte) ([]byte, error) { return nil, errors.New("nothing is sent") }

func (c tellsClosed) Close() error {
	c.closed <- struct{}{}
	return nil
}

func TestAsyncPoolOver(t *testing.T) {
	for _, delay := range []time.Duration{0, 5 * time.Millisecond} {
		for _, version := range []kmipkit.Version{0, kmipkit.Version21} {
			transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}, delay: delay}
			pool := overAsync(t, transport, version)
			asked := 0
			if version == 0 {
				asked = 1
			}
			expect(t, transport.exchanges == asked, fmt.Sprint("the version: ", transport.exchanges))
			expect(t, pool.Version() != 0 && (version == 0 || pool.Version() == version), "version")
			expect(t, pool.Size() == 1 && pool.Idle() == 1, "one connection")
			var requests sync.WaitGroup
			for range 5 {
				requests.Add(1)
				go func() {
					defer requests.Done()
					_, err := pool.Query(ctx, serverQuery)
					expect(t, err == nil, fmt.Sprint("query: ", err))
				}()
			}
			requests.Wait()
			expect(t, pool.AddCredential(userCredential("anastasia")) == nil, "credential")
			_, err := pool.Query(ctx, serverQuery)
			expect(t, err == nil && strings.Contains(string(transport.last), "anastasia"), "the credential is sent")
			expect(t, transport.closed == 0, "not closed yet")
			pool.Close()
			pool.Close()
			expect(t, transport.closed == 1, fmt.Sprint("closed: ", transport.closed))
		}
	}
	_, err := kmipkit.AsyncPoolOver(nil, 0)
	expect(t, err != nil, "no transport")
}

// endingTransport ends each exchange as told, and keeps what it was handed.
type endingTransport struct {
	ends      string
	exchanges int
	handed    []byte
	closed    atomic.Int64
}

func (e *endingTransport) Exchange(request []byte) ([]byte, error) {
	e.exchanges++
	e.handed = request
	switch e.ends {
	case "panics":
		panic("no wire at all")
	case "ends its goroutine":
		runtime.Goexit()
	}
	return nil, errors.New("the wire\x00 broke")
}

func (e *endingTransport) Close() error {
	e.closed.Add(1)
	return nil
}

func TestAnAsyncPoolWhoseTransportFails(t *testing.T) {
	for ends, says := range map[string]string{
		"fails":              "broke",
		"panics":             "no wire at all",
		"ends its goroutine": "without an answer",
	} {
		transport := &endingTransport{ends: ends}
		pool := overAsync(t, transport, kmipkit.Version21)
		_, err := pool.Query(ctx, serverQuery)
		expect(t, errors.Is(err, kmipkit.StatusConnection) && strings.Contains(err.Error(), says),
			fmt.Sprint(ends, ": ", err))
		// Closed before the request was told.
		expect(t, transport.closed.Load() == 1, ends+": closed")
		_, err = pool.Query(ctx, serverQuery)
		expect(t, errors.Is(err, kmipkit.StatusConnection) && transport.exchanges == 1, fmt.Sprint(ends, ", the next: ", err))
		pool.Close()
		expect(t, transport.closed.Load() == 1, ends+": closed twice")

		// While the version is asked.
		transport = &endingTransport{ends: ends}
		_, err = kmipkit.AsyncPoolOver(transport, 0)
		expect(t, err != nil && strings.Contains(err.Error(), says), fmt.Sprint(ends, ", the version: ", err))
		expect(t, transport.closed.Load() == 1, ends+", the version: closed")
	}
}

// An exchange not answered in time fails and closes the transport; its
// answer, given after the pool is closed too, is dropped.
func TestAnAsyncTransportThatAnswersTooLate(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	err := pool.SendWith(ctx, serverQuery, nil, &kmipkit.CallOptions{ExchangeTimeout: 20 * time.Millisecond})
	expect(t, errors.Is(err, kmipkit.StatusTimeout), fmt.Sprint("timeout: ", err))
	expect(t, transport.closed == 1, "closed")
	pool.Close()
	expect(t, transport.closed == 1, "closed twice")
	close(transport.answer)
	// The goroutine of the exchange gives its answer now, and ends.
	waitFor(t, "the late answer", func() bool {
		stacks := make([]byte, 1<<20)
		return !strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "answerExchange")
	})
}

// The request is erased once its answer was copied, which may be in it.
func TestTheRequestAnAsyncTransportIsHandedIsErased(t *testing.T) {
	transport := &endingTransport{ends: "fails"}
	pool := overAsync(t, transport, kmipkit.Version21)
	_, _ = pool.Query(ctx, serverQuery)
	waitFor(t, "the exchange ended", func() bool {
		stacks := make([]byte, 1<<20)
		return !strings.Contains(string(stacks[:runtime.Stack(stacks, true)]), "answerExchange")
	})
	expect(t, len(transport.handed) > 0 && strings.Trim(string(transport.handed), "\x00") == "", "erased")
}

// closes is a handler that closes a pool while it is given a line.
type closes struct {
	lineHandler
	pool           *kmipkit.AsyncPool
	refused, taken atomic.Int64
}

func (h *closes) Handle(context.Context, slog.Record) error {
	if h.pool.Close() != nil {
		h.refused.Add(1)
	} else {
		h.taken.Add(1)
	}
	return nil
}

// The lines of a request come on the thread of the pool, which Close waits for.
func TestAHandlerOfTheLogsDoesNotCloseAnAsyncPool(t *testing.T) {
	pool := overAsync(t, growingLoopBack{growingHandler()}, kmipkit.Version21)
	handler := &closes{lineHandler: lineHandler{level: kmipkit.LevelTrace}, pool: pool}
	kmipkit.EnableLogging(kmipkit.LevelTrace, slog.New(handler))
	done := make(chan error, 1)
	go func() {
		_, err := pool.Query(ctx, serverQuery)
		done <- err
	}()
	select {
	case err := <-done:
		kmipkit.DisableLogging()
		expect(t, err == nil && handler.refused.Load() > 0 && handler.taken.Load() == 0,
			fmt.Sprint("closed: ", err, handler.refused.Load(), handler.taken.Load()))
	case <-time.After(20 * time.Second):
		// Not t.Fatal: its cleanup closes the pool, which would wait for that line.
		fmt.Fprintln(os.Stderr, "FAIL: a handler that closes the pool waits for itself")
		os.Exit(1)
	}
}

// Setting the trace of a pool and making pools over transports give C
// handles.
func TestAsyncPoolOverUnderGCPressure(t *testing.T) {
	underGCPressure(t, 3, 200, func(_, _ int) error {
		pool, err := kmipkit.AsyncPoolOver(growingLoopBack{growingHandler()}, kmipkit.Version21)
		if err != nil {
			return err
		}
		defer pool.Close()
		if err := pool.SetTrace(func(kmipkit.Event) { grow() }); err != nil {
			return err
		}
		_, err = pool.Query(ctx, serverQuery)
		return err
	})
}

// tracked is a request hook that says verdict, counts in asked, and counts
// in freed once it is let go.
func tracked(verdict kmipkit.Verdict, asked, freed *atomic.Int64) kmipkit.RequestHook {
	// Too big to share a block of memory with another.
	block := new([3]atomic.Int64)
	runtime.AddCleanup(block, func(struct{}) { freed.Add(1) }, struct{}{})
	return func(*kmipkit.Item) kmipkit.Verdict {
		grow()
		block[0].Add(1)
		asked.Add(1)
		return verdict
	}
}

// A hook changed while requests run: each request is asked about once,
// whichever hook the pool had, and those replaced are let go.
func TestTheHookOfAnAsyncPoolChangesWhileRequestsRun(t *testing.T) {
	const changes, requests = 60, 40
	s := needServer(t)
	var asked, freed atomic.Int64
	options := s.options()
	options.RequestHook = tracked(kmipkit.Send(), &asked, &freed)
	pool := openAsync(t, options, 1)
	options.RequestHook = nil
	var senders sync.WaitGroup
	for range 4 {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for range requests {
				if _, err := pool.DiscoverVersions(ctx, serverCall); err != nil {
					t.Errorf("a request: %v", err)
				}
				// The hook is asked here too, while others replace it.
				if err := pool.ValidateRequest(serverCall, nil); err != nil {
					t.Errorf("a check: %v", err)
				}
			}
		}()
	}
	for range changes {
		expect(t, pool.SetRequestHook(tracked(kmipkit.Send(), &asked, &freed)) == nil, "set hook")
		runtime.GC()
	}
	senders.Wait()
	expect(t, asked.Load() == 2*4*requests, fmt.Sprint("asked: ", asked.Load()))
	waitFor(t, "the replaced hooks are let go", func() bool { runtime.GC(); return freed.Load() == changes })

	expect(t, pool.SetRequestHook(tracked(kmipkit.Refuse("not now"), &asked, &freed)) == nil, "refuse")
	_, err := pool.DiscoverVersions(ctx, serverCall)
	expect(t, errors.Is(err, kmipkit.StatusRefused) && strings.Contains(err.Error(), "not now"), fmt.Sprint("refused: ", err))
	expect(t, pool.SetRequestHook(nil) == nil, "no hook")
	before := asked.Load()
	_, err = pool.DiscoverVersions(ctx, serverCall)
	expect(t, err == nil && asked.Load() == before, "no hook is asked")
	waitFor(t, "every hook is let go", func() bool { runtime.GC(); return freed.Load() == changes+2 })
	pool.Close()
	expect(t, pool.SetRequestHook(noDestroy) != nil, "closed: hook")
}

// A pool over a transport has no Options: it is given its hook later.
func TestTheHookOfAnAsyncPoolOverATransport(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := overAsync(t, transport, kmipkit.Version21)
	closed := make(chan error, 1)
	expect(t, pool.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict {
		closed <- pool.Close()
		return kmipkit.Refuse("read only")
	}) == nil, "refuse")
	_, err := pool.Query(ctx, serverQuery)
	expect(t, errors.Is(err, kmipkit.StatusRefused) && transport.exchanges == 0, fmt.Sprint("refused: ", err))
	expect(t, <-closed != nil, "the hook cannot close its pool")

	expect(t, pool.SetRequestHook(func(message *kmipkit.Item) kmipkit.Verdict {
		withGroup(message)
		return kmipkit.Fill(message)
	}) == nil, "fill")
	// The handler makes no keys: what it was sent is what counts.
	_, _ = pool.Create(ctx, aesKey("go-hook-over"))
	expect(t, transport.exchanges == 1 && strings.Contains(string(transport.last), "by-policy"), "filled")
	expect(t, pool.SetRequestHook(nil) == nil, "no hook")
	_, _ = pool.Create(ctx, aesKey("go-hook-over"))
	expect(t, transport.exchanges == 2 && !strings.Contains(string(transport.last), "by-policy"), "as written")
}

// The functions of a pool that cannot be made are let go.
func TestTheHookOfAnAsyncPoolThatFailsIsLetGo(t *testing.T) {
	var asked, freed atomic.Int64
	for _, size := range []int{-1, 1} {
		_, err := kmipkit.NewAsyncPool(&kmipkit.Options{
			Host: "localhost", Port: 1, RequestHook: tracked(kmipkit.Send(), &asked, &freed)}, size)
		expect(t, err != nil, "no server there")
	}
	waitFor(t, "the hooks are let go", func() bool { runtime.GC(); return freed.Load() == 2 })
}

// closingTransport closes a pool in its exchange.
type closingTransport struct {
	loopBack
	close func() error
	told  error
}

func (c *closingTransport) Exchange(request []byte) ([]byte, error) {
	c.told = c.close()
	return c.loopBack.Exchange(request)
}

// The Close of a pool waits for the exchange that calls it: an error. That of
// another pool does not.
func TestAnExchangeThatClosesItsPoolIsAnError(t *testing.T) {
	transport := &closingTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := overAsync(t, transport, kmipkit.Version21)
	other := overAsync(t, &loopBack{handler: &kmipkit.Handler{}}, kmipkit.Version21)
	transport.close = pool.Close
	inTime(t, func() {
		_, err := pool.Query(ctx, serverQuery)
		expect(t, err == nil, fmt.Sprint("answered: ", err))
	})
	expect(t, errors.Is(transport.told, kmipkit.StatusInvalidArgument), fmt.Sprint("its own: ", transport.told))
	transport.close = other.Close
	_, err := pool.Query(ctx, serverQuery)
	expect(t, err == nil && transport.told == nil, fmt.Sprint("another: ", err, transport.told))
}

// A credential of the options is in the requests of an asynchronous pool.
func TestAsyncPoolCredentialsOfTheOptions(t *testing.T) {
	options := needServer(t).options()
	options.Credentials = []*kmipkit.Item{userCredential("anastasia")}
	options.Groups = "secp384r1"
	pool := openAsync(t, options, 1)
	details, ok := pool.TLSDetails()
	expect(t, ok && details.Version == "TLSv1.3" && details.Group == "secp384r1", "what TLS agreed on")
	removed, err := pool.RemoveCredential(userCredential("anastasia"))
	expect(t, err == nil && removed, "the pool has the credential of its options")
}
