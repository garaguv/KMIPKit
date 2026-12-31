//go:build !kmipkit_no_async

package kmipkit_test

// The common tests (tests/common/cases.txt) that need the asynchronous pool.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestCommonPoolOfSizeZero(t *testing.T) {
	if _, err := kmipkit.NewPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
	if _, err := kmipkit.NewAsyncPool(&kmipkit.Options{Host: "localhost"}, 0); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Error(err)
	}
}

func TestCommonPoolCountsAfterClosing(t *testing.T) {
	pool := must(kmipkit.NewPool(&kmipkit.Options{Host: "127.0.0.1", Port: 1}, 3))
	other := must(kmipkit.AsyncPoolOver(&slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21))
	expect(t, pool.Size() == 3 && other.Size() == 1, "before")
	if err := errors.Join(pool.Close(), other.Close()); err != nil {
		t.Fatal(err)
	}
	expect(t, pool.Size() == 3 && pool.Idle() == 0 && pool.InUse() == 0, "the pool")
	expect(t, other.Size() == 1 && other.Idle() == 0 && other.InUse() == 0 && other.InFlight() == 0, "the asynchronous one")
}

func TestCommonAsyncPoolSaysItsVersion(t *testing.T) {
	transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version20))
	defer pool.Close()
	expect(t, pool.Version() == kmipkit.Version20 && transport.exchanges == 0, pool.Version().String())
}

// failing is a transport that fails with an error of the library.
type failing struct {
	kind kmipkit.Status
	err  error
}

func (f failing) Exchange([]byte) ([]byte, error) {
	return nil, fmt.Errorf("the relay: the tunnel is gone: %w", f.err)
}

func TestCommonTransportThatSaysItsError(t *testing.T) {
	kinds := map[string]kmipkit.Status{"timeout": kmipkit.StatusTimeout, "tls": kmipkit.StatusTLS, "http": kmipkit.StatusHTTP,
		"invalid_response": kmipkit.StatusInvalidResponse, "connection": kmipkit.StatusConnection}
	for _, row := range commonRows(t, "transport_that_says_its_error") {
		kind := kinds[row[0]]
		failures := []error{&kmipkit.Error{Kind: kind, Message: "said by the program"}}
		if len(row) > 1 && row[1] == "platform" {
			failures = []error{os.ErrDeadlineExceeded, context.DeadlineExceeded,
				&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}}
		}
		for _, failure := range failures {
			saysItsError(t, failing{kind, failure})
		}
	}
}

func saysItsError(t *testing.T, transport failing) {
	t.Helper()
	client := must(kmipkit.ClientOver(transport, kmipkit.Version21))
	defer client.Close()
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version21))
	defer pool.Close()
	_, one := client.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
	_, other := pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
	for _, err := range []error{one, other} {
		expect(t, transport.kind != 0 && errors.Is(err, transport.kind), fmt.Sprint(transport.kind, ": ", err))
		var said *kmipkit.Error
		expect(t, errors.As(err, &said) && strings.Contains(said.Message+said.Detail(), "the tunnel is gone"), fmt.Sprint(err))
	}
}

// toldTransport answers when it is told to.
type toldTransport struct {
	loopBack
	asked, answers chan struct{}
	limit, wait    time.Duration
}

func newTold() *toldTransport {
	return &toldTransport{loopBack: loopBack{handler: &kmipkit.Handler{}},
		asked: make(chan struct{}, 8), answers: make(chan struct{})}
}

func (o *toldTransport) Exchange(request []byte) ([]byte, error) {
	o.asked <- struct{}{}
	<-o.answers
	return o.loopBack.Exchange(request)
}

func (o *toldTransport) ExchangeTimeout() time.Duration { return o.limit }

func (o *toldTransport) PoolWait() time.Duration { return o.wait }

func TestCommonAsyncPoolClosedAtOnce(t *testing.T) {
	for _, waits := range []bool{false, true} {
		transport := newTold()
		pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version21))
		send := func() *kmipkit.Pending {
			return must(pool.Go(&kmipkit.DiscoverVersionsRequest{}, nil, nil, nil))
		}
		first := send()
		<-transport.asked
		second := send()
		closed := make(chan error, 1)
		if waits {
			go func() { closed <- pool.Close() }()
			for !pool.Closed() {
				time.Sleep(time.Millisecond)
			}
		} else {
			pool.CloseNow()
			err := (<-second.Done).Err
			var said *kmipkit.Error
			expect(t, errors.Is(err, kmipkit.StatusConfiguration) && errors.As(err, &said) && said.NothingWasSent, fmt.Sprint(err))
		}
		expect(t, pool.Closed(), "it says so")
		_, err := pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
		expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
		time.Sleep(50 * time.Millisecond)
		expect(t, len(first.Done) == 0 && len(closed) == 0, "the request is under way")
		close(transport.answers)
		expect(t, (<-first.Done).Err == nil, "the first is answered")
		if waits {
			expect(t, (<-second.Done).Err == nil, "the second is answered")
			expect(t, <-closed == nil, "it closed")
		}
		expect(t, pool.Close() == nil, "closing again")
	}
	pool := must(kmipkit.AsyncPoolOver(newTold(), kmipkit.Version21))
	client := must(pool.Acquire(t.Context()))
	pool.CloseNow()
	expect(t, client.Closed() && client.Idle() == 0 && pool.Idle() == 0, "the client is closed with its pool")
	_, err := client.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
	expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
	for _, closed := range []*kmipkit.AsyncPool{pool, &client.AsyncPool} {
		expect(t, errors.Is(closed.SetTrace(nil), kmipkit.ErrClosed), "its trace")
		expect(t, errors.Is(closed.SetRequestHook(nil), kmipkit.ErrClosed), "its hook")
	}
	expect(t, pool.Close() == nil, "closing after")
}

func TestCommonAsyncPoolClosedByItsHook(t *testing.T) {
	within := func(what func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); what() }()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("it waits for the one who calls it")
		}
	}
	own := must(kmipkit.AsyncPoolOver(newTold(), kmipkit.Version21))
	expect(t, own.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { own.CloseNow(); return kmipkit.Send() }) == nil, "its hook")
	within(func() { expect(t, own.ValidateRequest(&kmipkit.DiscoverVersionsRequest{}, nil) == nil, "the check") })
	expect(t, own.Closed() && own.Close() == nil, "it is closed")

	for _, lent := range []bool{false, true} {
		pool := must(kmipkit.AsyncPoolOver(newTold(), kmipkit.Version21))
		on := pool
		if lent {
			on = &must(pool.Acquire(t.Context())).AsyncPool
		}
		asked, told, check := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		expect(t, on.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict { close(asked); <-told; return kmipkit.Send() }) == nil, "its hook")
		go func() { check <- on.ValidateRequest(&kmipkit.DiscoverVersionsRequest{}, nil) }()
		<-asked
		within(pool.CloseNow)
		expect(t, pool.Closed() && on.Closed() && len(check) == 0, "the check is under way")
		close(told)
		expect(t, <-check == nil && pool.Close() == nil, "the check ends")
	}

	// The hook uses its pool while another goroutine closes the pool, or changes it.
	for _, lent := range []bool{false, true} {
		for _, closes := range []bool{false, true} {
			pool := must(kmipkit.AsyncPoolOver(newTold(), kmipkit.Version21))
			on := pool
			if lent {
				on = &must(pool.Acquire(t.Context())).AsyncPool
			}
			waits := make(chan error, 1)
			hook := func(*kmipkit.Item) kmipkit.Verdict {
				go func() {
					if closes {
						waits <- pool.Close()
					} else {
						waits <- errors.Join(on.SetTrace(nil), on.SetRequestHook(nil))
					}
				}()
				for closes && !on.Closed() {
					time.Sleep(time.Millisecond)
				}
				time.Sleep(50 * time.Millisecond) // It waits by now, if it does.
				_, _, _ = on.Idle(), on.InUse(), on.InFlight()
				_, err := on.Settings()
				expect(t, errors.Is(err, kmipkit.ErrClosed) == closes && on.Closed() == closes, fmt.Sprint(err))
				return kmipkit.Send()
			}
			expect(t, on.SetRequestHook(hook) == nil, "its hook")
			within(func() {
				expect(t, on.ValidateRequest(&kmipkit.DiscoverVersionsRequest{}, nil) == nil && <-waits == nil, "both end")
			})
			expect(t, pool.Close() == nil, "it is closed")
		}
	}

	// The structure of a program is asked before the pool is used.
	pool := must(kmipkit.AsyncPoolOver(newTold(), kmipkit.Version21))
	within(func() { _ = pool.AddCredential(closesPool{pool}) })
	expect(t, pool.Closed() && pool.Close() == nil, "it is closed")
}

// closesPool is a credential that closes a pool when it is asked what it is.
type closesPool struct{ pool *kmipkit.AsyncPool }

func (c closesPool) ToItem() (*kmipkit.Item, error) { return nil, c.pool.Close() }

func TestCommonAsyncPoolOpeningThatIsEnded(t *testing.T) {
	silent := must(net.Listen("tcp", "127.0.0.1:0"))
	defer silent.Close()
	options := &kmipkit.Options{Host: "127.0.0.1", Port: uint16(silent.Addr().(*net.TCPAddr).Port),
		Timeout: time.Minute, ConnectTimeout: time.Minute}
	ending, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := kmipkit.NewAsyncPoolContext(ending, options, 1)
	expect(t, errors.Is(err, kmipkit.StatusCancelled) && errors.Is(err, context.DeadlineExceeded), fmt.Sprint(err))
	expect(t, time.Since(started) < 20*time.Second, "at once")
	_, err = kmipkit.NewAsyncPoolContext(ending, options, 1)
	expect(t, errors.Is(err, kmipkit.StatusCancelled), fmt.Sprint("one that had ended: ", err))
}

func TestCommonAsyncTransportWithATimeOfItsOwn(t *testing.T) {
	transport := newTold()
	transport.limit = 50 * time.Millisecond
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version21))
	defer pool.Close()
	defer close(transport.answers)
	started := time.Now()
	_, err := pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
	expect(t, errors.Is(err, kmipkit.StatusTimeout) && time.Since(started) < 20*time.Second, fmt.Sprint(err))
}

func TestCommonAsyncTransportWithAWaitOfItsOwn(t *testing.T) {
	transport := newTold()
	transport.wait = 50 * time.Millisecond
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version21))
	defer pool.Close()
	first := make(chan error, 1)
	go func() {
		_, err := pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
		first <- err
	}()
	<-transport.asked
	started := time.Now()
	_, err := pool.DiscoverVersions(t.Context(), &kmipkit.DiscoverVersionsRequest{})
	expect(t, errors.Is(err, kmipkit.StatusPoolTimeout) && time.Since(started) < 20*time.Second, fmt.Sprint(err))
	close(transport.answers)
	expect(t, <-first == nil, "the first")
}

// The same as TestCommonRefusalInAnotherVersion, with the pool and a client taken from it.
func TestRefusalInAnotherVersionThroughTheAsyncPool(t *testing.T) {
	destroy := kmipkit.NewDestroyRequest(kmipkit.TextID("key"))
	for _, row := range commonRows(t, "refusal_in_another_version") {
		pool := must(kmipkit.AsyncPoolOver(always(commonHex(row[1])), kmipkit.Version21))
		defer pool.Close()
		for _, taken := range []bool{false, true} {
			one := pool
			if taken {
				// The one connection of the pool: nothing else is asked of the pool while it is out.
				client := must(pool.Acquire(t.Context()))
				defer client.Close()
				one = &client.AsyncPool
			}
			batch := one.NewBatch()
			must(batch.Add(destroy, nil))
			var answer kmipkit.DestroyResponse
			alone := one.Send(t.Context(), destroy, &answer)
			_, together := batch.Send(t.Context())
			for _, err := range []error{alone, together} {
				var refused *kmipkit.Error
				if !errors.As(err, &refused) {
					t.Fatal(err)
				}
				if row[0] == "done" {
					expect(t, refused.Kind == kmipkit.StatusInvalidResponse, err.Error())
					continue
				}
				expect(t, refused.Kind == kmipkit.StatusServer && refused.ResultReason == kmipkit.ResultReasonInvalidMessage &&
					refused.ResultMessage == "it cannot be read" && strings.Contains(err.Error(), "KMIP 1.4"), err.Error())
			}
		}
	}
}

// always is a transport that gives the same answer to every request.
type always []byte

func (a always) Exchange([]byte) ([]byte, error) { return a, nil }

func TestCommonTraceOfACancelledCall(t *testing.T) {
	transport := newTold()
	pool := must(kmipkit.AsyncPoolOver(transport, kmipkit.Version21))
	defer pool.Close()
	defer close(transport.answers)
	unsent := make(chan bool, 8)
	expect(t, pool.SetTrace(func(event kmipkit.Event) {
		if event.Kind == kmipkit.EventCall {
			expect(t, event.ErrorKind == kmipkit.StatusCancelled, event.Text)
			unsent <- event.NothingWasSent
		}
	}) == nil, "the trace")
	send := func() *kmipkit.Pending {
		return must(pool.Go(&kmipkit.DiscoverVersionsRequest{}, nil, nil, nil))
	}
	judged, goesOn := make(chan struct{}), make(chan struct{})
	expect(t, pool.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict {
		close(judged)
		<-goesOn
		return kmipkit.Send()
	}) == nil, "the hook")
	pending := send()
	<-judged
	expect(t, pending.Cancel(), "cancelled in its hook")
	close(goesOn)
	expect(t, errors.Is((<-pending.Done).Err, kmipkit.StatusCancelled), "cancelled")
	expect(t, <-unsent, "nothing was sent")
	expect(t, pool.SetRequestHook(nil) == nil, "no hook")
	pending = send()
	<-transport.asked
	expect(t, pending.Cancel(), "cancelled under way")
	expect(t, errors.Is((<-pending.Done).Err, kmipkit.StatusCancelled), "cancelled")
	expect(t, !<-unsent, "it was sent")
}
