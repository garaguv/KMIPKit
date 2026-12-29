//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"weak"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A context that ends while an AsyncPool call waits: either the answer
// arrived first and is the result, or the call says the context ended and
// the response is left as it was (docs/go.md).
func TestAsyncContextEndsWhileWaiting(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	ended, answered := 0, 0
	for n := range 200 {
		soon, cancel := context.WithTimeout(ctx, time.Duration(n%20)*20*time.Microsecond)
		response := &kmipkit.DiscoverVersionsResponse{}
		err := pool.Send(soon, serverCall, response)
		cancel()
		switch {
		case err == nil:
			answered++
			expect(t, len(response.ProtocolVersions) > 0, "an answer is written")
		case errors.Is(err, context.DeadlineExceeded):
			ended++
			expect(t, response.ProtocolVersions == nil, fmt.Sprintf("attempt %d: the context ended and the response was written", n))
		default:
			t.Fatalf("attempt %d: %v", n, err)
		}
	}
	t.Logf("%d answered, %d ended first", answered, ended)
	// The answers dropped did arrive, and nothing is left in flight.
	deadline := time.Now().Add(10 * time.Second)
	for pool.InFlight() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	expect(t, pool.InFlight() == 0, "nothing in flight")
}

func TestAnAsyncPoolSaysWhetherItIsClosed(t *testing.T) {
	pool, err := kmipkit.NewAsyncPool(needServer(t).options(), 1)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	expect(t, !pool.Closed(), "open")
	expect(t, pool.Close() == nil && pool.Closed(), "closed")
}

// Close while requests are in flight, given from other goroutines: Close
// waits for their answers, every request given is answered, and the
// requests given after Close are refused.
func TestAsyncCloseRacesInFlightCalls(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewAsyncPool(s.options(), 2)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	var mu sync.Mutex
	var given []*kmipkit.Pending
	refused := 0
	var senders sync.WaitGroup
	started := make(chan struct{})
	var once sync.Once
	for range 3 {
		senders.Add(1)
		go func() {
			defer senders.Done()
			for range 2000 {
				done := make(chan *kmipkit.Pending, 1)
				pending, err := pool.Go(serverCall, nil, nil, done)
				once.Do(func() { close(started) })
				mu.Lock()
				if err != nil {
					expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("after Close: ", err))
					refused++
					mu.Unlock()
					return
				}
				given = append(given, pending)
				mu.Unlock()
			}
		}()
	}
	<-started
	expect(t, pool.Close() == nil, "close")
	senders.Wait()
	mu.Lock()
	defer mu.Unlock()
	for n, pending := range given {
		select {
		case answered := <-pending.Done:
			expect(t, answered.Err == nil, fmt.Sprintf("request %d: %v", n, answered.Err))
		default:
			t.Fatalf("request %d was given and not answered when Close returned", n)
		}
	}
	t.Logf("%d given before Close, %d senders refused after", len(given), refused)
}

// The answer is written in the response that was checked when the request
// was sent, whatever Response is by then.
func TestChangingTheResponseOfAPendingChangesNothing(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	response := &kmipkit.QueryResponse{}
	pending, err := pool.Go(&kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}},
		response, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-transport.asked
	other := &kmipkit.DiscoverVersionsResponse{}
	pending.Response = other
	close(transport.answer)
	expect(t, (<-pending.Done).Err == nil, "answered")
	expect(t, len(response.Operations) > 0 && other.ProtocolVersions == nil, "written where it was said")
}

// Printing a Pending while it is answered (the race detector looks).
func TestAPendingIsPrintedWhileItIsAnswered(t *testing.T) {
	pool := overAsync(t, &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}, kmipkit.Version21)
	for range 50 {
		batch := pool.NewBatch()
		added(batch.Add(serverQuery, nil))
		pending, err := pool.GoBatch(batch, nil)
		if err != nil {
			t.Fatal(err)
		}
		for answered := false; !answered; {
			_ = pending.String()
			select {
			case <-pending.Done:
				answered = true
			default:
			}
		}
	}
}

func TestACopyOfAnAsyncPoolIsTheOriginal(t *testing.T) {
	transport := &loopBack{handler: &kmipkit.Handler{}}
	pool := overAsync(t, transport, kmipkit.Version21)
	duplicate := copied(pool)
	pool.Close()
	err := duplicate.Send(ctx, serverQuery, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && duplicate.Size() == 0, fmt.Sprint("a copy of a closed pool: ", err))
	duplicate.Close()
	expect(t, transport.closed == 1, "closed once")
}

func TestAPendingNamesTheOperationOfAVendor(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	pending, err := pool.GoOperation(0x80000001, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-transport.asked
	expect(t, strings.Contains(pending.String(), "80000001"), pending.String())
	close(transport.answer)
	<-pending.Done
	expect(t, strings.Contains(pending.String(), "80000001"), pending.String())
}

func TestAnEphemeralOperationOfAVendorThroughAnAsyncPool(t *testing.T) {
	for _, version := range []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30} {
		transport := &slowTransport{loopBack: loopBack{handler: &kmipkit.Handler{}}}
		pool := overAsync(t, transport, version)
		_, _ = pool.SendBatch(ctx, vendorEphemeral(t, pool.NewBatch()))
		expectEphemeral(t, version, transport.last)
	}
}

func TestAnOperationOfAVendorThroughAnAsyncPool(t *testing.T) {
	pool := openAsync(t, needServer(t).options(), 2)
	hello := []*kmipkit.Item{kmipkit.Text(kmipkit.TagComment, "hello")}
	answer, err := pool.SendOperation(ctx, 0x80000001, hello, nil)
	if err != nil {
		t.Fatal(err)
	}
	said, _ := answer.Child(kmipkit.TagComment).AsText()
	expect(t, answer.Tag == kmipkit.TagResponsePayload && said == "hello", "the answer")
	_, err = pool.SendOperation(ctx, 0x80000002, nil, nil)
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonOperationNotSupported, "an unknown one")
}

func TestTheEncodingOfAnAsyncTransport(t *testing.T) {
	query := &kmipkit.QueryRequest{QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryOperations}}
	for encoding, first := range map[kmipkit.Encoding]byte{
		kmipkit.EncodingTTLV: 0x42, kmipkit.EncodingJSON: '{', kmipkit.EncodingXML: '<',
	} {
		again := &written{encoding: encoding}
		pool := overAsync(t, again, kmipkit.Version21)
		if err := pool.Send(t.Context(), query, nil); err != nil || again.last[0] != first {
			t.Errorf("%v: %v, %q", encoding, err, again.last)
		}
		if details, ok := pool.TLSDetails(); !ok || details != overTLS {
			t.Errorf("TLSDetails: %v, %v", details, ok)
		}
	}
}

// A copy of a Pending says how the request went, also when it was made before the answer.
func TestACopyOfAPendingSaysItsAnswer(t *testing.T) {
	s := needServer(t)
	options, goOn := s.options(), make(chan struct{})
	options.RequestHook = func(*kmipkit.Item) kmipkit.Verdict {
		<-goOn // The copy is made before the answer.
		return kmipkit.Refuse("not this one")
	}
	pool, err := kmipkit.NewAsyncPool(options, 1)
	if err != nil {
		t.Fatalf("asynchronous pool: %v", err)
	}
	defer pool.Close()
	pending, err := pool.Go(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("missing")}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	other := copied(pending)
	close(goOn)
	<-pending.Done
	expect(t, pending.Err != nil && strings.Contains(pending.String(), "failed"), "it failed: "+pending.String())
	expect(t, other.String() == pending.String(), "a copy says: "+other.String())
}

// A transport that the library refuses before it has it, as one with an encoding that there is
// not, is let go: nothing keeps it.
func TestATransportRefusedIsLetGo(t *testing.T) {
	var kept []weak.Pointer[written]
	for _, over := range []func(kmipkit.Transport) error{
		func(transport kmipkit.Transport) error {
			_, err := kmipkit.ClientOver(transport, kmipkit.Version21)
			return err
		},
		func(transport kmipkit.Transport) error {
			_, err := kmipkit.AsyncPoolOver(transport, kmipkit.Version21)
			return err
		},
	} {
		transport := &written{encoding: 99}
		kept = append(kept, weak.Make(transport))
		expect(t, errors.Is(over(transport), kmipkit.StatusInvalidArgument), "the encoding is refused")
	}
	runtime.GC()
	expect(t, kept[0].Value() == nil && kept[1].Value() == nil, "nothing keeps a transport")
}
