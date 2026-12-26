//go:build !kmipkit_no_async

package kmipkit

import (
	"context"
	"errors"
	"testing"
	"time"
)

// When the answer arrives as the context of a Send ends, the answer was
// written: Send returns it, not the end of the context (docs/go.md: an
// abandoned Send leaves the response as it was).
func TestAnswerAndEndOfContextTogether(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for n := range 200 {
		pending := &Pending{Done: make(chan *Pending, 1)}
		written := false
		pending.complete(func() { written = true })
		err := new(AsyncPool).wait(ended, pending)
		if written && err != nil {
			t.Fatalf("attempt %d: the response was written and Send says %v", n, err)
		}
	}
	// And an abandoned Pending is not written.
	pending := &Pending{Done: make(chan *Pending, 1)}
	if err := new(AsyncPool).wait(ended, pending); err != context.Canceled {
		t.Fatalf("abandoned: %v", err)
	}
	written := false
	pending.complete(func() { written = true })
	if written {
		t.Fatal("an abandoned Pending was written")
	}
}

// TestThePlaintextOfAKeyIsGivenOnce: the message the plaintext came in, which has
// it too, is erased, and the plaintext is not.
func TestThePlaintextOfAKeyIsGivenOnce(t *testing.T) {
	message := Secret("TTLV with a data key")
	answer := &DecryptResponse{Data: Secret("a data key"), ResponseInfo: ResponseInfo{RawTTLV: message}}
	plain, err := plaintextOf(answer)
	if err != nil || string(plain) != "a data key" {
		t.Errorf("%q %v", plain, err)
	}
	if string(message) != string(make([]byte, len(message))) {
		t.Error("the message is still there")
	}
}

type answersLater struct{ asked, answer chan struct{} }

func (a answersLater) Exchange([]byte) ([]byte, error) {
	a.asked <- struct{}{}
	<-a.answer
	return nil, nil
}

func copyOf[T any](value *T) *T {
	other := *value
	return &other
}

// A copy of a Pending, made while its request was in flight, cancels as the
// original: with its lock, and so not on a pool that is gone.
func TestACopyOfAPendingIsTheOriginal(t *testing.T) {
	transport := answersLater{make(chan struct{}, 1), make(chan struct{})}
	pool, err := AsyncPoolOver(transport, Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	pending, err := pool.Go(&DiscoverVersionsRequest{}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	<-transport.asked
	duplicate := copyOf(pending)
	close(transport.answer)
	<-pending.Done
	pending.mu.Lock()
	cancelled := make(chan bool, 1)
	go func() { cancelled <- duplicate.Cancel() }()
	select {
	case <-cancelled:
		t.Fatal("it did not wait for the lock of the original")
	case <-time.After(50 * time.Millisecond):
	}
	pending.mu.Unlock()
	if <-cancelled {
		t.Error("cancelled once it was answered")
	}
}

// With Options.CancelledError, a call whose context ends says whether its
// request had been sent.
func TestACancelledCallSaysWhetherItWasSent(t *testing.T) {
	transport := answersLater{make(chan struct{}, 1), make(chan struct{})}
	pool, err := AsyncPoolOver(transport, Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	defer close(transport.answer)
	pool.cancelledError = true
	message, err := Encode(Structure(TagRequestMessage, Structure(TagRequestHeader)), EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(ctx context.Context, failed chan error) {
		_, err := pool.DiscoverVersions(ctx, &DiscoverVersionsRequest{})
		failed <- err
	}
	says := func(err error, nothingWasSent bool, cause error) {
		t.Helper()
		var failure *Error
		if !errors.As(err, &failure) || failure.Kind != StatusCancelled || failure.NothingWasSent != nothingWasSent || !errors.Is(err, cause) {
			t.Errorf("%v, not cancelled with NothingWasSent %v", err, nothingWasSent)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	sent, waiting := make(chan error, 1), make(chan error, 1)
	go ask(ctx, sent)
	<-transport.asked
	soon, stop := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stop()
	ask(soon, waiting)
	says(<-waiting, true, context.DeadlineExceeded)
	unsent := func(ctx context.Context, cause error) {
		t.Helper()
		_, err := pool.Acquire(ctx)
		says(err, true, cause)
		_, err = pool.Exchange(ctx, message, nil)
		says(err, true, cause)
	}
	unsent(soon, context.DeadlineExceeded)
	later, stopLater := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer stopLater()
	_, err = pool.Acquire(later)
	says(err, true, context.DeadlineExceeded)
	cancel()
	says(<-sent, false, context.Canceled)
	ask(ctx, waiting)
	says(<-waiting, true, context.Canceled)
	unsent(ctx, context.Canceled)
	_, err = pool.WithContext(ctx).GoExchange(message, nil, nil)
	says(err, true, context.Canceled)

	// A client taken from the pool says it as its pool.
	again := answersLater{make(chan struct{}, 1), make(chan struct{})}
	other, err := AsyncPoolOver(again, Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	defer close(again.answer)
	other.cancelledError = true
	client, err := other.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	during, end := context.WithCancel(context.Background())
	go func() {
		_, err := client.Exchange(during, message, nil)
		sent <- err
	}()
	<-again.asked
	end()
	says(<-sent, false, context.Canceled)
}

// An identifier crosses as it is: an empty text is not none, there or back.
func TestAnIdentifierGoesAndComesBack(t *testing.T) {
	a := newArena()
	defer a.free()
	for _, id := range []ID{{}, TextID(""), TextID("a-key"), NameID(""), ReferenceID("r"), IndexID(1)} {
		if back := getID(a.id(id)); back.IsZero() != id.IsZero() || back.Text != id.Text || back.Kind != id.Kind {
			t.Errorf("%#v came back as %#v", id, back)
		}
	}
}
