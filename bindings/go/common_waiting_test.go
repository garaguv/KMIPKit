//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The common tests (common_cases_test.go) of the calls of several requests:
// waiting for a deferred answer, and what is left when one stops half way.

// scripted are the options for a new server that fails as script says.
func (s *testServer) scripted(t *testing.T, script string) *kmipkit.Options {
	t.Helper()
	port := strings.TrimPrefix(s.ask(t, "script "+script), "script ")
	options := s.options()
	options.Port = uint16(must(strconv.ParseUint(port, 10, 16)))
	options.Version = kmipkit.Version21
	return options
}

// waited is what a wait ended in, and how many Polls the server was sent.
type waited struct {
	polled *kmipkit.PollResponse
	err    error
	polls  string
}

// waiter is what waits: a client, a pool and an asynchronous pool.
type waiter interface {
	WaitFor(ctx context.Context, value []byte, upTo time.Duration, options ...kmipkit.WaitOption) (*kmipkit.PollResponse, error)
}

// later asks for a key that a new server of script answers later, and gives the
// three that can wait for it.
func (s *testServer) later(t *testing.T, script string) (value []byte, waiters []waiter, port uint16) {
	t.Helper()
	options := s.scripted(t, script)
	options.Retry = &kmipkit.Retry{Attempts: 2, Delay: time.Millisecond, Also: []kmipkit.Operation{kmipkit.OperationPoll}}
	client := s.connect(t, options)
	pool := must(kmipkit.NewPool(options, 1))
	t.Cleanup(func() { _ = pool.Close() })
	async := must(kmipkit.NewAsyncPool(options, 1))
	t.Cleanup(func() { _ = async.Close() })
	err := client.SendWith(t.Context(), must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt)), nil,
		&kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorOptional})
	var pending *kmipkit.Error
	if !errors.As(err, &pending) || pending.Kind != kmipkit.StatusPending {
		t.Fatal(err)
	}
	return pending.CorrelationValue, []waiter{client, pool, async}, options.Port
}

func (s *testServer) waits(t *testing.T, script string, upTo time.Duration) []waited {
	t.Helper()
	var ends []waited
	for way := range 3 {
		value, waiters, port := s.later(t, script)
		polled, err := waiters[way].WaitFor(t.Context(), value, upTo, kmipkit.WithEvery(5*time.Millisecond))
		polls := strings.TrimPrefix(s.ask(t, fmt.Sprintf("sent %d Poll", port)), "sent ")
		ends = append(ends, waited{polled, err, polls})
	}
	return ends
}

func TestCommonWaitGivesTheAnswer(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "wait_gives_the_answer") {
		for _, end := range s.waits(t, row[0], 5*time.Second) {
			created := &kmipkit.CreateResponse{}
			if end.err != nil {
				t.Fatal(end.err)
			}
			err := end.polled.Into(created, kmipkit.Version21)
			expect(t, err == nil && created.UniqueIdentifier.Text != "", fmt.Sprint(err))
			expect(t, end.polls == row[1], end.polls)
		}
	}
}

func TestCommonWaitEndsWithTheValue(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "wait_ends_with_the_value") {
		ends := s.waits(t, row[0], 500*time.Millisecond)
		// A machine that stops while the last Poll is under way makes it one whose
		// answer may be lost: tried again, five times at most.
		for tries := 0; tries < 4 && slices.ContainsFunc(ends, func(end waited) bool {
			return !errors.Is(end.err, kmipkit.StatusPending)
		}); tries++ {
			ends = s.waits(t, row[0], 500*time.Millisecond)
		}
		for _, end := range ends {
			var failed *kmipkit.Error
			expect(t, errors.As(end.err, &failed) && failed.Kind == kmipkit.StatusPending &&
				hex.EncodeToString(failed.CorrelationValue) == row[1], fmt.Sprint(end.err))
		}
	}
}

func TestCommonWaitSaysALostAnswer(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "wait_says_a_lost_answer") {
		for _, end := range s.waits(t, row[0], 5*time.Second) {
			var failed *kmipkit.Error
			if !errors.As(end.err, &failed) || failed.Values == nil {
				t.Fatal(end.err)
			}
			values := failed.Values
			expect(t, hex.EncodeToString(failed.CorrelationValue) == row[1] && end.polls == row[2], end.polls)
			expect(t, values.Interrupted && values.During == kmipkit.OperationPoll && !values.MayRepeat &&
				len(values.Left) == 0 && len(values.Done) == 1, fmt.Sprintf("%+v", values))
			expect(t, values.Done[0] == kmipkit.Done{Operation: kmipkit.OperationPoll}, fmt.Sprintf("%+v", values.Done))
		}
	}
}

func TestCommonWaitOfZero(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "wait_of_zero") {
		for _, end := range s.waits(t, row[0], kmipkit.NoWait) {
			expect(t, (end.err == nil) == (row[1] == "answer"), fmt.Sprint(end.err))
			expect(t, end.err == nil || errors.Is(end.err, kmipkit.StatusPending), fmt.Sprint(end.err))
			expect(t, end.polls == "1", end.polls)
		}
	}
	value, waiters, port := s.later(t, "Create:Defers:0")
	for _, waiter := range waiters {
		_, err := waiter.WaitFor(t.Context(), value, 0)
		expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint(err))
		_, err = waiter.WaitFor(t.Context(), value, -time.Nanosecond)
		var ended *kmipkit.Error
		expect(t, errors.As(err, &ended) && ended.Kind == kmipkit.StatusPending && len(ended.CorrelationValue) == len(value), fmt.Sprint(err))
	}
	expect(t, s.ask(t, fmt.Sprintf("sent %d Poll", port)) == "sent 0", "nothing is sent")
}

func TestCommonWaitStoppedKeepsTheValue(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "wait_stopped_keeps_the_value") {
		value, waiters, _ := s.later(t, row[0])
		for _, waiter := range waiters {
			began := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			_, err := waiter.WaitFor(ctx, value, kmipkit.NoLimit, kmipkit.WithEvery(10*time.Millisecond), kmipkit.WithSilence(kmipkit.NoLimit))
			// The same, of one that had ended.
			_, before := waiter.WaitFor(ctx, value, kmipkit.NoLimit)
			cancel()
			expect(t, time.Since(began) < 5*time.Second, "it stops")
			var stopped *kmipkit.Error
			expect(t, errors.As(err, &stopped) && stopped.Values != nil && stopped.Values.Interrupted, fmt.Sprint(err))
			for _, err := range []error{err, before} {
				var failed *kmipkit.Error
				expect(t, errors.As(err, &failed) && failed.Kind == kmipkit.StatusCancelled &&
					hex.EncodeToString(failed.CorrelationValue) == row[1], fmt.Sprint(err))
				expect(t, errors.Is(err, context.DeadlineExceeded), fmt.Sprint(err))
			}
			_, err = waiter.WaitFor(t.Context(), value, kmipkit.NoWait)
			expect(t, errors.Is(err, kmipkit.StatusPending), fmt.Sprint(err))
		}
	}
}

func TestCommonInterruptedSaysWhatIsLeft(t *testing.T) {
	s := needServer(t)
	for _, row := range commonRows(t, "interrupted_says_what_is_left") {
		client := s.connect(t, s.scripted(t, row[0]))
		public := must(os.ReadFile(s.file("wrapping-key.pem")))
		key := must(client.CreateAESKey(t.Context(), 256, kmipkit.KeyPurposeEncrypt)).UniqueIdentifier
		_, err := kmipkit.BYOKWrap(client, key, kmipkit.CloudAWS, public, "")
		var failed *kmipkit.Error
		if !errors.As(err, &failed) || failed.Values == nil || len(failed.Values.Left) != 1 {
			t.Fatalf("%v: %v", row, err)
		}
		values, left, sure := failed.Values, failed.Values.Left[0], row[2] == "yes"
		expect(t, values.Interrupted && !values.MayRepeat && len(values.Done) == 0, fmt.Sprintf("%+v", values))
		expect(t, strconv.Itoa(int(values.During)) == row[1], fmt.Sprint(values.During))
		expect(t, left.Sure == sure && (left.Object != nil) == sure, fmt.Sprintf("%+v", left))
		expect(t, left.ObjectType == kmipkit.ObjectTypePublicKey, fmt.Sprint(left.ObjectType))
		expect(t, strings.HasPrefix(left.Name, "kmipkit-byok-") && left.Why != "", fmt.Sprintf("%+v", left))
	}
}

func TestWhatIsMarkedAsOnceIsNotSentAgain(t *testing.T) {
	s := needServer(t)
	options := s.scripted(t, "Locate:LostAfter,Locate:LostAfter,Locate:LostAfter")
	options.Retry = &kmipkit.Retry{Attempts: 2, Delay: time.Millisecond}
	pool := must(kmipkit.NewAsyncPool(options, 1))
	defer pool.Close()
	sent := func() string { return s.ask(t, fmt.Sprintf("sent %d Locate", options.Port)) }
	locate := &kmipkit.LocateRequest{}
	err := pool.SendWith(t.Context(), locate, &kmipkit.LocateResponse{}, kmipkit.CallOnce(nil))
	expect(t, err != nil, "the first is lost")
	batch := pool.NewBatch()
	must(batch.Add(locate, nil))
	kmipkit.BatchOnce(batch)
	_, err = batch.Send(t.Context())
	expect(t, err != nil, "the batch is lost")
	expect(t, sent() == "sent 2", sent())
	expect(t, pool.Send(t.Context(), locate, &kmipkit.LocateResponse{}) == nil, "it is asked again")
	expect(t, sent() == "sent 4", sent())
}
