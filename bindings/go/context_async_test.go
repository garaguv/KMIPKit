//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestTheRequestsOfAnAsyncPoolHaveTheirContext(t *testing.T) {
	s := needServer(t)
	events := &told{}
	options := s.options()
	options.Trace = events.trace
	pool := openAsync(t, options, 2)
	view := pool.WithContext(task("view"))
	batch := func(pool *kmipkit.AsyncPool) *kmipkit.Batch {
		b := pool.NewBatch()
		added(b.Add(serverQuery, nil))
		return b
	}
	for name, call := range map[string]func(*kmipkit.AsyncPool, context.Context) error{
		"send": func(pool *kmipkit.AsyncPool, ctx context.Context) error { return pool.Send(ctx, serverQuery, nil) },
		"raw": func(pool *kmipkit.AsyncPool, ctx context.Context) error {
			_, err := pool.SendRaw(ctx, serverQuery, nil)
			return err
		},
		"batch": func(pool *kmipkit.AsyncPool, ctx context.Context) error {
			_, err := batch(pool).Send(ctx)
			return err
		},
		"operation": func(pool *kmipkit.AsyncPool, ctx context.Context) error {
			_, err := pool.SendOperation(ctx, 0x80000001, nil, nil)
			return err
		},
		"detect": func(pool *kmipkit.AsyncPool, ctx context.Context) error {
			_, err := pool.DetectProfile(ctx)
			return err
		},
		"retire": func(pool *kmipkit.AsyncPool, ctx context.Context) error {
			made, err := pool.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt)
			if err != nil {
				return err
			}
			reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
			_, err = pool.Retire(ctx, made.UniqueIdentifier, reason)
			return err
		},
	} {
		expect(t, call(pool, task("given")) == nil, name)
		events.all(t, name+" with a context", "given")
		expect(t, call(pool, nil) == nil, name)
		events.all(t, name+" without one", "none")
		expect(t, call(view, nil) == nil, name)
		events.all(t, name+" of a view", "view")
		expect(t, call(view, task("given")) == nil, name)
		events.all(t, name+" of a view with a context", "given")
	}
	expect(t, events.other["given"] > 0 && events.other["view"] > 0, fmt.Sprint("others: ", events.other))

	// What is given and not waited for has that of the view, each its own.
	var given []*kmipkit.Pending
	var want []string
	for i := range 10 {
		of := pool.WithContext(task(fmt.Sprint(i)))
		first, err := of.Go(serverQuery, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		second, err := of.GoBatch(batch(pool), nil)
		if err != nil {
			t.Fatal(err)
		}
		given = append(given, first, second)
		want = append(want, fmt.Sprint(i, ": Batch"), fmt.Sprint(i, ": Query"))
	}
	for _, pending := range given {
		expect(t, (<-pending.Done).Err == nil, "answered")
	}
	got := events.taken()
	sort.Strings(got)
	expect(t, fmt.Sprint(got) == fmt.Sprint(want), fmt.Sprint("in flight at once: ", got))

	ended, cancel := context.WithCancel(ctx)
	cancel()
	of := pool.WithContext(ended)
	_, err := of.Go(serverQuery, nil, nil, nil)
	expect(t, errors.Is(err, context.Canceled), "ended: Go")
	_, err = of.GoRaw(serverQuery, nil, nil)
	expect(t, errors.Is(err, context.Canceled), "ended: GoRaw")
	_, err = of.GoBatch(batch(pool), nil)
	expect(t, errors.Is(err, context.Canceled), "ended: GoBatch")
	expect(t, errors.Is(of.Send(nil, serverQuery, nil), context.Canceled), "ended: Send")
	expect(t, len(events.taken()) == 0, "nothing sent")
	// The mistakes of a view are those of what it is a view of.
	err = view.Send(nil, &kmipkit.CreateRequest{}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) && !errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
	expect(t, view.Close() == nil && pool.Closed() && view.Closed(), "closed")
	expect(t, errors.Is(view.Send(nil, serverQuery, nil), kmipkit.ErrClosed), "used after its Close")
}

// A request abandoned under way is told as cancelled, with its context.
func TestARequestCancelledUnderWayIsToldWithItsContext(t *testing.T) {
	transport := newHeld()
	pool := overAsync(t, transport, kmipkit.Version21)
	events := &told{}
	expect(t, pool.SetTrace(events.trace) == nil, "trace")
	underWay, cancel := context.WithCancel(task("stopped"))
	failed := make(chan error, 1)
	// The view's context abandons what waits, as one given to the call.
	go func() { failed <- pool.WithContext(underWay).Send(nil, serverQuery, nil) }()
	<-transport.asked
	cancel()
	expect(t, errors.Is(<-failed, context.Canceled), "abandoned")
	waitFor(t, "nothing in flight", func() bool { return pool.InFlight() == 0 })
	got := events.taken()
	expect(t, fmt.Sprint(got) == "[stopped: Query CANCELLED]", fmt.Sprint(got))
	close(transport.answer)
}
