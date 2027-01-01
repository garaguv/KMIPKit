//go:build !kmipkit_no_async

package kmipkit_test

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func acquire(t *testing.T, pool *kmipkit.AsyncPool) *kmipkit.AsyncClient {
	t.Helper()
	client, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("a client of the pool: %v", err)
	}
	return client
}

// allBack is whether the pool has all its connections: each can be had again.
func allBack(t *testing.T, pool *kmipkit.AsyncPool) {
	t.Helper()
	waitFor(t, "every connection is back", func() bool { return pool.InUse() == 0 })
	var clients []*kmipkit.AsyncClient
	for range pool.Size() {
		clients = append(clients, acquire(t, pool))
	}
	for _, client := range clients {
		client.Close()
	}
}

// What the pool is given while a client waits is what the client has; what it is
// given later is not kept by the client.
func TestAClientHasTheTraceOfWhenItWasLent(t *testing.T) {
	pool := openAsync(t, needServer(t).options(), 1)
	one := acquire(t, pool)
	taken := make(chan *kmipkit.AsyncClient, 1)
	go func() {
		client, err := pool.Acquire(ctx)
		if err != nil {
			t.Error(err)
		}
		taken <- client
	}()
	waitFor(t, "the other waits", func() bool { return pool.InFlight() == 1 })
	var traced, freed atomic.Int64
	expect(t, pool.SetTrace(func(kmipkit.Event) { traced.Add(1) }) == nil, "a trace")
	one.Close()
	client := <-taken
	if client == nil {
		return
	}
	defer client.Close()
	const changes = 20
	for range changes {
		block := new([3]atomic.Int64)
		runtime.AddCleanup(block, func(struct{}) { freed.Add(1) }, struct{}{})
		expect(t, pool.SetTrace(func(kmipkit.Event) { block[0].Add(1) }) == nil, "another")
	}
	expect(t, pool.SetTrace(nil) == nil, "none")
	waitFor(t, "the replaced traces are let go", func() bool { runtime.GC(); return freed.Load() == changes })
	before := traced.Load()
	expect(t, client.Send(ctx, serverQuery, nil) == nil && traced.Load() > before, "its trace")
}

func TestAClientOfAnAsyncPoolKeepsItsConnection(t *testing.T) {
	options := needServer(t).options()
	options.PoolWait = 50 * time.Millisecond
	pool := openAsync(t, options, 1)
	client := acquire(t, pool)
	expect(t, pool.InUse() == 1 && client.Size() == 1 && client.Version() == pool.Version(), "taken")

	// What is changed on it is its own.
	var traced atomic.Int64
	expect(t, client.SetTrace(func(kmipkit.Event) { traced.Add(1) }) == nil, "a trace")
	expect(t, client.AddCredential(userCredential("eva")) == nil, "a credential")
	of := func(pool *kmipkit.AsyncPool) string {
		text, err := pool.PreviewRequest(serverQuery, nil)
		expect(t, err == nil, fmt.Sprint(err))
		return text
	}
	expect(t, strings.Contains(of(&client.AsyncPool), "Credential") && !strings.Contains(of(pool), "Credential"), "its credential")
	if _, err := client.RemoveCredential(userCredential("eva")); err != nil {
		t.Fatal(err)
	}
	var senders sync.WaitGroup
	for range 4 {
		senders.Add(1)
		go func() {
			defer senders.Done()
			if err := client.Send(ctx, serverQuery, nil); err != nil {
				t.Error(err)
			}
		}()
	}
	senders.Wait()
	batch := client.NewBatch()
	receipt := added(batch.Add(serverQuery, nil))
	results, err := batch.Send(ctx)
	expect(t, err == nil && results.Err(receipt) == nil && traced.Load() > 0, fmt.Sprint(err))

	// The only connection is taken, for the pool and for the client.
	_, err = pool.Acquire(ctx)
	expect(t, kindOf(err) == kmipkit.StatusPoolTimeout, fmt.Sprint(err))
	_, err = client.Acquire(ctx)
	expect(t, kindOf(err) == kmipkit.StatusInvalidArgument, fmt.Sprint(err))

	expect(t, client.Close() == nil, "closed")
	expect(t, client.Close() == nil && client.Closed(), "closed again")
	err = client.Send(ctx, serverQuery, nil)
	expect(t, errors.Is(err, kmipkit.ErrClosed) && strings.Contains(err.Error(), "client"), fmt.Sprint(err))
	before := traced.Load()
	expect(t, pool.Send(ctx, serverQuery, nil) == nil && traced.Load() == before, "the trace of the pool")
	allBack(t, pool)

	// Closing the pool closes those it lent, and what is in flight ends.
	last := acquire(t, pool)
	pending, err := last.Go(serverQuery, nil, nil, nil)
	expect(t, err == nil && pool.Close() == nil && last.Closed(), "closed with its pool")
	expect(t, (<-pending.Done).Err == nil, "what was in flight")
	_, err = pool.Acquire(ctx)
	expect(t, errors.Is(err, kmipkit.ErrClosed), fmt.Sprint(err))
	expect(t, (&kmipkit.AsyncClient{}).Close() == nil, "one of nothing")
}

func TestAClientStartsWithTheHookOfItsPool(t *testing.T) {
	pool := openAsync(t, needServer(t).options(), 1)
	refuse := func(*kmipkit.Item) kmipkit.Verdict { return kmipkit.Refuse("nothing leaves") }
	expect(t, pool.SetRequestHook(refuse) == nil, "a hook")
	client := acquire(t, pool)
	expect(t, pool.SetRequestHook(nil) == nil, "no hook")
	runtime.GC()
	expect(t, kindOf(client.Send(ctx, serverQuery, nil)) == kmipkit.StatusRefused, "that of the pool")
	// Closed by its own hook: where nothing waits for it, and where it would.
	var closed atomic.Value
	err := client.SetRequestHook(func(*kmipkit.Item) kmipkit.Verdict {
		closed.Store(fmt.Sprint(client.Close()))
		return kmipkit.Send()
	})
	expect(t, err == nil, "its own")
	expect(t, client.ValidateRequest(serverQuery, nil) == nil, "validated")
	expect(t, strings.Contains(closed.Load().(string), "cannot be closed") && !client.Closed(), closed.Load().(string))
	expect(t, client.Send(ctx, serverQuery, nil) == nil, "sent")
	expect(t, closed.Load() == "<nil>" && client.Closed(), closed.Load().(string))
	allBack(t, pool)
}

// closesItsClient is a transport that closes the client that goes over it, in what it is asked.
type closesItsClient struct {
	written
	inTLS, inClose func()
}

func (c *closesItsClient) TLSDetails() (kmipkit.TLSDetails, bool) {
	if c.inTLS != nil {
		c.inTLS()
	}
	return overTLS, true
}

func (c *closesItsClient) Close() error {
	if c.inClose != nil {
		c.inClose()
	}
	return nil
}

func TestAClientClosedByTheTLSDetailsOfItsTransport(t *testing.T) {
	transport := &closesItsClient{}
	pool := overAsync(t, transport, kmipkit.Version21)
	client := acquire(t, pool)
	var closed error
	transport.inTLS = func() { closed = client.Close() }
	inTime(t, func() {
		details, ok := client.TLSDetails()
		expect(t, ok && details == overTLS, "what it says")
	})
	expect(t, errors.Is(closed, kmipkit.StatusInvalidArgument) && !client.Closed(), fmt.Sprint(closed))
	transport.inTLS = nil
	expect(t, client.Send(ctx, serverQuery, nil) == nil && client.Close() == nil, "it goes on")
}

// The pool is closed first, so that giving the client back closes the connection.
func TestAClientClosedByTheCloseOfItsTransport(t *testing.T) {
	transport := &closesItsClient{}
	pool := overAsync(t, transport, kmipkit.Version21)
	client := acquire(t, pool)
	var again atomic.Value
	transport.inClose = func() { again.Store(fmt.Sprint(client.Close())) }
	inTime(t, func() {
		pool.CloseNow()
		client.Close()
		pool.Close()
	})
	expect(t, again.Load() == "<nil>", fmt.Sprint(again.Load()))
}

func TestAClientNobodyWaitsForGoesBack(t *testing.T) {
	pool := openAsync(t, needServer(t).options(), 2)
	for turn := range 200 {
		soon, cancel := context.WithTimeout(ctx, time.Duration(turn)*time.Microsecond)
		client, err := pool.Acquire(soon)
		cancel()
		if err == nil {
			client.Close()
		} else if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	}
	allBack(t, pool)
	// One that was got and lost.
	acquire(t, pool)
	waitFor(t, "a lost client is back", func() bool { runtime.GC(); return pool.InUse() == 0 })
	allBack(t, pool)
}

func TestAMessageAlreadyEncodedThroughAnAsyncPool(t *testing.T) {
	pool := openAsync(t, needServer(t).options(), 1)
	answer, err := pool.Exchange(ctx, encodedQuery(t), nil)
	expect(t, err == nil, fmt.Sprint(err))
	expectResponse(t, answer)
	pending, err := pool.GoExchange(encodedQuery(t), nil, nil)
	expect(t, err == nil && (<-pending.Done).Err == nil && pending.String() == "Pending{Message}", fmt.Sprint(pending, err))
	expectResponse(t, pending.Answer)
	payload, err := pool.SendOperation(ctx, kmipkit.OperationDiscoverVersions, nil, nil)
	expect(t, err == nil && payload.Child(kmipkit.TagProtocolVersion) != nil, fmt.Sprint("an operation of KMIP: ", err))
}

func TestAnAsyncTransportThatSentNothingIsKept(t *testing.T) {
	down := &tunnel{loopBack: loopBack{handler: &kmipkit.Handler{}}}
	pool, err := kmipkit.AsyncPoolOver(down, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	keepsATunnel(t, down, pool)
	// It is told the limit of the call.
	err = pool.SendWith(ctx, serverQuery, nil, &kmipkit.CallOptions{ExchangeTimeout: 1500 * time.Millisecond})
	expect(t, err == nil && time.Duration(down.limit.Load()) == 1500*time.Millisecond, fmt.Sprint(err, down.limit.Load()))
}
