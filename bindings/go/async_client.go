//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"runtime/cgo"
	"sync"
	"weak"
)

// AsyncClient is one connection of an AsyncPool, kept for several requests:
// what AsyncPool.Acquire gives. It is a pool of one connection, with every
// method of one, until Close gives it back; one that is lost goes back when it
// is collected. What takes an *AsyncPool takes &client.AsyncPool. From 1.5.0 on.
//
// Its requests go one after the other, however many goroutines send. What is
// changed on it (a credential, the settings, the trace, the request hook) is its
// own, and ends when it goes back. If its connection is lost, or a request of it
// is abandoned half way, the next one opens another: what the server kept of the
// first, such as a session, is gone. InFlight counts the requests of the whole
// pool. Close does not wait, for the requests in flight end first, and may be
// called by any function the library calls, but for the request hook that its own
// ValidateRequest or PreviewRequest asks. Closing the pool closes it.
type AsyncClient struct {
	AsyncPool
}

// lentClients are the clients taken from a pool that are not closed.
type lentClients struct {
	mu      sync.Mutex
	closed  bool
	clients map[*asyncHeld]weak.Pointer[AsyncClient]
}

// add counts a client, unless the pool is closed, or closing.
func (l *lentClients) add(client *AsyncClient) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	if l.clients == nil {
		l.clients = map[*asyncHeld]weak.Pointer[AsyncClient]{}
	}
	l.clients[client.held] = weak.Make(client)
	return true
}

func (l *lentClients) remove(held *asyncHeld) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.clients, held)
}

// close lets no other be added, and gives those there are.
func (l *lentClients) close() []*AsyncClient {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	var clients []*AsyncClient
	for _, each := range l.clients {
		if client := each.Value(); client != nil {
			clients = append(clients, client)
		}
	}
	return clients
}

// Acquire takes a connection of the pool, for several requests that go over the
// same one, such as those of a session the server ties to its connection. If all
// are in use it waits for one as long as Options.PoolWait says
// (StatusPoolTimeout then), or until the context ends, which loses no
// connection. Close gives the client back. From an AsyncClient itself it is an
// error of kind StatusInvalidArgument. (Get is the operation of KMIP.) From
// 1.5.0 on.
func (p *AsyncPool) Acquire(ctx context.Context) (*AsyncClient, error) {
	if C.kmipkit_go_client_exchange_present() == 0 {
		return nil, olderThan("1.5.0", "AsyncPool.Acquire")
	}
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	pending := &Pending{Done: pendingChannel(nil), from: original(p.self, p), ctx: ctx}
	err = p.with(func(pool *C.kmip_async_pool) error {
		handle := p.handle(pending)
		var failure *C.kmip_error
		if status := C.kmipkit_go_async_pool_get(pool, C.uintptr_t(handle), &failure); status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	pending.client.ctx = p.ctx
	return pending.client, nil
}

//export goClientCompletion
func goClientCompletion(user C.uintptr_t, status C.kmip_status, taken *C.kmip_async_client, failure *C.kmip_error) {
	pending := cgo.Handle(user).Value().(*Pending)
	functions, requests := pending.functions, pending.pool
	pending.ended()
	var client *AsyncClient
	if status == C.KMIP_STATUS_OK {
		client = &AsyncClient{}
		client.from = pending.from
		client.cancelledError = pending.from.cancelledError
		client.hold(&asyncHeld{
			pool:     C.kmipkit_go_async_client_pool(taken),
			requests: requests,
			client:   taken,
			from:     pending.from,
			// Those its connection may have, or those that replaced them.
			functions: asyncFunctions{&asyncFunction{of: functions.trace}, &asyncFunction{of: functions.hook}},
		})
	}
	given := false
	pending.complete(func() {
		switch {
		case client == nil:
			pending.Err = readError(status, failure)
		case !pending.from.lent.add(client):
			// Closed while this waited for a connection.
			pending.Err = pending.from.closed()
		default:
			pending.client, given = client, true
		}
	})
	if client != nil && !given {
		client.Close() // Nobody waits for it.
	}
}
