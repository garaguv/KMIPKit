package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"unsafe"
	"weak"
)

// Pool is connections to one server shared by goroutines. A client of the
// pool is a client like any other, and Close gives it back. What a pool
// does when a connection breaks, and what is sent again, is in
// docs/connections.md.
//
// A Client can already be shared by goroutines, which then take turns; a
// pool lets them send at the same time, each on a connection of its own.
type Pool struct {
	operations
	// self is what a view (WithContext) is of, and ctx that of its calls.
	self    *Pool
	ctx     context.Context
	held    *poolHeld
	cleanup runtime.Cleanup
}

// poolHeld is what a pool holds outside Go. The C pool is freed when the
// pool is closed and every client it lent has been given back, in
// whichever order the two happen (Close, or the garbage collector).
type poolHeld struct {
	mu      sync.Mutex
	pool    *C.kmip_pool
	handles optionHandles
	lent    int
	closed  bool
	// clients are those lent, for CloseAll; one that is forgotten can still be
	// collected.
	clients map[*clientHeld]weak.Pointer[Client]
}

func (h *poolHeld) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.freeIfDone()
}

// returned is called when a lent client is freed, or nil: what was counted has
// ended.
func (h *poolHeld) returned(client *clientHeld) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.clients, client)
	h.lent--
	h.freeIfDone()
}

func (h *poolHeld) freeIfDone() {
	if h.closed && h.lent == 0 && h.pool != nil {
		C.kmip_pool_free(h.pool)
		h.pool = nil
		h.handles.delete()
	}
}

// NewPool is a pool of at most size connections, opened as they are needed.
func NewPool(options *Options, size int) (*Pool, error) {
	a := newArena()
	defer a.free()
	c, handles := a.options(options)
	cSize := a.count("the size of the pool", size)
	if a.err != nil {
		handles.delete()
		return nil, a.err
	}
	var pool *C.kmip_pool
	var failure *C.kmip_error
	if status := C.kmip_pool_new(c, cSize, &pool, &failure); status != C.KMIP_STATUS_OK {
		handles.delete()
		return nil, newError(status, failure)
	}
	held := &poolHeld{pool: pool, handles: handles, clients: map[*clientHeld]weak.Pointer[Client]{}}
	p := &Pool{held: held}
	p.operations.send = p.SendWith
	p.cleanup = runtime.AddCleanup(p, (*poolHeld).close, held)
	return p, nil
}

// Acquire takes a connection of the pool, waiting for one if all are in use
// as long as Options.PoolWait says (StatusPoolTimeout then). The context is
// looked at before waiting, not during. Close gives the client back.
func (p *Pool) Acquire(ctx context.Context) (*Client, error) {
	return p.take(ctx, true)
}

// TryAcquire is Acquire without waiting: nil, and no error, if every
// connection is in use.
func (p *Pool) TryAcquire() (*Client, error) { return p.take(nil, false) }

// hold is the C pool, which is not freed until returned is called.
func (h *poolHeld) hold() (*C.kmip_pool, error) {
	if h == nil {
		return nil, errClosed("pool")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.pool == nil {
		return nil, errClosed("pool")
	}
	h.lent++
	return h.pool, nil
}

func (p *Pool) take(ctx context.Context, wait bool) (*Client, error) {
	ctx, err := contextOf(ctx, p.ctx)
	if err != nil {
		return nil, err
	}
	// To the end: collected, the pool is closed, and what it lent refused.
	defer runtime.KeepAlive(p)
	h := p.held
	// Counted before the wait, so that the pool is not freed under it.
	pool, err := h.hold()
	if err != nil {
		return nil, err
	}
	var client *C.kmip_client
	var failure *C.kmip_error
	var status C.kmip_status
	// The trace is told of the wait on this thread.
	runtime.LockOSThread()
	leave := enter(ctx)
	if wait {
		status = C.kmip_pool_get(pool, &client, &failure)
	} else {
		status = C.kmip_pool_try_get(pool, &client, &failure)
	}
	leave()
	runtime.UnlockOSThread()
	if status != C.KMIP_STATUS_OK || client == nil {
		h.returned(nil)
		if status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
		}
		return nil, nil
	}
	c := newClient(&clientHeld{client: client, pool: h})
	c.borrowed = true
	c.ctx = p.ctx
	h.mu.Lock()
	h.clients[c.held] = weak.Make(c)
	closed := h.closed
	h.mu.Unlock()
	if closed {
		// Closed while this waited: what it got is for the next that waits.
		c.Close()
		return nil, errClosed("pool")
	}
	return c, nil
}

// Size is how many connections the pool may have.
func (p *Pool) Size() int {
	return p.count(func(pool *C.kmip_pool) C.size_t { return C.kmip_pool_size(pool) })
}

// Idle is how many connections are open and not in use.
func (p *Pool) Idle() int {
	return p.count(func(pool *C.kmip_pool) C.size_t { return C.kmip_pool_idle(pool) })
}

// InUse is how many connections the pool has lent and not had back. From
// 1.2.0 on: -1 with an older kmipkit_c, which does not say it.
func (p *Pool) InUse() int {
	return p.count(func(pool *C.kmip_pool) C.size_t { return C.size_t(C.kmipkit_go_pool_in_use(pool)) })
}

func (p *Pool) count(f func(*C.kmip_pool) C.size_t) int {
	defer runtime.KeepAlive(p)
	h := p.held
	if h == nil {
		return 0
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pool == nil {
		return 0
	}
	return int(f(h.pool))
}

// Send takes a connection, sends the request on it and gives it back.
func (p *Pool) Send(ctx context.Context, request Request, response Response) error {
	return p.SendWith(ctx, request, response, nil)
}

// SendWith is Send with what a request is sent with besides its fields.
func (p *Pool) SendWith(ctx context.Context, request Request, response Response, options *CallOptions) error {
	if err := check(ctx, request, response); err != nil {
		return err
	}
	client, err := p.Acquire(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.SendWith(ctx, request, response, options)
}

// ValidateRequestOffline is Client.ValidateRequest for a request that would go
// through the pool, without a connection: it neither opens one nor waits for
// one, and sends nothing. The request is checked for the version of KMIP the
// first connection of the pool agreed on; before there is one, for the newest
// of Options.Versions. options may be nil. From 1.5.0 on; it needs kmipkit_c
// 1.4.0.
func (p *Pool) ValidateRequestOffline(request Request, options *CallOptions) error {
	return p.offline(request, options, "Pool.ValidateRequestOffline",
		func(pool *C.kmip_pool, r unsafe.Pointer, call *C.kmip_call, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_pool_request_validate(pool, C.uint32_t(request.requestOf()), r, call, failure)
		})
}

// PreviewRequestOffline is Client.PreviewRequest for a request that would go
// through the pool, without a connection, as ValidateRequestOffline. From
// 1.5.0 on; it needs kmipkit_c 1.4.0.
func (p *Pool) PreviewRequestOffline(request Request, options *CallOptions) (string, error) {
	var out *C.char
	err := p.offline(request, options, "Pool.PreviewRequestOffline",
		func(pool *C.kmip_pool, r unsafe.Pointer, call *C.kmip_call, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_pool_request_preview(pool, C.uint32_t(request.requestOf()), r, call, &out, failure)
		})
	if err != nil {
		return "", err
	}
	return takeText(out), nil
}

func (p *Pool) offline(request Request, options *CallOptions, what string,
	ask func(*C.kmip_pool, unsafe.Pointer, *C.kmip_call, **C.kmip_error) C.kmip_status) error {
	if err := check(nil, request, nil); err != nil {
		return err
	}
	if C.kmipkit_go_send_operation_present() == 0 {
		return olderThan140(what)
	}
	defer runtime.KeepAlive(p)
	h := p.held
	pool, err := h.hold()
	if err != nil {
		return err
	}
	defer h.returned(nil)
	a := newArena()
	defer a.free()
	r := request.toC(a)
	call := a.call(options)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := ask(pool, r, call, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// ValidateRequest is Client.ValidateRequest for a request that would go
// through the pool: it takes a connection (waiting for one as Acquire
// does), checks the request against it without sending anything, and
// gives it back. ValidateRequestOffline needs none. options may be nil.
func (p *Pool) ValidateRequest(request Request, options *CallOptions) error {
	if err := check(nil, request, nil); err != nil {
		return err
	}
	client, err := p.take(nil, true)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.ValidateRequest(request, options)
}

// PreviewRequest is Client.PreviewRequest for a request that would go
// through the pool, with a connection taken as ValidateRequest takes it.
// Nothing is sent. options may be nil.
func (p *Pool) PreviewRequest(request Request, options *CallOptions) (string, error) {
	if err := check(nil, request, nil); err != nil {
		return "", err
	}
	client, err := p.take(nil, true)
	if err != nil {
		return "", err
	}
	defer client.Close()
	return client.PreviewRequest(request, options)
}

// Close closes the pool. A client it lent goes on working until it is given
// back (CloseAll closes them too). The C pool goes once every one has been, and
// an Acquire that waits for one of them fails then. Closing twice does nothing.
func (p *Pool) Close() error {
	p = original(p.self, p)
	if p.held == nil {
		return nil
	}
	p.cleanup.Stop()
	p.held.close()
	return nil
}

// CloseAll closes the pool and the clients it lent, each after the call it is
// in, which it waits for. Every later call of theirs fails with ErrClosed, as
// one of the pool does, and nothing is sent. It fails if a function that a
// call of one of them is waiting for (a request hook, a trace) calls it: that
// client is not closed then. It can be called after Close. From 1.5.0 on.
func (p *Pool) CloseAll() error {
	p = original(p.self, p)
	if err := p.Close(); err != nil || p.held == nil {
		return err
	}
	p.held.mu.Lock()
	lent := make([]weak.Pointer[Client], 0, len(p.held.clients))
	for _, client := range p.held.clients {
		lent = append(lent, client)
	}
	p.held.mu.Unlock()
	var failed error
	for _, each := range lent {
		// Nil if nobody has it any more: it is given back when it is collected.
		if client := each.Value(); client != nil {
			failed = errors.Join(failed, client.Close())
		}
	}
	return failed
}

// Closed is whether it is closed. From 1.3.0 on.
func (p *Pool) Closed() bool {
	if p.held == nil {
		return true
	}
	p.held.mu.Lock()
	defer p.held.mu.Unlock()
	return p.held.closed
}
