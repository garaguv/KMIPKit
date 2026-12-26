package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"runtime"
	"sync"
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
}

func (h *poolHeld) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.freeIfDone()
}

// returned is called when a lent client is freed.
func (h *poolHeld) returned() {
	h.mu.Lock()
	defer h.mu.Unlock()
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
	held := &poolHeld{pool: pool, handles: handles}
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

func (p *Pool) take(ctx context.Context, wait bool) (*Client, error) {
	ctx, err := contextOf(ctx, p.ctx)
	if err != nil {
		return nil, err
	}
	// To the end: collected, the pool is closed, and what it lent refused.
	defer runtime.KeepAlive(p)
	h := p.held
	if h == nil {
		return nil, errClosed("pool")
	}
	h.mu.Lock()
	if h.closed || h.pool == nil {
		h.mu.Unlock()
		return nil, errClosed("pool")
	}
	pool := h.pool
	// Counted before the wait, so that the pool is not freed under it.
	h.lent++
	h.mu.Unlock()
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
		h.returned()
		if status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
		}
		return nil, nil
	}
	c := newClient(&clientHeld{client: client, pool: h})
	c.borrowed = true
	c.ctx = p.ctx
	h.mu.Lock()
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

// ValidateRequest is Client.ValidateRequest for a request that would go
// through the pool: it takes a connection (waiting for one as Acquire
// does), checks the request against it without sending anything, and
// gives it back. options may be nil.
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

// Close closes the pool. The C pool goes once every client it lent has been
// given back, and an Acquire that waits for one of them fails then. Closing
// twice does nothing.
func (p *Pool) Close() error {
	p = original(p.self, p)
	if p.held == nil {
		return nil
	}
	p.cleanup.Stop()
	p.held.close()
	return nil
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
