//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"fmt"
	"runtime"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"unsafe"
)

// AsyncPool is connections to one server for requests that do not block a
// thread each: they are given to the library, which advances all of them on
// one thread of its own (a hundred requests in flight are one thread, not a
// hundred), and each answer is handed back when it arrives.
//
// In Go, a goroutine that waits is cheap, so the pool is used as any other
// sender: Send (and the methods named after the operations) waits for the
// answer, and its context is honoured while it waits. Go starts a request
// and returns at once, as net/rpc's Client.Go does: the Pending it returns
// is sent on a channel when the answer arrives.
//
// A Send whose context ends fails with an *Error of kind StatusCancelled,
// leaves its response as it was and abandons the request: one that waits for a
// connection is not sent, and Error.NothingWasSent says so; the connection of
// one already sent is closed, and the server may have done it. errors.Is finds
// the error of the context in it. A RequestHook that is running is waited for:
// until it ends nobody knows whether the request leaves. What Go gave is
// abandoned with Pending.Cancel.
//
// What the Options said can be changed while the pool is used
// (AddCredential, SetSettings, SetTrace, SetRequestHook...). Acquire takes one
// of its connections for several requests. AsyncPoolOver makes one over a
// transport of the caller's.
type AsyncPool struct {
	operations
	self *AsyncPool
	// ctx is that of the calls of a view (WithContext).
	ctx context.Context
	// mu guards held. Nothing is waited for with it: Close frees the pool
	// outside it, so that a function it calls that uses the pool
	// meanwhile fails instead of blocking what Close waits for. Only Close
	// takes it alone, and who shares it never waits for it (enter).
	mu sync.RWMutex
	// held is nil once the pool is closed.
	held *asyncHeld
	// stopped is whether Close or CloseNow began: held is there until the calls
	// that have it end. The clients taken from the pool read it, with no lock.
	stopped atomic.Bool
	// closing makes a second Close wait for the first.
	closing sync.Mutex
	// transport is that of an AsyncPoolOver.
	transport *asyncTransport
	version   Version
	size      int
	cleanup   runtime.Cleanup
	// lent are the clients taken from the pool, and from the pool an
	// AsyncClient was taken from.
	lent lentClients
	from *AsyncPool
}

// asyncHeld is what an asynchronous pool holds outside Go.
type asyncHeld struct {
	pool *C.kmip_async_pool
	// number is that of the AsyncPool, which this does not keep.
	number C.uintptr_t
	// changing guards functions. Nothing of the program runs with it.
	changing  sync.Mutex
	functions asyncFunctions
	// requests is the pool C cancels the requests of this one in: itself, or
	// the one a client was taken from.
	requests *C.kmip_async_pool
	// client is that of an AsyncClient, whose pool goes with it, and from the
	// pool it was taken from, which goes after it.
	client *C.kmip_async_client
	from   *AsyncPool
}

// now are the functions of the pool as they are, which hold those given later.
func (h *asyncHeld) now() asyncFunctions {
	h.changing.Lock()
	defer h.changing.Unlock()
	return h.functions
}

func (h *asyncHeld) free() {
	if h.client != nil {
		// It waits for nothing; the requests in flight keep their functions.
		h.from.lent.remove(h)
		C.kmipkit_go_async_client_free(h.number, h.client)
		return
	}
	C.kmip_async_pool_free(h.pool)
	runtime.KeepAlive(h.functions)
	// The transport's handle is deleted by its close function, which the
	// library has called by now.
}

func newAsyncPool(pool *C.kmip_async_pool, handles optionHandles) *AsyncPool {
	p := &AsyncPool{}
	p.hold(&asyncHeld{pool: pool, requests: pool,
		functions: asyncFunctions{newAsyncFunction(handles.trace), newAsyncFunction(handles.hook)}})
	return p
}

func (p *AsyncPool) hold(held *asyncHeld) {
	p.held, p.version = held, Version(C.kmip_async_pool_version(held.pool))
	p.size = int(C.kmip_async_pool_size(held.pool))
	p.self, held.number = p, p.number()
	p.operations.send = p.SendWith
	p.cleanup = runtime.AddCleanup(p, (*asyncHeld).free, held)
}

// closed is the error of what is used after Close.
func (p *AsyncPool) closed() *Error {
	if p.from != nil {
		return errClosed("asynchronous client")
	}
	return errClosed("asynchronous pool")
}

// number names the pool to the functions of shim.c that say whether this
// thread is in its hook.
func (p *AsyncPool) number() C.uintptr_t { return C.uintptr_t(uintptr(unsafe.Pointer(p))) }

// NewAsyncPool is an asynchronous pool of at most size connections, with
// its thread. The first connection is opened now, to agree with the server
// on the version of KMIP: if the server cannot be reached, this fails.
func NewAsyncPool(options *Options, size int) (*AsyncPool, error) {
	return NewAsyncPoolContext(context.Background(), options, size)
}

// NewAsyncPoolContext is NewAsyncPool until ctx ends: then it fails with an error
// of kind StatusCancelled, in which errors.Is finds that of ctx. While the system
// looks for the address of the host, it returns once the system has answered. The
// pool does not keep ctx. From 1.6.0 on.
func NewAsyncPoolContext(ctx context.Context, options *Options, size int) (*AsyncPool, error) {
	if err := ended(ctx); err != nil {
		return nil, err
	}
	a := newArena()
	defer a.free()
	c, handles := a.options(options)
	cSize := a.count("the size of the pool", size)
	if a.err != nil {
		handles.delete()
		return nil, a.err
	}
	C.kmipkit_go_async_options(c)
	var pool *C.kmip_async_pool
	var failure *C.kmip_error
	opening := C.kmip_async_opening_new()
	cancelled := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		C.kmip_async_opening_cancel(opening)
		close(cancelled)
	})
	status := C.kmip_async_pool_new(c, cSize, opening, &pool, &failure)
	if !stop() {
		<-cancelled
	}
	C.kmip_async_opening_free(opening)
	if status != C.KMIP_STATUS_OK {
		handles.delete()
		err := newError(status, failure)
		if err.Kind == StatusCancelled {
			err.cause = ctx.Err()
		}
		return nil, err
	}
	p := newAsyncPool(pool, handles)
	return p, nil
}

// WithContext is the pool for the calls that belong to ctx, as
// Client.WithContext: a view of the same pool. A context given to a call wins
// over ctx. Without one, a call that waits (Send, Create, Retire...) is abandoned when ctx
// ends, as Send is; what is given with Go, GoRaw or GoBatch is refused if ctx has ended,
// and goes on if it ends afterwards: Pending.Cancel abandons it. Closing it
// closes the pool. From 1.4.0 on.
func (p *AsyncPool) WithContext(ctx context.Context) *AsyncPool {
	of := original(p.self, p)
	view := &AsyncPool{self: of, ctx: ctx, version: of.version, size: of.size}
	view.operations.send = view.SendWith
	return view
}

// Close closes the clients taken from the pool (Acquire), waits until every
// request given has been answered, or has failed,
// and its Pending delivered (Options.Timeout bounds each read and write, not
// that wait), closes the connections and stops the thread of the pool.
// A call that starts meanwhile fails. Closing twice does nothing. It fails,
// and closes nothing, if a function the pool calls (its trace, its request
// hook, its transport) calls it, or a handler of the logs in the
// middle of a line: it could wait for itself. CloseNow does not wait.
func (p *AsyncPool) Close() error {
	p = original(p.self, p)
	if p.from != nil {
		if C.kmipkit_go_calling_here(p.number()) != 0 {
			if !p.enter() {
				return nil // It is being closed: this is the Close of its transport.
			}
			p.mu.RUnlock()
			return argumentError("the asynchronous client cannot be closed by the request hook its ValidateRequest or PreviewRequest asks, nor by the transport its TLSDetails asks")
		}
		// A line of the logs does not say whose thread it is on.
	} else if C.kmipkit_go_on_a_pool_thread() != 0 || C.kmipkit_go_in_a_line() != 0 || p.transport.exchangesHere() {
		return argumentError("the asynchronous pool cannot be closed by a function it calls (a trace, a request hook, a transport), nor by a handler of the logs")
	}
	// Before it waits for anything: a request hook that is running can ask.
	p.stopped.Store(true)
	p.closing.Lock()
	defer p.closing.Unlock()
	p.mu.Lock()
	held := p.held
	p.held = nil
	p.mu.Unlock()
	if held == nil {
		return nil
	}
	p.cleanup.Stop()
	for _, client := range p.lent.close() {
		client.Close()
	}
	held.free()
	return nil
}

// CloseNow is Close without waiting, and may be called from anywhere. The
// requests under way end as they would, and what the pool has is freed then, in
// another goroutine; those that wait for a connection fail with an error of kind
// StatusConfiguration, and are not sent; those made from now on, with ErrClosed.
// A Close after it waits. From 1.6.0 on.
func (p *AsyncPool) CloseNow() {
	p = original(p.self, p)
	p.stopped.Store(true)
	// If not, Close has begun.
	if p.mu.TryRLock() {
		if p.held != nil {
			C.kmip_async_pool_close_now(p.held.pool)
		}
		p.mu.RUnlock()
	}
	go func() { _ = p.Close() }()
}

// Closed is whether it is closed, or being closed. From 1.3.0 on.
func (p *AsyncPool) Closed() bool {
	p = original(p.self, p)
	// Not with mu: Close waits for it, and may be waiting for who asks.
	return p.stopped.Load() || p.from != nil && p.from.stopped.Load()
}

// enter shares mu, until mu.RUnlock, or says that the pool takes no more calls. It does
// not wait: a request hook runs with mu shared (ValidateRequest) and may use its pool,
// and behind a Close that waits for that hook it would wait for ever.
func (p *AsyncPool) enter() bool {
	if !p.mu.TryRLock() {
		return false
	}
	if p.held == nil || p.Closed() {
		p.mu.RUnlock()
		return false
	}
	return true
}

// Version is the version of KMIP the pool speaks.
func (p *AsyncPool) Version() Version { return p.version }

// TLSDetails is what TLS agreed on for the pool's connections: that of the one
// used last, known from the moment the pool is made. false when the transport
// is not TLS or the pool is closed.
func (p *AsyncPool) TLSDetails() (TLSDetails, bool) {
	var details TLSDetails
	err := p.with(func(pool *C.kmip_async_pool) error {
		var version, suite, group *C.char
		C.kmipkit_go_async_copy_tls_details(original(p.self, p).number(), pool, &version, &suite, &group)
		details = takeTLSDetails(version, suite, group)
		return nil
	})
	return details, err == nil && details.Version != ""
}

// InFlight is how many requests and batches sent with the pool are not
// finished. A request counts until the library's completion function, which
// hands its answer to the waiting call, has returned: the call can resume
// while the count still includes it, and the count drops right after. For a
// gauge of the load, not for synchronising: Close waits for every request.
func (p *AsyncPool) InFlight() int {
	return p.count(func(pool *C.kmip_async_pool) C.size_t { return C.kmip_async_pool_in_flight(pool) })
}

// Size is how many connections the pool may have open at once, also once it is
// closed.
func (p *AsyncPool) Size() int { return p.size }

// Idle is how many connections nobody is using. One that was closed, after a failure, a cancelled
// request or each request, counts too: its next request opens it again. 0 once it is closed.
func (p *AsyncPool) Idle() int {
	return p.count(func(pool *C.kmip_async_pool) C.size_t { return C.kmip_async_pool_idle(pool) })
}

// InUse is how many connections are lent to requests running now. From
// 1.2.0 on.
func (p *AsyncPool) InUse() int {
	return p.count(func(pool *C.kmip_async_pool) C.size_t { return C.kmip_async_pool_in_use(pool) })
}

func (p *AsyncPool) count(f func(*C.kmip_async_pool) C.size_t) int {
	p = original(p.self, p)
	if !p.enter() {
		return 0
	}
	defer p.mu.RUnlock()
	return int(f(p.held.pool))
}

// with runs f with the C pool, which Close does not free meanwhile.
func (p *AsyncPool) with(f func(pool *C.kmip_async_pool) error) error {
	p = original(p.self, p)
	if !p.enter() {
		return p.closed()
	}
	defer p.mu.RUnlock()
	return f(p.held.pool)
}

// handle is what the completion of pending is given, inside with. From here
// until then the request may call the functions the pool has now.
func (p *AsyncPool) handle(pending *Pending) cgo.Handle {
	held := original(p.self, p).held
	if pending.ctx == nil {
		pending.ctx = p.ctx
	}
	pending.self = pending
	pending.functions = held.now()
	pending.pool = held.requests
	pending.user = cgo.NewHandle(pending)
	return pending.user
}

// Pending is a request given to an AsyncPool. When its answer arrives the
// response is filled, Err is set, and the Pending is sent on Done.
type Pending struct {
	_ struct{}

	// Request is the request, or nil for a batch.
	Request Request
	// Response is the response to fill.
	Response Response
	// Results are the results of a batch.
	Results *BatchResults
	// Payload is the payload of a raw send (GoRaw), as the server sent it.
	Payload *Item
	// Answer is the answer to a message already encoded (GoExchange).
	Answer Secret
	// Err is nil if the request succeeded.
	Err error
	// Done receives the Pending when it is answered.
	Done chan *Pending

	// self is itself: a copy of the struct, which go vet reports, is of the same request.
	self  *Pending
	batch *sentBatch
	raw   bool
	// operation is that of GoOperation, which has no Request.
	operation Operation
	// into is the response the answer is written in, of the operation that
	// was sent: not Response, which the program can change meanwhile. Nil if
	// only the success matters.
	into Response
	// read is what reads the answer of AsyncPool.PlanPurge, Purge,
	// RotateKey or PostQuantumReadiness, which is no Response.
	read func(unsafe.Pointer)
	// shared is where a shared key is written.
	shared *SharedKey
	// retire is a Pending of AsyncPool.Retire, which has no Request.
	retire bool
	// detected is where AsyncPool.DetectProfile, which has no Request,
	// receives what the library lends its completion.
	detected *DetectedProfile
	// readiness is a Pending of AsyncPool.PostQuantumReadiness, which has no Request.
	readiness bool
	// message is a Pending of AsyncPool.GoExchange, which has no Request.
	message bool
	// from is the pool of a Pending of AsyncPool.Acquire, and client what it
	// gives.
	from   *AsyncPool
	client *AsyncClient
	// functions keeps what the request may call until it is completed.
	functions asyncFunctions
	// pool and user are what the request was given with, for Cancel. user is
	// 0, and pool may be freed, once its completion is called.
	pool *C.kmip_async_pool
	user cgo.Handle
	// ctx is the context the request was made with, for its events; nil if
	// there is none, and once its completion is called.
	ctx context.Context
	// mu is over user, and the answer while it is written.
	mu sync.Mutex
}

// String names the operation and says how it went. The request and the
// response are not printed: fmt would print what they hold without their
// methods under a verb that does not suit a pointer (%s), which would show
// their secrets; they are printed on their own.
func (p *Pending) String() string {
	if p == nil {
		return "<nil>"
	}
	p = original(p.self, p)
	what := "batch"
	switch {
	case p.Request != nil:
		what = p.Request.Op().String()
	case p.operation != 0:
		what = p.operation.String()
	case p.retire:
		what = "Retire"
	case p.detected != nil:
		what = "DetectProfile"
	case p.shared != nil:
		what = "SharedKey"
	case p.readiness:
		what = "PostQuantumReadiness"
	case p.message:
		what = "Message"
	case p.from != nil:
		what = "Acquire"
	}
	// The answer may be arriving.
	p.mu.Lock()
	results, err := p.Results, p.Err
	p.mu.Unlock()
	if results != nil {
		what += ", " + results.String()
	}
	if err != nil {
		return fmt.Sprintf("Pending{%s, failed: %v}", what, err)
	}
	return fmt.Sprintf("Pending{%s}", what)
}

// GoString is String, for %#v.
func (p *Pending) GoString() string { return p.String() }

// Format writes String whatever the verb.
func (p *Pending) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(p.String())) }

// complete writes the answer and delivers it.
func (p *Pending) complete(write func()) {
	p.mu.Lock()
	func() {
		defer func() {
			if failure := recover(); failure != nil {
				p.Err = afterSending(argumentError("the answer could not be read: %v", failure))
			}
		}()
		write()
	}()
	p.mu.Unlock()
	// Done is buffered (Go asks for it): this does not block the thread of
	// the pool.
	select {
	case p.Done <- p:
	default:
	}
}

// ended is the handle of a request deleted, as its completion is called.
func (p *Pending) ended() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user.Delete()
	p.user = 0
	p.functions = asyncFunctions{}
	p.ctx = nil
}

// madeIn is the context of the request, for goTrace: on the thread of the
// pool, before its completion is called there.
func (p *Pending) madeIn() context.Context { return p.ctx }

// Cancel abandons the request, and says whether it was still in flight. The
// Pending is sent on Done all the same, soon after, with an Err of kind
// StatusCancelled (unless its answer arrived first). One that was waiting for a connection was not sent
// (Error.NothingWasSent); the connection of one already sent is closed, and
// the server may have done it. From 1.4.0 on.
func (p *Pending) Cancel() bool {
	p = original(p.self, p)
	p.mu.Lock()
	defer p.mu.Unlock()
	// The completion waits for mu, and so the pool is not freed meanwhile.
	return p.user != 0 && C.kmipkit_go_async_pool_cancel(p.pool, C.uintptr_t(p.user)) != 0
}

func pendingChannel(done chan *Pending) chan *Pending {
	if done == nil {
		return make(chan *Pending, 1)
	}
	if cap(done) == 0 {
		panic("kmipkit: the done channel of an asynchronous request is unbuffered")
	}
	return done
}

// Go sends the request without waiting and returns at once: when the
// answer arrives, response is filled and the Pending is sent on done. done
// must be buffered, with room for every request that shares it; nil gives
// a new channel of one. The error is that of a request the library cannot
// read, for which nothing is sent and done receives nothing.
func (p *AsyncPool) Go(request Request, response Response, options *CallOptions, done chan *Pending) (*Pending, error) {
	if err := check(nil, request, response); err != nil {
		return nil, err
	}
	if _, err := p.contextOf(nil); err != nil {
		return nil, err
	}
	if response == nil {
		response = NewResponse(request.requestOf())
	}
	return p.start(&Pending{Request: request, Response: response, Done: pendingChannel(done), into: response}, options)
}

// start sends the request of pending without waiting.
func (p *AsyncPool) start(pending *Pending, options *CallOptions) (*Pending, error) {
	request := pending.Request
	err := p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		handle := p.handle(pending)
		var failure *C.kmip_error
		status := C.kmipkit_go_async_send(pool, C.uint32_t(request.requestOf()), r, call,
			C.uintptr_t(handle), &failure)
		if status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pending, nil
}

// contextOf is the context of a call of the pool, as the function of that name.
func (p *AsyncPool) contextOf(given context.Context) (context.Context, error) {
	return contextOf(given, p.ctx)
}

// wait waits for the Pending, or for the end of the context.
func (p *AsyncPool) wait(ctx context.Context, pending *Pending) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-pending.Done:
		return pending.Err
	case <-ctx.Done():
		// Its completion is called at once then, and knows what was sent.
		pending.Cancel()
		<-pending.Done
		if err, ok := pending.Err.(*Error); ok && err.Kind == StatusCancelled {
			err.cause = ctx.Err()
		}
		return pending.Err
	}
}

// Send sends the request through the pool and waits for the answer, or
// for the end of the context (then the request is abandoned: see AsyncPool).
func (p *AsyncPool) Send(ctx context.Context, request Request, response Response) error {
	return p.SendWith(ctx, request, response, nil)
}

// SendWith is Send with what a request is sent with besides its fields.
func (p *AsyncPool) SendWith(ctx context.Context, request Request, response Response, options *CallOptions) error {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return err
	}
	if err := check(nil, request, response); err != nil {
		return err
	}
	pending, err := p.start(&Pending{Request: request, Done: pendingChannel(nil), into: response, ctx: ctx}, options)
	if err != nil {
		return err
	}
	return p.wait(ctx, pending)
}

// GoRaw is Client.SendRaw without waiting, as Go is Send: when the answer
// arrives, the Pending, with its Payload, is sent on done. The payload is
// the server's as it sent it, without reading it: a Response Payload item
// with its fields. Nothing is taken out of it or rewritten:
// UnreadableAttributesKeep does not set attributes apart here, whether the
// call, the pool or its profile says it; the settings of JSON and XML still
// say how the message is written and read. A refusal of the server is an
// error as always. options may be nil.
func (p *AsyncPool) GoRaw(request Request, options *CallOptions, done chan *Pending) (*Pending, error) {
	if err := check(nil, request, nil); err != nil {
		return nil, err
	}
	if _, err := p.contextOf(nil); err != nil {
		return nil, err
	}
	pending := &Pending{Request: request, Done: pendingChannel(done), raw: true}
	return p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		r := request.toC(a)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_send_raw(pool, C.uint32_t(request.requestOf()), r, call, handle, failure)
		}
	})
}

// rawSend starts a request answered with its payload.
type rawSend func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status

func (p *AsyncPool) startRaw(pending *Pending, options *CallOptions, write func(*C.kmip_async_pool, *arena) rawSend) (*Pending, error) {
	err := p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		send := write(pool, a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		handle := p.handle(pending)
		var failure *C.kmip_error
		status := send(call, C.uintptr_t(handle), &failure)
		if status != C.KMIP_STATUS_OK {
			// The completion function is never called then.
			handle.Delete()
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pending, nil
}

// SendRaw is Client.SendRaw through the pool: it sends the request and
// waits for the payload of the response as the server sent it (see GoRaw),
// or for the end of the context (then the request is abandoned: see
// AsyncPool).
func (p *AsyncPool) SendRaw(ctx context.Context, request Request, options *CallOptions) (*Item, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.WithContext(ctx).GoRaw(request, options, nil)
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return pending.Payload, nil
}

// GoOperation is Client.SendOperation without waiting, as GoRaw is SendRaw:
// the Pending has no Request, and its Payload is that of the response. From
// 1.4.0 on.
func (p *AsyncPool) GoOperation(operation Operation, payload []*Item, options *CallOptions, done chan *Pending) (*Pending, error) {
	if _, err := p.contextOf(nil); err != nil {
		return nil, err
	}
	pending := &Pending{Done: pendingChannel(done), raw: true, operation: operation}
	return p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		request := a.vendorPayload(payload)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_send_operation(pool, C.uint32_t(operation), request, call, handle, failure)
		}
	})
}

// SendOperation is Client.SendOperation through the pool: it asks for an
// operation by its number, with a payload the program writes, and waits for the
// payload of the response, or for the end of the context (then the request is
// abandoned: see AsyncPool). From 1.4.0 on; the number of an operation of KMIP,
// from 1.5.0 on.
func (p *AsyncPool) SendOperation(ctx context.Context, operation Operation, payload []*Item, options *CallOptions) (*Item, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.WithContext(ctx).GoOperation(operation, payload, options, nil)
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return pending.Payload, nil
}

// GoExchange is Client.Exchange without waiting, as GoRaw is SendRaw: the
// Pending has no Request, and its Answer is that of the server. The credentials
// of the pool are not added. From 1.5.0 on.
func (p *AsyncPool) GoExchange(message []byte, options *CallOptions, done chan *Pending) (*Pending, error) {
	if _, err := p.contextOf(nil); err != nil {
		return nil, err
	}
	pending := &Pending{Done: pendingChannel(done), message: true}
	return p.startRaw(pending, options, func(pool *C.kmip_async_pool, a *arena) rawSend {
		request := a.bytes(message)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_exchange_message(pool, request.data, request.len, call, handle, failure)
		}
	})
}

// Exchange is Client.Exchange through the pool: it sends a message the program
// encoded itself, in TTLV, as it is, and waits for the answer, or for the end of
// the context (then the request is abandoned: see AsyncPool). The credentials of
// the pool are not added. From 1.5.0 on.
func (p *AsyncPool) Exchange(ctx context.Context, message []byte, options *CallOptions) (Secret, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.WithContext(ctx).GoExchange(message, options, nil)
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return pending.Answer, nil
}

// GoBatch sends a batch without waiting; the Pending, with its Results, is
// sent on done when the answer arrives, as for Go.
func (p *AsyncPool) GoBatch(batch *Batch, done chan *Pending) (*Pending, error) {
	if _, err := p.contextOf(nil); err != nil {
		return nil, err
	}
	pending := &Pending{Done: pendingChannel(done)}
	err := batch.with(func(a *arena, cBatch *C.kmip_batch) error {
		return p.with(func(pool *C.kmip_async_pool) error {
			if err := batch.toSend(a, cBatch); err != nil {
				return err
			}
			pending.batch = &sentBatch{batch.held.batchEntries, batch.KeepPayloads}
			handle := p.handle(pending)
			var failure *C.kmip_error
			status := C.kmipkit_go_async_batch_send(pool, cBatch, C.uintptr_t(handle), &failure)
			if status != C.KMIP_STATUS_OK {
				handle.Delete()
				return newError(status, failure)
			}
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	return pending, nil
}

// sendBatch is Batch.Send of a batch of the pool.
func (p *AsyncPool) sendBatch(ctx context.Context, batch *Batch) (*BatchResults, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.WithContext(ctx).GoBatch(batch, nil)
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return pending.Results, nil
}

// ValidateRequest is Client.ValidateRequest for a request that would go
// through the pool, against the version of KMIP the pool agreed. It needs
// no connection of the pool and sends nothing: it does not wait while
// every connection is in use, and works from any goroutine.
func (p *AsyncPool) ValidateRequest(request Request, options *CallOptions) error {
	if err := check(nil, request, nil); err != nil {
		return err
	}
	return p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		functions := original(p.self, p).held.now()
		defer runtime.KeepAlive(functions) // The old hook, if another takes its place.
		if status := C.kmipkit_go_async_validate(original(p.self, p).number(), pool, C.uint32_t(request.requestOf()), r, call, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// PreviewRequest is Client.PreviewRequest for a request that would go through the pool,
// with the same condition as ValidateRequest.
func (p *AsyncPool) PreviewRequest(request Request, options *CallOptions) (string, error) {
	if err := check(nil, request, nil); err != nil {
		return "", err
	}
	var text string
	err := p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var out *C.char
		var failure *C.kmip_error
		functions := original(p.self, p).held.now()
		defer runtime.KeepAlive(functions) // The old hook, if another takes its place.
		if status := C.kmipkit_go_async_preview(original(p.self, p).number(), pool, C.uint32_t(request.requestOf()), r, call, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		text = takeText(out)
		return nil
	})
	return text, err
}

// The functions the thread of the pool calls (through shim.c) when an
// answer arrives. What the library lends is read before they return.

//export goCompletion
func goCompletion(user C.uintptr_t, status C.kmip_status, response unsafe.Pointer, failure *C.kmip_error) {
	handle := cgo.Handle(user)
	pending := handle.Value().(*Pending)
	pending.ended()
	pending.complete(func() {
		if status != C.KMIP_STATUS_OK {
			pending.Err = readError(status, failure)
		} else if pending.raw {
			// The payload of kmip_async_send_raw, lent for this call: copied.
			pending.Payload = getItem((*C.kmip_item)(response))
		} else if pending.message {
			// The answer to kmip_async_exchange, lent: copied.
			pending.Answer = getBytes(*(*C.kmip_bytes)(response))
		} else if pending.detected != nil {
			// The detection of kmip_async_detect_profile, lent: copied.
			*pending.detected = readDetected((*C.kmip_detected)(response))
		} else if pending.read != nil {
			pending.read(response)
		} else if pending.shared != nil {
			*pending.shared = readShared((*C.kmip_shared_key)(response))
		} else if pending.into != nil {
			pending.into.fromC(response)
		}
	})
}

//export goBatchCompletion
func goBatchCompletion(user C.uintptr_t, status C.kmip_status, results *C.kmip_batch_results, failure *C.kmip_error) {
	handle := cgo.Handle(user)
	pending := handle.Value().(*Pending)
	pending.ended()
	pending.complete(func() {
		if status != C.KMIP_STATUS_OK {
			pending.Err = readError(status, failure)
			return
		}
		pending.Results = pending.batch.read(results)
	})
}

// NewBatch is an empty batch, for Batch.Send and GoBatch. If the pool is closed,
// using the batch says it (ErrClosed).
func (p *AsyncPool) NewBatch() *Batch {
	held := &batchHeld{pool: p}
	return held.made(p.with(func(pool *C.kmip_async_pool) error {
		held.batch = C.kmip_async_batch_new(pool)
		return nil
	}))
}
