package kmipkit

// Waiting for the answer of a request that the server performs asynchronously:
// a convenience of this library over Poll, not an operation of KMIP (Rust's
// `client.wait_for(value, up_to)`).

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"context"
	"errors"
	"math"
	"runtime"
	"runtime/cgo"
	"time"
)

// NoLimit is for as long as it takes, in WaitFor and WithSilence, where 0 is one not
// given and a negative a time that has ended. From 2.0.0 on.
const NoLimit time.Duration = math.MaxInt64

// WaitOption refines WaitFor: WithEvery, WithSilence and WithCall. From 2.0.0 on.
type WaitOption interface{ applyWait(*waiting) }

// waiting is what WaitFor is told besides the value and the time.
type waiting struct {
	every, silence time.Duration
	call           *CallOptions
}

type waitOption func(*waiting)

func (f waitOption) applyWait(w *waiting) { f(w) }

// WithEvery gives WaitFor the pause between two Polls, always the same. Without it,
// 200 ms, doubling up to 5 seconds. From 2.0.0 on.
func WithEvery(pause time.Duration) WaitOption {
	return waitOption(func(w *waiting) { w.every = pause })
}

// WithSilence gives WaitFor how long without any answer of the server before it
// gives up, counted from the last one: NoLimit, never. Without it, 60 seconds. From
// 2.0.0 on.
func WithSilence(silence time.Duration) WaitOption {
	return waitOption(func(w *waiting) { w.silence = silence })
}

// WithCall gives WaitFor what each Poll is sent with: settings, a time limit and
// fields of the header. What is of one request alone is refused. From 2.0.0 on.
func WithCall(options *CallOptions) WaitOption {
	return waitOption(func(w *waiting) { w.call = options })
}

func waitTold(options []WaitOption) waiting {
	var told waiting
	for _, o := range options {
		if o != nil {
			o.applyWait(&told)
		}
	}
	return told
}

// write is the kmip_wait of it, without its stop.
func (w waiting) write(a *arena, upTo time.Duration) *C.kmip_wait {
	c := (*C.kmip_wait)(a.alloc(C.sizeof_kmip_wait))
	c.size = C.sizeof_kmip_wait
	c.up_to_ms = waitMilliseconds(upTo)
	c.every_ms = waitMilliseconds(w.every)
	c.silence_ms = waitMilliseconds(w.silence)
	return c
}

func waitMilliseconds(d time.Duration) C.int64_t {
	if d == NoLimit {
		return C.KMIP_NO_LIMIT
	}
	return milliseconds(d)
}

// WaitFor waits for the answer of a request that the server performs
// asynchronously: value is the CorrelationValue of an *Error of StatusPending. It
// sends Poll until the server has the answer. upTo is how long all of it may take
// (opening a connection, each Poll and the pauses), and has to be said: NoWait is
// one Poll, NoLimit as long as it takes. A negative is a time that has ended, as
// time.Until gives of a date that passed: StatusPending, and nothing is sent.
//
// Every error is an *Error with the value, to wait again with. StatusPending: the
// time ended, and the server had not done it. StatusCancelled: ctx ended, whose
// error errors.Is finds in it; a Poll under way ends by its own limit. Any other has
// Values.Interrupted: if Values.Done has a Poll, the answer may have been lost with
// it. A Poll is never sent again by Retry. From 2.0.0 on.
//
//	polled, err := client.WaitFor(ctx, pending.CorrelationValue, time.Minute)
//
// Rust: `client.wait_for(value, up_to).send()`.
func (c *Client) WaitFor(ctx context.Context, value []byte, upTo time.Duration, options ...WaitOption) (*PollResponse, error) {
	given, err := contextOf(ctx, c.ctx)
	if err != nil {
		return nil, stoppedBy(given, err, value)
	}
	var polled *PollResponse
	err = c.run(ctx, func(client *C.kmip_client) error {
		var err error
		polled, err = waitTold(options).blocking(given, value, upTo, nil,
			func(value C.kmip_bytes, wait *C.kmip_wait, call *C.kmip_call, out *C.kmip_poll_response, failure **C.kmip_error) C.kmip_status {
				return C.kmip_wait_for(client, value.data, value.len, wait, call, out, failure)
			})
		return err
	})
	return polled, err
}

// WaitFor is Client.WaitFor with the clients of the pool: each Poll takes one, and
// gives it back before the pause. To close the pool stops it. From 2.0.0 on.
func (p *Pool) WaitFor(ctx context.Context, value []byte, upTo time.Duration, options ...WaitOption) (*PollResponse, error) {
	ctx, err := contextOf(ctx, p.ctx)
	if err != nil {
		return nil, stoppedBy(ctx, err, value)
	}
	defer runtime.KeepAlive(p)
	h := p.held
	pool, err := h.hold()
	if err != nil {
		return nil, err
	}
	defer h.returned(nil)
	// The trace is told of the requests on this thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer enter(ctx)()
	return waitTold(options).blocking(ctx, value, upTo, h.isClosed,
		func(value C.kmip_bytes, wait *C.kmip_wait, call *C.kmip_call, out *C.kmip_poll_response, failure **C.kmip_error) C.kmip_status {
			return C.kmip_pool_wait_for(pool, value.data, value.len, wait, call, out, failure)
		})
}

// isClosed is whether Close or CloseNow was called.
func (h *poolHeld) isClosed() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed
}

// blocking waits on this thread with send, a function of C, until ctx ends or stop,
// which may be nil, says so.
func (w waiting) blocking(ctx context.Context, value []byte, upTo time.Duration, stop func() bool,
	send func(C.kmip_bytes, *C.kmip_wait, *C.kmip_call, *C.kmip_poll_response, **C.kmip_error) C.kmip_status,
) (*PollResponse, error) {
	a := newArena()
	defer a.free()
	response := &PollResponse{}
	given, wait, call, out := a.bytes(value), w.write(a, upTo), a.call(w.call), response.newC(a)
	if a.err != nil {
		return nil, a.err
	}
	handle := cgo.NewHandle(func() bool { return ctx != nil && ctx.Err() != nil || stop != nil && stop() })
	defer handle.Delete()
	C.kmipkit_go_wait_stop(wait, C.uintptr_t(handle))
	var failure *C.kmip_error
	status := send(given, wait, call, (*C.kmip_poll_response)(out), &failure)
	defer C.kmip_response_free(out)
	if status != C.KMIP_STATUS_OK {
		return nil, stoppedBy(ctx, newError(status, failure), nil)
	}
	response.fromC(out)
	return response, nil
}

// stoppedBy puts the error of ctx in err, if it is of a wait that ctx ended, and
// the value if there is one to say.
func stoppedBy(ctx context.Context, err error, value []byte) error {
	var failed *Error
	if errors.As(err, &failed) && failed.Kind == StatusCancelled && ctx != nil {
		failed.cause = ctx.Err()
		if value != nil {
			failed.CorrelationValue = append([]byte(nil), value...)
		}
	}
	return err
}

// WaitFor is Client.WaitFor through the pool: each Poll takes a connection, and
// gives it back before the pause. The end of ctx cuts a Poll under way too. From
// 2.0.0 on.
func (p *AsyncPool) WaitFor(ctx context.Context, value []byte, upTo time.Duration, options ...WaitOption) (*PollResponse, error) {
	ctx, err := p.contextOf(ctx)
	if err != nil {
		return nil, stoppedBy(ctx, err, value)
	}
	told, polled := waitTold(options), &PollResponse{}
	pending := &Pending{Request: &PollRequest{}, Done: pendingChannel(nil), into: polled, ctx: ctx}
	pending, err = p.startRaw(pending, told.call, func(pool *C.kmip_async_pool, a *arena) rawSend {
		given, wait := a.bytes(value), told.write(a, upTo)
		return func(call *C.kmip_call, handle C.uintptr_t, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_wait_for(pool, given.data, given.len, wait, call, handle, failure)
		}
	})
	if err != nil {
		return nil, err
	}
	if err := p.wait(ctx, pending); err != nil {
		return nil, err
	}
	return polled, nil
}

//export goWaitStop
func goWaitStop(user C.uintptr_t) (stop C.int) {
	// A context of the program that panics stops it.
	defer func() {
		if recover() != nil {
			stop = 1
		}
	}()
	if cgo.Handle(user).Value().(func() bool)() {
		return 1
	}
	return 0
}
