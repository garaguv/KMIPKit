package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"sync"
)

// callContexts has the context of the call each thread is in, for its trace: a
// call of a Client or a Pool calls it on the thread it was made on, which its
// goroutine keeps until it ends.
var callContexts sync.Map

// enter sets ctx as that of the calls of this thread, which must be locked,
// until what it returns is called. A nil one leaves that of the call this one
// is made in, if there is one.
func enter(ctx context.Context) (leave func()) {
	if ctx == nil {
		return func() {}
	}
	thread := uintptr(C.kmipkit_go_thread())
	outer, nested := callContexts.Swap(thread, ctx)
	return func() {
		if nested {
			callContexts.Store(thread, outer)
		} else {
			callContexts.Delete(thread)
		}
	}
}

// contextHere is that of the call this thread is in, or nil.
func contextHere() context.Context {
	ctx, _ := callContexts.Load(uintptr(C.kmipkit_go_thread()))
	here, _ := ctx.(context.Context)
	return here
}

// contextOf is the context of a call: the one it is given, or else that of the
// view it is made through; and its error if it ended.
func contextOf(given, view context.Context) (context.Context, error) {
	if given == nil {
		given = view
	}
	if given == nil {
		return nil, nil
	}
	return given, ended(given)
}

// ended is the error of a call whose context had ended before it was sent, or
// nil.
func ended(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return &Error{
			Kind:           StatusCancelled,
			Message:        libraryPrefix + "the request was cancelled: " + err.Error(),
			NothingWasSent: true,
			cause:          err,
		}
	}
	return nil
}

// WithContext is the client for the calls that belong to ctx: a view of the
// same client, with its connection, its settings and its turn, and not another
// connection. It is for what takes a Client and no context: an Envelope,
// Transfer, BYOKWrap, a JWSKey, DetectProfile. Making one costs nothing: make one
// for each task.
//
// Its calls behave as Send does with ctx: they fail with the error of ctx,
// and nothing is sent, once ctx has ended; the request being sent is not
// interrupted. What makes several requests in one call (a Transfer, a file of an
// Envelope) looks at ctx only before the first. ctx is the Event.Context of
// what they do, whose span is the parent of theirs with the OpenTelemetry module.
// A context given to a call wins over ctx, also context.Background().
//
// It may be used by several goroutines, as the client, and at the same time as it.
// Closing it closes the client. From 1.4.0 on.
func (c *Client) WithContext(ctx context.Context) *Client {
	of := original(c.self, c)
	view := &Client{self: of, ctx: ctx, version: of.version, borrowed: of.borrowed}
	view.operations.send = view.SendWith
	return view
}

// WithContext is the pool for the calls that belong to ctx, as
// Client.WithContext: a view of the same pool, whose clients (Acquire,
// TryAcquire) are also those of ctx. For a SigningKey, SigningKey.WithContext.
// Closing it closes the pool. From 1.4.0 on.
func (p *Pool) WithContext(ctx context.Context) *Pool {
	of := original(p.self, p)
	view := &Pool{self: of, ctx: ctx, held: of.held}
	view.operations.send = view.SendWith
	return view
}
