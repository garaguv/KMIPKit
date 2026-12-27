//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"runtime"
	"runtime/cgo"
	"sync/atomic"
)

// What the Options of an AsyncPool said can be changed while it is used,
// from any goroutine, the one of a trace included. The methods below send
// nothing and do not wait. They hold for the requests that take a connection
// after them, over a connection already open or a new one; a request already
// on a connection keeps what it had. ValidateRequest and PreviewRequest see
// them at once.

// change makes a change of the pool with f, which calls nothing, and returns
// any status, if the arena has an error.
func (p *AsyncPool) change(f func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status) error {
	return p.with(func(pool *C.kmip_async_pool) error {
		a := newArena()
		defer a.free()
		var failure *C.kmip_error
		status := f(pool, a, &failure)
		if a.err != nil {
			return a.err
		}
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// AddCredential is Client.AddCredential for the pool: the credential goes
// with every request from now on.
func (p *AsyncPool) AddCredential(credential *Item) error {
	return p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		item := a.item(credential)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_add_credential(pool, item, failure)
	})
}

// RemoveCredential is Client.RemoveCredential for the pool: a credential
// added with AddCredential or given in Options is sent no more. It returns
// whether there was one. To renew a ticket, add the new one first, so that
// no request goes without.
func (p *AsyncPool) RemoveCredential(credential *Item) (bool, error) {
	var removed C.bool
	err := p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		item := a.item(credential)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_remove_credential(pool, item, &removed, failure)
	})
	return bool(removed), err
}

// AddVendor is Client.AddVendor for the pool: one more product the server
// is.
func (p *AsyncPool) AddVendor(vendor Vendor) error {
	return p.change(func(pool *C.kmip_async_pool, a *arena, failure **C.kmip_error) C.kmip_status {
		v := a.vendor(vendor)
		if a.err != nil {
			return C.KMIP_STATUS_OK
		}
		return C.kmip_async_pool_add_vendor(pool, &v, failure)
	})
}

// SetUnreadableAttributes changes what the pool does with attributes it
// cannot read.
func (p *AsyncPool) SetUnreadableAttributes(what UnreadableAttributes) error {
	return p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmip_async_pool_set_unreadable_attributes(pool, C.uint32_t(what), failure)
	})
}

// SetSettings is Client.SetSettings for the pool, for every goroutine that
// shares it: what s says over what the pool had; a field of s that is 0
// leaves that setting as it was. A call (CallOptions) or a batch still comes
// before them.
func (p *AsyncPool) SetSettings(s Settings) error {
	return p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		settings := settingsToC(s)
		return C.kmip_async_pool_set_settings(pool, &settings, failure)
	})
}

// Settings are the settings of the pool as they are now: what it was told,
// and what its profile says where it was not told anything; 0 where neither
// says anything, which is the standard.
func (p *AsyncPool) Settings() (Settings, error) {
	settings := C.kmip_settings{size: C.sizeof_kmip_settings}
	err := p.change(func(pool *C.kmip_async_pool, _ *arena, failure **C.kmip_error) C.kmip_status {
		return C.kmip_async_pool_settings(pool, &settings, failure)
	})
	if err != nil {
		return Settings{}, err
	}
	return settingsFromC(&settings), nil
}

// SetTrace sets the function told what the requests of the pool do from now
// on; nil stops tracing. It is called on the thread of the pool, which every
// answer needs: it must not block. The requests sent before may still call
// the old function until they are answered; then it is let go.
func (p *AsyncPool) SetTrace(trace func(Event)) error {
	var handle cgo.Handle
	if trace != nil {
		handle = cgo.NewHandle(trace)
	}
	return p.replace(handle, func(functions *asyncFunctions) **asyncFunction { return &functions.trace },
		func(pool *C.kmip_async_pool, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_set_trace(pool, C.uintptr_t(handle), failure)
		})
}

// SetRequestHook is Client.SetRequestHook for the pool: the function asked
// about the request messages of the pool from now on, also in
// ValidateRequest and PreviewRequest; nil stops asking, and every request is
// then sent as the program wrote it. It is called on the thread of the pool,
// which every answer needs: it must not block. No request is sent unjudged
// because of the change: one already on a connection is judged by the old
// function, which is let go as the old one of SetTrace is.
func (p *AsyncPool) SetRequestHook(hook RequestHook) error {
	var handle cgo.Handle
	if hook != nil {
		handle = cgo.NewHandle(hook)
	}
	return p.replace(handle, func(functions *asyncFunctions) **asyncFunction { return &functions.hook },
		func(pool *C.kmip_async_pool, failure **C.kmip_error) C.kmip_status {
			return C.kmipkit_go_async_set_request_hook(pool, C.uintptr_t(handle), failure)
		})
}

// replace gives the pool the function of handle with set, in the place of the
// one that which says.
func (p *AsyncPool) replace(handle cgo.Handle, which func(*asyncFunctions) **asyncFunction,
	set func(*C.kmip_async_pool, **C.kmip_error) C.kmip_status) error {
	// Alone, not shared as the other changes: a request reads
	// held.functions, and a preview may be calling the old hook.
	p = original(p.self, p)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		deleteHandle(handle)
		return p.closed()
	}
	var failure *C.kmip_error
	current, given := which(&p.held.functions), newAsyncFunction(handle)
	// Before the library has it: a client may be lent with it at once (lent).
	(*current).next.Store(given)
	if status := set(p.held.pool, &failure); status != C.KMIP_STATUS_OK {
		(*current).next.Store(nil)
		return newError(status, failure)
	}
	*current = given
	return nil
}

// asyncFunctions are the functions an asynchronous pool calls.
type asyncFunctions struct {
	trace, hook *asyncFunction
}

// asyncFunction is a trace or a request hook given to an asynchronous pool.
//
// A request may call the one the pool had when it was sent, and those given
// since, until its completion function is called. So each refers to the one
// that replaced it, and a Pending in flight to the first: a function that
// was replaced goes with the last request that could call it, and no list
// of them grows.
type asyncFunction struct {
	next atomic.Pointer[asyncFunction]
	// handles are that of the function; and in a client taken from a pool, those
	// of all that its connection may have.
	handles []*asyncHandle
}

// asyncHandle is what a handle is deleted with, once nothing refers to it.
type asyncHandle struct {
	_ *asyncHandle // with a pointer it is freed by itself, and not with others
}

func newAsyncFunction(handle cgo.Handle) *asyncFunction {
	kept := &asyncHandle{}
	runtime.AddCleanup(kept, deleteHandle, handle)
	return &asyncFunction{handles: []*asyncHandle{kept}}
}

// lent is what a client has that was asked for when the pool had f: f and those
// that replaced it until now, and not what holds those given later.
func (f *asyncFunction) lent() *asyncFunction {
	mine := &asyncFunction{}
	for ; f != nil; f = f.next.Load() {
		mine.handles = append(mine.handles, f.handles...)
	}
	return mine
}
