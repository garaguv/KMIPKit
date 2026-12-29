//go:build !kmipkit_no_async

package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"runtime"
	"runtime/cgo"
	"sync/atomic"
	"unsafe"
)

// AsyncPoolOver is an asynchronous pool whose messages go through a
// transport of the caller instead of TLS: ClientOver for an AsyncPool.
// version is the version of KMIP to speak, or 0 to ask the server which.
//
// The pool has one connection: Exchange is called for one request at a time,
// in a goroutine of its own, so it may block; it must not wait for a request of
// the pool, and the pool's Close fails in it. An exchange that is not
// answered in 120 seconds, or in the ExchangeTimeout of the transport or of its
// call, fails with
// an error of kind StatusTimeout, and the transport is closed. Exchange may
// still be running then: Close should make it return. Close is called on the
// thread of the pool, or on the one that closes the pool, and must not wait.
//
// An error of Exchange that says that nothing was sent keeps the transport, as
// Transport says. The pool cannot open the transport again and repeats nothing: once an
// exchange has failed and the transport is closed, every later request fails
// with an error of kind StatusConnection without sending anything. Make a
// new pool over a new transport then.
func AsyncPoolOver(transport Transport, version Version) (*AsyncPool, error) {
	if transport == nil {
		return nil, argumentError("no transport")
	}
	a := newArena()
	defer a.free()
	carried := a.carried(transport)
	if a.err != nil {
		return nil, a.err
	}
	marked := &asyncTransport{Transport: transport}
	handle := cgo.NewHandle(marked)
	var pool *C.kmip_async_pool
	var failure *C.kmip_error
	if status := C.kmipkit_go_async_pool_over(C.uintptr_t(handle), carried, C.uint32_t(version), &pool, &failure); status != C.KMIP_STATUS_OK {
		// As for ClientOver. Nothing of the pool runs any more.
		if !marked.letGo.Load() {
			handle.Delete()
		}
		return nil, newError(status, failure)
	}
	p := newAsyncPool(pool, optionHandles{})
	p.transport = marked
	return p, nil
}

// asyncTransport is the transport of an AsyncPoolOver, and the thread its
// exchange runs on: Close waits for that exchange, which cannot call it.
type asyncTransport struct {
	Transport
	thread atomic.Uintptr
	// letGo is whether the library has called close, which deletes the handle.
	letGo atomic.Bool
}

func (t *asyncTransport) Exchange(request []byte) ([]byte, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t.thread.Store(uintptr(C.kmipkit_go_thread()))
	defer t.thread.Store(0)
	return t.Transport.Exchange(request)
}

func (t *asyncTransport) given() Transport { return t.Transport }

// Close is called by the library.
func (t *asyncTransport) Close() error {
	t.letGo.Store(true)
	closeTransport(t.Transport)
	return nil
}

// exchangesHere is whether the caller is in the exchange of the transport.
func (t *asyncTransport) exchangesHere() bool {
	// As in turn.here.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return t != nil && t.thread.Load() == uintptr(C.kmipkit_go_thread())
}

//export goAsyncExchange
func goAsyncExchange(user C.uintptr_t, request *C.uint8_t, length C.size_t, reply *C.kmip_async_reply) {
	transport := cgo.Handle(user).Value().(Transport)
	// The bytes live only until this returns.
	go answerExchange(transport, goBytes(unsafe.Pointer(request), length), reply)
}

// answerExchange makes one exchange and gives its answer exactly once,
// however Exchange ends: with an answer, an error, a panic, or the end of
// its goroutine (runtime.Goexit).
func answerExchange(transport Transport, message []byte, reply *C.kmip_async_reply) {
	// The whole request message, key material included: erased however
	// Exchange ends, once the answer, which may be in it, was copied. What
	// Exchange copied is its own.
	defer clear(message)
	var response []byte
	answered := false
	reason, unsent := "the transport ended its goroutine without an answer", false
	kind := C.kmip_status(C.KMIP_STATUS_CONNECTION)
	defer func() {
		a := newArena()
		defer a.free()
		if unsent {
			C.kmip_async_reply_fail_unsent(reply, a.cMessage(reason))
			return
		}
		if !answered {
			C.kmip_async_reply_fail_with(reply, kind, a.cMessage(reason))
			return
		}
		bytes := a.bytes(nonNil(response))
		C.kmip_async_reply_set(reply, bytes.data, bytes.len)
	}()
	defer func() {
		if failure := recover(); failure != nil {
			reason = fmt.Sprint("the transport panicked: ", failure)
		}
	}()
	got, err := transport.Exchange(message)
	if err != nil {
		if reason, unsent = notSent(err); !unsent {
			reason, kind = unprefixed(err), kindOf(err)
		}
		return
	}
	response, answered = got, true
}
