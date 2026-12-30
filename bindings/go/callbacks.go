package kmipkit

// The Go side of the functions the library calls back. Each is called by a
// function of shim.c with the cgo.Handle the Go value was given as. A panic
// must not cross into the library: each function recovers from the
// caller's, and fails the way the library expects of a function that fails.

/*
#include <stdint.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"runtime/cgo"
	"runtime/debug"
	"time"
	"unsafe"
)

//export goTrace
func goTrace(user C.uintptr_t, event *C.kmip_event, request C.uintptr_t) {
	defer func() {
		if failure := recover(); failure != nil {
			// A logger that panics does not cross into the library either.
			defer func() { _ = recover() }()
			slog.Error("a trace failed; the call goes on",
				"package", "kmipkit", "panic", failure, "stack", string(debug.Stack()))
		}
	}()
	trace, ok := cgo.Handle(user).Value().(func(Event))
	if !ok || trace == nil {
		return
	}
	e := getEvent(event)
	if request != 0 {
		// A Pending, which a build without the asynchronous pool does not have.
		e.Context = cgo.Handle(request).Value().(interface{ madeIn() context.Context }).madeIn()
	} else {
		e.Context = contextHere()
	}
	trace(e)
}

//export goRequestHook
func goRequestHook(user C.uintptr_t, message *C.uint8_t, length C.size_t, verdict *C.kmip_verdict) {
	a := newArena()
	defer a.free()
	// What the hook panics with, or what makes its answer unusable, refuses
	// the request: a request the rule could not judge is not sent. Only a
	// Send, or a Fill the library takes, leaves it to be sent.
	refuse, refused := true, "the request hook returned no Verdict"
	defer func() {
		if failure := recover(); failure != nil {
			refuse, refused = true, fmt.Sprint("the request hook panicked: ", failure)
		}
		if refuse {
			C.kmip_verdict_refuse(verdict, a.cMessage(refused), nil)
		}
	}()
	hook := cgo.Handle(user).Value().(RequestHook)
	bytes := goBytes(unsafe.Pointer(message), length)
	// The request message, key material included: erased however the hook
	// ends. What it copied is its own.
	defer clear(bytes)
	item, err := Decode(EncodingTTLV, bytes)
	if err != nil {
		refused = "the request hook could not be given the message: " + err.Error()
		return
	}
	said := hook(item)
	if said.wipe {
		defer said.message.Wipe()
	}
	switch said.said {
	case saidSend:
		refuse = false
	case saidRefuse:
		refused = said.reason
	case saidFill:
		if said.message == nil {
			refused = "the request hook gave back no message to fill"
			return
		}
		filled, err := Encode(said.message, EncodingTTLV)
		if err != nil {
			refused = "the request hook gave back a message that cannot be written: " + err.Error()
			return
		}
		defer clear(filled)
		data := a.bytes(filled)
		var failure *C.kmip_error
		if status := C.kmip_verdict_fill(verdict, data.data, data.len, &failure); status != C.KMIP_STATUS_OK {
			refused = "the request hook gave back a message that cannot be sent: " + newError(status, failure).Error()
			return
		}
		refuse = false
	}
}

//export goExchange
func goExchange(user C.uintptr_t, request *C.uint8_t, length C.size_t, reply *C.kmip_reply) {
	a := newArena()
	defer a.free()
	defer func() {
		if failure := recover(); failure != nil {
			C.kmip_reply_fail(reply, a.cMessage(fmt.Sprint("the transport panicked: ", failure)))
		}
	}()
	transport := cgo.Handle(user).Value().(Transport)
	message := goBytes(unsafe.Pointer(request), length)
	// The whole request message, key material included: erased however
	// Exchange ends, a panic too. What Exchange copied is its own.
	defer clear(message)
	response, err := transport.Exchange(message)
	if why, unsent := notSent(err); unsent {
		C.kmip_reply_fail_unsent(reply, a.cMessage(why))
		return
	}
	if err != nil {
		C.kmip_reply_fail_with(reply, kindOf(err), a.cMessage(unprefixed(err)))
		return
	}
	bytes := a.bytes(nonNil(response))
	C.kmip_reply_set(reply, bytes.data, bytes.len)
}

// notSent is whether the error of a transport says that nothing was sent, and
// why.
func notSent(err error) (why string, unsent bool) {
	var said *Error
	if errors.As(err, &said) && said.Kind == StatusConfiguration {
		return unprefixed(err), true
	}
	return "", false
}

// kindOf is the kind of failure the error of a transport says: that of the
// library's error in it, if there is one, or that of a time-out of Go.
func kindOf(err error) C.kmip_status {
	var said *Error
	if errors.As(err, &said) {
		return C.kmip_status(said.Kind)
	}
	var late net.Error
	if errors.As(err, &late) && late.Timeout() {
		return C.KMIP_STATUS_TIMEOUT
	}
	return C.KMIP_STATUS_CONNECTION
}

// ofCaller is the transport the caller gave, without what holds it here.
func ofCaller(user C.uintptr_t) Transport {
	return cgo.Handle(user).Value().(interface{ given() Transport }).given()
}

//export goTLSDetails
func goTLSDetails(user C.uintptr_t, out *C.kmip_tls_details) {
	defer func() { _ = recover() }()
	if details, known := ofCaller(user).(overTLS).TLSDetails(); known {
		a := newArena()
		defer a.free()
		C.kmip_tls_details_set(out, a.cMessage(details.Version), a.cTextOrNil(details.CipherSuite), a.cTextOrNil(details.Group))
	}
}

//export goLimitNextExchange
func goLimitNextExchange(user C.uintptr_t, milliseconds C.int64_t) (can C.int) {
	defer func() { _ = recover() }()
	limited := ofCaller(user).(limiter)
	if limited.LimitNextExchange(time.Duration(milliseconds) * time.Millisecond) {
		can = 1
	}
	return can
}

//export goReceive
func goReceive(user C.uintptr_t, reply *C.kmip_reply) {
	a := newArena()
	defer a.free()
	defer func() {
		if failure := recover(); failure != nil {
			C.kmip_reply_fail(reply, a.cMessage(fmt.Sprint("the transport panicked: ", failure)))
		}
	}()
	request, err := cgo.Handle(user).Value().(*callerTransport).Transport.(Responder).Receive()
	if err != nil {
		C.kmip_reply_fail(reply, a.cMessage(err.Error()))
	} else if request != nil {
		bytes := a.bytes(request)
		C.kmip_reply_set(reply, bytes.data, bytes.len)
	}
}

//export goReply
func goReply(user C.uintptr_t, response *C.uint8_t, length C.size_t, reply *C.kmip_reply) {
	a := newArena()
	defer a.free()
	defer func() {
		if failure := recover(); failure != nil {
			C.kmip_reply_fail(reply, a.cMessage(fmt.Sprint("the transport panicked: ", failure)))
		}
	}()
	message := goBytes(unsafe.Pointer(response), length)
	defer clear(message)
	if err := cgo.Handle(user).Value().(*callerTransport).Transport.(Responder).Reply(message); err != nil {
		C.kmip_reply_fail(reply, a.cMessage(err.Error()))
	}
}

//export goClose
func goClose(user C.uintptr_t) {
	handle := cgo.Handle(user)
	defer handle.Delete()
	transport := handle.Value().(Transport)
	if ofClient, ok := transport.(*callerTransport); ok {
		ofClient.letGo = true
		return
	}
	closeTransport(transport)
}

// closeTransport calls the Close of a transport, if it has one.
func closeTransport(transport Transport) {
	defer func() { _ = recover() }()
	if closer, ok := transport.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}

// refuse sets the refusal of a handler's function and returns its reason.
func refuse(refusal *C.kmip_refusal, state *handlerState, r *Refusal) C.uint32_t {
	if r == nil {
		return 0
	}
	if r.Message != "" {
		a := state.keep()
		C.kmip_refusal_set_message(refusal, a.cMessage(r.Message))
	}
	reason := r.Reason
	if reason == 0 {
		reason = ResultReasonGeneralFailure
	}
	return C.uint32_t(reason)
}

// handlerFailed is what the server is told when a handler's function
// panics. The value of the panic may say what only this side should know (a
// path, a key), so it is not sent: it goes to the log (handlerPanicked).
const handlerFailed = "the client failed to handle the request"

// handlerPanicked logs the panic of a handler's function, with its stack, on
// the default slog logger (slog.SetDefault says where it goes), at Error.
// A variable, so that the tests can see what is logged.
var handlerPanicked = func(value any, stack []byte) {
	slog.Error("a handler failed; the request is refused",
		"package", "kmipkit", "panic", value, "stack", string(stack))
}

// recovered turns a panic of a handler's function into a refusal.
func recovered(refusal *C.kmip_refusal, state *handlerState, reason *C.uint32_t) {
	if failure := recover(); failure != nil {
		func() {
			// A logger that panics does not cross into the library either.
			defer func() { _ = recover() }()
			handlerPanicked(failure, debug.Stack())
		}()
		*reason = refuse(refusal, state, &Refusal{
			Reason:  ResultReasonGeneralFailure,
			Message: handlerFailed,
		})
	}
}

//export goOnPut
func goOnPut(user C.uintptr_t, request *C.kmip_put_request, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	put := new(PutRequest)
	put.fromC(unsafe.Pointer(request))
	return refuse(refusal, state, state.handler.OnPut(put))
}

//export goOnNotify
func goOnNotify(user C.uintptr_t, request *C.kmip_notify_request, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	notify := new(NotifyRequest)
	notify.fromC(unsafe.Pointer(request))
	return refuse(refusal, state, state.handler.OnNotify(notify))
}

//export goOnMessageExtensions
func goOnMessageExtensions(user C.uintptr_t, operation C.uint32_t, extensions *C.kmip_item, version C.uint32_t,
	answers *C.kmip_item, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	var received []*MessageExtension
	for _, item := range getItem(extensions).Items {
		read := new(MessageExtension)
		if err := read.FromItem(item); err != nil {
			return refuse(refusal, state, &Refusal{Message: "the Message Extension cannot be read: " + unprefixed(err)})
		}
		received = append(received, read)
	}
	given, r := state.handler.OnMessageExtensions(Operation(operation), received, Version(version))
	if r != nil {
		return refuse(refusal, state, r)
	}
	a := state.keep()
	for _, extension := range given {
		if extension == nil {
			continue
		}
		item, err := extension.ToItem()
		var c *C.kmip_item
		if err == nil {
			c = a.ownedItem(item)
			err = a.err
		}
		if err != nil {
			C.kmip_item_free(c)
			return refuse(refusal, state, &Refusal{Message: "the answer of OnMessageExtensions cannot be written: " + unprefixed(err)})
		}
		C.kmip_item_add(answers, c)
	}
	return 0
}

//export goOnMessage
func goOnMessage(user C.uintptr_t, version C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	defer func() {
		if failure := recover(); failure != nil {
			func() {
				// A logger that panics does not cross into the library either.
				defer func() { _ = recover() }()
				handlerPanicked(failure, debug.Stack())
			}()
		}
	}()
	state.handler.OnMessage(Version(version))
}

//export goOnQuery
func goOnQuery(user C.uintptr_t, request *C.kmip_query_request, version C.uint32_t,
	response *C.kmip_query_response, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	query := new(QueryRequest)
	query.fromC(unsafe.Pointer(request))
	answer := new(QueryResponse)
	answer.fromC(unsafe.Pointer(response))
	if r := state.handler.OnQuery(query, Version(version), answer); r != nil {
		return refuse(refusal, state, r)
	}
	// The answer is written back where the library left its own, in memory
	// that lives until the next call of the handler or the end of the
	// serving (the library reads it after this function returns). An answer
	// that cannot be written is refused, not sent half written.
	a := state.keep()
	written := (*C.kmip_query_response)(answer.toC(a))
	if a.err != nil {
		return refuse(refusal, state, &Refusal{
			Reason:  ResultReasonGeneralFailure,
			Message: "the answer of OnQuery cannot be written: " + unprefixed(a.err),
		})
	}
	owner := response.owner
	*response = *written
	response.owner = owner
	return 0
}

//export goOnDiscoverVersions
func goOnDiscoverVersions(user C.uintptr_t, request *C.kmip_discover_versions_request, version C.uint32_t,
	response *C.kmip_discover_versions_response, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	req := new(DiscoverVersionsRequest)
	req.fromC(unsafe.Pointer(request))
	answer := new(DiscoverVersionsResponse)
	answer.fromC(unsafe.Pointer(response))
	if r := state.handler.OnDiscoverVersions(req, Version(version), answer); r != nil {
		return refuse(refusal, state, r)
	}
	a := state.keep()
	written := (*C.kmip_discover_versions_response)(answer.toC(a))
	if a.err != nil {
		return refuse(refusal, state, &Refusal{
			Reason:  ResultReasonGeneralFailure,
			Message: "the answer of OnDiscoverVersions cannot be written: " + unprefixed(a.err),
		})
	}
	owner := response.owner
	*response = *written
	response.owner = owner
	return 0
}

//export goOnSetEndpointRole
func goOnSetEndpointRole(user C.uintptr_t, request *C.kmip_set_endpoint_role_request, version C.uint32_t,
	response *C.kmip_set_endpoint_role_response, refusal *C.kmip_refusal) (reason C.uint32_t) {
	state := cgo.Handle(user).Value().(*handlerState)
	state.begin()
	defer recovered(refusal, state, &reason)
	req := new(SetEndpointRoleRequest)
	req.fromC(unsafe.Pointer(request))
	answer := new(SetEndpointRoleResponse)
	answer.fromC(unsafe.Pointer(response))
	if r := state.handler.OnSetEndpointRole(req, Version(version), answer); r != nil {
		return refuse(refusal, state, r)
	}
	a := state.keep()
	written := (*C.kmip_set_endpoint_role_response)(answer.toC(a))
	if a.err != nil {
		return refuse(refusal, state, &Refusal{
			Reason:  ResultReasonGeneralFailure,
			Message: "the answer of OnSetEndpointRole cannot be written: " + unprefixed(a.err),
		})
	}
	owner := response.owner
	*response = *written
	response.owner = owner
	return 0
}

// envelopeStreams are the streams of a call of Envelope.SealStream or
// OpenStream, and what they failed with.
type envelopeStreams struct {
	reader  io.Reader
	writer  io.Writer
	failure error
	// What reader or writer panicked with, panicked with again once the
	// call returns.
	panicked any
}

//export goEnvelopeRead
func goEnvelopeRead(user C.uintptr_t, buffer *C.uint8_t, capacity C.size_t, read *C.size_t) (status C.int32_t) {
	var streams *envelopeStreams
	defer func() {
		if failure := recover(); failure != nil {
			if streams != nil {
				streams.panicked = failure
			}
			status = 2
		}
	}()
	streams = cgo.Handle(user).Value().(*envelopeStreams)
	into := unsafe.Slice((*byte)(unsafe.Pointer(buffer)), int(capacity))
	// io.Reader may give fewer bytes than asked and no error: read until
	// the buffer is full or the end, as the library reads until 0. Not with
	// io.ReadFull: its io.ErrUnexpectedEOF is also that of a reader whose
	// data was cut short (the body of an HTTP answer), which is no end.
	n := 0
	var err error
	for n < len(into) && err == nil {
		var got int
		got, err = streams.reader.Read(into[n:])
		n += got
	}
	*read = C.size_t(n)
	if err != nil && err != io.EOF {
		streams.failure = err
		return 1
	}
	return 0
}

//export goEnvelopeWrite
func goEnvelopeWrite(user C.uintptr_t, bytes *C.uint8_t, length C.size_t) (status C.int32_t) {
	var streams *envelopeStreams
	defer func() {
		if failure := recover(); failure != nil {
			if streams != nil {
				streams.panicked = failure
			}
			status = 2
		}
	}()
	streams = cgo.Handle(user).Value().(*envelopeStreams)
	n, err := streams.writer.Write(unsafe.Slice((*byte)(unsafe.Pointer(bytes)), int(length)))
	if err == nil && n < int(length) {
		err = io.ErrShortWrite
	}
	if err != nil {
		streams.failure = err
		return 1
	}
	return 0
}
