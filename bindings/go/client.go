package kmipkit

/*
#include <stdlib.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"reflect"
	"runtime"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

// Request is the request of an operation: a *CreateRequest, a
// *GetRequest... (the types of operations_gen.go).
type Request interface {
	// Op is the operation the request is of.
	Op() Operation
	// requestOf is Op, which another package can write again and this one
	// not: it says which C structure toC writes. A response has none.
	requestOf() Operation
	toC(a *arena) unsafe.Pointer
}

// Response is the response of an operation: a *CreateResponse, a
// *GetResponse...
type Response interface {
	// Op is the operation the response is of.
	Op() Operation
	// responseOf is Op, as requestOf of a Request.
	responseOf() Operation
	newC(a *arena) unsafe.Pointer
	fromC(p unsafe.Pointer)
}

// CallOptions is what a request is sent with besides its own fields.
type CallOptions struct {
	// Asynchronous says whether the server may perform the request
	// asynchronously: Optional lets it, Mandatory requires it, Prohibited
	// forbids it. 0: nothing is said, which a server takes as Prohibited.
	// A server that takes the request without performing it yet answers
	// StatusPending, with the value to give to Poll or Cancel in the
	// CorrelationValue of the error.
	Asynchronous AsynchronousIndicator
	// Extensions are fields of a vendor to send after those of the
	// request: items built from a tag of the vendor (VendorTag). For a
	// vendor's attribute, Attributes.Add instead.
	Extensions []*Item
	// MessageExtensions are the Message Extensions of the request: what a
	// vendor lets a client say beside the payload. A server that does not
	// know a critical one refuses the request, and ignores one that is not
	// critical. From 1.5.0 on.
	MessageExtensions []MessageExtension
	// ValuesAsGiven sends the values of enumerations as the numbers given,
	// without checking that the version of KMIP in use defines them,
	// wherever they are in the request. For what a server accepts and KMIP
	// does not say, and for testing servers.
	ValuesAsGiven bool

	// The settings of this call, before those of the connection (its
	// Options and its profile): each is the field of Options of the same
	// name, and 0 says nothing, which leaves it to the connection
	// (docs/profiles.md). They concern this message only; what belongs to
	// the connection (TLS, the transport, the version and Negotiation) a
	// call cannot change.

	// TagNames says how the tags of KMIP are written in JSON and XML.
	TagNames TagNames
	// EnumerationNames says how enumeration values are written.
	EnumerationNames EnumerationNames
	// MaskNames says how masks are written in JSON and XML.
	MaskNames MaskNames
	// ExtensionNames says how a vendor's items are written in JSON and XML.
	ExtensionNames ExtensionNames
	// JSONNumbers says how numbers are written in JSON.
	JSONNumbers JSONNumbers
	// JSONDateTimes says how Date-Time values are written in JSON.
	JSONDateTimes JSONDateTimes
	// StructureTypes says whether structures are written with their type.
	StructureTypes StructureTypes
	// XMLNamespace says whether an XML message is in KMIP's namespace.
	XMLNamespace XMLNamespace
	// TextReading says how strictly the response in JSON or XML is read.
	TextReading TextReading
	// UnreadableAttributes says what to do with an attribute of the
	// response that cannot be read.
	UnreadableAttributes UnreadableAttributes
	// KeepUnreadAnswer keeps the start of an answer to this request that
	// cannot be read in the error (Error.UnreadAnswer), as
	// Options.KeepUnreadAnswer says: up to this many bytes (at most
	// UnreadAnswerMax); 0, what the connection says; negative, nothing,
	// whatever the connection says. It can hold secrets: for diagnosing a
	// server only.
	KeepUnreadAnswer int
	// IdentifierCheck says whether the response must be about the object
	// the request named; 0, what the connection says.
	IdentifierCheck IdentifierCheck
	// ExchangeTimeout is the longest the exchange of this call may take,
	// writing the request and reading its whole response, instead of
	// Options.ExchangeTimeout: 0, what the connection says; negative, no
	// limit. When it passes the call fails with an error of kind
	// StatusTimeout and the connection is closed; the server may still do
	// what was asked. Under a millisecond counts as one.
	ExchangeTimeout time.Duration
	// ClientCorrelationValue is the Client Correlation Value of the request
	// header: a text of the program's own, which a server may write in its
	// logs, to find there what this call did. Not the correlation value of
	// an asynchronous operation. "": none is sent. From 1.2.0 on.
	ClientCorrelationValue string
	// HeaderFields are other fields of the request header, before those of
	// Options.HeaderFields, field by field. Nil: those of the connection.
	// From 1.4.0 on.
	HeaderFields *HeaderFields

	// sendOnce is CallOnce.
	sendOnce bool
}

// callSettings are the settings a call and a batch share, as the fields of
// a kmip_call.
type callSettings struct {
	tagNames             TagNames
	enumerationNames     EnumerationNames
	maskNames            MaskNames
	extensionNames       ExtensionNames
	jsonNumbers          JSONNumbers
	jsonDateTimes        JSONDateTimes
	structureTypes       StructureTypes
	xmlNamespace         XMLNamespace
	textReading          TextReading
	unreadableAttributes UnreadableAttributes
	keepUnreadAnswer     int
	identifierCheck      IdentifierCheck
	exchangeTimeout      time.Duration
	clientCorrelation    string
	headerFields         *HeaderFields
	sendOnce             bool
}

func (o *CallOptions) settings() callSettings {
	return callSettings{o.TagNames, o.EnumerationNames, o.MaskNames, o.ExtensionNames,
		o.JSONNumbers, o.JSONDateTimes, o.StructureTypes, o.XMLNamespace, o.TextReading,
		o.UnreadableAttributes, o.KeepUnreadAnswer, o.IdentifierCheck, o.ExchangeTimeout,
		o.ClientCorrelationValue, o.HeaderFields, o.sendOnce}
}

// CallOnce returns options (none if nil) for a request that is not sent again
// once it may have reached the server, whatever [Retry] says of its operation. It is
// for the module of crypto-agility: not an API for programs, and it may change in any
// release.
func CallOnce(options *CallOptions) *CallOptions {
	var once CallOptions
	if options != nil {
		once = *options
	}
	once.sendOnce = true
	return &once
}

// BatchOnce does the same with a whole batch, as [CallOnce] with a request.
func BatchOnce(batch *Batch) { batch.sendOnce = true }

// write puts the settings in c.
func (s callSettings) write(a *arena, c *C.kmip_call) {
	c.tag_names = C.uint32_t(s.tagNames)
	c.enumeration_names = C.uint32_t(s.enumerationNames)
	c.mask_names = C.uint32_t(s.maskNames)
	c.extension_names = C.uint32_t(s.extensionNames)
	c.json_numbers = C.uint32_t(s.jsonNumbers)
	c.json_date_times = C.uint32_t(s.jsonDateTimes)
	c.structure_types = C.uint32_t(s.structureTypes)
	c.xml_namespace = C.uint32_t(s.xmlNamespace)
	c.text_reading = C.uint32_t(s.textReading)
	c.unreadable_attributes = C.uint32_t(s.unreadableAttributes)
	c.keep_unread_answer = C.int64_t(s.keepUnreadAnswer)
	c.identifier_check = C.uint32_t(s.identifierCheck)
	c.exchange_timeout_ms = milliseconds(s.exchangeTimeout)
	c.client_correlation_value = a.cTextOrNil(s.clientCorrelation)
	c.header_fields = a.headerFields(s.headerFields)
	c.send_once = C.bool(s.sendOnce)
}

func (a *arena) call(options *CallOptions) *C.kmip_call {
	if options == nil {
		return nil
	}
	c := (*C.kmip_call)(a.alloc(C.sizeof_kmip_call))
	c.size = C.sizeof_kmip_call
	c.asynchronous = C.uint32_t(options.Asynchronous)
	c.extensions = a.items(options.Extensions)
	c.message_extensions = a.messageExtensions(options.MessageExtensions, "CallOptions.MessageExtensions")
	c.values_as_given = C.bool(options.ValuesAsGiven)
	options.settings().write(a, c)
	return c
}

// operations has a method per operation (Create, Get, Encrypt...), which
// Client, Pool and AsyncPool share: each sends with its own send.
type operations struct {
	send func(ctx context.Context, request Request, response Response, options *CallOptions) error
}

// Client is a connection to a server, or one lent by a Pool. Its methods
// may be called from several goroutines: they take turns, as a connection
// carries one request at a time. Close closes it (or gives it back to its
// pool).
//
// The context of a call is looked at before the request is sent: a call
// whose context is done fails at once with its error. A request being sent
// is not interrupted (the library has no way to stop it half-way without
// losing the connection); Options.Timeout bounds how long it waits.
type Client struct {
	operations
	self *Client
	// ctx is that of the calls of a view (WithContext).
	ctx      context.Context
	turn     turn
	held     *clientHeld
	cleanup  runtime.Cleanup
	version  Version
	borrowed bool
	// open is held != nil, read without waiting for the turn.
	open atomic.Bool
}

// clientHeld is what a client holds outside Go: freed by Close, or by the
// garbage collector if Close is forgotten.
type clientHeld struct {
	client    *C.kmip_client
	handles   optionHandles
	transport *callerTransport
	pool      *poolHeld
}

// callerTransport is the transport of a ClientOver. The library lets go of
// it inside a call, or while the client is freed, which has the lock of the
// client: its Close, which may use the client, is called after that.
type callerTransport struct {
	Transport
	letGo bool
}

func (t *callerTransport) given() Transport { return t.Transport }

// close closes the transport once the library has let go of it, once. It
// is called without the lock of the client.
func (t *callerTransport) close() {
	if t != nil {
		closeTransport(t.Transport)
	}
}

// letGo is the transport to close, if the library has let go of it since
// the last time.
func (h *clientHeld) letGo() *callerTransport {
	if h == nil || h.transport == nil || !h.transport.letGo {
		return nil
	}
	transport := h.transport
	h.transport = nil
	return transport
}

// collected frees what a client that was never closed held.
func (h *clientHeld) collected() {
	h.free()
	h.letGo().close()
}

// free frees it all; then letGo has the transport to close.
func (h *clientHeld) free() {
	// A client lent by a pool goes back to it, which sets on the
	// connection what the pool's options say (its Options.Trace and
	// Options.RequestHook among them) before lending it again: the handles
	// SetTrace and SetRequestHook gave can go.
	C.kmip_client_free(h.client)
	h.handles.delete()
	// The transport's handle is deleted by its close function (goClose),
	// which the library calls once: in kmip_client_free, or earlier, when
	// an exchange fails.
	if h.pool != nil {
		h.pool.returned(h)
	}
}

func newClient(held *clientHeld) *Client {
	c := &Client{held: held, version: Version(C.kmip_client_version(held.client))}
	c.self = c
	c.open.Store(true)
	c.operations.send = c.SendWith
	c.cleanup = runtime.AddCleanup(c, (*clientHeld).collected, held)
	return c
}

// Connect connects to a server: TLS (or HTTPS), and unless the options name
// one version, the agreement on the version of KMIP.
func Connect(options *Options) (*Client, error) {
	a := newArena()
	defer a.free()
	c, handles := a.options(options)
	if a.err != nil {
		handles.delete()
		return nil, a.err
	}
	var client *C.kmip_client
	var failure *C.kmip_error
	if status := C.kmip_connect(c, &client, &failure); status != C.KMIP_STATUS_OK {
		handles.delete()
		return nil, newError(status, failure)
	}
	return newClient(&clientHeld{client: client, handles: handles}), nil
}

// Transport is a way of the caller's own to carry messages: a tunnel, a test
// double, for ClientOver and AsyncPoolOver. Exchange is given one request
// message, erased when it returns, and returns the whole response message,
// both in TTLV or in the Encoding of the transport. If the value is also an io.Closer, Close
// is called once, and may use the client: when an exchange fails (Exchange returns an error or
// panics), since a late answer must not be read as the answer to the next
// request, or else when the client or the pool is closed. A response that comes back
// keeps the transport, even one that cannot be read. So does an error that is
// an *Error of kind StatusConfiguration, which says that nothing was sent, for
// what the transport finds before it writes anything: the call fails with that
// kind and NothingWasSent, and the next one uses the transport. From 1.5.0 on.
//
// Any other error is one of kind StatusConnection in the call, but for an *Error
// of the other kinds a connection fails with, which is that of the call too, from
// 1.6.0 on: StatusTimeout, StatusTLS (the handshake failed, so that nothing was
// sent), StatusHTTP and StatusInvalidResponse, as in
// &Error{Kind: StatusTimeout, Message: why}. A net.Error whose Timeout is true is of
// StatusTimeout too.
//
// The value may have these methods too, from 1.4.0 on:
//
//   - Encoding() Encoding: what the messages are written in, asked once, by
//     ClientOver or AsyncPoolOver. TTLV without it. With JSON or XML the
//     library translates.
//   - TLSDetails() (TLSDetails, bool): what TLS agreed on for the connection
//     the messages travel on, asked each time the TLSDetails of the client
//     or the pool is.
//   - LimitNextExchange(timeout time.Duration) bool: called before Exchange
//     for a call of a Client with an ExchangeTimeout of its own, with what
//     the next exchange, and only that one, may take (negative: no limit).
//     The transport keeps it: the library cannot interrupt Exchange. If it
//     returns false, or is not there, the call fails with an error of kind
//     StatusConfiguration and nothing is sent. A pool keeps the time
//     itself: there it is only told, on a thread of the pool, whatever it
//     returns, and must not block.
//   - ExchangeTimeout() time.Duration, from 1.6.0 on: how long an exchange of a
//     pool may take if its call does not say, asked once, by AsyncPoolOver. 0:
//     120 seconds, as without it; negative: no limit. A Client does not ask it.
//   - PoolWait() time.Duration, from 2.0.0 on: how long a request of a pool waits
//     for the transport while another has it, as Options.PoolWait, asked once, by
//     AsyncPoolOver. A Client does not ask it.
//   - Those of a Responder, for Client.Serve.
//
// If its connection is lost it fails, and does not open another by itself: the
// library cannot see that, and Client.Purge would destroy an object through a
// connection on which nobody looked at it.
type Transport interface {
	Exchange(request []byte) ([]byte, error)
}

// Responder is a Transport on which the server can send requests, once the
// two ends have exchanged roles: what Client.Serve asks of a transport of the
// caller. The messages are in the Encoding of the transport. An error or a
// panic ends Serve with an error of kind StatusConnection that says it. From
// 1.4.0 on.
//
// The value may have MaxMessageSize() int and MaxDepth() int too, asked once,
// by ClientOver: the largest message Receive may give, in bytes, and its
// deepest nesting. A larger one ends Serve. Without them, or 0: 16 MiB and 64
// levels. From 1.5.0 on. And MaxMessageItems() int, from 1.6.0 on: its most
// items, counting each structure and each field. Without it, or 0: 262,144, or
// one for each 64 bytes of MaxMessageSize if that is more.
type Responder interface {
	// Receive waits for the next request message of the server; nil if it
	// closed the connection.
	Receive() ([]byte, error)
	// Reply sends the response to the request just received, erased when it
	// returns.
	Reply(response []byte) error
}

// carried is what a transport says of itself, for the library.
func (a *arena) carried(transport Transport) *C.kmipkit_go_carried {
	c := (*C.kmipkit_go_carried)(a.alloc(C.sizeof_kmipkit_go_carried))
	if in, ok := transport.(interface{ Encoding() Encoding }); ok {
		c.encoding = C.uint32_t(in.Encoding())
	}
	if _, ok := transport.(overTLS); ok {
		c.tells_tls = 1
	}
	if _, ok := transport.(limiter); ok {
		c.limits = 1
	}
	if limited, ok := transport.(interface{ ExchangeTimeout() time.Duration }); ok {
		c.exchange_timeout_ms = milliseconds(limited.ExchangeTimeout())
	}
	if waits, ok := transport.(interface{ PoolWait() time.Duration }); ok {
		c.pool_wait_ms = milliseconds(waits.PoolWait())
	}
	if _, ok := transport.(Responder); ok {
		c.responds = 1
		if most, ok := transport.(interface{ MaxMessageSize() int }); ok {
			c.max_message_size = a.count("MaxMessageSize", most.MaxMessageSize())
		}
		if most, ok := transport.(interface{ MaxDepth() int }); ok {
			c.max_depth = a.count("MaxDepth", most.MaxDepth())
		}
		if most, ok := transport.(interface{ MaxMessageItems() int }); ok {
			c.max_message_items = a.count("MaxMessageItems", most.MaxMessageItems())
		}
	}
	return c
}

type overTLS interface{ TLSDetails() (TLSDetails, bool) }

type limiter interface {
	LimitNextExchange(timeout time.Duration) bool
}

// ClientOver is a client whose messages go through a transport of the
// caller instead of TLS. version is the version of KMIP to speak, or 0 to
// ask the server which.
//
// The client cannot open the transport again and repeats nothing: once an
// exchange has failed and the transport is closed, every later call fails
// with an error of kind StatusConnection without sending anything. Make a
// new client over a new transport then.
func ClientOver(transport Transport, version Version) (*Client, error) {
	if transport == nil {
		return nil, argumentError("no transport")
	}
	a := newArena()
	defer a.free()
	carried := a.carried(transport)
	if a.err != nil {
		return nil, a.err
	}
	held := &clientHeld{transport: &callerTransport{Transport: transport}}
	handle := cgo.NewHandle(held.transport)
	var client *C.kmip_client
	var failure *C.kmip_error
	if status := C.kmipkit_go_client_over(C.uintptr_t(handle), carried, C.uint32_t(version), &client, &failure); status != C.KMIP_STATUS_OK {
		// Once it has read the transport the library calls close, which
		// deletes the handle. Before that, as with an encoding that it does
		// not know, it does not.
		if held.transport.letGo {
			held.letGo().close()
		} else {
			handle.Delete()
		}
		return nil, newError(status, failure)
	}
	held.client = client
	return newClient(held), nil
}

// Close closes the connection, or gives it back to its pool. Closing twice
// does nothing. It fails, and closes nothing, in a function the client calls
// (its trace, its request hook, the Exchange of its transport, a handler).
func (c *Client) Close() error {
	c = original(c.self, c)
	if err := c.turn.take("client"); err != nil {
		return err
	}
	held := c.held
	if held != nil {
		c.cleanup.Stop()
		held.free()
		c.held = nil
		c.open.Store(false)
	}
	c.turn.leave()
	held.letGo().close()
	return nil
}

// WithRelay gives the client to another module of KMIPKit: use is called with its
// *C.kmip_relay, and whoever has that closes the client. To the program it is closed
// from here on. It is not for programs. From 1.6.0 on.
func (c *Client) WithRelay(use func(relay unsafe.Pointer) error) error {
	c = original(c.self, c)
	if err := c.turn.take("client"); err != nil {
		return err
	}
	held := c.held
	if held == nil {
		c.turn.leave()
		return errClosed("client")
	}
	relay := C.kmip_relay{size: C.size_t(unsafe.Sizeof(C.kmip_relay{}))}
	var failure *C.kmip_error
	if status := C.kmip_client_relay(held.client, &relay, &failure); status != C.KMIP_STATUS_OK {
		c.turn.leave()
		return newError(status, failure)
	}
	c.cleanup.Stop()
	c.held = nil
	c.open.Store(false)
	c.turn.leave()
	C.kmipkit_go_relay_close(&relay, C.uintptr_t(cgo.NewHandle(held)))
	return use(unsafe.Pointer(&relay))
}

//export goRelayClosed
func goRelayClosed(user C.uintptr_t) {
	// A transport that panics does not cross into the library.
	defer func() { _ = recover() }()
	held := cgo.Handle(user).Value().(*clientHeld)
	cgo.Handle(user).Delete()
	held.collected()
}

// Closed is whether it is closed. It does not wait for a call in progress.
// From 1.3.0 on.
func (c *Client) Closed() bool { return !original(c.self, c).open.Load() }

// Version is the version of KMIP the client speaks.
func (c *Client) Version() Version { return c.version }

// TLSDetails is what TLS agreed on for a connection: the version, the cipher
// suite and the key exchange group (Client.TLSDetails, AsyncPool.TLSDetails). A program checks
// with it that a server accepted what was asked of it, such as a
// post-quantum group (Options.Groups).
type TLSDetails struct {
	// Version is the version, as OpenSSL names it: "TLSv1.3", "TLSv1.2".
	Version string
	// CipherSuite is the cipher suite, by its OpenSSL name
	// ("TLS_AES_256_GCM_SHA384").
	CipherSuite string
	// Group is the key exchange group, by its name in the IANA registry of
	// TLS Supported Groups ("X25519MLKEM768", "x25519", "secp256r1"), the
	// name Options.Groups takes; a group without a name there is its number
	// ("0x11ee"). "" when the key exchange used no group (TLS 1.2 with RSA
	// key transport or finite-field Diffie-Hellman).
	Group string
}

// TLSDetails is what TLS agreed on for the connection the client has open.
// Over HTTPS, that of the last connection opened; with a connection for each
// request, that of the last one closed after its request. false when no connection
// is open (after a failure, until the next request opens another) or the
// client is closed.
func (c *Client) TLSDetails() (TLSDetails, bool) {
	var details TLSDetails
	err := c.with(func(client *C.kmip_client) error {
		var version, suite, group *C.char
		C.kmip_client_copy_tls_details(client, &version, &suite, &group)
		details = takeTLSDetails(version, suite, group)
		return nil
	})
	return details, err == nil && details.Version != ""
}

// takeTLSDetails is the details the library gave as texts, which are freed.
func takeTLSDetails(version, suite, group *C.char) TLSDetails {
	return TLSDetails{Version: takeText(version), CipherSuite: takeText(suite), Group: takeText(group)}
}

// original is what a copy of the struct at value was made of, self; the
// value itself if it is not a copy. What a Client, an AsyncPool, a Listener
// or a Connection holds outside Go is freed once, by the original, whose
// lock and pointer its copies (which go vet reports) use too.
func original[T any](self, value *T) *T {
	if self != nil {
		return self
	}
	return value
}

// turn is a lock that knows the thread that has it: a function the library
// calls runs on the thread of the call it is in, and waiting there for the
// end of that call would be for ever.
type turn struct {
	mu     sync.Mutex
	thread atomic.Uintptr
}

// take waits for the turn, or is an error in a function that a call on the
// same object, named what, is calling.
func (t *turn) take(what string) error {
	if !t.mu.TryLock() {
		if t.here() {
			return errInCall(what)
		}
		t.mu.Lock()
	}
	// No other goroutine runs on the thread meanwhile.
	runtime.LockOSThread()
	t.thread.Store(uintptr(C.kmipkit_go_thread()))
	return nil
}

func errInCall(what string) error {
	return argumentError("the %s is in a call on this goroutine: a function it calls (a trace, a request hook, a transport, a handler) cannot use or close it", what)
}

// here is whether this goroutine has the turn: it is then in a function
// that its call calls.
func (t *turn) here() bool {
	// Or the goroutine could move between the two, to the thread a call just left.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	return t.thread.Load() == uintptr(C.kmipkit_go_thread())
}

func (t *turn) leave() {
	t.thread.Store(0)
	runtime.UnlockOSThread()
	t.mu.Unlock()
}

// with runs f with the C client, one goroutine at a time.
func (c *Client) with(f func(client *C.kmip_client) error) error { return c.run(nil, f) }

// run is with for a call given ctx, or nil.
func (c *Client) run(ctx context.Context, f func(client *C.kmip_client) error) error {
	ctx, err := contextOf(ctx, c.ctx)
	if err != nil {
		return err
	}
	c = original(c.self, c)
	if err := c.turn.take("client"); err != nil {
		return err
	}
	leave := enter(ctx)
	defer func() {
		leave()
		// An exchange that failed closes the transport.
		failed := c.held.letGo()
		c.turn.leave()
		failed.close()
	}()
	if c.held == nil || c.held.pool.isStopped() {
		return errClosed("client")
	}
	return f(c.held.client)
}

// Send sends a request and fills its response, which must be of the same
// operation: Send(ctx, &GetRequest{...}, &GetResponse{}); nil if only the
// success matters. The methods named after the operations (Get, Create...)
// do the same.
func (c *Client) Send(ctx context.Context, request Request, response Response) error {
	return c.SendWith(ctx, request, response, nil)
}

// SendWith is Send with what a request is sent with besides its own fields;
// options nil is Send.
func (c *Client) SendWith(ctx context.Context, request Request, response Response, options *CallOptions) error {
	if err := check(ctx, request, response); err != nil {
		return err
	}
	into := response
	if into == nil {
		// Only the success matters to the caller: the library needs where to
		// write, and nothing of it, a key perhaps, is copied into Go.
		into = NewResponse(request.requestOf())
	}
	return c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		out := into.newC(a)
		var failure *C.kmip_error
		status := C.kmip_send_with(client, C.uint32_t(request.requestOf()), r, call, out, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(out)
		if response != nil {
			response.fromC(out)
		}
		return nil
	})
}

// isNil is true for nil, and for a nil pointer in an interface (a
// (*GetRequest)(nil) given as a Request), which would be read as nothing.
func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// check looks at what every sending function is given before it sends.
func check(ctx context.Context, request Request, response Response) error {
	if ctx != nil {
		if err := ended(ctx); err != nil {
			return err
		}
	}
	if isNil(request) {
		return argumentError("no request")
	}
	if response != nil && isNil(response) {
		return argumentError("a nil %T for the response: pass nil, or a response to fill", response)
	}
	if response != nil && response.responseOf() != request.requestOf() {
		return argumentError("a response of %v for a request of %v", response.responseOf(), request.requestOf())
	}
	return nil
}

// SendRaw sends a request and gives the payload of the response as the
// server sent it, without reading it: a Response Payload item with its
// fields. For a response the library would refuse to read
// (StatusInvalidResponse), to see what a server that does not follow KMIP
// answered. The request is checked and sent as always, and a refusal of the
// server is an error as always. Nothing is taken out of the payload or
// rewritten: UnreadableAttributesKeep does not set attributes apart here,
// whether the call, the connection or its profile says it; the settings of
// JSON and XML still say how the message is written and read. options may
// be nil.
func (c *Client) SendRaw(ctx context.Context, request Request, options *CallOptions) (*Item, error) {
	if err := check(ctx, request, nil); err != nil {
		return nil, err
	}
	var payload *Item
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var out *C.kmip_item
		var failure *C.kmip_error
		status := C.kmip_send_raw(client, C.uint32_t(request.requestOf()), r, call, &out, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_item_free(out)
		payload = getItem(out)
		return nil
	})
	return payload, err
}

// SendOperation asks for an operation by its number, with a payload the
// program writes itself: operation is one of a vendor, 0x80000000 to
// 0x8FFFFFFF, which KMIP does not define, or, from 1.5.0 on, one of KMIP
// (OperationGet), for a field that its own method does not have; payload has
// the fields of its Request Payload, in order. It gives the payload of the
// response as the server sent it: a Response Payload item with its fields.
//
// It is a call as any other: the version, the credentials and the header of
// the connection, with what options says (it may be nil), its errors, its
// trace. The fields are sent as given: the library checks none of them. An
// operation of KMIP is sent again (Options.Retry), and its answer compared
// with the object it named (IdentifierCheck), as its own method does. The
// library cannot know what one of a vendor does, so that is only sent again if
// nothing of it had been sent. A number of neither, or an operation the version
// of the connection does not have, is an error of kind StatusInvalidRequest,
// and nothing is sent. From 1.4.0 on.
func (c *Client) SendOperation(ctx context.Context, operation Operation, payload []*Item, options *CallOptions) (*Item, error) {
	var answer *Item
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		request := a.vendorPayload(payload)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var out *C.kmip_item
		var failure *C.kmip_error
		status := C.kmip_send_operation(client, C.uint32_t(operation), request, call, &out, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_item_free(out)
		answer = getItem(out)
		return nil
	})
	return answer, err
}

// Exchange sends a whole request message that the program encoded itself, in
// TTLV, through the connection of the client, and gives the answer in TTLV,
// whatever it says: to send again a message that was kept, or to see what a
// server does with one that is not valid.
//
// The credentials of the client are not added, nor anything of its header: the
// message is sent as it is, and the library does not check it. A refusal of the
// server is an answer as any other, not an error. A connection in JSON or XML
// translates both. The limits of time and size of the connection hold, a lost
// one is opened again, and the trace is told. The message is never sent again
// once it may have reached the server. The request hook is shown it, and lets it
// go or refuses it: with one that would add fields it is not sent
// (StatusRefused). Of options, which may be nil, only the time limit and the
// settings of JSON and XML are for it: anything else is an error of kind
// StatusInvalidRequest, and nothing is sent. From 1.5.0 on.
func (c *Client) Exchange(ctx context.Context, message []byte, options *CallOptions) (Secret, error) {
	var answer Secret
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		request := a.bytes(message)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		out := newBuffer()
		var failure *C.kmip_error
		if status := C.kmip_client_exchange(client, request.data, request.len, call, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		answer = takeBuffer(&out)
		return nil
	})
	return answer, err
}

// vendorPayload is the Request Payload of a payload the program writes.
func (a *arena) vendorPayload(payload []*Item) *C.kmip_item {
	return a.item(Structure(TagRequestPayload, payload...))
}

// ValidateRequest checks, without sending anything, everything about a request
// that needs no server: that it can be written in the version of the
// connection, that it uses nothing of a vendor the declared product does
// not have, and that it fits in a message. Sending makes the same checks:
// calling this first is never necessary. options may be nil.
func (c *Client) ValidateRequest(request Request, options *CallOptions) error {
	if err := check(nil, request, nil); err != nil {
		return err
	}
	return c.with(func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmip_request_validate(client, C.uint32_t(request.requestOf()), r, call, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// PreviewRequest is the whole message sending the request would send, as text for
// a person without the values that may be secret, after the checks of
// ValidateRequest. Nothing is sent. options may be nil.
func (c *Client) PreviewRequest(request Request, options *CallOptions) (string, error) {
	if err := check(nil, request, nil); err != nil {
		return "", err
	}
	var text string
	err := c.with(func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		r := request.toC(a)
		call := a.call(options)
		if a.err != nil {
			return a.err
		}
		var out *C.char
		var failure *C.kmip_error
		if status := C.kmip_request_preview(client, C.uint32_t(request.requestOf()), r, call, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		text = takeText(out)
		return nil
	})
	return text, err
}

// AddCredential adds a credential sent with every request from now on: a
// Credential structure built with items. It is for one the program gets once
// connected, such as the ticket of a Login; one it has from the start goes in
// Options.Credentials.
func (c *Client) AddCredential(credential *Item) error {
	return c.with(func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		item := a.item(credential)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmip_client_add_credential(client, item, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// RemoveCredential stops sending a credential added with AddCredential or
// given in Options: every one equal to credential is removed. It returns
// whether there was one. For the ticket of a Login after Logout, or a
// credential that changed.
func (c *Client) RemoveCredential(credential *Item) (bool, error) {
	var removed bool
	err := c.with(func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		item := a.item(credential)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		var was C.bool
		if status := C.kmip_client_remove_credential(client, item, &was, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		removed = bool(was)
		return nil
	})
	return removed, err
}

// AddVendor tells the client one more product the server is, so that a
// request using something its version does not have fails without being
// sent. From then on every exchange also writes and reads the names the
// product uses in JSON and XML, as a vendor of Options.Vendors does from
// the start.
func (c *Client) AddVendor(vendor Vendor) error {
	return c.with(func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		v := a.vendor(vendor)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmip_client_add_vendor(client, &v, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// SetUnreadableAttributes changes what the client does with attributes it
// cannot read.
func (c *Client) SetUnreadableAttributes(what UnreadableAttributes) error {
	return c.with(func(client *C.kmip_client) error {
		var failure *C.kmip_error
		if status := C.kmip_client_set_unreadable_attributes(client, C.uint32_t(what), &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// SetSettings changes the settings of the connection from now on: what s
// says over what the client had (its Options, their profile, and what it
// was told since); a field of s that is 0 leaves that setting as it was. A
// call (CallOptions) or a batch still comes before them.
//
// A client makes one call at a time: SetSettings waits for a call another
// goroutine is making on it, and the calls that start after it returns use
// the new settings. On a client lent by a Pool they last until Close gives
// it back: the pool lends the connection again with its own Options. A
// Pool has no settings to change once made, because its goroutines share
// them: a request that needs others says so in its CallOptions. An
// AsyncPool has its own SetSettings.
func (c *Client) SetSettings(s Settings) error {
	return c.with(func(client *C.kmip_client) error {
		settings := settingsToC(s)
		var failure *C.kmip_error
		if status := C.kmip_client_set_settings(client, &settings, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// Settings are the settings of the connection: what it was told, and what
// its profile says where it was not told anything; 0 where neither says
// anything, which is the standard.
func (c *Client) Settings() (Settings, error) {
	var got Settings
	err := c.with(func(client *C.kmip_client) error {
		settings := C.kmip_settings{size: C.sizeof_kmip_settings}
		var failure *C.kmip_error
		if status := C.kmip_client_settings(client, &settings, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		got = settingsFromC(&settings)
		return nil
	})
	return got, err
}

// SetTrace sets the function told what the client does from now on; nil
// stops tracing. On a client lent by a pool it lasts until the client is
// given back, as everything set on it: the pool lends the connection again
// with its own Options.Trace.
func (c *Client) SetTrace(trace func(Event)) error {
	return c.with(func(client *C.kmip_client) error {
		var handle cgo.Handle
		if trace != nil {
			handle = cgo.NewHandle(trace)
		}
		var failure *C.kmip_error
		if status := C.kmipkit_go_set_trace(client, C.uintptr_t(handle), &failure); status != C.KMIP_STATUS_OK {
			deleteHandle(handle)
			return newError(status, failure)
		}
		held := original(c.self, c).held
		deleteHandle(held.handles.trace)
		held.handles.trace = handle
		return nil
	})
}

// SetRequestHook sets the function asked about every request message from
// now on (Options.RequestHook); nil stops asking, and every request is then
// sent as the program wrote it. On a client lent by a pool it lasts until
// the client is given back: the pool lends the connection again with its
// own Options.RequestHook.
func (c *Client) SetRequestHook(hook RequestHook) error {
	return c.with(func(client *C.kmip_client) error {
		var handle cgo.Handle
		if hook != nil {
			handle = cgo.NewHandle(hook)
		}
		var failure *C.kmip_error
		if status := C.kmipkit_go_set_request_hook(client, C.uintptr_t(handle), &failure); status != C.KMIP_STATUS_OK {
			deleteHandle(handle)
			return newError(status, failure)
		}
		held := original(c.self, c).held
		deleteHandle(held.handles.hook)
		held.handles.hook = handle
		return nil
	})
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

// String is the name the specification gives the tag ("Unique
// Identifier"), or its number in hexadecimal if it defines none.
func (t Tag) String() string {
	if name := C.kmip_tag_name(C.uint32_t(t)); name != nil {
		return C.GoString(name)
	}
	return hexadecimal(uint32(t))
}

// InVersion reports whether the specification of the version defines the
// tag.
func (t Tag) InVersion(version Version) bool {
	return bool(C.kmip_tag_in_version(C.uint32_t(t), C.uint32_t(version)))
}

// WireName is the name of the tag in JSON and XML ("UniqueIdentifier"); false
// if the standard does not define the tag. From 1.6.0 on.
func (t Tag) WireName() (string, bool) {
	name := C.kmip_tag_wire_name(C.uint32_t(t))
	return C.GoString(name), name != nil
}

// AllTags are the tags of KMIP 2.0, 2.1 and 3.0, in the order of their numbers;
// Tag.InVersion says which versions have each. From 1.6.0 on.
func AllTags() []Tag {
	tags := make([]Tag, int(C.kmip_tag_count()))
	for at := range tags {
		tags[at] = Tag(C.kmip_tag_at(C.size_t(at)))
	}
	return tags
}

// TagFromName is the tag with a name, as a program reads it from a
// configuration: the one of the specification ("Unique Identifier") or the one
// of JSON and XML ("UniqueIdentifier"), written as they are; false if the
// standard has none called so. For those of a vendor, VendorTag. From 1.6.0 on.
func TagFromName(name string) (Tag, bool) {
	a := newArena()
	defer a.free()
	c := a.cText(name)
	if a.err != nil {
		return 0, false
	}
	tag := C.kmip_tag_from_name(c)
	return Tag(tag), tag != 0
}

// ValueFromName is the value of the enumeration the tag holds, or the bit of
// the mask it holds, with a name: the one of the specification ("SHA-256", for
// TagHashingAlgorithm) or the one of JSON and XML ("SHA_256"), written as they
// are; false if the tag holds neither or the standard has no value called so.
// For those of a vendor, VendorValue. From 1.6.0 on.
func ValueFromName(tag Tag, name string) (uint32, bool) {
	a := newArena()
	defer a.free()
	c := a.cText(name)
	if a.err != nil {
		return 0, false
	}
	var value C.uint32_t
	found := C.kmip_value_from_name(C.uint32_t(tag), c, &value)
	return uint32(value), bool(found)
}

// ValueWireName is the name in JSON and XML of a value of the enumeration the
// tag holds ("SymmetricKey"), or of one bit of the mask it holds; false as
// ValueName. Those of a PKCS#11 Function and a PKCS#11 Return Code are read in a
// message, and the library writes their number. From 1.6.0 on.
func ValueWireName(tag Tag, value uint32) (string, bool) {
	name := C.kmip_value_wire_name(C.uint32_t(tag), C.uint32_t(value))
	return C.GoString(name), name != nil
}

// ValuesOf are the values of the enumeration the tag holds, or the bits of the
// mask it holds, in KMIP 2.0, 2.1 and 3.0 together, in the order of their
// numbers (ValueInVersion says which versions have each); none if it holds
// neither. From 1.6.0 on.
func ValuesOf(tag Tag) []uint32 {
	values := make([]uint32, int(C.kmip_value_count(C.uint32_t(tag))))
	for at := range values {
		var value C.uint32_t
		C.kmip_value_at(C.uint32_t(tag), C.size_t(at), &value)
		values[at] = uint32(value)
	}
	return values
}

// ValueInVersion reports whether the specification of the version defines that
// value of the enumeration the tag holds, or that bit of the mask it holds.
// False for a value that the standard does not define, which says nothing of
// one of a vendor. From 1.6.0 on.
func ValueInVersion(tag Tag, value uint32, version Version) bool {
	return bool(C.kmip_value_in_version(C.uint32_t(tag), C.uint32_t(value), C.uint32_t(version)))
}

// ValueName is the name the specification gives to a value of the
// enumeration the tag holds ("Symmetric Key" for TagObjectType and
// ObjectTypeSymmetricKey), or to one bit of the mask it holds; false if the
// tag holds neither or the standard does not define the value.
func ValueName(tag Tag, value uint32) (string, bool) {
	name := C.kmip_value_name(C.uint32_t(tag), C.uint32_t(value))
	if name == nil {
		return "", false
	}
	return C.GoString(name), true
}

// DescribeMask names the bits of the mask the tag holds as the
// specification does, joined with " | " ("Encrypt | Decrypt"); false if
// the tag holds no mask.
func DescribeMask(tag Tag, bits uint32) (string, bool) {
	text := C.kmip_mask_describe(C.uint32_t(tag), C.uint32_t(bits))
	if text == nil {
		return "", false
	}
	return takeText(text), true
}

// VendorProduct is the full name of a product the library has the
// extensions of ("Cosmian KMS" for "cosmian"): what Vendor.Product accepts.
func VendorProduct(name string) (string, bool) {
	a := newArena()
	defer a.free()
	c := a.cText(name)
	if a.err != nil {
		return "", false
	}
	product := C.kmip_vendor_product(c)
	if product == nil {
		return "", false
	}
	return C.GoString(product), true
}

// LoadVendor loads what a vendor's product adds to KMIP from the file at path,
// a vendor.yaml (vendors/README.md in the repository), for the rest of the
// program: for a product the library does not have. It gives the name of the
// product, which from then on goes wherever the library takes one
// (Vendor.Product, Naming.Vendors, VendorTag).
//
// The same table loaded again is the one loaded first. The file is refused,
// with all that is wrong in the error (StatusInvalidArgument), each with its
// line and key, if it is not in the format, if it uses a number or a name KMIP
// does not leave to vendors, if it says something else than the table the
// library has of that product, or once the program has loaded 256. Its
// attributes are checked and not kept: a vendor attribute is asked for with its
// two texts. Safe from any goroutine. From 1.5.0 on.
func LoadVendor(path string) (string, error) {
	return loadVendor(path, func(path *C.char, product **C.char, failure **C.kmip_error) C.kmip_status {
		return C.kmip_vendor_load_file(path, product, failure)
	})
}

// ParseVendor loads what a vendor's product adds to KMIP from the text of a
// vendor.yaml, as LoadVendor does from a file. From 1.5.0 on.
func ParseVendor(text string) (string, error) {
	return loadVendor(text, func(text *C.char, product **C.char, failure **C.kmip_error) C.kmip_status {
		return C.kmip_vendor_load_text(text, product, failure)
	})
}

// ValidateVendor checks the text of a vendor.yaml without loading it, as the
// command "kmipkit vendor check" does: nil, or an error of kind
// StatusInvalidArgument whose Problems are all that is wrong. It is stricter
// than ParseVendor in one thing: the file has to be in the format of now, and
// one of KMIPKit 1.5.0, without format, is refused. It is not compared with the
// table the library has of that product. From 1.6.0 on.
func ValidateVendor(text string) error {
	a := newArena()
	defer a.free()
	c := a.cText(text)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_vendor_validate(c, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

func loadVendor(given string, load func(*C.char, **C.char, **C.kmip_error) C.kmip_status) (string, error) {
	a := newArena()
	defer a.free()
	c := a.cText(given)
	if a.err != nil {
		return "", a.err
	}
	var product *C.char
	var failure *C.kmip_error
	if status := load(c, &product, &failure); status != C.KMIP_STATUS_OK {
		return "", newError(status, failure)
	}
	return C.GoString(product), nil
}

// VendorProducts are the full names of the products the library has the
// extensions of.
func VendorProducts() []string {
	count := int(C.kmip_vendor_product_count())
	out := make([]string, 0, count)
	for n := range count {
		out = append(out, goText(C.kmip_vendor_product_at(C.size_t(n))))
	}
	return out
}

// VendorEntry is one tag, or one enumeration value, that a vendor's product
// adds to KMIP (VendorTags, VendorValues).
type VendorEntry struct {
	// Value is the number of the tag, or of the value.
	Value uint32
	// Name is a name for people: "Certificate Attributes".
	Name string
	// WireName is the name the product uses in JSON and XML. Empty if it is
	// always written in hexadecimal, because the product's name is one KMIP
	// gives to something else.
	WireName string
	// ItemType is the type of a tag's value; 0 for an enumeration value.
	ItemType ItemType
	// Enumeration is the name of the enumeration in the specification; empty
	// for a tag.
	Enumeration string
	// Tags are the standard tags whose values are of that enumeration; none
	// for one of the vendor's own, which has the name of its tag.
	Tags []Tag
	// Since is the first version of the product known to have it; "0.0.0" if
	// its file says none.
	Since string
	// Introduced says whether the product introduced it in Since; if not,
	// that is the oldest version checked.
	Introduced bool
	// Until is the last version that has it; empty while it is still there.
	Until string
}

// VendorTags is every tag a vendor's product adds to KMIP. None if the
// product is not known.
func VendorTags(product string) []VendorEntry {
	return vendorEntries(product,
		func(name *C.char) C.size_t { return C.kmip_vendor_tag_count(name) },
		func(name *C.char, n C.size_t) *C.kmip_vendor_entry { return C.kmip_vendor_tag_at(name, n) })
}

// VendorValues is every value a vendor's product adds to the enumerations of
// KMIP. None if the product is not known.
func VendorValues(product string) []VendorEntry {
	return vendorEntries(product,
		func(name *C.char) C.size_t { return C.kmip_vendor_value_count(name) },
		func(name *C.char, n C.size_t) *C.kmip_vendor_entry { return C.kmip_vendor_value_at(name, n) })
}

func vendorEntries(product string, count func(*C.char) C.size_t,
	at func(*C.char, C.size_t) *C.kmip_vendor_entry) []VendorEntry {
	a := newArena()
	defer a.free()
	name := a.cText(product)
	if a.err != nil {
		return nil
	}
	var entries []VendorEntry
	for n := range count(name) {
		c := at(name, n)
		entry := VendorEntry{
			Value:       uint32(c.value),
			Name:        goText(c.name),
			WireName:    goText(c.wire_name),
			ItemType:    ItemType(c.item_type),
			Enumeration: goText(c.enumeration),
			Since:       goText(c.since),
			Introduced:  bool(c.introduced),
			Until:       goText(c.until),
		}
		for _, tag := range unsafe.Slice(c.tags.items, int(c.tags.count)) {
			entry.Tags = append(entry.Tags, Tag(tag))
		}
		entries = append(entries, entry)
	}
	return entries
}

// VendorTag is the tag of a vendor from the name of its product and the
// name the vendor writes it with in JSON and XML (VendorTag("Cosmian KMS",
// "CertificateAttributes")); false if either is not known.
func VendorTag(product, name string) (Tag, bool) {
	a := newArena()
	defer a.free()
	cProduct, cName := a.cText(product), a.cText(name)
	if a.err != nil {
		return 0, false
	}
	tag := C.kmip_vendor_tag(cProduct, cName)
	return Tag(tag), tag != 0
}

// VendorValue is a value a vendor adds to the enumeration of the tag, of KMIP
// or of the vendor, from its name; false if it is not known.
func VendorValue(product string, tag Tag, name string) (uint32, bool) {
	a := newArena()
	defer a.free()
	cProduct, cName := a.cText(product), a.cText(name)
	if a.err != nil {
		return 0, false
	}
	value := C.kmip_vendor_value(cProduct, C.uint32_t(tag), cName)
	return uint32(value), value != 0
}
