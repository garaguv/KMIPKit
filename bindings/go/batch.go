package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"time"
)

// Batch is several operations to send in one message. Client.NewBatch and
// AsyncPool.NewBatch make one. Each request is added with the response it is to
// fill, and gives a receipt to ask its result with:
//
//	batch := client.NewBatch()
//	var activated kmipkit.ActivateResponse
//	first, err := batch.Add(&kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(id)}, &activated)
//	results, err := client.SendBatch(ctx, batch)
//	if err == nil && results.Err(first) == nil { ... activated ... }
//
// It is sent once: after that, adding to it and sending it again are an error of
// kind StatusInvalidRequest, and another has to be made. If the error of sending
// it says that nothing was sent (Error.NothingWasSent: a batch with no request, a
// request hook that refused, a server that cannot be reached), it stays as it
// was, and can be sent again.
//
// Its fields are read when it is sent, but for ValuesAsGiven. It is for one
// goroutine at a time.
type Batch struct {
	// ErrorContinuation says what the server does with the rest of the
	// batch when an operation fails. 0: what the server does by default.
	ErrorContinuation BatchErrorContinuationOption
	// Asynchronous says whether the server may answer later. 0: nothing is
	// said.
	Asynchronous AsynchronousIndicator

	// The settings of the batch's message, before those of the connection,
	// as those of CallOptions: 0 says nothing (docs/profiles.md).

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
	// UnreadableAttributes says what to do with an attribute of a response
	// that cannot be read.
	UnreadableAttributes UnreadableAttributes
	// KeepUnreadAnswer keeps the start of an answer to the batch that
	// cannot be read in the error of the batch (Error.UnreadAnswer), as
	// that of CallOptions: 0, what the connection says; negative, nothing.
	// It can hold secrets: for diagnosing a server only.
	KeepUnreadAnswer int
	// IdentifierCheck says whether each response of the batch must be
	// about the object its request named (in the batch, an ID placeholder
	// must be answered with an identifier an earlier item returned); 0,
	// what the connection says.
	IdentifierCheck IdentifierCheck
	// ExchangeTimeout is the longest the exchange of the batch may take:
	// that of CallOptions.
	ExchangeTimeout time.Duration
	// ClientCorrelationValue is the Client Correlation Value of the header
	// of the batch: that of CallOptions.
	ClientCorrelationValue string
	// HeaderFields are other fields of the header of the batch: those of
	// CallOptions. From 1.4.0 on.
	HeaderFields *HeaderFields
	// AnyOrder lets the server perform the requests in any order, and not in
	// the one they were added in (the Batch Order Option, false): for
	// requests that do not depend on one another. None of them may name the
	// object of another by an ID placeholder. KMIP 2.0 and 2.1 only: in 3.0,
	// where the field does not exist, sending the batch is an error of kind
	// StatusInvalidRequest and nothing is sent. From 1.4.0 on.
	AnyOrder bool
	// KeepPayloads is whether BatchResults.Payload gives the payload of every
	// answer of the batch, those that were read too. Off by default, as each is
	// then kept twice: without it, only that of a request of AddOperation and of
	// an answer that could not be read. From 1.5.0 on.
	KeepPayloads bool
	// ValuesAsGiven sends the values of enumerations as the numbers given, in
	// the requests added after it is set: that of CallOptions. From 1.5.0 on.
	ValuesAsGiven bool

	held *batchHeld
}

// batchHeld is what the copies of a Batch share.
type batchHeld struct {
	batch *C.kmip_batch
	// client is that of the batch; nil if it is of an asynchronous pool.
	client *Client
	// err is why there is no batch: the client was closed.
	err error
	batchEntries
}

// batchEntries are the requests of a batch, and the receipts the library gave.
type batchEntries struct {
	entries  []batchEntry
	receipts []Receipt
}

type batchEntry struct {
	operation Operation
	response  Response
	// vendor says it was added with AddOperation: its response is its payload.
	vendor bool
}

// Receipt is what a request added to a batch is asked for with. It says which
// batch it is of: any other, and its results, refuse it.
type Receipt uint

// NewBatch is an empty batch, for SendBatch. If the client is closed, using the
// batch says it (ErrClosed).
func (c *Client) NewBatch() *Batch {
	held := &batchHeld{client: original(c.self, c)}
	return held.made(c.with(func(client *C.kmip_client) error {
		held.batch = C.kmip_batch_new(client)
		return nil
	}))
}

// NewBatch is an empty batch, for SendBatch and GoBatch. If the pool is closed,
// using the batch says it (ErrClosed).
func (p *AsyncPool) NewBatch() *Batch {
	held := &batchHeld{}
	return held.made(p.with(func(pool *C.kmip_async_pool) error {
		held.batch = C.kmip_async_batch_new(pool)
		return nil
	}))
}

func (h *batchHeld) made(err error) *Batch {
	h.err = err
	if err == nil {
		runtime.AddCleanup(h, func(batch *C.kmip_batch) { C.kmip_batch_free(batch) }, h.batch)
	}
	return &Batch{held: h}
}

// with calls f with the batch of the library.
func (b *Batch) with(f func(a *arena, batch *C.kmip_batch) error) error {
	if b == nil || b.held == nil {
		return argumentError("no batch: the NewBatch of a client or of an asynchronous pool makes one")
	}
	if b.held.err != nil {
		return b.held.err
	}
	defer runtime.KeepAlive(b.held)
	a := newArena()
	defer a.free()
	return f(a, b.held.batch)
}

// add has a request added by f, with the settings of the batch that are of each
// request.
func (b *Batch) add(entry batchEntry, f func(a *arena, batch *C.kmip_batch, receipt *C.size_t, failure **C.kmip_error) (C.kmip_status, error)) (Receipt, error) {
	var receipt C.size_t
	err := b.with(func(a *arena, batch *C.kmip_batch) error {
		var failure *C.kmip_error
		if b.ValuesAsGiven {
			call := (*C.kmip_call)(a.alloc(C.sizeof_kmip_call))
			call.size = C.sizeof_kmip_call
			call.values_as_given = true
			if status := C.kmip_batch_set_call(batch, call, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
		}
		status, err := f(a, batch, &receipt, &failure)
		if err != nil {
			return err
		}
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		b.held.entries = append(b.held.entries, entry)
		b.held.receipts = append(b.held.receipts, Receipt(receipt))
		return nil
	})
	return Receipt(receipt), err
}

// Add adds a request to the batch, as it is now, with the response it fills when
// the batch is sent (nil if only its success matters), which must be of the same
// operation. One that the version of KMIP of the connection does not have, or that
// cannot be written, is an error here, and the batch keeps the others. What is
// changed in the request afterwards is not sent, and a []byte of it can be
// erased at once.
func (b *Batch) Add(request Request, response Response) (Receipt, error) {
	if err := check(nil, request, response); err != nil {
		return 0, err
	}
	operation := request.requestOf()
	return b.add(batchEntry{operation: operation, response: response},
		func(a *arena, batch *C.kmip_batch, receipt *C.size_t, failure **C.kmip_error) (C.kmip_status, error) {
			r := request.toC(a)
			if a.err != nil {
				return 0, a.err
			}
			return C.kmip_batch_add(batch, C.uint32_t(operation), r, receipt, failure), nil
		})
}

// AddOperation adds a request of an operation by its number, of a vendor or of
// KMIP, as Client.SendOperation takes it. The payload of its response is
// BatchResults.Payload. It fails with StatusInvalidRequest, and nothing is
// added, if operation is of neither, or if the version of the connection does
// not have it. From 1.4.0 on; the number of an operation of KMIP, from 1.5.0 on.
func (b *Batch) AddOperation(operation Operation, payload []*Item) (Receipt, error) {
	if C.kmipkit_go_send_operation_present() == 0 {
		return 0, olderThan140("Batch.AddOperation")
	}
	return b.add(batchEntry{operation: operation, vendor: true},
		func(a *arena, batch *C.kmip_batch, receipt *C.size_t, failure **C.kmip_error) (C.kmip_status, error) {
			items := a.vendorPayload(payload)
			if a.err != nil {
				return 0, a.err
			}
			return C.kmipkit_go_batch_add_operation(batch, C.uint32_t(operation), items, receipt, failure), nil
		})
}

// Ephemeral asks the server not to return the Data output of the request
// receipt was given for (Ephemeral): what it makes stays on the server,
// for a later request of the batch to name (DataOutputOf). So a key can be
// changed under encrypted data without the plaintext reaching the
// program: Decrypt with the old key, ephemeral, then Encrypt with the new
// one of the output of that Decrypt. The response of that request then has
// no Data.
//
// KMIP 2.0 and 2.1 write it as the Boolean true, KMIP 3.0 as the Ephemeral
// enumeration Data. It fails if receipt is not of a request of this batch.
func (b *Batch) Ephemeral(receipt Receipt) error {
	return b.with(func(_ *arena, batch *C.kmip_batch) error {
		var failure *C.kmip_error
		if status := C.kmip_batch_set_ephemeral(batch, C.size_t(receipt), &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// Extensions adds fields of a vendor to the request receipt was given for,
// after the fields it has: what CallOptions.Extensions is for a request sent
// alone. No other request of the batch has them. Called again for the same
// request, it adds after those of before. It fails if receipt is not of a
// request of this batch. From 1.4.0 on.
func (b *Batch) Extensions(receipt Receipt, fields []*Item) error {
	if C.kmipkit_go_send_operation_present() == 0 {
		return olderThan140("Batch.Extensions")
	}
	return b.with(func(a *arena, batch *C.kmip_batch) error {
		list := a.items(fields)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmipkit_go_batch_set_extensions(batch, C.size_t(receipt), list.items, list.count, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// MessageExtensions adds Message Extensions to the request receipt was given
// for: what CallOptions.MessageExtensions is for a request sent alone, with
// the rules of Extensions. From 1.5.0 on.
func (b *Batch) MessageExtensions(receipt Receipt, extensions []MessageExtension) error {
	return b.with(func(a *arena, batch *C.kmip_batch) error {
		list := a.messageExtensions(extensions, "Batch.MessageExtensions")
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmip_batch_set_message_extensions(batch, C.size_t(receipt), list.items, list.count, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}

// Len is how many requests the batch has.
func (b *Batch) Len() int {
	if b.held == nil {
		return 0
	}
	return len(b.held.entries)
}

// String names the operations of the batch. Its responses are not printed: fmt
// prints what a structure holds without the methods of its values under a verb
// that does not suit them (%s of a pointer), which would show their secrets.
func (b Batch) String() string {
	operations := make([]string, b.Len())
	for n := range operations {
		operations[n] = b.held.entries[n].operation.String()
	}
	return fmt.Sprintf("Batch%v", operations)
}

// GoString is String, for %#v.
func (b Batch) GoString() string { return b.String() }

// Format writes String whatever the verb.
func (b Batch) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(b.String())) }

// BatchResults are the results of a batch that was sent: the responses
// given to Add are filled, and Err says how each request went.
type BatchResults struct {
	receipts []Receipt
	errs     []error
	payloads []*Item
	raw      map[Encoding]Secret
}

// String says how many requests the batch had and how many failed; the
// messages, which may hold keys, are never printed (Raw gives them).
func (r BatchResults) String() string {
	failed := 0
	for _, err := range r.errs {
		if err != nil {
			failed++
		}
	}
	return fmt.Sprintf("BatchResults{%d requests, %d failed}", len(r.errs), failed)
}

// GoString is String, for %#v.
func (r BatchResults) GoString() string { return r.String() }

// Format writes String whatever the verb (%+v and %#v included), which
// would otherwise print the raw messages.
func (r BatchResults) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(r.String())) }

// MarshalJSON is String as a JSON string.
func (r BatchResults) MarshalJSON() ([]byte, error) { return json.Marshal(r.String()) }

// Len is how many requests the batch had.
func (r *BatchResults) Len() int { return len(r.errs) }

// Err is nil if the request with the receipt succeeded (and its response
// was filled), or how it failed, as it would have alone; a request the
// server did not perform because an earlier one failed is StatusNotPerformed.
func (r *BatchResults) Err(receipt Receipt) error {
	place := slices.Index(r.receipts, receipt)
	if place < 0 {
		return argumentError("the receipt is not of a request of this batch")
	}
	return r.errs[place]
}

// Payload is the payload of the answer to a request of Batch.AddOperation, or
// of a response that could not be read (Err says so), as the server sent it: a
// Response Payload item with every field it has. It is the error of Err if the
// server refused the request, and one of kind StatusInvalidArgument if the
// response was read, unless the batch said Batch.KeepPayloads. From 1.4.0 on.
func (r *BatchResults) Payload(receipt Receipt) (*Item, error) {
	err := r.Err(receipt)
	place := slices.Index(r.receipts, receipt)
	if place < 0 {
		return nil, err
	}
	if payload := r.payloads[place]; payload != nil {
		return payload, nil
	}
	if err == nil {
		err = argumentError("the response of request %d was read: to have its payload too, set Batch.KeepPayloads", place)
	}
	return nil, err
}

// Raw is the whole response message as it arrived in the encoding; nil if
// it did not arrive in that one.
func (r *BatchResults) Raw(encoding Encoding) Secret { return r.raw[encoding] }

// Wipe overwrites with zeros the messages and what Payload gives, also what it
// gave before. The responses given to Batch.Add have their own.
func (r *BatchResults) Wipe() {
	for _, raw := range r.raw {
		raw.Wipe()
	}
	wipeItems(r.payloads)
}

// sentBatch is what reads the results of a batch that is sent.
type sentBatch struct {
	batchEntries
	keepPayloads bool
}

// toSend writes the fields of the batch, about to be sent.
func (b *Batch) toSend(a *arena, batch *C.kmip_batch) error {
	var failure *C.kmip_error
	if b.ErrorContinuation != 0 {
		if status := C.kmip_batch_set_error_continuation(batch, C.uint32_t(b.ErrorContinuation), &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	if b.Asynchronous != 0 {
		if status := C.kmip_batch_set_asynchronous(batch, C.uint32_t(b.Asynchronous), &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	if b.AnyOrder {
		if C.kmipkit_go_send_operation_present() == 0 {
			return olderThan140("Batch.AnyOrder")
		}
		if status := C.kmipkit_go_batch_set_any_order(batch, true, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	settings := callSettings{b.TagNames, b.EnumerationNames, b.MaskNames, b.ExtensionNames,
		b.JSONNumbers, b.JSONDateTimes, b.StructureTypes, b.XMLNamespace, b.TextReading,
		b.UnreadableAttributes, b.KeepUnreadAnswer, b.IdentifierCheck, b.ExchangeTimeout,
		b.ClientCorrelationValue, b.HeaderFields}
	if settings != (callSettings{}) {
		call := (*C.kmip_call)(a.alloc(C.sizeof_kmip_call))
		call.size = C.sizeof_kmip_call
		settings.write(a, call)
		if a.err != nil {
			return a.err
		}
		if status := C.kmip_batch_set_call(batch, call, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	return nil
}

// payloadOf is the payload of an answer, or why there is none.
func payloadOf(results *C.kmip_batch_results, receipt Receipt) (*Item, error) {
	var payload *C.kmip_item
	var failure *C.kmip_error
	if status := C.kmipkit_go_batch_get_payload(results, C.size_t(receipt), &payload, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	defer C.kmip_item_free(payload)
	return getItem(payload), nil
}

// read fills the responses from the results of the library, which it does
// not free.
func (s sentBatch) read(results *C.kmip_batch_results) *BatchResults {
	out := &BatchResults{receipts: s.receipts, errs: make([]error, len(s.entries)), payloads: make([]*Item, len(s.entries)),
		raw: map[Encoding]Secret{}}
	a := newArena()
	defer a.free()
	given := C.kmipkit_go_send_operation_present() != 0
	for n, entry := range s.entries {
		if entry.vendor {
			out.payloads[n], out.errs[n] = payloadOf(results, s.receipts[n])
			continue
		}
		into := entry.response
		if into == nil {
			into = NewResponse(entry.operation)
		}
		c := into.newC(a)
		var failure *C.kmip_error
		status := C.kmip_batch_get(results, C.size_t(s.receipts[n]), C.uint32_t(entry.operation), c, &failure)
		if status != C.KMIP_STATUS_OK {
			out.errs[n] = newError(status, failure)
		}
		if given && (s.keepPayloads || out.errs[n] != nil) {
			out.payloads[n], _ = payloadOf(results, s.receipts[n]) // why there is none is errs[n]
		}
		if out.errs[n] != nil {
			continue
		}
		if entry.response != nil {
			entry.response.fromC(c)
		}
		C.kmip_response_free(c)
	}
	for _, encoding := range []Encoding{EncodingTTLV, EncodingJSON, EncodingXML} {
		if raw := getBytes(C.kmip_batch_results_raw(results, C.uint32_t(encoding))); raw != nil {
			out.raw[encoding] = raw
		}
	}
	return out
}

// SendBatch sends a batch of this client and waits for the answer. The error is
// the failure of the whole message; the failure of each request is
// BatchResults.Err.
func (c *Client) SendBatch(ctx context.Context, batch *Batch) (*BatchResults, error) {
	if ctx != nil {
		if err := ended(ctx); err != nil {
			return nil, err
		}
	}
	var results *BatchResults
	err := batch.with(func(a *arena, cBatch *C.kmip_batch) error {
		if batch.held.client != original(c.self, c) {
			return argumentError("the batch was made for another client: send it with that one")
		}
		return c.run(ctx, func(*C.kmip_client) error {
			if err := batch.toSend(a, cBatch); err != nil {
				return err
			}
			var out *C.kmip_batch_results
			var failure *C.kmip_error
			if status := C.kmip_batch_send(cBatch, &out, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			defer C.kmip_batch_results_free(out)
			results = sentBatch{batch.held.batchEntries, batch.KeepPayloads}.read(out)
			return nil
		})
	})
	return results, err
}
