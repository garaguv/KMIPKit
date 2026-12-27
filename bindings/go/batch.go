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
	"math/bits"
	"reflect"
	"sync/atomic"
	"time"
)

// Batch is several operations to send in one message. Each request is
// added with the response it is to fill, and gives a receipt to ask its
// result with:
//
//	batch := kmipkit.NewBatchOnce()
//	var activated kmipkit.ActivateResponse
//	first := batch.Add(&kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(id)}, &activated)
//	results, err := client.SendBatch(ctx, batch)
//	if err == nil && results.Err(first) == nil { ... activated ... }
//
// A batch is only Go values until it is sent, through any client, and its
// requests are refused, if they cannot be written, when SendBatch is called.
//
// NewBatchOnce makes the one to use: sent once, with its requests as they were
// when they were added. That of NewBatch reads them when it is sent, so one
// changed after Add is sent as it is then; and it can be sent again: every
// request of it is then performed again (a second key, a second destruction).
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

	entries []batchEntry
	// once is what a batch of NewBatchOnce has besides; nil in one of NewBatch.
	once *batchOnce
}

type batchOnce struct {
	sent atomic.Bool
	// number tells its receipts from those of any other batch. Never 0.
	number int
}

type batchEntry struct {
	request    Request
	response   Response
	ephemeral  bool
	extensions []*Item
	// messageExtensions are what Batch.MessageExtensions gave it.
	messageExtensions []MessageExtension
	// vendor says it was added with AddOperation, which has no request but
	// these.
	vendor    bool
	operation Operation
	payload   []*Item
}

// Receipt is what a request added to a batch is asked for with. That of a batch
// of NewBatchOnce says which batch it is of, and any other refuses it. That of
// a batch of NewBatch is the place of the request: with the results of another
// batch of NewBatch, it gives those of the request in the same place there, and
// that is not detected.
type Receipt int

// receiptHalf is how many bits of a Receipt are the place of the request; the
// rest are the number of the batch, or 0.
const receiptHalf = bits.UintSize / 2

// NewBatch is an empty batch that can be sent more than once, and reads its
// requests each time. NewBatchOnce is safer.
func NewBatch() *Batch { return &Batch{} }

var batches atomic.Uint64

// NewBatchOnce is an empty batch that is sent once. Its requests, and the
// fields of a vendor, are copied when they are added: what is changed in them
// afterwards is not sent. Only a []byte is not copied, for the program to
// erase it once the batch was sent. Sending it again, whether the first time
// worked or not, is an error of kind StatusInvalidArgument, and nothing is
// sent. A batch that was refused before it was given to a connection (a
// request that cannot be written, a context that had ended) can still be sent.
// A receipt of another batch is an error too. From 1.5.0 on.
func NewBatchOnce() *Batch {
	// shortcut: the numbers start again after 2^31 batches (2^15 on a 32-bit
	// system), if a receipt is ever kept that long.
	number := int(batches.Add(1)%(1<<(receiptHalf-1)-1)) + 1
	return &Batch{once: &batchOnce{number: number}}
}

// number is that of the batch in its receipts.
func (b *Batch) number() int {
	if b.once == nil {
		return 0
	}
	return b.once.number
}

// add adds an entry, and gives its receipt.
func (b *Batch) add(entry batchEntry) Receipt {
	if b.once != nil {
		entry.request, entry.payload = copied(entry.request), copied(entry.payload)
	}
	b.entries = append(b.entries, entry)
	return Receipt(b.number()<<receiptHalf | (len(b.entries) - 1))
}

// place is that of the request the receipt was given for, in the batch of that
// number with count requests; false if it is of none.
func (r Receipt) place(number, count int) (int, bool) {
	place := int(r) - number<<receiptHalf
	return place, place >= 0 && place < count
}

// copied is a request, or the fields of one, that shares nothing with the
// value but its bytes.
func copied[T any](value T) T {
	of := reflect.ValueOf(&value).Elem()
	of.Set(deepCopy(of, 0))
	return value
}

func deepCopy(value reflect.Value, depth int) reflect.Value {
	// An item that holds itself is refused when it is sent.
	if depth > 1000 {
		return value
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface:
		if value.IsNil() {
			return value
		}
		if attributes, ok := value.Interface().(*Attributes); ok {
			out := &Attributes{entries: append([]attribute(nil), attributes.entries...)}
			for n := range out.entries {
				out.entries[n].item = copied(out.entries[n].item)
			}
			return reflect.ValueOf(out)
		}
		inside := deepCopy(value.Elem(), depth+1)
		if value.Kind() == reflect.Interface {
			return inside
		}
		out := reflect.New(value.Type().Elem())
		out.Elem().Set(inside)
		return out
	case reflect.Slice:
		if value.IsNil() || value.Type().Elem().Kind() == reflect.Uint8 {
			return value
		}
		out := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		for n := range value.Len() {
			out.Index(n).Set(deepCopy(value.Index(n), depth+1))
		}
		return out
	case reflect.Struct:
		out := reflect.New(value.Type()).Elem()
		out.Set(value)
		for n := range out.NumField() {
			if field := out.Field(n); field.CanSet() {
				field.Set(deepCopy(value.Field(n), depth+1))
			}
		}
		return out
	default:
		return value
	}
}

// Add adds a request to the batch, with the response it fills when the
// batch is sent (nil if only its success matters), which must be of the
// same operation.
func (b *Batch) Add(request Request, response Response) Receipt {
	return b.add(batchEntry{request: request, response: response})
}

// AddOperation adds a request of an operation by its number, of a vendor or of
// KMIP, as Client.SendOperation takes it. The payload of its response is
// BatchResults.Payload. It fails with StatusInvalidRequest, and nothing is
// added, if operation is of neither. One the version of the connection does not
// have fails when the batch is sent, before anything is. From 1.4.0 on; the
// number of an operation of KMIP, from 1.5.0 on.
func (b *Batch) AddOperation(operation Operation, payload []*Item) (Receipt, error) {
	if operation>>28 != 0x8 && NewResponse(operation) == nil {
		return -1, &Error{
			Kind: StatusInvalidRequest,
			Message: fmt.Sprintf("%s0x%08X is not an operation of KMIP, nor of a vendor, which are 0x80000000 to 0x8FFFFFFF",
				libraryPrefix, uint32(operation)),
			NothingWasSent: true,
		}
	}
	return b.add(batchEntry{vendor: true, operation: operation, payload: payload}), nil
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
// enumeration Data. It fails if receipt is not of a request of this batch; one
// of another is not detected if both batches are of NewBatch.
func (b *Batch) Ephemeral(receipt Receipt) error {
	place, ok := receipt.place(b.number(), len(b.entries))
	if !ok {
		return argumentError("the receipt is not of a request of this batch")
	}
	b.entries[place].ephemeral = true
	return nil
}

// Extensions adds fields of a vendor to the request receipt was given for,
// after the fields it has: what CallOptions.Extensions is for a request sent
// alone. No other request of the batch has them. Called again for the same
// request, it adds after those of before. It fails if receipt is not of a
// request of this batch; one of another is not detected if both batches are of
// NewBatch. From 1.4.0 on.
func (b *Batch) Extensions(receipt Receipt, fields []*Item) error {
	place, ok := receipt.place(b.number(), len(b.entries))
	if !ok {
		return argumentError("the receipt is not of a request of this batch")
	}
	if b.once != nil {
		fields = copied(fields)
	}
	entry := &b.entries[place]
	entry.extensions = append(entry.extensions, fields...)
	return nil
}

// MessageExtensions adds Message Extensions to the request receipt was given
// for: what CallOptions.MessageExtensions is for a request sent alone, with
// the rules of Extensions. From 1.5.0 on.
func (b *Batch) MessageExtensions(receipt Receipt, extensions []MessageExtension) error {
	place, ok := receipt.place(b.number(), len(b.entries))
	if !ok {
		return argumentError("the receipt is not of a request of this batch")
	}
	entry := &b.entries[place]
	entry.messageExtensions = append(entry.messageExtensions, extensions...)
	return nil
}

// Len is how many requests the batch has.
func (b *Batch) Len() int { return len(b.entries) }

// String names the operations of the batch. Its requests and responses
// are not printed: fmt prints what a structure holds without the methods
// of its values under a verb that does not suit them (%s of a pointer),
// which would show their secrets.
func (b Batch) String() string {
	operations := make([]string, len(b.entries))
	for n, entry := range b.entries {
		if entry.vendor {
			operations[n] = entry.operation.String()
			continue
		}
		operations[n] = describeOperation(entry.request)
	}
	return fmt.Sprintf("Batch%v", operations)
}

// GoString is String, for %#v.
func (b Batch) GoString() string { return b.String() }

// Format writes String whatever the verb.
func (b Batch) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(b.String())) }

// describeOperation is the operation of a request, for String.
func describeOperation(request Request) string {
	if isNil(request) {
		return "<nil>"
	}
	return request.Op().String()
}

// BatchResults are the results of a batch that was sent: the responses
// given to Add are filled, and Err says how each request went.
type BatchResults struct {
	// number is that of the batch in its receipts.
	number   int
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
	place, ok := receipt.place(r.number, len(r.errs))
	if !ok {
		return argumentError("no request of the batch has receipt %d", int(receipt))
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
	place, ok := receipt.place(r.number, len(r.payloads))
	if !ok {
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

// sentBatch is a batch as it was when it was sent, with the receipts the
// library gave to its requests.
type sentBatch struct {
	number       int
	entries      []batchEntry
	receipts     []C.size_t
	keepPayloads bool
}

// mark says of a request just added to a C batch what it was told besides:
// ephemeral, and the fields of a vendor.
func (e *batchEntry) mark(a *arena, batch *C.kmip_batch, receipt C.size_t) error {
	var failure *C.kmip_error
	if e.ephemeral {
		if status := C.kmip_batch_set_ephemeral(batch, receipt, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	if len(e.messageExtensions) > 0 {
		list := a.messageExtensions(e.messageExtensions, "Batch.MessageExtensions")
		if a.err != nil {
			return a.err
		}
		if status := C.kmipkit_go_batch_set_message_extensions(batch, receipt, list.items, list.count, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
	}
	if len(e.extensions) == 0 {
		return nil
	}
	if C.kmipkit_go_send_operation_present() == 0 {
		return olderThan140("Batch.Extensions")
	}
	list := a.items(e.extensions)
	if a.err != nil {
		return a.err
	}
	if status := C.kmipkit_go_batch_set_extensions(batch, receipt, list.items, list.count, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// fill adds the requests of the batch to a C batch.
func (b *Batch) fill(a *arena, batch *C.kmip_batch) (*sentBatch, error) {
	if len(b.entries) == 0 {
		return nil, argumentError("the batch is empty")
	}
	if b.once != nil && b.once.sent.Load() {
		return nil, errSentBefore()
	}
	var failure *C.kmip_error
	if b.ErrorContinuation != 0 {
		if status := C.kmip_batch_set_error_continuation(batch, C.uint32_t(b.ErrorContinuation), &failure); status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
		}
	}
	if b.Asynchronous != 0 {
		if status := C.kmip_batch_set_asynchronous(batch, C.uint32_t(b.Asynchronous), &failure); status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
		}
	}
	if b.AnyOrder {
		if C.kmipkit_go_send_operation_present() == 0 {
			return nil, olderThan140("Batch.AnyOrder")
		}
		if status := C.kmipkit_go_batch_set_any_order(batch, true, &failure); status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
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
			return nil, a.err
		}
		if status := C.kmip_batch_set_call(batch, call, &failure); status != C.KMIP_STATUS_OK {
			return nil, newError(status, failure)
		}
	}
	sent := &sentBatch{number: b.number(), entries: append([]batchEntry{}, b.entries...), keepPayloads: b.KeepPayloads}
	for n, entry := range sent.entries {
		var receipt C.size_t
		if entry.vendor {
			if C.kmipkit_go_send_operation_present() == 0 {
				return nil, olderThan140("Batch.AddOperation")
			}
			payload := a.vendorPayload(entry.payload)
			if a.err != nil {
				return nil, a.err
			}
			if status := C.kmipkit_go_batch_add_operation(batch, C.uint32_t(entry.operation), payload, &receipt, &failure); status != C.KMIP_STATUS_OK {
				return nil, newError(status, failure)
			}
		} else {
			if err := check(nil, entry.request, entry.response); err != nil {
				return nil, argumentError("request %d of the batch: %s", n, unprefixed(err))
			}
			request := entry.request.toC(a)
			if a.err != nil {
				return nil, a.err
			}
			if status := C.kmip_batch_add(batch, C.uint32_t(entry.request.requestOf()), request, &receipt, &failure); status != C.KMIP_STATUS_OK {
				return nil, newError(status, failure)
			}
		}
		if err := entry.mark(a, batch, receipt); err != nil {
			return nil, err
		}
		sent.receipts = append(sent.receipts, receipt)
	}
	if b.once != nil && b.once.sent.Swap(true) {
		return nil, errSentBefore()
	}
	return sent, nil
}

func errSentBefore() *Error {
	return argumentError("the batch was sent already, and is sent once: make another")
}

// payloadOf is the payload of an answer, or why there is none.
func payloadOf(results *C.kmip_batch_results, receipt C.size_t) (*Item, error) {
	var payload *C.kmip_item
	var failure *C.kmip_error
	if status := C.kmipkit_go_batch_get_payload(results, receipt, &payload, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	defer C.kmip_item_free(payload)
	return getItem(payload), nil
}

// read fills the responses from the results of the library, which it does
// not free.
func (s *sentBatch) read(results *C.kmip_batch_results) *BatchResults {
	out := &BatchResults{number: s.number, errs: make([]error, len(s.entries)), payloads: make([]*Item, len(s.entries)),
		raw: map[Encoding]Secret{}}
	a := newArena()
	defer a.free()
	given := C.kmipkit_go_send_operation_present() != 0
	for n, entry := range s.entries {
		if entry.vendor {
			out.payloads[n], out.errs[n] = payloadOf(results, s.receipts[n])
			continue
		}
		operation := entry.request.requestOf()
		into := entry.response
		if into == nil {
			into = NewResponse(operation)
		}
		c := into.newC(a)
		var failure *C.kmip_error
		status := C.kmip_batch_get(results, s.receipts[n], C.uint32_t(operation), c, &failure)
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

// SendBatch sends the batch and waits for the answer. The error is the
// failure of the whole message; the failure of each request is
// BatchResults.Err.
func (c *Client) SendBatch(ctx context.Context, batch *Batch) (*BatchResults, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if batch == nil {
		return nil, argumentError("no batch")
	}
	var results *BatchResults
	err := c.run(ctx, func(client *C.kmip_client) error {
		cBatch := C.kmip_batch_new(client)
		defer C.kmip_batch_free(cBatch)
		a := newArena()
		defer a.free()
		sent, err := batch.fill(a, cBatch)
		if err != nil {
			return err
		}
		var out *C.kmip_batch_results
		var failure *C.kmip_error
		if status := C.kmip_batch_send(cBatch, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_batch_results_free(out)
		results = sent.read(out)
		return nil
	})
	return results, err
}
