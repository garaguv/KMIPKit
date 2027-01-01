package kmipkit

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"fmt"
	"strconv"
	"strings"
	"unsafe"
)

// An arena holds the C memory of one call: the structures a request is
// written into, their texts and bytes, the items and lists of attributes.
// The library only reads them during the call (rule 3 of kmipkit.h), so
// everything is erased and freed when the call returns. No Go pointer is
// ever given to C: what C reads is in C memory.
type arena struct {
	blocks []block
	freed  []*C.kmip_item
	lists  []*C.kmip_attributes
	// err is the first thing that could not be written: the request is
	// not sent.
	err error
}

type block struct {
	pointer unsafe.Pointer
	size    C.size_t
}

func newArena() *arena { return &arena{} }

// fail keeps the first failure of the conversion.
func (a *arena) fail(err error) {
	if a.err == nil {
		a.err = err
	}
}

// alloc is size bytes of zeros, never nil.
func (a *arena) alloc(size C.size_t) unsafe.Pointer {
	if size == 0 {
		size = 1
	}
	pointer := C.calloc(1, size)
	if pointer == nil {
		panic("kmipkit: out of C memory")
	}
	a.blocks = append(a.blocks, block{pointer, size})
	return pointer
}

// free erases and frees everything. The memory may hold a key or a
// password: it is overwritten before it is given back, in C, where the
// compiler cannot leave the zeros out (kmipkit_go_wipe_free, shim.c).
func (a *arena) free() {
	for _, item := range a.freed {
		C.kmip_item_free(item)
	}
	for _, list := range a.lists {
		C.kmip_attributes_free(list)
	}
	for _, b := range a.blocks {
		C.kmipkit_go_wipe_free(b.pointer, b.size)
	}
	*a = arena{}
}

// cText is a C copy of text, with its zero byte. A text with a zero byte
// of its own cannot be carried by C, which would end it there: the call
// fails (the text is not quoted, it may be a password) instead of sending
// a shorter one.
func (a *arena) cText(text string) *C.char {
	if strings.IndexByte(text, 0) >= 0 {
		a.fail(argumentError("a text holds a zero byte, which C cannot carry"))
		text = ""
	}
	return a.cTextUnchecked(text)
}

// cMessage is cText for a message the library only shows (an error of a
// transport, a refusal of a handler): a zero byte becomes U+FFFD instead
// of failing.
func (a *arena) cMessage(text string) *C.char {
	return a.cTextUnchecked(strings.ReplaceAll(text, "\x00", "\uFFFD"))
}

func (a *arena) cTextUnchecked(text string) *C.char {
	pointer := a.alloc(C.size_t(len(text) + 1))
	copy(unsafe.Slice((*byte)(pointer), len(text)), text)
	return (*C.char)(pointer)
}

// EmptyText is an empty text that is given, for a field where "" means "not
// given": with ClientCorrelationValue: kmipkit.EmptyText the header has a
// Client Correlation Value, and it is empty. From 1.5.0 on.
const EmptyText = "\x00"

// cTextOrNil is nil for "", which the library takes as "not given", and
// an empty text for EmptyText.
func (a *arena) cTextOrNil(text string) *C.char {
	switch text {
	case "":
		return nil
	case EmptyText:
		text = ""
	}
	return a.cText(text)
}

func (a *arena) text(text string) *C.char { return a.cText(text) }

func (a *arena) optionalText(text *string) *C.char {
	if text == nil {
		return nil
	}
	return a.cText(*text)
}

func (a *arena) texts(texts []string) C.kmip_text_list {
	if texts == nil {
		return C.kmip_text_list{}
	}
	first, array := cArray[*C.char](a, len(texts))
	for i, text := range texts {
		array[i] = a.cText(text)
	}
	return C.kmip_text_list{items: first, count: C.size_t(len(texts))}
}

// bytes is nil for nil (absent) and a valid pointer for empty bytes.
func (a *arena) bytes(data []byte) C.kmip_bytes {
	if data == nil {
		return C.kmip_bytes{}
	}
	pointer := a.alloc(C.size_t(len(data)))
	copy(unsafe.Slice((*byte)(pointer), len(data)), data)
	return C.kmip_bytes{data: (*C.uint8_t)(pointer), len: C.size_t(len(data))}
}

func (a *arena) bytesList(list [][]byte) C.kmip_bytes_list {
	if list == nil {
		return C.kmip_bytes_list{}
	}
	first, array := cArray[C.kmip_bytes](a, len(list))
	for i, data := range list {
		array[i] = a.bytes(nonNil(data))
	}
	return C.kmip_bytes_list{items: first, count: C.size_t(len(list))}
}

func (a *arena) secrets(list []Secret) C.kmip_bytes_list {
	if list == nil {
		return C.kmip_bytes_list{}
	}
	plain := make([][]byte, len(list))
	for i, secret := range list {
		plain[i] = secret
	}
	return a.bytesList(plain)
}

func (a *arena) id(id ID) C.kmip_id {
	if id.Kind == idMissing {
		a.fail(argumentError("there is no identifier (ID{}): for the object of an earlier request of the batch, " +
			"write PlaceholderID(UniqueIdentifierIDPlaceholder)"))
		return C.kmip_id{}
	}
	out := C.kmip_id{kind: C.uint32_t(id.Kind), number: C.int32_t(id.Number)}
	if id != (ID{}) {
		out.text = a.cText(id.Text)
	}
	return out
}

// idPointer is the identifier of a function that is not a request.
func (a *arena) idPointer(id ID) *C.kmip_id {
	first, array := cArray[C.kmip_id](a, 1)
	array[0] = a.id(id)
	return first
}

func (a *arena) ids(ids []ID) C.kmip_id_list {
	if ids == nil {
		return C.kmip_id_list{}
	}
	first, array := cArray[C.kmip_id](a, len(ids))
	for i, id := range ids {
		array[i] = a.id(id)
	}
	return C.kmip_id_list{items: first, count: C.size_t(len(ids))}
}

func (a *arena) data(data OperationData) C.kmip_data {
	bytes := a.bytes(data.Bytes)
	return C.kmip_data{
		data:   bytes.data,
		len:    bytes.len,
		kind:   C.uint32_t(data.Kind),
		number: C.int32_t(data.Number),
	}
}

func (a *arena) optionalBool(value *bool) *C.bool {
	if value == nil {
		return nil
	}
	pointer := (*C.bool)(a.alloc(C.size_t(unsafe.Sizeof(C.bool(false)))))
	*pointer = C.bool(*value)
	return pointer
}

func (a *arena) optionalInt32(value *int32) *C.int32_t {
	if value == nil {
		return nil
	}
	pointer := (*C.int32_t)(a.alloc(4))
	*pointer = C.int32_t(*value)
	return pointer
}

func (a *arena) optionalInt64(value *int64) *C.int64_t {
	if value == nil {
		return nil
	}
	pointer := (*C.int64_t)(a.alloc(8))
	*pointer = C.int64_t(*value)
	return pointer
}

func (a *arena) optionalUint32(value *uint32) *C.uint32_t {
	if value == nil {
		return nil
	}
	pointer := (*C.uint32_t)(a.alloc(4))
	*pointer = C.uint32_t(*value)
	return pointer
}

// optionalMask is a mask given as a pointer: nil if absent.
func optionalMask[T ~uint32](a *arena, value *T) *C.uint32_t {
	if value == nil {
		return nil
	}
	pointer := (*C.uint32_t)(a.alloc(4))
	*pointer = C.uint32_t(*value)
	return pointer
}

// u32List is a list of enumeration values or masks.
func u32List[T ~uint32](a *arena, values []T) C.kmip_u32_list {
	if values == nil {
		return C.kmip_u32_list{}
	}
	first, array := cArray[C.uint32_t](a, len(values))
	for i, value := range values {
		array[i] = C.uint32_t(value)
	}
	return C.kmip_u32_list{items: first, count: C.size_t(len(values))}
}

// cArray is count zeroed values of a C type in C memory: a pointer to the
// first (never nil, even for none) and the values as a slice.
func cArray[T any](a *arena, count int) (*T, []T) {
	var zero T
	first := (*T)(a.alloc(C.size_t(count) * C.size_t(unsafe.Sizeof(zero))))
	return first, unsafe.Slice(first, count)
}

// ---------------------------------------------------------------------------
// Reading what the library wrote (into Go memory: nothing is kept)
// ---------------------------------------------------------------------------

func getBytes(bytes C.kmip_bytes) []byte {
	if bytes.data == nil {
		return nil
	}
	if bytes.len == 0 {
		return []byte{}
	}
	return goBytes(unsafe.Pointer(bytes.data), bytes.len)
}

// goBytes is a Go copy of length bytes of C memory. C.GoBytes takes a C
// int, which would be wrong from 2 GiB.
func goBytes(pointer unsafe.Pointer, length C.size_t) []byte {
	if pointer == nil {
		return nil
	}
	return append([]byte{}, unsafe.Slice((*byte)(pointer), int(length))...)
}

func getBytesList(list C.kmip_bytes_list) [][]byte {
	if list.items == nil {
		return nil
	}
	out := make([][]byte, 0, int(list.count))
	for _, bytes := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, getBytes(bytes))
	}
	return out
}

func getSecrets(list C.kmip_bytes_list) []Secret {
	if list.items == nil {
		return nil
	}
	out := make([]Secret, 0, int(list.count))
	for _, bytes := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, Secret(getBytes(bytes)))
	}
	return out
}

func getText(text *C.char) string { return goText(text) }

func getOptionalText(text *C.char) *string {
	if text == nil {
		return nil
	}
	value := C.GoString(text)
	return &value
}

func getTexts(list C.kmip_text_list) []string {
	if list.items == nil {
		return nil
	}
	out := make([]string, 0, int(list.count))
	for _, text := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, goText(text))
	}
	return out
}

func getID(id C.kmip_id) ID {
	if id.text != nil && id.kind == C.KMIP_ID_TEXT {
		return TextID(goText(id.text))
	}
	return ID{Text: goText(id.text), Kind: IDKind(id.kind), Number: int32(id.number)}
}

func getIDs(list C.kmip_id_list) []ID {
	if list.items == nil {
		return nil
	}
	out := make([]ID, 0, int(list.count))
	for _, id := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, getID(id))
	}
	return out
}

func getData(data C.kmip_data) OperationData {
	return OperationData{
		Bytes:  Secret(getBytes(C.kmip_bytes{data: data.data, len: data.len})),
		Kind:   DataKind(data.kind),
		Number: int32(data.number),
	}
}

func getOptionalBool(value *C.bool) *bool {
	if value == nil {
		return nil
	}
	out := bool(*value)
	return &out
}

func getOptionalInt32(value *C.int32_t) *int32 {
	if value == nil {
		return nil
	}
	out := int32(*value)
	return &out
}

func getOptionalInt64(value *C.int64_t) *int64 {
	if value == nil {
		return nil
	}
	out := int64(*value)
	return &out
}

func getOptionalUint32(value *C.uint32_t) *uint32 {
	if value == nil {
		return nil
	}
	out := uint32(*value)
	return &out
}

func getOptionalMask[T ~uint32](value *C.uint32_t) *T {
	if value == nil {
		return nil
	}
	out := T(*value)
	return &out
}

func getU32List[T ~uint32](list C.kmip_u32_list) []T {
	if list.items == nil {
		return nil
	}
	out := make([]T, 0, int(list.count))
	for _, value := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, T(value))
	}
	return out
}

// ---------------------------------------------------------------------------
// Values of the fields
// ---------------------------------------------------------------------------

// redacted is what a secret prints as.
const redacted = "<redacted>"

// Secret is bytes that may be a key, a password or data to protect. It
// prints as <redacted> whatever the verb, encodes in JSON and as text as
// "<redacted>" too, and Wipe overwrites it with zeros. It is a []byte: it
// is read, sliced and given as one ([]byte(secret) for the bytes).
type Secret []byte

// String is "<redacted>": a secret is not printed.
func (s Secret) String() string { return redacted }

// GoString is "<redacted>" too, for %#v.
func (s Secret) GoString() string { return redacted }

// Format writes "<redacted>" whatever the verb (%x and %d included).
func (s Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON is "<redacted>" as a JSON string: encoding/json would give
// the bytes in base64 otherwise.
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText is "<redacted>", for the encoders that write text.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Wipe overwrites the bytes with zeros.
func (s Secret) Wipe() { clear(s) }

// SecretText is a password: a string that prints, and encodes in JSON and
// as text, as "<redacted>" whatever the verb. string(text) is the text.
type SecretText string

// String is "<redacted>": a password is not printed.
func (s SecretText) String() string { return redacted }

// GoString is "<redacted>" too, for %#v.
func (s SecretText) GoString() string { return redacted }

// Format writes "<redacted>" whatever the verb.
func (s SecretText) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON is "<redacted>" as a JSON string.
func (s SecretText) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText is "<redacted>".
func (s SecretText) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// IDKind is the form of an identifier.
type IDKind uint32

// The forms of an identifier.
const (
	// IDText is an identifier a server returned: Text.
	IDText IDKind = C.KMIP_ID_TEXT
	// IDReference is a Reference (KMIP 3.0): Text.
	IDReference IDKind = C.KMIP_ID_REFERENCE
	// IDName is a Name Reference (KMIP 3.0): the Name of the object, Text.
	IDName IDKind = C.KMIP_ID_NAME
	// IDPlaceholder is a value of the Unique Identifier enumeration
	// (ID Placeholder...): Number.
	IDPlaceholder IDKind = C.KMIP_ID_PLACEHOLDER
	// IDIndex is the nth identifier of the batch: Number.
	IDIndex IDKind = C.KMIP_ID_INDEX

	// idMissing is what a constructor was given no identifier for. The
	// library has no such form: the request is an error, unless the program
	// puts an identifier in its place first.
	idMissing IDKind = 1 << 31
)

// ID is a Unique Identifier: almost always the text a server returned. The
// zero ID is no identifier at all.
type ID struct {
	_ struct{}

	// Text is the identifier, for the kinds that have one.
	Text string
	// Kind is its form.
	Kind IDKind
	// Number is the value of the Unique Identifier enumeration
	// (IDPlaceholder) or the index (IDIndex).
	Number int32
}

// emptyText is the Number of TextID(""), which tells it from no identifier.
const emptyText = -1

// TextID is the identifier a server returned. An empty text is an identifier
// too, which the server refuses: only the zero ID is none.
func TextID(text string) ID {
	if text == "" {
		return ID{Number: emptyText}
	}
	return ID{Text: text}
}

// ReferenceID is a Reference (KMIP 3.0).
func ReferenceID(text string) ID { return ID{Text: text, Kind: IDReference} }

// NameID is a Name Reference (KMIP 3.0): the object with this Name.
func NameID(name string) ID { return ID{Text: name, Kind: IDName} }

// PlaceholderID is a value of the Unique Identifier enumeration, as
// UniqueIdentifierIDPlaceholder: in a batch, the object of an earlier
// operation.
func PlaceholderID(value UniqueIdentifier) ID {
	return ID{Kind: IDPlaceholder, Number: int32(value)}
}

// IndexID is the nth identifier of the batch.
func IndexID(index int32) ID { return ID{Kind: IDIndex, Number: index} }

// IsZero reports whether there is no identifier.
func (id ID) IsZero() bool { return id == ID{} || id.Kind == idMissing }

// given is id for the request of a constructor. Left out, a server would take
// the object an earlier request of the batch left: that has to be asked for,
// with PlaceholderID, and the rest is an error.
func given(id ID) ID {
	if id.IsZero() {
		return ID{Kind: idMissing}
	}
	return id
}

// String is the text of the identifier, or its form.
func (id ID) String() string {
	switch id.Kind {
	case IDText, IDReference, IDName:
		return id.Text
	case IDPlaceholder:
		return UniqueIdentifier(uint32(id.Number)).String()
	case IDIndex:
		return "index " + strconv.FormatInt(int64(id.Number), 10)
	}
	return id.Text
}

// DataKind is the form of the Data of a cryptographic operation.
type DataKind uint32

// The forms of Data.
const (
	// DataKindBytes is the bytes.
	DataKindBytes DataKind = C.KMIP_DATA_BYTES
	// DataKindOutputOf is the output of an earlier operation of the batch:
	// Number is a value of the Data enumeration.
	DataKindOutputOf DataKind = C.KMIP_DATA_OUTPUT_OF
	// DataKindIndex is the nth data of the batch: Number.
	DataKindIndex DataKind = C.KMIP_DATA_INDEX
)

// OperationData is the Data of a cryptographic operation: the bytes or, in
// a batch, data an earlier item of it produced. The zero value is no data.
type OperationData struct {
	_ struct{}

	// Bytes is the data (DataKindBytes); nil is no data.
	Bytes Secret
	// Kind is its form.
	Kind DataKind
	// Number is the value of the Data enumeration (DataKindOutputOf) or the
	// index (DataKindIndex).
	Number int32
}

// DataBytes is data given as bytes. Nil is no data, and the request is sent
// without its Data; an empty slice that is not nil is sent, empty.
func DataBytes(data []byte) OperationData { return OperationData{Bytes: data} }

// DataOutputOf is the output of an earlier operation of the batch.
func DataOutputOf(value Data) OperationData {
	return OperationData{Kind: DataKindOutputOf, Number: int32(value)}
}

// DataIndex is the nth data of the batch.
func DataIndex(index int32) OperationData {
	return OperationData{Kind: DataKindIndex, Number: index}
}

// Wipe overwrites the bytes with zeros.
func (d *OperationData) Wipe() { d.Bytes.Wipe() }

// ResponseInfo is what every response has besides its fields.
type ResponseInfo struct {
	_ struct{}

	// RawTTLV is the response message as it arrived, if it was TTLV.
	RawTTLV Secret
	// RawJSON is the response message as it arrived, if it was JSON.
	RawJSON Secret
	// RawXML is the response message as it arrived, if it was XML.
	RawXML Secret
	// Extensions are the fields with a vendor's tag.
	Extensions []*Item
	// UnreadAttributes are the attributes the library could not read
	// (Options.UnreadableAttributes).
	UnreadAttributes []*Item
	// MessageExtensions are the Message Extensions of the answer that are
	// not critical: what a vendor says beside the payload. An answer with a
	// critical one is an error.
	MessageExtensions []MessageExtension
}

// Wipe overwrites the messages and the items with zeros.
func (r *ResponseInfo) Wipe() {
	r.RawTTLV.Wipe()
	r.RawJSON.Wipe()
	r.RawXML.Wipe()
	wipeItems(r.Extensions)
	wipeItems(r.UnreadAttributes)
	for n := range r.MessageExtensions {
		r.MessageExtensions[n].Wipe()
	}
}

func getResponseInfo(ttlv, json, xml C.kmip_bytes, extensions, unread, messages C.kmip_item_list) ResponseInfo {
	return ResponseInfo{
		RawTTLV:           Secret(getBytes(ttlv)),
		RawJSON:           Secret(getBytes(json)),
		RawXML:            Secret(getBytes(xml)),
		Extensions:        getItems(extensions),
		UnreadAttributes:  getItems(unread),
		MessageExtensions: getMessageExtensions(messages),
	}
}

func getMessageExtensions(list C.kmip_item_list) []MessageExtension {
	items := getItems(list)
	if len(items) == 0 {
		return nil
	}
	extensions := make([]MessageExtension, len(items))
	for n, item := range items {
		// The library wrote the item from the one it read: it can be read.
		_ = extensions[n].FromItem(item)
	}
	return extensions
}

// messageExtensions are the items of the Message Extensions a program gives.
func (a *arena) messageExtensions(given []MessageExtension, what string) C.kmip_item_list {
	items := make([]*Item, len(given))
	for n, one := range given {
		item, err := one.ToItem()
		if err != nil {
			a.fail(err)
			return C.kmip_item_list{}
		}
		items[n] = item
	}
	return a.items(items)
}
