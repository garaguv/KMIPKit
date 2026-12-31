package kmipkit

/*
#include <stdlib.h>
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// Item is an item of a KMIP message: a value with its tag, or a structure
// of items. Any structure of KMIP is written and read as items, which is
// what makes the binding complete: Cryptographic Parameters, a Key Block,
// a Certificate, a vendor's structure.
//
// An item lives in Go memory; it is written into C memory only during the
// call that sends it. Which field holds the value depends on Type:
//
//	Integer, Long Integer, Enumeration, Interval   Number
//	Date Time                                      Number, seconds since 1970-01-01 UTC
//	Date Time Extended                             Number, microseconds since then
//	Boolean                                        Bool
//	Text String, Identifier, Reference, Name Ref.  Text
//	Byte String, Big Integer                       Bytes (Big Integer: two's complement, big endian)
//	Structure                                      Items
//
// Integer, Enumeration and Interval have 32 bits: a Number that does not fit in
// them is an error of kind StatusInvalidArgument when the item is sent.
//
// The functions named after the types (Integer, Structure, Text, Bytes...)
// build items with the right fields.
type Item struct {
	_ struct{}

	Tag    Tag
	Type   ItemType
	Number int64
	Bool   bool
	Text   string
	Bytes  []byte
	Items  []*Item
}

// ItemSource is what can be given where an item is asked for: an item, or a
// structure of KMIP by its fields (CryptographicParameters, KeyBlock...). From
// 2.0.0 on.
type ItemSource interface{ ToItem() (*Item, error) }

// ToItem is the item itself: with it an item is an ItemSource, as the
// structures are. From 2.0.0 on.
func (i *Item) ToItem() (*Item, error) { return i, nil }

// itemOf is the item of source; nil for nil, a structure too. If the structure
// cannot be written, the item has no type and says why: sending it fails with it.
func itemOf(source ItemSource) *Item {
	if source == nil {
		return nil
	}
	if value := reflect.ValueOf(source); value.Kind() == reflect.Pointer && value.IsNil() {
		return nil
	}
	item, err := source.ToItem()
	if err != nil {
		return &Item{Text: unprefixed(err)}
	}
	return item
}

func itemsOf(sources []ItemSource) []*Item {
	items := make([]*Item, len(sources))
	for i, source := range sources {
		items[i] = itemOf(source)
	}
	return items
}

// Structure is a structure with the items given. The items can be in any
// order: the library writes them in the order of the specification.
func Structure(tag Tag, items ...*Item) *Item {
	return &Item{Tag: tag, Type: ItemTypeStructure, Items: items}
}

// Integer is an Integer.
func Integer(tag Tag, value int32) *Item {
	return &Item{Tag: tag, Type: ItemTypeInteger, Number: int64(value)}
}

// LongInteger is a Long Integer.
func LongInteger(tag Tag, value int64) *Item {
	return &Item{Tag: tag, Type: ItemTypeLongInteger, Number: value}
}

// BigInteger is a Big Integer: two's complement, big endian.
func BigInteger(tag Tag, value []byte) *Item {
	return &Item{Tag: tag, Type: ItemTypeBigInteger, Bytes: value}
}

// Enumeration is an Enumeration: Enumeration(TagObjectType,
// ObjectTypeSymmetricKey). An Attribute Reference is an enumeration whose
// value is the tag of the attribute: Enumeration(TagAttributeReference,
// TagState).
func Enumeration[T ~uint32](tag Tag, value T) *Item {
	return &Item{Tag: tag, Type: ItemTypeEnumeration, Number: int64(value)}
}

// Mask is an Integer that is a bit mask: Mask(TagCryptographicUsageMask,
// CryptographicUsageMaskSign|CryptographicUsageMaskVerify).
func Mask[T ~uint32](tag Tag, bits T) *Item {
	return &Item{Tag: tag, Type: ItemTypeInteger, Number: int64(int32(uint32(bits)))}
}

// Boolean is a Boolean.
func Boolean(tag Tag, value bool) *Item {
	return &Item{Tag: tag, Type: ItemTypeBoolean, Bool: value}
}

// Text is a Text String.
func Text(tag Tag, text string) *Item {
	return &Item{Tag: tag, Type: ItemTypeTextString, Text: text}
}

// Bytes is a Byte String.
func Bytes(tag Tag, data []byte) *Item {
	return &Item{Tag: tag, Type: ItemTypeByteString, Bytes: data}
}

// DateTime is a Date Time, which KMIP gives in seconds.
func DateTime(tag Tag, t time.Time) *Item {
	return &Item{Tag: tag, Type: ItemTypeDateTime, Number: t.Unix()}
}

// Interval is an Interval, in seconds.
func Interval(tag Tag, seconds uint32) *Item {
	return &Item{Tag: tag, Type: ItemTypeInterval, Number: int64(seconds)}
}

// DateTimeExtended is a Date Time Extended, which KMIP gives in
// microseconds.
func DateTimeExtended(tag Tag, t time.Time) *Item {
	return &Item{Tag: tag, Type: ItemTypeDateTimeExtended, Number: t.UnixMicro()}
}

// Identifier is an Identifier (KMIP 3.0).
func Identifier(tag Tag, text string) *Item {
	return &Item{Tag: tag, Type: ItemTypeIdentifier, Text: text}
}

// Reference is a Reference (KMIP 3.0).
func Reference(tag Tag, text string) *Item {
	return &Item{Tag: tag, Type: ItemTypeReference, Text: text}
}

// NameReference is a Name Reference (KMIP 3.0).
func NameReference(tag Tag, text string) *Item {
	return &Item{Tag: tag, Type: ItemTypeNameReference, Text: text}
}

// UniqueIdentifierItem is the identifier of an object inside a structure
// built by hand (the Unique Identifier of an Encryption Key Information),
// in the type the version gives it: a Text String in KMIP 2.x, an
// Identifier from 3.0. version is usually Client.Version().
func UniqueIdentifierItem(tag Tag, text string, version Version) (*Item, error) {
	a := newArena()
	defer a.free()
	c := a.cText(text)
	if a.err != nil {
		return nil, a.err
	}
	item := C.kmip_item_unique_identifier(C.uint32_t(tag), c, C.uint32_t(version))
	if item == nil {
		return nil, argumentError("no identifier of tag %v in version %v", tag, version)
	}
	defer C.kmip_item_free(item)
	return getItem(item), nil
}

// Add appends items to a structure and returns it, so that structures can
// be built in one expression.
func (i *Item) Add(items ...*Item) *Item {
	i.Items = append(i.Items, items...)
	return i
}

// Child is the first item with the tag directly inside a structure, or nil.
func (i *Item) Child(tag Tag) *Item {
	if i == nil {
		return nil
	}
	for _, child := range i.Items {
		if child != nil && child.Tag == tag {
			return child
		}
	}
	return nil
}

// Children are the items with the tag directly inside a structure.
func (i *Item) Children(tag Tag) []*Item {
	if i == nil {
		return nil
	}
	var out []*Item
	for _, child := range i.Items {
		if child != nil && child.Tag == tag {
			out = append(out, child)
		}
	}
	return out
}

// Find is the first item with the tag anywhere inside the item (or the item
// itself), looking in depth and in order; nil if there is none.
func (i *Item) Find(tag Tag) *Item {
	if i == nil {
		return nil
	}
	if i.Tag == tag {
		return i
	}
	for _, child := range i.Items {
		if found := child.Find(tag); found != nil {
			return found
		}
	}
	return nil
}

// AsInteger is the value of an Integer.
func (i *Item) AsInteger() (int32, bool) {
	if i == nil || i.Type != ItemTypeInteger {
		return 0, false
	}
	return int32(i.Number), true
}

// AsLongInteger is the value of a Long Integer.
func (i *Item) AsLongInteger() (int64, bool) {
	if i == nil || i.Type != ItemTypeLongInteger {
		return 0, false
	}
	return i.Number, true
}

// AsEnumeration is the value of an Enumeration.
func (i *Item) AsEnumeration() (uint32, bool) {
	if i == nil || i.Type != ItemTypeEnumeration {
		return 0, false
	}
	return uint32(i.Number), true
}

// AsBoolean is the value of a Boolean.
func (i *Item) AsBoolean() (bool, bool) {
	if i == nil || i.Type != ItemTypeBoolean {
		return false, false
	}
	return i.Bool, true
}

// AsDateTime is the value of a Date Time or a Date Time Extended.
func (i *Item) AsDateTime() (time.Time, bool) {
	switch {
	case i == nil:
		return time.Time{}, false
	case i.Type == ItemTypeDateTime:
		return time.Unix(i.Number, 0).UTC(), true
	case i.Type == ItemTypeDateTimeExtended:
		return time.UnixMicro(i.Number).UTC(), true
	}
	return time.Time{}, false
}

// AsInterval is the value of an Interval, in seconds.
func (i *Item) AsInterval() (uint32, bool) {
	if i == nil || i.Type != ItemTypeInterval {
		return 0, false
	}
	return uint32(i.Number), true
}

// AsText is the text of a Text String, Identifier, Reference or Name
// Reference.
func (i *Item) AsText() (string, bool) {
	if i == nil {
		return "", false
	}
	switch i.Type {
	case ItemTypeTextString, ItemTypeIdentifier, ItemTypeReference, ItemTypeNameReference:
		return i.Text, true
	}
	return "", false
}

// AsBytes is the bytes of a Byte String or a Big Integer.
func (i *Item) AsBytes() ([]byte, bool) {
	if i == nil || (i.Type != ItemTypeByteString && i.Type != ItemTypeBigInteger) {
		return nil, false
	}
	return i.Bytes, true
}

// Clone is a deep copy.
func (i *Item) Clone() *Item {
	if i == nil {
		return nil
	}
	out := *i
	if i.Bytes != nil {
		out.Bytes = append([]byte{}, i.Bytes...)
	}
	if i.Items != nil {
		out.Items = make([]*Item, len(i.Items))
		for n, child := range i.Items {
			out.Items[n] = child.Clone()
		}
	}
	return &out
}

// Equal is whether both are the same: the tag, the type and the value of each,
// and of all that is inside, in the same order. A Big Integer is its bytes: 01
// is not 00 01, though TTLV may write both alike. Two nil are equal; one that
// cannot be made (a number out of the range of its type) is equal to none. From
// 1.6.0 on.
func (i *Item) Equal(other *Item) bool {
	a := newArena()
	defer a.free()
	first, second := a.item(i), a.item(other)
	return a.err == nil && bool(C.kmip_item_equal(first, second))
}

// Wipe overwrites with zeros the bytes of the item and of every item inside
// it, and forgets their texts (a Go string cannot be overwritten). Go's
// memory is not erased when it is collected: a key read into an item stays
// until this is called.
func (i *Item) Wipe() {
	if i == nil {
		return
	}
	clear(i.Bytes)
	i.Text = ""
	wipeItems(i.Items)
}

func wipeItems(items []*Item) {
	for _, item := range items {
		item.Wipe()
	}
}

// String is the item as text for a person, as the library describes it:
// names instead of numbers, one item per line (a line break in a text is
// written \n), with no newline after the last. Byte strings, big integers
// and passwords are left out: an item that holds a key can be printed. Left
// out too, from 1.6.0 on, is a text or a number that KMIP does not say what it is: the value
// of a vendor's attribute, and what is under a tag that is not KMIP's. It is cut
// at 1 MiB, and its last line then says how many items are not shown whole.
func (i *Item) String() string {
	if i == nil {
		return "<nil>"
	}
	a := newArena()
	defer a.free()
	// Freed (and erased) with the arena, even if it could not be built
	// whole.
	item := a.item(i)
	if a.err != nil {
		return "<" + a.err.Error() + ">"
	}
	// The library ends its description with a newline; a String does not.
	return strings.TrimSuffix(takeText(C.kmip_item_describe(item, nil)), "\n")
}

// DescribeNaming is String with the items and values of the products in
// naming.Vendors by their names instead of their numbers; nothing else of
// naming is looked at, and nil is String. A product the library does not know is an error of kind
// StatusInvalidArgument.
func (i *Item) DescribeNaming(naming *Naming) (string, error) {
	if i == nil {
		return "", argumentError("no item to describe")
	}
	if naming == nil {
		return i.String(), nil
	}
	a := newArena()
	defer a.free()
	item := a.item(i)
	names := a.naming(naming)
	if a.err != nil {
		return "", a.err
	}
	text := C.kmip_item_describe(item, names)
	if text == nil {
		return "", argumentError("Naming.Vendors: the library knows no product called so")
	}
	return strings.TrimSuffix(takeText(text), "\n"), nil
}

// GoString is String, for %#v: the fields would show the bytes.
func (i Item) GoString() string { return i.String() }

// Format writes String whatever the verb (%q quotes it), for an Item and
// an *Item alike: printing the fields would show the bytes.
func (i Item) Format(f fmt.State, verb rune) {
	text := i.String()
	if verb == 'q' {
		text = strconv.Quote(text)
	}
	_, _ = f.Write([]byte(text))
}

// MarshalJSON is String as a JSON string: encoding/json would write the
// bytes otherwise.
func (i Item) MarshalJSON() ([]byte, error) { return json.Marshal(i.String()) }

// ---------------------------------------------------------------------------
// Crossing to C and back
// ---------------------------------------------------------------------------

// item is the C item of i, freed with the arena; nil for nil.
func (a *arena) item(i *Item) *C.kmip_item {
	if i == nil {
		return nil
	}
	item := a.ownedItem(i)
	if item != nil {
		a.freed = append(a.freed, item)
	}
	return item
}

// items is a C list of items, freed with the arena; nil for nil.
func (a *arena) items(items []*Item) C.kmip_item_list {
	if items == nil {
		return C.kmip_item_list{}
	}
	first, array := cArray[*C.kmip_item](a, len(items))
	for n, item := range items {
		if item == nil {
			a.fail(argumentError("item %d of a list is nil", n))
			continue
		}
		array[n] = a.item(item)
	}
	return C.kmip_item_list{items: first, count: C.size_t(len(items))}
}

// ownedItem is a new C item that the caller frees or gives away (to a
// structure, a list of attributes); nil, with the failure in the arena, if
// it cannot be made.
func (a *arena) ownedItem(i *Item) *C.kmip_item {
	tag := C.uint32_t(i.Tag)
	// Another number is not sent in the place of one that does not fit.
	if n := i.Number; i.Type == ItemTypeInteger && n != int64(int32(n)) ||
		(i.Type == ItemTypeEnumeration || i.Type == ItemTypeInterval) && n != int64(uint32(n)) {
		a.fail(argumentError("the Number of the item %v does not fit in the 32 bits of its type, %v", i.Tag, i.Type))
		return nil
	}
	var item *C.kmip_item
	switch i.Type {
	case ItemTypeStructure:
		item = C.kmip_item_structure(tag)
		if item == nil {
			break
		}
		for n, child := range i.Items {
			if child == nil {
				a.fail(argumentError("item %d of %v is nil", n, i.Tag))
				continue
			}
			c := a.ownedItem(child)
			if c == nil {
				continue
			}
			// kmip_item_add takes the child whatever happens.
			if !C.kmip_item_add(item, c) {
				a.fail(argumentError("%v cannot be added to %v", child.Tag, i.Tag))
			}
		}
	case ItemTypeInteger:
		item = C.kmip_item_integer(tag, C.int32_t(i.Number))
	case ItemTypeLongInteger:
		item = C.kmip_item_long_integer(tag, C.int64_t(i.Number))
	case ItemTypeBigInteger:
		bytes := a.bytes(nonNil(i.Bytes))
		item = C.kmip_item_big_integer(tag, bytes.data, bytes.len)
	case ItemTypeEnumeration:
		item = C.kmip_item_enumeration(tag, C.uint32_t(i.Number))
	case ItemTypeBoolean:
		item = C.kmip_item_boolean(tag, C.bool(i.Bool))
	case ItemTypeTextString, ItemTypeIdentifier, ItemTypeReference, ItemTypeNameReference:
		item = a.textItem(i)
	case ItemTypeByteString:
		bytes := a.bytes(nonNil(i.Bytes))
		item = C.kmip_item_bytes(tag, bytes.data, bytes.len)
	case ItemTypeDateTime:
		item = C.kmip_item_date_time(tag, C.int64_t(i.Number))
	case ItemTypeInterval:
		item = C.kmip_item_interval(tag, C.uint32_t(i.Number))
	case ItemTypeDateTimeExtended:
		item = C.kmip_item_date_time_extended(tag, C.int64_t(i.Number))
	default:
		if i.Type == 0 && i.Tag == 0 && i.Text != "" { // of itemOf
			a.fail(argumentError("%s", i.Text))
			return nil
		}
		a.fail(argumentError("item %v has no type the library knows (%v)", i.Tag, i.Type))
		return nil
	}
	if item == nil {
		a.fail(argumentError("cannot make an item of tag 0x%06X and type %v", uint32(i.Tag), i.Type))
	}
	return item
}

// textItem is ownedItem for the four types that are a text.
func (a *arena) textItem(i *Item) *C.kmip_item {
	tag := C.uint32_t(i.Tag)
	// C text would end at a zero byte, which an item that was read can have.
	if strings.IndexByte(i.Text, 0) >= 0 {
		text := a.bytes([]byte(i.Text))
		return C.kmip_item_text_of(tag, C.uint32_t(i.Type), (*C.char)(unsafe.Pointer(text.data)), text.len)
	}
	text := a.cText(i.Text)
	switch i.Type {
	case ItemTypeIdentifier:
		return C.kmip_item_identifier(tag, text)
	case ItemTypeReference:
		return C.kmip_item_reference(tag, text)
	case ItemTypeNameReference:
		return C.kmip_item_name_reference(tag, text)
	}
	return C.kmip_item_text(tag, text)
}

func nonNil(data []byte) []byte {
	if data == nil {
		return []byte{}
	}
	return data
}

// getItem copies a C item into Go memory; nil for null.
func getItem(item *C.kmip_item) *Item {
	if item == nil {
		return nil
	}
	out := &Item{Tag: Tag(C.kmip_item_tag(item)), Type: ItemType(C.kmip_item_type(item))}
	switch out.Type {
	case ItemTypeStructure:
		count := int(C.kmip_item_count(item))
		out.Items = make([]*Item, 0, count)
		for n := range count {
			out.Items = append(out.Items, getItem(C.kmip_item_at(item, C.size_t(n))))
		}
	case ItemTypeInteger:
		var value C.int32_t
		C.kmip_item_get_integer(item, &value)
		out.Number = int64(value)
	case ItemTypeLongInteger:
		var value C.int64_t
		C.kmip_item_get_long_integer(item, &value)
		out.Number = int64(value)
	case ItemTypeEnumeration:
		var value C.uint32_t
		C.kmip_item_get_enumeration(item, &value)
		out.Number = int64(value)
	case ItemTypeBoolean:
		var value C.bool
		C.kmip_item_get_boolean(item, &value)
		out.Bool = bool(value)
	case ItemTypeDateTime, ItemTypeDateTimeExtended:
		var value C.int64_t
		C.kmip_item_get_date_time(item, &value)
		out.Number = int64(value)
	case ItemTypeInterval:
		var value C.uint32_t
		C.kmip_item_get_interval(item, &value)
		out.Number = int64(value)
	case ItemTypeTextString, ItemTypeIdentifier, ItemTypeReference, ItemTypeNameReference:
		text := C.kmip_item_get_text(item)
		if text.data != nil {
			out.Text = string(unsafe.Slice((*byte)(unsafe.Pointer(text.data)), int(text.len)))
		}
	case ItemTypeByteString, ItemTypeBigInteger:
		out.Bytes = nonNil(getBytes(C.kmip_item_get_bytes(item)))
	}
	return out
}

func getItems(list C.kmip_item_list) []*Item {
	if list.items == nil {
		return nil
	}
	out := make([]*Item, 0, int(list.count))
	for _, item := range unsafe.Slice(list.items, int(list.count)) {
		out = append(out, getItem(item))
	}
	return out
}

// ---------------------------------------------------------------------------
// Encodings
// ---------------------------------------------------------------------------

// Encoding is one of the three encodings of KMIP.
type Encoding uint32

// The encodings.
const (
	// EncodingTTLV is TTLV, the binary encoding of the specification.
	EncodingTTLV Encoding = C.KMIP_ENCODING_TTLV
	// EncodingJSON is JSON, as the KMIP profiles define it.
	EncodingJSON Encoding = C.KMIP_ENCODING_JSON
	// EncodingXML is XML, as the KMIP profiles define it.
	EncodingXML Encoding = C.KMIP_ENCODING_XML
)

// String is "TTLV", "JSON" or "XML".
func (e Encoding) String() string {
	switch e {
	case EncodingTTLV:
		return "TTLV"
	case EncodingJSON:
		return "JSON"
	case EncodingXML:
		return "XML"
	}
	return "encoding " + hexadecimal(uint32(e))
}

// Naming says how names are written and read in JSON and XML, besides the
// names of the specification.
type Naming struct {
	_ struct{}

	// Vendors are the products (VendorProduct) whose names are understood
	// when reading.
	Vendors []string
	// VendorNames writes their items by name instead of in hexadecimal.
	VendorNames bool
	// HexadecimalEnumerations writes the enumeration values of KMIP in
	// hexadecimal instead of by name.
	HexadecimalEnumerations bool
	// HexadecimalTags writes the tags of KMIP in hexadecimal instead of by
	// name.
	HexadecimalTags bool
	// MaskNumbers writes masks as their numbers instead of the names of
	// their bits.
	MaskNumbers bool
	// HexadecimalNumbers, in JSON only, writes Integer, Long Integer,
	// Interval, Date-Time Extended and Boolean values as hexadecimal
	// strings instead of JSON numbers and booleans.
	HexadecimalNumbers bool
	// HexadecimalDateTimes, in JSON only, writes Date-Time values in
	// hexadecimal instead of ISO 8601 text.
	HexadecimalDateTimes bool
	// StructureTypes writes structures with their type.
	StructureTypes bool
	// XMLNamespace, in XML only, puts the root element in KMIP's namespace.
	XMLNamespace bool
	// StrictReading reads only the forms the KMIP Profiles define, instead
	// of also a name that differs from KMIP's only in underscores or in upper
	// and lower case and a hexadecimal number with fewer digits than its width.
	StrictReading bool
}

func (a *arena) naming(naming *Naming) *C.kmip_naming {
	if naming == nil {
		return nil
	}
	c := (*C.kmip_naming)(a.alloc(C.sizeof_kmip_naming))
	c.size = C.sizeof_kmip_naming
	c.vendors = a.texts(naming.Vendors)
	c.vendor_names = C.bool(naming.VendorNames)
	c.hexadecimal_enumerations = C.bool(naming.HexadecimalEnumerations)
	c.hexadecimal_tags = C.bool(naming.HexadecimalTags)
	c.mask_numbers = C.bool(naming.MaskNumbers)
	c.hexadecimal_numbers = C.bool(naming.HexadecimalNumbers)
	c.hexadecimal_date_times = C.bool(naming.HexadecimalDateTimes)
	c.structure_types = C.bool(naming.StructureTypes)
	c.xml_namespace = C.bool(naming.XMLNamespace)
	c.strict_reading = C.bool(naming.StrictReading)
	return c
}

// Encode writes an item in one of the three encodings: the bytes of TTLV,
// or the UTF-8 text of JSON or XML.
func Encode(item *Item, encoding Encoding) ([]byte, error) {
	return EncodeNaming(item, encoding, nil)
}

// EncodeNaming is Encode with the names said by naming (nil: those of the
// specification only), which TTLV does not use.
func EncodeNaming(item *Item, encoding Encoding, naming *Naming) ([]byte, error) {
	if item == nil {
		return nil, argumentError("no item to encode")
	}
	a := newArena()
	defer a.free()
	c := a.item(item)
	names := a.naming(naming)
	if a.err != nil {
		return nil, a.err
	}
	out := newBuffer()
	var failure *C.kmip_error
	status := C.kmip_item_encode(c, C.uint32_t(encoding), names, &out, &failure)
	if status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return takeBuffer(&out), nil
}

// Decode reads an item from one of the three encodings.
func Decode(encoding Encoding, data []byte) (*Item, error) {
	return DecodeNaming(encoding, data, nil)
}

// DecodeNaming is Decode with the names said by naming (nil: those of the
// specification only).
func DecodeNaming(encoding Encoding, data []byte, naming *Naming) (*Item, error) {
	// The names are for text: none for TTLV, which is then of any size.
	if naming == nil || encoding == EncodingTTLV {
		return readItem(encoding, data, nil)
	}
	return readItem(encoding, data, func(a *arena, how *C.kmip_reading) { how.names = a.naming(naming) })
}

// readItem reads an item as fill says; without it, TTLV of any size.
func readItem(encoding Encoding, data []byte, fill func(*arena, *C.kmip_reading)) (*Item, error) {
	a := newArena()
	defer a.free()
	bytes := a.bytes(nonNil(data))
	var how *C.kmip_reading
	if fill != nil {
		how = (*C.kmip_reading)(a.alloc(C.sizeof_kmip_reading))
		*how = C.kmip_reading{size: C.sizeof_kmip_reading}
		fill(a, how)
	}
	if a.err != nil {
		return nil, a.err
	}
	var out *C.kmip_item
	var failure *C.kmip_error
	status := C.kmip_item_decode(C.uint32_t(encoding), bytes.data, bytes.len, how, &out, &failure)
	if status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	defer C.kmip_item_free(out)
	return getItem(out), nil
}

// DecodeWith is DecodeNaming within limits, for data the program does not
// trust: maxMessageSize is the most bytes read, in the three encodings, and
// maxDepth the deepest nesting (at most 128). 0 is the default of each, 16
// MiB and 64 levels: Decode reads TTLV of any size. What is beyond a limit
// is an error of kind StatusInvalidArgument, as anything else that cannot be
// read. DecodeWithin takes the most items too.
func DecodeWith(encoding Encoding, data []byte, naming *Naming, maxMessageSize, maxDepth int) (*Item, error) {
	return DecodeWithin(encoding, data, naming, DecodeLimits{MaxMessageSize: maxMessageSize, MaxDepth: maxDepth})
}

// DecodeLimits is what DecodeWithin reads: 0 is the default of each, and a
// negative one is refused. From 1.6.0 on.
type DecodeLimits struct {
	_ struct{}

	// MaxMessageSize is the most bytes read, in the three encodings. 0: 16 MiB.
	MaxMessageSize int
	// MaxDepth is the deepest nesting. 0: 64 levels. At most 128: more is
	// taken as 128.
	MaxDepth int
	// MaxMessageItems is the most items, counting each structure and each
	// field. 0: 262,144, or one for each 64 bytes of MaxMessageSize if that is
	// more.
	MaxMessageItems int
}

// DecodeWithin is DecodeNaming within limits, for data the program does not
// trust. What is beyond one is an error of kind StatusInvalidArgument, as
// anything else that cannot be read. From 1.6.0 on.
func DecodeWithin(encoding Encoding, data []byte, naming *Naming, limits DecodeLimits) (*Item, error) {
	return readItem(encoding, data, func(a *arena, how *C.kmip_reading) {
		how.names = a.naming(naming)
		how.max_message_size = a.count("maxMessageSize", limits.MaxMessageSize)
		how.max_depth = a.count("maxDepth", limits.MaxDepth)
		how.max_message_items = a.count("maxMessageItems", limits.MaxMessageItems)
	})
}

// ObjectKeyBytes is the key (or secret) of an object as bytes: what is
// inside the Key Material of a Symmetric Key, a Secret Data, a key in
// PKCS #8... as long as it is not wrapped. object is the item of a response
// (Object of Get), version the one of the client that got it.
//
// An object with no key in bytes is a StatusInvalidArgument error, whose
// message says why and whose hint what to read instead: a wrapped key, a
// key in a transparent format (a structure of fields), a credential; a
// Certificate, a Certificate Request or an Opaque Object, whose bytes are
// their Certificate Value, Certificate Request Value or Opaque Data Value
// (object.Child(TagCertificateValue)).
func ObjectKeyBytes(object *Item, version Version) (Secret, error) {
	return written(object, func(item *C.kmip_item, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		return C.kmip_object_key_bytes(item, C.uint32_t(version), out, failure)
	})
}

// written is what a function of C writes of an object.
func written(object *Item, write func(item *C.kmip_item, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status) (Secret, error) {
	if object == nil {
		return nil, argumentError("no object")
	}
	a := newArena()
	defer a.free()
	c := a.item(object)
	if a.err != nil {
		return nil, a.err
	}
	out := newBuffer()
	var failure *C.kmip_error
	status := write(c, &out, &failure)
	if status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return Secret(takeBuffer(&out)), nil
}

// ObjectDER is the DER of a managed object (Object of Get): that of an X.509
// certificate, of a PKCS#10 request, of a public key (SubjectPublicKeyInfo) or
// of a private one (PKCS#8, not encrypted), which is read in PKCS#8, PKCS#1,
// ECPrivateKey or Transparent EC Private Key.
//
// Another object, one that is wrapped, or a format that is not read here is a
// StatusConfiguration error: a Get with the KeyFormatType PKCS#8 or X.509 may
// give it.
func ObjectDER(object *Item) (Secret, error) {
	return written(object, func(item *C.kmip_item, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		return C.kmip_item_to_der(item, out, failure)
	})
}

// ObjectPEM is ObjectDER in PEM: the text of a .pem file.
func ObjectPEM(object *Item) (Secret, error) {
	return written(object, func(item *C.kmip_item, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		return C.kmip_item_to_pem(item, out, failure)
	})
}
