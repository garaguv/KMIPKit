package kmipkit

/*
#include "kmipkit.h"
*/
import "C"

import "time"

// Attributes is a list of attributes: each one an item whose tag says
// which attribute it is. A list is built with the Add methods, which return
// the list so that the calls can be chained:
//
//	attributes := kmipkit.NewAttributes().
//		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
//		AddInteger(kmipkit.TagCryptographicLength, 256).
//		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask,
//			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
//
// The library checks each attribute against the specification (its type,
// and whether the version of KMIP in use has it) when the request that
// carries the list is sent, except those given with AddRaw.
type Attributes struct {
	entries []attribute
}

type attribute struct {
	item *Item
	// raw: sent as it is, unchecked.
	raw bool
	// name: given with AddName, which the library writes as the version of
	// the connection writes a Name.
	name     bool
	nameType NameType
	// err: why a structure could not be made an item, said when the list is used.
	err error
}

// NewAttributes is an empty list.
func NewAttributes() *Attributes { return &Attributes{} }

// Add adds attributes that are any item: a value built with the functions
// named after the types (Enumeration, Mask, DateTime...) or a structure
// (Cryptographic Parameters, Link, a vendor's Attribute...).
func (a *Attributes) Add(items ...*Item) *Attributes {
	for _, item := range items {
		a.entries = append(a.entries, attribute{item: item})
	}
	return a
}

// AddRaw adds an attribute that is sent as it is: the library does not
// check it against the specification, as it does every other (its type,
// whether the version of KMIP in use has it, whether a value of an
// enumeration exists in that version). For what a server accepts and KMIP
// does not say, and for testing servers; the standard way is Add.
func (a *Attributes) AddRaw(item *Item) *Attributes {
	a.entries = append(a.entries, attribute{item: item, raw: true})
	return a
}

// addStructure adds the item of a structure. What is wrong with its fields is
// the error of the request that takes the list.
func (a *Attributes) addStructure(tag Tag, value interface{ ToItem() (*Item, error) }) *Attributes {
	item, err := value.ToItem()
	if item != nil {
		// A Random Number Generator has the fields of RNG Parameters.
		item.Tag = tag
	}
	a.entries = append(a.entries, attribute{item: item, err: err})
	return a
}

// AddInteger adds an attribute whose value is an Integer (Cryptographic
// Length...).
func (a *Attributes) AddInteger(tag Tag, value int32) *Attributes { return a.Add(Integer(tag, value)) }

// AddMask adds an attribute whose value is a bit mask (Cryptographic Usage
// Mask...).
func (a *Attributes) AddMask(tag Tag, bits uint32) *Attributes { return a.Add(Mask(tag, bits)) }

// AddUsage adds the Cryptographic Usage Mask: what a key may be used for, as
// WithUsage adds it. From 1.3.0 on.
func (a *Attributes) AddUsage(mask CryptographicUsageMask) *Attributes {
	return a.Add(Mask(TagCryptographicUsageMask, mask))
}

// AddLongInteger adds an attribute whose value is a Long Integer.
func (a *Attributes) AddLongInteger(tag Tag, value int64) *Attributes {
	return a.Add(LongInteger(tag, value))
}

// AddEnumeration adds an attribute whose value is an Enumeration
// (Cryptographic Algorithm, Object Type, State...). The generic
// Enumeration builds the item from a typed constant:
// Add(Enumeration(TagState, StateActive)).
func (a *Attributes) AddEnumeration(tag Tag, value uint32) *Attributes {
	return a.Add(Enumeration(tag, value))
}

// AddBoolean adds an attribute whose value is a Boolean (Sensitive,
// Extractable...).
func (a *Attributes) AddBoolean(tag Tag, value bool) *Attributes { return a.Add(Boolean(tag, value)) }

// AddText adds an attribute whose value is a Text String (Object Group,
// Contact Information...).
func (a *Attributes) AddText(tag Tag, text string) *Attributes { return a.Add(Text(tag, text)) }

// AddBytes adds an attribute whose value is a Byte String.
func (a *Attributes) AddBytes(tag Tag, data []byte) *Attributes { return a.Add(Bytes(tag, data)) }

// AddDateTime adds an attribute whose value is a Date Time (Activation
// Date, Process Start Date...).
func (a *Attributes) AddDateTime(tag Tag, t time.Time) *Attributes { return a.Add(DateTime(tag, t)) }

// AddInterval adds an attribute whose value is an Interval, in seconds.
func (a *Attributes) AddInterval(tag Tag, seconds uint32) *Attributes {
	return a.Add(Interval(tag, seconds))
}

// AddName adds the attribute Name: the text and its type. A nameType of 0
// is NameTypeUninterpretedTextString, as WithName and Rust's `.name(text)`
// write it: AddName(name, 0) and AddName(name,
// NameTypeUninterpretedTextString) add the same attribute. The library
// writes it as the version of the connection writes a Name: a structure
// in KMIP 2.x, a text in 3.0.
func (a *Attributes) AddName(name string, nameType NameType) *Attributes {
	if nameType == 0 {
		nameType = NameTypeUninterpretedTextString
	}
	a.entries = append(a.entries, attribute{item: Text(TagName, name), name: true, nameType: nameType})
	return a
}

// Len is how many attributes the list has.
func (a *Attributes) Len() int {
	if a == nil {
		return 0
	}
	return len(a.entries)
}

// At is the attribute at index, or nil.
func (a *Attributes) At(index int) *Item {
	if a == nil || index < 0 || index >= len(a.entries) {
		return nil
	}
	return a.entries[index].item
}

// Get is the first attribute with the tag, or nil.
func (a *Attributes) Get(tag Tag) *Item {
	if a == nil {
		return nil
	}
	for _, entry := range a.entries {
		if entry.item != nil && entry.item.Tag == tag {
			return entry.item
		}
	}
	return nil
}

// All are the attributes with the tag (every one if tag is 0).
func (a *Attributes) All(tag Tag) []*Item {
	if a == nil {
		return nil
	}
	var out []*Item
	for _, entry := range a.entries {
		if entry.item != nil && (tag == 0 || entry.item.Tag == tag) {
			out = append(out, entry.item)
		}
	}
	return out
}

// Name is the text of the first attribute Name, as a structure (KMIP 2.x)
// or a text (3.0); false if the list has none.
func (a *Attributes) Name() (string, bool) {
	name := a.Get(TagName)
	if name == nil {
		return "", false
	}
	if text, ok := name.AsText(); ok {
		return text, true
	}
	return name.Child(TagNameValue).AsText()
}

// Wipe overwrites with zeros what the attributes hold.
func (a *Attributes) Wipe() {
	if a == nil {
		return
	}
	for _, entry := range a.entries {
		entry.item.Wipe()
	}
}

// String describes the attributes, one per line, as Item.String does.
func (a *Attributes) String() string {
	if a == nil {
		return "<nil>"
	}
	text := ""
	for n, entry := range a.entries {
		if n > 0 {
			text += "\n"
		}
		text += entry.item.String()
	}
	return text
}

// settled keeps one Cryptographic Usage Mask, one Activation Date and one of what
// says how it protects, which an object has only one of: if the last attribute is one of them, it takes the
// place of the one that was there.
func (l *Attributes) settled() *Attributes {
	if l == nil || len(l.entries) == 0 {
		return l
	}
	last := len(l.entries) - 1
	item := l.entries[last].item
	if item == nil {
		return l
	}
	switch item.Tag {
	case TagCryptographicUsageMask, TagActivationDate, TagProtectionPeriod, TagProtectionLevel, TagQuantumSafe:
	default:
		return l
	}
	for n := range last {
		if there := l.entries[n].item; there != nil && there.Tag == item.Tag {
			l.entries[n] = l.entries[last]
			l.entries = l.entries[:last]
			break
		}
	}
	return l
}

// attributes is the C list, freed with the arena; nil for nil.
func (a *arena) attributes(list *Attributes) *C.kmip_attributes {
	if list == nil {
		return nil
	}
	c := C.kmip_attributes_new()
	a.lists = append(a.lists, c)
	for n, entry := range list.entries {
		if entry.err != nil {
			a.fail(entry.err)
			continue
		}
		if entry.item == nil {
			a.fail(argumentError("attribute %d is nil", n))
			continue
		}
		if entry.name {
			if !C.kmip_attributes_add_name(c, a.cText(entry.item.Text), C.uint32_t(entry.nameType)) {
				a.fail(argumentError("the name %q cannot be added", entry.item.Text))
			}
			continue
		}
		item := a.ownedItem(entry.item)
		if item == nil {
			continue
		}
		// The list takes the item whatever happens.
		var added C.bool
		if entry.raw {
			added = C.kmip_attributes_add_raw(c, item)
		} else {
			added = C.kmip_attributes_add_item(c, item)
		}
		if !added {
			a.fail(argumentError("attribute %v cannot be added", entry.item.Tag))
		}
	}
	return c
}

// getAttributes copies a C list into Go memory; nil for null.
func getAttributes(list *C.kmip_attributes) *Attributes {
	if list == nil {
		return nil
	}
	count := int(C.kmip_attributes_count(list))
	out := &Attributes{entries: make([]attribute, 0, count)}
	for n := range count {
		out.entries = append(out.entries, attribute{item: getItem(C.kmip_attributes_at(list, C.size_t(n)))})
	}
	return out
}
