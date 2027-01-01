//go:build cgo

package kmipkit

import (
	"math"
	"time"
)

// VendorAttributeName is the name of a vendor attribute: its Vendor
// Identification and its Attribute Name. The names of a product are variables
// of its package (cosmian.AttributeRequestedValidityDays). It is also the
// AttributeReference to that attribute.
type VendorAttributeName struct {
	_ struct{}

	VendorIdentification string
	AttributeName        string
}

func (name VendorAttributeName) item(tag Tag, more ...*Item) *Item {
	return Structure(tag, append([]*Item{
		Text(TagVendorIdentification, name.VendorIdentification),
		Text(TagAttributeName, name.AttributeName),
	}, more...)...)
}

func (name VendorAttributeName) attributeReferenceItem() *Item {
	return name.item(TagAttributeReference)
}

// VendorAttributeItem is a vendor attribute, by its name and its value: the item
// that Add Attribute, Set Attribute and Modify Attribute take, and
// WithPrivateKeyAttribute.
//
//	kmipkit.VendorAttributeItem(kmipkit.VendorAttributeName{
//		VendorIdentification: "example", AttributeName: "tier"}, "gold")
//
// The value is a string, an int or an int32 (an Integer: 32 bits), an int64 (a
// Long Integer), a bool, a time.Time (a Date Time, to the second), a []byte, or,
// for any other type, an *Item with the tag TagAttributeValue. Any other value is
// an error of kind StatusInvalidArgument.
//
// Rust: `VendorAttribute::new(name, value)`.
func VendorAttributeItem(name VendorAttributeName, value any) (*Item, error) {
	const tag = TagAttributeValue
	var item *Item
	switch value := value.(type) {
	case string:
		item = Text(tag, value)
	case int:
		if value < math.MinInt32 || value > math.MaxInt32 {
			return nil, argumentError("%d does not fit an Integer: give an int64, a Long Integer", value)
		}
		item = Integer(tag, int32(value))
	case int32:
		item = Integer(tag, value)
	case int64:
		item = LongInteger(tag, value)
	case bool:
		item = Boolean(tag, value)
	case time.Time:
		item = DateTime(tag, value)
	case []byte:
		item = Bytes(tag, value)
	case *Item:
		if value == nil || value.Tag != tag {
			return nil, argumentError("an item that is the value of a vendor attribute has the tag TagAttributeValue")
		}
		item = value
	default:
		return nil, argumentError("the value of a vendor attribute is a string, an int, an int32, an int64, "+
			"a bool, a time.Time, a []byte or an *Item, not %T", value)
	}
	return name.item(TagAttribute, item), nil
}

// AddVendorAttribute adds a vendor attribute, by its name and its value: what
// VendorAttributeItem takes. What is wrong with the value is the error of the
// request that takes the list.
//
//	kmipkit.NewAttributes().AddVendorAttribute(cosmian.AttributeRequestedValidityDays, 365)
func (a *Attributes) AddVendorAttribute(name VendorAttributeName, value any) *Attributes {
	item, err := VendorAttributeItem(name, value)
	a.entries = append(a.entries, attribute{item: item, err: err})
	return a
}

// VendorAttribute is the value of the first vendor attribute with this name that has
// one, or nil if none has: an item, read with AsText, AsInteger... which a nil one
// answers with false. Both parts of the name are compared exactly.
//
// Rust: `VendorAttribute::find`.
func (a *Attributes) VendorAttribute(name VendorAttributeName) *Item {
	for _, item := range a.All(TagAttribute) {
		vendor, named := item.Child(TagVendorIdentification).AsText()
		attribute, has := item.Child(TagAttributeName).AsText()
		value := item.Child(TagAttributeValue)
		if named && has && value != nil && (VendorAttributeName{VendorIdentification: vendor, AttributeName: attribute}) == name {
			return value
		}
	}
	return nil
}

// WithVendorAttribute adds a vendor attribute, by its name and its value: what
// VendorAttributeItem takes; for a key pair, in the common attributes. What is wrong
// with the value is the error of the request.
//
// Rust: `.vendor_attribute(name, value)`.
func WithVendorAttribute(name VendorAttributeName, value any) AttributeOption {
	return AttributeOption{func(list *Attributes) { list.AddVendorAttribute(name, value) }}
}
