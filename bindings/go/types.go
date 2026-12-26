package kmipkit

// How the structures of types_gen.go, and those structures.go had before
// them, become items and are read from one: the library does it
// (kmip_type_to_item and kmip_type_from_item), as for the other languages.

/*
#include "shim.h"
*/
import "C"

import "unsafe"

func typesMissing() *Error {
	return &Error{
		Kind:           StatusConfiguration,
		Message:        libraryPrefix + "the C library cannot write or read this structure: it is older than kmipkit_c 1.4.0",
		NothingWasSent: true,
	}
}

// typeToC is the item of a structure of C, for the caller to free or give
// away.
func typeToC(a *arena, kind C.uint32_t, value unsafe.Pointer) (*C.kmip_item, error) {
	if a.err != nil {
		return nil, a.err
	}
	if C.kmipkit_go_types_present() == 0 {
		return nil, typesMissing()
	}
	var item *C.kmip_item
	var failure *C.kmip_error
	if status := C.kmipkit_go_type_to_item(kind, value, &item, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return item, nil
}

func typeToItem(a *arena, kind C.uint32_t, value unsafe.Pointer) (*Item, error) {
	item, err := typeToC(a, kind, value)
	if err != nil {
		return nil, err
	}
	return ownedByC(item), nil
}

// structureOfC is a structure that is read from its form in C.
type structureOfC[T, C any] interface {
	*T
	fromC(c *C)
}

// typeFromItem reads an item into c, with its size set, and that into value.
func typeFromItem[T, CT any, P structureOfC[T, CT]](kind C.uint32_t, item *Item, c *CT, value P) error {
	if item == nil {
		return argumentError("no item to read")
	}
	if C.kmipkit_go_types_present() == 0 {
		return typesMissing()
	}
	a := newArena()
	defer a.free()
	given := a.item(item)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmipkit_go_type_from_item(kind, given, unsafe.Pointer(c), &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	defer C.kmipkit_go_type_free(kind, unsafe.Pointer(c))
	value.fromC(c)
	return nil
}

// getStructure is a structure inside another; nil if absent.
func getStructure[T, CT any, P structureOfC[T, CT]](c *CT) *T {
	if c == nil {
		return nil
	}
	out := new(T)
	P(out).fromC(c)
	return out
}

func getStructures[T, CT any, P structureOfC[T, CT]](first **CT, count C.size_t) []T {
	if first == nil {
		return nil
	}
	out := make([]T, int(count))
	for i, c := range unsafe.Slice(first, int(count)) {
		P(&out[i]).fromC(c)
	}
	return out
}

// int32OrNil is a number that is absent if 0, unless isZero says it is there.
func (a *arena) int32OrNil(value int32, isZero bool) *C.int32_t {
	if value == 0 && !isZero {
		return nil
	}
	return a.optionalInt32(&value)
}

func int32OrZero(value *C.int32_t) (number int32, isZero bool) {
	if value == nil {
		return 0, false
	}
	return int32(*value), *value == 0
}
