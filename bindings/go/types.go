package kmipkit

// How the structures of types_gen.go, and those structures.go had before
// them, become items and are read from one: the library does it
// (kmip_type_to_item and kmip_type_from_item), as for the other languages.

/*
#include "shim.h"
*/
import "C"

import "unsafe"

// typeToC is the item of a structure of C, for the caller to free or give
// away.
func typeToC(a *arena, kind C.uint32_t, value unsafe.Pointer) (*C.kmip_item, error) {
	if a.err != nil {
		return nil, a.err
	}
	var item *C.kmip_item
	var failure *C.kmip_error
	if status := C.kmip_type_to_item(kind, value, &item, &failure); status != C.KMIP_STATUS_OK {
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

// payloadToItem is the payload of a request or of a response, which toC
// writes, as an item in a version: convert is the function of C that makes it.
func payloadToItem(version Version, toC func(a *arena) unsafe.Pointer,
	convert func(c unsafe.Pointer, version C.uint32_t, item **C.kmip_item, failure **C.kmip_error) C.kmip_status) (*Item, error) {
	a := newArena()
	defer a.free()
	c := toC(a)
	if a.err != nil {
		return nil, a.err
	}
	var item *C.kmip_item
	var failure *C.kmip_error
	if status := convert(c, C.uint32_t(version), &item, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return ownedByC(item), nil
}

func requestToItem(operation Operation, version Version, toC func(a *arena) unsafe.Pointer) (*Item, error) {
	return payloadToItem(version, toC,
		func(c unsafe.Pointer, version C.uint32_t, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
			return C.kmip_request_to_item(C.uint32_t(operation), c, version, item, failure)
		})
}

func responseToItem(operation Operation, version Version, toC func(a *arena) unsafe.Pointer) (*Item, error) {
	return payloadToItem(version, toC,
		func(c unsafe.Pointer, version C.uint32_t, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
			return C.kmip_response_to_item(C.uint32_t(operation), c, version, item, failure)
		})
}

// requestFromItem reads the payload of a request into c, its structure with its
// size set, and that with fromC.
func requestFromItem(operation Operation, payload *Item, version Version, size C.size_t,
	fromC func(p unsafe.Pointer)) error {
	if payload == nil {
		return argumentError("no item to read")
	}
	a := newArena()
	defer a.free()
	given, c := a.item(payload), a.alloc(size)
	if a.err != nil {
		return a.err
	}
	*(*C.size_t)(c) = size
	var owner *C.kmip_owner
	var failure *C.kmip_error
	status := C.kmip_request_from_item(C.uint32_t(operation), given, C.uint32_t(version), c, &owner, &failure)
	if status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	defer C.kmip_owner_free(owner)
	fromC(c)
	return nil
}

func responseFromItem(response Response, payload *Item, version Version) error {
	if payload == nil {
		return argumentError("no item to read")
	}
	a := newArena()
	defer a.free()
	given, c := a.item(payload), response.newC(a)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	status := C.kmip_response_from_item(C.uint32_t(response.responseOf()), given, C.uint32_t(version), c, &failure)
	if status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	defer C.kmip_response_free(c)
	response.fromC(c)
	return nil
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
	a := newArena()
	defer a.free()
	given := a.item(item)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_type_from_item(kind, given, unsafe.Pointer(c), &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	defer C.kmip_type_free(kind, unsafe.Pointer(c))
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
