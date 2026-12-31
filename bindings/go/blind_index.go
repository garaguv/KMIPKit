package kmipkit

// The blind index: finding a row by the exact value of an encrypted column.
// docs/blind-index.md says what it reveals and when not to use it.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"runtime"
	"sync"
)

// BlindIndex is the fingerprints of one column (kmip_blind_index in C): an
// HMAC-SHA-256 of each value, always the same for the same value, which a
// second column holds and the queries compare.
//
// Equal values are seen as equal by whoever reads the table, and how often
// each appears: a column of few possible values must not have one. Used by
// many goroutines at once. The KMS is asked only to make it, and less than each
// function says if the envelope reuses its data keys or keeps them in its cache.
// From 1.3.0 on.
type BlindIndex struct {
	// self is the index that was opened: a copy of the struct is the same one.
	self    *BlindIndex
	mu      sync.RWMutex
	handle  *C.kmip_blind_index
	cleanup runtime.Cleanup
}

// NewBlindIndexKey is a new random key for the fingerprints of the column
// that context names, as "customers.iban", sealed by envelope with one Encrypt
// of client: it opens for that column alone. The program keeps it, and every
// program that uses the column needs the same: if it is lost, every
// fingerprint must be computed again. Envelope.Rewrap moves it to another KMS
// key, and the fingerprints do not change. An empty context is an error of
// kind StatusConfiguration. From 1.6.0 on.
func NewBlindIndexKey(envelope *Envelope, client *Client, context []byte) ([]byte, error) {
	return sealedIndexKey(envelope, client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		x, xl := a.cBytes(context)
		return C.kmip_blind_index_new_key(handle, c, x, xl, out, failure)
	})
}

// NewBlindIndexKeyForAnyColumn is a new random key that opens for any column,
// as those of 1.5: for one that several columns share, or that a program older
// than 1.6.0 reads. For any other, NewBlindIndexKey. From 2.0.0 on.
func NewBlindIndexKeyForAnyColumn(envelope *Envelope, client *Client) ([]byte, error) {
	return sealedIndexKey(envelope, client, func(handle *C.kmip_envelope, c *C.kmip_client, _ *arena, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		return C.kmip_blind_index_new_key_for_any_column(handle, c, out, failure)
	})
}

// BindBlindIndexKey is sealedKey, of no column or already of the one context
// names, sealed again for that column alone, with one Decrypt and one Encrypt
// of client. The fingerprints do not change. One key that several columns share
// gives one for each. From 1.6.0 on.
func BindBlindIndexKey(envelope *Envelope, client *Client, sealedKey, context []byte) ([]byte, error) {
	return sealedIndexKey(envelope, client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		k, kl := a.cBytes(sealedKey)
		x, xl := a.cBytes(context)
		return C.kmip_blind_index_bind_key(handle, c, k, kl, x, xl, out, failure)
	})
}

// sealedIndexKey is what call puts in the buffer.
func sealedIndexKey(envelope *Envelope, client *Client,
	call func(*C.kmip_envelope, *C.kmip_client, *arena, *C.kmip_buffer, **C.kmip_error) C.kmip_status) ([]byte, error) {
	if envelope == nil {
		return nil, argumentError("no envelope")
	}
	var sealed []byte
	err := envelope.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		out := newBuffer()
		status := call(handle, c, a, &out, failure)
		if status == C.KMIP_STATUS_OK {
			sealed = takeBuffer(&out)
		}
		return status
	})
	return sealed, err
}

// OpenBlindIndex is the index of one column, with one Decrypt of client:
// sealedKey is what NewBlindIndexKey or NewBlindIndexKeyForAnyColumn gave, and context
// names the column, as "customers.iban": equal values of columns with different
// contexts have different fingerprints, and the key of another column does not
// open. The envelope and the client are not needed after this. What is not such
// a key fails with StatusIntegrity. A key of no column opens for any, and a line
// of the logs says so: OpenBoundBlindIndex takes none. Close frees it.
func OpenBlindIndex(envelope *Envelope, client *Client, sealedKey, context []byte) (*BlindIndex, error) {
	return openBlindIndex(envelope, client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, out **C.kmip_blind_index, failure **C.kmip_error) C.kmip_status {
		k, kl := a.cBytes(sealedKey)
		x, xl := a.cBytes(context)
		return C.kmip_blind_index_open(handle, c, k, kl, x, xl, out, failure)
	})
}

// OpenBoundBlindIndex is the index with a key that is of the column context
// names, and no other: one of no column, as every key before 1.6.0, fails with
// StatusIntegrity until BindBlindIndexKey binds it. From 1.6.0 on.
func OpenBoundBlindIndex(envelope *Envelope, client *Client, sealedKey, context []byte) (*BlindIndex, error) {
	return openBlindIndex(envelope, client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, out **C.kmip_blind_index, failure **C.kmip_error) C.kmip_status {
		k, kl := a.cBytes(sealedKey)
		x, xl := a.cBytes(context)
		return C.kmip_blind_index_open_bound(handle, c, k, kl, x, xl, out, failure)
	})
}

// openBlindIndex is the index that call gives.
func openBlindIndex(envelope *Envelope, client *Client,
	call func(*C.kmip_envelope, *C.kmip_client, *arena, **C.kmip_blind_index, **C.kmip_error) C.kmip_status) (*BlindIndex, error) {
	if envelope == nil {
		return nil, argumentError("no envelope")
	}
	var opened *C.kmip_blind_index
	err := envelope.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		return call(handle, c, a, &opened, failure)
	})
	if err != nil {
		return nil, err
	}
	i := &BlindIndex{handle: opened}
	i.self = i
	i.cleanup = runtime.AddCleanup(i, func(handle *C.kmip_blind_index) { C.kmip_blind_index_free(handle) }, opened)
	return i, nil
}

// Fingerprint is the fingerprint of value (a text in UTF-8): 64 hexadecimal
// digits in lower case. A nil value is an empty one, not NULL. Upper case,
// accents and spaces count: write a value in one way before this, when it is
// stored and when it is looked for.
func (i *BlindIndex) Fingerprint(value []byte) (string, error) {
	i = original(i.self, i)
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.handle == nil {
		return "", errClosed("blind index")
	}
	a := newArena()
	defer a.free()
	v, vl := a.cBytes(value)
	var text *C.char
	var failure *C.kmip_error
	if status := C.kmip_blind_index_fingerprint(i.handle, v, vl, &text, &failure); status != C.KMIP_STATUS_OK {
		return "", newError(status, failure)
	}
	defer C.kmip_string_free(text)
	return C.GoString(text), nil
}

// Close frees the index, erasing its key, after the calls running. Closing
// again does nothing.
func (i *BlindIndex) Close() error {
	i = original(i.self, i)
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.handle != nil {
		i.cleanup.Stop()
		C.kmip_blind_index_free(i.handle)
		i.handle = nil
	}
	return nil
}
