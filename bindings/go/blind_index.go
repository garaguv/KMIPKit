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
// many goroutines at once. The KMS is asked only to make it. From 1.3.0 on;
// with a kmipkit_c older than that, OpenBlindIndex fails.
type BlindIndex struct {
	// self is the index that was opened: a copy of the struct is the same one.
	self    *BlindIndex
	mu      sync.RWMutex
	handle  *C.kmip_blind_index
	cleanup runtime.Cleanup
}

func blindIndexMissing() *Error {
	return &Error{
		Kind:           StatusConfiguration,
		Message:        libraryPrefix + "the C library has no blind index: it is older than kmipkit_c 1.3.0",
		NothingWasSent: true,
	}
}

// NewBlindIndexKey is a new random key for the fingerprints, sealed by
// envelope with one Encrypt of client. The program keeps it, and every
// program that uses the column needs the same: if it is lost, every
// fingerprint must be computed again. Envelope.Rewrap moves it to another KMS
// key, and the fingerprints do not change.
func NewBlindIndexKey(envelope *Envelope, client *Client) ([]byte, error) {
	if C.kmipkit_go_blind_index_present() == 0 {
		return nil, blindIndexMissing()
	}
	if envelope == nil {
		return nil, argumentError("no envelope")
	}
	var sealed []byte
	err := envelope.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, _ *arena, failure **C.kmip_error) C.kmip_status {
		out := newBuffer()
		status := C.kmipkit_go_blind_index_new_key(handle, c, &out, failure)
		if status == C.KMIP_STATUS_OK {
			sealed = takeBuffer(&out)
		}
		return status
	})
	return sealed, err
}

// OpenBlindIndex is the index of one column, with one Decrypt of client:
// sealedKey is what NewBlindIndexKey gave, and context names the column, as
// "customers.iban": equal values of columns with different contexts have
// different fingerprints. The envelope and the client are not needed after
// this. What is not such a key fails with StatusIntegrity. Close frees it.
func OpenBlindIndex(envelope *Envelope, client *Client, sealedKey, context []byte) (*BlindIndex, error) {
	if C.kmipkit_go_blind_index_present() == 0 {
		return nil, blindIndexMissing()
	}
	if envelope == nil {
		return nil, argumentError("no envelope")
	}
	var opened *C.kmip_blind_index
	err := envelope.call(client, func(handle *C.kmip_envelope, c *C.kmip_client, a *arena, failure **C.kmip_error) C.kmip_status {
		k, kl := a.cBytes(sealedKey)
		x, xl := a.cBytes(context)
		return C.kmipkit_go_blind_index_open(handle, c, k, kl, x, xl, &opened, failure)
	})
	if err != nil {
		return nil, err
	}
	i := &BlindIndex{handle: opened}
	i.self = i
	i.cleanup = runtime.AddCleanup(i, func(handle *C.kmip_blind_index) { C.kmipkit_go_blind_index_free(handle) }, opened)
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
	if status := C.kmipkit_go_blind_index_fingerprint(i.handle, v, vl, &text, &failure); status != C.KMIP_STATUS_OK {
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
		C.kmipkit_go_blind_index_free(i.handle)
		i.handle = nil
	}
	return nil
}
