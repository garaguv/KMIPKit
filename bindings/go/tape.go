package kmipkit

// The attributes of the keys of tapes, as the Tape Library Client profile of
// KMIP writes them. docs/tape.md says what is left to the program.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

// TapeFormat is the format of a tape: which Application Namespace its key is
// in, and how long its KAD can be. From 1.6.0 on.
type TapeFormat uint32

// The formats.
const (
	// TapeFormatLTO is LIBRARY-LTO: any format. The profile gives it no limits.
	TapeFormatLTO TapeFormat = C.KMIP_TAPE_FORMAT_LTO
	// TapeFormatLTO4 is LIBRARY-LTO4: at most 32 unauthenticated and 12
	// authenticated bytes.
	TapeFormatLTO4 TapeFormat = C.KMIP_TAPE_FORMAT_LTO4
	// TapeFormatLTO5 is LIBRARY-LTO5: at most 32 unauthenticated and 60
	// authenticated bytes.
	TapeFormatLTO5 TapeFormat = C.KMIP_TAPE_FORMAT_LTO5
	// TapeFormatLTO6 is LIBRARY-LTO6: at most 32 unauthenticated and 60
	// authenticated bytes.
	TapeFormatLTO6 TapeFormat = C.KMIP_TAPE_FORMAT_LTO6
	// TapeFormatLTO7 is LIBRARY-LTO7. The profile gives it no limits.
	TapeFormatLTO7 TapeFormat = C.KMIP_TAPE_FORMAT_LTO7
)

// TapeKeyIdentifier is the key identifier of a tape (kmip_tape_key_identifier
// in C): its Key Associated Data (KAD) as a text, two hexadecimal digits in
// upper case for each byte, first those of the unauthenticated KAD and then
// those of the authenticated one. It is the Application Data of the key. The
// KMS is not asked.
//
// Give each KAD with the length it has on the tape, not filled up to its
// maximum: other bytes are another key. One of the two can be empty, or nil. A
// KAD longer than the format allows, and both empty, fail with
// StatusInvalidArgument. From 1.6.0 on.
func TapeKeyIdentifier(format TapeFormat, unauthenticatedKAD, authenticatedKAD []byte) (string, error) {
	a := newArena()
	defer a.free()
	u, ul := a.cBytes(unauthenticatedKAD)
	k, kl := a.cBytes(authenticatedKAD)
	var text *C.char
	var failure *C.kmip_error
	if status := C.kmip_tape_key_identifier(C.uint32_t(format), u, ul, k, kl, &text, &failure); status != C.KMIP_STATUS_OK {
		return "", newError(status, failure)
	}
	defer C.kmip_string_free(text)
	return C.GoString(text), nil
}

// TapeAttributesToCreate are the attributes that the Create, or the Register,
// of the key of a tape needs (kmip_tape_attributes_to_create in C): the
// Alternative Name with the barcode, and that of [TapeAttributesToLocate]. The
// program adds the rest to the list: the algorithm, the length, the usage, and
// a name if it wants one. What [TapeKeyIdentifier] refuses, and an empty
// barcode, fail with StatusInvalidArgument. From 1.6.0 on.
func TapeAttributesToCreate(format TapeFormat, unauthenticatedKAD, authenticatedKAD []byte, barcode string) (*Attributes, error) {
	a := newArena()
	defer a.free()
	u, ul := a.cBytes(unauthenticatedKAD)
	k, kl := a.cBytes(authenticatedKAD)
	name := a.cText(barcode)
	list := a.attributes(NewAttributes())
	if a.err != nil {
		return nil, a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_tape_attributes_to_create(C.uint32_t(format), u, ul, k, kl, name, list, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return getAttributes(list), nil
}

// TapeAttributesToLocate are the attributes that the Locate of the key of a
// tape needs (kmip_tape_attributes_to_locate in C): only the Application
// Specific Information. The barcode is not one of them: the profile forbids to
// look for the key by it, since two keys can have the same. What
// [TapeKeyIdentifier] refuses fails with StatusInvalidArgument. From 1.6.0 on.
func TapeAttributesToLocate(format TapeFormat, unauthenticatedKAD, authenticatedKAD []byte) (*Attributes, error) {
	a := newArena()
	defer a.free()
	u, ul := a.cBytes(unauthenticatedKAD)
	k, kl := a.cBytes(authenticatedKAD)
	list := a.attributes(NewAttributes())
	var failure *C.kmip_error
	if status := C.kmip_tape_attributes_to_locate(C.uint32_t(format), u, ul, k, kl, list, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return getAttributes(list), nil
}
