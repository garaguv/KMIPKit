package kmipkit

/*
#include "shim.h"
*/
import "C"

import "unsafe"

// Into reads the answer of a *Poll* as the response of the operation
// polled, into response: a *CreateResponse if a *Create* was left pending.
// It is what the server would have answered at once. It fails with
// StatusInvalidArgument if the answer is that of another operation, and
// response is then as it was.
func (r *PollResponse) Into(response Response) error {
	return r.into(response, 0)
}

// IntoVersion is Into for a program that knows the KMIP version of the
// connection (Client.Version): the answer is read in that version and no other,
// as the server's answer at once is. Into reads it in the first version it can.
// From 1.5.0 on.
func (r *PollResponse) IntoVersion(response Response, version Version) error {
	if version == 0 {
		return argumentError("IntoVersion needs a version")
	}
	return r.into(response, version)
}

// into reads it in version; if it is 0, in the first it can.
func (r *PollResponse) into(response Response, version Version) error {
	if r == nil || isNil(response) {
		return argumentError("Into needs an answer and a response to read it into")
	}
	if C.kmipkit_go_from_poll_present() == 0 {
		return typesMissing()
	}
	if version != 0 && C.kmipkit_go_from_poll_version_present() == 0 {
		return olderThan("1.5.0", "PollResponse.IntoVersion")
	}
	a := newArena()
	defer a.free()
	polled := (*C.kmip_poll_response)(r.toC(a))
	polled.raw_ttlv = a.bytes(r.RawTTLV)
	polled.raw_json = a.bytes(r.RawJSON)
	polled.raw_xml = a.bytes(r.RawXML)
	if a.err != nil {
		return a.err
	}
	out := response.newC(a)
	var failure *C.kmip_error
	status := C.kmipkit_go_from_poll(unsafe.Pointer(polled), C.uint32_t(response.responseOf()),
		C.uint32_t(version), out, &failure)
	if status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	defer C.kmip_response_free(out)
	response.fromC(out)
	return nil
}
