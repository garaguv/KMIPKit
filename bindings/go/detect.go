package kmipkit

/*
#include "kmipkit.h"
*/
import "C"

// DetectedProfile is what a server says it is, in its answer to Query, and
// the profiles the library has for it, built in or loaded
// (Client.DetectProfile, IdentifyProfile). It is only a suggestion: nothing
// is applied, and the program decides whether to connect again with the
// profile (Options.Profile). Every text is "" when the server did not
// give it.
type DetectedProfile struct {
	_ struct{}

	// VendorIdentification is the Vendor Identification the server gave,
	// without spaces around it.
	VendorIdentification string
	// ServerName is the Server Name of the server's Server Information.
	ServerName string
	// ProductName is the Product Name of its Server Information.
	ProductName string
	// ServerVersion is the Server Version of its Server Information, as it
	// wrote it but for the spaces around it.
	ServerVersion string
	// Version is the version of the product ("5.30.0"), when its Server
	// Version is major.minor.patch.
	Version string
	// Product is the product, as a profile names it ("Cosmian KMS"), when
	// a profile identifies the server; "" when none does.
	Product string
	// Profiles are the profiles prepared for that product at that version:
	// those loaded first, then the built-in one. Mostly one, or none.
	Profiles []*Profile
	// Nearest is, when no profile was prepared for this version, the
	// profile of the nearest older version the library knows; nil
	// otherwise. Never a profile for this server: a newer server may have
	// fixed what it works around, or broken something else. Only the
	// program can decide to try it, as FindProfile says of a version it
	// does not know.
	Nearest *Profile

	text string
}

// Profile is the profile for the server: the first of Profiles, or nil if
// there is none.
func (d DetectedProfile) Profile() *Profile {
	if len(d.Profiles) == 0 {
		return nil
	}
	return d.Profiles[0]
}

// String is the detection in one sentence, for people: "the server is
// Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0".
func (d DetectedProfile) String() string { return d.text }

// DetectProfile asks the server what it is (Query with Query Server
// Information) and which profile the library has for it, built in or
// loaded. Only a suggestion: the connection goes on exactly as it was, with
// its settings, and no profile is applied; the program decides whether to
// connect again with the profile. A refusal of Query, or an answer that
// cannot be read, is the error of that call.
//
// A pool lends a Client, which has DetectProfile; an AsyncPool has its
// own DetectProfile.
func (c *Client) DetectProfile() (DetectedProfile, error) {
	var detected DetectedProfile
	err := c.with(func(client *C.kmip_client) error {
		var found *C.kmip_detected
		var failure *C.kmip_error
		if status := C.kmip_profile_detect(client, &found, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		detected = takeDetected(found)
		return nil
	})
	return detected, err
}

// IdentifyProfile is which profile the server that gave answer (an answer
// to Query) needs, as Client.DetectProfile says it: for an answer the
// program already has, from a Query of its own.
// Only VendorIdentification and ServerInformation are read; Query them
// with QueryFunctionQueryServerInformation.
func IdentifyProfile(answer *QueryResponse) (DetectedProfile, error) {
	if answer == nil {
		return DetectedProfile{}, argumentError("answer is required")
	}
	a := newArena()
	defer a.free()
	// Only the two fields read: a value elsewhere that no C structure could
	// hold is no error of this.
	c := (*C.kmip_query_response)(a.alloc(C.sizeof_kmip_query_response))
	c.size = C.sizeof_kmip_query_response
	c.vendor_identification = a.optionalText(answer.VendorIdentification)
	c.server_information = a.item(answer.ServerInformation)
	if a.err != nil {
		return DetectedProfile{}, a.err
	}
	var found *C.kmip_detected
	var failure *C.kmip_error
	if status := C.kmip_profile_identify(c, &found, &failure); status != C.KMIP_STATUS_OK {
		return DetectedProfile{}, newError(status, failure)
	}
	return takeDetected(found), nil
}

// takeDetected copies a detection of the library into Go and frees it.
func takeDetected(found *C.kmip_detected) DetectedProfile {
	defer C.kmip_detected_free(found)
	return readDetected(found)
}

// readDetected copies a detection of the library into Go: one it gave, or
// one it lends to a completion. The profiles it names live as long as the
// program; their product and version are copied too.
func readDetected(found *C.kmip_detected) DetectedProfile {
	detected := DetectedProfile{
		VendorIdentification: goText(C.kmip_detected_vendor_identification(found)),
		ServerName:           goText(C.kmip_detected_server_name(found)),
		ProductName:          goText(C.kmip_detected_product_name(found)),
		ServerVersion:        goText(C.kmip_detected_server_version(found)),
		Version:              goText(C.kmip_detected_version(found)),
		Product:              goText(C.kmip_detected_product(found)),
		text:                 goText(C.kmip_detected_text(found)),
	}
	count := int(C.kmip_detected_profile_count(found))
	for index := range count {
		if profile := C.kmip_detected_profile_at(found, C.size_t(index)); profile != nil {
			detected.Profiles = append(detected.Profiles, profileOf(profile))
		}
	}
	if nearest := C.kmip_detected_nearest(found); nearest != nil {
		detected.Nearest = profileOf(nearest)
	}
	return detected
}
