package kmipkit

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// noWrapper are the functions of kmipkit.h the binding does not call, each
// with the reason it needs no wrapper. Every other function of the header
// must be called by the binding: TestEveryABIFunctionIsUsed fails when the
// header gains one that is in neither place.
var noWrapper = map[string]string{
	// Looked up by name when called (kmipkit.go), so that a library older
	// than 1.1.0 still links: OpenSSLVersion wraps it.
	"kmip_openssl_version": "looked up at run time by OpenSSLVersion",

	"kmip_copy_fips_state": "called by shim.c through a reference that may be null",

	"kmip_item_cosmian_certificate_attributes": "cosmian.CertificateAttributes writes the structure in Go",

	// Envelope encryption came with 1.1.0 too: shim.c calls its functions
	// through weak references (Unix) or GetProcAddress (Windows), so that a
	// library older than 1.1.0 still links and loads.
	"kmip_envelope_new":                 "called by shim.c through a reference that may be null",
	"kmip_envelope_free":                "called by shim.c through a reference that may be null",
	"kmip_envelope_accept":              "called by shim.c through a reference that may be null",
	"kmip_envelope_accept_any_key":      "called by shim.c through a reference that may be null",
	"kmip_envelope_set_segment_size":    "called by shim.c through a reference that may be null",
	"kmip_envelope_set_reuse_data_key":  "called by shim.c through a reference that may be null",
	"kmip_envelope_set_cache_data_keys": "called by shim.c through a reference that may be null",
	"kmip_envelope_seal":                "called by shim.c through a reference that may be null",
	"kmip_envelope_open":                "called by shim.c through a reference that may be null",
	"kmip_envelope_rewrap":              "called by shim.c through a reference that may be null",
	"kmip_envelope_seal_stream":         "called by shim.c through a reference that may be null",
	"kmip_envelope_open_stream":         "called by shim.c through a reference that may be null",
	"kmip_envelope_seal_file":           "called by shim.c through a reference that may be null",
	"kmip_envelope_open_file":           "called by shim.c through a reference that may be null",
	"kmip_envelope_rewrap_file":         "called by shim.c through a reference that may be null",
	"kmip_envelope_info":                "called by shim.c through a reference that may be null",
	"kmip_envelope_info_file":           "called by shim.c through a reference that may be null",
	"kmip_sealed_info_free":             "called by shim.c through a reference that may be null",
	// The bytes of a reused data key and clearing them with 1.3.0.
	"kmip_envelope_set_reuse_data_key_bytes": "called by shim.c through a reference that may be null",
	"kmip_envelope_clear_data_keys":          "called by shim.c through a reference that may be null",
	// The suite with 1.5.0.
	"kmip_envelope_set_suite": "called by shim.c through a reference that may be null",
	// And the blind index.
	"kmip_blind_index_new_key":     "called by shim.c through a reference that may be null",
	"kmip_blind_index_open":        "called by shim.c through a reference that may be null",
	"kmip_blind_index_fingerprint": "called by shim.c through a reference that may be null",
	"kmip_blind_index_free":        "called by shim.c through a reference that may be null",
	// And the signing of tokens.
	"kmip_jws_key_read":      "called by shim.c through a reference that may be null",
	"kmip_jws_key_algorithm": "called by shim.c through a reference that may be null",
	"kmip_jws_key_kid":       "called by shim.c through a reference that may be null",
	"kmip_jws_key_jwk":       "called by shim.c through a reference that may be null",
	"kmip_jws_key_sign":      "called by shim.c through a reference that may be null",
	"kmip_jws_jwk_set":       "called by shim.c through a reference that may be null",
	"kmip_jws_key_free":      "called by shim.c through a reference that may be null",
	"kmip_byok_wrap":         "called by shim.c through a reference that may be null",
	// And the objects of a server moved to another.
	"kmip_transfer":                     "called by shim.c through a reference that may be null",
	"kmip_transfer_report_complete":     "called by shim.c through a reference that may be null",
	"kmip_transfer_report_dry_run":      "called by shim.c through a reference that may be null",
	"kmip_transfer_report_source":       "called by shim.c through a reference that may be null",
	"kmip_transfer_report_stopped":      "called by shim.c through a reference that may be null",
	"kmip_transfer_report_note_count":   "called by shim.c through a reference that may be null",
	"kmip_transfer_report_note":         "called by shim.c through a reference that may be null",
	"kmip_transfer_report_object_count": "called by shim.c through a reference that may be null",
	"kmip_transfer_report_object":       "called by shim.c through a reference that may be null",
	"kmip_transfer_report_text":         "called by shim.c through a reference that may be null",
	"kmip_transfer_report_json":         "called by shim.c through a reference that may be null",
	"kmip_transfer_report_csv":          "called by shim.c through a reference that may be null",
	"kmip_transfer_report_free":         "called by shim.c through a reference that may be null",
	// And the keys that sign for other packages.
	"kmip_signing_key_read":        "called by shim.c through a reference that may be null",
	"kmip_signing_key_public_key":  "called by shim.c through a reference that may be null",
	"kmip_signing_key_sign":        "called by shim.c through a reference that may be null",
	"kmip_signing_key_free":        "called by shim.c through a reference that may be null",
	"kmip_signing_key_decrypt":     "the Decrypter of a SigningKey sends its Decrypt itself",
	"kmip_signing_key_private_key": "SigningKey.PrivateKeyID gives what ReadSigningKey was given",
	"kmip_envelope_key":            "Envelope.Key gives what NewEnvelope was given",
	// And these with 1.2.0.
	// And the structures of KMIP, with 1.4.0.
	"kmip_type_to_item":                      "called by shim.c through a reference that may be null",
	"kmip_from_poll":                         "called by shim.c through a reference that may be null",
	"kmip_type_from_item":                    "called by shim.c through a reference that may be null",
	"kmip_type_free":                         "called by shim.c through a reference that may be null",
	"kmip_connection_close":                  "called by shim.c through a reference that may be null",
	"kmip_connection_encoding":               "called by shim.c through a reference that may be null",
	"kmip_connection_receive":                "called by shim.c through a reference that may be null",
	"kmip_connection_reply":                  "called by shim.c through a reference that may be null",
	"kmip_respond_with":                      "called by shim.c through a reference that may be null",
	"kmip_reply_fail_unsent":                 "called by shim.c through a reference that may be null",
	"kmip_async_reply_fail_unsent":           "called by shim.c through a reference that may be null",
	"kmip_error_closed_here":                 "called by shim.c through a reference that may be null",
	"kmip_tls_details_set":                   "called by shim.c through a reference that may be null",
	"kmip_listener_address":                  "called by shim.c through a reference that may be null",
	"kmip_item_decode_with":                  "called by shim.c through a reference that may be null",
	"kmip_item_describe_naming":              "called by shim.c through a reference that may be null",
	"kmip_item_text_of":                      "called by shim.c through a reference that may be null",
	"kmip_listener_is_closed":                "Listener.Closed says whether Close was called",
	"kmip_listener_options_verifies_clients": "ListenerOptions.VerifiesClients reads its field",
	"kmip_listener_incoming":                 "called by shim.c through a reference that may be null",
	"kmip_incoming_peer":                     "called by shim.c through a reference that may be null",
	"kmip_incoming_read_exactly":             "called by shim.c through a reference that may be null",
	"kmip_incoming_handshake":                "called by shim.c through a reference that may be null",
	"kmip_incoming_free":                     "called by shim.c through a reference that may be null",
	"kmip_error_get_values":                  "called by shim.c through a reference that may be null",
	"kmip_vendor_tag_count":                  "called by shim.c through a reference that may be null",
	"kmip_vendor_tag_at":                     "called by shim.c through a reference that may be null",
	"kmip_vendor_value_count":                "called by shim.c through a reference that may be null",
	"kmip_vendor_value_at":                   "called by shim.c through a reference that may be null",
	"kmip_pool_in_use":                       "called by shim.c through a reference that may be null",
	"kmip_pool_request_validate":             "called by shim.c through a reference that may be null",
	"kmip_pool_request_preview":              "called by shim.c through a reference that may be null",
	"kmip_async_pool_in_use":                 "called by shim.c through a reference that may be null",
	"kmip_async_pool_copy_tls_details":       "called by shim.c through a reference that may be null",
	"kmip_async_pool_cancel":                 "called by shim.c through a reference that may be null",
	"kmip_envelope_rewrap_files":             "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_rewrapped":           "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_already":             "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_failed_count":        "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_failed_path":         "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_failed_error":        "called by shim.c through a reference that may be null",
	"kmip_rewrap_report_free":                "called by shim.c through a reference that may be null",
	"kmip_send_operation":                    "called by shim.c through a reference that may be null",
	"kmip_batch_add_operation":               "called by shim.c through a reference that may be null",
	"kmip_batch_get_payload":                 "called by shim.c through a reference that may be null",
	"kmip_batch_set_any_order":               "called by shim.c through a reference that may be null",
	"kmip_batch_set_extensions":              "called by shim.c through a reference that may be null",
	"kmip_async_send_operation":              "called by shim.c through a reference that may be null",
	"kmip_options_check_tls":                 "called by shim.c through a reference that may be null",
	"kmip_client_exchange":                   "called by shim.c through a reference that may be null",
	"kmip_async_exchange":                    "called by shim.c through a reference that may be null",
	"kmip_async_pool_get":                    "called by shim.c through a reference that may be null",
	"kmip_async_client_pool":                 "called by shim.c through a reference that may be null",
	"kmip_async_client_free":                 "called by shim.c through a reference that may be null",
	"kmip_pool_close":                        "Pool.Close closes the clients that Go lent",
	"kmip_message_length":                    "called by shim.c through a reference that may be null",

	// An Item is a Go value, read from the library's tree whole: there is
	// no tree of the library to change in place.
	"kmip_item_at_mut":   "items are Go values, changed in Go",
	"kmip_item_find_mut": "items are Go values, changed in Go",

	// One function behind all: the binding sends with the _with forms, and
	// a nil CallOptions is what the plain ones do.
	"kmip_send":       "kmip_send_with with a null call is the same",
	"kmip_async_send": "kmip_async_send_with with a null call is the same",

	// Attributes are Go values until a request is sent, then given to C
	// whole, item by item: the typed adders are kmip_attributes_add_item
	// with an item of that type, which is what Attributes.AddInteger and
	// the others build in Go.
	"kmip_attributes_add_boolean":      "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_bytes":        "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_date_time":    "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_enumeration":  "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_integer":      "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_interval":     "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_long_integer": "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_mask":         "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_add_text":         "built in Go, given with kmip_attributes_add_item",
	"kmip_attributes_get":              "attributes are copied into Go (kmip_attributes_at); Attributes.Get searches the copy",
	"kmip_attributes_copy_name":        "attributes are copied into Go; Attributes.Name reads the copy",
	"kmip_item_child":                  "items are copied into Go trees; Item.Child searches the copy",
	"kmip_item_find":                   "items are copied into Go trees; Item.Find searches the copy",
	"kmip_item_clone":                  "items are Go values; Item.Clone copies the tree",
	"kmip_item_copy_text":              "items are copied into Go; the text is read with kmip_item_get_text",
	"kmip_item_mask":                   "a mask is an Integer item: Mask builds it in Go, kmip_item_integer writes it",
	"kmip_item_encode":                 "kmip_item_encode_naming with a null naming is the same",
	"kmip_item_decode":                 "kmip_item_decode_naming with a null naming is the same",
	"kmip_error_clone":                 "an error is copied into an *Error at once and the C error freed",
	"kmip_error_origin":                "Error.Origin asks kmip_status_origin of the Kind, which an Error made in Go has too",
	"kmip_batch_results_count":         "the binding knows how many requests it added: one receipt each",
	"kmip_profile_check":               "kmip_profile_find says the same, and gives the profile",
	"kmip_version_name":                "Version.String writes a version in Go, major.minor as the library does",

	// The shortcuts of C fill a C request the program declared; Go's
	// constructors (shortcuts.go) fill the Go request, which crosses to C
	// whole when it is sent. Only kmip_item_object_type and
	// kmip_item_attribute_reference, which read or write KMIP, are called.
	"kmip_attributes_add_usage":                  "AddUsage and WithUsage add a Mask item in Go, given with kmip_attributes_add_item",
	"kmip_create_request_set_symmetric_key":      "NewSymmetricKeyRequest fills the Go CreateRequest",
	"kmip_create_request_set_aes_key":            "NewAESKeyRequest fills the Go CreateRequest",
	"kmip_create_key_pair_request_set_algorithm": "NewCreateKeyPairRequest fills the Go CreateKeyPairRequest",
	"kmip_register_request_set_object":           "NewRegisterRequest fills the Go RegisterRequest, its type from kmip_item_object_type",
}

// readText reads a text file of the repository with its line ends as \n:
// git on Windows may check files out with \r\n.
func readText(name string) ([]byte, error) {
	data, err := os.ReadFile(name)
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")), err
}

// TestEveryABIFunctionIsUsed reads kmipkit.h and checks that each function
// it declares is called by the binding or listed in noWrapper.
func TestEveryABIFunctionIsUsed(t *testing.T) {
	header, err := readText(filepath.Join("..", "..", "crates", "kmipkit-ffi", "include", "kmipkit.h"))
	if err != nil {
		t.Skipf("the header is not here: %v", err)
	}
	var source strings.Builder
	files, _ := filepath.Glob("*.go")
	files = append(files, "shim.c")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := readText(name)
		if err != nil {
			t.Fatal(err)
		}
		source.Write(data)
	}
	used := source.String()
	declared := regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_ *]*\b(kmip_[a-z0-9_]+)\(`)
	seen := map[string]bool{}
	for _, match := range declared.FindAllStringSubmatch(string(header), -1) {
		name := match[1]
		if seen[name] {
			continue
		}
		seen[name] = true
		// A call from Go (C.name) or from shim.c (name followed by "(");
		// hints_gen.go has every name as text, which is no call.
		called := regexp.MustCompile(`\bC\.` + name + `\b|\b` + name + `\(`).MatchString(used)
		_, listed := noWrapper[name]
		switch {
		case called && listed:
			t.Errorf("%s is called, and listed as needing no wrapper", name)
		case !called && !listed:
			t.Errorf("%s is neither called nor listed in noWrapper", name)
		}
	}
	for name := range noWrapper {
		if !seen[name] {
			t.Errorf("%s is listed in noWrapper and the header does not declare it", name)
		}
	}
	if len(seen) < 100 {
		t.Fatalf("only %d functions read from the header: the pattern is wrong", len(seen))
	}
}

// A library of another ABI stops the program with what to do; the one the
// tests run with is named by its file.
func TestALibraryOfAnotherABIIsRefused(t *testing.T) {
	if problem := abiProblem("/opt/lib/libkmipkit_c.so.1", 1, 1); problem != "" {
		t.Fatalf("the same ABI is refused: %s", problem)
	}
	want := "kmipkit: the C library (/opt/lib/libkmipkit_c.so.2) has ABI 2, and this program " +
		"was built for ABI 1: run it with a release of kmipkit_c with ABI 1, or build it again " +
		"against the headers of the library it runs with " +
		"(docs/go/troubleshooting.md#the-library-has-another-abi)"
	if got := abiProblem("/opt/lib/libkmipkit_c.so.2", 2, 1); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if file := libraryFile(); !strings.Contains(file, "kmipkit_c") && file != "linked into the program" {
		t.Fatalf("the library file: %q", file)
	}
}
