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
	"kmip_item_key_block":                      "KeyBlock.ToItem writes it with kmip_type_to_item",
	"kmip_item_cosmian_certificate_attributes": "cosmian.CertificateAttributes writes the structure in Go",

	// The calls that programs use most.
	"kmip_encrypt_request_set_aead":            "the request is made in Go: EncryptAESGCM",
	"kmip_decrypt_request_set_aead":            "the request is made in Go: DecryptAESGCM",
	"kmip_locate_request_set_name":             "the request is made in Go: FindByName",
	"kmip_import_request_set_wrapped_key":      "NewWrappedKeyImportRequest has what the Register has",
	"kmip_import_request_set_private_key_seed": "NewPrivateKeySeedImportRequest has what the Register has",
	"kmip_get_request_set_private_key_seed":    "the request is made in Go: GetPrivateKeySeed",

	"kmip_signing_key_decrypt":                  "the Decrypter of a SigningKey sends its Decrypt itself",
	"kmip_signing_key_private_key":              "SigningKey.PrivateKeyID gives what ReadSigningKey was given",
	"kmip_envelope_key":                         "Envelope.Key gives what NewEnvelope was given",
	"kmip_listener_is_closed":                   "Listener.Closed says whether Close was called",
	"kmip_listener_options_verifies_clients":    "ListenerOptions.VerifiesClients reads its field",
	"kmip_item_revocation_reason":               "ToItem of the structure writes it",
	"kmip_item_cryptographic_domain_parameters": "as kmip_item_revocation_reason",
	"kmip_item_cryptographic_parameters":        "as kmip_item_revocation_reason",
	"kmip_item_symmetric_key":                   "as kmip_item_revocation_reason",
	"kmip_item_private_key":                     "as kmip_item_revocation_reason",
	"kmip_item_public_key":                      "as kmip_item_revocation_reason",
	"kmip_item_secret_data":                     "as kmip_item_revocation_reason",
	"kmip_item_certificate":                     "as kmip_item_revocation_reason",
	"kmip_pool_turn_new":                        "Pool.Get waits in its goroutine",
	"kmip_pool_turn_left_ms":                    "as kmip_pool_turn_new",
	"kmip_pool_turn_take":                       "as kmip_pool_turn_new",
	"kmip_pool_turn_free":                       "as kmip_pool_turn_new",
	"kmip_pool_close_and_wait":                  "Pool.Close waits for the calls of the clients that Go lent",
	"kmip_pool_is_closed":                       "Pool.Closed knows it by itself",
	"kmip_async_pool_is_closed":                 "AsyncPool.Closed knows it by itself",
	"kmip_async_reply_fail":                     "kmip_async_reply_fail_with with KMIP_STATUS_CONNECTION is the same",
	"kmip_client_copy_tls_detail":               "Client.TLSDetails asks for the three at once",
	"kmip_error_set_later_request":              "kmipkit-agility sets Error.NothingWasSent",
	"kmip_settings_naming":                      "Settings.Naming fills a Naming in Go",
	"kmip_refusal_accept":                       "a function of Go is not ended before its first line",

	// An Item is a Go value, read from the library's tree whole: there is
	// no tree of the library to change in place.
	"kmip_item_at_mut":   "items are Go values, changed in Go",
	"kmip_item_find_mut": "items are Go values, changed in Go",
	"kmip_item_memory":   "items are Go values, which the collector sees",

	// goRequestHook refuses by itself what gives no Verdict, a panic too.
	"kmip_request_hook_answered": "goRequestHook refuses what the hook says nothing of",
	"kmip_verdict_send":          "a Send leaves the verdict as it was",

	// One function behind all: the binding sends with the _with forms, and
	// a nil CallOptions is what the plain ones do.
	"kmip_pool_send_with": "Pool.SendWith takes a client and sends with it",
	"kmip_send":           "kmip_send_with with a null call is the same",
	"kmip_async_send":     "kmip_async_send_with with a null call is the same",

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
	"kmip_item_link":                             "LinkAttribute gives the identifier to kmip_item_link_to",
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
