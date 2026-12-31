package kmipkit

import (
	"strings"
	"testing"
	"time"
)

// The hints of the C ABI (crates/kmipkit-ffi/src/status.rs) as C writes
// them, and as the package must show them.
func TestInGo(t *testing.T) {
	cases := []struct{ c, goText string }{
		{"build it with `unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`",
			"build it with `Options.UnreadableAttributes = UnreadableAttributesKeep`"},
		{"ask with `kmip_query` with `KMIP_QUERY_FUNCTION_QUERY_OPERATIONS`",
			"ask with `Client.Query` with `QueryFunctionQueryOperations`"},
		{"see `kmip_client_version`; ask later with `kmip_poll`",
			"see `Client.Version`; ask later with `Client.Poll`"},
		{"(`kmip_options.timeout_ms`), (`kmip_options.https_path`), `kmip_client_add_credential`",
			"(`Options.Timeout`), (`Options.HTTPSPath`), `Client.AddCredential`"},
		{"`certificate_file` and `key_file` of `kmip_options`; `max_delay_ms`",
			"`Options.CertificateFile` and `Options.KeyFile`; `Retry.MaxDelay`"},
		// A server that does not read a form: the setting, and the profile.
		{"the server may not read masks written with the names of their bits: " +
			"`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call` writes their " +
			"numbers instead, which is KMIP too. If the server is a product this library has a " +
			"profile for, `profile_product` and `profile_version` of `kmip_options` sets " +
			"everything it needs: `\"Cosmian KMS\"` and `\"5.30.0\"`.",
			"the server may not read masks written with the names of their bits: " +
				"`Options.MaskNames` or `CallOptions.MaskNames` set to `MaskNamesNumber` writes their " +
				"numbers instead, which is KMIP too. If the server is a product this library has a " +
				"profile for, `Options.Profile` sets " +
				"everything it needs: `FindProfile(\"Cosmian KMS\", \"5.30.0\")`."},
		// An answer that is not KMIP in JSON or XML: the profile, the
		// options and the raw send.
		{"if it is a product this library has a profile for, `profile_product` and " +
			"`profile_version` of `kmip_options` reads its names and sets the rest it needs: " +
			"`\"Cosmian KMS\"` and `\"5.30.0\"`. It may also answer in another KMIP version " +
			"(`kmip_options.versions`), or not offer this encoding (`kmip_options.encoding`). " +
			"To see what it answers, `kmip_send_raw` on a connection in TTLV gives the payload unread.",
			"if it is a product this library has a profile for, `Options.Profile` " +
				"reads its names and sets the rest it needs: " +
				"`FindProfile(\"Cosmian KMS\", \"5.30.0\")`. It may also answer in another KMIP version " +
				"(`Options.Versions`), or not offer this encoding (`Options.Encoding`). " +
				"To see what it answers, `Client.SendRaw` on a connection in TTLV gives the payload unread."},
		{"`enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL` in `kmip_options`",
			"`Options.EnumerationNames = EnumerationNamesHexadecimal`"},
		// An answer that cannot be read: the setting that keeps it, and
		// where the error gives it.
		{"`keep_unread_answer` in `kmip_options` or `kmip_call` keeps their start in the error " +
			"(`kmip_error_unread_answer`), at most `KMIP_UNREAD_ANSWER_MAX` bytes",
			"`Options.KeepUnreadAnswer` or `CallOptions.KeepUnreadAnswer` keeps their start in the error " +
				"(`Error.UnreadAnswer`), at most `UnreadAnswerMax` bytes"},
		// A response about another object: the setting that stops the
		// comparison, in the connection or in one call.
		{"For a server known to write identifiers in a form of its own, " +
			"`identifier_check = KMIP_IDENTIFIER_CHECK_OFF` in `kmip_options` or `kmip_call` " +
			"stops the comparison, for one call or for the connection.",
			"For a server known to write identifiers in a form of its own, " +
				"`Options.IdentifierCheck` or `CallOptions.IdentifierCheck` set to `IdentifierCheckOff` " +
				"stops the comparison, for one call or for the connection."},
		{"(`kmip_options.exchange_timeout_ms`)", "(`Options.ExchangeTimeout`)"},
		// A field two structures have, in a hint that names one of them.
		{"check `kmip_options`: `ca_file` must be the authority, `server_name` the name",
			"check `Options`: `Options.CAFile` must be the authority, `Options.ServerName` the name"},
		// What has no Go counterpart, and what is not a name of the ABI,
		// stays.
		{"`kmip_buffer_free`, the server's own_word, `no_such_field`",
			"`kmip_buffer_free`, the server's own_word, `no_such_field`"},
	}
	for _, c := range cases {
		if got := inGo(c.c); got != c.goText {
			t.Errorf("inGo(%q)\n got %q\nwant %q", c.c, got, c.goText)
		}
	}
}

// A text longer than any of the library's stays as it is.
func TestALongTextIsNotRewritten(t *testing.T) {
	longest := "kmip_locate" + strings.Repeat(" ", longestInGo-len("kmip_locate"))
	if got := strings.TrimSpace(inGo(longest)); got != "Client.Locate" {
		t.Errorf("the longest text: %q", got)
	}
	if longer := longest + " "; inGo(longer) != longer {
		t.Error("a longer one was rewritten")
	}
	if argument := "object_type: " + longest; argumentInGo(argument) != argument {
		t.Error("a longer one of an argument was rewritten")
	}
}

// What the library says of an argument, with the names of Go: the fields
// it begins with, and a group of constants (KMIP_ENCODING_*).
func TestArgumentInGo(t *testing.T) {
	cases := []struct{ c, goText string }{
		{"object_type: is required", "ObjectType: is required"},
		{"unique_identifier: has no text", "UniqueIdentifier: has no text"},
		{"key_wrapping_specification: unique_identifier: has no text",
			"KeyWrappingSpecification: UniqueIdentifier: has no text"},
		{"ca_file: not UTF-8", "CAFile: not UTF-8"},
		{"host is required", "host is required"},
		{"not one of KMIP_ENCODING_*", "not one of Encoding*"},
		{"asynchronous_correlation_value: is required", "AsynchronousCorrelationValue: is required"},
		{"not one of KMIP_ASYNCHRONOUS_INDICATOR_*", "not one of AsynchronousIndicator*"},
		{"not one of KMIP_TLS_*", "not one of TLS*"},
		{"not one of KMIP_VERSION_*", "not one of Version*"},
		{"profile_product: the profile of Cosmian KMS was not prepared for 5.31.0",
			"Profile: the profile of Cosmian KMS was not prepared for 5.31.0"},
		// A word that is not a field stays, and so does what follows it.
		{"no_such_thing: object_type", "no_such_thing: object_type"},
	}
	for _, c := range cases {
		if got := argumentInGo(c.c); got != c.goText {
			t.Errorf("argumentInGo(%q)\n got %q\nwant %q", c.c, got, c.goText)
		}
	}
}

func TestAnEncodingThatIsNotKnown(t *testing.T) {
	if known := knownEncoding(0xFFFFFFFF); known != nil {
		t.Error(*known)
	}
	if known := knownEncoding(0); known == nil || *known != EncodingTTLV {
		t.Error(known)
	}
}

func TestAPartOfAMillisecondIsAWholeOne(t *testing.T) {
	for _, each := range []struct {
		given time.Duration
		want  int64
	}{{1, 1}, {1900 * time.Microsecond, 2}, {2 * time.Millisecond, 2}, {0, 0}, {-1, -1}} {
		if got := int64(milliseconds(each.given)); got != each.want {
			t.Errorf("%v: %d", each.given, got)
		}
	}
}
