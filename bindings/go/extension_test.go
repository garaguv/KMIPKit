package kmipkit_test

import (
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func extension(vendor string, critical bool) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagMessageExtension,
		kmipkit.Text(kmipkit.TagVendorIdentification, vendor),
		kmipkit.Boolean(kmipkit.TagCriticalityIndicator, critical),
		kmipkit.Structure(kmipkit.TagVendorExtension, kmipkit.Text(kmipkit.TagComment, "ticket")))
}

// extended is what handler answers to a Discover Versions with an extension
// of "acme" and one of vendor.
func extended(t *testing.T, handler *kmipkit.Handler, vendor string, critical bool) *kmipkit.Item {
	t.Helper()
	request, err := kmipkit.Encode(kmipkit.Structure(kmipkit.TagRequestMessage,
		kmipkit.Structure(kmipkit.TagRequestHeader,
			kmipkit.Structure(kmipkit.TagProtocolVersion,
				kmipkit.Integer(kmipkit.TagProtocolVersionMajor, 2),
				kmipkit.Integer(kmipkit.TagProtocolVersionMinor, 1)),
			kmipkit.Integer(kmipkit.TagBatchCount, 1)),
		kmipkit.Structure(kmipkit.TagBatchItem,
			kmipkit.Enumeration(kmipkit.TagOperation, kmipkit.OperationDiscoverVersions),
			kmipkit.Structure(kmipkit.TagRequestPayload),
			extension("acme", true),
			extension(vendor, critical))), kmipkit.EncodingTTLV)
	if err != nil {
		t.Fatal(err)
	}
	response, _, err := kmipkit.Respond(handler, request)
	if err != nil {
		t.Fatal(err)
	}
	message, err := kmipkit.Decode(kmipkit.EncodingTTLV, response)
	if err != nil {
		t.Fatal(err)
	}
	return message.Child(kmipkit.TagBatchItem)
}

func TestMessageExtensionsOfTheServer(t *testing.T) {
	asked := 0
	acme := &kmipkit.Handler{OnMessageExtensions: func(operation kmipkit.Operation, extensions []*kmipkit.MessageExtension,
		version kmipkit.Version) ([]*kmipkit.MessageExtension, *kmipkit.Refusal) {
		expect(t, operation == kmipkit.OperationDiscoverVersions && version == kmipkit.Version21, "what it is told")
		asked++
		expect(t, len(extensions) == 2, "both at once")
		if extensions[1].VendorIdentification == "broken" {
			panic("a secret of the program")
		}
		if critical := extensions[1].CriticalityIndicator; critical {
			return nil, &kmipkit.Refusal{Reason: kmipkit.ResultReasonUnknownMessageExtension}
		}
		return extensions[:1], nil
	}}
	answer := extended(t, acme, "other", false)
	expect(t, asked == 1, "it is asked once for the request")
	expect(t, answer.Child(kmipkit.TagResultReason) == nil, answer.String())
	given := answer.Children(kmipkit.TagMessageExtension)
	expect(t, len(given) == 1 && given[0].String() == extension("acme", true).String(), answer.String())
	refused := func(answer *kmipkit.Item, reason kmipkit.ResultReason) {
		t.Helper()
		got, _ := answer.Child(kmipkit.TagResultReason).AsEnumeration()
		expect(t, got == uint32(reason), answer.String())
		expect(t, len(answer.Children(kmipkit.TagMessageExtension)) == 0, answer.String())
	}
	// One it does not understand and is critical refuses the message; so does a failure.
	refused(extended(t, acme, "other", true), kmipkit.ResultReasonUnknownMessageExtension)
	refused(extended(t, acme, "broken", false), kmipkit.ResultReasonGeneralFailure)
	// Without the function none is understood, and that of "acme" is critical.
	refused(extended(t, &kmipkit.Handler{}, "other", false), kmipkit.ResultReasonUnknownMessageExtension)
}
