package kmipkit_test

import (
	"errors"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// TestTheAnswerOfPoll reads it as the response of the operation polled.
func TestTheAnswerOfPoll(t *testing.T) {
	const vendor = kmipkit.Tag(0x540001)
	polled := &kmipkit.PollResponse{
		Fields: []*kmipkit.Item{
			kmipkit.Text(kmipkit.TagUniqueIdentifier, "made-1"),
			kmipkit.Enumeration(kmipkit.TagObjectType, uint32(kmipkit.ObjectTypeSymmetricKey)),
		},
		ResponseInfo: kmipkit.ResponseInfo{
			RawTTLV:          kmipkit.Secret{1, 2},
			Extensions:       []*kmipkit.Item{kmipkit.Integer(vendor, 7)},
			UnreadAttributes: []*kmipkit.Item{kmipkit.Integer(kmipkit.TagState, 1)},
		},
	}
	var created kmipkit.CreateResponse
	if err := polled.Into(&created); err != nil {
		t.Fatal(err)
	}
	if created.UniqueIdentifier.Text != "made-1" || len(created.RawTTLV) != 2 || len(created.RawJSON) != 0 {
		t.Errorf("read as %+v", created)
	}
	if len(created.Extensions) != 1 || created.Extensions[0].Tag != vendor {
		t.Errorf("the vendor's fields: %v", created.Extensions)
	}
	if len(created.UnreadAttributes) != 1 || created.UnreadAttributes[0].Tag != kmipkit.TagState {
		t.Errorf("the attributes not read: %v", created.UnreadAttributes)
	}

	var destroyed kmipkit.DestroyResponse
	err := polled.Into(&destroyed)
	if !errors.Is(err, kmipkit.StatusInvalidArgument) || !strings.Contains(err.Error(), "Object Type") {
		t.Errorf("read as the answer of a Destroy: %v", err)
	}
	// KMIP 3.0 writes an identifier in another way.
	if err := polled.IntoVersion(&created, kmipkit.Version21); err != nil {
		t.Error(err)
	}
	for _, version := range []kmipkit.Version{kmipkit.Version30, 0, 7} {
		if err := polled.IntoVersion(&created, version); !errors.Is(err, kmipkit.StatusInvalidArgument) {
			t.Errorf("read in version %v: %v", version, err)
		}
	}
	if polled.Into(nil) == nil || polled.Into((*kmipkit.DestroyResponse)(nil)) == nil {
		t.Error("read into nothing")
	}
}
