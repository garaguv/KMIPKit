package kmipkit_test

// The shortcuts of the Rust client (shortcuts.go, docs/go/shortcuts.md):
// each builds the request the request form builds, field for field and as
// sent (its preview); each is sent to the test server, which carries out
// Create, Register, Get, Get Attributes, Locate, Activate, Revoke,
// Destroy, Add, Set, Modify and Delete Attribute, Encrypt and Decrypt, and
// answers Operation Not Supported to the others (it has read the message
// then); every start of docs/rust/shortcuts.md marked "all" is in the package
// under the name docs/go/shortcuts.md gives it; and an option given to a
// request it does not refine does not compile.

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

const (
	encryptDecrypt = kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt
	signOnly       = kmipkit.CryptographicUsageMaskSign
	verifyOnly     = kmipkit.CryptographicUsageMaskVerify
)

// algorithmAndLength are the attributes a symmetric key and a key pair
// start with, as the request form writes them.
func algorithmAndLength(algorithm kmipkit.CryptographicAlgorithm, length int32) *kmipkit.Attributes {
	return kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm)).
		AddInteger(kmipkit.TagCryptographicLength, length)
}

// reference is an Attribute Reference to a standard attribute as the
// request form writes it: the Enumeration of its tag.
func reference(tag kmipkit.Tag) *kmipkit.Item {
	return kmipkit.Enumeration(kmipkit.TagAttributeReference, tag)
}

// tierReference is a vendor's Attribute Reference: the vendor and the name
// of the attribute.
func tierReference() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagAttributeReference,
		kmipkit.Text(kmipkit.TagVendorIdentification, "example"),
		kmipkit.Text(kmipkit.TagAttributeName, "tier"))
}

// shortcutCase is a request built by a shortcut and the same request in
// the request form.
type shortcutCase struct {
	name     string
	shortcut kmipkit.Request
	form     kmipkit.Request
}

// shortcutCases are every start, with every refinement of each, and the
// request form of each.
func shortcutCases() []shortcutCase {
	id := kmipkit.TextID("a-key")
	data, iv, aad, tag := []byte("data"), []byte("iv-iv-iv-iv-"), []byte("aad"), bytes.Repeat([]byte{7}, 16)
	signature, correlation := []byte("signature"), []byte("correlation")
	parameters := must(kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		TagLength:              ptr[int32](16),
	}.ToItem())
	hmac := must(kmipkit.CryptographicParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmHMACSHA256}.ToItem())
	pss := must(kmipkit.CryptographicParameters{
		PaddingMethod:    kmipkit.PaddingMethodPSS,
		HashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
	}.ToItem())
	group := kmipkit.Text(kmipkit.TagObjectGroup, "group")
	bits := int32(256)
	key := must(kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            make(kmipkit.Secret, 32),
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}}.ToItem())
	reason := must(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise, Message: "lost"}.ToItem())
	contact := kmipkit.Text(kmipkit.TagContactInformation, "security@example.com")
	oldContact := kmipkit.Text(kmipkit.TagContactInformation, "old@example.com")
	wrapping := kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
		kmipkit.Structure(kmipkit.TagEncryptionKeyInformation,
			kmipkit.Text(kmipkit.TagUniqueIdentifier, "a-wrapping-key")))
	named := func(list *kmipkit.Attributes, name string) *kmipkit.Attributes {
		return list.AddName(name, kmipkit.NameTypeUninterpretedTextString)
	}
	usage := func(mask kmipkit.CryptographicUsageMask) *kmipkit.Item {
		return kmipkit.Mask(kmipkit.TagCryptographicUsageMask, mask)
	}
	return []shortcutCase{
		{"create", kmipkit.NewCreateRequest(kmipkit.ObjectTypeSecretData),
			&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSecretData}},
		{"create with name, usage and attribute", kmipkit.NewCreateRequest(kmipkit.ObjectTypeSymmetricKey,
			kmipkit.WithName("k"), kmipkit.WithUsage(encryptDecrypt), kmipkit.WithAttribute(group)),
			&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
				Attributes: named(kmipkit.NewAttributes(), "k").AddUsage(encryptDecrypt).Add(group)}},
		{"create_symmetric_key", must(kmipkit.NewSymmetricKeyRequest(kmipkit.CryptographicAlgorithmChaCha20, 256, kmipkit.KeyPurposeEncrypt)),
			&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
				Attributes: algorithmAndLength(kmipkit.CryptographicAlgorithmChaCha20, 256).Add(usage(encryptDecrypt))}},
		{"create_aes_key with name and usage", must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))),
			&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey,
				Attributes: named(algorithmAndLength(kmipkit.CryptographicAlgorithmAES, 256).Add(usage(encryptDecrypt)), "backups")}},
		{"create_key_pair", must(kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign)),
			&kmipkit.CreateKeyPairRequest{CommonAttributes: algorithmAndLength(kmipkit.CryptographicAlgorithmRSA, 2048),
				PrivateKeyAttributes: kmipkit.NewAttributes().Add(usage(signOnly)), PublicKeyAttributes: kmipkit.NewAttributes().Add(usage(verifyOnly))}},
		{"create_key_pair with everything", must(kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign,
			kmipkit.WithKeyPairName("signing", "verifying"), kmipkit.WithAttribute(group),
			kmipkit.WithPrivateKeyAttribute(kmipkit.Boolean(kmipkit.TagSensitive, true)),
			kmipkit.WithPublicKeyAttribute(contact))),
			&kmipkit.CreateKeyPairRequest{
				CommonAttributes:     algorithmAndLength(kmipkit.CryptographicAlgorithmRSA, 2048).Add(group),
				PrivateKeyAttributes: named(kmipkit.NewAttributes().Add(usage(signOnly)), "signing").Add(kmipkit.Boolean(kmipkit.TagSensitive, true)),
				PublicKeyAttributes:  named(kmipkit.NewAttributes().Add(usage(verifyOnly)), "verifying").Add(contact),
			}},
		{"register", kmipkit.NewRegisterRequest(key, kmipkit.WithName("imported"), kmipkit.WithUsage(encryptDecrypt), kmipkit.WithAttribute(group)),
			&kmipkit.RegisterRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Object: key,
				Attributes: named(kmipkit.NewAttributes(), "imported").Add(usage(encryptDecrypt), group)}},
		{"locate", kmipkit.NewLocateRequest(), &kmipkit.LocateRequest{}},
		{"locate with everything", kmipkit.NewLocateRequest(kmipkit.WithName("backups"), kmipkit.WithAttribute(group),
			kmipkit.WithMaximumItems(10), kmipkit.WithOffsetItems(20)),
			&kmipkit.LocateRequest{MaximumItems: ptr[int32](10), OffsetItems: ptr[int32](20),
				Attributes: named(kmipkit.NewAttributes(), "backups").Add(group)}},
		{"get", kmipkit.NewGetRequest(id), &kmipkit.GetRequest{UniqueIdentifier: id}},
		{"get with everything", kmipkit.NewGetRequest(id, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw),
			kmipkit.WithKeyWrapType(kmipkit.KeyWrapTypeAsRegistered),
			kmipkit.WithKeyCompression(kmipkit.KeyCompressionTypeECPublicKeyTypeUncompressed), kmipkit.WithWrapping(wrapping)),
			&kmipkit.GetRequest{UniqueIdentifier: id, KeyFormatType: kmipkit.KeyFormatTypeRaw,
				KeyWrapType:              kmipkit.KeyWrapTypeAsRegistered,
				KeyCompressionType:       kmipkit.KeyCompressionTypeECPublicKeyTypeUncompressed,
				KeyWrappingSpecification: wrapping}},
		{"get_attributes", kmipkit.NewGetAttributesRequest(id), &kmipkit.GetAttributesRequest{UniqueIdentifier: id}},
		{"get_attributes with attribute(tag)", kmipkit.NewGetAttributesRequest(id,
			kmipkit.WithAttributeReference(kmipkit.TagState), kmipkit.WithAttributeReference(kmipkit.TagCryptographicLength)),
			&kmipkit.GetAttributesRequest{UniqueIdentifier: id,
				AttributeReferences: []*kmipkit.Item{reference(kmipkit.TagState), reference(kmipkit.TagCryptographicLength)}}},
		{"get_attributes of a vendor's attributes", kmipkit.NewGetAttributesRequest(id,
			kmipkit.WithAttributeReference(cosmian.TagCertificateAttributes), kmipkit.WithAttributeReference(tierReference())),
			&kmipkit.GetAttributesRequest{UniqueIdentifier: id,
				AttributeReferences: []*kmipkit.Item{reference(cosmian.TagCertificateAttributes), tierReference()}}},
		{"activate", kmipkit.NewActivateRequest(id), &kmipkit.ActivateRequest{UniqueIdentifier: id}},
		{"revoke", kmipkit.NewRevokeRequest(id, reason), &kmipkit.RevokeRequest{UniqueIdentifier: id, RevocationReason: reason}},
		{"revoke compromised_at", kmipkit.NewRevokeRequest(id, reason, kmipkit.WithCompromisedAt(1700000000)),
			&kmipkit.RevokeRequest{UniqueIdentifier: id, RevocationReason: reason, CompromiseOccurrenceDate: ptr[int64](1700000000)}},
		{"destroy", kmipkit.NewDestroyRequest(id), &kmipkit.DestroyRequest{UniqueIdentifier: id}},
		{"add_attribute", kmipkit.NewAddAttributeRequest(id, contact),
			&kmipkit.AddAttributeRequest{UniqueIdentifier: id, NewAttribute: contact}},
		{"set_attribute", kmipkit.NewSetAttributeRequest(id, contact),
			&kmipkit.SetAttributeRequest{UniqueIdentifier: id, NewAttribute: contact}},
		{"modify_attribute", kmipkit.NewModifyAttributeRequest(id, contact),
			&kmipkit.ModifyAttributeRequest{UniqueIdentifier: id, NewAttribute: contact}},
		{"modify_attribute replacing", kmipkit.NewModifyAttributeRequest(id, contact, kmipkit.WithReplacing(oldContact)),
			&kmipkit.ModifyAttributeRequest{UniqueIdentifier: id, NewAttribute: contact, CurrentAttribute: oldContact}},
		{"delete_attribute", kmipkit.NewDeleteAttributeRequest(id, kmipkit.TagContactInformation),
			&kmipkit.DeleteAttributeRequest{UniqueIdentifier: id, AttributeReference: reference(kmipkit.TagContactInformation)}},
		{"delete_attribute of a vendor's attribute", kmipkit.NewDeleteAttributeRequest(id, tierReference()),
			&kmipkit.DeleteAttributeRequest{UniqueIdentifier: id, AttributeReference: tierReference()}},
		{"re_key", kmipkit.NewReKeyRequest(id), &kmipkit.ReKeyRequest{UniqueIdentifier: id}},
		{"re_key with name and attribute", kmipkit.NewReKeyRequest(id, kmipkit.WithName("next"), kmipkit.WithAttribute(group)),
			&kmipkit.ReKeyRequest{UniqueIdentifier: id, Attributes: named(kmipkit.NewAttributes(), "next").Add(group)}},
		{"re_key_key_pair", kmipkit.NewReKeyKeyPairRequest(id), &kmipkit.ReKeyKeyPairRequest{PrivateKeyUniqueIdentifier: id}},
		{"certify", kmipkit.NewCertifyRequest(id), &kmipkit.CertifyRequest{UniqueIdentifier: id}},
		{"certify with name and attribute", kmipkit.NewCertifyRequest(id, kmipkit.WithName("cert"), kmipkit.WithAttribute(group)),
			&kmipkit.CertifyRequest{UniqueIdentifier: id, Attributes: named(kmipkit.NewAttributes(), "cert").Add(group)}},
		{"encrypt", kmipkit.NewEncryptRequest(id, data),
			&kmipkit.EncryptRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data)}},
		{"encrypt with everything", kmipkit.NewEncryptRequest(id, data, kmipkit.WithParameters(parameters),
			kmipkit.WithIV(iv), kmipkit.WithAdditionalData(aad), kmipkit.WithFirstPart(), kmipkit.WithLastPart()),
			&kmipkit.EncryptRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), CryptographicParameters: parameters,
				IVCounterNonce: iv, AuthenticatedEncryptionAdditionalData: aad, InitIndicator: ptr(true), FinalIndicator: ptr(true)}},
		{"decrypt", kmipkit.NewDecryptRequest(id, data),
			&kmipkit.DecryptRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data)}},
		{"decrypt with everything", kmipkit.NewDecryptRequest(id, data, kmipkit.WithParameters(parameters),
			kmipkit.WithIV(iv), kmipkit.WithAdditionalData(aad), kmipkit.WithTag(tag), kmipkit.WithNextPart(correlation)),
			&kmipkit.DecryptRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), CryptographicParameters: parameters,
				IVCounterNonce: iv, AuthenticatedEncryptionAdditionalData: aad, AuthenticatedEncryptionTag: tag,
				CorrelationValue: correlation}},
		{"sign", kmipkit.NewSignRequest(id, data), &kmipkit.SignRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data)}},
		{"sign with everything", kmipkit.NewSignRequest(id, data, kmipkit.WithParameters(pss), kmipkit.WithFirstPart()),
			&kmipkit.SignRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), CryptographicParameters: pss,
				InitIndicator: ptr(true)}},
		{"signature_verify", kmipkit.NewSignatureVerifyRequest(id, data, signature),
			&kmipkit.SignatureVerifyRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), SignatureData: signature}},
		{"signature_verify with everything", kmipkit.NewSignatureVerifyRequest(id, data, signature, kmipkit.WithParameters(pss),
			kmipkit.WithNextPart(correlation), kmipkit.WithLastPart()),
			&kmipkit.SignatureVerifyRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), SignatureData: signature,
				CryptographicParameters: pss, CorrelationValue: correlation, FinalIndicator: ptr(true)}},
		{"mac", kmipkit.NewMACRequest(id, data), &kmipkit.MACRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data)}},
		{"mac with everything", kmipkit.NewMACRequest(id, data, kmipkit.WithParameters(hmac), kmipkit.WithFirstPart(),
			kmipkit.WithLastPart()),
			&kmipkit.MACRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), CryptographicParameters: hmac,
				InitIndicator: ptr(true), FinalIndicator: ptr(true)}},
		{"mac_verify", kmipkit.NewMACVerifyRequest(id, data, signature),
			&kmipkit.MACVerifyRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), MACData: signature}},
		{"mac_verify with everything", kmipkit.NewMACVerifyRequest(id, data, signature, kmipkit.WithParameters(hmac),
			kmipkit.WithNextPart(correlation)),
			&kmipkit.MACVerifyRequest{UniqueIdentifier: id, Data: kmipkit.DataBytes(data), MACData: signature,
				CryptographicParameters: hmac, CorrelationValue: correlation}},
	}
}

// TestShortcutsBuildTheRequestForm compares each request a shortcut builds
// with the request form: the same value, and, through a connection, the
// same message.
func TestShortcutsBuildTheRequestForm(t *testing.T) {
	for _, c := range shortcutCases() {
		if !reflect.DeepEqual(c.shortcut, c.form) {
			t.Errorf("%s: the shortcut built\n%#v\nnot\n%#v", c.name, c.shortcut, c.form)
		}
	}
	s := needServer(t)
	client := s.connect(t, s.options())
	for _, c := range shortcutCases() {
		got, err := client.PreviewRequest(c.shortcut, nil)
		if err != nil {
			t.Errorf("%s: preview: %v", c.name, err)
			continue
		}
		want, err := client.PreviewRequest(c.form, nil)
		if err != nil || got != want {
			t.Errorf("%s: the shortcut sends\n%s\nthe request form\n%s\n%v", c.name, got, want, err)
		}
		expect(t, client.ValidateRequest(c.shortcut, nil) == nil, "validate "+c.name)
	}

	// What the defaults fill, as the message says it.
	preview, err := client.PreviewRequest(must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("backups"))), nil)
	expect(t, err == nil && regexp.MustCompile(`(?s)SymmetricKey.*CryptographicAlgorithm.*AES.*CryptographicLength.*256.*CryptographicUsageMask.*Name.*backups.*UninterpretedTextString`).
		MatchString(preview), "the defaults, in Rust's order:\n"+preview)
	preview, err = client.PreviewRequest(kmipkit.NewDeleteAttributeRequest(kmipkit.TextID("k"), kmipkit.TagContactInformation), nil)
	expect(t, err == nil && strings.Contains(preview, "AttributeReference") && strings.Contains(preview, "ContactInformation"),
		"an Attribute Reference:\n"+preview)
}

// TestShortcutsEdges are the values a shortcut cannot make sense of: they
// are refused when the request is sent, as the request form's are.
func TestShortcutsEdges(t *testing.T) {
	// The Object Type of every object Register takes.
	objects := map[kmipkit.ObjectType]kmipkit.ItemSource{
		kmipkit.ObjectTypeSymmetricKey: kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeRaw, KeyMaterial: make(kmipkit.Secret, 16)}},
		kmipkit.ObjectTypePrivateKey: kmipkit.PrivateKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypePKCS8, KeyMaterial: kmipkit.Secret{1}}},
		kmipkit.ObjectTypePublicKey: kmipkit.PublicKey{KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeX509, KeyMaterial: kmipkit.Secret{1}}},
		kmipkit.ObjectTypeSecretData: kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword,
			KeyBlock: kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: kmipkit.Secret("pw")}},
		kmipkit.ObjectTypeCertificate: kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509,
			CertificateValue: []byte{0x30}},
	}
	for objectType, object := range objects {
		got := kmipkit.NewRegisterRequest(object).ObjectType
		expect(t, got == objectType, fmt.Sprintf("register %v: %v", objectType, got))
	}
	expect(t, kmipkit.NewRegisterRequest(kmipkit.Text(kmipkit.TagName, "not an object")).ObjectType == 0, "not an object")
	expect(t, kmipkit.NewRegisterRequest(nil).ObjectType == 0, "no object")

	// A nil option, and an option's zero value, do nothing.
	expect(t, reflect.DeepEqual(kmipkit.NewLocateRequest(nil, kmipkit.AttributeOption{}), &kmipkit.LocateRequest{}), "nil options")
	expect(t, reflect.DeepEqual(kmipkit.NewEncryptRequest(kmipkit.TextID("k"), nil, kmipkit.CryptographicOption{}, kmipkit.CipherOption{}),
		&kmipkit.EncryptRequest{UniqueIdentifier: kmipkit.TextID("k")}), "zero options")

	s := needServer(t)
	client := s.connect(t, s.options())
	var failure *kmipkit.Error
	for name, request := range map[string]kmipkit.Request{
		"register of no object":  kmipkit.NewRegisterRequest(nil),
		"delete_attribute of 18": kmipkit.NewDeleteAttributeRequest(kmipkit.TextID("k"), kmipkit.Tag(0x12)),
		"a nil attribute":        must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithAttribute(nil))),
		"replacing no name": kmipkit.NewModifyAttributeRequest(kmipkit.TextID("k"), kmipkit.Name("new"),
			kmipkit.WithReplacing(kmipkit.Name("old\x00"))),
		"a nil wrapping":           kmipkit.NewGetRequest(kmipkit.TextID("k"), kmipkit.WithWrapping(nil)),
		"a nil reference":          kmipkit.NewGetAttributesRequest(kmipkit.TextID("k"), kmipkit.WithAttributeReference(nil)),
		"a nil reference, as item": kmipkit.NewGetAttributesRequest(kmipkit.TextID("k"), kmipkit.WithAttributeReference((*kmipkit.Item)(nil))),
	} {
		err := client.ValidateRequest(request, nil)
		expect(t, errors.As(err, &failure) && failure.NothingWasSent, fmt.Sprint(name, ": ", err))
	}
}

// TestShortcutsNameType checks that a Name added without its type is the
// Name WithName adds, as Rust's `.name(text)` writes it: of type
// Uninterpreted Text String, in the list and in the message.
func TestShortcutsNameType(t *testing.T) {
	untyped := kmipkit.NewAttributes().AddName("k", 0)
	typed := kmipkit.NewAttributes().AddName("k", kmipkit.NameTypeUninterpretedTextString)
	expect(t, reflect.DeepEqual(untyped, typed), "AddName(name, 0) is AddName(name, NameTypeUninterpretedTextString)")
	s := needServer(t)
	client := s.connect(t, s.options())
	shortcut, err := client.PreviewRequest(kmipkit.NewCreateRequest(kmipkit.ObjectTypeSymmetricKey, kmipkit.WithName("k")), nil)
	expect(t, err == nil && strings.Contains(shortcut, "NameType: UninterpretedTextString"), shortcut)
	form, err := client.PreviewRequest(&kmipkit.CreateRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey, Attributes: untyped}, nil)
	expect(t, err == nil && form == shortcut, "the same message:\n"+form+"\n"+shortcut)
}

// TestShortcutsAgainstTheServer sends the requests the shortcuts build:
// a key's life with those the test server carries out, one round trip for
// each, and the others, which it reads and refuses as not supported.
func TestShortcutsAgainstTheServer(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, s.options())

	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-key"))
	if err != nil {
		t.Fatalf("CreateAESKey: %v", err)
	}
	id := created.UniqueIdentifier
	expect(t, created.ObjectType == kmipkit.ObjectTypeSymmetricKey && id.Text != "", "created")
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id, kmipkit.WithKeyFormat(kmipkit.KeyFormatTypeRaw)))
	expect(t, err == nil && got.UniqueIdentifier == id && got.ObjectType == kmipkit.ObjectTypeSymmetricKey, fmt.Sprint("get: ", err))
	// The test server adds an attribute written against KMIP: kept apart.
	var read kmipkit.GetAttributesResponse
	err = client.SendWith(ctx, kmipkit.NewGetAttributesRequest(id, kmipkit.WithAttributeReference(kmipkit.TagCryptographicLength)),
		&read, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
	length, _ := read.Attributes.Get(kmipkit.TagCryptographicLength).AsInteger()
	expect(t, err == nil && length == 256, fmt.Sprint("get attributes: ", err))

	other, err := client.CreateSymmetricKey(ctx, kmipkit.CryptographicAlgorithmAES, 128, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-key-2"))
	expect(t, err == nil, fmt.Sprint("CreateSymmetricKey: ", err))

	// Sent with what a request is sent with besides its fields.
	call := &kmipkit.CallOptions{Asynchronous: kmipkit.AsynchronousIndicatorProhibited}
	var response kmipkit.GetResponse
	expect(t, client.SendWith(ctx, kmipkit.NewGetRequest(other.UniqueIdentifier), &response, call) == nil &&
		response.UniqueIdentifier == other.UniqueIdentifier, "SendWith")

	// The round trips of the shortcuts the test server carries out.
	stateOf := func(id kmipkit.ID) kmipkit.State {
		var read kmipkit.GetAttributesResponse
		err := client.SendWith(ctx, kmipkit.NewGetAttributesRequest(id, kmipkit.WithAttributeReference(kmipkit.TagState)),
			&read, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
		state, _ := read.Attributes.Get(kmipkit.TagState).AsEnumeration()
		expect(t, err == nil, fmt.Sprint("the state: ", err))
		return kmipkit.State(state)
	}
	contactsOf := func(id kmipkit.ID) []string {
		var read kmipkit.GetAttributesResponse
		err := client.SendWith(ctx, kmipkit.NewGetAttributesRequest(id, kmipkit.WithAttributeReference(kmipkit.TagContactInformation)),
			&read, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
		expect(t, err == nil, fmt.Sprint("the contacts: ", err))
		var texts []string
		for i := range read.Attributes.Len() {
			if item := read.Attributes.At(i); item.Tag == kmipkit.TagContactInformation {
				text, _ := item.AsText()
				texts = append(texts, text)
			}
		}
		return texts
	}
	contact := func(text string) *kmipkit.Item { return kmipkit.Text(kmipkit.TagContactInformation, text) }

	// register(object).name(...), then locate().name(...).
	bits := int32(256)
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeRaw,
		KeyMaterial: bytes.Repeat([]byte{0x5A}, 32), CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength: &bits}}
	registered, err := client.Register(ctx, kmipkit.NewRegisterRequest(key, kmipkit.WithName("go-registered"),
		kmipkit.WithUsage(encryptDecrypt)))
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName("go-registered"), kmipkit.WithMaximumItems(5)))
	expect(t, err == nil && len(found.UniqueIdentifiers) == 1 && found.UniqueIdentifiers[0] == registered.UniqueIdentifier,
		fmt.Sprint("locate: ", err))

	// activate(id).
	expect(t, stateOf(id) == kmipkit.StatePreActive, "pre-active")
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(id))
	expect(t, err == nil && stateOf(id) == kmipkit.StateActive, fmt.Sprint("activate: ", err))

	// encrypt(id, data), decrypt(id, what it gave), with the key
	// registered, once active: a new key is Pre-Active, and KMIP refuses to
	// encrypt with it. The test server's cipher is a XOR with the key.
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(registered.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("activate the registered key: ", err))
	gcm := kmipkit.CryptographicParameters{BlockCipherMode: kmipkit.BlockCipherModeGCM, TagLength: ptr[int32](16)}
	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(registered.UniqueIdentifier, []byte("pay 100"), kmipkit.WithParameters(gcm),
		kmipkit.WithIV(make([]byte, 12)), kmipkit.WithAdditionalData([]byte("aad"))))
	expect(t, err == nil && len(encrypted.Data) == 7 && !bytes.Equal(encrypted.Data, []byte("pay 100")), fmt.Sprint("encrypt: ", err))
	if err == nil {
		decrypted, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(registered.UniqueIdentifier, encrypted.Data, kmipkit.WithParameters(gcm),
			kmipkit.WithIV(make([]byte, 12)), kmipkit.WithAdditionalData([]byte("aad")), kmipkit.WithTag(make([]byte, 16))))
		expect(t, err == nil && bytes.Equal(decrypted.Data, []byte("pay 100")), fmt.Sprint("decrypt: ", err))
	}

	// add_attribute, modify_attribute(...).replacing(...), set_attribute,
	// delete_attribute(id, tag).
	_, err = client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, contact("a@example.com")))
	expect(t, err == nil && reflect.DeepEqual(contactsOf(id), []string{"a@example.com"}), fmt.Sprint("add: ", err))
	_, err = client.ModifyAttribute(ctx, kmipkit.NewModifyAttributeRequest(id, contact("b@example.com"),
		kmipkit.WithReplacing(contact("a@example.com"))))
	expect(t, err == nil && reflect.DeepEqual(contactsOf(id), []string{"b@example.com"}), fmt.Sprint("modify: ", err))
	_, err = client.SetAttribute(ctx, kmipkit.NewSetAttributeRequest(id, contact("c@example.com")))
	expect(t, err == nil && reflect.DeepEqual(contactsOf(id), []string{"c@example.com"}), fmt.Sprint("set: ", err))
	_, err = client.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, kmipkit.TagContactInformation))
	expect(t, err == nil && len(contactsOf(id)) == 0, fmt.Sprint("delete: ", err))

	// A vendor's attribute, asked for and deleted by its Attribute Reference.
	tiersOf := func(id kmipkit.ID) []string {
		var read kmipkit.GetAttributesResponse
		err := client.SendWith(ctx, kmipkit.NewGetAttributesRequest(id, kmipkit.WithAttributeReference(tierReference())),
			&read, &kmipkit.CallOptions{UnreadableAttributes: kmipkit.UnreadableAttributesKeep})
		expect(t, err == nil, fmt.Sprint("the tiers: ", err))
		var texts []string
		for i := range read.Attributes.Len() {
			if item := read.Attributes.At(i); item.Tag == kmipkit.TagAttribute {
				text, _ := item.Child(kmipkit.TagAttributeValue).AsText()
				texts = append(texts, text)
			}
		}
		return texts
	}
	tier := kmipkit.Structure(kmipkit.TagAttribute,
		kmipkit.Text(kmipkit.TagVendorIdentification, "example"),
		kmipkit.Text(kmipkit.TagAttributeName, "tier"),
		kmipkit.Text(kmipkit.TagAttributeValue, "gold"))
	_, err = client.AddAttribute(ctx, kmipkit.NewAddAttributeRequest(id, tier))
	expect(t, err == nil && reflect.DeepEqual(tiersOf(id), []string{"gold"}), fmt.Sprint("add a vendor's attribute: ", err))
	_, err = client.DeleteAttribute(ctx, kmipkit.NewDeleteAttributeRequest(id, tierReference()))
	expect(t, err == nil && len(tiersOf(id)) == 0, fmt.Sprint("delete a vendor's attribute: ", err))

	// revoke(id, reason).
	reason := kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}
	_, err = client.Revoke(ctx, kmipkit.NewRevokeRequest(id, reason))
	expect(t, err == nil && stateOf(id) == kmipkit.StateDeactivated, fmt.Sprint("revoke: ", err))
	_, err = client.Retire(ctx, registered.UniqueIdentifier, reason)
	expect(t, err == nil, fmt.Sprint("retire the registered key: ", err))

	// re_key(id) and re_key_key_pair(id), which is of no pair here.
	var rekeyed kmipkit.ReKeyResponse
	err = client.Send(ctx, kmipkit.NewReKeyRequest(id, kmipkit.WithName("go-rekeyed")), &rekeyed)
	expect(t, err == nil && rekeyed.UniqueIdentifier != id, fmt.Sprint("re-key: ", err))
	_, err = client.Destroy(ctx, kmipkit.NewDestroyRequest(rekeyed.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("destroy the new key: ", err))
	var noPair *kmipkit.Error
	err = client.Send(ctx, kmipkit.NewReKeyKeyPairRequest(id), nil)
	expect(t, errors.As(err, &noPair) && noPair.ResultReason == kmipkit.ResultReasonInvalidObjectType,
		fmt.Sprint("re-key of no pair: ", err))

	// The operations the test server does not carry out: it read each
	// message, and says so.
	for _, request := range []kmipkit.Request{
		must(kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign, kmipkit.WithKeyPairName("go-signing", "go-verifying"),
			kmipkit.WithKeyPairUsage(signOnly, verifyOnly))),
		kmipkit.NewCertifyRequest(id, kmipkit.WithName("go-certificate")),
		kmipkit.NewSignRequest(id, []byte("data"), kmipkit.WithFirstPart()),
		kmipkit.NewSignatureVerifyRequest(id, []byte("data"), []byte("signature"), kmipkit.WithLastPart()),
		kmipkit.NewMACRequest(id, []byte("data")),
		kmipkit.NewMACVerifyRequest(id, []byte("data"), []byte("mac"), kmipkit.WithNextPart([]byte("c"))),
	} {
		err := client.Send(ctx, request, nil)
		var failure *kmipkit.Error
		expect(t, errors.As(err, &failure) && failure.ResultReason == kmipkit.ResultReasonOperationNotSupported,
			fmt.Sprint(request.Op(), ": ", err))
	}

	// A batch of requests the shortcuts built.
	batch := client.NewBatch()
	var made kmipkit.CreateResponse
	var gone, goneToo kmipkit.DestroyResponse
	first := added(batch.Add(must(kmipkit.NewAESKeyRequest(256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-batch"))), &made))
	second := added(batch.Add(kmipkit.NewDestroyRequest(kmipkit.PlaceholderID(kmipkit.UniqueIdentifierIDPlaceholder)), &gone))
	third := added(batch.Add(kmipkit.NewDestroyRequest(id), &goneToo))
	results, err := batch.Send(ctx)
	expect(t, err == nil && results.Err(first) == nil && results.Err(second) == nil && results.Err(third) == nil, fmt.Sprint("batch: ", err))
	expect(t, made.UniqueIdentifier.Text != "" && made.UniqueIdentifier == gone.UniqueIdentifier && goneToo.UniqueIdentifier == id,
		"the batch's objects")

	// Through a pool, whose methods lend a connection for the call.
	ofPool := s.options()
	ofPool.Version = kmipkit.Version21
	pool, err := kmipkit.NewPool(ofPool, 1)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()
	// Validated and previewed through the pool as through a client.
	request := must(kmipkit.NewAESKeyRequest(192, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-pool")))
	expect(t, pool.ValidateRequest(request, nil) == nil, "pool.ValidateRequest")
	preview, err := pool.PreviewRequest(request, nil)
	expect(t, err == nil && strings.Contains(preview, "go-shortcut-pool"), fmt.Sprint("pool.PreviewRequest: ", err))
	var failure *kmipkit.Error
	err = pool.ValidateRequest(kmipkit.NewGetRequest(kmipkit.NameID("k")), nil)
	expect(t, errors.As(err, &failure) && failure.NothingWasSent, fmt.Sprint("a name is KMIP 3.0: ", err))
	_, err = pool.PreviewRequest(nil, nil)
	expect(t, err != nil, "no request")
	expect(t, pool.Idle() == 0, "no connection was opened")
	pooled, err := pool.CreateAESKey(ctx, 192, kmipkit.KeyPurposeEncrypt, kmipkit.WithName("go-shortcut-pool"))
	expect(t, err == nil, fmt.Sprint("pool.CreateAESKey: ", err))
	if err == nil {
		_, err = pool.Destroy(ctx, kmipkit.NewDestroyRequest(pooled.UniqueIdentifier))
		expect(t, err == nil, fmt.Sprint("pool.Destroy: ", err))
	}
	_, err = pool.Destroy(ctx, kmipkit.NewDestroyRequest(other.UniqueIdentifier))
	expect(t, err == nil, fmt.Sprint("destroy: ", err))
}

// The starts of docs/rust/shortcuts.md marked "all", by their Rust name, and
// their names in Go; the refinements marked "all", by theirs.
var (
	goStarts = map[string][]string{
		"create":                 {"NewCreateRequest"},
		"create_symmetric_key":   {"NewSymmetricKeyRequest", "operations.CreateSymmetricKey"},
		"create_key_pair":        {"NewCreateKeyPairRequest"},
		"create_aes_key":         {"NewAESKeyRequest", "operations.CreateAESKey"},
		"create_hmac_key":        {"NewHMACKeyRequest", "operations.CreateHMACKey"},
		"create_rsa_key_pair":    {"NewRSAKeyPairRequest", "operations.CreateRSAKeyPair"},
		"create_ec_key_pair":     {"NewECKeyPairRequest", "operations.CreateECKeyPair"},
		"create_key_pair_of":     {"NewKeyPairOfRequest", "operations.CreateKeyPairOf"},
		"register":               {"NewRegisterRequest"},
		"register_symmetric_key": {"NewSymmetricKeyRegisterRequest", "operations.RegisterSymmetricKey"},
		"register_private_key":   {"NewPrivateKeyRegisterRequest", "operations.RegisterPrivateKey"},
		"register_public_key":    {"NewPublicKeyRegisterRequest", "operations.RegisterPublicKey"},
		"register_certificate":   {"NewCertificateRegisterRequest", "operations.RegisterCertificate"},
		"locate":                 {"NewLocateRequest"},
		"get":                    {"NewGetRequest"},
		"get_attributes":         {"NewGetAttributesRequest"},
		"activate":               {"NewActivateRequest"},
		"revoke":                 {"NewRevokeRequest"},
		"destroy":                {"NewDestroyRequest"},
		"add_attribute":          {"NewAddAttributeRequest"},
		"set_attribute":          {"NewSetAttributeRequest"},
		"modify_attribute":       {"NewModifyAttributeRequest"},
		"delete_attribute":       {"NewDeleteAttributeRequest"},
		"re_key":                 {"NewReKeyRequest"},
		"re_key_key_pair":        {"NewReKeyKeyPairRequest"},
		"certify":                {"NewCertifyRequest"},
		"encrypt":                {"NewEncryptRequest"},
		"decrypt":                {"NewDecryptRequest"},
		"sign":                   {"NewSignRequest"},
		"signature_verify":       {"NewSignatureVerifyRequest"},
		"mac":                    {"NewMACRequest"},
		"mac_verify":             {"NewMACVerifyRequest"},
	}
	goRefinements = map[string]string{
		"name":                   "WithName",
		"attribute":              "WithAttribute",
		"usage":                  "WithUsage",
		"usage(private, public)": "WithKeyPairUsage",
		"active":                 "WithActive",
		"private_key_attribute":  "WithPrivateKeyAttribute",
		"public_key_attribute":   "WithPublicKeyAttribute",
		"maximum_items":          "WithMaximumItems",
		"offset_items":           "WithOffsetItems",
		"key_format":             "WithKeyFormat",
		"key_wrap_type":          "WithKeyWrapType",
		"key_compression":        "WithKeyCompression",
		"wrapped_with":           "WithWrapping",
		"attribute(tag)":         "WithAttributeReference",
		"compromised_at":         "WithCompromisedAt",
		"replacing":              "WithReplacing",
		"parameters":             "WithParameters",
		"iv":                     "WithIV",
		"additional_data":        "WithAdditionalData",
		"tag":                    "WithTag",
		"first_part":             "WithFirstPart",
		"next_part":              "WithNextPart",
		"last_part":              "WithLastPart",
	}
)

// TestShortcutsParity checks that every start docs/rust/shortcuts.md marks
// "all" has its constructor here, that each says the Rust call it is, and
// that docs/go/shortcuts.md has a row for each start and refinement.
func TestShortcutsParity(t *testing.T) {
	contract := readPage(t, "docs/rust/shortcuts.md")
	_, starts, _ := strings.Cut(contract, "\n## Starting calls\n")
	starts, _, _ = strings.Cut(starts, "\n## ")
	row := regexp.MustCompile("(?m)^\\| `([a-z_]+)\\(([^`]*)\\)` \\|.*\\| all \\|$")
	var all []string
	for _, m := range row.FindAllStringSubmatch(starts, -1) {
		all = append(all, m[1])
	}
	if len(all) != 32 {
		t.Fatalf("docs/rust/shortcuts.md marks %d starts \"all\", not 32: %v", len(all), all)
	}

	// The doc comment of each name, read from the files that have them.
	comments := map[string]string{}
	for _, file := range []string{"shortcuts.go", "keys.go", "files.go"} {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range parsed.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Doc != nil {
				name := function.Name.Name
				if function.Recv != nil {
					name = "operations." + name
				}
				comments[name] = function.Doc.Text()
			}
		}
	}
	page := readPage(t, "docs/go/shortcuts.md")
	for _, rust := range all {
		goNames, ok := goStarts[rust]
		if !ok {
			t.Errorf("the start %s has no name in Go", rust)
			continue
		}
		for _, goName := range goNames {
			comment, ok := comments[goName]
			if !ok {
				t.Errorf("%s (Rust %s) is not in shortcuts.go nor in keys.go", goName, rust)
				continue
			}
			if !strings.Contains(comment, "Rust: `client."+rust+"(") {
				t.Errorf("the comment of %s does not name client.%s", goName, rust)
			}
			member := goName[strings.LastIndex(goName, ".")+1:]
			if !regexp.MustCompile("(?m)^\\| `" + rust + "\\(.*[`.]" + member + "\\(").MatchString(page) {
				t.Errorf("docs/go/shortcuts.md has no row for %s with %s", rust, member)
			}
		}
	}
	expect(t, len(goStarts) == len(all), "no start in Go that is not in docs/rust/shortcuts.md")
	for rust, goName := range goRefinements {
		comment, ok := comments[goName]
		method, _, _ := strings.Cut(rust, "(")
		expect(t, ok && strings.Contains(comment, "Rust: `."+method+"("), fmt.Sprintf("%s (Rust .%s)", goName, rust))
		expect(t, regexp.MustCompile("(?m)^\\| `\\."+regexp.QuoteMeta(rust)).MatchString(page) &&
			strings.Contains(page, "`kmipkit."+goName+"("), "docs/go/shortcuts.md has a row for ."+rust)
	}
}

// TestShortcutsOptionsAreTyped compiles a program that gives options to
// requests they do not refine: each must be refused by the compiler.
func TestShortcutsOptionsAreTyped(t *testing.T) {
	binding, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	wrong := []string{
		`kmipkit.NewGetRequest(id, kmipkit.WithIV(nil))`,
		`kmipkit.NewLocateRequest(kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt))`,
		`kmipkit.NewEncryptRequest(id, nil, kmipkit.WithTag(nil))`,
		`kmipkit.NewSignRequest(id, nil, kmipkit.WithAdditionalData(nil))`,
		`kmipkit.NewCreateRequest(kmipkit.ObjectTypeSymmetricKey, kmipkit.WithKeyPairUsage(0, 0))`,
		`kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign, kmipkit.WithUsage(0))`,
		`kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.KeyPurposeSign, kmipkit.WithName("x"))`,
		`kmipkit.NewRevokeRequest(id, nil, kmipkit.WithName("x"))`,
		`kmipkit.NewDeleteAttributeRequest(id, "Name")`,
	}
	program := "package main\n\nimport kmipkit \"github.com/garaguv/KMIPKit/bindings/go\"\n\nfunc main() {\n\tid := kmipkit.TextID(\"k\")\n"
	for _, line := range wrong {
		to := "\t_ = "
		if strings.Contains(line, "CreateKeyPair") {
			to = "\t_, _ = "
		}
		program += to + line + "\n"
	}
	program += "}\n"
	files := map[string]string{
		"go.mod": "module wrong\n\ngo 1.26.0\n\nrequire github.com/garaguv/KMIPKit/bindings/go v0.0.0\n\n" +
			"replace github.com/garaguv/KMIPKit/bindings/go => " + filepath.ToSlash(binding) + "\n",
		"main.go": program,
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	build := goCommand(t, dir, "-mod=mod", "build", "-o", os.DevNull, ".")
	out, err := build.CombinedOutput()
	if err == nil {
		t.Fatal("options given to requests they do not refine compiled")
	}
	for n := range wrong {
		if !strings.Contains(string(out), fmt.Sprintf("main.go:%d:", 7+n)) {
			t.Errorf("line %d (%s) compiled:\n%s", 7+n, wrong[n], out)
		}
	}
	// What docs/go/troubleshooting.md and docs/go/shortcuts.md show, in
	// the words every Go uses.
	if !strings.Contains(string(out), "kmipkit.CipherOption does not implement kmipkit.GetOption (missing method applyGet)") {
		t.Errorf("the compiler says something else than the guide shows:\n%s", out)
	}
}

// TestAUsageOfBothKeysSaidAgain says it in the place where another was: the last
// one said is that of the pair, whatever is after it in the list.
func TestAUsageOfBothKeysSaidAgain(t *testing.T) {
	const sign, verify = kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify
	usage := func(bits kmipkit.CryptographicUsageMask) kmipkit.AttributeOption {
		return kmipkit.WithAttribute(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, bits))
	}
	made := func(options ...kmipkit.CreateKeyPairOption) *kmipkit.CreateKeyPairRequest {
		return must(kmipkit.NewRSAKeyPairRequest(2048, kmipkit.KeyPurposeSign, options...))
	}
	both := made(usage(sign), kmipkit.WithActive(), kmipkit.WithKeyPairUsage(sign, verify), usage(sign|verify))
	expect(t, both.PrivateKeyAttributes == nil && both.PublicKeyAttributes == nil, "a key has a usage of its own")
	date := kmipkit.WithAttribute(kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(1000, 0)))
	own := made(kmipkit.WithActive(), usage(sign), kmipkit.WithKeyPairUsage(sign, verify), date)
	expect(t, own.PrivateKeyAttributes != nil && own.PublicKeyAttributes != nil, "a date took the usage of the keys away")
}
