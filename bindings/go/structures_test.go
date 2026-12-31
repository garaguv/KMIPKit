package kmipkit_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

// recordingTransport keeps the message it is given and answers nothing:
// what a request puts on the wire, read back with Decode.
type recordingTransport struct{ sent *[]byte }

func (r recordingTransport) Exchange(message []byte) ([]byte, error) {
	*r.sent = append([]byte(nil), message...)
	return nil, errors.New("recorded, not sent")
}

// sentPayload is the Request Payload a request puts on the wire in version.
func sentPayload(t *testing.T, version kmipkit.Version, request kmipkit.Request) *kmipkit.Item {
	t.Helper()
	var sent []byte
	client, err := kmipkit.ClientOver(recordingTransport{&sent}, version)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.ValidateRequest(request, nil); err != nil {
		t.Fatalf("%T is not valid in %v: %v", request, version, err)
	}
	_ = client.Send(ctx, request, kmipkit.NewResponse(request.Op()))
	if sent == nil {
		t.Fatalf("%T was not sent", request)
	}
	message, err := kmipkit.Decode(kmipkit.EncodingTTLV, sent)
	if err != nil {
		t.Fatal(err)
	}
	payload := message.Find(kmipkit.TagRequestPayload)
	if payload == nil {
		t.Fatalf("no payload in %v", message)
	}
	return payload
}

func text(item *kmipkit.Item) string {
	value, _ := item.AsText()
	return value
}

func enumeration(item *kmipkit.Item) uint32 {
	value, _ := item.AsEnumeration()
	return value
}

func TestNameIsSentInTheFormOfTheVersion(t *testing.T) {
	name := kmipkit.Name("backups")
	expect(t, name != nil && name.Tag == kmipkit.TagName && name.Type == kmipkit.ItemTypeStructure,
		"Name is the structure of KMIP 2.x: "+name.String())
	expect(t, text(name.Child(kmipkit.TagNameValue)) == "backups" &&
		enumeration(name.Child(kmipkit.TagNameType)) == uint32(kmipkit.NameTypeUninterpretedTextString),
		"Name has its value and its type: "+name.String())

	request := &kmipkit.AddAttributeRequest{UniqueIdentifier: kmipkit.TextID("k"), NewAttribute: name}
	in21 := sentPayload(t, kmipkit.Version21, request).Find(kmipkit.TagName)
	expect(t, in21 != nil && in21.Type == kmipkit.ItemTypeStructure, "a Name in KMIP 2.1 is a structure")
	in30 := sentPayload(t, kmipkit.Version30, request).Find(kmipkit.TagName)
	expect(t, in30 != nil && in30.Type == kmipkit.ItemTypeTextString && in30.Text == "backups",
		"a Name in KMIP 3.0 is a Text String")

	expect(t, kmipkit.Name("a\x00b") == nil, "a Name with a zero byte is an error")
}

// fails is whether the structure cannot be written.
func fails(structure kmipkit.ItemSource) bool {
	_, err := structure.ToItem()
	return err != nil
}

func TestRevocationReason(t *testing.T) {
	reason := must(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeKeyCompromise, Message: "lost"}.ToItem())
	expect(t, reason != nil && reason.Tag == kmipkit.TagRevocationReason, "a Revocation Reason")
	expect(t, enumeration(reason.Child(kmipkit.TagRevocationReasonCode)) ==
		uint32(kmipkit.RevocationReasonCodeKeyCompromise), "its code: "+reason.String())
	expect(t, text(reason.Child(kmipkit.TagRevocationMessage)) == "lost", "its message: "+reason.String())
	bare := must(kmipkit.RevocationReason{Code: kmipkit.RevocationReasonCodeCessationOfOperation}.ToItem())
	expect(t, bare != nil && bare.Child(kmipkit.TagRevocationMessage) == nil, "no message when it is empty")
	expect(t, fails(kmipkit.RevocationReason{}), "no code")

	payload := sentPayload(t, kmipkit.Version21,
		&kmipkit.RevokeRequest{UniqueIdentifier: kmipkit.TextID("k"), RevocationReason: reason})
	expect(t, payload.Find(kmipkit.TagRevocationMessage) != nil, "Revoke sends the reason")
}

func TestCryptographicParameters(t *testing.T) {
	ivLength, randomIV := int32(12), true
	parameters := must(kmipkit.CryptographicParameters{
		BlockCipherMode:        kmipkit.BlockCipherModeGCM,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		RandomIV:               &randomIV,
		IVLength:               &ivLength,
		PSource:                []byte{1, 2},
	}.ToItem())
	expect(t, parameters != nil && parameters.Tag == kmipkit.TagCryptographicParameters &&
		len(parameters.Items) == 5, "five fields: "+parameters.String())
	expect(t, enumeration(parameters.Child(kmipkit.TagBlockCipherMode)) == uint32(kmipkit.BlockCipherModeGCM),
		"its mode: "+parameters.String())
	length, _ := parameters.Child(kmipkit.TagIVLength).AsInteger()
	expect(t, length == 12, "its IV length: "+parameters.String())
	random, _ := parameters.Child(kmipkit.TagRandomIV).AsBoolean()
	expect(t, random, "Random IV: "+parameters.String())
	empty := must(kmipkit.CryptographicParameters{}.ToItem())
	expect(t, empty != nil && len(empty.Items) == 0, "nothing set, nothing written: "+empty.String())

	payload := sentPayload(t, kmipkit.Version21, &kmipkit.EncryptRequest{
		UniqueIdentifier: kmipkit.TextID("k"), CryptographicParameters: parameters,
		Data: kmipkit.DataBytes([]byte("x"))})
	expect(t, payload.Find(kmipkit.TagIVLength) != nil, "Encrypt sends the parameters")

	// A field of KMIP 3.0 cannot be sent in 2.1.
	client, err := kmipkit.ClientOver(noTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = client.ValidateRequest(&kmipkit.EncryptRequest{UniqueIdentifier: kmipkit.TextID("k"),
		CryptographicParameters: must(kmipkit.CryptographicParameters{Deterministic: &randomIV}.ToItem()),
		Data:                    kmipkit.DataBytes([]byte("x"))}, nil)
	var failure *kmipkit.Error
	expect(t, errors.As(err, &failure) && failure.NotInVersion, "Deterministic in KMIP 2.1")
}

func TestCryptographicDomainParameters(t *testing.T) {
	parameters := must(kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}.ToItem())
	expect(t, parameters != nil && parameters.Tag == kmipkit.TagCryptographicDomainParameters &&
		len(parameters.Items) == 1, "the curve alone: "+parameters.String())
	payload := sentPayload(t, kmipkit.Version21, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmECDSA)).
			Add(parameters)})
	expect(t, payload.Find(kmipkit.TagRecommendedCurve) != nil, "Create Key Pair sends the curve")
}

func TestObjectsForRegister(t *testing.T) {
	material := kmipkit.Secret(bytes.Repeat([]byte{7}, 32))
	bits := int32(256)
	block := kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            material,
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}
	key := must(kmipkit.SymmetricKey{KeyBlock: block}.ToItem())
	expect(t, key != nil && key.Tag == kmipkit.TagSymmetricKey, "a Symmetric Key")
	got, _ := key.Find(kmipkit.TagKeyMaterial).AsBytes()
	expect(t, bytes.Equal(got, material), "its key material")
	expect(t, enumeration(key.Find(kmipkit.TagKeyFormatType)) == uint32(kmipkit.KeyFormatTypeRaw), "its format")
	length, _ := key.Find(kmipkit.TagCryptographicLength).AsInteger()
	expect(t, length == 256, "its length")

	payload := sentPayload(t, kmipkit.Version21, &kmipkit.RegisterRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey, Object: key,
		Attributes: kmipkit.NewAttributes().AddName("registered", kmipkit.NameTypeUninterpretedTextString)})
	sentMaterial, _ := payload.Find(kmipkit.TagKeyMaterial).AsBytes()
	expect(t, bytes.Equal(sentMaterial, material), "Register sends the key")

	for _, object := range []struct {
		item *kmipkit.Item
		tag  kmipkit.Tag
	}{
		{must(kmipkit.PrivateKey{KeyBlock: block}.ToItem()), kmipkit.TagPrivateKey},
		{must(kmipkit.PublicKey{KeyBlock: block}.ToItem()), kmipkit.TagPublicKey},
		{must(kmipkit.SecretData{SecretDataType: kmipkit.SecretDataTypePassword, KeyBlock: kmipkit.KeyBlock{
			KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: kmipkit.Secret("hunter2")}}.ToItem()),
			kmipkit.TagSecretData},
		{must(kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509,
			CertificateValue: []byte{0x30, 0x00}}.ToItem()), kmipkit.TagCertificate},
	} {
		expect(t, object.item != nil && object.item.Tag == object.tag, "an object of tag "+object.tag.String())
	}

	expect(t, fails(kmipkit.KeyBlock{KeyMaterial: material}), "a key block without a format is an error")
	expect(t, fails(kmipkit.SymmetricKey{}), "a key without material is an error")
	expect(t, fails(kmipkit.SecretData{KeyBlock: block}), "secret data without a type is an error")
	expect(t, fails(kmipkit.Certificate{CertificateType: kmipkit.CertificateTypeX509}),
		"a certificate without a value is an error")
}

func TestProtocolVersions(t *testing.T) {
	old := kmipkit.Structure(kmipkit.TagProtocolVersion,
		kmipkit.Integer(kmipkit.TagProtocolVersionMajor, 1),
		kmipkit.Integer(kmipkit.TagProtocolVersionMinor, 4))
	version, ok := old.AsProtocolVersion()
	expect(t, ok && version.String() == "1.4", "a version the library does not speak: "+version.String())
	_, ok = kmipkit.Text(kmipkit.TagName, "2.1").AsProtocolVersion()
	expect(t, !ok, "a Text String is not a Protocol Version")

	s := needServer(t)
	client := s.connect(t, s.options())
	discovered, err := client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	versions := discovered.Versions()
	expect(t, len(versions) == len(discovered.ProtocolVersions) && len(versions) > 0, "every version read")
	found := false
	for _, v := range versions {
		found = found || v == client.Version()
	}
	expect(t, found, "the version of the connection is one of the server's")
}

func TestCosmianCertificateAttributes(t *testing.T) {
	tag, ok := kmipkit.VendorTag("Cosmian KMS", "CertificateAttributes")
	if !ok {
		t.Fatal("the library does not know Cosmian KMS's CertificateAttributes")
	}
	subject := cosmian.CertificateAttributes{SubjectCN: "backup-signer", SubjectC: "ES",
		IssuerDNQualifier: "q"}.Item()
	expect(t, subject != nil && subject.Tag == tag && len(subject.Items) == 24,
		"every field, the empty ones too: "+subject.String())
	expect(t, text(subject.Child(kmipkit.TagCertificateSubjectCN)) == "backup-signer" &&
		text(subject.Child(kmipkit.TagCertificateSubjectC)) == "ES" &&
		text(subject.Child(kmipkit.TagCertificateIssuerDNQualifier)) == "q", "the fields given")
	empty := subject.Child(kmipkit.TagCertificateSubjectO)
	expect(t, empty != nil && empty.Type == kmipkit.ItemTypeTextString && empty.Text == "", "an empty field")
	expect(t, cosmian.CertificateAttributes{SubjectCN: "a\x00"}.Item() == nil, "a zero byte")
}

// Required fields are checked by the library, the same for every binding,
// and named in Go.
func TestRequiredAndOptionalFields(t *testing.T) {
	client, err := kmipkit.ClientOver(noTransport{}, kmipkit.Version21)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	err = client.ValidateRequest(&kmipkit.CreateRequest{}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument) &&
		err.Error() == "KMIPKit: ObjectType: is required", "Create without ObjectType: "+errString(err))
	err = client.ValidateRequest(&kmipkit.RegisterRequest{ObjectType: kmipkit.ObjectTypeSymmetricKey}, nil)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), "Register without its object: "+errString(err))
	// KMIP 2.1 Table 220: without a Unique Identifier, Get is of the ID
	// Placeholder.
	expect(t, client.ValidateRequest(&kmipkit.GetRequest{}, nil) == nil, "Get without an identifier is KMIP")
}

// A value KMIP does not define (a vendor's, a later version's) is sent as
// given: only the server can say whether it knows it.
func TestUnknownEnumerationValuesAreSent(t *testing.T) {
	const unknown = 12345
	payload := sentPayload(t, kmipkit.Version21, &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectType(unknown),
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithm(unknown)))})
	expect(t, enumeration(payload.Find(kmipkit.TagObjectType)) == unknown, "the object type as given: "+payload.String())
	expect(t, enumeration(payload.Find(kmipkit.TagCryptographicAlgorithm)) == unknown,
		"the algorithm as given: "+payload.String())
}

func errString(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}

// A link is a Link in 2.x and the attribute of its kind in 3.0, and reads
// back the same.
func TestLinkAttribute(t *testing.T) {
	expect(t, kmipkit.LinkTag(kmipkit.LinkTypeReplacementObjectLink, kmipkit.Version21) == kmipkit.TagLink, "2.1")
	expect(t, kmipkit.LinkTag(kmipkit.LinkTypeReplacementObjectLink, kmipkit.Version30) == kmipkit.TagReplacementObjectLink, "3.0")
	expect(t, kmipkit.LinkTag(kmipkit.LinkTypeDerivedKeyLink, kmipkit.Version30) == kmipkit.TagDerivedObjectLink, "derived")
	for _, version := range []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30} {
		link, err := kmipkit.LinkAttribute(kmipkit.LinkTypeReplacementObjectLink, "new-key", version)
		expect(t, err == nil && link.Tag == kmipkit.LinkTag(kmipkit.LinkTypeReplacementObjectLink, version), fmt.Sprint(version, err))
		linkType, id, ok := link.Link()
		expect(t, ok && linkType == kmipkit.LinkTypeReplacementObjectLink && id == "new-key", fmt.Sprint("read back in ", version))
	}
	_, err := kmipkit.LinkAttribute(kmipkit.LinkTypeReplacementObjectLink, "key\x001", kmipkit.Version21)
	expect(t, errors.Is(err, kmipkit.StatusInvalidArgument), fmt.Sprint("an identifier with a zero byte: ", err))
	_, _, ok := kmipkit.Text(kmipkit.TagName, "x").Link()
	expect(t, !ok, "not a link")
}
