package main

// What a product adds to KMIP, the one that --vendor names: here what no other
// check is near to. The rows of its algorithms are where those of KMIP are, in
// checks_algorithms.go, checks_objects.go and checks_operations.go.
//
// The cases in files (docs/vendor-cases.md) are only of the program in Rust.

import (
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

func checksVendor(s *session) {
	// [vendor-cosmian/vendor-attribute-tag/set-read-and-located]
	// The tag of Cosmian KMS is an attribute of a vendor: it is written, read by its name, and
	// Locate finds the key by its value.
	// KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Locate (6.1.27 in 2.0, 6.1.28
	// in 2.1, 6.1.34 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="AddAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <NewAttribute>
	//       <Attribute>
	//         <VendorIdentification type="TextString" value="cosmian"/>
	//         <AttributeName type="TextString" value="tag"/>
	//         <AttributeValue type="TextString" value="[&quot;$NAME_0&quot;]"/>
	//       </Attribute>
	//     </NewAttribute>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Vendor Attribute: tag", "set, read and located by",
		"Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its name; "+
			"Locate, by its value, which must find the key and nothing else",
		vendorTagSet)
	// [vendor-cosmian/vendor-attribute-tag/deleted]
	// The tag of Cosmian KMS is deleted by its name: it is not read any more, and Locate finds
	// nothing by it.
	// KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Delete Attribute (6.1.13 in
	// 2.0 and 2.1, 6.1.18 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeleteAttribute"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference>
	//       <VendorIdentification type="TextString" value="cosmian"/>
	//       <AttributeName type="TextString" value="tag"/>
	//     </AttributeReference>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Vendor Attribute: tag", "deleted",
		"Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its name; "+
			"Get Attributes, by its name, and Locate, by its value, which must find nothing",
		vendorTagDeleted)
	// [vendor-cosmian/opaque-data-type-vendor]
	// An object with the type of opaque data of Cosmian KMS is given back the same.
	// KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="OpaqueObject"/>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <OpaqueObject>
	//       <OpaqueDataType type="Enumeration" value="0x80123456"/>
	//       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
	//     </OpaqueObject>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Opaque Data Type: Vendor", "100 bytes",
		"Register (Opaque Object, Opaque Data Type 0x80123456); Get", vendorOpaque)
	for _, curve := range []vendorCurve{
		{kmipkit.CryptographicAlgorithmEd25519, 256, cosmian.RecommendedCurveCurveEd25519},
		{kmipkit.CryptographicAlgorithmEd448, 456, cosmian.RecommendedCurveCurveEd448},
	} {
		// [vendor-cosmian/curve]
		// The public key says the curve of the pair, with the value that Cosmian KMS adds to those
		// of KMIP.
		// It makes 2 checks: Ed25519 | Ed448.
		// KMIP: Cryptographic Domain Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0); Recommended
		// Curve Enumeration (11.44 in 2.0, 11.45 in 2.1, 11.47 in 3.0).
		// It sends, in KMIP 2.1, for Ed25519:
		//   <Operation type="Enumeration" value="GetAttributes"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <AttributeReference type="Enumeration" value="CryptographicDomainParameters"/>
		//   </RequestPayload>
		s.check(areaVendorCosmian, "Recommended Curve: Curve Ed25519 and Curve Ed448",
			enumName(kmipkit.TagCryptographicAlgorithm, uint32(curve.algorithm)),
			"Create Key Pair; Get Attributes (Cryptographic Domain Parameters) of the public key",
			vendorCurveOf(curve))
	}
	for _, row := range []string{"Those of the product", "Those of --vendor-cases"} {
		s.notRun(areaVendorCases, row, "every case", "the requests of the cases", "only the program in Rust")
	}
}

// jsonTag is the value of Cosmian's tag: a JSON array of texts.
func jsonTag(tag string) string { return `["` + tag + `"]` }

// tagged is a new key with a tag that no other object has, and the tag.
func (s *session) tagged() (id, tag string, ok bool) {
	tag = s.newName()
	id, ok = s.createAES(256, cipherUsage)
	if !ok {
		return id, tag, false
	}
	attribute, err := kmipkit.VendorAttributeItem(cosmian.AttributeTag, jsonTag(tag))
	if err != nil {
		return id, tag, s.failStep("Add Attribute", err)
	}
	return id, tag, s.addAttribute(id, attribute)
}

// tagOf is the tag of an object as the server gives it; empty if it has none.
func (s *session) tagOf(id string) (string, bool) {
	answer := &kmipkit.GetAttributesResponse{}
	if !s.send("Get Attributes", kmipkit.NewGetAttributesRequest(kmipkit.TextID(id),
		kmipkit.WithAttributeReference(cosmian.AttributeTag)), answer) {
		return "", false
	}
	value, _ := answer.Attributes.VendorAttribute(cosmian.AttributeTag).AsText()
	return value, true
}

func (s *session) withTheTag(tag string) ([]kmipkit.ID, bool) {
	found, ok := s.locate(kmipkit.NewAttributes().AddVendorAttribute(cosmian.AttributeTag, jsonTag(tag)), nil, nil)
	return found.UniqueIdentifiers, ok
}

func vendorTagSet(s *session) bool {
	id, tag, ok := s.tagged()
	if !ok {
		return false
	}
	read, ok := s.tagOf(id)
	if !ok || !s.ensure(strings.Contains(read, tag), "Get Attributes returned %s, without the tag %s", read, tag) {
		return false
	}
	found, ok := s.withTheTag(tag)
	return ok && s.ensure(len(found) == 1 && found[0].Text == id,
		"Locate by the tag found %d objects, and not the key alone", len(found))
}

func vendorTagDeleted(s *session) bool {
	id, tag, ok := s.tagged()
	if !ok || !s.send("Delete Attribute", kmipkit.NewDeleteAttributeRequest(kmipkit.TextID(id), cosmian.AttributeTag),
		&kmipkit.DeleteAttributeResponse{}) {
		return false
	}
	read, ok := s.tagOf(id)
	if !ok || !s.ensure(!strings.Contains(read, tag), "Get Attributes returned %s after Delete Attribute", read) {
		return false
	}
	found, ok := s.withTheTag(tag)
	return ok && s.ensure(len(found) == 0, "Locate by the tag finds the key after Delete Attribute")
}

func vendorOpaque(s *session) bool {
	object := kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, cosmian.OpaqueDataTypeVendor),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, kitBytes(21, 100)))
	id, ok := s.register(object, nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	return ok && s.ensure(itemEqual(got, object), "Get returned %s", describe(got))
}

type vendorCurve struct {
	algorithm kmipkit.CryptographicAlgorithm
	bits      int32
	curve     kmipkit.RecommendedCurve
}

func vendorCurveOf(wanted vendorCurve) checkBody {
	return func(s *session) bool {
		_, public, ok := s.keyPair(wanted.algorithm, wanted.bits, 0, kmipkit.CryptographicUsageMaskSign,
			kmipkit.CryptographicUsageMaskVerify)
		if !ok {
			return false
		}
		found, ok := s.attribute(public, kmipkit.TagCryptographicDomainParameters)
		if !ok {
			return false
		}
		curve := childEnumeration(found, kmipkit.TagRecommendedCurve)
		return s.ensure(curve != 0, "the public key has no Recommended Curve") &&
			s.ensure(kmipkit.RecommendedCurve(curve) == wanted.curve, "the Recommended Curve is %s",
				enumName(kmipkit.TagRecommendedCurve, curve))
	}
}
