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
	s.check(areaVendorCosmian, "Vendor Attribute: tag", "set, read and located by",
		"Create (AES-256); Add Attribute (the Vendor Attribute); Get Attributes, by its name; "+
			"Locate, by its value, which must find the key and nothing else",
		vendorTagSet)
	s.check(areaVendorCosmian, "Vendor Attribute: tag", "deleted",
		"Create (AES-256); Add Attribute (the Vendor Attribute); Delete Attribute, by its name; "+
			"Get Attributes, by its name, and Locate, by its value, which must find nothing",
		vendorTagDeleted)
	s.check(areaVendorCosmian, "Opaque Data Type: Vendor", "100 bytes",
		"Register (Opaque Object, Opaque Data Type 0x80123456); Get", vendorOpaque)
	for _, curve := range []vendorCurve{
		{kmipkit.CryptographicAlgorithmEd25519, 256, cosmian.RecommendedCurveCurveEd25519},
		{kmipkit.CryptographicAlgorithmEd448, 456, cosmian.RecommendedCurveCurveEd448},
	} {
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
