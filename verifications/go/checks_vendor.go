package main

// What a product adds to KMIP, the one that --vendor names: here what no other
// check is near to. The rows of its algorithms are where those of KMIP are, in
// checks_algorithms.go, checks_objects.go and checks_operations.go.
//
// The cases in files (docs/vendor-cases.md) are only of the program in Rust.

import (
	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

func checksVendor(s *session) {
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
