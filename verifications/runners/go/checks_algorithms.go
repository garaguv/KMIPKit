package main

// Algorithms and modes: key generation, key pairs, encryption, signatures,
// MACs, hashes, key derivation and key wrapping.
//
// Wherever OpenSSL has the algorithm, the server's result is compared with
// what OpenSSL computes, in both directions.
//
// The counterpart of verifications/runners/c/checks_algorithms.c and
// verifications/runners/rust/src/checks/algorithms.rs: the same checks in the same
// order, with the same rows, variants and texts.

/*
#cgo pkg-config: libcrypto
#include <stdio.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

// The NID of the named curve of an EC key; NID_undef if it has none.
static int algorithms_curve_nid(EVP_PKEY *key)
{
    char name[80];
    size_t length = 0;
    int nid = NID_undef;
    if (EVP_PKEY_get_base_id(key) == EVP_PKEY_EC &&
        EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name,
                                       &length) == 1) {
        nid = OBJ_txt2nid(name);
    }
    ERR_clear_error();
    return nid;
}

// The first error OpenSSL recorded, as text; the queue is emptied.
static void algorithms_last_error(char *reason, size_t size)
{
    snprintf(reason, size, "%s", "no error was recorded");
    unsigned long code = ERR_get_error();
    if (code != 0) {
        ERR_error_string_n(code, reason, size);
    }
    ERR_clear_error();
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"slices"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
)

const (
	signUsage   = kmipkit.CryptographicUsageMaskSign
	verifyUsage = kmipkit.CryptographicUsageMaskVerify
)

// ---- Small helpers ------------------------------------------------------------

// sameBytes reports whether both are the same sequence of bytes; two empty
// ones are, nil or not (unlike bytesEqual, as the C verifier's same_bytes).
func sameBytes(a, b []byte) bool { return bytes.Equal(a, b) }

// baseID is OpenSSL's identifier of the type of a key (EVP_PKEY_RSA...).
func baseID(key pkey) int { return int(C.EVP_PKEY_get_base_id(key)) }

// clearOpenSSLErrors forgets what OpenSSL recorded of a failure this side
// expected.
func clearOpenSSLErrors() { C.ERR_clear_error() }

// validityText is a Validity Indicator of a response as the Rust verifier
// prints it.
func validityText(indicator kmipkit.ValidityIndicator) string {
	switch indicator {
	case 0:
		return "None"
	case kmipkit.ValidityIndicatorValid:
		return "Some(Valid)"
	case kmipkit.ValidityIndicatorInvalid:
		return "Some(Invalid)"
	case kmipkit.ValidityIndicatorUnknown:
		return "Some(Unknown)"
	}
	return fmt.Sprintf("Some(Unknown(0x%08x))", uint32(indicator))
}

// invalidOrRefused is what a check does when the server may either answer
// Invalid or refuse: sent is whether the request was answered. A refusal is
// noted, with what naming what was verified, and the check goes on.
func invalidOrRefused(s *session, sent bool, indicator kmipkit.ValidityIndicator, what string) bool {
	if sent {
		return s.ensure(indicator == kmipkit.ValidityIndicatorInvalid, "%s gives %s", what,
			validityText(indicator))
	}
	if !s.wasRefused() {
		return false
	}
	reason := s.refusalReason()
	s.forgive()
	s.note("%s is refused with %s instead of answered Invalid", what, reason)
	return true
}

// ---- Create -------------------------------------------------------------------

type generatedKey struct {
	row       string
	algorithm kmipkit.CryptographicAlgorithm
	bits      int32
	usage     kmipkit.CryptographicUsageMask
}

var generatedKeys = []generatedKey{
	{"AES-128", kmipkit.CryptographicAlgorithmAES, 128, cipherUsage},
	{"AES-192", kmipkit.CryptographicAlgorithmAES, 192, cipherUsage},
	{"AES-256", kmipkit.CryptographicAlgorithmAES, 256, cipherUsage},
	{"AES-512 (for XTS)", kmipkit.CryptographicAlgorithmAES, 512, cipherUsage},
	{"ChaCha20-256", kmipkit.CryptographicAlgorithmChaCha20, 256, cipherUsage},
	{"ChaCha20-Poly1305-256", kmipkit.CryptographicAlgorithmChaCha20Poly1305, 256, cipherUsage},
	{"HMAC-SHA1", kmipkit.CryptographicAlgorithmHMACSHA1, 160, macUsage},
	{"HMAC-SHA224", kmipkit.CryptographicAlgorithmHMACSHA224, 224, macUsage},
	{"HMAC-SHA256", kmipkit.CryptographicAlgorithmHMACSHA256, 256, macUsage},
	{"HMAC-SHA384", kmipkit.CryptographicAlgorithmHMACSHA384, 384, macUsage},
	{"HMAC-SHA512", kmipkit.CryptographicAlgorithmHMACSHA512, 512, macUsage},
	{"HMAC-SHA3-256", kmipkit.CryptographicAlgorithmHMACSHA3_256, 256, macUsage},
	{"HMAC-SHA3-512", kmipkit.CryptographicAlgorithmHMACSHA3_512, 512, macUsage},
	// The length the test cases of the standard give a three-key 3DES key
	// (SKFF-M-4-21 and the others of the kind).
	{"3DES-168", kmipkit.CryptographicAlgorithmTripleDES, 168, cipherUsage},
	{"Camellia-256", kmipkit.CryptographicAlgorithmCamellia, 256, cipherUsage},
	{"ARIA-256", kmipkit.CryptographicAlgorithmARIA, 256, cipherUsage},
	{"SM4-128", kmipkit.CryptographicAlgorithmSM4, 128, cipherUsage},
	{"Twofish-256", kmipkit.CryptographicAlgorithmTwofish, 256, cipherUsage},
}

func createAndGet(wanted generatedKey) checkBody {
	return func(s *session) bool {
		created := &kmipkit.CreateResponse{}
		if !s.send("Create", &kmipkit.CreateRequest{
			ObjectType: kmipkit.ObjectTypeSymmetricKey,
			Attributes: kmipkit.NewAttributes().
				Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, wanted.algorithm)).
				AddInteger(kmipkit.TagCryptographicLength, wanted.bits).
				Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, wanted.usage)).
				AddName(s.newName(), 0),
		}, created) {
			return false
		}
		id := created.UniqueIdentifier.Text
		s.track(id)

		key, ok := s.getBytes(id)
		if !ok || !s.ensure(keyBits(wanted.algorithm, len(key)) == wanted.bits, "the key has %d bits", len(key)*8) {
			return false
		}
		found, ok := s.attributes(id, kmipkit.TagCryptographicAlgorithm, kmipkit.TagCryptographicLength)
		if !ok {
			return false
		}
		algorithm := kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, wanted.algorithm)
		length := kmipkit.Integer(kmipkit.TagCryptographicLength, wanted.bits)
		return s.ensure(itemsContain(found, algorithm) && itemsContain(found, length),
			"the attributes are %s", itemsLine(found))
	}
}

func keyGeneration(s *session) {
	for _, key := range generatedKeys {
		sent := fmt.Sprintf("Create (Symmetric Key, %s, %d); Get; Get Attributes (Cryptographic Algorithm, "+
			"Cryptographic Length)",
			enumName(kmipkit.TagCryptographicAlgorithm, uint32(key.algorithm)), key.bits)
		// [key-generation/create]
		// The server makes a key of that algorithm: Get gives as many bytes as its length says, and
		// its attributes are those that were asked for.
		// It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
		// KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
		// Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
		// It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
		// CryptographicLength, CryptographicUsageMask):
		//   <Operation type="Enumeration" value="Create"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="128"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaKeyGeneration, key.row, "Create and Get", sent, createAndGet(key))
	}
}

// ---- Create Key Pair ----------------------------------------------------------

// pairKind is what the public key of a generated pair must be.
type pairKind int

const (
	pairRSA   pairKind = iota // expected is the number of bits
	pairEC                    // expected is the OpenSSL NID of the curve
	pairOther                 // expected is the OpenSSL identifier of the key type
	pairDSA                   // expected is the number of bits
	pairDH                    // the same
	pairSPKI                  // an algorithm this OpenSSL may not have: see spkiStarts
)

// spkiStart is how the SubjectPublicKeyInfo of a key starts, up to the key,
// and the bytes of the key.
type spkiStart struct {
	start  string
	length int
}

// spkiStarts: FIPS 203, 204 and 205, with the object identifiers NIST gives
// them.
var spkiStarts = map[kmipkit.CryptographicAlgorithm]spkiStart{
	kmipkit.CryptographicAlgorithmMLKEM768: {
		"\x30\x82\x04\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02\x03\x82\x04\xA1\x00", 1184},
	kmipkit.CryptographicAlgorithmMLDSA65: {
		"\x30\x82\x07\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xA1\x00", 1952},
	kmipkit.CryptographicAlgorithmMLKEM512: {
		"\x30\x82\x03\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01\x03\x82\x03\x21\x00", 800},
	kmipkit.CryptographicAlgorithmMLKEM1024: {
		"\x30\x82\x06\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03\x03\x82\x06\x21\x00", 1568},
	kmipkit.CryptographicAlgorithmMLDSA44: {
		"\x30\x82\x05\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00", 1312},
	kmipkit.CryptographicAlgorithmMLDSA87: {
		"\x30\x82\x0A\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0A\x21\x00", 2592},
	kmipkit.CryptographicAlgorithmSLHDSASHA2_128s: {
		"\x30\x30\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14\x03\x21\x00", 32},
}

type keyPairCase struct {
	row       string
	variant   string
	algorithm kmipkit.CryptographicAlgorithm
	// byValue: the algorithm is one of a later KMIP version, to be sent as
	// the number the server reads and not by its name.
	byValue bool
	bits    int32                    // 0: no Cryptographic Length
	curve   kmipkit.RecommendedCurve // 0: no Recommended Curve
	kind    pairKind
	// expected is an OpenSSL number, as the Rust verifier prints the key
	// it reads (Id(1034), Nid(415)): the messages need the numbers.
	expected int
}

const byValueVariant = "by the KMIP 3.0 value, in this version's message"

var keyPairCases = []keyPairCase{
	{"RSA-1024", "RSA", kmipkit.CryptographicAlgorithmRSA, false, 1024, 0, pairRSA, 1024},
	{"RSA-2048", "RSA", kmipkit.CryptographicAlgorithmRSA, false, 2048, 0, pairRSA, 2048},
	{"RSA-3072", "RSA", kmipkit.CryptographicAlgorithmRSA, false, 3072, 0, pairRSA, 3072},
	{"RSA-4096", "RSA", kmipkit.CryptographicAlgorithmRSA, false, 4096, 0, pairRSA, 4096},
	{"EC P-192", "EC", kmipkit.CryptographicAlgorithmEC, false, 192, kmipkit.RecommendedCurveP192,
		pairEC, C.NID_X9_62_prime192v1},
	{"EC P-224", "EC", kmipkit.CryptographicAlgorithmEC, false, 224, kmipkit.RecommendedCurveP224,
		pairEC, C.NID_secp224r1},
	{"EC P-256", "EC", kmipkit.CryptographicAlgorithmEC, false, 256, kmipkit.RecommendedCurveP256,
		pairEC, C.NID_X9_62_prime256v1},
	{"EC P-256", "ECDSA", kmipkit.CryptographicAlgorithmECDSA, false, 256,
		kmipkit.RecommendedCurveP256, pairEC, C.NID_X9_62_prime256v1},
	{"EC P-256", "ECDH", kmipkit.CryptographicAlgorithmECDH, false, 256,
		kmipkit.RecommendedCurveP256, pairEC, C.NID_X9_62_prime256v1},
	{"EC P-256", "EC, the curve implied by the length", kmipkit.CryptographicAlgorithmEC, false,
		256, 0, pairEC, C.NID_X9_62_prime256v1},
	{"EC P-384", "EC", kmipkit.CryptographicAlgorithmEC, false, 384, kmipkit.RecommendedCurveP384,
		pairEC, C.NID_secp384r1},
	{"EC P-521", "EC", kmipkit.CryptographicAlgorithmEC, false, 521, kmipkit.RecommendedCurveP521,
		pairEC, C.NID_secp521r1},
	{"EC secp256k1", "EC", kmipkit.CryptographicAlgorithmEC, false, 256,
		kmipkit.RecommendedCurveSECP256K1, pairEC, C.NID_secp256k1},
	{"EC brainpoolP256r1", "EC", kmipkit.CryptographicAlgorithmEC, false, 256,
		kmipkit.RecommendedCurveBRAINPOOLP256R1, pairEC, C.NID_brainpoolP256r1},
	{"X25519", "ECDH with CURVE25519", kmipkit.CryptographicAlgorithmECDH, false, 256,
		kmipkit.RecommendedCurveCURVE25519, pairOther, C.EVP_PKEY_X25519},
	{"X25519", "EC with CURVE25519", kmipkit.CryptographicAlgorithmEC, false, 256,
		kmipkit.RecommendedCurveCURVE25519, pairOther, C.EVP_PKEY_X25519},
	{"X448", "ECDH with CURVE448", kmipkit.CryptographicAlgorithmECDH, false, 448,
		kmipkit.RecommendedCurveCURVE448, pairOther, C.EVP_PKEY_X448},
	{"Ed25519", "Cryptographic Algorithm Ed25519", kmipkit.CryptographicAlgorithmEd25519, false,
		256, 0, pairOther, C.EVP_PKEY_ED25519},
	{"Ed25519", "Cryptographic Algorithm Ed25519 with CURVE25519",
		kmipkit.CryptographicAlgorithmEd25519, false, 256, kmipkit.RecommendedCurveCURVE25519,
		pairOther, C.EVP_PKEY_ED25519},
	{"Ed448", "Cryptographic Algorithm Ed448", kmipkit.CryptographicAlgorithmEd448, false, 456, 0,
		pairOther, C.EVP_PKEY_ED448},
	{"DSA-2048", "DSA", kmipkit.CryptographicAlgorithmDSA, false, 2048, 0, pairDSA, 2048},
	{"DH-2048", "DH", kmipkit.CryptographicAlgorithmDH, false, 2048, 0, pairDH, 2048},
	{"ML-KEM-512", "by name", kmipkit.CryptographicAlgorithmMLKEM512, false, 0, 0, pairSPKI,
		0},
	{"ML-KEM-512", byValueVariant, kmipkit.CryptographicAlgorithmMLKEM512, true, 0, 0, pairSPKI,
		0},
	{"ML-KEM-768", "by name", kmipkit.CryptographicAlgorithmMLKEM768, false, 0, 0, pairSPKI,
		0},
	{"ML-KEM-768", byValueVariant, kmipkit.CryptographicAlgorithmMLKEM768, true, 0, 0, pairSPKI,
		0},
	{"ML-KEM-1024", "by name", kmipkit.CryptographicAlgorithmMLKEM1024, false, 0, 0, pairSPKI,
		0},
	{"ML-KEM-1024", byValueVariant, kmipkit.CryptographicAlgorithmMLKEM1024, true, 0, 0, pairSPKI,
		0},
	{"ML-DSA-44", "by name", kmipkit.CryptographicAlgorithmMLDSA44, false, 0, 0, pairSPKI,
		0},
	{"ML-DSA-44", byValueVariant, kmipkit.CryptographicAlgorithmMLDSA44, true, 0, 0, pairSPKI,
		0},
	{"ML-DSA-65", "by name", kmipkit.CryptographicAlgorithmMLDSA65, false, 0, 0, pairSPKI,
		0},
	{"ML-DSA-65", byValueVariant, kmipkit.CryptographicAlgorithmMLDSA65, true, 0, 0, pairSPKI,
		0},
	{"ML-DSA-87", "by name", kmipkit.CryptographicAlgorithmMLDSA87, false, 0, 0, pairSPKI,
		0},
	{"ML-DSA-87", byValueVariant, kmipkit.CryptographicAlgorithmMLDSA87, true, 0, 0, pairSPKI,
		0},
	{"SLH-DSA-SHA2-128s", "by name", kmipkit.CryptographicAlgorithmSLHDSASHA2_128s, false, 0, 0,
		pairSPKI, 0},
	{"SLH-DSA-SHA2-128s", byValueVariant, kmipkit.CryptographicAlgorithmSLHDSASHA2_128s, true, 0, 0,
		pairSPKI, 0},
}

// keyTypeText is an OpenSSL key type as the Rust verifier prints it.
func keyTypeText(keyType int) string { return fmt.Sprintf("Id(%d)", keyType) }

// curveText is the curve of a key as the Rust verifier prints it, and its
// NID (NID_undef if the key is not on a named curve).
func curveText(key pkey) (string, int) {
	nid := int(C.algorithms_curve_nid(key))
	if nid == C.NID_undef {
		return "None", nid
	}
	return fmt.Sprintf("Some(Nid(%d))", nid), nid
}

func createKeyPairCheck(pair keyPairCase) checkBody {
	return func(s *session) bool {
		privateUsage, publicUsage := signUsage, verifyUsage
		switch {
		case pair.kind == pairOther && (pair.expected == C.EVP_PKEY_X25519 || pair.expected == C.EVP_PKEY_X448):
			privateUsage, publicUsage = kmipkit.CryptographicUsageMaskDecrypt, kmipkit.CryptographicUsageMaskEncrypt
		case pair.kind == pairDH:
			privateUsage = kmipkit.CryptographicUsageMaskKeyAgreement
			publicUsage = privateUsage
		case pair.algorithm == kmipkit.CryptographicAlgorithmMLKEM512,
			pair.algorithm == kmipkit.CryptographicAlgorithmMLKEM768,
			pair.algorithm == kmipkit.CryptographicAlgorithmMLKEM1024:
			privateUsage, publicUsage = kemPrivateUsage, kemPublicUsage
		}
		var private, public string
		var created bool
		if pair.byValue {
			private, public, created = s.createKeyPairByValue(pair.algorithm, pair.bits, pair.curve,
				privateUsage, publicUsage)
		} else {
			private, public, created = s.createKeyPair(pair.algorithm, pair.bits, pair.curve,
				privateUsage, publicUsage)
		}
		if !created ||
			!s.expectLink(private, kmipkit.LinkTypePublicKeyLink, public) ||
			!s.expectLink(public, kmipkit.LinkTypePrivateKeyLink, private) {
			return false
		}
		der, ok := s.publicKeyInfo(public)
		if !ok {
			return false
		}
		if pair.kind == pairSPKI {
			known := spkiStarts[pair.algorithm]
			return s.ensure(bytes.HasPrefix(der, []byte(known.start)) && len(der) == len(known.start)+known.length,
				"the public key is not a SubjectPublicKeyInfo of %s: %s", pair.row, kitHex(der))
		}
		key := s.localPublicKeyFromDER(der)
		if key == nil {
			var reason [256]C.char
			C.algorithms_last_error(&reason[0], C.size_t(len(reason)))
			return s.failWrong("OpenSSL cannot read the public key: %s", C.GoString(&reason[0]))
		}
		keyType := baseID(key)
		sized := func(expected ...int) bool {
			return s.ensure(slices.Contains(expected, keyType) && localKeyBits(key) == pair.expected,
				"the public key is %s of %d bits", keyTypeText(keyType), localKeyBits(key))
		}
		switch pair.kind {
		case pairRSA:
			return sized(C.EVP_PKEY_RSA)
		case pairDSA:
			return sized(C.EVP_PKEY_DSA)
		case pairDH:
			// OpenSSL has another name for one with the q of X9.42.
			return sized(C.EVP_PKEY_DH, C.EVP_PKEY_DHX)
		case pairEC:
			curve, nid := curveText(key)
			return s.ensure(nid == pair.expected, "the public key is %s on %s",
				keyTypeText(keyType), curve)
		}
		return s.ensure(keyType == pair.expected, "the public key is %s, expected %s",
			keyTypeText(keyType), keyTypeText(pair.expected))
	}
}

func keyPairs(s *session) {
	for _, pair := range keyPairCases {
		algorithm := enumName(kmipkit.TagCryptographicAlgorithm, uint32(pair.algorithm))
		if pair.byValue {
			algorithm = fmt.Sprintf("0x%08X", uint32(pair.algorithm))
		}
		sent := fmt.Sprintf("Create Key Pair (Cryptographic Algorithm %s", algorithm)
		if pair.bits != 0 {
			sent += fmt.Sprintf(", Cryptographic Length %d", pair.bits)
		}
		if pair.curve != 0 {
			sent += fmt.Sprintf(", Recommended Curve %s", enumName(kmipkit.TagRecommendedCurve, uint32(pair.curve)))
		}
		sent += "); Get the public key (PKCS#8); Get Attributes (Link)"
		// [key-pairs/create]
		// The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
		// reads the public one as a key of that algorithm, length or curve.
		// It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and
		// more.
		// KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
		// Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
		// It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
		// CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and
		// more):
		//   <Operation type="Enumeration" value="CreateKeyPair"/>
		//   <RequestPayload>
		//     <CommonAttributes>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//       <CryptographicLength type="Integer" value="1024"/>
		//     </CommonAttributes>
		//     <PrivateKeyAttributes>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0-private"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//       <CryptographicUsageMask type="Integer" value="Sign"/>
		//     </PrivateKeyAttributes>
		//     <PublicKeyAttributes>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0-public"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//       <CryptographicUsageMask type="Integer" value="Verify"/>
		//     </PublicKeyAttributes>
		//   </RequestPayload>
		s.check(areaKeyPair, pair.row, pair.variant, sent, createKeyPairCheck(pair))
	}
}

// ---- Encrypt and Decrypt ------------------------------------------------------

// symmetric is a symmetric cipher to check against OpenSSL.
type symmetric struct {
	row            string
	variant        string
	keyAlgorithm   kmipkit.CryptographicAlgorithm
	keyBytes       int
	parameters     cryptoParameters
	ivBytes        int
	plaintextBytes int
	// local is OpenSSL's name of the cipher ("": none); padding is whether
	// it pads.
	local   string
	padding bool
	aead    bool
}

func aesMode(mode kmipkit.BlockCipherMode) cryptoParameters {
	return modeParameters(kmipkit.CryptographicAlgorithmAES, mode, 0)
}

func aesPadded(mode kmipkit.BlockCipherMode, padding kmipkit.PaddingMethod) cryptoParameters {
	return cryptoParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES, BlockCipherMode: mode,
		PaddingMethod: padding}
}

func plain(algorithm kmipkit.CryptographicAlgorithm) cryptoParameters {
	return cryptoParameters{CryptographicAlgorithm: algorithm}
}

// INTEROP (2026-12-08, Cosmian KMS 5.30.0)
// Change: a Block Cipher Mode value outside the standard, a row of the suite
// vendor (--vendor cosmian).
// It is cosmian.BlockCipherModeGCMSIV in the table below.
// Reason: KMIP has no Block Cipher Mode for AES-GCM-SIV; this is the value
// Cosmian KMS adds for it.
// Standard: KMIP 2.1 section 11.3 (Block Cipher Mode Enumeration); values
// from 0x80000000 are extensions.
var symmetricCiphers = []symmetric{
	{"AES-GCM", "AES-128", kmipkit.CryptographicAlgorithmAES, 16, aesMode(kmipkit.BlockCipherModeGCM), 12, 45,
		"AES-128-GCM", false, true},
	{"AES-GCM", "AES-192", kmipkit.CryptographicAlgorithmAES, 24, aesMode(kmipkit.BlockCipherModeGCM), 12, 45,
		"AES-192-GCM", false, true},
	{"AES-GCM", "AES-256", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeGCM), 12, 45,
		"AES-256-GCM", false, true},
	{"AES-CBC (PKCS#5 padding)", "AES-256", kmipkit.CryptographicAlgorithmAES, 32,
		aesPadded(kmipkit.BlockCipherModeCBC, kmipkit.PaddingMethodPKCS5), 16, 45, "AES-256-CBC", true, false},
	{"AES-CBC (PKCS#5 padding)", "AES-128", kmipkit.CryptographicAlgorithmAES, 16,
		aesPadded(kmipkit.BlockCipherModeCBC, kmipkit.PaddingMethodPKCS5), 16, 45, "AES-128-CBC", true, false},
	{"AES-CBC (no padding)", "AES-256, Padding Method None", kmipkit.CryptographicAlgorithmAES, 32,
		aesPadded(kmipkit.BlockCipherModeCBC, kmipkit.PaddingMethodNone), 16, 48, "AES-256-CBC", false, false},
	{"AES-CBC (PKCS#5 padding)",
		"AES-256, no Padding Method: the server pads (the standard gives no default)",
		kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeCBC), 16, 48, "AES-256-CBC", true,
		false},
	{"AES-ECB", "AES-256, Padding Method None", kmipkit.CryptographicAlgorithmAES, 32,
		aesPadded(kmipkit.BlockCipherModeECB, kmipkit.PaddingMethodNone), 0, 48, "AES-256-ECB", false, false},
	{"AES-ECB", "AES-256, PKCS5", kmipkit.CryptographicAlgorithmAES, 32,
		aesPadded(kmipkit.BlockCipherModeECB, kmipkit.PaddingMethodPKCS5), 0, 45, "AES-256-ECB", true, false},
	{"AES-CTR", "AES-256", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeCTR), 16, 45,
		"AES-256-CTR", false, false},
	{"AES-CFB", "AES-256", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeCFB), 16, 45,
		"AES-256-CFB", false, false},
	{"AES-OFB", "AES-256", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeOFB), 16, 45,
		"AES-256-OFB", false, false},
	{"AES-CCM", "AES-256", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeCCM), 12, 45,
		"id-aes256-CCM", false, true},
	{"AES-XTS", "a 512-bit key", kmipkit.CryptographicAlgorithmAES, 64, aesMode(kmipkit.BlockCipherModeXTS), 16,
		48, "AES-256-XTS", false, false},
	{"AES-XTS", "a 256-bit key", kmipkit.CryptographicAlgorithmAES, 32, aesMode(kmipkit.BlockCipherModeXTS), 16,
		48, "AES-128-XTS", false, false},
	{"AES-GCM-SIV", "AES-256, Cosmian's Block Cipher Mode 0x80000002", kmipkit.CryptographicAlgorithmAES, 32,
		aesMode(cosmian.BlockCipherModeGCMSIV), 12, 45, "", false, true},
	{"AES Key Wrap (RFC 3394) as a mode of Encrypt", "AES-256", kmipkit.CryptographicAlgorithmAES, 32,
		aesMode(kmipkit.BlockCipherModeNISTKeyWrap), 0, 32, "", false, false},
	{"AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt", "AES-256", kmipkit.CryptographicAlgorithmAES,
		32, aesMode(kmipkit.BlockCipherModeAESKeyWrapPadding), 0, 20, "", false, false},
	{"ChaCha20-Poly1305", "a ChaCha20-Poly1305 key", kmipkit.CryptographicAlgorithmChaCha20Poly1305, 32,
		plain(kmipkit.CryptographicAlgorithmChaCha20Poly1305), 12, 45, "ChaCha20-Poly1305", false, true},
	{"ChaCha20-Poly1305", "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
		kmipkit.CryptographicAlgorithmChaCha20, 32, plain(kmipkit.CryptographicAlgorithmChaCha20Poly1305), 12, 45,
		"ChaCha20-Poly1305", false, true},
	{"ChaCha20", "a 12-byte nonce (RFC 8439)", kmipkit.CryptographicAlgorithmChaCha20, 32,
		plain(kmipkit.CryptographicAlgorithmChaCha20), 12, 45, "ChaCha20", false, false},
	{"ChaCha20", "an 8-byte nonce (the original ChaCha20)", kmipkit.CryptographicAlgorithmChaCha20, 32,
		plain(kmipkit.CryptographicAlgorithmChaCha20), 8, 45, "ChaCha20", false, false},
	{"3DES-CBC", "a 192-bit key, PKCS5", kmipkit.CryptographicAlgorithmTripleDES, 24,
		cryptoParameters{CryptographicAlgorithm: kmipkit.CryptographicAlgorithmTripleDES,
			BlockCipherMode: kmipkit.BlockCipherModeCBC, PaddingMethod: kmipkit.PaddingMethodPKCS5},
		8, 45, "DES-EDE3-CBC", true, false},
}

// What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data of
// symmetricCipher: the ciphertext and the tag, computed with OpenSSL 3.5,
// since older ones do not have it.
var (
	gcmSIVCiphertext = []byte{
		0x8a, 0xe9, 0x23, 0xe8, 0xee, 0x2f, 0x12, 0x45, 0x62, 0x11, 0x55, 0x70, 0x17, 0x70, 0xe4,
		0xa8, 0xea, 0x18, 0x1d, 0x1c, 0x92, 0x84, 0xff, 0x68, 0x1b, 0x79, 0xcc, 0x15, 0x9b, 0x6e,
		0x10, 0x28, 0xf6, 0xc6, 0x92, 0xe9, 0x98, 0x89, 0x8c, 0x38, 0x95, 0x07, 0x70, 0x25, 0x4e}
	gcmSIVTag = []byte{
		0x75, 0xdb, 0x0f, 0xd5, 0xe1, 0x61, 0x9d, 0x83, 0x1e, 0x48, 0xed, 0x14, 0xc7, 0x24, 0x5d, 0x44}
)

func symmetricCipher(cipher symmetric) checkBody {
	return func(s *session) bool {
		material := kitBytes(50, cipher.keyBytes)
		id, ok := s.registerSymmetric(cipher.keyAlgorithm, material, cipherUsage)
		if !ok {
			return false
		}
		plaintext := kitBytes(51, cipher.plaintextBytes)
		iv := kitBytes(52, cipher.ivBytes)
		parameters := makeParameters(&cipher.parameters)

		encrypt := &kmipkit.EncryptRequest{
			UniqueIdentifier:        kmipkit.TextID(id),
			CryptographicParameters: parameters,
			Data:                    kmipkit.DataBytes(plaintext),
		}
		if len(iv) > 0 {
			encrypt.IVCounterNonce = iv
		}
		encrypted := &kmipkit.EncryptResponse{}
		if !s.send("Encrypt", encrypt, encrypted) {
			return false
		}
		if encrypted.Data == nil {
			return s.failWrong("no Data")
		}
		ciphertext := []byte(encrypted.Data)
		tag := encrypted.AuthenticatedEncryptionTag
		if cipher.aead && !s.ensure(tag != nil, "no Authenticated Encryption Tag in the response") {
			return false
		}
		if encrypted.IVCounterNonce != nil &&
			!s.ensure(sameBytes(encrypted.IVCounterNonce, iv),
				"the response has another IV/Counter/Nonce than the request") {
			return false
		}

		// The server's ciphertext is the one OpenSSL computes.
		var expected, expectedTag []byte
		switch {
		case cipher.local != "" && cipher.aead:
			var sealed bool
			expected, expectedTag, sealed = localSeal(localCipher(cipher.local), material, iv, nil, plaintext)
			if !s.localOK(sealed) {
				return false
			}
		case cipher.local != "":
			// OpenSSL's ChaCha20 takes the block counter, zero, in front of
			// the nonce.
			counter := 0
			if cipher.row == "ChaCha20" {
				counter = 16 - len(iv)
			}
			var localIV []byte
			if counter+len(iv) > 0 {
				localIV = make([]byte, counter+len(iv))
				copy(localIV[counter:], iv)
			}
			var done bool
			expected, done = localCrypt(localCipher(cipher.local), true, material, localIV, plaintext,
				cipher.padding)
			if !s.localOK(done) {
				return false
			}
		case cipher.parameters.BlockCipherMode == kmipkit.BlockCipherModeNISTKeyWrap:
			var done bool
			expected, done = localAESWrap(material, plaintext, false)
			if !s.localOK(done) {
				return false
			}
		case cipher.parameters.BlockCipherMode == kmipkit.BlockCipherModeAESKeyWrapPadding:
			var done bool
			expected, done = localAESWrap(material, plaintext, true)
			if !s.localOK(done) {
				return false
			}
		default:
			expected, expectedTag = gcmSIVCiphertext, gcmSIVTag
		}
		if !s.ensure(sameBytes(ciphertext, expected),
			"the ciphertext (%s) is not the one OpenSSL computes (%s)",
			kitHex(ciphertext), kitHex(expected)) ||
			!s.ensure(expectedTag == nil || sameBytes(tag, expectedTag),
				"the tag is not the one OpenSSL computes") {
			return false
		}

		// And the server decrypts it.
		decrypt := &kmipkit.DecryptRequest{
			UniqueIdentifier:           kmipkit.TextID(id),
			CryptographicParameters:    parameters,
			Data:                       kmipkit.DataBytes(ciphertext),
			AuthenticatedEncryptionTag: tag,
		}
		if len(iv) > 0 {
			decrypt.IVCounterNonce = iv
		}
		decrypted := &kmipkit.DecryptResponse{}
		if !s.send("Decrypt", decrypt, decrypted) {
			return false
		}
		return s.ensure(decrypted.Data != nil && sameBytes(decrypted.Data, plaintext),
			"Decrypt returned other data")
	}
}

func symmetricEncryption(s *session) {
	for _, cipher := range symmetricCiphers {
		sent := fmt.Sprintf("Register (%s key of %d bits); Activate; Encrypt (",
			enumName(kmipkit.TagCryptographicAlgorithm, uint32(cipher.keyAlgorithm)),
			keyBits(cipher.keyAlgorithm, cipher.keyBytes))
		sent += fmt.Sprintf("Cryptographic Algorithm %s",
			enumName(kmipkit.TagCryptographicAlgorithm, uint32(cipher.parameters.CryptographicAlgorithm)))
		if cipher.parameters.BlockCipherMode != 0 {
			sent += fmt.Sprintf(", Block Cipher Mode %s",
				enumName(kmipkit.TagBlockCipherMode, uint32(cipher.parameters.BlockCipherMode)))
		}
		if cipher.parameters.PaddingMethod != 0 {
			sent += fmt.Sprintf(", Padding Method %s",
				enumName(kmipkit.TagPaddingMethod, uint32(cipher.parameters.PaddingMethod)))
		}
		sent += fmt.Sprintf(", IV/Counter/Nonce of %d bytes, %d bytes of data) compared with OpenSSL; "+
			"Decrypt of OpenSSL's ciphertext", cipher.ivBytes, cipher.plaintextBytes)
		// [encryption/symmetric]
		// With a key that was registered, the server encrypts what OpenSSL gives with the same key,
		// IV and data, and decrypts it again.
		// It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC
		// (PKCS#5 padding): AES-256 | and more.
		// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
		// 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
		// It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
		// CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
		//   <Operation type="Enumeration" value="Encrypt"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <BlockCipherMode type="Enumeration" value="GCM"/>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <TagLength type="Integer" value="16"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(45 bytes)"/>
		//     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
		//   </RequestPayload>
		s.check(areaOf(cipher.row, areaEncryption), cipher.row, cipher.variant, sent, symmetricCipher(cipher))
	}
	// What a server does then says something of it, and is no failure.
	// [encryption/aes-gcm]
	// With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
	// Without it, which KMIP says has to be given with GCM, it refuses, or gives the same
	// ciphertext and that tag, whole or its start.
	// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
	// and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(45 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
	//   </RequestPayload>
	s.check(areaEncryption, "AES-GCM", "AES-256, without Tag Length",
		"Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which "+
			"must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are "+
			"those OpenSSL computes", gcmWithoutTagLength)
}

func gcmWithoutTagLength(s *session) bool {
	material := kitBytes(50, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	plaintext, iv := kitBytes(51, 45), kitBytes(52, 12)
	ciphertext, expected, sealed := localSeal(localCipher("AES-256-GCM"), material, iv, []byte{}, plaintext)
	if !s.localOK(sealed) {
		return false
	}
	parameters := aesMode(kmipkit.BlockCipherModeGCM)
	encrypt := func() (*kmipkit.EncryptResponse, bool) {
		encrypted := &kmipkit.EncryptResponse{}
		return encrypted, s.send("Encrypt", &kmipkit.EncryptRequest{
			UniqueIdentifier:        kmipkit.TextID(id),
			CryptographicParameters: makeParameters(&parameters),
			Data:                    kmipkit.DataBytes(plaintext),
			IVCounterNonce:          iv,
		}, encrypted)
	}
	// Without this, a server that has no AES-GCM would pass.
	whole, ok := encrypt()
	if !ok || !s.ensure(sameBytes(whole.Data, ciphertext) && sameBytes(whole.AuthenticatedEncryptionTag, expected),
		"with a Tag Length, it is not what OpenSSL computes") {
		return false
	}
	parameters.TagLength = nil
	// A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
	iv = kitBytes(53, 12)
	ciphertext, expected, sealed = localSeal(localCipher("AES-256-GCM"), material, iv, []byte{}, plaintext)
	if !s.localOK(sealed) {
		return false
	}
	encrypted, ok := encrypt()
	if !ok {
		if !s.wasRefused() {
			return false
		}
		s.note("refused with %s: KMIP 2.1 (4.16) says that it SHALL be provided", s.refusalReason())
		s.forgive()
		return true
	}
	tag := encrypted.AuthenticatedEncryptionTag
	s.note("the server takes it, with a tag of %d bytes", len(tag))
	return s.ensure(sameBytes(encrypted.Data, ciphertext), "the ciphertext is not the one OpenSSL computes") &&
		s.ensure(len(tag) >= 4 && bytes.HasPrefix(expected, tag), "the tag is not the one OpenSSL computes")
}

// roundTrip encrypts with one key and decrypts with the other, on the
// server. parameters may be nil.
func roundTrip(s *session, encryptionKey, decryptionKey string, parameters *kmipkit.Item) bool {
	plaintext := kitBytes(53, 32)
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(encryptionKey),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(plaintext),
	}, encrypted) {
		return false
	}
	if encrypted.Data == nil {
		return s.failWrong("no Data")
	}
	ciphertext := []byte(encrypted.Data)
	if !s.ensure(!sameBytes(ciphertext, plaintext), "the data came back as it was sent") {
		return false
	}
	iv := encrypted.IVCounterNonce
	tag := encrypted.AuthenticatedEncryptionTag
	ivText, tagText := "absent", "absent"
	if iv != nil {
		ivText = fmt.Sprintf("%d bytes", len(iv))
	}
	if tag != nil {
		tagText = fmt.Sprintf("%d bytes", len(tag))
	}
	s.note("%d bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce %s, tag %s",
		len(ciphertext), ivText, tagText)

	decrypted := &kmipkit.DecryptResponse{}
	if !s.send("Decrypt", &kmipkit.DecryptRequest{
		UniqueIdentifier:           kmipkit.TextID(decryptionKey),
		CryptographicParameters:    parameters,
		Data:                       kmipkit.DataBytes(ciphertext),
		IVCounterNonce:             iv,
		AuthenticatedEncryptionTag: tag,
	}, decrypted) {
		return false
	}
	return s.ensure(decrypted.Data != nil && sameBytes(decrypted.Data, plaintext),
		"Decrypt returned other data")
}

func oaep(hash kmipkit.HashingAlgorithm) cryptoParameters {
	return rsaPadded(kmipkit.PaddingMethodOAEP, hash)
}

// maskless is the same parameters with nothing of the mask.
func maskless(parameters cryptoParameters) cryptoParameters {
	parameters.MaskGenerator, parameters.MaskGeneratorHashingAlgorithm = 0, 0
	return parameters
}

// withEitherMask is a check whose request leaves out the Mask Generator Hashing
// Algorithm, with SHA-256 for the message. The standard says two things of it:
// SHA-1 (KMIP 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is
// right, and a note says which it is.
func withEitherMask(body func(s *session, mask kmipkit.HashingAlgorithm) bool) checkBody {
	return func(s *session) bool {
		hash := kmipkit.HashingAlgorithmSHA1
		passed := body(s, hash)
		if s.failed && s.failure.kind == outcomeWrong {
			s.forgive()
			hash = kmipkit.HashingAlgorithmSHA256
			passed = body(s, hash)
		}
		if passed {
			s.note("without a Mask Generator Hashing Algorithm this server takes %s",
				enumName(kmipkit.TagHashingAlgorithm, uint32(hash)))
		}
		return passed
	}
}

func rsaPadded(padding kmipkit.PaddingMethod, hash kmipkit.HashingAlgorithm) cryptoParameters {
	return paddedParameters(kmipkit.CryptographicAlgorithmRSA, padding, hash)
}

// rsaEncryption is a way of encrypting with RSA.
type rsaEncryption struct {
	row        string
	variant    string
	parameters cryptoParameters
	// hash is what OpenSSL pads with: OAEP with this hash, or PKCS#1 v1.5 (0).
	hash kmipkit.HashingAlgorithm
}

var rsaEncryptions = []rsaEncryption{
	{"RSA-OAEP", "Hashing Algorithm SHA-1", oaep(kmipkit.HashingAlgorithmSHA1), kmipkit.HashingAlgorithmSHA1},
	{"RSA-OAEP", "Hashing Algorithm SHA-256", oaep(kmipkit.HashingAlgorithmSHA256), kmipkit.HashingAlgorithmSHA256},
	{"RSA-OAEP", "Hashing Algorithm SHA-384", oaep(kmipkit.HashingAlgorithmSHA384), kmipkit.HashingAlgorithmSHA384},
	{"RSA-OAEP", "Hashing Algorithm SHA-512", oaep(kmipkit.HashingAlgorithmSHA512), kmipkit.HashingAlgorithmSHA512},
	{"RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, 0), 0},
}

// rsaEncryptBothWays is RSA between the server and OpenSSL, in the two
// directions. mask is the hash of the mask of OAEP.
func rsaEncryptBothWays(scheme rsaEncryption, mask kmipkit.HashingAlgorithm) checkBody {
	return func(s *session) bool {
		private, public, ok := s.registerRSA()
		if !ok {
			return false
		}
		plaintext := kitBytes(54, 32)
		parameters := makeParameters(&scheme.parameters)
		encrypted := &kmipkit.EncryptResponse{}
		if !s.send("Encrypt", &kmipkit.EncryptRequest{
			UniqueIdentifier:        kmipkit.TextID(public),
			CryptographicParameters: parameters,
			Data:                    kmipkit.DataBytes(plaintext),
		}, encrypted) {
			return false
		}
		if encrypted.Data == nil {
			return s.failWrong("no Data")
		}
		opened, could := rsaCrypt(false, localRSA(), scheme.hash, mask, encrypted.Data)
		clearOpenSSLErrors()
		if !s.ensure(could && sameBytes(opened, plaintext),
			"OpenSSL cannot decrypt what the server encrypted with these parameters") {
			return false
		}
		ciphertext, done := rsaCrypt(true, localRSA(), scheme.hash, mask, plaintext)
		if !s.localOK(done) {
			return false
		}
		decrypted := &kmipkit.DecryptResponse{}
		if !s.send("Decrypt", &kmipkit.DecryptRequest{
			UniqueIdentifier:        kmipkit.TextID(private),
			CryptographicParameters: parameters,
			Data:                    kmipkit.DataBytes(ciphertext),
		}, decrypted) {
			return false
		}
		return s.ensure(decrypted.Data != nil && sameBytes(decrypted.Data, plaintext),
			"Decrypt returned other data")
	}
}

func rsaHybrid(s *session) bool {
	private, public, ok := s.registerRSA()
	if !ok {
		return false
	}
	return roundTrip(s, public, private, kitPadded(kmipkit.CryptographicAlgorithmAES, 0, 0))
}

// encryptionPair is a key pair the server generates to encrypt with.
type encryptionPair struct {
	variant   string
	algorithm kmipkit.CryptographicAlgorithm
	curve     kmipkit.RecommendedCurve
	bits      int32
}

var eciesPairs = []encryptionPair{
	{"P-256", kmipkit.CryptographicAlgorithmEC, kmipkit.RecommendedCurveP256, 256},
	{"P-384", kmipkit.CryptographicAlgorithmEC, kmipkit.RecommendedCurveP384, 384},
	{"P-521", kmipkit.CryptographicAlgorithmEC, kmipkit.RecommendedCurveP521, 521},
}

var x25519Pair = encryptionPair{"an X25519 pair", kmipkit.CryptographicAlgorithmECDH,
	kmipkit.RecommendedCurveCURVE25519, 256}

func pairRoundTrip(pair encryptionPair) checkBody {
	return func(s *session) bool {
		private, public, ok := s.keyPair(pair.algorithm, pair.bits, pair.curve,
			kmipkit.CryptographicUsageMaskDecrypt, kmipkit.CryptographicUsageMaskEncrypt)
		if !ok {
			return false
		}
		return roundTrip(s, public, private, nil)
	}
}

func asymmetricEncryption(s *session) {
	for _, scheme := range rsaEncryptions {
		// [encryption/rsa]
		// OpenSSL decrypts what the server encrypts with the public key, and the server decrypts
		// with the private one what OpenSSL encrypts.
		// It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm
		// SHA-256 | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and
		// more.
		// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
		// 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
		// It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
		// HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
		//   <Operation type="Enumeration" value="Encrypt"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <PaddingMethod type="Enumeration" value="OAEP"/>
		//       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//       <MaskGenerator type="Enumeration" value="MGF1"/>
		//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(32 bytes)"/>
		//   </RequestPayload>
		s.check(areaEncryption, scheme.row, scheme.variant,
			"Register an RSA-2048 pair made here; Activate; Encrypt with the public key and "+
				"decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key",
			rsaEncryptBothWays(scheme, scheme.hash))
	}
	// [encryption/rsa-oaep]
	// The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
	// the server took that one or the hash of OAEP.
	// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
	// and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="OAEP"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaEncryption, "RSA-OAEP", "SHA-256, without Mask Generator Hashing Algorithm",
		"The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
		withEitherMask(func(s *session, mask kmipkit.HashingAlgorithm) bool {
			return rsaEncryptBothWays(rsaEncryption{parameters: maskless(oaep(kmipkit.HashingAlgorithmSHA256)),
				hash: kmipkit.HashingAlgorithmSHA256}, mask)(s)
		}))

	// KMIP does not say how data is encrypted with these keys: each product
	// has its own way.
	// [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
	// Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with
	// the RSA one: Decrypt gives the data back.
	// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "RSA-OAEP with AES-128-GCM (hybrid)",
		"an RSA key, Cryptographic Algorithm AES",
		"Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic "+
			"Algorithm AES); Decrypt with the private key",
		rsaHybrid)
	for _, pair := range eciesPairs {
		// [vendor-cosmian/ecies]
		// Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
		// Decrypt gives the data back.
		// It makes 3 checks: P-256 | P-384 | P-521.
		// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
		// 6.1.16 in 3.0).
		// It sends, in KMIP 2.1, for P-256:
		//   <Operation type="Enumeration" value="Encrypt"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <Data type="ByteString" value="(32 bytes)"/>
		//   </RequestPayload>
		s.check(areaVendorCosmian, "ECIES (NIST curves)", pair.variant,
			"Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the "+
				"public key, no Cryptographic Parameters; Decrypt with the private key",
			pairRoundTrip(pair))
	}
	// [vendor-cosmian/salsa-sealed-box-x25519]
	// Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have:
	// Decrypt gives the data back.
	// KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicDomainParameters>
	//         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
	//       </CryptographicDomainParameters>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-private"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Decrypt"/>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-public"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="Encrypt"/>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Salsa sealed box (X25519)", x25519Pair.variant,
		"Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the "+
			"public key, no Cryptographic Parameters; Decrypt with the private key",
		pairRoundTrip(x25519Pair))
}

// ---- Sign and Signature Verify ------------------------------------------------

// verifyHere verifies with OpenSSL. An ECDSA signature may come as the two
// numbers one after the other instead of as the usual DER structure. ok is
// false only if this side failed; valid is the answer.
func verifyHere(s *session, key pkey, hash kmipkit.HashingAlgorithm, scheme rsaScheme, data,
	signature []byte) (valid, ok bool) {
	if good, could := localVerify(key, hash, scheme, data, signature); could && good {
		return true, true
	}
	clearOpenSSLErrors()
	if baseID(key) == C.EVP_PKEY_EC && len(signature) == 2*((localKeyBits(key)+7)/8) {
		half := len(signature) / 2
		structure, made := localECDSADER(signature[:half], signature[half:])
		if !s.localOK(made) {
			return false, false
		}
		if good, could := localVerify(key, hash, scheme, data, structure); could && good {
			s.note("the ECDSA signature is r || s, not the DER structure")
			return true, true
		}
		clearOpenSSLErrors()
	}
	return false, true
}

// whatItIs says which signature scheme a signature the check did not
// expect is valid under, if any of the usual ones.
func whatItIs(key pkey, data, signature []byte) string {
	schemes := []rsaScheme{noScheme}
	if baseID(key) == C.EVP_PKEY_RSA {
		schemes = []rsaScheme{rsaPKCS1, rsaPSS}
	}
	hashes := []kmipkit.HashingAlgorithm{kmipkit.HashingAlgorithmSHA1, kmipkit.HashingAlgorithmSHA256,
		kmipkit.HashingAlgorithmSHA384, kmipkit.HashingAlgorithmSHA512}
	for _, scheme := range schemes {
		for _, hash := range hashes {
			good, could := localVerify(key, hash, scheme, data, signature)
			clearOpenSSLErrors()
			if could && good {
				name := "ECDSA with "
				switch scheme {
				case rsaPKCS1:
					name = "RSA PKCS#1 v1.5 with "
				case rsaPSS:
					name = "RSASSA-PSS with "
				}
				return fmt.Sprintf("it is a valid %s%s signature", name,
					enumName(kmipkit.TagHashingAlgorithm, uint32(hash)))
			}
		}
	}
	return "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or " +
		"SHA-512 either"
}

// signatureVerify is Signature Verify: the Validity Indicator, and whether
// it was answered, as send says.
func signatureVerify(s *session, step, public string, parameters *kmipkit.Item, data,
	signature []byte) (kmipkit.ValidityIndicator, bool) {
	verified := &kmipkit.SignatureVerifyResponse{}
	if !s.send(step, &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(public),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(data),
		SignatureData:           signature,
	}, verified) {
		return 0, false
	}
	return verified.ValidityIndicator, true
}

// signBothWays signs on the server and verifies here, signs here and
// verifies on the server, and checks that the server rejects a signature of
// other data.
func signBothWays(s *session, private, public string, key pkey, parameters *kmipkit.Item,
	hash kmipkit.HashingAlgorithm, scheme rsaScheme) bool {
	data := []byte("the message both ends sign")
	signed := &kmipkit.SignResponse{}
	if !s.send("Sign", &kmipkit.SignRequest{
		UniqueIdentifier:        kmipkit.TextID(private),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(data),
	}, signed) {
		return false
	}
	if signed.SignatureData == nil {
		return s.failWrong("no Signature Data")
	}
	valid, ok := verifyHere(s, key, hash, scheme, data, signed.SignatureData)
	if !ok {
		return false
	}
	if !valid {
		return s.failWrong("OpenSSL does not accept the server's signature for these parameters; %s",
			whatItIs(key, data, signed.SignatureData))
	}

	signature, done := localSign(key, hash, scheme, data)
	if !s.localOK(done) {
		return false
	}
	indicator, sent := signatureVerify(s, "Signature Verify", public, parameters, data, signature)
	if !sent || !s.ensure(indicator == kmipkit.ValidityIndicatorValid,
		"a signature made by OpenSSL gives %s", validityText(indicator)) {
		return false
	}
	indicator, sent = signatureVerify(s, "Signature Verify of other data", public, parameters,
		[]byte("another message"), signature)
	return invalidOrRefused(s, sent, indicator, "a signature of other data")
}

// serverSignature signs and verifies on the server with a key it
// generated; with here, OpenSSL verifies the signature too, with the
// public key the server returns. parameters may be nil.
func serverSignature(s *session, private, public string, parameters *kmipkit.Item, here bool) bool {
	data := []byte("the message the server signs")
	signed := &kmipkit.SignResponse{}
	if !s.send("Sign", &kmipkit.SignRequest{
		UniqueIdentifier:        kmipkit.TextID(private),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(data),
	}, signed) {
		return false
	}
	signature := signed.SignatureData
	if signature == nil {
		return s.failWrong("no Signature Data")
	}
	s.note("a signature of %d bytes", len(signature))
	if here {
		spki, ok := s.publicKeyInfo(public)
		if !ok {
			return false
		}
		key := s.localPublicKeyFromDER(spki)
		if !s.localOK(key != nil) {
			return false
		}
		valid, could := localVerify(key, 0, noScheme, data, signature)
		if !s.localOK(could) || !s.ensure(valid, "OpenSSL does not accept the server's signature") {
			return false
		}
	}
	indicator, sent := signatureVerify(s, "Signature Verify", public, parameters, data, signature)
	if !sent || !s.ensure(indicator == kmipkit.ValidityIndicatorValid,
		"the server's own signature gives %s", validityText(indicator)) {
		return false
	}
	indicator, sent = signatureVerify(s, "Signature Verify of other data", public, parameters,
		[]byte("another message"), signature)
	return invalidOrRefused(s, sent, indicator, "a signature of other data")
}

// digested signs and verifies the digest of a message instead of the
// message.
func digested(s *session, private, public string, key pkey, parameters *kmipkit.Item, scheme rsaScheme) bool {
	data := []byte("the message whose digest is signed")
	digest, done := localHashed(kmipkit.HashingAlgorithmSHA256, data)
	if !s.localOK(done) {
		return false
	}
	signed := &kmipkit.SignResponse{}
	if !s.send("Sign", &kmipkit.SignRequest{
		UniqueIdentifier:        kmipkit.TextID(private),
		CryptographicParameters: parameters,
		DigestedData:            digest,
	}, signed) {
		return false
	}
	if signed.SignatureData == nil {
		return s.failWrong("no Signature Data")
	}
	valid, ok := verifyHere(s, key, kmipkit.HashingAlgorithmSHA256, scheme, data, signed.SignatureData)
	if !ok || !s.ensure(valid,
		"OpenSSL does not accept the signature as one of the message with that digest") {
		return false
	}
	signature, done := localSign(key, kmipkit.HashingAlgorithmSHA256, scheme, data)
	if !s.localOK(done) {
		return false
	}
	verified := &kmipkit.SignatureVerifyResponse{}
	if !s.send("Signature Verify", &kmipkit.SignatureVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(public),
		CryptographicParameters: parameters,
		DigestedData:            digest,
		SignatureData:           signature,
	}, verified) {
		return false
	}
	return s.ensure(verified.ValidityIndicator == kmipkit.ValidityIndicatorValid,
		"a valid signature gives %s", validityText(verified.ValidityIndicator))
}

func bySignatureAlgorithm(algorithm kmipkit.DigitalSignatureAlgorithm) cryptoParameters {
	return cryptoParameters{DigitalSignatureAlgorithm: algorithm}
}

func ecdsa(hash kmipkit.HashingAlgorithm) cryptoParameters {
	return cryptoParameters{HashingAlgorithm: hash, CryptographicAlgorithm: kmipkit.CryptographicAlgorithmECDSA}
}

// signatureCase is a signature scheme with a key made here. curve is ""
// for RSA, or OpenSSL's name of the curve of the EC key.
type signatureCase struct {
	row        string
	variant    string
	curve      string
	parameters cryptoParameters
	hash       kmipkit.HashingAlgorithm
	scheme     rsaScheme
}

const (
	pssHashVariant   = "Padding Method PSS and Hashing Algorithm"
	pkcs1HashVariant = "Padding Method PKCS1 v1.5 and Hashing Algorithm"
)

var rsaSignatures = []signatureCase{
	{"RSASSA-PSS, SHA-256", pssHashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256), kmipkit.HashingAlgorithmSHA256,
		rsaPSS},
	{"RSASSA-PSS, SHA-256", "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm", "",
		cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256,
			DigitalSignatureAlgorithm:     kmipkit.DigitalSignatureAlgorithmRSASSAPSS,
			SaltLength:                    ptr(int32(32)),
			MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
			MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		kmipkit.HashingAlgorithmSHA256, rsaPSS},
	{"RSASSA-PSS, SHA-384", pssHashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA384), kmipkit.HashingAlgorithmSHA384,
		rsaPSS},
	{"RSASSA-PSS, SHA-512", pssHashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA512), kmipkit.HashingAlgorithmSHA512,
		rsaPSS},
	{"RSA PKCS#1 v1.5, SHA-1", pkcs1HashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, kmipkit.HashingAlgorithmSHA1), kmipkit.HashingAlgorithmSHA1,
		rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-256", pkcs1HashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, kmipkit.HashingAlgorithmSHA256), kmipkit.HashingAlgorithmSHA256,
		rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-256", "Digital Signature Algorithm SHA-256 with RSA Encryption", "",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmSHA256WithRSAEncryption),
		kmipkit.HashingAlgorithmSHA256, rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-384", pkcs1HashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, kmipkit.HashingAlgorithmSHA384), kmipkit.HashingAlgorithmSHA384,
		rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-384", "Digital Signature Algorithm SHA-384 with RSA Encryption", "",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmSHA384WithRSAEncryption),
		kmipkit.HashingAlgorithmSHA384, rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-512", pkcs1HashVariant, "",
		rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, kmipkit.HashingAlgorithmSHA512), kmipkit.HashingAlgorithmSHA512,
		rsaPKCS1},
	{"RSA PKCS#1 v1.5, SHA-512", "Digital Signature Algorithm SHA-512 with RSA Encryption", "",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmSHA512WithRSAEncryption),
		kmipkit.HashingAlgorithmSHA512, rsaPKCS1},
}

const algorithmAndHash = "Cryptographic Algorithm ECDSA and Hashing Algorithm"

var ecSignatures = []signatureCase{
	{"ECDSA P-256, SHA-256", algorithmAndHash, "prime256v1", ecdsa(kmipkit.HashingAlgorithmSHA256),
		kmipkit.HashingAlgorithmSHA256, noScheme},
	{"ECDSA P-256, SHA-256", "Digital Signature Algorithm ECDSA with SHA256", "prime256v1",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmECDSAWithSHA256),
		kmipkit.HashingAlgorithmSHA256, noScheme},
	// The Cryptographic Parameters of this one are a structure with nothing
	// inside, as in the Rust verifier.
	{"ECDSA P-256, SHA-256", "no Cryptographic Parameters", "prime256v1", cryptoParameters{},
		kmipkit.HashingAlgorithmSHA256, noScheme},
	{"ECDSA P-384, SHA-384", algorithmAndHash, "secp384r1", ecdsa(kmipkit.HashingAlgorithmSHA384),
		kmipkit.HashingAlgorithmSHA384, noScheme},
	{"ECDSA P-384, SHA-384", "Digital Signature Algorithm ECDSA with SHA384", "secp384r1",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmECDSAWithSHA384), kmipkit.HashingAlgorithmSHA384,
		noScheme},
	{"ECDSA P-521, SHA-512", algorithmAndHash, "secp521r1", ecdsa(kmipkit.HashingAlgorithmSHA512),
		kmipkit.HashingAlgorithmSHA512, noScheme},
	{"ECDSA P-521, SHA-512", "Digital Signature Algorithm ECDSA with SHA512", "secp521r1",
		bySignatureAlgorithm(kmipkit.DigitalSignatureAlgorithmECDSAWithSHA512), kmipkit.HashingAlgorithmSHA512,
		noScheme},
	{"ECDSA secp256k1, SHA-256", algorithmAndHash, "secp256k1", ecdsa(kmipkit.HashingAlgorithmSHA256),
		kmipkit.HashingAlgorithmSHA256, noScheme},
}

func signWithLocalKey(wanted signatureCase) checkBody {
	return func(s *session) bool {
		var private, public string
		var ok bool
		var key pkey
		if wanted.curve == "" {
			if private, public, ok = s.registerRSA(); !ok {
				return false
			}
			key = localRSA()
		} else {
			if private, public, ok = s.registerEC(wanted.curve); !ok {
				return false
			}
			key = localEC(wanted.curve)
		}
		return signBothWays(s, private, public, key, makeParameters(&wanted.parameters), wanted.hash,
			wanted.scheme)
	}
}

// serverSigner is a signature algorithm the server makes the keys of.
type serverSigner struct {
	row       string
	variant   string
	algorithm kmipkit.CryptographicAlgorithm
	bits      int32 // 0: no Cryptographic Length
	// here is whether OpenSSL verifies the signature too.
	here bool
	// byValue is whether the algorithm goes as its number, unchecked.
	byValue bool
}

func signWithServerKey(signer serverSigner) checkBody {
	return func(s *session) bool {
		var private, public string
		var made bool
		if signer.byValue {
			private, public, made = s.keyPairByValue(signer.algorithm, signer.bits, 0, signUsage, verifyUsage)
		} else {
			private, public, made = s.keyPair(signer.algorithm, signer.bits, 0, signUsage, verifyUsage)
		}
		if !made {
			return false
		}
		return serverSignature(s, private, public, nil, signer.here)
	}
}

type jwsSigner struct {
	row       string
	name      string
	algorithm kmipkit.CryptographicAlgorithm
	bits      int32
	curve     kmipkit.RecommendedCurve
}

// signToken is the signature of a token through the library, which verifies it
// before it gives it.
func signToken(signer jwsSigner) checkBody {
	return func(s *session) bool {
		private, public, made := s.keyPair(signer.algorithm, signer.bits, signer.curve, signUsage, verifyUsage)
		if !made || s.connection() == nil {
			return false
		}
		key, err := kmipkit.ReadJWSKey(s.client, kmipkit.TextID(public), signer.name)
		if !s.settle("Read the public key", err) || s.connection() == nil {
			return false
		}
		_, err = key.Sign(s.client, kmipkit.TextID(private), []byte("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ"))
		return s.settle("Sign", err)
	}
}

func digestedRSA(s *session) bool {
	private, public, ok := s.registerRSA()
	if !ok {
		return false
	}
	return digested(s, private, public, localRSA(),
		kitPadded(kmipkit.CryptographicAlgorithmRSA, kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256),
		rsaPSS)
}

func digestedRSAPKCS1(s *session) bool {
	private, public, ok := s.registerRSA()
	if !ok {
		return false
	}
	return digested(s, private, public, localRSA(), makeParameters(&cryptoParameters{
		PaddingMethod:             kmipkit.PaddingMethodPKCS1V1_5,
		HashingAlgorithm:          kmipkit.HashingAlgorithmSHA256,
		DigitalSignatureAlgorithm: kmipkit.DigitalSignatureAlgorithmSHA256WithRSAEncryption,
		CryptographicAlgorithm:    kmipkit.CryptographicAlgorithmRSA,
	}), rsaPKCS1)
}

func digestedEC(s *session) bool {
	curve := "prime256v1"
	private, public, ok := s.registerEC(curve)
	if !ok {
		return false
	}
	return digested(s, private, public, localEC(curve),
		kitPadded(kmipkit.CryptographicAlgorithmECDSA, 0, kmipkit.HashingAlgorithmSHA256), noScheme)
}

func signatures(s *session) {
	for _, wanted := range rsaSignatures {
		// [signatures/rsa]
		// OpenSSL verifies what the server signs with an RSA key that was registered, and the
		// server what OpenSSL signs. A signature of other data is not Valid.
		// It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
		// RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
		// RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
		// Padding Method PSS and Hashing Algorithm | and more.
		// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
		// 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
		// in 3.0).
		// It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm
		// (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
		// HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm and more):
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <PaddingMethod type="Enumeration" value="PSS"/>
		//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//       <SaltLength type="Integer" value="32"/>
		//       <MaskGenerator type="Enumeration" value="MGF1"/>
		//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(26 bytes)"/>
		//   </RequestPayload>
		s.check(areaSignature, wanted.row, wanted.variant,
			"Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign "+
				"with OpenSSL and Signature Verify; Signature Verify of other data",
			signWithLocalKey(wanted))
	}
	// [signatures/rsassa-pss-without-the-hash-of-the-mask]
	// The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
	// the server took that one or the hash of the signature.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
	// 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PSS"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <SaltLength type="Integer" value="32"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(26 bytes)"/>
	//   </RequestPayload>
	s.check(areaSignature, "RSASSA-PSS, SHA-256", "without Mask Generator Hashing Algorithm",
		"The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
		withEitherMask(func(s *session, mask kmipkit.HashingAlgorithm) bool {
			scheme := rsaPSSSHA1
			if mask == kmipkit.HashingAlgorithmSHA256 {
				scheme = rsaPSSSHA256
			}
			return signWithLocalKey(signatureCase{hash: kmipkit.HashingAlgorithmSHA256, scheme: scheme,
				parameters: maskless(rsaPadded(kmipkit.PaddingMethodPSS, kmipkit.HashingAlgorithmSHA256))})(s)
		}))
	for _, wanted := range ecSignatures {
		// [signatures/ec]
		// OpenSSL verifies what the server signs with an EC key that was registered, and the server
		// what OpenSSL signs. A signature of other data is not Valid.
		// It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
		// Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA
		// P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic
		// Algorithm ECDSA and Hashing Algorithm | and more.
		// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
		// 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
		// in 3.0).
		// It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and
		// Hashing Algorithm (in the others change CryptographicAlgorithm,
		// DigitalSignatureAlgorithm, HashingAlgorithm):
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(26 bytes)"/>
		//   </RequestPayload>
		s.check(areaSignature, wanted.row, wanted.variant,
			"Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with "+
				"OpenSSL and Signature Verify; Signature Verify of other data",
			signWithLocalKey(wanted))
	}

	edwards := []serverSigner{
		{"Ed25519", "a pair the server generates", kmipkit.CryptographicAlgorithmEd25519, 256, true, false},
		{"Ed448", "a pair the server generates", kmipkit.CryptographicAlgorithmEd448, 456, true, false},
	}
	for _, signer := range edwards {
		// [signatures/edwards-curves]
		// OpenSSL verifies the signature with the public key of a pair that the server made. The
		// key says how to sign: the request has no parameters.
		// It makes 2 checks: Ed25519 | Ed448.
		// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
		// 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
		// It sends, in KMIP 2.1, for Ed25519:
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <Data type="ByteString" value="(28 bytes)"/>
		//   </RequestPayload>
		s.check(areaSignature, signer.row, signer.variant,
			"Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; "+
				"Get the public key and verify with OpenSSL; Signature Verify (valid, then other "+
				"data)",
			signWithServerKey(signer))
	}

	// [signatures/digested-data/rsassa-pss]
	// The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
	// the signature over the message.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
	// 6.1.56 in 2.1, 6.1.63 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PSS"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <SaltLength type="Integer" value="32"/>
	//       <MaskGenerator type="Enumeration" value="MGF1"/>
	//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <DigestedData type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaSignature, "Digested Data (RSASSA-PSS, SHA-256)", "the digest computed here",
		"Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, "+
			"SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
		digestedRSA)
	// [signatures/digested-data/rsa-pkcs-1-v1-5]
	// The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
	// the signature over the message.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
	// 6.1.56 in 2.1, 6.1.63 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//     </CryptographicParameters>
	//     <DigestedData type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaSignature, "Digested Data (RSA PKCS#1 v1.5, SHA-256)", "the digest computed here",
		"Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; "+
			"PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL "+
			"over the message; Signature Verify (Digested Data)",
		digestedRSAPKCS1)
	// [signatures/digested-data/ecdsa]
	// The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
	// the signature over the message.
	// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
	// 6.1.56 in 2.1, 6.1.63 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
	//     </CryptographicParameters>
	//     <DigestedData type="ByteString" value="(32 bytes)"/>
	//   </RequestPayload>
	s.check(areaSignature, "Digested Data (ECDSA P-256, SHA-256)", "the digest computed here",
		"Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; "+
			"ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested "+
			"Data)",
		digestedEC)

	postQuantum := []serverSigner{
		{"ML-DSA-65", "by name", kmipkit.CryptographicAlgorithmMLDSA65, 0, false, false},
		{"ML-DSA-65", byValueVariant, kmipkit.CryptographicAlgorithmMLDSA65, 0, false, true},
		{"SLH-DSA-SHA2-128s", "by name", kmipkit.CryptographicAlgorithmSLHDSASHA2_128s, 0, false, false},
		{"SLH-DSA-SHA2-128s", byValueVariant, kmipkit.CryptographicAlgorithmSLHDSASHA2_128s, 0, false, true},
	}
	for _, signer := range postQuantum {
		// [signatures/post-quantum]
		// A signature of a pair that the server made is Valid for its data, and is not for other
		// data. In KMIP 2.x the algorithm has no name: a check sends the number it has in 3.0.
		// It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
		// version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0
		// value, in this version's message.
		// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
		// 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
		// 3.0).
		// It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's message
		// (in the others change CryptographicAlgorithm, Name, NameType, NameValue):
		//   <Operation type="Enumeration" value="CreateKeyPair"/>
		//   <RequestPayload>
		//     <CommonAttributes>
		//       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
		//     </CommonAttributes>
		//     <PrivateKeyAttributes>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0-private"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//       <CryptographicUsageMask type="Integer" value="Sign"/>
		//     </PrivateKeyAttributes>
		//     <PublicKeyAttributes>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0-public"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//       <CryptographicUsageMask type="Integer" value="Verify"/>
		//     </PublicKeyAttributes>
		//   </RequestPayload>
		s.check(areaSignature, signer.row, signer.variant,
			"Create Key Pair ("+signer.row+"); Activate; Sign with no Cryptographic Parameters; "+
				"Signature Verify (valid, then other data)",
			signWithServerKey(signer))
	}

	for _, signer := range []jwsSigner{
		{"JWS: RS256", "RS256", kmipkit.CryptographicAlgorithmRSA, 2048, 0},
		{"JWS: PS256", "PS256", kmipkit.CryptographicAlgorithmRSA, 2048, 0},
		{"JWS: ES256", "ES256", kmipkit.CryptographicAlgorithmEC, 256, kmipkit.RecommendedCurveP256},
		{"JWS: EdDSA (Ed25519)", "EdDSA", kmipkit.CryptographicAlgorithmEd25519, 256, 0},
	} {
		// [signing-tokens/generated-pair]
		// With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a
		// JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
		// It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
		// KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
		// in 2.0 and 2.1, 4.18 in 3.0).
		// It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
		// CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
		// more):
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
		//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(39 bytes)"/>
		//   </RequestPayload>
		s.check(areaTokens, signer.row, "a pair the server generates",
			"Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md "+
				"gives); verify with OpenSSL the signature as JWS writes it",
			signToken(signer))
	}
}

// ---- MAC and MAC Verify -------------------------------------------------------

// macVerify is MAC Verify of the right data, and then of other data.
// parameters may be nil.
func macVerify(s *session, id string, data, mac []byte, parameters *kmipkit.Item) bool {
	request := &kmipkit.MACVerifyRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(data),
		MACData:                 mac,
	}
	verified := &kmipkit.MACVerifyResponse{}
	if !s.send("MAC Verify", request, verified) ||
		!s.ensure(verified.ValidityIndicator == kmipkit.ValidityIndicatorValid,
			"a valid MAC gives %s", validityText(verified.ValidityIndicator)) {
		return false
	}
	request.Data = kmipkit.DataBytes([]byte("other data"))
	answer := &kmipkit.MACVerifyResponse{}
	sent := s.send("MAC Verify of other data", request, answer)
	return invalidOrRefused(s, sent, answer.ValidityIndicator, "the MAC of other data")
}

// macOf is MAC: the code, which the response must have.
func macOf(s *session, id string, data []byte, parameters *kmipkit.Item) ([]byte, bool) {
	answer := &kmipkit.MACResponse{}
	if !s.send("MAC", &kmipkit.MACRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes(data),
	}, answer) {
		return nil, false
	}
	if answer.MACData == nil {
		return nil, s.failWrong("no MAC Data")
	}
	return answer.MACData, true
}

type hmacRow struct {
	row       string
	algorithm kmipkit.CryptographicAlgorithm
	hash      kmipkit.HashingAlgorithm
}

var hmacs = []hmacRow{
	{"HMAC-MD5", kmipkit.CryptographicAlgorithmHMACMD5, kmipkit.HashingAlgorithmMD5},
	{"HMAC-SHA1", kmipkit.CryptographicAlgorithmHMACSHA1, kmipkit.HashingAlgorithmSHA1},
	{"HMAC-SHA224", kmipkit.CryptographicAlgorithmHMACSHA224, kmipkit.HashingAlgorithmSHA224},
	{"HMAC-SHA256", kmipkit.CryptographicAlgorithmHMACSHA256, kmipkit.HashingAlgorithmSHA256},
	{"HMAC-SHA384", kmipkit.CryptographicAlgorithmHMACSHA384, kmipkit.HashingAlgorithmSHA384},
	{"HMAC-SHA512", kmipkit.CryptographicAlgorithmHMACSHA512, kmipkit.HashingAlgorithmSHA512},
	{"HMAC-SHA3-224", kmipkit.CryptographicAlgorithmHMACSHA3_224, kmipkit.HashingAlgorithmSHA3_224},
	{"HMAC-SHA3-256", kmipkit.CryptographicAlgorithmHMACSHA3_256, kmipkit.HashingAlgorithmSHA3_256},
	{"HMAC-SHA3-384", kmipkit.CryptographicAlgorithmHMACSHA3_384, kmipkit.HashingAlgorithmSHA3_384},
	{"HMAC-SHA3-512", kmipkit.CryptographicAlgorithmHMACSHA3_512, kmipkit.HashingAlgorithmSHA3_512},
}

// hmacNaming is how the request says which HMAC it wants.
type hmacNaming int

const (
	hmacByAlgorithm hmacNaming = iota // Cryptographic Algorithm in the parameters
	hmacByKey                         // no Cryptographic Parameters
	hmacByHash                        // Hashing Algorithm in the parameters
)

var hmacVariants = []string{
	"Cryptographic Algorithm in the parameters",
	"no Cryptographic Parameters: the key's algorithm",
	"Hashing Algorithm in the parameters",
}

func hmacBothWays(hmac hmacRow, naming hmacNaming) checkBody {
	return func(s *session) bool {
		var parameters *kmipkit.Item
		switch naming {
		case hmacByAlgorithm:
			parameters = kitPadded(hmac.algorithm, 0, 0)
		case hmacByHash:
			parameters = kitPadded(0, 0, hmac.hash)
		}
		material := kitBytes(60, 32)
		id, ok := s.registerSymmetric(hmac.algorithm, material, macUsage)
		if !ok {
			return false
		}
		data := []byte("the data both ends authenticate")
		mac, ok := macOf(s, id, data, parameters)
		if !ok {
			return false
		}
		expected, ok := localHMAC(hmac.hash, material, data)
		if !ok {
			return s.failWrong("this OpenSSL does not have the hash")
		}
		if !s.ensure(sameBytes(mac, expected), "MAC Data is %s, OpenSSL computes %s",
			kitHex(mac), kitHex(expected)) {
			return false
		}
		return macVerify(s, id, data, expected, parameters)
	}
}

func cmacBothWays(keyBytes int) checkBody {
	return func(s *session) bool {
		material := kitBytes(61, keyBytes)
		id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, macUsage)
		if !ok {
			return false
		}
		data := []byte("the data both ends authenticate")
		parameters := kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeCMAC, 0)
		mac, ok := macOf(s, id, data, parameters)
		if !ok {
			return false
		}
		expected, done := localCMAC(material, data)
		if !s.localOK(done) || !s.ensure(sameBytes(mac, expected), "MAC Data is %s, OpenSSL computes %s",
			kitHex(mac), kitHex(expected)) {
			return false
		}
		return macVerify(s, id, data, expected, parameters)
	}
}

func gmac(s *session) bool {
	material := kitBytes(62, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, macUsage)
	if !ok {
		return false
	}
	data := []byte("the data both ends authenticate")
	parameters := kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeGCM, 0)
	mac, ok := macOf(s, id, data, parameters)
	if !ok || !s.ensure(len(mac) == 28, "MAC Data has %d bytes, expected IV (12) and tag (16)",
		len(mac)) {
		return false
	}
	iv, tag := mac[:12], mac[12:28]
	// GMAC is GCM over no plaintext, with the data as additional data.
	_, expected, done := localSeal(localCipher("AES-256-GCM"), material, iv, data, []byte{})
	if !s.localOK(done) || !s.ensure(sameBytes(tag, expected), "the tag is not the GMAC OpenSSL computes") {
		return false
	}
	return macVerify(s, id, data, mac, parameters)
}

func macs(s *session) {
	for _, hmac := range hmacs {
		for naming, variant := range hmacVariants {
			// [macs/hmac]
			// The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
			// for it and not for other data. The algorithm is said in one of three ways.
			// It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5:
			// no Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
			// parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
			// KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
			// 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
			// 3.0).
			// It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in
			// the others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
			//   <Operation type="Enumeration" value="MAC"/>
			//   <RequestPayload>
			//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
			//     <CryptographicParameters>
			//       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
			//     </CryptographicParameters>
			//     <Data type="ByteString" value="(31 bytes)"/>
			//   </RequestPayload>
			s.check(areaMac, hmac.row, variant,
				"Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with "+
					"OpenSSL; MAC Verify (valid, then other data)",
				hmacBothWays(hmac, hmacNaming(naming)))
		}
	}

	for _, keyBytes := range []int{16, 24, 32} {
		// [macs/aes-cmac]
		// The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
		// it and not for other data.
		// It makes 3 checks: AES-128 | AES-192 | AES-256.
		// KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
		// 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
		// 3.0).
		// It sends, in KMIP 2.1, for AES-128:
		//   <Operation type="Enumeration" value="MAC"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <BlockCipherMode type="Enumeration" value="CMAC"/>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(31 bytes)"/>
		//   </RequestPayload>
		s.check(areaMac, "AES-CMAC", fmt.Sprintf("AES-%d", keyBytes*8),
			"Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "+
				"Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data)",
			cmacBothWays(keyBytes))
	}

	// The answer of MAC has no place for an IV: where it goes is its own.
	// [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
	// Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
	// it: OpenSSL computes the same tag with that IV.
	// KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
	// 2.1, 6.1.39 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="MAC"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(31 bytes)"/>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "AES-GMAC, the IV before the tag", "AES-256",
		"Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher "+
			"Mode GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other data)",
		gmac)
}

// ---- Hash ---------------------------------------------------------------------

type hashRow struct {
	row       string
	algorithm kmipkit.HashingAlgorithm
}

var hashCases = []hashRow{
	{"MD5", kmipkit.HashingAlgorithmMD5},
	{"SHA-1", kmipkit.HashingAlgorithmSHA1},
	{"SHA-224", kmipkit.HashingAlgorithmSHA224},
	{"SHA-256", kmipkit.HashingAlgorithmSHA256},
	{"SHA-384", kmipkit.HashingAlgorithmSHA384},
	{"SHA-512", kmipkit.HashingAlgorithmSHA512},
	{"SHA-512/224", kmipkit.HashingAlgorithmSHA512_224},
	{"SHA-512/256", kmipkit.HashingAlgorithmSHA512_256},
	{"SHA3-224", kmipkit.HashingAlgorithmSHA3_224},
	{"SHA3-256", kmipkit.HashingAlgorithmSHA3_256},
	{"SHA3-384", kmipkit.HashingAlgorithmSHA3_384},
	{"SHA3-512", kmipkit.HashingAlgorithmSHA3_512},
	{"RIPEMD-160", kmipkit.HashingAlgorithmRIPEMD160},
}

func hashOneRequest(wanted hashRow) checkBody {
	return func(s *session) bool {
		data := []byte("The quick brown fox jumps over the lazy dog")
		hashed := &kmipkit.HashResponse{}
		if !s.send("Hash", &kmipkit.HashRequest{
			CryptographicParameters: kitPadded(0, 0, wanted.algorithm),
			Data:                    kmipkit.DataBytes(data),
		}, hashed) {
			return false
		}
		if hashed.Data == nil {
			return s.failWrong("no Data")
		}
		expected, ok := localHashed(wanted.algorithm, data)
		if !ok {
			s.note("this OpenSSL does not have the algorithm: the digest is not compared")
			return true
		}
		return s.ensure(sameBytes(hashed.Data, expected), "the digest is %s, OpenSSL computes %s",
			kitHex(hashed.Data), kitHex(expected))
	}
}

func hashes(s *session) {
	for _, wanted := range hashCases {
		// [hashes/one-request]
		// The hash is the one that OpenSSL computes of the same data.
		// It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
		// KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
		// (11.21 in 2.0 and 2.1, 11.23 in 3.0).
		// It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
		//   <Operation type="Enumeration" value="Hash"/>
		//   <RequestPayload>
		//     <CryptographicParameters>
		//       <HashingAlgorithm type="Enumeration" value="MD5"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(43 bytes)"/>
		//   </RequestPayload>
		s.check(areaHash, wanted.row, "one request",
			"Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL",
			hashOneRequest(wanted))
	}
}

// ---- Derive Key ---------------------------------------------------------------

// derivationParameters is a Derivation Parameters structure. What is nil is
// left out.
func derivationParameters(cryptographic *cryptoParameters, initializationVector, derivationData,
	salt []byte, iterationCount *int32) *kmipkit.Item {
	item := kmipkit.Structure(kmipkit.TagDerivationParameters)
	if cryptographic != nil {
		item.Add(makeParameters(cryptographic))
	}
	if initializationVector != nil {
		item.Add(kmipkit.Bytes(kmipkit.TagInitializationVector, initializationVector))
	}
	if derivationData != nil {
		item.Add(kmipkit.Bytes(kmipkit.TagDerivationData, derivationData))
	}
	if salt != nil {
		item.Add(kmipkit.Bytes(kmipkit.TagSalt, salt))
	}
	if iterationCount != nil {
		item.Add(kmipkit.Integer(kmipkit.TagIterationCount, *iterationCount))
	}
	return item
}

// derive is Derive Key: an AES key of bits bits from base, and its bytes.
func derive(s *session, base string, method kmipkit.DerivationMethod, parameters *kmipkit.Item,
	bits int32) ([]byte, bool) {
	derived := &kmipkit.DeriveKeyResponse{}
	if !s.send("Derive Key", &kmipkit.DeriveKeyRequest{
		ObjectType:           kmipkit.ObjectTypeSymmetricKey,
		UniqueIdentifiers:    []kmipkit.ID{kmipkit.TextID(base)},
		DerivationMethod:     method,
		DerivationParameters: parameters,
		Attributes:           kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, bits, cipherUsage),
	}, derived) {
		return nil, false
	}
	s.track(derived.UniqueIdentifier.Text)
	return s.getBytes(derived.UniqueIdentifier.Text)
}

// derivationBase is a 256-bit AES key the check knows, allowed to derive
// keys.
func derivationBase(s *session, material []byte) (string, bool) {
	return s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material,
		kmipkit.CryptographicUsageMaskDeriveKey|cipherUsage)
}

// hashedDerivation is a row of the table whose derivation takes a hash.
type hashedDerivation struct {
	row  string
	hash kmipkit.HashingAlgorithm
}

func derivePBKDF2(wanted hashedDerivation) checkBody {
	return func(s *session) bool {
		password := []byte("correct horse battery staple")
		base, ok := s.registerPassword(password)
		if !ok {
			return false
		}
		salt := kitBytes(70, 16)
		parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: wanted.hash}, nil, nil, salt,
			ptr[int32](1000))
		key, ok := derive(s, base, kmipkit.DerivationMethodPBKDF2, parameters, 256)
		if !ok {
			return false
		}
		expected, could := localPBKDF2(wanted.hash, password, salt, 1000, 32)
		return s.ensure(could && sameBytes(key, expected), "the derived key is not what OpenSSL derives")
	}
}

func deriveHKDF(wanted hashedDerivation) checkBody {
	return func(s *session) bool {
		material := kitBytes(71, 32)
		base, ok := derivationBase(s, material)
		if !ok {
			return false
		}
		salt := kitBytes(72, 16)
		info := []byte("kmipkit-interop")
		parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: wanted.hash}, nil, info, salt, nil)
		key, ok := derive(s, base, kmipkit.DerivationMethodHKDF, parameters, 256)
		if !ok {
			return false
		}
		expected, done := localHKDF(wanted.hash, material, salt, info, 32)
		if !s.localOK(done) {
			return false
		}
		return s.ensure(sameBytes(key, expected), "the derived key is not what OpenSSL derives")
	}
}

func deriveHash(s *session) bool {
	material := kitBytes(73, 32)
	base, ok := derivationBase(s, material)
	if !ok {
		return false
	}
	parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		nil, nil, nil, nil)
	key, ok := derive(s, base, kmipkit.DerivationMethodHASH, parameters, 128)
	if !ok {
		return false
	}
	expected, done := localHashed(kmipkit.HashingAlgorithmSHA256, material)
	if !s.localOK(done) {
		return false
	}
	return s.ensure(sameBytes(key, expected[:16]),
		"the derived key is not the truncated hash of the base key")
}

func deriveHMAC(s *session) bool {
	material := kitBytes(74, 32)
	base, ok := derivationBase(s, material)
	if !ok {
		return false
	}
	data := []byte("kmipkit-interop")
	parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		nil, data, nil, nil)
	key, ok := derive(s, base, kmipkit.DerivationMethodHMAC, parameters, 128)
	if !ok {
		return false
	}
	expected, done := localHMAC(kmipkit.HashingAlgorithmSHA256, material, data)
	if !s.localOK(done) {
		return false
	}
	return s.ensure(sameBytes(key, expected[:16]),
		"the derived key is not the truncated HMAC of the derivation data")
}

// agree is one side of a key agreement: the shared secret of a private key
// and the other side's public key, and a key derived from it.
func agree(s *session, private, public string) ([]byte, bool) {
	derived := &kmipkit.DeriveKeyResponse{}
	if !s.send("Derive Key", &kmipkit.DeriveKeyRequest{
		ObjectType:           kmipkit.ObjectTypeSecretData,
		UniqueIdentifiers:    []kmipkit.ID{kmipkit.TextID(private), kmipkit.TextID(public)},
		DerivationMethod:     kmipkit.DerivationMethodAsymmetricKey,
		DerivationParameters: derivationParameters(nil, nil, nil, nil, nil),
		Attributes: kmipkit.NewAttributes().
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey)),
	}, derived) {
		return nil, false
	}
	secret := derived.UniqueIdentifier.Text
	s.track(secret)
	if !s.activate(secret) {
		return nil, false
	}
	// The server does not let the shared secret out (Not Extractable), so a
	// key derived from it is compared.
	parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		nil, []byte("kmipkit-interop"), kitBytes(78, 16), nil)
	return derive(s, secret, kmipkit.DerivationMethodHKDF, parameters, 256)
}

func deriveByAgreement(s *session) bool {
	usage := kmipkit.CryptographicUsageMaskKeyAgreement | kmipkit.CryptographicUsageMaskDeriveKey
	privateA, publicA, ok := s.keyPair(kmipkit.CryptographicAlgorithmECDH, 256,
		kmipkit.RecommendedCurveCURVE25519, usage, usage)
	if !ok {
		return false
	}
	privateB, publicB, ok := s.keyPair(kmipkit.CryptographicAlgorithmECDH, 256,
		kmipkit.RecommendedCurveCURVE25519, usage, usage)
	if !ok {
		return false
	}
	one, ok := agree(s, privateA, publicB)
	if !ok {
		return false
	}
	other, ok := agree(s, privateB, publicA)
	if !ok {
		return false
	}
	if !s.ensure(len(one) == 32 && sameBytes(one, other), "the two sides derive different keys") {
		return false
	}
	_, publicC, ok := s.keyPair(kmipkit.CryptographicAlgorithmECDH, 256,
		kmipkit.RecommendedCurveCURVE25519, usage, usage)
	if !ok {
		return false
	}
	third, ok := agree(s, privateA, publicC)
	return ok && s.ensure(!sameBytes(third, one), "the key agreed with a third pair is the same")
}

// otherDerivation is a row of the table for a derivation method this suite
// only asks for.
type otherDerivation struct {
	row    string
	method kmipkit.DerivationMethod
}

// awsParameters: the Derivation Data of AWS Signature Version 4 are three, in
// order: the Date, the Region and the Service (KMIP 2.1, 7.12). It is HMAC with
// SHA-256.
func awsParameters(region string) *kmipkit.Item {
	parameters := derivationParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256},
		nil, nil, nil, nil)
	for _, part := range []string{"20150830", region, "iam"} {
		parameters.Add(kmipkit.Bytes(kmipkit.TagDerivationData, []byte(part)))
	}
	return parameters
}

func deriveOther(wanted otherDerivation) checkBody {
	return func(s *session) bool {
		material := kitBytes(75, 32)
		base, ok := derivationBase(s, material)
		if !ok {
			return false
		}
		iv, data := kitBytes(76, 16), kitBytes(77, 16)
		cryptographic := cryptoParameters{BlockCipherMode: kmipkit.BlockCipherModeCBC,
			HashingAlgorithm: kmipkit.HashingAlgorithmSHA256, CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES}
		aws := wanted.method == kmipkit.DerivationMethodAWSSignatureVersion4
		parameters := derivationParameters(&cryptographic, iv, data, nil, nil)
		if aws {
			parameters = awsParameters("us-east-1")
		}
		key, ok := derive(s, base, wanted.method, parameters, 128)
		if !ok || !s.ensure(len(key) == 16, "the derived key has %d bytes", len(key)) {
			return false
		}
		if wanted.method == kmipkit.DerivationMethodENCRYPT {
			expected, done := localCrypt(localCipher("AES-256-CBC"), true, material, iv, data, false)
			return s.localOK(done) && s.ensure(sameBytes(key, expected),
				"the derived key is not the Derivation Data encrypted with the base key")
		}
		again, ok := derive(s, base, wanted.method, parameters, 128)
		if !ok || !s.ensure(sameBytes(key, again), "the same request gives another key") {
			return false
		}
		parameters = derivationParameters(&cryptographic, iv, kitBytes(79, 16), nil, nil)
		if aws {
			parameters = awsParameters("eu-west-1")
		}
		other, ok := derive(s, base, wanted.method, parameters, 128)
		return ok && s.ensure(len(other) == 16, "the derived key has %d bytes", len(other)) &&
			s.ensure(!sameBytes(key, other), "other Derivation Data gives the same key")
	}
}

func derivations(s *session) {
	pbkdf2 := []hashedDerivation{
		{"PBKDF2, SHA-1", kmipkit.HashingAlgorithmSHA1},
		{"PBKDF2, SHA-256", kmipkit.HashingAlgorithmSHA256},
		{"PBKDF2, SHA-512", kmipkit.HashingAlgorithmSHA512},
	}
	for _, wanted := range pbkdf2 {
		// [derivations/pbkdf2]
		// The key derived from a password is the one that OpenSSL derives with the same salt,
		// iterations and hash.
		// It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
		// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
		// 2.0, 7.12 in 2.1, 7.13 in 3.0).
		// It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
		//   <Operation type="Enumeration" value="DeriveKey"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <DerivationMethod type="Enumeration" value="PBKDF2"/>
		//     <DerivationParameters>
		//       <CryptographicParameters>
		//         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
		//       </CryptographicParameters>
		//       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
		//       <IterationCount type="Integer" value="1000"/>
		//     </DerivationParameters>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaDerivation, wanted.row, "from Secret Data, 1000 iterations",
			"Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing "+
				"Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL",
			derivePBKDF2(wanted))
	}

	hkdf := []hashedDerivation{
		{"HKDF, SHA-256", kmipkit.HashingAlgorithmSHA256},
		{"HKDF, SHA-512", kmipkit.HashingAlgorithmSHA512},
	}
	for _, wanted := range hkdf {
		// [derivations/hkdf]
		// The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data
		// are the `info` of HKDF.
		// It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
		// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
		// 2.0, 7.12 in 2.1, 7.13 in 3.0).
		// It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
		//   <Operation type="Enumeration" value="DeriveKey"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <DerivationMethod type="Enumeration" value="HKDF"/>
		//     <DerivationParameters>
		//       <CryptographicParameters>
		//         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       </CryptographicParameters>
		//       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
		//       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
		//     </DerivationParameters>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaDerivation, wanted.row, "with Salt and Derivation Data as info",
			"Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing "+
				"Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL",
			deriveHKDF(wanted))
	}

	// [derivations/hash-sha-256]
	// The key is the start of the hash of the base key.
	// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
	// 7.12 in 2.1, 7.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeriveKey"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <DerivationMethod type="Enumeration" value="HASH"/>
	//     <DerivationParameters>
	//       <CryptographicParameters>
	//         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       </CryptographicParameters>
	//     </DerivationParameters>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="128"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaDerivation, "HASH, SHA-256", "the hash of the base key",
		"Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; "+
			"compare with the first 16 bytes of SHA-256 of the key",
		deriveHash)
	// [derivations/hmac-sha-256]
	// The key is the start of the HMAC of the Derivation Data with the base key.
	// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
	// 7.12 in 2.1, 7.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="DeriveKey"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <DerivationMethod type="Enumeration" value="HMAC"/>
	//     <DerivationParameters>
	//       <CryptographicParameters>
	//         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       </CryptographicParameters>
	//       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
	//     </DerivationParameters>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="128"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaDerivation, "HMAC, SHA-256", "HMAC of the Derivation Data under the base key",
		"Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; "+
			"AES-128); Get; compare with the first 16 bytes of the HMAC",
		deriveHMAC)

	// [derivations/asymmetric-key]
	// Two pairs agree on one secret, from both sides, and another pair does not get it. It is
	// looked at in the keys derived from it, because the secret may not leave the server.
	// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
	// 7.12 in 2.1, 7.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicDomainParameters>
	//         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
	//       </CryptographicDomainParameters>
	//     </CommonAttributes>
	//     <PrivateKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-private"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
	//     </PrivateKeyAttributes>
	//     <PublicKeyAttributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0-public"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
	//     </PublicKeyAttributes>
	//   </RequestPayload>
	s.check(areaDerivation, "Asymmetric Key",
		"key agreement between two X25519 pairs, from both sides",
		"Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; "+
			"Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data "+
			"of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; "+
			"Get both keys; compare; the same from the first side with a third pair, which must "+
			"give another key",
		deriveByAgreement)

	others := []otherDerivation{
		{"ENCRYPT", kmipkit.DerivationMethodENCRYPT},
		{"NIST 800-108-C", kmipkit.DerivationMethodNIST800_108C},
		{"NIST 800-108-F", kmipkit.DerivationMethodNIST800_108F},
		{"NIST 800-108-DPI", kmipkit.DerivationMethodNIST800_108DPI},
		{"AWS Signature Version 4", kmipkit.DerivationMethodAWSSignatureVersion4},
	}
	for _, wanted := range others {
		// The standard leaves open what the others give (the counter, the
		// label).
		proof := "Get; the same request again, which must give the same key; the same with other " +
			"Derivation Data, which must give another key"
		if wanted.method == kmipkit.DerivationMethodENCRYPT {
			proof = "Get; compare with OpenSSL"
		}
		sent := "the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data"
		if wanted.method == kmipkit.DerivationMethodAWSSignatureVersion4 {
			sent = "the method, SHA-256, Derivation Data: a date, a region and a service"
		}
		// [derivations/from-a-key]
		// The key is the one that is computed here in the same way if KMIP says enough to do it; if
		// not, the same request gives the same key, and other data another one.
		// It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
		// more.
		// KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
		// 2.0, 7.12 in 2.1, 7.13 in 3.0).
		// It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
		// DerivationMethod, InitializationVector):
		//   <Operation type="Enumeration" value="DeriveKey"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
		//     <DerivationParameters>
		//       <CryptographicParameters>
		//         <BlockCipherMode type="Enumeration" value="CBC"/>
		//         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       </CryptographicParameters>
		//       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
		//       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
		//     </DerivationParameters>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="128"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaDerivation, wanted.row, "from an AES-256 key",
			"Register (AES-256, Derive Key); Activate; Derive Key ("+sent+"; AES-128); "+proof,
			deriveOther(wanted))
	}
}

// ---- Key wrapping -------------------------------------------------------------

// keyInformation is an Encryption Key Information or MAC/Signature Key
// Information structure (tag). parameters may be nil.
func keyInformation(s *session, tag kmipkit.Tag, key string, parameters *cryptoParameters) *kmipkit.Item {
	information := kmipkit.Structure(tag, s.uniqueIdentifier(kmipkit.TagUniqueIdentifier, key))
	if parameters != nil {
		information.Add(makeParameters(parameters))
	}
	return information
}

// specification is a Key Wrapping Specification that encrypts with kek.
// parameters may be nil, and encoding 0: not given.
func specification(s *session, kek string, parameters *cryptoParameters,
	encoding kmipkit.EncodingOption) *kmipkit.Item {
	item := kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
		keyInformation(s, kmipkit.TagEncryptionKeyInformation, kek, parameters))
	if encoding != 0 {
		item.Add(kmipkit.Enumeration(kmipkit.TagEncodingOption, encoding))
	}
	return item
}

// wrappedBytes are the wrapped bytes of a key block, which must say how it
// was wrapped, and its Key Wrapping Data.
func wrappedBytes(s *session, object *kmipkit.Item) ([]byte, *kmipkit.Item, bool) {
	block := kitKeyBlock(object)
	if block == nil {
		return nil, nil, s.failWrong("the response has no key block")
	}
	data := block.Child(kmipkit.TagKeyWrappingData)
	if data == nil {
		return nil, nil, s.failWrong("the key block has no Key Wrapping Data: the key came unwrapped")
	}
	value := block.Child(kmipkit.TagKeyValue)
	if value == nil || value.Type != kmipkit.ItemTypeByteString {
		return nil, nil, s.failWrong("the key block has Key Wrapping Data, and a Key Value that is a " +
			"structure instead of the wrapped bytes")
	}
	return value.Bytes, data, true
}

// getWrapped is Get with a Key Wrapping Specification: the object, its
// wrapped bytes and its Key Wrapping Data.
func getWrapped(s *session, key string, spec *kmipkit.Item) (*kmipkit.Item, []byte, *kmipkit.Item, bool) {
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(key), KeyWrappingSpecification: spec},
		got) {
		return nil, nil, nil, false
	}
	wrapped, data, ok := wrappedBytes(s, got.Object)
	return got.Object, wrapped, data, ok
}

// expectEncoding: Key Wrapping Data must say how the key was encoded before
// it was wrapped: without an Encoding Option, in TTLV (2.1 §3.1, Key Wrapping
// Data).
func expectEncoding(s *session, data *kmipkit.Item, expected kmipkit.EncodingOption) bool {
	said := kmipkit.EncodingOption(childEnumeration(data, kmipkit.TagEncodingOption))
	none := ""
	if said == 0 {
		said, none = kmipkit.EncodingOptionTTLVEncoding, " (it has no Encoding Option)"
	}
	return s.ensure(said == expected, "Key Wrapping Data says %s%s, and the key is wrapped with %s",
		enumName(kmipkit.TagEncodingOption, uint32(said)), none,
		enumName(kmipkit.TagEncodingOption, uint32(expected)))
}

// wrapScheme is a symmetric wrapping scheme to check against OpenSSL.
type wrapScheme int

const (
	schemeKeyWrap wrapScheme = iota
	schemeKeyWrapPadded
	// schemeGCM has the IV in Key Wrapping Data, "if required by the wrapping
	// method" (KMIP 2.1, 3.3), and the tag after the ciphertext.
	schemeGCM
	// schemeGCMIVInside has the IV before the ciphertext, and nothing in Key
	// Wrapping Data.
	schemeGCMIVInside
)

func schemeParameters(scheme wrapScheme) cryptoParameters {
	mode := kmipkit.BlockCipherModeGCM
	switch scheme {
	case schemeKeyWrap:
		mode = kmipkit.BlockCipherModeNISTKeyWrap
	case schemeKeyWrapPadded:
		mode = kmipkit.BlockCipherModeAESKeyWrapPadding
	}
	return modeParameters(kmipkit.CryptographicAlgorithmAES, mode, 0)
}

// schemeUnwrap unwraps with OpenSSL what the server wrapped; data is its
// Key Wrapping Data.
func schemeUnwrap(s *session, scheme wrapScheme, kek, wrapped []byte, data *kmipkit.Item) ([]byte, bool) {
	switch scheme {
	case schemeKeyWrap:
		out, could := localAESUnwrap(kek, wrapped, false)
		clearOpenSSLErrors()
		return out, could || s.failWrong("OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)")
	case schemeKeyWrapPadded:
		out, could := localAESUnwrap(kek, wrapped, true)
		clearOpenSSLErrors()
		return out, could || s.failWrong("OpenSSL cannot unwrap the key with AES Key Wrap with "+
			"Padding (RFC 5649)")
	case schemeGCM:
		iv := childBytes(data, kmipkit.TagIVCounterNonce)
		if !s.ensure(iv != nil, "no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it") {
			return nil, false
		}
		body := 0
		if len(wrapped) > 16 {
			body = len(wrapped) - 16
		}
		if !s.isSealed(iv, wrapped[body:]) {
			return nil, false
		}
		out, could := localOpen(localCipher("AES-256-GCM"), kek, iv, nil, wrapped[:body], wrapped[body:])
		clearOpenSSLErrors()
		return out, could || s.failWrong("OpenSSL cannot open the wrapped key with the IV of Key "+
			"Wrapping Data")
	}
	if !s.ensure(len(wrapped) > 28, "the wrapped key is too short") {
		return nil, false
	}
	out, could := localOpen(localCipher("AES-256-GCM"), kek, wrapped[:12], nil, wrapped[12:len(wrapped)-16],
		wrapped[len(wrapped)-16:])
	clearOpenSSLErrors()
	return out, could || s.failWrong("OpenSSL cannot open the wrapped key as IV || ciphertext || tag")
}

// schemeWrap wraps with OpenSSL, the way the server is expected to unwrap: the
// wrapped key, and the IV for Key Wrapping Data if it goes there.
func schemeWrap(s *session, scheme wrapScheme, kek, key []byte) (wrapped, ofData []byte, ok bool) {
	if scheme == schemeKeyWrap || scheme == schemeKeyWrapPadded {
		wrapped, ok = localAESWrap(kek, key, scheme == schemeKeyWrapPadded)
		return wrapped, nil, s.localOK(ok)
	}
	iv := kitBytes(80, 12)
	ciphertext, tag, done := localSeal(localCipher("AES-256-GCM"), kek, iv, nil, key)
	if !s.localOK(done) {
		return nil, nil, false
	}
	if scheme == schemeGCM {
		return slices.Concat(ciphertext, tag), iv, true
	}
	return slices.Concat(iv, ciphertext, tag), nil, true
}

// wrappingPair registers the key encryption key and the key to wrap, both
// known here.
func wrappingPair(s *session, scheme wrapScheme) (kek string, kekMaterial []byte, key string, keyMaterial []byte, ok bool) {
	kekMaterial = kitBytes(81, 32)
	keyMaterial = kitBytes(82, 32)
	// A server wraps only with Cryptographic Parameters that the wrapping
	// key has as an attribute (KMIP 2.1, 7.18): those of the scheme.
	parameters := schemeParameters(scheme)
	if kek, ok = s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, kekMaterial, wrapUsage, &parameters); !ok {
		return
	}
	key, ok = s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, keyMaterial, cipherUsage)
	return
}

// wrappedKey is a Symmetric Key whose key block holds a wrapped key and
// says how it was wrapped. iv is nil if there is none.
func wrappedKey(s *session, kek string, parameters *cryptoParameters, wrapped, iv []byte) *kmipkit.Item {
	data := kmipkit.Structure(kmipkit.TagKeyWrappingData,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodEncrypt),
		keyInformation(s, kmipkit.TagEncryptionKeyInformation, kek, parameters))
	if iv != nil {
		data.Add(kmipkit.Bytes(kmipkit.TagIVCounterNonce, iv))
	}
	data.Add(kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding))

	block := kmipkit.Structure(kmipkit.TagKeyBlock,
		kmipkit.Enumeration(kmipkit.TagKeyFormatType, kmipkit.KeyFormatTypeRaw),
		// The Key Value of a wrapped key is the wrapped bytes themselves.
		kmipkit.Bytes(kmipkit.TagKeyValue, wrapped),
		kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
		kmipkit.Integer(kmipkit.TagCryptographicLength, 256),
		data)
	return makeKey(kmipkit.TagSymmetricKey, block)
}

// importUnwrapping is Import of a wrapped key the server is to unwrap, and
// Get of the result: its key bytes must be keyMaterial.
func importUnwrapping(s *session, object *kmipkit.Item, keyMaterial []byte) bool {
	imported := &kmipkit.ImportResponse{}
	if !s.send("Import", &kmipkit.ImportRequest{
		UniqueIdentifier: kmipkit.TextID(s.newName()),
		ObjectType:       kmipkit.ObjectTypeSymmetricKey,
		KeyWrapType:      kmipkit.KeyWrapTypeNotWrapped,
		Attributes:       kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage),
		Object:           object,
	}, imported) {
		return false
	}
	s.track(imported.UniqueIdentifier.Text)
	got, ok := s.get(imported.UniqueIdentifier.Text)
	if !ok {
		return false
	}
	key, ok := s.keyBytes(got)
	return s.ensure(ok && sameBytes(key, keyMaterial), "Get returned %s", describe(got))
}

// getAs is Get with a Key Wrap Type: the object.
func getAs(s *session, step, id string, keyWrapType kmipkit.KeyWrapType) (*kmipkit.Item, bool) {
	got := &kmipkit.GetResponse{}
	if !s.send(step, &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id), KeyWrapType: keyWrapType}, got) {
		return nil, false
	}
	return got.Object, true
}

type symmetricWrapping struct {
	row    string
	scheme wrapScheme
}

func getWrappedAndUnwrap(wanted symmetricWrapping) checkBody {
	return func(s *session) bool {
		kek, kekMaterial, key, keyMaterial, ok := wrappingPair(s, wanted.scheme)
		if !ok {
			return false
		}
		parameters := schemeParameters(wanted.scheme)
		spec := specification(s, kek, &parameters, kmipkit.EncodingOptionNoEncoding)
		_, wrapped, data, ok := getWrapped(s, key, spec)
		if !ok {
			return false
		}
		method := childEnumeration(data, kmipkit.TagWrappingMethod)
		if !s.ensure(kmipkit.WrappingMethod(method) == kmipkit.WrappingMethodEncrypt, "the Wrapping Method is %s",
			enumName(kmipkit.TagWrappingMethod, method)) ||
			!expectEncoding(s, data, kmipkit.EncodingOptionNoEncoding) {
			return false
		}
		unwrapped, ok := schemeUnwrap(s, wanted.scheme, kekMaterial, wrapped, data)
		if !ok {
			return false
		}
		return s.ensure(sameBytes(unwrapped, keyMaterial),
			"what OpenSSL unwraps (%d bytes) is not the key", len(unwrapped))
	}
}

func exportWrappedAndUnwrap(wanted symmetricWrapping) checkBody {
	return func(s *session) bool {
		kek, kekMaterial, key, keyMaterial, ok := wrappingPair(s, wanted.scheme)
		if !ok {
			return false
		}
		parameters := schemeParameters(wanted.scheme)
		out, ok := s.export(&kmipkit.ExportRequest{
			UniqueIdentifier:         kmipkit.TextID(key),
			KeyWrappingSpecification: specification(s, kek, &parameters, kmipkit.EncodingOptionNoEncoding),
		})
		if !ok {
			return false
		}
		wrapped, data, ok := wrappedBytes(s, out.object)
		if !ok || !expectEncoding(s, data, kmipkit.EncodingOptionNoEncoding) {
			return false
		}
		unwrapped, ok := schemeUnwrap(s, wanted.scheme, kekMaterial, wrapped, data)
		if !ok {
			return false
		}
		return s.ensure(sameBytes(unwrapped, keyMaterial), "what OpenSSL unwraps is not the key")
	}
}

func registerWrapped(wanted symmetricWrapping) checkBody {
	return func(s *session) bool {
		kekMaterial := kitBytes(83, 32)
		kek, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, kekMaterial, wrapUsage)
		if !ok {
			return false
		}
		keyMaterial := kitBytes(84, 32)
		wrapped, iv, ok := schemeWrap(s, wanted.scheme, kekMaterial, keyMaterial)
		if !ok {
			return false
		}
		parameters := schemeParameters(wanted.scheme)
		object := wrappedKey(s, kek, &parameters, wrapped, iv)
		id, ok := s.register(object, kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage))
		if !ok {
			return false
		}
		plainKey, ok := getAs(s, "Get (Not Wrapped)", id, kmipkit.KeyWrapTypeNotWrapped)
		if !ok {
			return false
		}
		bytesGot, ok := s.keyBytes(plainKey)
		if !s.ensure(ok && sameBytes(bytesGot, keyMaterial), "Get (Not Wrapped) returned %s", describe(plainKey)) {
			return false
		}
		registered, ok := getAs(s, "Get (As Registered)", id, kmipkit.KeyWrapTypeAsRegistered)
		if !ok {
			return false
		}
		bytesGot, _, ok = wrappedBytes(s, registered)
		if !ok {
			return false
		}
		return s.ensure(sameBytes(bytesGot, wrapped),
			"Get (As Registered) returned other bytes than the ones registered")
	}
}

func importWrapped(wanted symmetricWrapping) checkBody {
	return func(s *session) bool {
		kekMaterial := kitBytes(85, 32)
		kek, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, kekMaterial, wrapUsage)
		if !ok {
			return false
		}
		keyMaterial := kitBytes(86, 32)
		wrapped, iv, ok := schemeWrap(s, wanted.scheme, kekMaterial, keyMaterial)
		if !ok {
			return false
		}
		parameters := schemeParameters(wanted.scheme)
		return importUnwrapping(s, wrappedKey(s, kek, &parameters, wrapped, iv), keyMaterial)
	}
}

// encodingText is an Encoding Option of a response as the Rust verifier
// prints it.
func encodingText(data *kmipkit.Item) string {
	encoding := childEnumeration(data, kmipkit.TagEncodingOption)
	switch kmipkit.EncodingOption(encoding) {
	case 0:
		return "None"
	case kmipkit.EncodingOptionNoEncoding:
		return "Some(NoEncoding)"
	case kmipkit.EncodingOptionTTLVEncoding:
		return "Some(TtlvEncoding)"
	}
	return fmt.Sprintf("Some(Unknown(0x%08x))", encoding)
}

// expectTTLVKeyValue: the unwrapped bytes must be the TTLV encoding of a
// Key Value with the key.
func expectTTLVKeyValue(s *session, unwrapped, keyMaterial []byte) bool {
	item, err := kmipkit.Decode(kmipkit.EncodingTTLV, unwrapped)
	if err != nil {
		return s.failWrong("the unwrapped data (%d bytes) is not TTLV: %s", len(unwrapped),
			failure(err).Message)
	}
	if !s.ensure(item.Tag == kmipkit.TagKeyValue, "the unwrapped TTLV is a %s, expected a Key Value",
		tagLabel(item.Tag)) {
		return false
	}
	material := item.Child(kmipkit.TagKeyMaterial)
	if material == nil {
		return s.failWrong("the Key Value has no Key Material")
	}
	s.note("the unwrapped data is a TTLV-encoded Key Value")
	if material.Type == kmipkit.ItemTypeByteString {
		return s.ensure(sameBytes(material.Bytes, keyMaterial), "the Key Material is not the key")
	}
	inner := material.Child(kmipkit.TagKey)
	return s.ensure(inner != nil && inner.Type == kmipkit.ItemTypeByteString && sameBytes(inner.Bytes, keyMaterial),
		"the Key Material structure does not hold the key")
}

// getEncoded is Get wrapped with AES Key Wrap with Padding and this
// Encoding Option (0: none), unwrapped with OpenSSL: the key, the Key
// Wrapping Data and what OpenSSL unwraps.
func getEncoded(s *session, encoding kmipkit.EncodingOption, noteEncoding bool) ([]byte, *kmipkit.Item, []byte, bool) {
	kek, kekMaterial, key, keyMaterial, ok := wrappingPair(s, schemeKeyWrapPadded)
	if !ok {
		return nil, nil, nil, false
	}
	parameters := schemeParameters(schemeKeyWrapPadded)
	_, wrapped, data, ok := getWrapped(s, key, specification(s, kek, &parameters, encoding))
	if !ok {
		return nil, nil, nil, false
	}
	if noteEncoding {
		s.note("Encoding Option in the response: %s", encodingText(data))
	}
	unwrapped, ok := schemeUnwrap(s, schemeKeyWrapPadded, kekMaterial, wrapped, data)
	return keyMaterial, data, unwrapped, ok
}

func ttlvEncodingAsked(s *session) bool {
	keyMaterial, data, unwrapped, ok := getEncoded(s, kmipkit.EncodingOptionTTLVEncoding, false)
	if !ok || !expectEncoding(s, data, kmipkit.EncodingOptionTTLVEncoding) {
		return false
	}
	return expectTTLVKeyValue(s, unwrapped, keyMaterial)
}

func ttlvEncodingByDefault(s *session) bool {
	keyMaterial, data, unwrapped, ok := getEncoded(s, 0, true)
	if !ok {
		return false
	}
	if sameBytes(unwrapped, keyMaterial) {
		if !expectEncoding(s, data, kmipkit.EncodingOptionNoEncoding) {
			return false
		}
		s.note("the server chose No Encoding and said so")
		return true
	}
	return expectEncoding(s, data, kmipkit.EncodingOptionTTLVEncoding) && expectTTLVKeyValue(s, unwrapped, keyMaterial)
}

// rsaWrapping is a way of wrapping with an RSA key.
type rsaWrapping struct {
	row        string
	variant    string
	parameters cryptoParameters
}

var rsaWrappings = []rsaWrapping{
	{"RSA-OAEP", "SHA-256", oaep(kmipkit.HashingAlgorithmSHA256)},
	{"RSA-OAEP", "SHA-1", oaep(kmipkit.HashingAlgorithmSHA1)},
	{"RSA PKCS#1 v1.5", "Padding Method PKCS1 v1.5", rsaPadded(kmipkit.PaddingMethodPKCS1V1_5, 0)},
	{"Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)", "Padding Method None, SHA-256",
		rsaPadded(kmipkit.PaddingMethodNone, kmipkit.HashingAlgorithmSHA256)},
}

func rsaGetWrapped(wanted rsaWrapping) checkBody {
	return func(s *session) bool {
		public, ok := s.registerRSAPublic(&wanted.parameters)
		if !ok {
			return false
		}
		keyMaterial := kitBytes(87, 32)
		key, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, keyMaterial, cipherUsage)
		if !ok {
			return false
		}
		spec := specification(s, public, &wanted.parameters, kmipkit.EncodingOptionNoEncoding)
		_, wrapped, data, ok := getWrapped(s, key, spec)
		if !ok || !expectEncoding(s, data, kmipkit.EncodingOptionNoEncoding) {
			return false
		}
		hash := wanted.parameters.HashingAlgorithm
		var unwrapped []byte
		if wanted.parameters.PaddingMethod == kmipkit.PaddingMethodNone {
			// RSA-OAEP of an AES key, then that key wrapping ours with RFC 5649.
			if !s.ensure(len(wrapped) > 256, "the wrapped key has only %d bytes", len(wrapped)) {
				return false
			}
			aes, could := localRSADecrypt(localRSA(), hash, wrapped[:256])
			clearOpenSSLErrors()
			if !could {
				return s.failWrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP")
			}
			unwrapped, could = localAESUnwrap(aes, wrapped[256:], true)
			clearOpenSSLErrors()
			if !could {
				return s.failWrong("OpenSSL cannot unwrap the rest with RFC 5649")
			}
		} else {
			var could bool
			unwrapped, could = localRSADecrypt(localRSA(), hash, wrapped)
			clearOpenSSLErrors()
			if !could {
				return s.failWrong("OpenSSL cannot decrypt the wrapped key with these parameters")
			}
		}
		return s.ensure(sameBytes(unwrapped, keyMaterial), "what OpenSSL unwraps is not the key")
	}
}

// wrappedForACloud is a private key wrapped through the library, which asks for
// the two wrappings and reads nothing: OpenSSL opens them.
func wrappedForACloud(s *session) bool {
	private, _, ok := s.registerRSA()
	if !ok {
		return false
	}
	cloud, could := localPublicKeyToDER(localRSA())
	if !s.localOK(could) {
		return false
	}
	if s.connection() == nil {
		return false
	}
	wrapped, err := kmipkit.BYOKWrap(s.client, kmipkit.TextID(private), kmipkit.CloudAWS, cloud, "")
	if !s.settle("Wrap for a cloud", err) ||
		!s.ensure(len(wrapped) > 256, "the wrapped key has only %d bytes", len(wrapped)) {
		return false
	}
	aes, could := localRSADecrypt(localRSA(), kmipkit.HashingAlgorithmSHA256, wrapped[:256])
	clearOpenSSLErrors()
	if !could {
		return s.failWrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP")
	}
	unwrapped, could := localAESUnwrap(aes, wrapped[256:], true)
	clearOpenSSLErrors()
	if !could {
		return s.failWrong("OpenSSL cannot unwrap the rest with RFC 5649")
	}
	// Its bytes may be others: PKCS#8 has more than one way to write a key.
	key := s.privateOf(makeKeyBlock(kmipkit.KeyFormatTypePKCS8, unwrapped, kmipkit.CryptographicAlgorithmRSA, 2048))
	return key != nil && s.ensure(localKeysEqual(key, localRSA()), "what OpenSSL unwraps is not the key")
}

func rsaRegisterWrapped(s *session) bool {
	private, _, ok := s.registerRSA()
	if !ok {
		return false
	}
	keyMaterial := kitBytes(88, 32)
	wrapped, done := localRSAEncrypt(localRSA(), kmipkit.HashingAlgorithmSHA256, keyMaterial)
	if !s.localOK(done) {
		return false
	}
	parameters := oaep(kmipkit.HashingAlgorithmSHA256)
	object := wrappedKey(s, private, &parameters, wrapped, nil)
	id, ok := s.register(object, kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage))
	if !ok {
		return false
	}
	plainKey, ok := getAs(s, "Get (Not Wrapped)", id, kmipkit.KeyWrapTypeNotWrapped)
	if !ok {
		return false
	}
	bytesGot, ok := s.keyBytes(plainKey)
	return s.ensure(ok && sameBytes(bytesGot, keyMaterial), "Get (Not Wrapped) returned %s", describe(plainKey))
}

// copyChild adds to parent a copy of the item tag of source, if it has one.
func copyChild(parent, source *kmipkit.Item, tag kmipkit.Tag) {
	if child := source.Child(tag); child != nil {
		parent.Add(child.Clone())
	}
}

// wrappingPairRow is a key pair the server generates to wrap with.
type wrappingPairRow struct {
	row       string
	variant   string
	algorithm kmipkit.CryptographicAlgorithm
	curve     kmipkit.RecommendedCurve
}

func wrapWithPair(wanted wrappingPairRow) checkBody {
	return func(s *session) bool {
		private, public, ok := s.keyPair(wanted.algorithm, 256, wanted.curve,
			kmipkit.CryptographicUsageMaskDecrypt|kmipkit.CryptographicUsageMaskUnwrapKey,
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskWrapKey)
		if !ok {
			return false
		}
		keyMaterial := kitBytes(89, 32)
		key, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, keyMaterial, cipherUsage)
		if !ok {
			return false
		}
		spec := specification(s, public, nil, kmipkit.EncodingOptionNoEncoding)
		object, wrapped, data, ok := getWrapped(s, key, spec)
		if !ok || !expectEncoding(s, data, kmipkit.EncodingOptionNoEncoding) ||
			!s.ensure(!sameBytes(wrapped, keyMaterial), "the key came back unwrapped") {
			return false
		}
		// The block as it came, with the private key named as the one that
		// unwraps it.
		newData := kmipkit.Structure(kmipkit.TagKeyWrappingData)
		copyChild(newData, data, kmipkit.TagWrappingMethod)
		newData.Add(keyInformation(s, kmipkit.TagEncryptionKeyInformation, private, nil))
		copyChild(newData, data, kmipkit.TagMACSignatureKeyInformation)
		copyChild(newData, data, kmipkit.TagMACSignature)
		copyChild(newData, data, kmipkit.TagIVCounterNonce)
		copyChild(newData, data, kmipkit.TagEncodingOption)
		block := kitKeyBlock(object)
		newBlock := kmipkit.Structure(kmipkit.TagKeyBlock)
		copyChild(newBlock, block, kmipkit.TagKeyFormatType)
		copyChild(newBlock, block, kmipkit.TagKeyCompressionType)
		copyChild(newBlock, block, kmipkit.TagKeyValue)
		copyChild(newBlock, block, kmipkit.TagCryptographicAlgorithm)
		copyChild(newBlock, block, kmipkit.TagCryptographicLength)
		newBlock.Add(newData)
		return importUnwrapping(s, makeKey(kmipkit.TagSymmetricKey, newBlock), keyMaterial)
	}
}

func getWithMAC(s *session) bool {
	macMaterial, keyMaterial := kitBytes(90, 32), kitBytes(91, 32)
	parameters := plain(kmipkit.CryptographicAlgorithmHMACSHA256)
	macKey, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmHMACSHA256, macMaterial, macUsage, &parameters)
	if !ok {
		return false
	}
	key, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, keyMaterial, cipherUsage)
	if !ok {
		return false
	}
	spec := kmipkit.Structure(kmipkit.TagKeyWrappingSpecification,
		kmipkit.Enumeration(kmipkit.TagWrappingMethod, kmipkit.WrappingMethodMACSign),
		keyInformation(s, kmipkit.TagMACSignatureKeyInformation, macKey, &parameters),
		kmipkit.Enumeration(kmipkit.TagEncodingOption, kmipkit.EncodingOptionNoEncoding))
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(key), KeyWrappingSpecification: spec},
		got) {
		return false
	}
	block := kitKeyBlock(got.Object)
	if block == nil {
		return s.failWrong("no key block")
	}
	data := block.Child(kmipkit.TagKeyWrappingData)
	if data == nil {
		return s.failWrong("the key block has no Key Wrapping Data")
	}
	method := childEnumeration(data, kmipkit.TagWrappingMethod)
	named, _ := childText(data.Child(kmipkit.TagMACSignatureKeyInformation), kmipkit.TagUniqueIdentifier)
	if !s.ensure(kmipkit.WrappingMethod(method) == kmipkit.WrappingMethodMACSign, "the Wrapping Method is %s",
		enumName(kmipkit.TagWrappingMethod, method)) ||
		!s.ensure(named == macKey, "Key Wrapping Data does not name the MAC key") {
		return false
	}
	// Nothing is encrypted: the key is there, as it is.
	var found []byte
	if value := block.Child(kmipkit.TagKeyValue); value != nil && value.Type == kmipkit.ItemTypeByteString {
		found = value.Bytes
	} else if found, ok = s.blockBytes(block); !ok {
		return false
	}
	expected, done := localHMAC(kmipkit.HashingAlgorithmSHA256, macMaterial, keyMaterial)
	return s.localOK(done) && s.ensure(sameBytes(found, keyMaterial), "Get returned other key material") &&
		s.ensure(sameBytes(childBytes(data, kmipkit.TagMACSignature), expected),
			"the MAC/Signature is not the HMAC-SHA256 of the key")
}

func wrapping(s *session) {
	symmetricWrappings := []symmetricWrapping{
		{"AES Key Wrap (RFC 3394)", schemeKeyWrap},
		{"AES Key Wrap with Padding (RFC 5649)", schemeKeyWrapPadded},
		{"AES-GCM", schemeGCM},
		{"Key wrapping: AES-GCM, the IV inside the wrapped key", schemeGCMIVInside},
	}
	for _, wanted := range symmetricWrappings {
		// [wrapping/aes-get]
		// OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
		// It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
		// Specification | AES Key Wrap with Padding (RFC 5649) | and more.
		// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
		// 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
		// It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
		// TagLength):
		//   <Operation type="Enumeration" value="Get"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyWrappingSpecification>
		//       <WrappingMethod type="Enumeration" value="Encrypt"/>
		//       <EncryptionKeyInformation>
		//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//         <CryptographicParameters>
		//           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
		//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//         </CryptographicParameters>
		//       </EncryptionKeyInformation>
		//       <EncodingOption type="Enumeration" value="NoEncoding"/>
		//     </KeyWrappingSpecification>
		//   </RequestPayload>
		s.check(areaOf(wanted.row, areaWrapping), wanted.row,
			"Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
			"Register a wrapping key (with the parameters as its Cryptographic Parameters) "+
				"and a key (AES-256); Activate; Get (Key Wrapping "+
				"Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "+
				"OpenSSL",
			getWrappedAndUnwrap(wanted))
		if wanted.scheme == schemeKeyWrap {
			s.also(areaBaseObject, "Key Wrapping Data")
			s.also(areaBaseObject, "Key Wrapping Specification")
		}
		// [wrapping/aes-export]
		// OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
		// It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
		// AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
		// KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in
		// 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
		// It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
		// TagLength):
		//   <Operation type="Enumeration" value="Export"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyWrappingSpecification>
		//       <WrappingMethod type="Enumeration" value="Encrypt"/>
		//       <EncryptionKeyInformation>
		//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//         <CryptographicParameters>
		//           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
		//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//         </CryptographicParameters>
		//       </EncryptionKeyInformation>
		//       <EncodingOption type="Enumeration" value="NoEncoding"/>
		//     </KeyWrappingSpecification>
		//   </RequestPayload>
		s.check(areaOf(wanted.row, areaWrapping), wanted.row,
			"Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
			"Register a wrapping key (with the parameters as its Cryptographic Parameters) "+
				"and a key (AES-256); Activate; Export (Key Wrapping "+
				"Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with "+
				"OpenSSL",
			exportWrappedAndUnwrap(wanted))
		// [wrapping/aes-register]
		// The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it
		// not wrapped, and the wrapped ones if it is asked for it as it was registered.
		// It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
		// AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
		// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3);
		// Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
		// It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
		// IVCounterNonce, KeyValue, TagLength):
		//   <Operation type="Enumeration" value="Register"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//     </Attributes>
		//     <SymmetricKey>
		//       <KeyBlock>
		//         <KeyFormatType type="Enumeration" value="Raw"/>
		//         <KeyValue type="ByteString" value="(40 bytes)"/>
		//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//         <CryptographicLength type="Integer" value="256"/>
		//         <KeyWrappingData>
		//           <WrappingMethod type="Enumeration" value="Encrypt"/>
		//           <EncryptionKeyInformation>
		//             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//             <CryptographicParameters>
		//               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
		//               <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//             </CryptographicParameters>
		//           </EncryptionKeyInformation>
		//           <EncodingOption type="Enumeration" value="NoEncoding"/>
		//         </KeyWrappingData>
		//       </KeyBlock>
		//     </SymmetricKey>
		//   </RequestPayload>
		s.check(areaOf(wanted.row, areaWrapping), wanted.row,
			"Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
			"Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the "+
				"wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No "+
				"Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)",
			registerWrapped(wanted))
		// [wrapping/aes-import]
		// Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
		// It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
		// AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
		// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
		// It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
		// IVCounterNonce, KeyValue, TagLength):
		//   <Operation type="Enumeration" value="Import"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <KeyWrapType type="Enumeration" value="NotWrapped"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//     </Attributes>
		//     <SymmetricKey>
		//       <KeyBlock>
		//         <KeyFormatType type="Enumeration" value="Raw"/>
		//         <KeyValue type="ByteString" value="(40 bytes)"/>
		//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//         <CryptographicLength type="Integer" value="256"/>
		//         <KeyWrappingData>
		//           <WrappingMethod type="Enumeration" value="Encrypt"/>
		//           <EncryptionKeyInformation>
		//             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//             <CryptographicParameters>
		//               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
		//               <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//             </CryptographicParameters>
		//           </EncryptionKeyInformation>
		//           <EncodingOption type="Enumeration" value="NoEncoding"/>
		//         </KeyWrappingData>
		//       </KeyBlock>
		//     </SymmetricKey>
		//   </RequestPayload>
		s.check(areaOf(wanted.row, areaWrapping), wanted.row,
			"Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
			"Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not "+
				"Wrapped; the wrapped key block); Get",
			importWrapped(wanted))
	}

	// [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
	// What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and
	// has the bytes of the key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
	// 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyWrappingSpecification>
	//       <WrappingMethod type="Enumeration" value="Encrypt"/>
	//       <EncryptionKeyInformation>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         </CryptographicParameters>
	//       </EncryptionKeyInformation>
	//       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
	//     </KeyWrappingSpecification>
	//   </RequestPayload>
	s.check(areaWrapping, "Encoding Option: TTLV Encoding",
		"Get wrapped, Encoding Option TTLV Encoding",
		"Register a wrapping key (with the parameters as its Cryptographic Parameters) "+
			"and a key; Activate; Get (Key Wrapping Specification: "+
			"Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the "+
			"TTLV",
		ttlvEncodingAsked)
	// [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
	// With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
	// Value.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
	// 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyWrappingSpecification>
	//       <WrappingMethod type="Enumeration" value="Encrypt"/>
	//       <EncryptionKeyInformation>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         </CryptographicParameters>
	//       </EncryptionKeyInformation>
	//     </KeyWrappingSpecification>
	//   </RequestPayload>
	s.check(areaWrapping, "Encoding Option: TTLV Encoding",
		"Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
		"Register a wrapping key (with the parameters as its Cryptographic Parameters) "+
			"and a key; Activate; Get (Key Wrapping Specification: "+
			"Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode "+
			"the TTLV",
		ttlvEncodingByDefault)

	for _, wanted := range rsaWrappings {
		// [wrapping/rsa-get]
		// OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has
		// the bytes of the key.
		// It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
		// wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
		// v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
		// (Padding Method None, SHA-256); unwrap with OpenSSL.
		// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
		// 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
		// It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
		// others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
		// PaddingMethod):
		//   <Operation type="Enumeration" value="Get"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyWrappingSpecification>
		//       <WrappingMethod type="Enumeration" value="Encrypt"/>
		//       <EncryptionKeyInformation>
		//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//         <CryptographicParameters>
		//           <PaddingMethod type="Enumeration" value="OAEP"/>
		//           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//           <MaskGenerator type="Enumeration" value="MGF1"/>
		//           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
		//         </CryptographicParameters>
		//       </EncryptionKeyInformation>
		//       <EncodingOption type="Enumeration" value="NoEncoding"/>
		//     </KeyWrappingSpecification>
		//   </RequestPayload>
		s.check(areaOf(wanted.row, areaWrapping), wanted.row, fmt.Sprintf("Get wrapped (%s); unwrap with OpenSSL", wanted.variant),
			"Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) "+
				"and an AES-256 key; Activate; Get (Key "+
				"Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); "+
				"unwrap with OpenSSL",
			rsaGetWrapped(wanted))
	}
	// [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
	// A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an
	// RSA key. OpenSSL opens both, and has the key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
	// 7.18 in 2.1, 7.19 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="PKCS_8"/>
	//     <KeyWrappingSpecification>
	//       <WrappingMethod type="Enumeration" value="Encrypt"/>
	//       <EncryptionKeyInformation>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
	//           <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         </CryptographicParameters>
	//       </EncryptionKeyInformation>
	//       <EncodingOption type="Enumeration" value="NoEncoding"/>
	//     </KeyWrappingSpecification>
	//   </RequestPayload>
	s.check(areaWrapping, "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
		"a private key, PKCS#8; unwrap with OpenSSL",
		"Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 "+
			"key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES "+
			"Key Wrap with Padding); unwrap both with OpenSSL",
		wrappedForACloud)
	// [wrapping/rsa-oaep]
	// The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives
	// the bytes of the key.
	// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SymmetricKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue type="ByteString" value="(bytes)"/>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//         <KeyWrappingData>
	//           <WrappingMethod type="Enumeration" value="Encrypt"/>
	//           <EncryptionKeyInformation>
	//             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//             <CryptographicParameters>
	//               <PaddingMethod type="Enumeration" value="OAEP"/>
	//               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//               <MaskGenerator type="Enumeration" value="MGF1"/>
	//               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//             </CryptographicParameters>
	//           </EncryptionKeyInformation>
	//           <EncodingOption type="Enumeration" value="NoEncoding"/>
	//         </KeyWrappingData>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(areaWrapping, "RSA-OAEP",
		"Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
		"Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); "+
			"Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap "+
			"Type Not Wrapped)",
		rsaRegisterWrapped)

	pairs := []wrappingPairRow{
		{"ECIES (NIST curves)", "P-256", kmipkit.CryptographicAlgorithmEC, kmipkit.RecommendedCurveP256},
		{"Salsa sealed box (X25519)", "X25519", kmipkit.CryptographicAlgorithmECDH,
			kmipkit.RecommendedCurveCURVE25519},
	}
	for _, wanted := range pairs {
		// [vendor-cosmian/wrapped-with-a-public-key]
		// Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not
		// have, and unwraps it with the private one: the key is the same.
		// It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it
		// back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public
		// key; Import it back with the private key.
		// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
		// 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
		// It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
		// Import it back with the private key:
		//   <Operation type="Enumeration" value="Get"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyWrappingSpecification>
		//       <WrappingMethod type="Enumeration" value="Encrypt"/>
		//       <EncryptionKeyInformation>
		//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
		//       </EncryptionKeyInformation>
		//       <EncodingOption type="Enumeration" value="NoEncoding"/>
		//     </KeyWrappingSpecification>
		//   </RequestPayload>
		s.check(areaVendorCosmian, wanted.row,
			fmt.Sprintf("Get wrapped with a %s public key; Import it back with the private key", wanted.variant),
			"Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping "+
				"Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not "+
				"Wrapped; the wrapped block naming the private key); Get",
			wrapWithPair(wanted))
	}

	// [wrapping/wrapping-method-mac-sign]
	// Get gives the key with a MAC over it, which is the one that OpenSSL computes.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
	// 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyWrappingSpecification>
	//       <WrappingMethod type="Enumeration" value="MACSign"/>
	//       <MACSignatureKeyInformation>
	//         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
	//         <CryptographicParameters>
	//           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
	//         </CryptographicParameters>
	//       </MACSignatureKeyInformation>
	//       <EncodingOption type="Enumeration" value="NoEncoding"/>
	//     </KeyWrappingSpecification>
	//   </RequestPayload>
	s.check(areaWrapping, "Wrapping Method: MAC/sign", "Get with a MAC over the key",
		"Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) "+
			"and an AES-256 key; Activate; Get (Key Wrapping "+
			"Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key "+
			"and the MAC with OpenSSL",
		getWithMAC)
}

func checksAlgorithms(s *session) {
	keyGeneration(s)
	keyPairs(s)
	symmetricEncryption(s)
	asymmetricEncryption(s)
	signatures(s)
	macs(s)
	hashes(s)
	derivations(s)
	wrapping(s)
}
