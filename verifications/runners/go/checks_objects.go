package main

// Managed objects, base objects, transparent key structures and key format
// types. The counterpart of verifications/runners/rust/src/checks/objects.rs and
// verifications/runners/c/checks_objects.c: the same checks, in the same order.

/*
#cgo pkg-config: libcrypto
#include <stdlib.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

// Why OpenSSL could not do the last thing asked of it. It is read in the
// same call as the failure: the error queue belongs to a thread, and a
// goroutine may run the next call on another one.
static void ob_reason(char *reason, size_t size)
{
    unsigned long code = ERR_peek_last_error();
    if (code != 0) {
        ERR_error_string_n(code, reason, size);
    }
    ERR_clear_error();
}

// A private key in PKCS#8, PKCS#1 or ECPrivateKey: OpenSSL tells which.
// NULL, with the reason, if OpenSSL cannot read it.
static EVP_PKEY *ob_private_from_der(const unsigned char *der, size_t len, char *reason,
                                     size_t size)
{
    const unsigned char *cursor = der;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &cursor, (long)len);
    if (key == NULL) {
        ob_reason(reason, size);
        return NULL;
    }
    ERR_clear_error();
    return key;
}

// A public key in a PKCS#1 RSAPublicKey (pkcs1) or a SubjectPublicKeyInfo.
// NULL, with the reason, if OpenSSL cannot read it.
static EVP_PKEY *ob_public_from_der(int pkcs1, const unsigned char *der, size_t len, char *reason,
                                    size_t size)
{
    const unsigned char *cursor = der;
    EVP_PKEY *key = pkcs1 ? d2i_PublicKey(EVP_PKEY_RSA, NULL, &cursor, (long)len)
                          : d2i_PUBKEY(NULL, &cursor, (long)len);
    if (key == NULL) {
        ob_reason(reason, size);
        return NULL;
    }
    ERR_clear_error();
    return key;
}

// Whether the numbers of a private key fit together.
static int ob_check(EVP_PKEY *key)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    int right = ctx != NULL && EVP_PKEY_check(ctx) == 1;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return right;
}

// A new Diffie-Hellman key of the 2048-bit group with a 256-bit subgroup of
// RFC 5114; NULL if OpenSSL cannot make it.
static EVP_PKEY *ob_dh_key(void)
{
    EVP_PKEY *key = NULL;
    char group[] = "dh_2048_256";
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_end(),
    };
    // "DHX" is the kind of key that keeps the Q of its group.
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DHX", NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) != 1 ||
        EVP_PKEY_CTX_set_params(ctx, parameters) != 1 || EVP_PKEY_keygen(ctx, &key) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void ob_clear_error(void)
{
    ERR_clear_error();
}
*/
import "C"

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

const (
	objSign   = kmipkit.CryptographicUsageMaskSign
	objVerify = kmipkit.CryptographicUsageMaskVerify

	// What a private key that is registered to be used may do, and its
	// public key.
	objPrivateUsage = objSign | kmipkit.CryptographicUsageMaskDecrypt | kmipkit.CryptographicUsageMaskUnwrapKey
	objPublicUsage  = objVerify | kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskWrapKey

	// The curve of the EC keys these checks register.
	objCurve = "prime256v1"
)

// For the optional booleans of a request, which are pointers.
var objYes = true

// ---- Small things -------------------------------------------------------------

// objSignedNumber is a positive number as KMIP writes a Big Integer: two's
// complement, so with a zero byte in front when its top bit is set.
func objSignedNumber(number []byte) []byte {
	if len(number) == 0 || number[0]&0x80 == 0 {
		return number
	}
	return append([]byte{0}, number...)
}

// objNumberOf is the number in the Big Integer tag of a transparent key
// structure; nil if the structure does not have it.
func objNumberOf(material *kmipkit.Item, tag kmipkit.Tag) *big.Int {
	bytes := childBytes(material, tag)
	if bytes == nil {
		return nil
	}
	return new(big.Int).SetBytes(bytes)
}

// objJoined is first followed by second.
func objJoined(first, second []byte) []byte {
	out := make([]byte, 0, len(first)+len(second))
	out = append(out, first...)
	return append(out, second...)
}

// objReasonText is the text C wrote into a reason buffer.
func objReasonText(reason []C.char) string {
	text := C.GoString(&reason[0])
	if text == "" {
		return "no error was recorded"
	}
	return text
}

// objExpectObject fails unless Get returned the kind of object tag is the
// item of.
func (s *session) objExpectObject(object *kmipkit.Item, tag kmipkit.Tag) bool {
	return s.ensure(object != nil && object.Tag == tag, "Get returned a %s", describe(object))
}

func objFormatName(format kmipkit.KeyFormatType) string {
	return enumName(kmipkit.TagKeyFormatType, uint32(format))
}

func objFormatOf(block *kmipkit.Item) kmipkit.KeyFormatType {
	return kmipkit.KeyFormatType(childEnumeration(block, kmipkit.TagKeyFormatType))
}

func (s *session) objExpectFormat(block *kmipkit.Item, format kmipkit.KeyFormatType) bool {
	return s.ensure(objFormatOf(block) == format, "the key came in the format %s, expected %s",
		objFormatName(objFormatOf(block)), objFormatName(format))
}

// objCurveName is the OpenSSL curve of a Recommended Curve; false, failing
// the check, for one this suite does not use.
func (s *session) objCurveName(curve uint32) (string, bool) {
	switch kmipkit.RecommendedCurve(curve) {
	case kmipkit.RecommendedCurveP256:
		return "prime256v1", true
	case kmipkit.RecommendedCurveP384:
		return "secp384r1", true
	case kmipkit.RecommendedCurveP521:
		return "secp521r1", true
	case kmipkit.RecommendedCurveSECP256K1:
		return "secp256k1", true
	case kmipkit.RecommendedCurveP224:
		return "secp224r1", true
	case kmipkit.RecommendedCurveP192:
		return "prime192v1", true
	case kmipkit.RecommendedCurveBRAINPOOLP256R1:
		return "brainpoolP256r1", true
	}
	return "", s.failWrong("the key is on the curve %s", enumName(kmipkit.TagRecommendedCurve, curve))
}

func objIsStructure(item *kmipkit.Item) bool {
	return item != nil && item.Type == kmipkit.ItemTypeStructure
}

// ---- Keys out of key blocks ----------------------------------------------------

// objRSAFields are the fields of a Transparent RSA Private Key and the names
// OpenSSL gives them. The first three are enough to hold the key; the
// others are the CRT values.
var objRSAFields = []struct {
	tag       kmipkit.Tag
	parameter string
}{
	{kmipkit.TagModulus, C.OSSL_PKEY_PARAM_RSA_N},
	{kmipkit.TagPublicExponent, C.OSSL_PKEY_PARAM_RSA_E},
	{kmipkit.TagPrivateExponent, C.OSSL_PKEY_PARAM_RSA_D},
	{kmipkit.TagP, C.OSSL_PKEY_PARAM_RSA_FACTOR1},
	{kmipkit.TagQ, C.OSSL_PKEY_PARAM_RSA_FACTOR2},
	{kmipkit.TagPrimeExponentP, C.OSSL_PKEY_PARAM_RSA_EXPONENT1},
	{kmipkit.TagPrimeExponentQ, C.OSSL_PKEY_PARAM_RSA_EXPONENT2},
	{kmipkit.TagCRTCoefficient, C.OSSL_PKEY_PARAM_RSA_COEFFICIENT1},
}

const objRSANeeded = 3

// objRSAPrivate is the RSA private key in a Transparent RSA Private Key that
// has, at least, the modulus and both exponents, kept by the session. nil if
// OpenSSL cannot hold it.
func (s *session) objRSAPrivate(material *kmipkit.Item) pkey {
	present := 0
	for _, field := range objRSAFields {
		if childBytes(material, field.tag) != nil {
			present++
		}
	}
	// Without the CRT values OpenSSL can still hold the key.
	given := objRSANeeded
	if present == len(objRSAFields) {
		given = len(objRSAFields)
	}
	parameters := make([]keyParameter, given)
	for i := range parameters {
		parameters[i] = keyParameter{name: objRSAFields[i].parameter, kind: 'n',
			value: childBytes(material, objRSAFields[i].tag)}
	}
	return s.localFromData("RSA", true, parameters)
}

// objECPrivate is the EC private key with the secret number d on curve: the
// public point is computed from it. nil if OpenSSL cannot make it.
func (s *session) objECPrivate(curve string, d []byte) pkey {
	point, ok := localECMultiply(curve, d)
	if !ok {
		return nil
	}
	return s.localFromData("EC", true, []keyParameter{
		{name: C.OSSL_PKEY_PARAM_GROUP_NAME, kind: 't', value: []byte(curve)},
		{name: C.OSSL_PKEY_PARAM_PRIV_KEY, kind: 'n', value: d},
		{name: C.OSSL_PKEY_PARAM_PUB_KEY, kind: 'o', value: point},
	})
}

// privateOf is the private key in a key block, read as its format says, whose
// numbers must fit together, kept by the session; nil, with the failure
// recorded, if this suite cannot read it.
func (s *session) privateOf(block *kmipkit.Item) pkey {
	key := s.objReadPrivate(block)
	if key == nil || !s.ensure(objWorks(key), "the private key does not belong to its public key") {
		return nil
	}
	return key
}

// objWorks reports whether the private part of an RSA or EC key is the one of
// its public part, which is all that comparing public keys looks at.
func objWorks(key pkey) bool {
	if _, factors := localKeyNumber(key, C.OSSL_PKEY_PARAM_RSA_FACTOR1); factors || localKeyType(key) == "EC" {
		return C.ob_check(key) == 1
	}
	C.ob_clear_error()
	// OpenSSL does not check an RSA key without its factors.
	data := []byte("signed with the key returned")
	signature, signed := localSign(key, kmipkit.HashingAlgorithmSHA256, rsaPKCS1, data)
	valid, could := localVerify(key, kmipkit.HashingAlgorithmSHA256, rsaPKCS1, data, signature)
	C.ob_clear_error()
	return signed && could && valid
}

// objIsPrivateFormat reports whether a private key in DER is the structure
// format says: after the version number, a PrivateKeyInfo has a SEQUENCE (the
// algorithm), an RSAPrivateKey an INTEGER (the modulus) and an ECPrivateKey an
// OCTET STRING (the key). OpenSSL reads any of them as any other.
func objIsPrivateFormat(der []byte, format kmipkit.KeyFormatType) bool {
	expected := map[kmipkit.KeyFormatType]byte{kmipkit.KeyFormatTypePKCS8: 0x30,
		kmipkit.KeyFormatTypePKCS1: 0x02, kmipkit.KeyFormatTypeECPrivateKey: 0x04}[format]
	at := 2 + 3
	if len(der) > 1 && der[1]&0x80 != 0 {
		at += int(der[1] & 0x7F)
	}
	return expected == 0 || (len(der) > at && der[at] == expected)
}

func (s *session) objReadPrivate(block *kmipkit.Item) pkey {
	format := objFormatOf(block)
	material := kitKeyMaterial(block)
	if material != nil && material.Type == kmipkit.ItemTypeByteString {
		der, _ := material.AsBytes()
		if !objIsPrivateFormat(der, format) {
			s.failWrong("OpenSSL cannot read the %s private key: it is another structure", objFormatName(format))
			return nil
		}
		var reason [256]C.char
		key := C.ob_private_from_der((*C.uchar)(unsafe.Pointer(cptr(der))), clen(der), &reason[0],
			C.size_t(len(reason)))
		if key == nil {
			s.failWrong("OpenSSL cannot read the %s private key: %s", objFormatName(format),
				objReasonText(reason[:]))
			return nil
		}
		return s.keepKey(key)
	}
	if objIsStructure(material) && format == kmipkit.KeyFormatTypeTransparentRSAPrivateKey &&
		material.Child(kmipkit.TagModulus) != nil &&
		material.Child(kmipkit.TagPrivateExponent) != nil &&
		material.Child(kmipkit.TagPublicExponent) != nil {
		key := s.objRSAPrivate(material)
		if !s.localOK(key != nil) {
			return nil
		}
		return key
	}
	if objIsStructure(material) && format == kmipkit.KeyFormatTypeTransparentECPrivateKey &&
		material.Child(kmipkit.TagD) != nil {
		curve, ok := s.objCurveName(childEnumeration(material, kmipkit.TagRecommendedCurve))
		if !ok {
			return nil
		}
		key := s.objECPrivate(curve, childBytes(material, kmipkit.TagD))
		if !s.localOK(key != nil) {
			return nil
		}
		return key
	}
	s.failWrong("the %s key block does not hold a private key this suite can read", objFormatName(format))
	return nil
}

// publicOf is the public key in a key block, read as its format says, kept by
// the session; nil, with the failure recorded, if this suite cannot read it.
func (s *session) publicOf(block *kmipkit.Item) pkey {
	format := objFormatOf(block)
	material := kitKeyMaterial(block)
	if material != nil && material.Type == kmipkit.ItemTypeByteString {
		der, _ := material.AsBytes()
		var reason [256]C.char
		key := C.ob_public_from_der(cbool(format == kmipkit.KeyFormatTypePKCS1), (*C.uchar)(unsafe.Pointer(cptr(der))), clen(der), &reason[0],
			C.size_t(len(reason)))
		if key == nil {
			s.failWrong("OpenSSL cannot read the %s public key: %s", objFormatName(format),
				objReasonText(reason[:]))
			return nil
		}
		return s.keepKey(key)
	}
	if objIsStructure(material) && format == kmipkit.KeyFormatTypeTransparentRSAPublicKey &&
		material.Child(kmipkit.TagModulus) != nil &&
		material.Child(kmipkit.TagPublicExponent) != nil {
		key := s.localRSAPublic(childBytes(material, kmipkit.TagModulus),
			childBytes(material, kmipkit.TagPublicExponent))
		if !s.localOK(key != nil) {
			return nil
		}
		return key
	}
	if objIsStructure(material) && format == kmipkit.KeyFormatTypeTransparentECPublicKey &&
		material.Child(kmipkit.TagQString) != nil {
		curve, ok := s.objCurveName(childEnumeration(material, kmipkit.TagRecommendedCurve))
		if !ok {
			return nil
		}
		key := s.localECPublic(curve, childBytes(material, kmipkit.TagQString))
		if !s.localOK(key != nil) {
			return nil
		}
		return key
	}
	s.failWrong("the %s key block does not hold a public key this suite can read", objFormatName(format))
	return nil
}

// objSameKey fails unless both are the same key: their public parts are
// compared, so one may be private and the other public. found nil is a key
// that could not be read, whose failure is already recorded.
func (s *session) objSameKey(found, expected pkey) bool {
	if found == nil || expected == nil {
		return false
	}
	return s.ensure(localKeysEqual(found, expected), "the key returned is not the key that was stored")
}

// objKeyOf is the key in a key block: the private one, or the public one.
func (s *session) objKeyOf(block *kmipkit.Item, private bool) pkey {
	if private {
		return s.privateOf(block)
	}
	return s.publicOf(block)
}

// objGetIsKey is Get in the format asked (0: the server's choice), failing
// unless the key block comes in the format expected (0: whichever) and
// holds the key.
func (s *session) objGetIsKey(id string, asked, expected kmipkit.KeyFormatType, private bool, key pkey) bool {
	block, ok := s.getBlock(id, asked)
	if !ok {
		return false
	}
	if expected != 0 && !s.objExpectFormat(block, expected) {
		return false
	}
	return s.objSameKey(s.objKeyOf(block, private), key)
}

// objIsPublicKey is whether the public key id of the server is that of key.
func (s *session) objIsPublicKey(id string, key pkey) bool {
	der, ok := s.publicKeyInfo(id)
	if !ok {
		return false
	}
	var reason [256]C.char
	public := C.ob_public_from_der(0, (*C.uchar)(unsafe.Pointer(cptr(der))), clen(der), &reason[0], C.size_t(len(reason)))
	if public == nil {
		return s.failWrong("OpenSSL cannot read the public key: %s", objReasonText(reason[:]))
	}
	return s.objSameKey(s.keepKey(public), key)
}

// objOfPrivateKeys is the result of a check of a public key in PKCS#8. KMIP
// says of that format that it is an encoded private key: a server that refuses
// to have a public key so does nothing wrong. The first time, the standard way,
// it may be refused for something else.
func (s *session) objOfPrivateKeys(passed bool) bool {
	if !passed && s.wasRefused() && s.way == wayFlexible {
		refused := s.failure.text
		s.forgive() // setFailure keeps the first failure.
		s.setFailure(outcome{kind: outcomeNotInVersion,
			text: "not in this version: KMIP has PKCS#8 for private keys only (" + refused + ")"})
	}
	return passed
}

// objRegisterPair registers a local key pair (PKCS#8 and
// SubjectPublicKeyInfo) and activates both keys.
func (s *session) objRegisterPair(key pkey, algorithm kmipkit.CryptographicAlgorithm,
	bits int32) (string, string, bool) {
	der, ok := localPrivateKeyToPKCS8(key)
	if !s.localOK(ok) {
		return "", "", false
	}
	object := makeKey(kmipkit.TagPrivateKey, makeKeyBlock(kmipkit.KeyFormatTypePKCS8, der, algorithm, bits))
	privateID, ok := s.register(object, kitKeyAttributes(algorithm, bits, objPrivateUsage))
	if !ok {
		return "", "", false
	}
	der, ok = localPublicKeyToDER(key)
	if !s.localOK(ok) {
		return "", "", false
	}
	object = makeKey(kmipkit.TagPublicKey, makeKeyBlock(kmipkit.KeyFormatTypeX509, der, algorithm, bits))
	publicID, ok := s.register(object, kitKeyAttributes(algorithm, bits, objPublicUsage))
	if !ok {
		return "", "", false
	}
	return privateID, publicID, s.activate(privateID) && s.activate(publicID)
}

// registerRSA registers the RSA key pair of the run and activates both keys.
func (s *session) registerRSA() (privateID, publicID string, ok bool) {
	return s.objRegisterPair(localRSA(), kmipkit.CryptographicAlgorithmRSA, 2048)
}

// registerRSAPublic registers and activates the RSA public key of the run as a
// wrapping key, with these Cryptographic Parameters as an attribute.
func (s *session) registerRSAPublic(parameters *cryptoParameters) (string, bool) {
	der, ok := localPublicKeyToDER(localRSA())
	if !s.localOK(ok) {
		return "", false
	}
	algorithm := kmipkit.CryptographicAlgorithmRSA
	object := makeKey(kmipkit.TagPublicKey, makeKeyBlock(kmipkit.KeyFormatTypeX509, der, algorithm, 2048))
	attributes := kitKeyAttributes(algorithm, 2048, objPublicUsage)
	attributes.Add(makeParameters(parameters))
	publicID, ok := s.register(object, attributes)
	return publicID, ok && s.activate(publicID)
}

// objECBits is the KMIP length of a local EC key on curve.
func objECBits(curve string) int32 {
	switch curve {
	case "secp384r1":
		return 384
	case "secp521r1":
		return 521
	}
	return 256
}

// registerEC registers the EC key pair of the run on curve (OpenSSL's name)
// and activates both keys.
func (s *session) registerEC(curve string) (privateID, publicID string, ok bool) {
	return s.objRegisterPair(localEC(curve), kmipkit.CryptographicAlgorithmEC, objECBits(curve))
}

// ---- Managed objects ------------------------------------------------------------

func objSymmetricCreateAndGet(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	object, ok := s.get(id)
	if !ok {
		return false
	}
	return s.objExpectObject(object, kmipkit.TagSymmetricKey)
}

func objSymmetricRegisterAndGet(s *session) bool {
	material := kitBytes(20, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	got, ok := s.getBytes(id)
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(got, material), "Get returned other key material")
}

// objPasswordObject is a Secret Data that is a password in a key block of
// format, with neither algorithm nor length.
func objPasswordObject(format kmipkit.KeyFormatType, secret []byte) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagSecretData,
		kmipkit.Enumeration(kmipkit.TagSecretDataType, kmipkit.SecretDataTypePassword),
		makeKeyBlock(format, secret, 0, 0))
}

func objSecretRegisterAndGet(s *session) bool {
	secret := []byte("a secret that is not a key")
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey))
	id, ok := s.register(objPasswordObject(kmipkit.KeyFormatTypeRaw, secret), attributes)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagSecretData) {
		return false
	}
	kind := childEnumeration(got, kmipkit.TagSecretDataType)
	if !s.ensure(kmipkit.SecretDataType(kind) == kmipkit.SecretDataTypePassword, "the Secret Data Type is %s",
		enumName(kmipkit.TagSecretDataType, kind)) {
		return false
	}
	bytes, ok := s.blockBytes(got.Child(kmipkit.TagKeyBlock))
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(bytes, secret), "Get returned another secret")
}

func objSecretCreateAndGet(s *session) bool {
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSecretData,
		Attributes: kmipkit.NewAttributes().
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskDeriveKey)).
			AddName(s.newName(), 0),
	}, created) {
		return false
	}
	id := created.UniqueIdentifier.Text
	s.track(id)
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagSecretData) {
		return false
	}
	bytes, ok := s.blockBytes(got.Child(kmipkit.TagKeyBlock))
	if !ok {
		return false
	}
	return s.ensure(len(bytes) == 32, "the secret has %d bytes, expected 32", len(bytes))
}

func objPrivateCreateAndGet(s *session) bool {
	privateID, publicID, ok := s.createKeyPair(kmipkit.CryptographicAlgorithmRSA, 2048, 0, objSign, objVerify)
	if !ok {
		return false
	}
	privateBlock, ok := s.getBlock(privateID, 0)
	if !ok {
		return false
	}
	privateKey := s.privateOf(privateBlock)
	if privateKey == nil {
		return false
	}
	publicBlock, ok := s.getBlock(publicID, 0)
	if !ok {
		return false
	}
	return s.objSameKey(privateKey, s.publicOf(publicBlock))
}

func objPrivateRegisterAndGet(s *session) bool {
	privateID, _, ok := s.registerRSA()
	if !ok {
		return false
	}
	object, ok := s.get(privateID)
	if !ok || !s.objExpectObject(object, kmipkit.TagPrivateKey) {
		return false
	}
	return s.objSameKey(s.privateOf(kitKeyBlock(object)), localRSA())
}

func objPublicRegisterAndGet(s *session) bool {
	_, publicID, ok := s.registerRSA()
	if !ok {
		return false
	}
	object, ok := s.get(publicID)
	if !ok || !s.objExpectObject(object, kmipkit.TagPublicKey) {
		return false
	}
	return s.objSameKey(s.publicOf(kitKeyBlock(object)), localRSA())
}

// objCertificateObject is a Certificate object with an X.509 certificate.
func objCertificateObject(der []byte) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagCertificate,
		kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509),
		kmipkit.Bytes(kmipkit.TagCertificateValue, der))
}

func objCertificateRegisterAndGet(s *session) bool {
	der, ok := localCertificate(localRSA(), "kmipkit-interop-certificate")
	if !s.localOK(ok) {
		return false
	}
	id, ok := s.register(objCertificateObject(der), nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagCertificate) {
		return false
	}
	kind := childEnumeration(got, kmipkit.TagCertificateType)
	if !s.ensure(kmipkit.CertificateType(kind) == kmipkit.CertificateTypeX509, "the Certificate Type is %s",
		enumName(kmipkit.TagCertificateType, kind)) {
		return false
	}
	return s.ensure(bytesEqual(childBytes(got, kmipkit.TagCertificateValue), der),
		"Get returned another certificate")
}

func objRequestRegisterAndGet(s *session) bool {
	der, ok := localCertificateRequest(localRSA(), "kmipkit-interop-request")
	if !s.localOK(ok) {
		return false
	}
	object := kmipkit.Structure(kmipkit.TagCertificateRequest,
		kmipkit.Enumeration(kmipkit.TagCertificateRequestType, kmipkit.CertificateRequestTypePKCS10),
		kmipkit.Bytes(kmipkit.TagCertificateRequestValue, der))
	id, ok := s.register(object, nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagCertificateRequest) {
		return false
	}
	kind := childEnumeration(got, kmipkit.TagCertificateRequestType)
	if !s.ensure(kmipkit.CertificateRequestType(kind) == kmipkit.CertificateRequestTypePKCS10,
		"the Certificate Request Type is %s", enumName(kmipkit.TagCertificateRequestType, kind)) {
		return false
	}
	return s.ensure(bytesEqual(childBytes(got, kmipkit.TagCertificateRequestValue), der),
		"Get returned another certificate request")
}

// objVendorOpaqueDataType is an extension value: the standard defines no
// Opaque Data Type. It is not a number of KMIP, so the library has no name
// for it.
const objVendorOpaqueDataType uint32 = 0x80000001

func objOpaqueRegisterAndGet(s *session) bool {
	value := kitBytes(21, 100)
	object := kmipkit.Structure(kmipkit.TagOpaqueObject,
		kmipkit.Enumeration(kmipkit.TagOpaqueDataType, objVendorOpaqueDataType),
		kmipkit.Bytes(kmipkit.TagOpaqueDataValue, value))
	id, ok := s.register(object, nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagOpaqueObject) {
		return false
	}
	if !s.ensure(bytesEqual(childBytes(got, kmipkit.TagOpaqueDataValue), value), "Get returned other data") {
		return false
	}
	kind := childEnumeration(got, kmipkit.TagOpaqueDataType)
	return s.ensure(kind == objVendorOpaqueDataType, "the Opaque Data Type is 0x%08X", kind)
}

// objChildInteger is the Integer tag directly inside parent; -1 if there is
// none.
func objChildInteger(parent *kmipkit.Item, tag kmipkit.Tag) int32 {
	value, ok := parent.Child(tag).AsInteger()
	if !ok {
		return -1
	}
	return value
}

func objSplitRegisterAndGet(s *session) bool {
	material := kitBytes(22, 32)
	object := kmipkit.Structure(kmipkit.TagSplitKey,
		kmipkit.Integer(kmipkit.TagSplitKeyParts, 3),
		kmipkit.Integer(kmipkit.TagKeyPartIdentifier, 1),
		kmipkit.Integer(kmipkit.TagSplitKeyThreshold, 3),
		kmipkit.Enumeration(kmipkit.TagSplitKeyMethod, kmipkit.SplitKeyMethodXOR),
		makeKeyBlock(kmipkit.KeyFormatTypeRaw, material, kmipkit.CryptographicAlgorithmAES, 256))
	id, ok := s.register(object, kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage))
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagSplitKey) {
		return false
	}
	parts := objChildInteger(got, kmipkit.TagSplitKeyParts)
	part := objChildInteger(got, kmipkit.TagKeyPartIdentifier)
	threshold := objChildInteger(got, kmipkit.TagSplitKeyThreshold)
	method := childEnumeration(got, kmipkit.TagSplitKeyMethod)
	// The Rust verifier prints the whole Split Key here, with its key
	// material masked; the values compared say the same.
	if !s.ensure(parts == 3 && part == 1 && threshold == 3 &&
		kmipkit.SplitKeyMethod(method) == kmipkit.SplitKeyMethodXOR,
		"the split key came back with other values: Split Key Parts %d, Key Part "+
			"Identifier %d, Split Key Threshold %d, Split Key Method %s",
		parts, part, threshold, enumName(kmipkit.TagSplitKeyMethod, method)) {
		return false
	}
	bytes, ok := s.blockBytes(got.Child(kmipkit.TagKeyBlock))
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(bytes, material), "Get returned other key material")
}

func objPGPCreateGetRegister(s *session) bool {
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypePGPKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmRSA)).
			AddInteger(kmipkit.TagCryptographicLength, 2048).
			AddName(s.newName(), 0),
	}, created) {
		return false
	}
	id := created.UniqueIdentifier.Text
	s.track(id)
	key, ok := s.get(id)
	if !ok || !s.objExpectObject(key, kmipkit.TagPGPKey) {
		return false
	}
	version := objChildInteger(key, kmipkit.TagPGPKeyVersion)
	s.note("PGP Key Version %d, key block format %s", version,
		objFormatName(objFormatOf(key.Child(kmipkit.TagKeyBlock))))
	copied, ok := s.register(key, nil)
	if !ok {
		return false
	}
	again, ok := s.get(copied)
	if !ok || !s.objExpectObject(again, kmipkit.TagPGPKey) {
		return false
	}
	copiedVersion := objChildInteger(again, kmipkit.TagPGPKeyVersion)
	return s.ensure(copiedVersion == version, "the registered copy has PGP Key Version %d", copiedVersion) &&
		s.ensure(itemEqual(kitKeyMaterial(kitKeyBlock(again)), kitKeyMaterial(kitKeyBlock(key))),
			"the registered copy has other key material")
}

// objOpenPGP is a public key of RFC 4880, with the name kmipkit-interop: a new
// one, of nobody.
const objOpenPGP = `-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx
91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5
pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ
rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys
R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/
vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv
cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC
BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ
T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V
QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve
qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu
pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp
bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh
8qQ=
=1heq
-----END PGP PUBLIC KEY BLOCK-----`

// openPGPPackets are the packets of an OpenPGP key, armored or not. A server may
// write the armor again: other lines, other headers, no checksum (RFC 9580, 6.1).
func openPGPPackets(key []byte) []byte {
	if !bytes.HasPrefix(bytes.TrimSpace(key), []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
		return key
	}
	body := ""
	for line := range strings.Lines(string(key)) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-----") && !strings.HasPrefix(line, "=") && !strings.Contains(line, ":") {
			body += line
		}
	}
	packets, _ := base64.StdEncoding.DecodeString(body)
	return packets
}

func objPGPRegisterMadeHere(s *session) bool {
	object := kmipkit.Structure(kmipkit.TagPGPKey,
		kmipkit.Integer(kmipkit.TagPGPKeyVersion, 4),
		makeKeyBlock(kmipkit.KeyFormatTypeRaw, []byte(objOpenPGP), kmipkit.CryptographicAlgorithmRSA, 2048))
	id, ok := s.register(object,
		kitKeyAttributes(kmipkit.CryptographicAlgorithmRSA, 2048, kmipkit.CryptographicUsageMaskVerify))
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok {
		return false
	}
	version := objChildInteger(got, kmipkit.TagPGPKeyVersion)
	if !s.objExpectObject(got, kmipkit.TagPGPKey) ||
		!s.ensure(version == 4, "the key returned has PGP Key Version %d", version) {
		return false
	}
	key, ok := s.keyBytes(got)
	return s.ensure(ok && bytes.Equal(openPGPPackets(key), openPGPPackets([]byte(objOpenPGP))),
		"the key returned is not the key that was stored")
}

func objObjectTypes(s *session) {
	const a = areaObjectType

	// [managed-objects/symmetric-key/create-and-get]
	// Get gives a Symmetric Key for a key that the server made.
	// KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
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
	//   </RequestPayload>
	s.check(a, "Symmetric Key", "Create and Get", "Create (Symmetric Key, AES-256); Get",
		objSymmetricCreateAndGet)
	// [managed-objects/symmetric-key/register-and-get]
	// Get gives the same bytes that were registered.
	// KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
	// 2.1, 6.1.50 in 3.0).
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
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(a, "Symmetric Key", "Register and Get", "Register (Symmetric Key, Raw); Get",
		objSymmetricRegisterAndGet)

	// [managed-objects/secret-data/register-and-get]
	// Get gives the same Secret Data, a password: its type and its bytes.
	// KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SecretData"/>
	//     <Attributes>
	//       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SecretData>
	//       <SecretDataType type="Enumeration" value="Password"/>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(26 bytes)"/>
	//         </KeyValue>
	//       </KeyBlock>
	//     </SecretData>
	//   </RequestPayload>
	s.check(a, "Secret Data", "Register and Get",
		"Register (Secret Data, Password, Raw); Get", objSecretRegisterAndGet)
	// [managed-objects/secret-data/create-and-get]
	// The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
	// It makes 2 checks: Secret Data | Secret Data (Create).
	// KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
	// It sends, in KMIP 2.1, for Secret Data:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SecretData"/>
	//     <Attributes>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.check(a, "Secret Data", "Create and Get",
		"Create (Secret Data, Cryptographic Length 256); Get", objSecretCreateAndGet)
	s.also(areaKeyGeneration, "Secret Data (Create)")

	// [managed-objects/private-key/create-key-pair-and-get]
	// Get gives the private key of a pair that the server made, and it is that of its public key.
	// It makes 2 checks: Private Key | Public Key.
	// KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1,
	// 6.1.11 in 3.0).
	// It sends, in KMIP 2.1, for Private Key:
	//   <Operation type="Enumeration" value="CreateKeyPair"/>
	//   <RequestPayload>
	//     <CommonAttributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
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
	s.check(a, "Private Key", "Create Key Pair and Get",
		"Create Key Pair (RSA 2048); Get the private key", objPrivateCreateAndGet)
	s.also(a, "Public Key")
	// [managed-objects/private-key/register-and-get]
	// Get gives the same private key that was registered.
	// KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="PKCS_8"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(1217 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "Private Key", "Register and Get",
		"Register (Private Key, RSA 2048, PKCS#8); Get", objPrivateRegisterAndGet)
	// [managed-objects/public-key]
	// Get gives the same public key that was registered.
	// KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PublicKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PublicKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="X_509"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(294 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PublicKey>
	//   </RequestPayload>
	s.check(a, "Public Key", "Register and Get",
		"Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get",
		objPublicRegisterAndGet)

	// [managed-objects/certificate]
	// Get gives the same X.509 certificate that was registered, byte for byte.
	// It makes 2 checks: Certificate | Certificate: X.509.
	// KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1, for Certificate:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="Certificate"/>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <Certificate>
	//       <CertificateType type="Enumeration" value="X_509"/>
	//       <CertificateValue type="ByteString" value="(bytes)"/>
	//     </Certificate>
	//   </RequestPayload>
	s.check(a, "Certificate", "Register and Get", "Register (Certificate, X.509 DER); Get",
		objCertificateRegisterAndGet)
	s.also(areaKeyFormat, "Certificate: X.509")

	// [managed-objects/certificate-request]
	// Get gives the same PKCS#10 request that was registered, byte for byte.
	// It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
	// KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0, 6.1.43
	// in 2.1, 6.1.50 in 3.0).
	// It sends, in KMIP 2.1, for Certificate Request:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="CertificateRequest"/>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <CertificateRequest>
	//       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
	//       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
	//     </CertificateRequest>
	//   </RequestPayload>
	s.check(a, "Certificate Request", "Register and Get",
		"Register (Certificate Request, PKCS#10 DER); Get", objRequestRegisterAndGet)
	s.also(areaKeyFormat, "Certificate Request: PKCS#10")

	// [managed-objects/opaque-object]
	// Get gives the same bytes that were registered, and their type, which is of a vendor.
	// KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
	// 2.1, 6.1.50 in 3.0).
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
	//       <OpaqueDataType type="Enumeration" value="0x80000001"/>
	//       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
	//     </OpaqueObject>
	//   </RequestPayload>
	s.check(a, "Opaque Object", "Register and Get",
		"Register (Opaque Object, a vendor Opaque Data Type); Get", objOpaqueRegisterAndGet)

	// [managed-objects/split-key/register-and-get]
	// Get gives the same part of a key that was registered: which one it is, of how many, the
	// threshold and its bytes.
	// KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SplitKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SplitKey>
	//       <SplitKeyParts type="Integer" value="3"/>
	//       <KeyPartIdentifier type="Integer" value="1"/>
	//       <SplitKeyThreshold type="Integer" value="3"/>
	//       <SplitKeyMethod type="Enumeration" value="XOR"/>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(32 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SplitKey>
	//   </RequestPayload>
	s.check(a, "Split Key", "Register and Get",
		"Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get",
		objSplitRegisterAndGet)

	// [managed-objects/pgp-key/create-get-and-register-what-get]
	// The server makes a PGP key, and what Get gives of it can be registered again as it came.
	// KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PGPKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//   </RequestPayload>
	s.check(a, "PGP Key", "Create, Get, and Register what Get returned",
		"Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
		objPGPCreateGetRegister)
	// [managed-objects/pgp-key/register-a-key-block-made-here]
	// The server takes a PGP key whose bytes it is not asked to understand.
	// KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
	// 6.1.50 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PGPKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PGPKey>
	//       <PGPKeyVersion type="Integer" value="4"/>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Raw"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(928 bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PGPKey>
	//   </RequestPayload>
	s.check(a, "PGP Key", "Register a key block made here",
		"Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives "+
			"the same key",
		objPGPRegisterMadeHere)
}

// ---- Base objects -----------------------------------------------------------------

func objVendorAttribute(s *session) bool {
	// A vendor attribute travels as an Attribute structure.
	vendor := kmipkit.Structure(kmipkit.TagAttribute,
		kmipkit.Text(kmipkit.TagVendorIdentification, "kmipkit"),
		kmipkit.Text(kmipkit.TagAttributeName, "interop-note"),
		kmipkit.Text(kmipkit.TagAttributeValue, "set by the client"))

	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage)).
			Add(vendor.Clone()),
	}, created) {
		return false
	}
	id := created.UniqueIdentifier.Text
	s.track(id)

	reference := kmipkit.Structure(kmipkit.TagAttributeReference,
		kmipkit.Text(kmipkit.TagVendorIdentification, "kmipkit"),
		kmipkit.Text(kmipkit.TagAttributeName, "interop-note"))
	answer := &kmipkit.GetAttributesResponse{}
	if !s.send("Get Attributes", &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(id),
		AttributeReferences: []*kmipkit.Item{reference},
	}, answer) {
		return false
	}
	found := attributeArray(answer.Attributes)
	return s.ensure(itemsContain(found, vendor), "Get Attributes returned %s", itemsLine(found))
}

func objCredentialInHeader(s *session) bool {
	credential := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeUsernameAndPassword),
		kmipkit.Structure(kmipkit.TagCredentialValue,
			kmipkit.Text(kmipkit.TagUsername, "kmipkit-interop-user"),
			kmipkit.Text(kmipkit.TagPassword, "not checked by a server that trusts the certificate")))
	if !s.withCredential(credential) {
		return false
	}
	answered := s.send("Query", &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	}, &kmipkit.QueryResponse{})
	// The next check does not inherit the credential.
	s.reconnect()
	return answered
}

func objDeviceInHeader(s *session) bool {
	credential := kmipkit.Structure(kmipkit.TagCredential,
		kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeDevice),
		kmipkit.Structure(kmipkit.TagCredentialValue,
			kmipkit.Text(kmipkit.TagDeviceSerialNumber, "kmipkit-interop-serial"),
			kmipkit.Text(kmipkit.TagPassword, "not checked by a server that trusts the certificate"),
			kmipkit.Text(kmipkit.TagDeviceIdentifier, "kmipkit-interop-device"),
			kmipkit.Text(kmipkit.TagNetworkIdentifier, "kmipkit-interop-network"),
			kmipkit.Text(kmipkit.TagMachineIdentifier, "kmipkit-interop-machine"),
			kmipkit.Text(kmipkit.TagMediaIdentifier, "kmipkit-interop-media")))
	if !s.withCredential(credential) {
		return false
	}
	answered := s.send("Query", &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	}, &kmipkit.QueryResponse{})
	// The next check does not inherit the credential.
	s.reconnect()
	return answered
}

func objNoCredential(s *session) bool {
	if option("username") == "" {
		s.note("no request of this run has a Credential (no --username)")
	}
	s.reachAs(reach{noCredential: true})
	return s.send("Query", &kmipkit.QueryRequest{
		QueryFunctions: []kmipkit.QueryFunction{kmipkit.QueryFunctionQueryServerInformation},
	}, &kmipkit.QueryResponse{})
}

func objNonceFromClient(s *session) bool {
	material := kitBytes(24, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	plaintext := []byte("the nonce is the client's")
	iv := kitBytes(25, 12)
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes(plaintext),
		CryptographicParameters: kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeGCM, 0),
		IVCounterNonce:          iv,
	}, encrypted) {
		return false
	}
	ciphertext, tag, ok := localSeal(localAESGCM(material), material, iv, []byte{}, plaintext)
	if !s.localOK(ok) {
		return false
	}
	if !s.ensure(bytesEqual(encrypted.Data, ciphertext),
		"the ciphertext is not AES-GCM under the IV the client gave") {
		return false
	}
	return s.ensure(bytesEqual(encrypted.AuthenticatedEncryptionTag, tag),
		"the tag is not the one OpenSSL computes")
}

func objAdditionalData(s *session) bool {
	material := kitBytes(26, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	plaintext := []byte("bound to its header")
	aad := []byte("header")
	encrypted := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt", &kmipkit.EncryptRequest{
		UniqueIdentifier:                      kmipkit.TextID(id),
		Data:                                  kmipkit.DataBytes(plaintext),
		CryptographicParameters:               gcmRandomIV(),
		AuthenticatedEncryptionAdditionalData: aad,
	}, encrypted) {
		return false
	}
	ciphertext := []byte(encrypted.Data)
	iv := encrypted.IVCounterNonce
	tag := encrypted.AuthenticatedEncryptionTag
	if !s.ensure(ciphertext != nil, "no Data") ||
		!s.ensure(iv != nil, "no IV/Counter/Nonce") ||
		!s.ensure(tag != nil, "no Authenticated Encryption Tag") {
		return false
	}
	if !s.isSealed(iv, tag) {
		return false
	}
	opened, could := localOpen(localAESGCM(material), material, iv, aad, ciphertext, tag)
	C.ob_clear_error()
	if !s.ensure(could && bytesEqual(opened, plaintext),
		"OpenSSL cannot open the ciphertext with the same additional data") {
		return false
	}
	decrypted := &kmipkit.DecryptResponse{}
	decrypt := func(step string, additional []byte) bool {
		return s.send(step, &kmipkit.DecryptRequest{
			UniqueIdentifier:                      kmipkit.TextID(id),
			Data:                                  kmipkit.DataBytes(ciphertext),
			CryptographicParameters:               gcm(),
			IVCounterNonce:                        iv,
			AuthenticatedEncryptionTag:            tag,
			AuthenticatedEncryptionAdditionalData: additional,
		}, decrypted)
	}
	if !decrypt("Decrypt with the same additional data", aad) ||
		!s.ensure(bytesEqual(decrypted.Data, plaintext), "Decrypt returned other data") {
		return false
	}
	if decrypt("Decrypt with other additional data", []byte("another header")) {
		return s.failWrong("Decrypt accepted other additional data")
	}
	if !s.wasRefused() {
		return false
	}
	s.note("Decrypt with other additional data: %s", s.refusalReason())
	s.forgive()
	return true
}

func objHashInParts(s *session) bool {
	parameters := makeParameters(&cryptoParameters{HashingAlgorithm: kmipkit.HashingAlgorithmSHA256})

	first := &kmipkit.HashResponse{}
	if !s.send("Hash (Init)", &kmipkit.HashRequest{
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes([]byte("a")),
		InitIndicator:           &objYes,
	}, first) {
		return false
	}
	correlation := first.CorrelationValue
	if !s.ensure(correlation != nil, "no Correlation Value after Init Indicator") {
		return false
	}
	middle := &kmipkit.HashResponse{}
	if !s.send("Hash (middle)", &kmipkit.HashRequest{
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes([]byte("b")),
		CorrelationValue:        correlation,
	}, middle) {
		return false
	}
	if middle.CorrelationValue != nil {
		correlation = middle.CorrelationValue
	}
	last := &kmipkit.HashResponse{}
	if !s.send("Hash (Final)", &kmipkit.HashRequest{
		CryptographicParameters: parameters,
		Data:                    kmipkit.DataBytes([]byte("c")),
		CorrelationValue:        correlation,
		FinalIndicator:          &objYes,
	}, last) {
		return false
	}
	expected, ok := localHashed(kmipkit.HashingAlgorithmSHA256, []byte("abc"))
	if !s.localOK(ok) {
		return false
	}
	return s.ensure(bytesEqual(last.Data, expected), "the digest of the parts is not SHA-256 of the whole")
}

func objMACInParts(s *session) bool {
	material := kitBytes(27, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmHMACSHA256, material, macUsage)
	if !ok {
		return false
	}
	parameters := kitPadded(kmipkit.CryptographicAlgorithmHMACSHA256, 0, 0)

	first := &kmipkit.MACResponse{}
	if !s.send("MAC (Init)", &kmipkit.MACRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes([]byte("one ")),
		CryptographicParameters: parameters,
		InitIndicator:           &objYes,
	}, first) {
		return false
	}
	correlation := first.CorrelationValue
	if !s.ensure(correlation != nil, "no Correlation Value after Init Indicator") {
		return false
	}
	middle := &kmipkit.MACResponse{}
	if !s.send("MAC (middle)", &kmipkit.MACRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes([]byte("two ")),
		CryptographicParameters: parameters,
		CorrelationValue:        correlation,
	}, middle) {
		return false
	}
	if middle.CorrelationValue != nil {
		correlation = middle.CorrelationValue
	}
	last := &kmipkit.MACResponse{}
	if !s.send("MAC (Final)", &kmipkit.MACRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes([]byte("three")),
		CryptographicParameters: parameters,
		CorrelationValue:        correlation,
		FinalIndicator:          &objYes,
	}, last) {
		return false
	}
	expected, ok := localHMAC(kmipkit.HashingAlgorithmSHA256, material, []byte("one two three"))
	if !s.localOK(ok) {
		return false
	}
	return s.ensure(bytesEqual(last.MACData, expected), "the MAC of the parts is not the MAC of the whole")
}

// objOrEmpty is what an absent Data of a response adds to the parts
// joined: nothing.
func objOrEmpty(data []byte) []byte {
	if data != nil {
		return data
	}
	return []byte{}
}

func objCipherInParts(s *session) bool {
	material := kitBytes(28, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	iv := kitBytes(29, 16)
	parameters := kitMode(kmipkit.CryptographicAlgorithmAES, kmipkit.BlockCipherModeCBC, kmipkit.PaddingMethodPKCS5)
	head, tail := kitBytes(30, 32), kitBytes(31, 20)

	first := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt (Init)", &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes(head),
		CryptographicParameters: parameters,
		IVCounterNonce:          iv,
		InitIndicator:           &objYes,
	}, first) {
		return false
	}
	if !s.ensure(first.CorrelationValue != nil, "no Correlation Value after Init Indicator") {
		return false
	}
	last := &kmipkit.EncryptResponse{}
	if !s.send("Encrypt (Final)", &kmipkit.EncryptRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes(tail),
		CryptographicParameters: parameters,
		CorrelationValue:        first.CorrelationValue,
		FinalIndicator:          &objYes,
	}, last) {
		return false
	}
	ciphertext := objJoined(objOrEmpty(first.Data), objOrEmpty(last.Data))
	whole := objJoined(head, tail)
	expected, ok := localCrypt(localCipher("AES-256-CBC"), true, material, iv, whole, true)
	if !s.localOK(ok) {
		return false
	}
	if !s.ensure(bytesEqual(ciphertext, expected),
		"the ciphertext of the parts is not the ciphertext of the whole") {
		return false
	}

	// The ciphertext is the expected one: 64 bytes, split after two blocks.
	encryptedHead := ciphertext[:32]
	encryptedTail := ciphertext[32:]
	firstPlain := &kmipkit.DecryptResponse{}
	if !s.send("Decrypt (Init)", &kmipkit.DecryptRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes(encryptedHead),
		CryptographicParameters: parameters,
		IVCounterNonce:          iv,
		InitIndicator:           &objYes,
	}, firstPlain) {
		return false
	}
	if !s.ensure(firstPlain.CorrelationValue != nil, "no Correlation Value after Init Indicator") {
		return false
	}
	lastPlain := &kmipkit.DecryptResponse{}
	if !s.send("Decrypt (Final)", &kmipkit.DecryptRequest{
		UniqueIdentifier:        kmipkit.TextID(id),
		Data:                    kmipkit.DataBytes(encryptedTail),
		CryptographicParameters: parameters,
		CorrelationValue:        firstPlain.CorrelationValue,
		FinalIndicator:          &objYes,
	}, lastPlain) {
		return false
	}
	plaintext := objJoined(objOrEmpty(firstPlain.Data), objOrEmpty(lastPlain.Data))
	return s.ensure(bytesEqual(plaintext, whole), "the plaintext of the parts is not the plaintext of the whole")
}

func objBaseObjects(s *session) {
	const a = areaBaseObject

	// [base-objects/attribute]
	// The server keeps an attribute of a vendor that it does not know, and gives it back with its
	// value.
	// It makes 2 checks: Attribute | Vendor Attribute.
	// KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference (5.5).
	// It sends, in KMIP 2.1, for Attribute:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Attribute>
	//         <VendorIdentification type="TextString" value="kmipkit"/>
	//         <AttributeName type="TextString" value="interop-note"/>
	//         <AttributeValue type="TextString" value="set by the client"/>
	//       </Attribute>
	//     </Attributes>
	//   </RequestPayload>
	s.check(a, "Attribute", "a vendor attribute, set with Create and read back",
		"Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute "+
			"Value: Text String); Get Attributes (Attribute Reference: vendor, name)",
		objVendorAttribute)
	s.also(areaAttribute, "Vendor Attribute")

	// [base-objects/credential/username-and-password-in-the-request]
	// The server answers a request with a user name and a password: those of --username, if it
	// gives them.
	// KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <Authentication>
	//         <Credential>
	//           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
	//           <CredentialValue>
	//             <Username type="TextString" value="kmipkit-interop-user"/>
	//             <Password type="TextString"
	//                 value="not checked by a server that trusts the certificate"/>
	//           </CredentialValue>
	//         </Credential>
	//       </Authentication>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(a, "Credential", "Username and Password in the request header",
		"Query with a Credential (Username and Password)", objCredentialInHeader)
	// [base-objects/credential/device-in-the-request-header]
	// The server answers a request whose client says which device it is.
	// KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <Authentication>
	//         <Credential>
	//           <CredentialType type="Enumeration" value="Device"/>
	//           <CredentialValue>
	//             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
	//             <Password type="TextString"
	//                 value="not checked by a server that trusts the certificate"/>
	//             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
	//             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
	//             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
	//             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
	//           </CredentialValue>
	//         </Credential>
	//       </Authentication>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(a, "Credential", "Device in the request header",
		"Query with a Credential (Device: serial number, password, device, network, machine "+
			"and media identifiers)",
		objDeviceInHeader)
	// [base-objects/credential/none-in-the-request-header]
	// The server answers a client that sends no Credential, and is known by its certificate alone.
	// KMIP: Authentication (9.4).
	// It sends, in KMIP 2.1:
	//   <RequestMessage>
	//     <RequestHeader>
	//       <ProtocolVersion>
	//         <ProtocolVersionMajor type="Integer" value="2"/>
	//         <ProtocolVersionMinor type="Integer" value="1"/>
	//       </ProtocolVersion>
	//       <BatchCount type="Integer" value="1"/>
	//     </RequestHeader>
	//     <BatchItem>
	//       <Operation type="Enumeration" value="Query"/>
	//       <RequestPayload>
	//         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
	//       </RequestPayload>
	//     </BatchItem>
	//   </RequestMessage>
	s.check(a, "Credential", "none in the request header",
		"Query (Server Information) without a Credential, even if --username gives one",
		objNoCredential)

	// [base-objects/nonce]
	// With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes and
	// the same tag.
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
	//     <Data type="ByteString" value="(25 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
	//   </RequestPayload>
	s.check(a, "Nonce", "IV/Counter/Nonce given by the client",
		"Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with "+
			"OpenSSL",
		objNonceFromClient)

	// [base-objects/authenticated-encryption-additional-data]
	// The additional data protects the message: OpenSSL opens it with them, and Decrypt gives the
	// data with the same ones and refuses others.
	// KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
	// (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="GCM"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <RandomIV type="Boolean" value="true"/>
	//       <TagLength type="Integer" value="16"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(19 bytes)"/>
	//     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
	//   </RequestPayload>
	s.check(a, "Authenticated Encryption Additional Data", "AES-GCM with additional data",
		"Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt "+
			"with the same Additional Data, then with other (must fail)",
		objAdditionalData)

	// [base-objects/correlation-value/hash-in-three-parts]
	// A hash made in three requests is that of the three parts together. The server gives a
	// Correlation Value with the first, and the others carry it.
	// It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
	// KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
	// in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash (6.1.23
	// in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
	// It sends, in KMIP 2.1, for Correlation Value:
	//   <Operation type="Enumeration" value="Hash"/>
	//   <RequestPayload>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="61"/>
	//     <InitIndicator type="Boolean" value="true"/>
	//   </RequestPayload>
	s.check(a, "Correlation Value", "Hash in three parts",
		"Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash "+
			"(Correlation Value, Final Indicator, \"c\"); compare with SHA-256 of \"abc\"",
		objHashInParts)
	s.also(a, "Init Indicator")
	s.also(a, "Final Indicator")

	// [base-objects/correlation-value/mac-in-three-parts]
	// A MAC made in three requests is the one that OpenSSL computes of the three parts together.
	// It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
	// KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
	// in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC (6.1.31 in
	// 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
	// It sends, in KMIP 2.1, for Correlation Value:
	//   <Operation type="Enumeration" value="MAC"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="6F6E6520"/>
	//     <InitIndicator type="Boolean" value="true"/>
	//   </RequestPayload>
	s.check(a, "Correlation Value", "MAC in three parts",
		"Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC "+
			"(Correlation Value, Final Indicator); compare with OpenSSL",
		objMACInParts)
	s.also(a, "Init Indicator")
	s.also(a, "Final Indicator")

	// [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
	// Data encrypted in several requests are what OpenSSL gives for all of it, and are decrypted in
	// several requests too.
	// It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
	// KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
	// in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Encrypt
	// (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
	// It sends, in KMIP 2.1, for Correlation Value:
	//   <Operation type="Enumeration" value="Encrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <BlockCipherMode type="Enumeration" value="CBC"/>
	//       <PaddingMethod type="Enumeration" value="PKCS5"/>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(32 bytes)"/>
	//     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
	//     <InitIndicator type="Boolean" value="true"/>
	//   </RequestPayload>
	s.check(a, "Correlation Value", "Encrypt and Decrypt in parts (AES-256-CBC)",
		"Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation "+
			"Value, Final Indicator); the same with Decrypt; compare with OpenSSL",
		objCipherInParts)
	s.also(a, "Init Indicator")
	s.also(a, "Final Indicator")
}

// ---- Transparent key structures ---------------------------------------------------

// objNumberField is one number of a transparent key structure: its tag, and
// the name OpenSSL gives it in a key.
type objNumberField struct {
	tag       kmipkit.Tag
	parameter string
	optional  bool // left out if the key does not have it
}

// objKeyNumbers is a Key Material structure with these numbers of key, as
// Big Integers. nil, with the failure recorded, if the key does not have
// one of them.
func (s *session) objKeyNumbers(key pkey, fields []objNumberField) *kmipkit.Item {
	material := kmipkit.Structure(kmipkit.TagKeyMaterial)
	for _, field := range fields {
		number, ok := localKeyNumber(key, field.parameter)
		if !ok {
			if field.optional {
				C.ob_clear_error()
				continue
			}
			s.localOK(false)
			return nil
		}
		material.Add(kmipkit.BigInteger(field.tag, objSignedNumber(number)))
	}
	return material
}

// objRegisterTransparent registers a key that is a transparent structure:
// material is its Key Material. tag is that of the object (TagPrivateKey...).
func (s *session) objRegisterTransparent(tag kmipkit.Tag, format kmipkit.KeyFormatType, material *kmipkit.Item,
	algorithm kmipkit.CryptographicAlgorithm, bits int32, usage kmipkit.CryptographicUsageMask) (string, bool) {
	object := makeKey(tag, makeTransparentBlock(format, material, algorithm, bits))
	return s.register(object, kitKeyAttributes(algorithm, bits, usage))
}

func objTransparentSymmetric(s *session) bool {
	material := kitBytes(40, 32)
	structure := kmipkit.Structure(kmipkit.TagKeyMaterial, kmipkit.Bytes(kmipkit.TagKey, material))
	id, ok := s.objRegisterTransparent(kmipkit.TagSymmetricKey, kmipkit.KeyFormatTypeTransparentSymmetricKey,
		structure, kmipkit.CryptographicAlgorithmAES, 256, cipherUsage)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, kmipkit.KeyFormatTypeRaw)
	if !ok || !s.objExpectFormat(block, kmipkit.KeyFormatTypeRaw) {
		return false
	}
	bytes, ok := s.blockBytes(block)
	if !ok || !s.ensure(bytesEqual(bytes, material), "Get returned other key material") {
		return false
	}
	transparent, ok := s.getBlock(id, kmipkit.KeyFormatTypeTransparentSymmetricKey)
	if !ok || !s.objExpectFormat(transparent, kmipkit.KeyFormatTypeTransparentSymmetricKey) {
		return false
	}
	got := kitKeyMaterial(transparent)
	return s.ensure(objIsStructure(got) && bytesEqual(childBytes(got, kmipkit.TagKey), material),
		"the transparent structure holds other key material")
}

func objTransparentRSAPrivate(s *session) bool {
	fields := []objNumberField{
		{kmipkit.TagModulus, C.OSSL_PKEY_PARAM_RSA_N, false},
		{kmipkit.TagPrivateExponent, C.OSSL_PKEY_PARAM_RSA_D, false},
		{kmipkit.TagPublicExponent, C.OSSL_PKEY_PARAM_RSA_E, false},
		{kmipkit.TagP, C.OSSL_PKEY_PARAM_RSA_FACTOR1, false},
		{kmipkit.TagQ, C.OSSL_PKEY_PARAM_RSA_FACTOR2, false},
		{kmipkit.TagPrimeExponentP, C.OSSL_PKEY_PARAM_RSA_EXPONENT1, false},
		{kmipkit.TagPrimeExponentQ, C.OSSL_PKEY_PARAM_RSA_EXPONENT2, false},
		{kmipkit.TagCRTCoefficient, C.OSSL_PKEY_PARAM_RSA_COEFFICIENT1, false},
	}
	material := s.objKeyNumbers(localRSA(), fields)
	if material == nil {
		return false
	}
	id, ok := s.objRegisterTransparent(kmipkit.TagPrivateKey, kmipkit.KeyFormatTypeTransparentRSAPrivateKey,
		material, kmipkit.CryptographicAlgorithmRSA, 2048, objSign)
	if !ok {
		return false
	}
	return s.objGetIsKey(id, kmipkit.KeyFormatTypePKCS8, 0, true, localRSA()) &&
		s.objGetIsKey(id, kmipkit.KeyFormatTypeTransparentRSAPrivateKey,
			kmipkit.KeyFormatTypeTransparentRSAPrivateKey, true, localRSA())
}

// objGeneratedPair is a pair the server generates, each key got in its
// transparent structure: both must be the same key.
type objGeneratedPair struct {
	algorithm     kmipkit.CryptographicAlgorithm
	bits          int32
	curve         kmipkit.RecommendedCurve
	privateFormat kmipkit.KeyFormatType
	publicFormat  kmipkit.KeyFormatType
}

func objTransparentGenerated(s *session, pair objGeneratedPair) bool {
	privateID, publicID, ok := s.createKeyPair(pair.algorithm, pair.bits, pair.curve, objSign, objVerify)
	if !ok {
		return false
	}
	privateBlock, ok := s.getBlock(privateID, pair.privateFormat)
	if !ok || !s.objExpectFormat(privateBlock, pair.privateFormat) {
		return false
	}
	publicBlock, ok := s.getBlock(publicID, pair.publicFormat)
	if !ok || !s.objExpectFormat(publicBlock, pair.publicFormat) {
		return false
	}
	privateKey := s.privateOf(privateBlock)
	if privateKey == nil {
		return false
	}
	return s.objSameKey(privateKey, s.publicOf(publicBlock))
}

func objTransparentRSAPublic(s *session) bool {
	fields := []objNumberField{
		{kmipkit.TagModulus, C.OSSL_PKEY_PARAM_RSA_N, false},
		{kmipkit.TagPublicExponent, C.OSSL_PKEY_PARAM_RSA_E, false},
	}
	material := s.objKeyNumbers(localRSA(), fields)
	if material == nil {
		return false
	}
	id, ok := s.objRegisterTransparent(kmipkit.TagPublicKey, kmipkit.KeyFormatTypeTransparentRSAPublicKey,
		material, kmipkit.CryptographicAlgorithmRSA, 2048, objVerify)
	if !ok {
		return false
	}
	return s.objIsPublicKey(id, localRSA()) &&
		s.objGetIsKey(id, kmipkit.KeyFormatTypeTransparentRSAPublicKey,
			kmipkit.KeyFormatTypeTransparentRSAPublicKey, false, localRSA())
}

func objTransparentECPrivate(s *session) bool {
	key := localEC(objCurve)
	d, ok := localKeyNumber(key, C.OSSL_PKEY_PARAM_PRIV_KEY)
	if !s.localOK(ok) {
		return false
	}
	material := kmipkit.Structure(kmipkit.TagKeyMaterial,
		kmipkit.Enumeration(kmipkit.TagRecommendedCurve, kmipkit.RecommendedCurveP256),
		kmipkit.BigInteger(kmipkit.TagD, objSignedNumber(d)))
	id, ok := s.objRegisterTransparent(kmipkit.TagPrivateKey, kmipkit.KeyFormatTypeTransparentECPrivateKey,
		material, kmipkit.CryptographicAlgorithmEC, 256, objSign)
	if !ok {
		return false
	}
	return s.objGetIsKey(id, kmipkit.KeyFormatTypePKCS8, 0, true, key) &&
		s.objGetIsKey(id, kmipkit.KeyFormatTypeTransparentECPrivateKey,
			kmipkit.KeyFormatTypeTransparentECPrivateKey, true, key)
}

func objTransparentECPublic(s *session) bool {
	key := localEC(objCurve)
	point, ok := localECPoint(key)
	if !s.localOK(ok) {
		return false
	}
	material := kmipkit.Structure(kmipkit.TagKeyMaterial,
		kmipkit.Enumeration(kmipkit.TagRecommendedCurve, kmipkit.RecommendedCurveP256),
		kmipkit.Bytes(kmipkit.TagQString, point))
	id, ok := s.objRegisterTransparent(kmipkit.TagPublicKey, kmipkit.KeyFormatTypeTransparentECPublicKey,
		material, kmipkit.CryptographicAlgorithmEC, 256, objVerify)
	if !ok {
		return false
	}
	return s.objGetIsKey(id, kmipkit.KeyFormatTypeTransparentECPublicKey,
		kmipkit.KeyFormatTypeTransparentECPublicKey, false, key)
}

// objNumbersCase is a key of four or five numbers registered in its
// transparent structure (DSA and DH): what is registered and what Get must
// return.
type objNumbersCase struct {
	dh        bool        // a new DH key of the RFC 5114 group; else the DSA key of the run
	tag       kmipkit.Tag // of the object
	format    kmipkit.KeyFormatType
	algorithm kmipkit.CryptographicAlgorithm
	usage     kmipkit.CryptographicUsageMask
	fields    []objNumberField
}

// objSameNumbers reports whether two structures hold the same numbers in
// these fields, whatever their leading zeros. The optional ones are not
// compared.
func objSameNumbers(found, expected *kmipkit.Item, fields []objNumberField) bool {
	if !objIsStructure(found) {
		return false
	}
	for _, field := range fields {
		a := objNumberOf(found, field.tag)
		if !field.optional && (a == nil || a.Cmp(objNumberOf(expected, field.tag)) != 0) {
			return false
		}
	}
	return true
}

// objDHKey is a new Diffie-Hellman key of the 2048-bit group with a 256-bit
// subgroup of RFC 5114, kept by the session; nil if OpenSSL cannot make it.
func (s *session) objDHKey() pkey {
	return s.keepKey(C.ob_dh_key())
}

func objTransparentNumbers(s *session, c objNumbersCase) bool {
	var key pkey
	if c.dh {
		key = s.objDHKey()
	} else {
		key = localDSA()
	}
	if !s.localOK(key != nil) {
		return false
	}
	material := s.objKeyNumbers(key, c.fields)
	if material == nil {
		return false
	}
	// What Get returns is compared with a copy of what is registered.
	expected := material.Clone()
	id, ok := s.objRegisterTransparent(c.tag, c.format, material, c.algorithm, 2048, c.usage)
	if !ok {
		return false
	}
	got, ok := s.getBlock(id, 0)
	if !ok || !s.objExpectFormat(got, c.format) {
		return false
	}
	return s.ensure(objSameNumbers(kitKeyMaterial(got), expected, c.fields), "Get returned another %s key",
		enumName(kmipkit.TagCryptographicAlgorithm, uint32(c.algorithm)))
}

func objTransparentKeys(s *session) {
	const a = areaTransparentKey

	// [transparent-keys/symmetric-key]
	// A key registered in this structure is given back in it and as its bytes.
	// It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
	// KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
	// It sends, in KMIP 2.1, for Symmetric Key:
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
	//         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <Key type="ByteString" value="(32 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </SymmetricKey>
	//   </RequestPayload>
	s.check(a, "Symmetric Key", "Register in this structure, Get in it and in Raw",
		"Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key "+
			"Format Type Transparent Symmetric Key)",
		objTransparentSymmetric)
	s.also(areaKeyFormat, "Symmetric Key: Transparent Symmetric Key")

	// [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
	// A key registered with all its numbers is the same key in PKCS#8 and in this structure.
	// It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
	// KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <Modulus type="BigInteger" value="(264 bytes)"/>
	//             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
	//             <PublicExponent type="BigInteger" value="0000000000010001"/>
	//             <P type="BigInteger" value="(136 bytes)"/>
	//             <Q type="BigInteger" value="(136 bytes)"/>
	//             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
	//             <PrimeExponentQ type="BigInteger" value="(128 bytes)"/>
	//             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "RSA Private Key", "Register in this structure and Get",
		"Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); "+
			"Get (Transparent RSA Private Key)",
		objTransparentRSAPrivate)
	s.also(areaKeyFormat, "RSA Private Key: Transparent RSA Private Key")
	rsaPair := objGeneratedPair{kmipkit.CryptographicAlgorithmRSA, 2048, 0,
		kmipkit.KeyFormatTypeTransparentRSAPrivateKey, kmipkit.KeyFormatTypeTransparentRSAPublicKey}
	// [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
	// Both keys of a pair that the server made are given in their structures, with the same
	// modulus.
	// It makes 2 checks: RSA Private Key | RSA Public Key.
	// KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA Public
	// Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
	//   </RequestPayload>
	s.check(a, "RSA Private Key", "Get a key the server generated",
		"Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public "+
			"(Transparent RSA Public Key); compare the moduli",
		func(s *session) bool { return objTransparentGenerated(s, rsaPair) })
	s.also(a, "RSA Public Key")

	// [transparent-keys/rsa-public-key]
	// A key registered with its two numbers is the same key in X.509 and in this structure.
	// It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
	// KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
	// It sends, in KMIP 2.1, for RSA Public Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PublicKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PublicKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <Modulus type="BigInteger" value="(264 bytes)"/>
	//             <PublicExponent type="BigInteger" value="0000000000010001"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PublicKey>
	//   </RequestPayload>
	s.check(a, "RSA Public Key", "Register in this structure and Get",
		"Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA "+
			"Public Key)",
		objTransparentRSAPublic)
	s.also(areaKeyFormat, "RSA Public Key: Transparent RSA Public Key")

	// [transparent-keys/ec-private-key/register-in-this-structure-and-get]
	// A key registered with its curve and its number is the same key in PKCS#8 and in this
	// structure.
	// It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
	// KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
	// It sends, in KMIP 2.1, for EC Private Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <RecommendedCurve type="Enumeration" value="P_256"/>
	//             <D type="BigInteger" value="(32 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "EC Private Key", "Register in this structure and Get",
		"Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get "+
			"(Transparent EC Private Key)",
		objTransparentECPrivate)
	s.also(areaKeyFormat, "EC Private Key: Transparent EC Private Key")
	ecPair := objGeneratedPair{kmipkit.CryptographicAlgorithmEC, 256, kmipkit.RecommendedCurveP256,
		kmipkit.KeyFormatTypeTransparentECPrivateKey, kmipkit.KeyFormatTypeTransparentECPublicKey}
	// [transparent-keys/ec-private-key/get-a-key-the-server-generated]
	// Both keys of a pair that the server made are given in their structures: the point of the
	// public key is that of the private one.
	// It makes 2 checks: EC Private Key | EC Public Key.
	// KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC Public
	// Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
	// It sends, in KMIP 2.1, for EC Private Key:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
	//   </RequestPayload>
	s.check(a, "EC Private Key", "Get a key the server generated",
		"Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public "+
			"(Transparent EC Public Key); compare",
		func(s *session) bool { return objTransparentGenerated(s, ecPair) })
	s.also(a, "EC Public Key")

	// [transparent-keys/ec-public-key]
	// A key registered with its curve and its point is given back with the same ones.
	// It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
	// KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
	// It sends, in KMIP 2.1, for EC Public Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PublicKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PublicKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <RecommendedCurve type="Enumeration" value="P_256"/>
	//             <QString type="ByteString" value="(65 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </PublicKey>
	//   </RequestPayload>
	s.check(a, "EC Public Key", "Register in this structure and Get",
		"Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get "+
			"(Transparent EC Public Key)",
		objTransparentECPublic)
	s.also(areaKeyFormat, "EC Public Key: Transparent EC Public Key")

	dsaPrivate := objNumbersCase{
		dh: false, tag: kmipkit.TagPrivateKey, format: kmipkit.KeyFormatTypeTransparentDSAPrivateKey,
		algorithm: kmipkit.CryptographicAlgorithmDSA, usage: objSign,
		fields: []objNumberField{
			{kmipkit.TagP, C.OSSL_PKEY_PARAM_FFC_P, false},
			{kmipkit.TagQ, C.OSSL_PKEY_PARAM_FFC_Q, false},
			{kmipkit.TagG, C.OSSL_PKEY_PARAM_FFC_G, false},
			{kmipkit.TagX, C.OSSL_PKEY_PARAM_PRIV_KEY, false},
		},
	}
	// [transparent-keys/dsa-private-key]
	// A key registered with its numbers is given back with the same ones.
	// It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
	// KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
	// It sends, in KMIP 2.1, for DSA Private Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Sign"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <P type="BigInteger" value="(264 bytes)"/>
	//             <Q type="BigInteger" value="(40 bytes)"/>
	//             <G type="BigInteger" value="(256 bytes)"/>
	//             <X type="BigInteger" value="(32 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "DSA Private Key", "Register in this structure and Get",
		"Register (Private Key, Transparent DSA Private Key, 2048 bits); Get",
		func(s *session) bool { return objTransparentNumbers(s, dsaPrivate) })
	s.also(areaKeyFormat, "DSA Private Key: Transparent DSA Private Key")

	dsaPublic := objNumbersCase{
		dh: false, tag: kmipkit.TagPublicKey, format: kmipkit.KeyFormatTypeTransparentDSAPublicKey,
		algorithm: kmipkit.CryptographicAlgorithmDSA, usage: objVerify,
		fields: []objNumberField{
			{kmipkit.TagP, C.OSSL_PKEY_PARAM_FFC_P, false},
			{kmipkit.TagQ, C.OSSL_PKEY_PARAM_FFC_Q, false},
			{kmipkit.TagG, C.OSSL_PKEY_PARAM_FFC_G, false},
			{kmipkit.TagY, C.OSSL_PKEY_PARAM_PUB_KEY, false},
		},
	}
	// [transparent-keys/dsa-public-key]
	// A key registered with its numbers is given back with the same ones.
	// It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
	// KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
	// It sends, in KMIP 2.1, for DSA Public Key:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PublicKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="Verify"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PublicKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <P type="BigInteger" value="(264 bytes)"/>
	//             <Q type="BigInteger" value="(40 bytes)"/>
	//             <G type="BigInteger" value="(256 bytes)"/>
	//             <Y type="BigInteger" value="(256 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PublicKey>
	//   </RequestPayload>
	s.check(a, "DSA Public Key", "Register in this structure and Get",
		"Register (Public Key, Transparent DSA Public Key, 2048 bits); Get",
		func(s *session) bool { return objTransparentNumbers(s, dsaPublic) })
	s.also(areaKeyFormat, "DSA Public Key: Transparent DSA Public Key")

	// Of a DH key the format Get answers in is all that is looked at; J,
	// which is optional, is not sent.
	dhPrivate := objNumbersCase{
		dh: true, tag: kmipkit.TagPrivateKey, format: kmipkit.KeyFormatTypeTransparentDHPrivateKey,
		algorithm: kmipkit.CryptographicAlgorithmDH, usage: kmipkit.CryptographicUsageMaskKeyAgreement,
		fields: []objNumberField{
			{kmipkit.TagP, C.OSSL_PKEY_PARAM_FFC_P, false},
			{kmipkit.TagQ, C.OSSL_PKEY_PARAM_FFC_Q, true},
			{kmipkit.TagG, C.OSSL_PKEY_PARAM_FFC_G, false},
			{kmipkit.TagX, C.OSSL_PKEY_PARAM_PRIV_KEY, false},
		},
	}
	// [transparent-keys/dh-private-key]
	// A key registered with its numbers is given back with the same ones.
	// KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="DH"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <P type="BigInteger" value="(264 bytes)"/>
	//             <Q type="BigInteger" value="(40 bytes)"/>
	//             <G type="BigInteger" value="(256 bytes)"/>
	//             <X type="BigInteger" value="(32 bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="DH"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "DH Private Key", "Register in this structure and Get",
		"Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get",
		func(s *session) bool { return objTransparentNumbers(s, dhPrivate) })
	dhPublic := objNumbersCase{
		dh: true, tag: kmipkit.TagPublicKey, format: kmipkit.KeyFormatTypeTransparentDHPublicKey,
		algorithm: kmipkit.CryptographicAlgorithmDH, usage: kmipkit.CryptographicUsageMaskKeyAgreement,
		fields: []objNumberField{
			{kmipkit.TagP, C.OSSL_PKEY_PARAM_FFC_P, false},
			{kmipkit.TagQ, C.OSSL_PKEY_PARAM_FFC_Q, true},
			{kmipkit.TagG, C.OSSL_PKEY_PARAM_FFC_G, false},
			{kmipkit.TagY, C.OSSL_PKEY_PARAM_PUB_KEY, false},
		},
	}
	// [transparent-keys/dh-public-key]
	// A key registered with its numbers is given back with the same ones.
	// KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="PublicKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="DH"/>
	//       <CryptographicLength type="Integer" value="2048"/>
	//       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <PublicKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
	//         <KeyValue>
	//           <KeyMaterial>
	//             <P type="BigInteger" value="(264 bytes)"/>
	//             <Q type="BigInteger" value="(40 bytes)"/>
	//             <G type="BigInteger" value="(256 bytes)"/>
	//             <Y type="BigInteger" value="(bytes)"/>
	//           </KeyMaterial>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="DH"/>
	//         <CryptographicLength type="Integer" value="2048"/>
	//       </KeyBlock>
	//     </PublicKey>
	//   </RequestPayload>
	s.check(a, "DH Public Key", "Register in this structure and Get",
		"Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get",
		func(s *session) bool { return objTransparentNumbers(s, dhPublic) })
}

// ---- Key format types: symmetric keys and secrets --------------------------------

func objRawByDefault(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, 0)
	if !ok {
		return false
	}
	return s.objExpectFormat(block, kmipkit.KeyFormatTypeRaw)
}

func objRawAskedFor(s *session) bool {
	material := kitBytes(41, 32)
	id, ok := s.registerSymmetric(kmipkit.CryptographicAlgorithmAES, material, cipherUsage)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, kmipkit.KeyFormatTypeRaw)
	if !ok || !s.objExpectFormat(block, kmipkit.KeyFormatTypeRaw) {
		return false
	}
	bytes, ok := s.blockBytes(block)
	if !ok || !s.ensure(bytesEqual(bytes, material), "Get returned other key material") {
		return false
	}
	out, ok := s.export(&kmipkit.ExportRequest{UniqueIdentifier: kmipkit.TextID(id),
		KeyFormatType: kmipkit.KeyFormatTypeRaw})
	if !ok {
		return false
	}
	bytes, ok = s.keyBytes(out.object)
	return s.ensure(ok && bytesEqual(bytes, material), "Export returned %s", describe(out.object))
}

func objTransparentSymmetricGenerated(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	raw, ok := s.getBytes(id)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, kmipkit.KeyFormatTypeTransparentSymmetricKey)
	if !ok || !s.objExpectFormat(block, kmipkit.KeyFormatTypeTransparentSymmetricKey) {
		return false
	}
	bytes, ok := s.blockBytes(block)
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(bytes, raw), "the transparent structure holds other key material")
}

func objOpaqueAskedFor(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	block, ok := s.getBlock(id, kmipkit.KeyFormatTypeOpaque)
	if !ok {
		return false
	}
	return s.objExpectFormat(block, kmipkit.KeyFormatTypeOpaque)
}

func objSecretRawByDefault(s *session) bool {
	id, ok := s.registerPassword([]byte("a password"))
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagSecretData) {
		return false
	}
	return s.objExpectFormat(got.Child(kmipkit.TagKeyBlock), kmipkit.KeyFormatTypeRaw)
}

func objSecretOpaque(s *session) bool {
	secret := kitBytes(42, 24)
	id, ok := s.register(objPasswordObject(kmipkit.KeyFormatTypeOpaque, secret), nil)
	if !ok {
		return false
	}
	got, ok := s.get(id)
	if !ok || !s.objExpectObject(got, kmipkit.TagSecretData) {
		return false
	}
	block := got.Child(kmipkit.TagKeyBlock)
	s.note("returned as %s", objFormatName(objFormatOf(block)))
	bytes, ok := s.blockBytes(block)
	if !ok {
		return false
	}
	return s.ensure(bytesEqual(bytes, secret), "Get returned another secret")
}

func objSymmetricFormats(s *session) {
	const a = areaKeyFormat

	// [key-formats/symmetric-key-raw/the-default-format-of-get]
	// Get without a format gives a symmetric key as its bytes: Raw.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, "Symmetric Key: Raw", "the default format of Get",
		"Create (AES-256); Get without Key Format Type", objRawByDefault)
	// [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
	// Get and Export give the bytes that were registered when they are asked for Raw.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
	// 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="Raw"/>
	//   </RequestPayload>
	s.check(a, "Symmetric Key: Raw", "Get and Export asking for the format",
		"Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)",
		objRawAskedFor)
	// [key-formats/symmetric-key-transparent-symmetric-key]
	// A key that the server made is the same in this structure and as its bytes.
	// It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0 and
	// 2.1, 3.5 in 3.0).
	// It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
	//   </RequestPayload>
	s.check(a, "Symmetric Key: Transparent Symmetric Key", "Get a key the server generated",
		"Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
		objTransparentSymmetricGenerated)
	s.also(areaTransparentKey, "Symmetric Key")
	// [key-formats/symmetric-key-opaque]
	// The server gives a symmetric key as Opaque when it is asked for so.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="Opaque"/>
	//   </RequestPayload>
	s.check(a, "Symmetric Key: Opaque", "Get asking for the format",
		"Create (AES-256); Get (Key Format Type Opaque)", objOpaqueAskedFor)

	// [key-formats/secret-data-raw]
	// Get without a format gives a secret as its bytes: Raw.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in
	// 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, "Secret Data: Raw", "the default format of Get",
		"Register (Secret Data, Raw); Get without Key Format Type", objSecretRawByDefault)
	// [key-formats/secret-data-opaque]
	// A secret registered as Opaque is given back with the same bytes.
	// KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
	// 4.29 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Register"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SecretData"/>
	//     <Attributes>
	//       <Name>
	//         <NameValue type="TextString" value="$NAME_0"/>
	//         <NameType type="Enumeration" value="UninterpretedTextString"/>
	//       </Name>
	//     </Attributes>
	//     <SecretData>
	//       <SecretDataType type="Enumeration" value="Password"/>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="Opaque"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(24 bytes)"/>
	//         </KeyValue>
	//       </KeyBlock>
	//     </SecretData>
	//   </RequestPayload>
	s.check(a, "Secret Data: Opaque", "Register in the format and Get",
		"Register (Secret Data, Opaque key block); Get", objSecretOpaque)
}

// ---- Key format types: RSA and EC keys --------------------------------------------

// objFormatCase is one check of the formats of the RSA or the EC key pair
// of the run.
type objFormatCase struct {
	row     string
	ec      bool                  // the EC key pair; else the RSA one
	private bool                  // the private key; else the public one
	format  kmipkit.KeyFormatType // the Key Format Type the check is about
	sent    string
}

// checked is the check of the case: for a public key in PKCS#8 see
// objOfPrivateKeys.
func (c objFormatCase) checked(body checkBody) checkBody {
	if c.private || c.format != kmipkit.KeyFormatTypePKCS8 {
		return body
	}
	return func(s *session) bool { return s.objOfPrivateKeys(body(s)) }
}

func objLocalKey(c objFormatCase) pkey {
	if c.ec {
		return localEC(objCurve)
	}
	return localRSA()
}

// objRegisterCaseKey registers the key pair of the case and gives the key
// it is about.
func (s *session) objRegisterCaseKey(c objFormatCase) (string, bool) {
	var privateID, publicID string
	var ok bool
	if c.ec {
		privateID, publicID, ok = s.registerEC(objCurve)
	} else {
		privateID, publicID, ok = s.registerRSA()
	}
	if !ok {
		return "", false
	}
	if c.private {
		return privateID, true
	}
	return publicID, true
}

// objDefaultFormat is Get without Key Format Type: the format is the one of
// the case.
func objDefaultFormat(s *session, c objFormatCase) bool {
	id, ok := s.objRegisterCaseKey(c)
	return ok && s.objGetIsKey(id, 0, c.format, c.private, objLocalKey(c))
}

// objFetchInFormat is Get and Export of a key in the format of the case,
// checking it is the local key.
func objFetchInFormat(s *session, c objFormatCase) bool {
	id, ok := s.objRegisterCaseKey(c)
	if !ok || !s.objGetIsKey(id, c.format, c.format, c.private, objLocalKey(c)) {
		return false
	}
	out, ok := s.export(&kmipkit.ExportRequest{UniqueIdentifier: kmipkit.TextID(id), KeyFormatType: c.format})
	if !ok {
		return false
	}
	block := kitKeyBlock(out.object)
	if block == nil {
		return s.failWrong("Export returned no key block")
	}
	return s.objExpectFormat(block, c.format) && s.objSameKey(s.objKeyOf(block, c.private), objLocalKey(c))
}

// objDERKind is the encoding a key is registered in.
type objDERKind int

const (
	objDERTraditional objDERKind = iota // PKCS#1 RSAPrivateKey or SEC 1 ECPrivateKey
	objDERPKCS8                         // PrivateKeyInfo
	objDERPKCS1Public                   // PKCS#1 RSAPublicKey
	objDERSPKI                          // SubjectPublicKeyInfo
)

type objRegisterCase struct {
	key objFormatCase
	der objDERKind
}

// objRegisterInFormat registers a key in the format of the case and Gets it: a
// private key in PKCS#8, a public one in X.509.
func objRegisterInFormat(s *session, c objRegisterCase) bool {
	key := objLocalKey(c.key)
	var der []byte
	encoded := false
	switch c.der {
	case objDERTraditional:
		// The traditional encoding of a private key: PKCS#1 RSAPrivateKey
		// for RSA, SEC 1 ECPrivateKey for EC.
		der, encoded = localPrivateKeyDER(key)
	case objDERPKCS8:
		der, encoded = localPrivateKeyToPKCS8(key)
	case objDERPKCS1Public:
		// The PKCS#1 RSAPublicKey of an RSA key.
		der, encoded = localPublicKeyDER(key)
	case objDERSPKI:
		der, encoded = localPublicKeyToDER(key)
	}
	if !s.localOK(encoded) {
		return false
	}
	algorithm := kmipkit.CryptographicAlgorithmRSA
	bits := int32(2048)
	if c.key.ec {
		algorithm = kmipkit.CryptographicAlgorithmEC
		bits = 256
	}
	tag := kmipkit.TagPublicKey
	usage := objVerify
	if c.key.private {
		tag = kmipkit.TagPrivateKey
		usage = objSign
	}
	object := makeKey(tag, makeKeyBlock(c.key.format, der, algorithm, bits))
	id, ok := s.register(object, kitKeyAttributes(algorithm, bits, usage))
	if !ok {
		return false
	}
	if !c.key.private {
		return s.objIsPublicKey(id, key)
	}
	return s.objGetIsKey(id, kmipkit.KeyFormatTypePKCS8, kmipkit.KeyFormatTypePKCS8, true, key)
}

// objFetchChecks runs the checks "Get and Export asking for the format" of a
// table: what is sent names the format of each row. registered is what the
// check registers first.
func objFetchChecks(s *session, cases []objFormatCase, registered string) {
	for _, c := range cases {
		format, ok := kmipkit.ValueName(kmipkit.TagKeyFormatType, uint32(c.format))
		if !ok {
			format = "?"
		}
		sent := fmt.Sprintf("Register (%s); Get (Key Format Type %s); Export (the same)", registered, format)
		// [key-formats/get-and-export-in-the-format]
		// Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
		// key that was registered.
		// It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
		// Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
		// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
		// in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
		// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
		//   <Operation type="Enumeration" value="Get"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <KeyFormatType type="Enumeration" value="PKCS_1"/>
		//   </RequestPayload>
		s.check(areaKeyFormat, c.row, "Get and Export asking for the format", sent,
			c.checked(func(s *session) bool { return objFetchInFormat(s, c) }))
	}
}

func objRegisterChecks(s *session, cases []objRegisterCase) {
	for _, c := range cases {
		// [key-formats/register-and-get-in-the-format]
		// The server takes a key in that format, and gives the same key in PKCS#8 if it is private
		// and in X.509 if it is public.
		// It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key:
		// PKCS#1 | RSA Public Key: PKCS#8 | and more.
		// KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in
		// 2.0 and 2.1, 4.29 in 3.0).
		// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
		// CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
		// KeyMaterial and more):
		//   <Operation type="Enumeration" value="Register"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="PrivateKey"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//       <CryptographicLength type="Integer" value="2048"/>
		//       <CryptographicUsageMask type="Integer" value="Sign"/>
		//       <Name>
		//         <NameValue type="TextString" value="$NAME_0"/>
		//         <NameType type="Enumeration" value="UninterpretedTextString"/>
		//       </Name>
		//     </Attributes>
		//     <PrivateKey>
		//       <KeyBlock>
		//         <KeyFormatType type="Enumeration" value="PKCS_1"/>
		//         <KeyValue>
		//           <KeyMaterial type="ByteString" value="(1191 bytes)"/>
		//         </KeyValue>
		//         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//         <CryptographicLength type="Integer" value="2048"/>
		//       </KeyBlock>
		//     </PrivateKey>
		//   </RequestPayload>
		s.check(areaKeyFormat, c.key.row, "Register in the format and Get", c.key.sent,
			c.key.checked(func(s *session) bool { return objRegisterInFormat(s, c) }))
	}
}

func objRSAFormats(s *session) {
	const a = areaKeyFormat

	privateDefault := objFormatCase{"RSA Private Key: PKCS#1", false, true, kmipkit.KeyFormatTypePKCS1, ""}
	// [key-formats/default-format-of-a-generated-pair]
	// Get without a format gives a key of a pair in the one that KMIP says is the default of its
	// type.
	// It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
	// Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, privateDefault.row, "the default format of Get",
		"Register (RSA private key, PKCS#8); Get without Key Format Type",
		func(s *session) bool { return objDefaultFormat(s, privateDefault) })
	publicDefault := objFormatCase{"RSA Public Key: PKCS#1", false, false, kmipkit.KeyFormatTypePKCS1, ""}
	// [key-formats/default-format-of-a-generated-pair]
	// Get without a format gives a key of a pair in the one that KMIP says is the default of its
	// type.
	// It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
	// Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, publicDefault.row, "the default format of Get",
		"Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
		func(s *session) bool { return objDefaultFormat(s, publicDefault) })

	objFetchChecks(s, []objFormatCase{
		{"RSA Private Key: PKCS#1", false, true, kmipkit.KeyFormatTypePKCS1, ""},
		{"RSA Private Key: PKCS#8", false, true, kmipkit.KeyFormatTypePKCS8, ""},
		{"RSA Private Key: Transparent RSA Private Key", false, true,
			kmipkit.KeyFormatTypeTransparentRSAPrivateKey, ""},
	}, "RSA private key, PKCS#8")
	objFetchChecks(s, []objFormatCase{
		{"RSA Public Key: PKCS#1", false, false, kmipkit.KeyFormatTypePKCS1, ""},
		{"RSA Public Key: PKCS#8", false, false, kmipkit.KeyFormatTypePKCS8, ""},
		{"RSA Public Key: Transparent RSA Public Key", false, false,
			kmipkit.KeyFormatTypeTransparentRSAPublicKey, ""},
		{"RSA Public Key: X.509", false, false, kmipkit.KeyFormatTypeX509, ""},
	}, "RSA public key, SubjectPublicKeyInfo")

	objRegisterChecks(s, []objRegisterCase{
		{objFormatCase{"RSA Private Key: PKCS#1", false, true, kmipkit.KeyFormatTypePKCS1,
			"Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)"},
			objDERTraditional},
		{objFormatCase{"RSA Private Key: PKCS#8", false, true, kmipkit.KeyFormatTypePKCS8,
			"Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)"},
			objDERPKCS8},
		{objFormatCase{"RSA Public Key: PKCS#1", false, false, kmipkit.KeyFormatTypePKCS1,
			"Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)"},
			objDERPKCS1Public},
		{objFormatCase{"RSA Public Key: PKCS#8", false, false, kmipkit.KeyFormatTypePKCS8,
			"Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)"},
			objDERSPKI},
		{objFormatCase{"RSA Public Key: X.509", false, false, kmipkit.KeyFormatTypeX509,
			"Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)"},
			objDERSPKI},
	})
}

// objCompressionCase is Get of the EC public key as a Transparent EC Public
// Key with a Key Compression Type: the point must be of the kind asked for.
type objCompressionCase struct {
	compression kmipkit.KeyCompressionType
	pointLength int
	firstBytes  [2]byte // what a point of that kind may start with
	wrong       string
}

func objCompressedPoint(s *session, c objCompressionCase) bool {
	_, publicID, ok := s.registerEC(objCurve)
	if !ok {
		return false
	}
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{
		UniqueIdentifier:   kmipkit.TextID(publicID),
		KeyFormatType:      kmipkit.KeyFormatTypeTransparentECPublicKey,
		KeyCompressionType: c.compression,
	}, got) {
		return false
	}
	block := kitKeyBlock(got.Object)
	if block == nil {
		return s.failWrong("no key block")
	}
	material := kitKeyMaterial(block)
	var point []byte
	if objIsStructure(material) && objFormatOf(block) == kmipkit.KeyFormatTypeTransparentECPublicKey {
		point = childBytes(material, kmipkit.TagQString)
	}
	return s.ensure(point != nil && len(point) == c.pointLength &&
		(point[0] == c.firstBytes[0] || point[0] == c.firstBytes[1]),
		"%s", c.wrong) &&
		s.objSameKey(s.publicOf(block), localEC(objCurve))
}

func objECFormats(s *session) {
	const a = areaKeyFormat

	privateDefault := objFormatCase{"EC Private Key: Transparent EC Private Key", true, true,
		kmipkit.KeyFormatTypeTransparentECPrivateKey, ""}
	// [key-formats/default-format-of-a-generated-pair]
	// Get without a format gives a key of a pair in the one that KMIP says is the default of its
	// type.
	// It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
	// Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, privateDefault.row, "the default format of Get",
		"Register (EC P-256 private key, PKCS#8); Get without Key Format Type",
		func(s *session) bool { return objDefaultFormat(s, privateDefault) })
	publicDefault := objFormatCase{"EC Public Key: Transparent EC Public Key", true, false,
		kmipkit.KeyFormatTypeTransparentECPublicKey, ""}
	// [key-formats/default-format-of-a-generated-pair]
	// Get without a format gives a key of a pair in the one that KMIP says is the default of its
	// type.
	// It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
	// Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
	// in 3.0).
	// It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(a, publicDefault.row, "the default format of Get",
		"Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
		func(s *session) bool { return objDefaultFormat(s, publicDefault) })

	objFetchChecks(s, []objFormatCase{
		{"EC Private Key: Transparent EC Private Key", true, true,
			kmipkit.KeyFormatTypeTransparentECPrivateKey, ""},
		{"EC Private Key: PKCS#8", true, true, kmipkit.KeyFormatTypePKCS8, ""},
		{"EC Private Key: ECPrivateKey", true, true, kmipkit.KeyFormatTypeECPrivateKey, ""},
	}, "EC P-256 private key, PKCS#8")
	objFetchChecks(s, []objFormatCase{
		{"EC Public Key: Transparent EC Public Key", true, false,
			kmipkit.KeyFormatTypeTransparentECPublicKey, ""},
		{"EC Public Key: PKCS#8", true, false, kmipkit.KeyFormatTypePKCS8, ""},
		{"EC Public Key: X.509", true, false, kmipkit.KeyFormatTypeX509, ""},
	}, "EC P-256 public key, SubjectPublicKeyInfo")

	objRegisterChecks(s, []objRegisterCase{
		{objFormatCase{"EC Private Key: PKCS#8", true, true, kmipkit.KeyFormatTypePKCS8,
			"Register (EC P-256 private key, PKCS#8); Get (PKCS#8)"},
			objDERPKCS8},
		{objFormatCase{"EC Private Key: ECPrivateKey", true, true, kmipkit.KeyFormatTypeECPrivateKey,
			"Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)"},
			objDERTraditional},
		{objFormatCase{"EC Public Key: PKCS#8", true, false, kmipkit.KeyFormatTypePKCS8,
			"Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)"},
			objDERSPKI},
		{objFormatCase{"EC Public Key: X.509", true, false, kmipkit.KeyFormatTypeX509,
			"Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)"},
			objDERSPKI},
	})

	// An uncompressed point starts with 4; a compressed one with 2 or 3,
	// which says the sign of the coordinate left out.
	uncompressed := objCompressionCase{kmipkit.KeyCompressionTypeECPublicKeyTypeUncompressed, 65,
		[2]byte{4, 4}, "the point is not an uncompressed P-256 point"}
	// [key-formats/key-compression-type-ec-public-key-type]
	// The server gives the point of a public key with its two coordinates when it is asked for so.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
	// 2.1, 3.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
	//     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
	//   </RequestPayload>
	s.check(a, "Key Compression Type: EC Public Key Type Uncompressed", "Get asking for it",
		"Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "+
			"Compression Type Uncompressed)",
		func(s *session) bool { return objCompressedPoint(s, uncompressed) })
	compressed := objCompressionCase{kmipkit.KeyCompressionTypeECPublicKeyTypeX9_62CompressedPrime, 33,
		[2]byte{2, 3}, "the point is not a compressed P-256 point"}
	// [key-formats/key-compression-type-ec-public-key-type-2]
	// The server gives the point of a public key compressed, with one coordinate, when it is asked
	// for so.
	// KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
	// 2.1, 3.13 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Get"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
	//     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
	//   </RequestPayload>
	s.check(a, "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
		"Get asking for it",
		"Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key "+
			"Compression Type X9.62 Compressed Prime)",
		func(s *session) bool { return objCompressedPoint(s, compressed) })
}

// ---- Key format types: PKCS#12 and certificates -----------------------------------

const objPKCS12Password = "kmipkit-interop-password"

// objImportPKCS12 is Import: a PKCS#12 archive with the EC key of the run,
// as a Private Key with a PKCS#12 Password Link to linked. Gives the
// identifier asked for and the one the server answered.
func (s *session) objImportPKCS12(archive []byte, linked string) (asked, imported string, ok bool) {
	object := makeKey(kmipkit.TagPrivateKey, makeKeyBlock(kmipkit.KeyFormatTypePKCS12, archive,
		kmipkit.CryptographicAlgorithmEC, 256))
	attributes := kmipkit.NewAttributes().Add(s.makeLinkAttribute(kmipkit.LinkTypePKCS12PasswordLink, linked))
	asked = s.newName()
	answer := &kmipkit.ImportResponse{}
	if !s.send("Import", &kmipkit.ImportRequest{
		UniqueIdentifier: kmipkit.TextID(asked),
		ObjectType:       kmipkit.ObjectTypePrivateKey,
		Attributes:       attributes,
		Object:           object,
	}, answer) {
		return asked, "", false
	}
	imported = answer.UniqueIdentifier.Text
	s.track(imported)
	return asked, imported, true
}

// objLinkedObject is the object a Link attribute points to; false if the
// item is not a Link.
func objLinkedObject(link *kmipkit.Item) (string, bool) {
	if link == nil || link.Tag != kmipkit.TagLink {
		return "", false
	}
	return childText(link, kmipkit.TagLinkedObjectIdentifier)
}

func objPKCS12Import(s *session) bool {
	archive, ok := localPKCS12(localEC(objCurve), objPKCS12Password)
	if !s.localOK(ok) {
		return false
	}
	secret, ok := s.registerPassword([]byte(objPKCS12Password))
	if !ok {
		return false
	}
	newID, imported, ok := s.objImportPKCS12(archive, secret)
	if !ok {
		return false
	}
	// Cosmian KMS also makes a public key, which no Link of the private key
	// names: "<identifier>_pk".
	if vendorIs("cosmian") {
		s.trackLinked(newID+"_pk", archive)
	}
	if !s.objGetIsKey(imported, kmipkit.KeyFormatTypePKCS8, 0, true, localEC(objCurve)) {
		return false
	}
	// In 2.x both are in Link.
	links, ok := s.attributes(imported, slices.Compact([]kmipkit.Tag{
		s.linkTag(kmipkit.LinkTypePKCS12CertificateLink), s.linkTag(kmipkit.LinkTypeCertificateLink)})...)
	if !ok {
		return false
	}
	s.note("links of the private key: %s", itemsLine(links))
	certificate := ""
	for _, link := range links {
		kind, linked, ok := link.Link()
		if !ok || linked == secret {
			continue
		}
		s.trackLinked(linked, archive)
		if kind == kmipkit.LinkTypePKCS12CertificateLink || kind == kmipkit.LinkTypeCertificateLink {
			certificate = linked
		}
	}
	if !s.ensure(certificate != "", "the private key has no link to its certificate: %s", itemsLine(links)) {
		return false
	}
	ofArchive := s.localPKCS12Certificate(archive, objPKCS12Password)
	if !s.localOK(ofArchive != nil) {
		return false
	}
	found, ok := s.getCertificate(certificate)
	if !ok {
		return false
	}
	got, okGot := localX509ToDER(found)
	expected, okExpected := localX509ToDER(ofArchive)
	return s.localOK(okGot && okExpected) &&
		s.ensure(bytesEqual(got, expected), "the certificate it links to is not the one of the archive")
}

// trackLinked tracks an object that a Link of the imported key names, or that the
// server may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
// told, and never destroyed.
func (s *session) trackLinked(id string, archive []byte) {
	its := false
	found, ok := s.get(id)
	if s.wasGone() {
		s.forgive()
		return
	}
	if ok && found != nil {
		switch found.Tag {
		case kmipkit.TagCertificate:
			certificate := s.localPKCS12Certificate(archive, objPKCS12Password)
			if certificate != nil {
				der, read := localX509ToDER(certificate)
				its = read && bytesEqual(childBytes(found, kmipkit.TagCertificateValue), der)
			}
		case kmipkit.TagPublicKey:
			its = s.objSameKey(s.publicOf(kitKeyBlock(found)), localEC(objCurve))
		}
	}
	s.forgive()
	if its {
		s.track(id)
	} else {
		s.note("the server has %s, which is not of the archive: it is left as it was", id)
	}
}

func objPKCS12ImportCosmian(s *session) bool {
	archive, ok := localPKCS12(localEC(objCurve), objPKCS12Password)
	if !s.localOK(ok) {
		return false
	}
	newID, imported, ok := s.objImportPKCS12(archive, objPKCS12Password)
	if !ok {
		return false
	}
	s.trackLinked(newID+"_pk", archive)
	links, ok := s.attributes(imported, kmipkit.TagLink)
	if !ok {
		return false
	}
	for _, link := range links {
		if linked, ok := objLinkedObject(link); ok {
			s.trackLinked(linked, archive)
		}
	}
	return s.objGetIsKey(imported, kmipkit.KeyFormatTypePKCS8, 0, true, localEC(objCurve))
}

func objVerifyWithCertificate(s *session) bool {
	key := localRSA()
	der, ok := localCertificate(key, "kmipkit-interop-verify")
	if !s.localOK(ok) {
		return false
	}
	id, ok := s.register(objCertificateObject(der), kmipkit.NewAttributes().
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, kmipkit.CryptographicUsageMaskVerify)))
	if !ok {
		return false
	}
	// A server may or may not have certificates activated: either is fine.
	if !s.activate(id) {
		s.forgive()
	}
	data := []byte("verified with a certificate")
	signature, ok := localSign(key, kmipkit.HashingAlgorithmSHA256, rsaPKCS1, data)
	if !s.localOK(ok) {
		return false
	}
	validity, ok := s.verifyWith("Signature Verify", id, data, signature, pkcs1WithSHA256())
	if !ok || !s.ensure(validity == kmipkit.ValidityIndicatorValid, "a valid signature gives %s",
		maybeEnum(kmipkit.TagValidityIndicator, uint32(validity))) {
		return false
	}
	const what = "Signature Verify of altered data"
	validity, ok = s.verifyWith(what, id, []byte("something else"), signature, pkcs1WithSHA256())
	return s.expectInvalid(what, ok, validity)
}

func objOtherFormats(s *session) {
	const a = areaKeyFormat

	// [key-formats/private-key-pkcs-12]
	// From an archive whose password is in a secret of the server, it takes the key and its
	// certificate: the key has a Link to the certificate, which is that of the archive.
	// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Import"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <Link>
	//         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
	//         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//       </Link>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="PKCS_12"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(a, "Private Key: PKCS#12", "Import an archive with a key and its certificate",
		"Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link "+
			"PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate "+
			"it links to, which must be the one of the archive",
		objPKCS12Import)
	// [vendor-cosmian/import-a-pkcs-12-with-its-password]
	// Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and has
	// a Link to its certificate.
	// KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Import"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$NAME_0"/>
	//     <ObjectType type="Enumeration" value="PrivateKey"/>
	//     <Attributes>
	//       <Link>
	//         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
	//         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
	//       </Link>
	//     </Attributes>
	//     <PrivateKey>
	//       <KeyBlock>
	//         <KeyFormatType type="Enumeration" value="PKCS_12"/>
	//         <KeyValue>
	//           <KeyMaterial type="ByteString" value="(bytes)"/>
	//         </KeyValue>
	//         <CryptographicAlgorithm type="Enumeration" value="EC"/>
	//         <CryptographicLength type="Integer" value="256"/>
	//       </KeyBlock>
	//     </PrivateKey>
	//   </RequestPayload>
	s.check(areaVendorCosmian, "Import: a PKCS#12 with its password in the link", "an EC P-256 key",
		"Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked "+
			"Object Identifier is the password itself); Get",
		objPKCS12ImportCosmian)

	// Verifying with the registered certificate shows the server reads the
	// key inside an X.509 certificate.
	// [key-formats/certificate-x-509]
	// A signature is verified with a certificate that was registered: Valid for its data, and not
	// for other data.
	// KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in 2.0
	// and 2.1, 2.2.1 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="SignatureVerify"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(27 bytes)"/>
	//     <SignatureData type="ByteString" value="(256 bytes)"/>
	//   </RequestPayload>
	s.check(a, "Certificate: X.509", "Signature Verify with a registered certificate",
		"Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; "+
			"Signature Verify (PKCS#1 v1.5, SHA-256) "+
			"with the certificate's identifier (valid, then altered data)",
		objVerifyWithCertificate)
}

// checksObjects runs the checks of managed objects, base objects,
// transparent key structures and key format types.
func checksObjects(s *session) {
	objObjectTypes(s)
	objBaseObjects(s)
	objTransparentKeys(s)
	objSymmetricFormats(s)
	objRSAFormats(s)
	objECFormats(s)
	objOtherFormats(s)
}
