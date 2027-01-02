package main

// Cryptography done on this side with OpenSSL, to compare with what the
// server computes: a round trip through the server alone does not show that
// both ends mean the same algorithm. The counterpart of
// verifications/runners/c/local.c and verifications/runners/rust/src/local.rs, function by
// function; the OpenSSL code is in local.c (why OpenSSL: see local.h).
//
// Every function that computes something returns whether it could. Where
// the Rust function returns an OpenSSL error, the caller wraps the call in
// s.localOK, which turns "it could not" into the failure of the check:
//
//	mac, ok := localCMAC(key, data)
//	if !s.localOK(ok) {
//	    return false
//	}

/*
#cgo pkg-config: libcrypto
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include "local.h"
*/
import "C"

import (
	"fmt"
	"os"
	"unsafe"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// pkey is an OpenSSL key. Keys of the run (localRSA...) live as long as the
// program; the others are handed to the session with s.keepKey.
type pkey = *C.EVP_PKEY

// x509 is an OpenSSL certificate, kept by the session.
type x509 = *C.X509

// rsaScheme is how an RSA signature is padded.
type rsaScheme int

const (
	noScheme rsaScheme = iota // the key is not RSA
	rsaPKCS1
	rsaPSS     // the hash of the mask is that of the message
	rsaPSSSHA1 // it is this one: see set_scheme in local.c
	rsaPSSSHA256
)

// cptr is the address of the bytes for C, which only reads them during the
// call: nil for nil, a valid pointer for an empty slice.
func cptr(b []byte) *C.uint8_t { return (*C.uint8_t)(unsafe.SliceData(b)) }

func clen(b []byte) C.size_t { return C.size_t(len(b)) }

// take copies what C wrote into Go memory and frees it.
func take(out *C.lc_bytes, ok C.int) ([]byte, bool) {
	defer C.lc_free(out)
	if ok == 0 {
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(out.data), C.int(out.len)), true
}

// cstring is a C copy of text, for the duration of a call.
func cstring(text string) (*C.char, func()) {
	c := C.CString(text)
	return c, func() { C.free(unsafe.Pointer(c)) }
}

// localOK turns an OpenSSL failure on this side into the failure of the
// check: returns worked, recording why not if it is false.
func (s *session) localOK(worked bool) bool {
	if !worked {
		var reason [256]C.char
		C.lc_error(&reason[0], C.size_t(len(reason)))
		s.failWrong("the local OpenSSL computation failed: %s", C.GoString(&reason[0]))
	}
	C.lc_clear_error()
	return worked
}

// localOpenSSLVersion is the version of the OpenSSL in use, as
// OpenSSL_version_num gives it: 0x30500000 is 3.5.0.
func localOpenSSLVersion() uint64 { return uint64(C.OpenSSL_version_num()) }

// digestName is OpenSSL's name of a hashing algorithm of KMIP.
func digestName(h kmipkit.HashingAlgorithm) string {
	switch h {
	case kmipkit.HashingAlgorithmMD5:
		return "MD5"
	case kmipkit.HashingAlgorithmSHA1:
		return "SHA1"
	case kmipkit.HashingAlgorithmSHA224:
		return "SHA224"
	case kmipkit.HashingAlgorithmSHA256:
		return "SHA256"
	case kmipkit.HashingAlgorithmSHA384:
		return "SHA384"
	case kmipkit.HashingAlgorithmSHA512:
		return "SHA512"
	case kmipkit.HashingAlgorithmSHA512_224:
		return "SHA512-224"
	case kmipkit.HashingAlgorithmSHA512_256:
		return "SHA512-256"
	case kmipkit.HashingAlgorithmSHA3_224:
		return "SHA3-224"
	case kmipkit.HashingAlgorithmSHA3_256:
		return "SHA3-256"
	case kmipkit.HashingAlgorithmSHA3_384:
		return "SHA3-384"
	case kmipkit.HashingAlgorithmSHA3_512:
		return "SHA3-512"
	case kmipkit.HashingAlgorithmRIPEMD160:
		return "RIPEMD160"
	}
	return ""
}

// localDigest is the OpenSSL digest of a hashing algorithm, or nil if this
// OpenSSL does not have it (0: none).
func localDigest(h kmipkit.HashingAlgorithm) *C.EVP_MD {
	name := digestName(h)
	if name == "" {
		return nil
	}
	c, free := cstring(name)
	defer free()
	return C.lc_digest(c)
}

// localHasDigest reports whether this OpenSSL has the hashing algorithm.
func localHasDigest(h kmipkit.HashingAlgorithm) bool { return localDigest(h) != nil }

// localCipher is an OpenSSL cipher by name ("AES-256-GCM"), or nil.
func localCipher(name string) *C.EVP_CIPHER {
	c, free := cstring(name)
	defer free()
	return C.lc_cipher(c)
}

// localAESGCM is the AES-GCM cipher for a key of this length.
func localAESGCM(key []byte) *C.EVP_CIPHER {
	switch len(key) {
	case 16:
		return localCipher("AES-128-GCM")
	case 24:
		return localCipher("AES-192-GCM")
	}
	return localCipher("AES-256-GCM")
}

// localHashed is the digest of data.
func localHashed(h kmipkit.HashingAlgorithm, data []byte) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_hashed(localDigest(h), cptr(data), clen(data), &out))
}

// localHMAC is the HMAC of data.
func localHMAC(h kmipkit.HashingAlgorithm, key, data []byte) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_hmac(localDigest(h), cptr(key), clen(key), cptr(data), clen(data), &out))
}

// localCMAC is the AES-CMAC of data.
func localCMAC(key, data []byte) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_cmac(cptr(key), clen(key), cptr(data), clen(data), &out))
}

// localCrypt encrypts or decrypts with a cipher that has no tag. iv is nil
// if the cipher has none; padding is PKCS#5.
func localCrypt(cipher *C.EVP_CIPHER, encrypt bool, key, iv, data []byte, padding bool) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_crypt(cipher, cbool(encrypt), cptr(key), clen(key), cptr(iv),
		cptr(data), clen(data), cbool(padding), &out))
}

// localOpen decrypts with an AEAD cipher; fails if the tag does not match.
func localOpen(cipher *C.EVP_CIPHER, key, iv, aad, ciphertext, tag []byte) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_open(cipher, cptr(key), cptr(iv), clen(iv), cptr(aad), clen(aad),
		cptr(ciphertext), clen(ciphertext), cptr(tag), clen(tag), &out))
}

// localSeal encrypts with an AEAD cipher; gives the ciphertext and a 16-byte tag.
func localSeal(cipher *C.EVP_CIPHER, key, iv, aad, plaintext []byte) (ciphertext, tag []byte, ok bool) {
	var out, outTag C.lc_bytes
	done := C.lc_seal(cipher, cptr(key), cptr(iv), clen(iv), cptr(aad), clen(aad),
		cptr(plaintext), clen(plaintext), &out, &outTag)
	ciphertext, ok = take(&out, done)
	tag, _ = take(&outTag, done)
	return ciphertext, tag, ok
}

// localAESUnwrap unwraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).
func localAESUnwrap(kek, wrapped []byte, padded bool) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_key_wrap(0, cptr(kek), clen(kek), cptr(wrapped), clen(wrapped), cbool(padded), &out))
}

// localAESWrap wraps with AES Key Wrap (RFC 3394), or with padding (RFC 5649).
func localAESWrap(kek, key []byte, padded bool) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_key_wrap(1, cptr(kek), clen(kek), cptr(key), clen(key), cbool(padded), &out))
}

// localPBKDF2 is PBKDF2 with HMAC.
func localPBKDF2(h kmipkit.HashingAlgorithm, password, salt []byte, iterations, length int) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_pbkdf2(localDigest(h), cptr(password), clen(password), cptr(salt),
		clen(salt), C.int(iterations), C.size_t(length), &out))
}

// localHKDF is HKDF (extract and expand): SHA-1, SHA-384, SHA-512, or
// SHA-256 for anything else, as the C verifier.
func localHKDF(h kmipkit.HashingAlgorithm, key, salt, info []byte, length int) ([]byte, bool) {
	switch h {
	case kmipkit.HashingAlgorithmSHA1, kmipkit.HashingAlgorithmSHA384, kmipkit.HashingAlgorithmSHA512:
	default:
		h = kmipkit.HashingAlgorithmSHA256
	}
	var out C.lc_bytes
	done := C.lc_hkdf(localDigest(h), cptr(key), clen(key), cptr(salt), clen(salt), cptr(info),
		clen(info), C.size_t(length), &out)
	// As the C verifier: the bytes are given even when it fails.
	derived, _ := take(&out, 1)
	return derived, done == 1
}

func cbool(b bool) C.int {
	if b {
		return 1
	}
	return 0
}

// ---- Keys made once for the whole run -------------------------------------

var runKeys = map[string]pkey{}

// forTheRun remembers a key made for the whole run. A key that could not be
// made ends the program: this OpenSSL cannot do what the verification needs.
func forTheRun(name string, make func() pkey, what string) pkey {
	if key, ok := runKeys[name]; ok {
		return key
	}
	key := make()
	if key == nil {
		fmt.Fprintf(os.Stderr, "kmipkit-verify-go: OpenSSL cannot make %s\n", what)
		os.Exit(1)
	}
	runKeys[name] = key
	return key
}

// localCloudKey is the RSA pair of a cloud, made here (3072 bits).
func localCloudKey() pkey {
	return forTheRun("cloud", func() pkey { return C.lc_rsa_gen(3072) }, "an RSA key")
}

// localRSA is the RSA key pair of the run (2048 bits).
func localRSA() pkey {
	return forTheRun("rsa", func() pkey { return C.lc_rsa_gen(2048) }, "an RSA key")
}

// localEC is the EC key pair of the run on curve, by OpenSSL's name:
// "prime256v1", "secp384r1", "secp521r1", "secp256k1".
func localEC(curve string) pkey {
	return forTheRun("ec "+curve, func() pkey {
		c, free := cstring(curve)
		defer free()
		return C.lc_ec_gen(c)
	}, "an EC key")
}

// localDSA is the DSA key pair of the run (2048 bits).
func localDSA() pkey {
	return forTheRun("dsa", func() pkey { return C.lc_dsa_gen() }, "a DSA key")
}

// localGenerate makes a new key of algorithm ("ED25519", "X25519"...),
// kept by the session; nil if it cannot be made.
func (s *session) localGenerate(algorithm string) pkey {
	c, free := cstring(algorithm)
	defer free()
	return s.keepKey(C.lc_gen(c))
}

// keepKey hands a key to the session, which frees it when the attempt ends.
func (s *session) keepKey(key pkey) pkey {
	if key != nil {
		s.keep(func() { C.EVP_PKEY_free(key) })
	}
	return key
}

// localECPoint is the uncompressed point of an EC public key.
func localECPoint(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_ec_point(key, &out))
}

// localECPublic is an EC public key from its curve and point, kept by the
// session; nil if it cannot be made.
func (s *session) localECPublic(curve string, point []byte) pkey {
	c, free := cstring(curve)
	defer free()
	return s.keepKey(C.lc_ec_public(c, cptr(point), clen(point)))
}

// localRSAPublic is an RSA public key from its modulus and exponent, kept
// by the session.
func (s *session) localRSAPublic(modulus, exponent []byte) pkey {
	return s.keepKey(C.lc_rsa_public(cptr(modulus), clen(modulus), cptr(exponent), clen(exponent)))
}

// keyParameter is one parameter of a key built from its parts: a number
// (big endian), a text or bytes.
type keyParameter struct {
	name  string // OSSL_PKEY_PARAM_*: "n", "e", "priv", "group"...
	kind  byte   // 'n' number, 't' text, 'o' bytes
	value []byte
}

// localFromData is a key of algorithm ("RSA", "EC", "DH", "DHX", "DSA",
// "X25519"...) from its parameters, kept by the session; nil if it cannot
// be made. private says whether it is a key pair or only a public key.
func (s *session) localFromData(algorithm string, private bool, parameters []keyParameter) pkey {
	selection := C.int(C.EVP_PKEY_PUBLIC_KEY)
	if private {
		selection = C.EVP_PKEY_KEYPAIR
	}
	n := len(parameters)
	// Everything C reads is in C memory: the arrays hold pointers.
	names := unsafe.Slice((**C.char)(C.calloc(C.size_t(n+1), C.size_t(unsafe.Sizeof((*C.char)(nil))))), n+1)
	values := unsafe.Slice((**C.uint8_t)(C.calloc(C.size_t(n+1), C.size_t(unsafe.Sizeof((*C.uint8_t)(nil))))), n+1)
	lengths := unsafe.Slice((*C.size_t)(C.calloc(C.size_t(n+1), C.size_t(unsafe.Sizeof(C.size_t(0))))), n+1)
	kinds := make([]byte, n+1)
	for i, p := range parameters {
		names[i] = C.CString(p.name)
		values[i] = (*C.uint8_t)(C.CBytes(append(p.value, 0)))
		lengths[i] = C.size_t(len(p.value))
		kinds[i] = p.kind
	}
	ckinds := C.CString(string(kinds[:n]))
	algorithmText := C.CString(algorithm)
	key := C.lc_from_data(algorithmText, selection, C.size_t(n), &names[0], ckinds, &values[0], &lengths[0])
	for i := range parameters {
		C.free(unsafe.Pointer(names[i]))
		C.memset(unsafe.Pointer(values[i]), 0, lengths[i])
		C.free(unsafe.Pointer(values[i]))
	}
	C.free(unsafe.Pointer(&names[0]))
	C.free(unsafe.Pointer(&values[0]))
	C.free(unsafe.Pointer(&lengths[0]))
	C.free(unsafe.Pointer(ckinds))
	C.free(unsafe.Pointer(algorithmText))
	return s.keepKey(key)
}

// localPublicKeyFromDER is a public key from its SubjectPublicKeyInfo in
// DER, kept by the session.
func (s *session) localPublicKeyFromDER(der []byte) pkey {
	return s.keepKey(C.lc_public_from_der(cptr(der), clen(der)))
}

// localPrivateKeyFromDER is a private key from DER in any format OpenSSL
// reads (PKCS#1, PKCS#8, SEC1), kept by the session.
func (s *session) localPrivateKeyFromDER(der []byte) pkey {
	return s.keepKey(C.lc_private_from_der(cptr(der), clen(der)))
}

// localPublicKeyToDER is the SubjectPublicKeyInfo of a key, in DER.
func localPublicKeyToDER(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_public_to_der(key, &out))
}

// localPrivateKeyToPKCS8 is the PKCS#8 PrivateKeyInfo of a key, in DER, not
// encrypted.
func localPrivateKeyToPKCS8(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_private_to_pkcs8(key, &out))
}

// localPublicKeyDER is i2d_PublicKey: PKCS#1 for RSA, the point for EC.
func localPublicKeyDER(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_public_key_der(key, &out))
}

// localPrivateKeyDER is i2d_PrivateKey: PKCS#1 for RSA, SEC1 for EC.
func localPrivateKeyDER(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_private_key_der(key, &out))
}

// localRawPublic is the raw public key of an X25519, X448, Ed25519 or Ed448 key.
func localRawPublic(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_raw_public(key, &out))
}

// localRawPrivate is the raw private key of an X25519, X448, Ed25519 or Ed448 key.
func localRawPrivate(key pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_raw_private(key, &out))
}

// localRawKey is a key of algorithm from its raw bytes, kept by the session.
func (s *session) localRawKey(algorithm string, private bool, data []byte) pkey {
	c, free := cstring(algorithm)
	defer free()
	return s.keepKey(C.lc_raw_key(c, cbool(private), cptr(data), clen(data)))
}

// localKeyNumber is the value of a number of a key ("n", "e", "d"...: the
// OSSL_PKEY_PARAM_* names), big endian, as OpenSSL writes it: no sign byte.
func localKeyNumber(key pkey, parameter string) ([]byte, bool) {
	c, free := cstring(parameter)
	defer free()
	var out C.lc_bytes
	return take(&out, C.lc_key_number(key, c, &out))
}

// localKeyText is a text parameter of a key ("group" is the curve).
func localKeyText(key pkey, parameter string) (string, bool) {
	c, free := cstring(parameter)
	defer free()
	var text [128]C.char
	if C.lc_key_text(key, c, &text[0], C.size_t(len(text))) == 0 {
		return "", false
	}
	return C.GoString(&text[0]), true
}

// localKeyType is OpenSSL's type of a key: "RSA", "EC", "ED25519"... or ""
// for nil.
func localKeyType(key pkey) string {
	if key == nil {
		return ""
	}
	return C.GoString(C.EVP_PKEY_get0_type_name(key))
}

// localKeyBits is the size of a key in bits.
func localKeyBits(key pkey) int {
	if key == nil {
		return 0
	}
	return int(C.EVP_PKEY_get_bits(key))
}

// localKeysEqual reports whether two keys are the same key.
func localKeysEqual(a, b pkey) bool {
	return a != nil && b != nil && C.EVP_PKEY_eq(a, b) == 1
}

// localECMultiply is the uncompressed point of privateKey times the
// generator of curve.
func localECMultiply(curve string, privateKey []byte) ([]byte, bool) {
	c, free := cstring(curve)
	defer free()
	var out C.lc_bytes
	return take(&out, C.lc_ec_multiply(c, cptr(privateKey), clen(privateKey), &out))
}

// localECDSADER is an ECDSA signature in DER from r and s.
func localECDSADER(r, sValue []byte) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_ecdsa_der(cptr(r), clen(r), cptr(sValue), clen(sValue), &out))
}

// localVerify verifies a signature over data hashed with h (0: none, as
// EdDSA wants). For ECDSA the signature is DER. valid is whether the
// signature is good; ok is whether OpenSSL could tell.
func localVerify(key pkey, h kmipkit.HashingAlgorithm, scheme rsaScheme, data, signature []byte) (valid, ok bool) {
	var md *C.EVP_MD
	if h != 0 {
		md = localDigest(h)
	}
	var result C.int
	ok = C.lc_verify(key, md, C.int(scheme), cptr(data), clen(data), cptr(signature), clen(signature), &result) == 1
	return result == 1, ok
}

// localSign signs data hashed with h (0: none).
func localSign(key pkey, h kmipkit.HashingAlgorithm, scheme rsaScheme, data []byte) ([]byte, bool) {
	var md *C.EVP_MD
	if h != 0 {
		md = localDigest(h)
	}
	var out C.lc_bytes
	return take(&out, C.lc_sign(key, md, C.int(scheme), cptr(data), clen(data), &out))
}

// localRSAEncrypt encrypts with OAEP (h given, that of the mask too) or
// PKCS#1 v1.5 (0).
func localRSAEncrypt(key pkey, h kmipkit.HashingAlgorithm, data []byte) ([]byte, bool) {
	return rsaCrypt(true, key, h, h, data)
}

// localRSADecrypt decrypts with OAEP (h given, that of the mask too) or
// PKCS#1 v1.5 (0).
func localRSADecrypt(key pkey, h kmipkit.HashingAlgorithm, data []byte) ([]byte, bool) {
	return rsaCrypt(false, key, h, h, data)
}

func rsaCrypt(encrypt bool, key pkey, h, mask kmipkit.HashingAlgorithm, data []byte) ([]byte, bool) {
	var md, maskMD *C.EVP_MD
	if h != 0 {
		md, maskMD = localDigest(h), localDigest(mask)
	}
	var out C.lc_bytes
	return take(&out, C.lc_rsa_crypt(cbool(encrypt), key, md, maskMD, cptr(data), clen(data), &out))
}

// localDerive is the shared secret of key and peer (X25519, ECDH, DH).
func localDerive(key, peer pkey) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_derive(key, peer, &out))
}

// localCertificate is a self-signed X.509 certificate for key, DER encoded.
func localCertificate(key pkey, commonName string) ([]byte, bool) {
	c, free := cstring(commonName)
	defer free()
	var out C.lc_bytes
	return take(&out, C.lc_certificate(key, c, &out))
}

// localCertificateRequest is a PKCS#10 certificate request for key, DER encoded.
func localCertificateRequest(key pkey, commonName string) ([]byte, bool) {
	c, free := cstring(commonName)
	defer free()
	var out C.lc_bytes
	return take(&out, C.lc_certificate_request(key, c, &out))
}

// localPKCS12 is a PKCS#12 archive with key and a self-signed certificate for it.
func localPKCS12(key pkey, password string) ([]byte, bool) {
	c, free := cstring(password)
	defer free()
	var out C.lc_bytes
	return take(&out, C.lc_pkcs12(key, c, &out))
}

// localPKCS12Certificate is the certificate of the key in a PKCS#12 archive,
// kept by the session; nil if it cannot be read.
func (s *session) localPKCS12Certificate(archive []byte, password string) x509 {
	c, free := cstring(password)
	defer free()
	return s.keepX509(C.lc_pkcs12_certificate(cptr(archive), clen(archive), c))
}

// localX509FromDER is a certificate read from DER, kept by the session; nil
// if it is not one.
func (s *session) localX509FromDER(der []byte) x509 {
	return s.keepX509(C.lc_x509_from_der(cptr(der), clen(der)))
}

// keepX509 frees a certificate when the check ends.
func (s *session) keepX509(certificate x509) x509 {
	if certificate != nil {
		s.keep(func() { C.X509_free(certificate) })
	}
	return certificate
}

// localSubject is the subject of a certificate as the Rust verifier prints
// it: [countryName = "ES", commonName = "..."].
func localSubject(certificate x509) string {
	text := C.lc_subject(certificate)
	if text == nil {
		return "[]"
	}
	defer C.free(unsafe.Pointer(text))
	return C.GoString(text)
}

// localSubjectHas reports whether the subject has field ("CN") once, with
// this value.
func localSubjectHas(certificate x509, field, value string) bool {
	cField, freeField := cstring(field)
	defer freeField()
	cValue, freeValue := cstring(value)
	defer freeValue()
	return C.lc_subject_has(certificate, cField, cValue) == 1
}

// localX509ToDER is a certificate, in DER.
func localX509ToDER(certificate x509) ([]byte, bool) {
	var out C.lc_bytes
	return take(&out, C.lc_x509_to_der(certificate, &out))
}

// localIssuer is the issuer of a certificate, written the same way.
func localIssuer(certificate x509) string {
	text := C.lc_issuer(certificate)
	if text == nil {
		return "[]"
	}
	defer C.free(unsafe.Pointer(text))
	return C.GoString(text)
}

// localSamePublicKey reports whether the public key of certificate is that
// of key.
func localSamePublicKey(certificate x509, key pkey) bool {
	return C.lc_same_public_key(certificate, key) == 1
}

// localX509Verify reports whether certificate is signed by key.
func localX509Verify(certificate x509, key pkey) bool {
	return C.lc_x509_verify(certificate, key) == 1
}

// localX509PublicKey is the public key of a certificate, kept by the session.
func (s *session) localX509PublicKey(certificate x509) pkey {
	return s.keepKey(C.lc_x509_public_key(certificate))
}
