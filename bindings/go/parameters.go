package kmipkit

// Cryptographic Parameters that are right as they come, and the
// post-quantum algorithms by their security category.
//
// Each says every field that KMIP asks of its algorithm, and those whose
// default in KMIP is not what a program expects (SHA-1 in the mask of OAEP
// and PSS). Any field can be changed after. They need no client and send
// nothing.

/*
#include "shim.h"
*/
import "C"

// madeParameters is what a function of C gives, with its fields.
func madeParameters(call func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status) (CryptographicParameters, error) {
	a := newArena()
	defer a.free()
	var made CryptographicParameters
	var item *C.kmip_item
	var failure *C.kmip_error
	if status := call(a, &item, &failure); status != C.KMIP_STATUS_OK {
		return made, newError(status, failure)
	}
	err := made.FromItem(ownedByC(item))
	return made, err
}

// alwaysMade is the same of what takes any argument: an error of it is one of
// the library.
func alwaysMade(call func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status) CryptographicParameters {
	made, err := madeParameters(call)
	if err != nil {
		panic(err)
	}
	return made
}

func madeAlgorithm(call func(algorithm *C.uint32_t, failure **C.kmip_error) C.kmip_status) (CryptographicAlgorithm, error) {
	var algorithm C.uint32_t
	var failure *C.kmip_error
	if status := call(&algorithm, &failure); status != C.KMIP_STATUS_OK {
		return 0, newError(status, failure)
	}
	return CryptographicAlgorithm(algorithm), nil
}

// AESGCMParameters are the parameters of AES-GCM with an IV of 96 bits and
// a tag of 16 bytes. randomIV asks the server to make the IV, which it
// returns with the data: true to encrypt, false to decrypt or if the
// program gives the IV, which must never be the same twice with a key.
func AESGCMParameters(randomIV bool) CryptographicParameters {
	return alwaysMade(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_aes_gcm(C.bool(randomIV), item, failure)
	})
}

// AESCCMParameters are the parameters of AES-CCM (NIST SP 800-38C) for data
// of dataLength bytes, with a nonce of ivLength bits (56 to 104, in whole
// bytes) and a tag of tagLength bytes (4 to 16, even). randomIV as in
// AESGCMParameters. Fails if a length is another, or if the data are too
// long for the nonce: with one of 104 bits CCM takes less than 64 KiB, and
// with one of 96 bits, less than 16 MiB.
func AESCCMParameters(dataLength uint64, ivLength, tagLength int32, randomIV bool) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_aes_ccm(C.uint64_t(dataLength), C.int32_t(ivLength), C.int32_t(tagLength), C.bool(randomIV), item, failure)
	})
}

// AESCBCPKCS5Parameters are the parameters of AES-CBC with the padding of
// PKCS#5. randomIV as in AESGCMParameters. CBC does not notice data that
// somebody changed: for new data, use AESGCMParameters.
func AESCBCPKCS5Parameters(randomIV bool) CryptographicParameters {
	return alwaysMade(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_aes_cbc_pkcs5(C.bool(randomIV), item, failure)
	})
}

// AESCTRParameters are the parameters of AES-CTR with a counter block of
// 128 bits (the IV Length, which KMIP requires for this mode), whose last
// counterLength bits are the counter. initialCounterValue is where it
// starts, or nil if the IV says it: 1, with a counter of 32 bits, is RFC
// 3686. randomIV as in AESGCMParameters. CTR does not notice data that
// somebody changed, and a counter block used twice with a key gives the
// data away. Fails if the counter is not of 1 to 128 bits, or cannot start
// there, or if the server is to make the IV and a counter of 128 bits that
// starts at a given value leaves it nothing to choose.
func AESCTRParameters(counterLength int32, initialCounterValue *int32, randomIV bool) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_aes_ctr(C.int32_t(counterLength), a.optionalInt32(initialCounterValue), C.bool(randomIV), item, failure)
	})
}

// AESKeyWrapParameters are the parameters of AES Key Wrap: that of RFC 3394
// (NISTKeyWrap), or with withPadding that of RFC 5649 (AESKeyWrapPadding),
// which takes a key of any number of bytes. For the Key Information of a
// key that wraps another.
func AESKeyWrapParameters(withPadding bool) CryptographicParameters {
	return alwaysMade(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_aes_key_wrap(C.bool(withPadding), item, failure)
	})
}

// ChaCha20Poly1305Parameters are the parameters of ChaCha20-Poly1305 (RFC
// 8439) with a nonce of 96 bits and a tag of 16 bytes. randomIV asks the
// server to make the nonce: only of a server that never repeats one, since
// 96 bits at random are too few for many messages with a key. If that is
// not known, the program gives one of its own each time, a counter for
// example.
func ChaCha20Poly1305Parameters(randomIV bool) CryptographicParameters {
	return alwaysMade(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_chacha20_poly1305(C.bool(randomIV), item, failure)
	})
}

// RSAOAEPParameters are the parameters of RSA-OAEP with the hash
// hashingAlgorithm, and maskHashingAlgorithm in its mask (MGF1). Both are
// said, since other programs do not agree on the second: KMIP takes SHA-1
// if it is left out. pSource is the label, empty in almost every program,
// and then left out. Fails if a hash is not SHA-1 or one of SHA-2 and
// SHA-3.
func RSAOAEPParameters(hashingAlgorithm, maskHashingAlgorithm HashingAlgorithm, pSource []byte) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_rsa_oaep(C.uint32_t(hashingAlgorithm), C.uint32_t(maskHashingAlgorithm), a.bytes(pSource), item, failure)
	})
}

// RSAPSSParameters are the parameters of RSA-PSS with the hash
// hashingAlgorithm, the same in its mask (MGF1), and a salt of saltLength
// bytes: the size of the hash (32 for SHA-256) is what most programs use.
// Fails if it is negative, or if the hash is not SHA-1 or one of SHA-2 and
// SHA-3.
func RSAPSSParameters(hashingAlgorithm HashingAlgorithm, saltLength int32) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_rsa_pss(C.uint32_t(hashingAlgorithm), C.int32_t(saltLength), item, failure)
	})
}

// RSAPKCS1v15Parameters are the parameters of RSA with the padding of
// PKCS#1 v1.5, to sign and to verify, never to encrypt. Fails if the hash
// is not SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384 or
// SHA3-512.
func RSAPKCS1v15Parameters(hashingAlgorithm HashingAlgorithm) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_rsa_pkcs1_v15(C.uint32_t(hashingAlgorithm), item, failure)
	})
}

// ECDSAParameters are the parameters of ECDSA with the hash
// hashingAlgorithm. Fails if it is not SHA-224, SHA-256, SHA-384 or
// SHA-512, the ones this takes.
func ECDSAParameters(hashingAlgorithm HashingAlgorithm) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_ecdsa(C.uint32_t(hashingAlgorithm), item, failure)
	})
}

// HMACParameters are the parameters of HMAC with the hash hashingAlgorithm,
// for MAC and MAC Verify. Fails if it is not SHA-1 or one of SHA-2 and
// SHA-3 that KMIP has an HMAC for (224, 256, 384 and 512 bits).
func HMACParameters(hashingAlgorithm HashingAlgorithm) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_hmac(C.uint32_t(hashingAlgorithm), item, failure)
	})
}

// CMACParameters are the parameters of CMAC (NIST SP 800-38B) with the
// block cipher algorithm, AES or Triple DES, for MAC and MAC Verify. Fails
// if it is another.
func CMACParameters(algorithm CryptographicAlgorithm) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_cmac(C.uint32_t(algorithm), item, failure)
	})
}

// MLDSAParameters are the parameters of ML-DSA (FIPS 204) of the whole
// message, with algorithm ML-DSA-44, ML-DSA-65 or ML-DSA-87 (MLDSAAlgorithm
// gives it by its category). context is a text of the program that whoever
// verifies has to give too, of 255 bytes at most; empty is none.
// deterministic makes the same signature each time for the same message;
// false is what FIPS 204 prefers. Fails if the algorithm is another, or the
// context is longer. KMIP 3.0.
func MLDSAParameters(algorithm CryptographicAlgorithm, context []byte, deterministic bool) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_ml_dsa(C.uint32_t(algorithm), a.bytes(context), C.bool(deterministic), item, failure)
	})
}

// HashMLDSAParameters are the parameters of HashML-DSA (FIPS 204, section
// 5.4), which signs the hash of the message: algorithm is
// Hash-ML-DSA-44-with-SHA512 or that of 65 or 87. The rest is as in
// MLDSAParameters. A signature of the one is not valid for the other. KMIP
// 3.0.
func HashMLDSAParameters(algorithm CryptographicAlgorithm, context []byte, deterministic bool) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_hash_ml_dsa(C.uint32_t(algorithm), a.bytes(context), C.bool(deterministic), item, failure)
	})
}

// SLHDSAParameters are the parameters of SLH-DSA (FIPS 205), of the message
// or of its hash as algorithm says, one of the 24 of KMIP (SLHDSAAlgorithm
// gives it by its category). The rest is as in MLDSAParameters. KMIP 3.0.
func SLHDSAParameters(algorithm CryptographicAlgorithm, context []byte, deterministic bool) (CryptographicParameters, error) {
	return madeParameters(func(a *arena, item **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_parameters_slh_dsa(C.uint32_t(algorithm), a.bytes(context), C.bool(deterministic), item, failure)
	})
}

// MLKEMAlgorithm is the ML-KEM (FIPS 203) of a security category of NIST: 1
// is ML-KEM-512, 3 ML-KEM-768 and 5 ML-KEM-1024. It has no other: they
// fail. KMIP 3.0.
func MLKEMAlgorithm(category int32) (CryptographicAlgorithm, error) {
	return madeAlgorithm(func(algorithm *C.uint32_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_algorithm_ml_kem(C.int32_t(category), algorithm, failure)
	})
}

// MLDSAAlgorithm is the ML-DSA (FIPS 204) of a security category: 2 is
// ML-DSA-44, 3 ML-DSA-65 and 5 ML-DSA-87. It has no other: they fail. With
// preHash, the one that signs the hash of the message
// (Hash-ML-DSA-65-with-SHA512). KMIP 3.0.
func MLDSAAlgorithm(category int32, preHash bool) (CryptographicAlgorithm, error) {
	return madeAlgorithm(func(algorithm *C.uint32_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_algorithm_ml_dsa(C.int32_t(category), C.bool(preHash), algorithm, failure)
	})
}

// SLHDSAAlgorithm is the SLH-DSA (FIPS 205) of a security category (1, 3 or
// 5: any other fails), made of SHA-2 or, with shake, of SHAKE. With fast it
// signs sooner and its signatures are longer (SLH-DSA-SHA2-128f, and not
// -128s). With preHash, the one that signs the hash of the message. KMIP
// 3.0.
func SLHDSAAlgorithm(category int32, shake, fast, preHash bool) (CryptographicAlgorithm, error) {
	return madeAlgorithm(func(algorithm *C.uint32_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_algorithm_slh_dsa(C.int32_t(category), C.bool(shake), C.bool(fast), C.bool(preHash), algorithm, failure)
	})
}
