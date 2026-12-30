package kmipkit

/*
#include "kmipkit.h"
*/
import "C"

import "context"

// AeadCiphertext bundles an AEAD ciphertext with its IV/nonce and tag.
type AeadCiphertext struct {
	Ciphertext []byte
	IV         []byte
	Tag        []byte
}

// GetOrCreateResult reports the identifier and whether a new key was created.
type GetOrCreateResult struct {
	UniqueIdentifier string
	Created          bool
}

func takeParamsItem(call func(out **C.kmip_item, err **C.kmip_error) C.kmip_status) (*Item, error) {
	var raw *C.kmip_item
	var failure *C.kmip_error
	if status := call(&raw, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	defer C.kmip_item_free(raw)
	return getItem(raw), nil
}

// ParamsAESGCM returns Level-1 AES-GCM encryption parameters (96-bit random IV, 16-byte tag).
func ParamsAESGCM() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_gcm(o, e)
	})
}

// ParamsAESGCMForDecrypt returns Level-1 AES-GCM decryption parameters.
func ParamsAESGCMForDecrypt() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_gcm_for_decrypt(o, e)
	})
}

// ParamsAESCCM returns validated AES-CCM parameters.
func ParamsAESCCM(ivBits, tagBytes int32) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_ccm(C.int32_t(ivBits), C.int32_t(tagBytes), o, e)
	})
}

// ParamsAESCBC returns AES-CBC PKCS#5 parameters.
func ParamsAESCBC(forEncrypt bool) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_cbc_pkcs5(C.bool(forEncrypt), o, e)
	})
}

// ParamsAESCTR returns AES-CTR parameters.
func ParamsAESCTR(counterLength, initialCounterValue int32) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_ctr(C.int32_t(counterLength), C.int32_t(initialCounterValue), o, e)
	})
}

// ParamsAESXTS returns AES-XTS parameters.
func ParamsAESXTS() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_xts(o, e)
	})
}

// ParamsAESKW returns AES Key Wrap (NIST KW or KWP) parameters.
func ParamsAESKW(padded bool) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_aes_kw(C.bool(padded), o, e)
	})
}

// ParamsChaCha20Poly1305 returns ChaCha20-Poly1305 AEAD parameters.
func ParamsChaCha20Poly1305(randomIV bool) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_chacha20_poly1305(C.bool(randomIV), o, e)
	})
}

// ParamsRSAOAEP returns RSA-OAEP parameters with explicit MGF1 hash.
func ParamsRSAOAEP(hash HashingAlgorithm) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_rsa_oaep(C.uint32_t(hash), o, e)
	})
}

// ParamsRSAPSS returns RSA-PSS parameters.
func ParamsRSAPSS(hash HashingAlgorithm, saltLength int32) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_rsa_pss(C.uint32_t(hash), C.int32_t(saltLength), o, e)
	})
}

// ParamsRSAPKCS1V15 returns RSA PKCS#1 v1.5 signing/verification parameters.
func ParamsRSAPKCS1V15(hash HashingAlgorithm) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_rsa_pkcs1_v15(C.uint32_t(hash), o, e)
	})
}

// ParamsECDSA returns ECDSA parameters.
func ParamsECDSA(hash HashingAlgorithm) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_ecdsa(C.uint32_t(hash), o, e)
	})
}

// ParamsEd25519 returns Ed25519 signature parameters.
func ParamsEd25519() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_eddsa(C.bool(false), o, e)
	})
}

// ParamsEd448 returns Ed448 signature parameters.
func ParamsEd448() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_eddsa(C.bool(true), o, e)
	})
}

// ParamsHMAC returns HMAC parameters for the given hashing algorithm.
func ParamsHMAC(hash HashingAlgorithm) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_hmac(C.uint32_t(hash), o, e)
	})
}

// ParamsCMAC returns CMAC parameters for the given block cipher.
func ParamsCMAC(cipher CryptographicAlgorithm) (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_cmac(C.uint32_t(cipher), o, e)
	})
}

// ParamsMLKEM returns ML-KEM family parameters (KMIP 3.0).
func ParamsMLKEM() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_kem(C.uint32_t(KEMAlgorithmMLKEM), o, e)
	})
}

// ParamsDHKEM returns DH-KEM family parameters (KMIP 3.0).
func ParamsDHKEM() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_kem(C.uint32_t(KEMAlgorithmDHKEM), o, e)
	})
}

// ParamsRSASVE returns RSA-SVE KEM family parameters (KMIP 3.0).
func ParamsRSASVE() (*Item, error) {
	return takeParamsItem(func(o **C.kmip_item, e **C.kmip_error) C.kmip_status {
		return C.kmip_params_kem(C.uint32_t(KEMAlgorithmRSASVE), o, e)
	})
}

// SLHDSAAlgorithm resolves any of the 24 FIPS 205 SLH-DSA parameter sets.
func SLHDSAAlgorithm(shake bool, category uint32, fast, prehash bool) (CryptographicAlgorithm, error) {
	var out C.uint32_t
	var failure *C.kmip_error
	if status := C.kmip_slh_dsa_algorithm(C.bool(shake), C.uint32_t(category), C.bool(fast), C.bool(prehash), &out, &failure); status != C.KMIP_STATUS_OK {
		return 0, newError(status, failure)
	}
	return CryptographicAlgorithm(out), nil
}

// MLKEMForNISTCategory maps NIST category 1, 3, or 5 to ML-KEM-512, 768, or 1024.
func MLKEMForNISTCategory(category uint32) (CryptographicAlgorithm, error) {
	var out C.uint32_t
	var failure *C.kmip_error
	if status := C.kmip_ml_kem_for_nist_category(C.uint32_t(category), &out, &failure); status != C.KMIP_STATUS_OK {
		return 0, newError(status, failure)
	}
	return CryptographicAlgorithm(out), nil
}

// MLDSAForNISTCategory maps NIST category 2, 3, or 5 to ML-DSA-44, 65, or 87.
func MLDSAForNISTCategory(category uint32) (CryptographicAlgorithm, error) {
	var out C.uint32_t
	var failure *C.kmip_error
	if status := C.kmip_ml_dsa_for_nist_category(C.uint32_t(category), &out, &failure); status != C.KMIP_STATUS_OK {
		return 0, newError(status, failure)
	}
	return CryptographicAlgorithm(out), nil
}

// EncryptAESGCM encrypts plaintext with AES-GCM in a single Zero-KMIP call.
func (c *Client) EncryptAESGCM(ctx context.Context, keyID ID, plaintext, aad []byte) (*AeadCiphertext, error) {
	var result AeadCiphertext
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(keyID)
		pt := a.bytes(nonNil(plaintext))
		var aadC C.kmip_bytes
		if aad != nil {
			aadC = a.bytes(aad)
		}
		if a.err != nil {
			return a.err
		}
		ctBuf, ivBuf, tagBuf := newBuffer(), newBuffer(), newBuffer()
		var failure *C.kmip_error
		status := C.kmip_client_encrypt_aes_gcm(client, named, pt, aadC, &ctBuf, &ivBuf, &tagBuf, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		result = AeadCiphertext{
			Ciphertext: takeBuffer(&ctBuf),
			IV:         takeBuffer(&ivBuf),
			Tag:        takeBuffer(&tagBuf),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &result, nil
}

// DecryptAESGCM decrypts an AeadCiphertext with AES-GCM in a single Zero-KMIP call.
func (c *Client) DecryptAESGCM(ctx context.Context, keyID ID, encrypted *AeadCiphertext, aad []byte) ([]byte, error) {
	var out []byte
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(keyID)
		ct := a.bytes(nonNil(encrypted.Ciphertext))
		iv := a.bytes(nonNil(encrypted.IV))
		tag := a.bytes(nonNil(encrypted.Tag))
		var aadC C.kmip_bytes
		if aad != nil {
			aadC = a.bytes(aad)
		}
		if a.err != nil {
			return a.err
		}
		ptBuf := newBuffer()
		var failure *C.kmip_error
		status := C.kmip_client_decrypt_aes_gcm(client, named, ct, iv, tag, aadC, &ptBuf, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		out = takeBuffer(&ptBuf)
		return nil
	})
	return out, err
}

// SealPQC seals plaintext for publicKeyID using KMIP 3.0 KEM + AES-256-GCM.
func (c *Client) SealPQC(ctx context.Context, publicKeyID ID, plaintext, aad []byte) ([]byte, error) {
	var out []byte
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(publicKeyID)
		pt := a.bytes(nonNil(plaintext))
		aadC := a.bytes(nonNil(aad))
		if a.err != nil {
			return a.err
		}
		buf := newBuffer()
		var failure *C.kmip_error
		if status := C.kmip_client_seal_pqc(client, named, pt, aadC, &buf, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		out = takeBuffer(&buf)
		return nil
	})
	return out, err
}

// OpenPQC opens a PqcSealedBundle produced by SealPQC.
func (c *Client) OpenPQC(ctx context.Context, privateKeyID ID, bundle, aad []byte) ([]byte, error) {
	var out []byte
	err := c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(privateKeyID)
		b := a.bytes(nonNil(bundle))
		aadC := a.bytes(nonNil(aad))
		if a.err != nil {
			return a.err
		}
		buf := newBuffer()
		var failure *C.kmip_error
		if status := C.kmip_client_open_pqc(client, named, b, aadC, &buf, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		out = takeBuffer(&buf)
		return nil
	})
	return out, err
}

// RandomBytes retrieves length random bytes from the server RNG.
func (c *Client) RandomBytes(ctx context.Context, length int32) ([]byte, error) {
	var out []byte
	err := c.run(ctx, func(client *C.kmip_client) error {
		buf := newBuffer()
		var failure *C.kmip_error
		if status := C.kmip_client_random_bytes(client, C.int32_t(length), &buf, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		out = takeBuffer(&buf)
		return nil
	})
	return out, err
}

// PurgeAndObliterate executes an explicit Deactivate -> Destroy -> Obliterate purge (KMIP 3.0).
func (c *Client) PurgeAndObliterate(ctx context.Context, keyID ID) error {
	return c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(keyID)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmip_client_purge_and_obliterate(client, named, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
}
