package kmipkit

// What programs use most, in one call whose answer is read for them
// (docs/shortcuts.md): data encrypted and decrypted, an object by its name, a key
// derived or wrapped with another, a certificate for a request, and whether a
// server is ready for post-quantum cryptography.

/*
#include "shim.h"
*/
import "C"

import (
	"context"
)

// EncryptedData is what EncryptAESGCM and EncryptChaCha20Poly1305 give: the
// encrypted data and all that decrypting it needs, but the additional data if there
// was any. None of it is a secret. To keep it, a program stores the four fields as it
// likes, and makes it again from them.
//
// For files, for data of any size and for what another program has to open, there is
// Envelope, which has a format of its own. From 2.0.0 on.
type EncryptedData struct {
	_ struct{}

	// Key is the key it was encrypted with.
	Key ID
	// IV is the nonce that the server made, of 12 bytes.
	IV []byte
	// Data is the encrypted data, as long as the data was.
	Data []byte
	// Tag is the authentication tag, of 16 bytes.
	Tag []byte
}

// Found is what FindByName found: nothing (All is empty), one object (One), or
// several, among which the program chooses. From 2.0.0 on.
type Found struct {
	_ struct{}

	// One is the object, only if exactly one has the name, and the zero ID if not.
	// That is not that there is none: that is an empty All.
	One ID
	// All is every object that the server gave. A server may have more than it gives, and
	// then One is the zero ID too.
	All []ID
}

// PostQuantumReadiness is whether a server is ready for post-quantum cryptography, as
// far as it says so (Client.PostQuantumReadiness). Nil is that it is not known. From
// 2.0.0 on.
type PostQuantumReadiness struct {
	_ struct{}

	// Ready is all of the three that follow: false if one is not, and nil if one is
	// not known and none is false.
	Ready *bool
	// Connection is whether this connection agreed on its keys with a post-quantum
	// group: what goes through it now is safe from who records it to open it later.
	Connection *bool
	// Server is whether the server says that it is quantum safe: its Quantum Safe
	// Capability, or the profile Quantum Safe Server.
	Server *bool
	// Encapsulation is whether it can agree on a secret with ML-KEM and the like:
	// Encapsulate and Decapsulate, of KMIP 3.0.
	Encapsulation *bool
	// Explanation is the same in plain words, for people.
	Explanation string
}

// String is the explanation.
func (r PostQuantumReadiness) String() string { return r.Explanation }

// readReadiness copies a kmip_readiness, of the program or lent to a completion.
func readReadiness(readiness *C.kmip_readiness) PostQuantumReadiness {
	answer := func(of C.uint32_t) *bool {
		said := C.kmip_readiness_answer(readiness, of)
		if said == C.KMIP_READINESS_NOT_KNOWN {
			return nil
		}
		yes := said == C.KMIP_READINESS_YES
		return &yes
	}
	return PostQuantumReadiness{
		Ready:         answer(C.KMIP_READINESS_OF_ALL),
		Connection:    answer(C.KMIP_READINESS_OF_CONNECTION),
		Server:        answer(C.KMIP_READINESS_OF_SERVER),
		Encapsulation: answer(C.KMIP_READINESS_OF_ENCAPSULATION),
		Explanation:   goText(C.kmip_readiness_explanation(readiness)),
	}
}

// PostQuantumReadiness is whether the server is ready for post-quantum cryptography:
// what it says in Query, and what TLS agreed on for this connection. What the server
// does not say is not known, and the answer says so. A refusal of Query is its error.
//
// Rust: `client.post_quantum_readiness()`. From 2.0.0 on.
func (c *Client) PostQuantumReadiness() (PostQuantumReadiness, error) {
	var readiness PostQuantumReadiness
	err := c.with(func(client *C.kmip_client) error {
		var found *C.kmip_readiness
		var failure *C.kmip_error
		if status := C.kmip_post_quantum_readiness(client, &found, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_readiness_free(found)
		readiness = readReadiness(found)
		return nil
	})
	return readiness, err
}

// checked is what a check of the library says.
func checked(check func(failure **C.kmip_error) C.kmip_status) error {
	var failure *C.kmip_error
	if status := check(&failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// checkSent is whether what is sent is still what the call says, after its options.
func checkSent(algorithm CryptographicAlgorithm, encrypts bool, parameters *Item, inParts bool, iv, tag []byte) error {
	a := newArena()
	defer a.free()
	sent := a.item(parameters)
	if a.err != nil {
		return a.err
	}
	return checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_aead_check(C.uint32_t(algorithm), C.bool(encrypts), sent, C.bool(inParts), C.size_t(len(iv)), C.size_t(len(tag)), failure)
	})
}

func (o operations) encryptWith(ctx context.Context, parameters CryptographicParameters, key ID, data []byte, options []EncryptOption) (*EncryptedData, error) {
	request := NewEncryptRequest(key, data, append([]EncryptOption{parameters}, options...)...)
	inParts := request.InitIndicator != nil || request.FinalIndicator != nil || request.CorrelationValue != nil
	if err := checkSent(parameters.CryptographicAlgorithm, true, request.CryptographicParameters, inParts, request.IVCounterNonce, nil); err != nil {
		return nil, err
	}
	answer, err := o.Encrypt(ctx, request)
	if err != nil {
		return nil, err
	}
	err = checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_encrypted_check(C.size_t(len(answer.IVCounterNonce)), C.size_t(len(answer.AuthenticatedEncryptionTag)),
			C.size_t(len(answer.Data)), C.size_t(len(data)), failure)
	})
	if err != nil {
		return nil, err
	}
	if answer.UniqueIdentifier != (ID{}) {
		key = answer.UniqueIdentifier
	}
	return &EncryptedData{Key: key, IV: answer.IVCounterNonce, Data: answer.Data, Tag: answer.AuthenticatedEncryptionTag}, nil
}

func (o operations) decryptWith(ctx context.Context, parameters CryptographicParameters, encrypted *EncryptedData, options []DecryptOption) (Secret, error) {
	if encrypted == nil {
		return nil, argumentError("there is no encrypted data")
	}
	all := append([]DecryptOption{parameters, WithIV(encrypted.IV), WithTag(encrypted.Tag)}, options...)
	request := NewDecryptRequest(encrypted.Key, encrypted.Data, all...)
	inParts := request.InitIndicator != nil || request.FinalIndicator != nil || request.CorrelationValue != nil
	err := checkSent(parameters.CryptographicAlgorithm, false, request.CryptographicParameters, inParts,
		request.IVCounterNonce, request.AuthenticatedEncryptionTag)
	if err != nil {
		return nil, err
	}
	answer, err := o.Decrypt(ctx, request)
	if err != nil {
		return nil, err
	}
	err = checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_decrypted_check(C.size_t(len(answer.Data)), C.size_t(len(encrypted.Data)), failure)
	})
	if err != nil {
		answer.Wipe()
		return nil, err
	}
	return answer.Data, nil
}

// EncryptAESGCM encrypts data with an AES key of the server, with AES-GCM. The server
// makes the nonce, and the answer has all that DecryptAESGCM needs. WithAdditionalData
// gives data that goes with it without being encrypted, such as the number of the
// customer it is of: it is not kept in the answer, and is given again to decrypt.
//
// The data goes to the server, so it is of what fits in a message; and a key is for less
// than 2^32 of them (NIST SP 800-38D). For more, for files and for what another program
// opens, use Envelope. An answer without the nonce or the tag is a StatusInvalidResponse
// error: the data could not be decrypted.
//
// Rust: `client.encrypt_aes_gcm(key, data).send()`. From 2.0.0 on.
func (o operations) EncryptAESGCM(ctx context.Context, key ID, data []byte, options ...EncryptOption) (*EncryptedData, error) {
	return o.encryptWith(ctx, AESGCMParameters(true), key, data, options)
}

// DecryptAESGCM decrypts what EncryptAESGCM gave. If the key, the data, its nonce, its
// tag or the additional data (WithAdditionalData) are not the same, the server refuses,
// and nothing is given. A nonce that is not of 12 bytes, or a tag that is not of 16, is a
// StatusInvalidRequest error, and nothing is sent.
//
// Rust: `client.decrypt_aes_gcm(&encrypted)?.send()`. From 2.0.0 on.
func (o operations) DecryptAESGCM(ctx context.Context, encrypted *EncryptedData, options ...DecryptOption) (Secret, error) {
	return o.decryptWith(ctx, AESGCMParameters(false), encrypted, options)
}

// EncryptChaCha20Poly1305 is EncryptAESGCM with a ChaCha20-Poly1305 key (RFC 8439), for
// less than 2^32 messages too.
//
// Rust: `client.encrypt_chacha20_poly1305(key, data).send()`. From 2.0.0 on.
func (o operations) EncryptChaCha20Poly1305(ctx context.Context, key ID, data []byte, options ...EncryptOption) (*EncryptedData, error) {
	return o.encryptWith(ctx, ChaCha20Poly1305Parameters(true), key, data, options)
}

// DecryptChaCha20Poly1305 decrypts what EncryptChaCha20Poly1305 gave, as DecryptAESGCM
// does.
//
// Rust: `client.decrypt_chacha20_poly1305(&encrypted)?.send()`. From 2.0.0 on.
func (o operations) DecryptChaCha20Poly1305(ctx context.Context, encrypted *EncryptedData, options ...DecryptOption) (Secret, error) {
	return o.decryptWith(ctx, ChaCha20Poly1305Parameters(false), encrypted, options)
}

// FindByName finds the object with a name: none, one or several, told apart. It looks at
// every type of object, on-line and archived: a certificate or a key of a pair may have
// the same name as a key.
//
// Rust: `client.find_by_name(name).send()`. From 2.0.0 on.
func (o operations) FindByName(ctx context.Context, name string) (*Found, error) {
	request := NewLocateRequest(WithName(name))
	storage := StorageStatusMaskOnLineStorage | StorageStatusMaskArchivalStorage
	request.StorageStatusMask = &storage
	answer, err := o.Locate(ctx, request)
	if err != nil {
		return nil, err
	}
	var one C.bool
	err = checked(func(failure **C.kmip_error) C.kmip_status {
		var located *C.int32_t
		if answer.LocatedItems != nil {
			said := C.int32_t(*answer.LocatedItems)
			located = &said
		}
		return C.kmip_located_one(C.size_t(len(answer.UniqueIdentifiers)), located, &one, failure)
	})
	if err != nil {
		return nil, err
	}
	found := &Found{All: answer.UniqueIdentifiers}
	if one {
		found.One = found.All[0]
	}
	return found, nil
}

// GetWrappedKey reads a key wrapped with another of the server: its bytes, wrapped alone.
// If the server gives the key in clear, or wrapped with another or another way, it is a
// StatusInvalidResponse error, and the key is not given.
//
// WrapModePadded is what a key made with CreateAESKey(ctx, 256, KeyPurposeWrap) has. A
// server refuses a way that the wrapping key does not say in its Cryptographic Parameters.
//
// Rust: `client.get_wrapped_key(key, wrapping_key, how).send()`. From 2.0.0 on.
func (o operations) GetWrappedKey(ctx context.Context, key, wrappingKey ID, how WrapMode) ([]byte, error) {
	a := newArena()
	defer a.free()
	with := a.idPointer(given(wrappingKey))
	if a.err != nil {
		return nil, a.err
	}
	var specification *C.kmip_item
	err := checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_get_request_set_wrapped(nil, &specification, nil, with, C.uint32_t(how), failure)
	})
	if err != nil {
		return nil, err
	}
	defer C.kmip_item_free(specification)
	request := NewGetRequest(key)
	request.KeyWrappingSpecification = getItem(specification)
	answer, err := o.Get(ctx, request)
	if err != nil {
		return nil, err
	}
	// If it came in clear, the program does not see it.
	defer answer.Wipe()
	object := a.item(answer.Object)
	if a.err != nil {
		return nil, a.err
	}
	buffer := newBuffer()
	err = checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_object_wrapped_key(object, with, C.uint32_t(how), &buffer, failure)
	})
	if err != nil {
		return nil, err
	}
	return takeBuffer(&buffer), nil
}

// WrapMode is how a key is wrapped with an AES one (GetWrappedKey). From 2.0.0 on.
type WrapMode uint32

// The ways.
const (
	// WrapModePadded is AES Key Wrap with padding (RFC 5649), which takes a key of any
	// size, and is what CreateAESKey gives a key to wrap.
	WrapModePadded WrapMode = C.KMIP_WRAP_MODE_PADDED
	// WrapModeUnpadded is AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more,
	// in eights.
	WrapModeUnpadded WrapMode = C.KMIP_WRAP_MODE_UNPADDED
	// WrapModeOfTheKey does not say it, and the server takes what the wrapping key says:
	// for a key that is not of AES, or a server that refuses the other two.
	WrapModeOfTheKey WrapMode = C.KMIP_WRAP_MODE_OF_THE_KEY
)

// DeriveKeyOption refines the request of NewAESKeyHKDFRequest and of
// NewAESKeyPBKDF2Request: WithName, WithAttribute, WithActive. From 2.0.0 on.
type DeriveKeyOption interface{ applyDeriveKey(*DeriveKeyRequest) }

// ImportOption refines the request of NewWrappedKeyImportRequest: WithName,
// WithAttribute, WithActive. From 2.0.0 on.
type ImportOption interface{ applyImport(*ImportRequest) }

func (o NameOption) applyDeriveKey(r *DeriveKeyRequest)      { o.name.applyDeriveKey(r) }
func (o NameOption) applyImport(r *ImportRequest)            { o.name.applyImport(r) }
func (o AttributeOption) applyDeriveKey(r *DeriveKeyRequest) { o.said(&r.Attributes) }
func (o AttributeOption) applyImport(r *ImportRequest)       { o.said(&r.Attributes) }
func (ActiveOption) applyDeriveKey(r *DeriveKeyRequest) {
	grown(&r.Attributes).AddActive().settled()
}
func (ActiveOption) applyImport(r *ImportRequest) { grown(&r.Attributes).AddActive().settled() }

// deriveRequest is the Derive Key that a function of C makes.
func deriveRequest(from ID, method DerivationMethod, options []DeriveKeyOption, fill func(list *C.kmip_attributes, parameters **C.kmip_item, failure **C.kmip_error) C.kmip_status) (*DeriveKeyRequest, error) {
	var parameters *C.kmip_item
	made, err := filledLists(1, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return fill(lists[0], &parameters, failure)
	})
	if err != nil {
		return nil, err
	}
	defer C.kmip_item_free(parameters)
	r := NewDeriveKeyRequest(ObjectTypeSymmetricKey, from, method, getItem(parameters))
	r.Attributes = made[0]
	for _, o := range options {
		if o != nil {
			o.applyDeriveKey(r)
		}
	}
	return r, nil
}

// NewAESKeyHKDFRequest is a Derive Key of an AES key of 128, 192 or 256 bits with HKDF
// (RFC 5869) from another key or secret of the server, which has to be for Derive Key.
// salt and info may be nil; info says what this key is for, so that another gives another
// key: purpose is not part of what is derived. hash is 0 for SHA-256. Another purpose or length is a StatusInvalidRequest error.
//
// The key does nothing until it is activated: WithActive() does it in this request.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.derive_aes_key_hkdf(key, length, purpose, salt, info, hash)`. From 2.0.0
// on.
func NewAESKeyHKDFRequest(key ID, length int32, purpose KeyPurpose, salt, info []byte, hash HashingAlgorithm, options ...DeriveKeyOption) (*DeriveKeyRequest, error) {
	a := newArena()
	defer a.free()
	salted, saltSize := a.cBytes(salt)
	about, infoSize := a.cBytes(info)
	if a.err != nil {
		return nil, a.err
	}
	return deriveRequest(key, DerivationMethodHKDF, options, func(list *C.kmip_attributes, parameters **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_derive_key_request_set_aes_hkdf(nil, list, parameters, nil, C.int32_t(length), C.uint32_t(purpose),
			salted, saltSize, about, infoSize, C.uint32_t(hash), failure)
	})
}

// DeriveAESKeyHKDF sends NewAESKeyHKDFRequest(key, length, purpose, salt, info, hash, options...) and waits for
// the answer.
//
// Rust: `client.derive_aes_key_hkdf(key, length, purpose, salt, info, hash)?.send()`.
func (o operations) DeriveAESKeyHKDF(ctx context.Context, key ID, length int32, purpose KeyPurpose, salt, info []byte, hash HashingAlgorithm, options ...DeriveKeyOption) (*DeriveKeyResponse, error) {
	request, err := NewAESKeyHKDFRequest(key, length, purpose, salt, info, hash, options...)
	if err != nil {
		return nil, err
	}
	return o.DeriveKey(ctx, request)
}

// NewAESKeyPBKDF2Request is a Derive Key of an AES key with PBKDF2 (RFC 8018) from a
// password that the server has as a Secret Data for Derive Key: KMIP takes an object, and
// not the text. salt is of 16 bytes or more, at random, and is kept to derive the same key
// again. iterations is 0 for 600,000, and hash 0 for SHA-256.
//
// WARNING: with fewer iterations a password is guessed sooner. Say another number only for
// a key that was derived with it. Less than 1,000 are refused.
//
// The key does nothing until it is activated: WithActive() does it in this request.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.derive_aes_key_pbkdf2(password, length, purpose, salt, iterations, hash)`.
// From 2.0.0 on.
func NewAESKeyPBKDF2Request(password ID, length int32, purpose KeyPurpose, salt []byte, iterations int32, hash HashingAlgorithm, options ...DeriveKeyOption) (*DeriveKeyRequest, error) {
	a := newArena()
	defer a.free()
	salted, saltSize := a.cBytes(salt)
	if a.err != nil {
		return nil, a.err
	}
	return deriveRequest(password, DerivationMethodPBKDF2, options, func(list *C.kmip_attributes, parameters **C.kmip_item, failure **C.kmip_error) C.kmip_status {
		return C.kmip_derive_key_request_set_aes_pbkdf2(nil, list, parameters, nil, C.int32_t(length), C.uint32_t(purpose),
			salted, saltSize, C.int32_t(iterations), C.uint32_t(hash), failure)
	})
}

// DeriveAESKeyPBKDF2 sends NewAESKeyPBKDF2Request(password, length, purpose, salt, iterations, hash, options...) and waits for
// the answer.
//
// Rust: `client.derive_aes_key_pbkdf2(password, length, purpose, salt, iterations, hash)?.send()`.
func (o operations) DeriveAESKeyPBKDF2(ctx context.Context, password ID, length int32, purpose KeyPurpose, salt []byte, iterations int32, hash HashingAlgorithm, options ...DeriveKeyOption) (*DeriveKeyResponse, error) {
	request, err := NewAESKeyPBKDF2Request(password, length, purpose, salt, iterations, hash, options...)
	if err != nil {
		return nil, err
	}
	return o.DeriveKey(ctx, request)
}

// NewWrappedKeyRegisterRequest is a Register of a symmetric key that came wrapped, alone,
// with another of the server: what GetWrappedKey gives, or another program. The server
// is told how it was wrapped. Bytes that are not longer
// than the key, which may be in clear, are a StatusConfiguration error.
//
// The key does nothing until it is activated: WithActive() does it in this request.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage, how)`. From
// 2.0.0 on.
func NewWrappedKeyRegisterRequest(algorithm CryptographicAlgorithm, length int32, wrapped []byte, wrappingKey ID, usage CryptographicUsageMask, how WrapMode, options ...RegisterOption) (*RegisterRequest, error) {
	a := newArena()
	defer a.free()
	with := a.idPointer(given(wrappingKey))
	if a.err != nil {
		return nil, a.err
	}
	return fileRequest(wrapped, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_wrapped_key(nil, list, object, C.uint32_t(algorithm), C.int32_t(length), data, size, with, C.uint32_t(usage), C.uint32_t(how), failure)
	})
}

// RegisterWrappedKey sends NewWrappedKeyRegisterRequest(algorithm, length, wrapped, wrappingKey, usage, how, options...) and waits for
// the answer.
//
// Rust: `client.register_wrapped_key(algorithm, length, wrapped, wrapping_key, usage, how)?.send()`.
func (o operations) RegisterWrappedKey(ctx context.Context, algorithm CryptographicAlgorithm, length int32, wrapped []byte, wrappingKey ID, usage CryptographicUsageMask, how WrapMode, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewWrappedKeyRegisterRequest(algorithm, length, wrapped, wrappingKey, usage, how, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}

// NewWrappedKeyImportRequest is an Import of the key of NewWrappedKeyRegisterRequest, with
// the identifier that it has to have. The server unwraps it before it stores it.
//
// The key does nothing until it is activated: WithActive() does it in this request.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage, how)`.
// From 2.0.0 on.
func NewWrappedKeyImportRequest(id ID, algorithm CryptographicAlgorithm, length int32, wrapped []byte, wrappingKey ID, usage CryptographicUsageMask, how WrapMode, options ...ImportOption) (*ImportRequest, error) {
	made, err := NewWrappedKeyRegisterRequest(algorithm, length, wrapped, wrappingKey, usage, how)
	if err != nil {
		return nil, err
	}
	// The server unwraps it before it stores it, so that it can be used there.
	return importRequest(id, made, KeyWrapTypeNotWrapped, options), nil
}

// importRequest is the Import of what made registers.
func importRequest(id ID, made *RegisterRequest, wrapType KeyWrapType, options []ImportOption) *ImportRequest {
	r := &ImportRequest{UniqueIdentifier: given(id), ObjectType: made.ObjectType, KeyWrapType: wrapType,
		Attributes: made.Attributes, Object: made.Object}
	for _, o := range options {
		if o != nil {
			o.applyImport(r)
		}
	}
	return r
}

// ImportWrappedKey sends NewWrappedKeyImportRequest(id, algorithm, length, wrapped, wrappingKey, usage, how, options...) and waits for
// the answer.
//
// Rust: `client.import_wrapped_key(id, algorithm, length, wrapped, wrapping_key, usage, how)?.send()`.
func (o operations) ImportWrappedKey(ctx context.Context, id ID, algorithm CryptographicAlgorithm, length int32, wrapped []byte, wrappingKey ID, usage CryptographicUsageMask, how WrapMode, options ...ImportOption) (*ImportResponse, error) {
	request, err := NewWrappedKeyImportRequest(id, algorithm, length, wrapped, wrappingKey, usage, how, options...)
	if err != nil {
		return nil, err
	}
	return o.Import(ctx, request)
}

// NewCSRCertifyRequest is a Certify of a certificate request (CSR) that a file has in PEM or
// DER. Bytes that are not one are a StatusConfiguration error. The answer has the identifier
// of the certificate, which Get gives and ObjectPEM writes.
//
// Rust: `client.certify_csr(csr)`. From 2.0.0 on.
func NewCSRCertifyRequest(csr []byte, options ...CertifyOption) (*CertifyRequest, error) {
	a := newArena()
	defer a.free()
	data, size := a.cBytes(csr)
	if a.err != nil {
		return nil, a.err
	}
	der := newBuffer()
	err := checked(func(failure **C.kmip_error) C.kmip_status {
		return C.kmip_certify_request_set_csr(nil, &der, data, size, failure)
	})
	if err != nil {
		return nil, err
	}
	r := &CertifyRequest{CertificateRequestType: CertificateRequestTypePKCS10, CertificateRequestValue: takeBuffer(&der)}
	for _, o := range options {
		if o != nil {
			o.applyCertify(r)
		}
	}
	return r, nil
}

// CertifyCSR sends NewCSRCertifyRequest(csr, options...) and waits for
// the answer.
//
// Rust: `client.certify_csr(csr)?.send()`.
func (o operations) CertifyCSR(ctx context.Context, csr []byte, options ...CertifyOption) (*CertifyResponse, error) {
	request, err := NewCSRCertifyRequest(csr, options...)
	if err != nil {
		return nil, err
	}
	return o.Certify(ctx, request)
}
