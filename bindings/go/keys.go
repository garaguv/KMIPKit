package kmipkit

// The keys and the pairs of one kind, with the least they need to be used for
// what they are for (docs/shortcuts.md).

/*
#include "shim.h"
*/
import "C"

import "context"

// KeyPurpose is what a new key is for, which decides its Cryptographic
// Usage Mask: what that needs, and nothing else.
type KeyPurpose uint32

// The purposes.
const (
	// KeyPurposeEncrypt is to encrypt and decrypt data. Of a pair, the
	// public key encrypts and the private one decrypts.
	KeyPurposeEncrypt KeyPurpose = C.KMIP_KEY_PURPOSE_ENCRYPT
	// KeyPurposeWrap is to wrap and unwrap other keys. Of a pair, the public
	// key wraps and the private one unwraps.
	KeyPurposeWrap KeyPurpose = C.KMIP_KEY_PURPOSE_WRAP
	// KeyPurposeSign is to sign, with the private key, and to verify, with
	// the public one.
	KeyPurposeSign KeyPurpose = C.KMIP_KEY_PURPOSE_SIGN
	// KeyPurposeKeyAgreement is to agree on a secret with the key of
	// another: Key Agreement, and Derive Key, the operation of KMIP that
	// does it.
	KeyPurposeKeyAgreement KeyPurpose = C.KMIP_KEY_PURPOSE_KEY_AGREEMENT
)

// filledLists are the lists of attributes that a function of C fills: one, or
// the three of a pair.
func filledLists(count int, fill func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status) ([]*Attributes, error) {
	lists := make([]*C.kmip_attributes, count)
	for n := range lists {
		lists[n] = C.kmip_attributes_new()
		defer C.kmip_attributes_free(lists[n])
	}
	var failure *C.kmip_error
	if status := fill(lists, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	made := make([]*Attributes, count)
	for n := range lists {
		made[n] = getAttributes(lists[n])
	}
	return made, nil
}

func keyRequest(options []CreateOption, fill func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status) (*CreateRequest, error) {
	made, err := filledLists(1, fill)
	if err != nil {
		return nil, err
	}
	return refinedCreate(&CreateRequest{ObjectType: ObjectTypeSymmetricKey, Attributes: made[0]}, options), nil
}

func pairRequest(options []CreateKeyPairOption, fill func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status) (*CreateKeyPairRequest, error) {
	made, err := filledLists(3, fill)
	if err != nil {
		return nil, err
	}
	r := &CreateKeyPairRequest{CommonAttributes: made[0], PrivateKeyAttributes: made[1], PublicKeyAttributes: made[2]}
	for _, o := range options {
		if o != nil {
			o.applyCreateKeyPair(r)
		}
	}
	return r, nil
}

// WithActive makes the new object Active, ready to use, in this one
// request, without an Activate: its Activation Date is one that has passed.
// The answer does not have the state. If a server does not take the date as
// one that has passed, the object is there and is Pre-Active: its attribute
// State says so, and an Activate activates it.
// A server may refuse the date instead, as PyKMIP 0.11.0 does (Invalid Field):
// nothing is made then, and the program asks again without it and sends an
// Activate. Of a pair, both keys.
//
// Rust: `.active()`.
func WithActive() ActiveOption { return ActiveOption{} }

// ActiveOption is what WithActive returns. It refines Create (and its
// shortcuts), Create Key Pair, Register, and the Derive Key and the Import of a shortcut.
type ActiveOption struct{}

func (ActiveOption) applyCreate(r *CreateRequest) { grown(&r.Attributes).AddActive().settled() }
func (ActiveOption) applyCreateKeyPair(r *CreateKeyPairRequest) {
	grown(&r.CommonAttributes).AddActive().settled()
}
func (ActiveOption) applyRegister(r *RegisterRequest) { grown(&r.Attributes).AddActive().settled() }

// AddActive adds an Activation Date that has passed (one hour ago), which makes
// the new object Active in the one request that makes it: see WithActive.
func (l *Attributes) AddActive() *Attributes {
	list := C.kmip_attributes_new()
	defer C.kmip_attributes_free(list)
	C.kmip_attributes_add_active(list)
	l.entries = append(l.entries, getAttributes(list).entries...)
	return l
}

// NewAESKeyRequest is a Create of an AES key of 128, 192 or 256 bits
// that can only do what the purpose needs: to encrypt and decrypt, or to
// wrap and unwrap other keys. Another purpose or length is refused.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.create_aes_key(length, purpose)`.
func NewAESKeyRequest(length int32, purpose KeyPurpose, options ...CreateOption) (*CreateRequest, error) {
	return keyRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_request_set_aes_key(nil, lists[0], C.int32_t(length), C.uint32_t(purpose), failure)
	})
}

// CreateAESKey sends NewAESKeyRequest(length, purpose, options...)
// and waits for the answer.
//
// Rust: `client.create_aes_key(length, purpose)?.send()`.
func (o operations) CreateAESKey(ctx context.Context, length int32, purpose KeyPurpose, options ...CreateOption) (*CreateResponse, error) {
	request, err := NewAESKeyRequest(length, purpose, options...)
	if err != nil {
		return nil, err
	}
	return o.Create(ctx, request)
}

// NewSymmetricKeyRequest is a Create of a key of any symmetric algorithm, to
// encrypt or to wrap, for what has no function of its own, as Camellia. The
// server says whether there is one. Another purpose is refused.
//
// Rust: `client.create_symmetric_key(algorithm, length, purpose)`.
func NewSymmetricKeyRequest(algorithm CryptographicAlgorithm, length int32, purpose KeyPurpose, options ...CreateOption) (*CreateRequest, error) {
	return keyRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_request_set_symmetric_key(nil, lists[0], C.uint32_t(algorithm), C.int32_t(length), C.uint32_t(purpose), failure)
	})
}

// CreateSymmetricKey sends NewSymmetricKeyRequest(algorithm, length, purpose,
// options...) and waits for the answer.
//
// Rust: `client.create_symmetric_key(algorithm, length, purpose)?.send()`.
func (o operations) CreateSymmetricKey(ctx context.Context, algorithm CryptographicAlgorithm, length int32, purpose KeyPurpose, options ...CreateOption) (*CreateResponse, error) {
	request, err := NewSymmetricKeyRequest(algorithm, length, purpose, options...)
	if err != nil {
		return nil, err
	}
	return o.Create(ctx, request)
}

// NewHMACKeyRequest is a Create of a key of 112 bits or more, in whole
// bytes, to make and verify HMAC codes with a hash. Another length, or a
// hash that KMIP has no HMAC for, is refused.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.create_hmac_key(hashing_algorithm, length)`.
func NewHMACKeyRequest(hashingAlgorithm HashingAlgorithm, length int32, options ...CreateOption) (*CreateRequest, error) {
	return keyRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_request_set_hmac_key(nil, lists[0], C.uint32_t(hashingAlgorithm), C.int32_t(length), failure)
	})
}

// CreateHMACKey sends NewHMACKeyRequest(hashingAlgorithm, length, options...)
// and waits for the answer.
//
// Rust: `client.create_hmac_key(hashing_algorithm, length)?.send()`.
func (o operations) CreateHMACKey(ctx context.Context, hashingAlgorithm HashingAlgorithm, length int32, options ...CreateOption) (*CreateResponse, error) {
	request, err := NewHMACKeyRequest(hashingAlgorithm, length, options...)
	if err != nil {
		return nil, err
	}
	return o.Create(ctx, request)
}

// NewRSAKeyPairRequest is a Create Key Pair of an RSA pair of 2048 to 16384
// bits, in whole bytes, each of whose keys can only do its part of the
// purpose: to sign, to encrypt or to wrap. Another purpose or length is
// refused.
//
// The server decides whether the private key may be taken out of it:
// WithPrivateKeyAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.create_rsa_key_pair(length, purpose)`.
func NewRSAKeyPairRequest(length int32, purpose KeyPurpose, options ...CreateKeyPairOption) (*CreateKeyPairRequest, error) {
	return pairRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_key_pair_request_set_rsa(nil, lists[0], lists[1], lists[2], C.int32_t(length), C.uint32_t(purpose), failure)
	})
}

// CreateRSAKeyPair sends NewRSAKeyPairRequest(length, purpose, options...)
// and waits for the answer.
//
// Rust: `client.create_rsa_key_pair(length, purpose)?.send()`.
func (o operations) CreateRSAKeyPair(ctx context.Context, length int32, purpose KeyPurpose, options ...CreateKeyPairOption) (*CreateKeyPairResponse, error) {
	request, err := NewRSAKeyPairRequest(length, purpose, options...)
	if err != nil {
		return nil, err
	}
	return o.CreateKeyPair(ctx, request)
}

// NewECKeyPairRequest is a Create Key Pair of a pair of an elliptic curve
// of 224 bits or more, with its length, to sign or to agree on a secret.
// Another purpose, or a curve whose name does not say its length, is
// refused.
// KMIP 2.x has no pair by the name Curve25519 alone: it is one of ECDH and 256
// bits, with the curve.
//
// The server decides whether the private key may be taken out of it:
// WithPrivateKeyAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.create_ec_key_pair(curve, purpose)`.
func NewECKeyPairRequest(curve RecommendedCurve, purpose KeyPurpose, options ...CreateKeyPairOption) (*CreateKeyPairRequest, error) {
	return pairRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_key_pair_request_set_ec(nil, lists[0], lists[1], lists[2], C.uint32_t(curve), C.uint32_t(purpose), failure)
	})
}

// CreateECKeyPair sends NewECKeyPairRequest(curve, purpose, options...)
// and waits for the answer.
//
// Rust: `client.create_ec_key_pair(curve, purpose)?.send()`.
func (o operations) CreateECKeyPair(ctx context.Context, curve RecommendedCurve, purpose KeyPurpose, options ...CreateKeyPairOption) (*CreateKeyPairResponse, error) {
	request, err := NewECKeyPairRequest(curve, purpose, options...)
	if err != nil {
		return nil, err
	}
	return o.CreateKeyPair(ctx, request)
}

// NewCreateKeyPairRequest is a Create Key Pair of a pair of any algorithm,
// each of whose keys can only do its part of the purpose, for what has no
// function of its own, as DSA. The server says whether there is one.
// CreateKeyPair sends it.
//
// Rust: `client.create_key_pair(algorithm, length, purpose)`.
func NewCreateKeyPairRequest(algorithm CryptographicAlgorithm, length int32, purpose KeyPurpose, options ...CreateKeyPairOption) (*CreateKeyPairRequest, error) {
	return pairRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_key_pair_request_set_algorithm(nil, lists[0], lists[1], lists[2], C.uint32_t(algorithm), C.int32_t(length), C.uint32_t(purpose), failure)
	})
}

// NewKeyPairOfRequest is a Create Key Pair of a pair of an algorithm whose
// name says all: Ed25519, Ed448, ML-DSA and SLH-DSA, to sign; X25519 and
// X448, to agree on a secret; ML-KEM and its hybrids, to encapsulate one.
// Any other is refused.
//
// The server decides whether the private key may be taken out of it:
// WithPrivateKeyAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.create_key_pair_of(algorithm)`.
func NewKeyPairOfRequest(algorithm CryptographicAlgorithm, options ...CreateKeyPairOption) (*CreateKeyPairRequest, error) {
	return pairRequest(options, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_create_key_pair_request_set_algorithm_of(nil, lists[0], lists[1], lists[2], C.uint32_t(algorithm), failure)
	})
}

// CreateKeyPairOf sends NewKeyPairOfRequest(algorithm, options...)
// and waits for the answer.
//
// Rust: `client.create_key_pair_of(algorithm)?.send()`.
func (o operations) CreateKeyPairOf(ctx context.Context, algorithm CryptographicAlgorithm, options ...CreateKeyPairOption) (*CreateKeyPairResponse, error) {
	request, err := NewKeyPairOfRequest(algorithm, options...)
	if err != nil {
		return nil, err
	}
	return o.CreateKeyPair(ctx, request)
}
