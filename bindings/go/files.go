package kmipkit

// The keys and the certificates of a file, in PEM or DER, registered
// (docs/shortcuts.md). ObjectPEM and ObjectDER write what the server gives.

/*
#include "shim.h"
*/
import "C"

import "context"

// fileRequest is the Register of what a file has, which a function of C reads.
func fileRequest(file []byte, options []RegisterOption, read func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status) (*RegisterRequest, error) {
	a := newArena()
	defer a.free()
	data, size := a.cBytes(file)
	if a.err != nil {
		return nil, a.err
	}
	var object *C.kmip_item
	made, err := filledLists(1, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return read(lists[0], &object, data, size, failure)
	})
	if err != nil {
		return nil, err
	}
	defer C.kmip_item_free(object)
	return NewRegisterRequest(getItem(object), append([]RegisterOption{startOption{made[0]}}, options...)...), nil
}

// startOption gives a request the attributes that it starts with.
type startOption struct{ made *Attributes }

func (o startOption) applyRegister(r *RegisterRequest) { r.Attributes = o.made }

// NewSymmetricKeyRegisterRequest is a Register of a symmetric key from its bytes, which
// are its length. An algorithm that is not AES, Triple DES, Camellia, ARIA,
// SM4, ChaCha20, ChaCha20-Poly1305 or an HMAC, or that has no key of that
// length, is a StatusConfiguration error.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.register_symmetric_key(algorithm, key, usage)`.
func NewSymmetricKeyRegisterRequest(algorithm CryptographicAlgorithm, key []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterRequest, error) {
	return fileRequest(key, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_symmetric_key(nil, list, object, C.uint32_t(algorithm), data, size, C.uint32_t(usage), failure)
	})
}

// RegisterSymmetricKey sends NewSymmetricKeyRegisterRequest(algorithm, key, usage, options...) and waits for
// the answer.
//
// Rust: `client.register_symmetric_key(algorithm, key, usage)?.send()`.
func (o operations) RegisterSymmetricKey(ctx context.Context, algorithm CryptographicAlgorithm, key []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewSymmetricKeyRegisterRequest(algorithm, key, usage, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}

// NewPrivateKeyRegisterRequest is a Register of a private key as a file has it, in PEM
// or DER. One that is encrypted needs its passphrase, which is "" for none:
// without it that is a StatusConfiguration error, and nobody is asked for it.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.register_private_key(key, usage, passphrase)`.
func NewPrivateKeyRegisterRequest(key []byte, usage CryptographicUsageMask, passphrase string, options ...RegisterOption) (*RegisterRequest, error) {
	a := newArena()
	defer a.free()
	secret := a.cTextOrNil(passphrase)
	if a.err != nil {
		return nil, a.err
	}
	return fileRequest(key, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_private_key(nil, list, object, data, size, C.uint32_t(usage), secret, failure)
	})
}

// RegisterPrivateKey sends NewPrivateKeyRegisterRequest(key, usage, passphrase, options...) and waits for
// the answer.
//
// Rust: `client.register_private_key(key, usage, passphrase)?.send()`.
func (o operations) RegisterPrivateKey(ctx context.Context, key []byte, usage CryptographicUsageMask, passphrase string, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewPrivateKeyRegisterRequest(key, usage, passphrase, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}

// NewPublicKeyRegisterRequest is a Register of a public key as a file has it, in PEM or
// DER.
//
// Rust: `client.register_public_key(key, usage)`.
func NewPublicKeyRegisterRequest(key []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterRequest, error) {
	return fileRequest(key, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_public_key(nil, list, object, data, size, C.uint32_t(usage), failure)
	})
}

// RegisterPublicKey sends NewPublicKeyRegisterRequest(key, usage, options...) and waits for
// the answer.
//
// Rust: `client.register_public_key(key, usage)?.send()`.
func (o operations) RegisterPublicKey(ctx context.Context, key []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewPublicKeyRegisterRequest(key, usage, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}

// NewCertificateRegisterRequest is a Register of an X.509 certificate as a file has it,
// in PEM or DER, whose key is for usage, with the attributes that KMIP requires
// of one. Of a chain, each is registered on its own.
//
// Rust: `client.register_certificate(certificate, usage)`.
func NewCertificateRegisterRequest(certificate []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterRequest, error) {
	return fileRequest(certificate, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_certificate(nil, list, object, data, size, C.uint32_t(usage), failure)
	})
}

// RegisterCertificate sends NewCertificateRegisterRequest(certificate, usage, options...) and waits for
// the answer.
//
// Rust: `client.register_certificate(certificate, usage)?.send()`.
func (o operations) RegisterCertificate(ctx context.Context, certificate []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewCertificateRegisterRequest(certificate, usage, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}
