package kmipkit

// Signing JSON Web Tokens with a private key of the KMS, and publishing its
// public key as a JWK Set. docs/jwt.md has the change of a key, how long a
// JWKS may be cached and what each token costs.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"runtime"
	"unsafe"
)

// JWSKey is the public key of a pair of the KMS that signs JSON Web Tokens
// (kmip_jws_key in C): it says the algorithm, asks the KMS for the signature
// as JWS writes it, and is what the program publishes in its JWK Set.
//
// It is not a JWT library, and it goes with the one a program has:
// docs/go/jwt.md has the signer for go-jose. It does not change and is used by
// many goroutines at once; it has nothing secret and nothing to close. From
// 1.3.0 on; with a kmipkit_c older than that, ReadJWSKey fails.
type JWSKey struct {
	// self is what ReadJWSKey made, which frees handle: a copy of the struct keeps it.
	self                *JWSKey
	handle              *C.kmip_jws_key
	algorithm, kid, jwk string
}

func jwsMissing() *Error {
	return &Error{
		Kind:           StatusConfiguration,
		Message:        libraryPrefix + "the C library does not sign tokens: it is older than kmipkit_c 1.3.0",
		NothingWasSent: true,
	}
}

// ReadJWSKey reads the public key publicKey (its Unique Identifier) with one
// Get of client.
//
// algorithm is "", or the one wanted of the keys that have several: of RSA,
// RS256 (what "" is), RS384, RS512, PS256, PS384 or PS512; of Ed25519 and
// Ed448, EdDSA (what "" is) or the name of the key. It is a setting of the
// program, never what a token says.
//
// What is not a public key, a key JOSE has no algorithm for, one that is not
// of algorithm, and an RSA key of less than 2048 bits fail with
// StatusConfiguration.
func ReadJWSKey(client *Client, publicKey ID, algorithm string) (*JWSKey, error) {
	if C.kmipkit_go_jws_present() == 0 {
		return nil, jwsMissing()
	}
	if client == nil {
		return nil, argumentError("no client")
	}
	var read *C.kmip_jws_key
	err := client.with(func(c *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named, wanted := a.idPointer(publicKey), a.cTextOrNil(algorithm)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmipkit_go_jws_key_read(c, named, wanted, &read, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	k := &JWSKey{
		handle:    read,
		algorithm: C.GoString(C.kmipkit_go_jws_key_algorithm(read)),
		kid:       C.GoString(C.kmipkit_go_jws_key_kid(read)),
		jwk:       C.GoString(C.kmipkit_go_jws_key_jwk(read)),
	}
	k.self = k
	runtime.AddCleanup(k, func(handle *C.kmip_jws_key) { C.kmipkit_go_jws_key_free(handle) }, read)
	return k, nil
}

// Algorithm is the alg of the header of its tokens: ES256.
func (k *JWSKey) Algorithm() string { return k.algorithm }

// KID is the kid of the header of its tokens and of its JWK: the thumbprint of
// the public key (RFC 7638, SHA-256), which does not say how the KMS names it.
func (k *JWSKey) KID() string { return k.kid }

// JWK is the public key as a JSON Web Key, with kid, alg and "use":"sig".
func (k *JWSKey) JWK() string { return k.jwk }

// Sign is the signature of a token, with one Sign of the private key
// privateKey (its Unique Identifier), as JWS writes it before base64url: of
// ECDSA, R and S, each of the size of the curve. signingInput is the header
// and the claims, each in base64url, with a "." between them.
//
// The signature is checked here with the public key before it is given: one
// that is not right fails with StatusInvalidResponse (the private key is of
// another pair, or the server signs in another way).
func (k *JWSKey) Sign(client *Client, privateKey ID, signingInput []byte) ([]byte, error) {
	// Only ReadJWSKey makes one, and not with a C library that has none to call.
	if k == nil || k.handle == nil {
		return nil, argumentError("no key: ReadJWSKey gives it")
	}
	if client == nil {
		return nil, argumentError("no client")
	}
	var signature []byte
	err := client.with(func(c *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named := a.idPointer(privateKey)
		input, length := a.cBytes(signingInput)
		if a.err != nil {
			return a.err
		}
		out := newBuffer()
		var failure *C.kmip_error
		if status := C.kmipkit_go_jws_key_sign(k.handle, c, named, input, length, &out, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		signature = takeBuffer(&out)
		return nil
	})
	runtime.KeepAlive(k)
	return signature, err
}

// JWKSet is the JWK Set (RFC 7517), {"keys":[...]}, a program answers with at
// the address its verifiers read: the key that signs, the one that will and
// those whose tokens have not expired. The same one twice is there once. It
// has public keys only.
func JWKSet(keys ...*JWSKey) (string, error) {
	if C.kmipkit_go_jws_present() == 0 {
		return "", jwsMissing()
	}
	a := newArena()
	defer a.free()
	var handles **C.kmip_jws_key
	if len(keys) > 0 {
		handles = (**C.kmip_jws_key)(a.alloc(C.size_t(len(keys)) * C.size_t(unsafe.Sizeof(handles))))
		list := unsafe.Slice(handles, len(keys))
		for i, key := range keys {
			if key == nil {
				return "", argumentError("a key of the set is nil")
			}
			list[i] = key.handle
		}
	}
	var text *C.char
	var failure *C.kmip_error
	status := C.kmipkit_go_jws_jwk_set(handles, C.size_t(len(keys)), &text, &failure)
	runtime.KeepAlive(keys)
	if status != C.KMIP_STATUS_OK {
		return "", newError(status, failure)
	}
	defer C.kmip_string_free(text)
	return C.GoString(text), nil
}
