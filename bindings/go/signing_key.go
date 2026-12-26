package kmipkit

// A private key that stays in the KMS, as the packages of Go want one.
// docs/platform-keys.md has what works with it and what does not.

/*
#include <stdlib.h>
#include "shim.h"
*/
import "C"

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"runtime"
	"unsafe"
)

// SigningKey is a private key that stays in the KMS, as the packages of Go want
// one: a crypto.Signer and a crypto.MessageSigner, which crypto/tls takes in
// tls.Certificate.PrivateKey and crypto/x509 to sign certificates, requests and
// revocation lists. Decrypter gives what an RSA key decrypts with.
//
// It signs with RSA (PKCS#1 v1.5, and PSS with a salt as long as the hash) and
// with ECDSA (P-256, P-384 and P-521), both with SHA-256, SHA-384 or SHA-512, and
// with Ed25519. Each signature is a Sign of the KMS, and is checked here with the
// public key before it is given.
//
// It takes a client of its pool for each call, so many goroutines use one at
// once, and there is nothing to close but the pool. From 1.3.0 on; with a
// kmipkit_c older than that, ReadSigningKey fails.
type SigningKey struct {
	pool       *Pool
	privateKey string
	public     crypto.PublicKey
	handle     *C.kmip_signing_key
	// self is what ReadSigningKey made, which frees handle: a copy, and a view
	// (WithContext), keep it.
	self *SigningKey
}

// WithContext is the key for the calls that belong to ctx, as
// Client.WithContext: crypto.Signer and crypto.Decrypter take no context. Only
// the reading of the key belongs to the context of the pool it was read with.
// From 1.4.0 on.
func (k *SigningKey) WithContext(ctx context.Context) *SigningKey {
	if k == nil || k.pool == nil {
		return k
	}
	view := *k
	view.self = original(k.self, k)
	view.pool = k.pool.WithContext(ctx)
	return &view
}

// ReadSigningKey is the pair of privateKey and publicKey (their Unique
// Identifiers), whose signatures are asked through pool. The public key is read
// with one Get; nothing is asked of the private one, which the first signature
// shows to be of the pair.
//
// What is not a public key, and what is not RSA of 2048 bits or more, P-256,
// P-384, P-521 or Ed25519 fail with StatusConfiguration.
func ReadSigningKey(pool *Pool, privateKey, publicKey string) (*SigningKey, error) {
	if C.kmipkit_go_signing_key_present() == 0 {
		return nil, &Error{
			Kind:           StatusConfiguration,
			Message:        libraryPrefix + "the C library has no signing keys: it is older than kmipkit_c 1.3.0",
			NothingWasSent: true,
		}
	}
	if pool == nil {
		return nil, argumentError("no pool")
	}
	client, err := pool.Acquire(nil)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	var read *C.kmip_signing_key
	err = client.with(func(c *C.kmip_client) error {
		a := newArena()
		defer a.free()
		private, public := a.cText(privateKey), a.cText(publicKey)
		if a.err != nil {
			return a.err
		}
		var failure *C.kmip_error
		if status := C.kmipkit_go_signing_key_read(c, private, public, &read, &failure); status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	k := &SigningKey{pool: original(pool.self, pool), privateKey: privateKey, handle: read}
	k.self = k
	runtime.AddCleanup(k, func(handle *C.kmip_signing_key) { C.kmipkit_go_signing_key_free(handle) }, read)
	var length C.size_t
	der := C.kmipkit_go_signing_key_public_key(read, &length)
	if k.public, err = x509.ParsePKIXPublicKey(C.GoBytes(unsafe.Pointer(der), C.int(length))); err != nil {
		return nil, signingRefused("crypto/x509 does not read the public key: " + err.Error())
	}
	return k, nil
}

// PrivateKeyID is the Unique Identifier of the private key, as ReadSigningKey
// was given it.
func (k *SigningKey) PrivateKeyID() string { return k.privateKey }

// Public is the public key: an *rsa.PublicKey, an *ecdsa.PublicKey or an
// ed25519.PublicKey.
func (k *SigningKey) Public() crypto.PublicKey { return k.public }

// Sign is the signature of a message whose digest with opts.HashFunc() is
// digest: of ECDSA, in ASN.1. The KMS is sent the digest. For Ed25519,
// opts.HashFunc() is 0 and digest is the message, as crypto/ed25519 has it.
//
// SignMessage is better, and what crypto/x509 calls from Go 1.25 on and
// crypto/tls from Go 1.26 on: some servers hash the digest again, and that
// fails here with StatusInvalidResponse. random is not used: the KMS has its
// own.
//
// Another hash, and an *rsa.PSSOptions whose SaltLength is not
// rsa.PSSSaltLengthEqualsHash, or that number, fail with StatusConfiguration, and
// nothing is sent.
func (k *SigningKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(digest, opts, true)
}

// SignMessage is the signature of message, which the KMS hashes with
// opts.HashFunc(). One of more than 1 MiB is hashed here. The rest is as in Sign.
func (k *SigningKey) SignMessage(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return k.sign(message, opts, false)
}

func (k *SigningKey) sign(data []byte, opts crypto.SignerOpts, digested bool) ([]byte, error) {
	// Only ReadSigningKey makes one.
	if k == nil || k.handle == nil {
		return nil, argumentError("no key: ReadSigningKey gives it")
	}
	pss, isPSS := opts.(*rsa.PSSOptions)
	ed, isEd := opts.(*ed25519.Options)
	if opts == nil || isPSS && pss == nil || isEd && ed == nil {
		return nil, signingRefused("no crypto.SignerOpts: it says the hash")
	}
	hash, known := kmipHash(opts.HashFunc())
	if !known && opts.HashFunc() != 0 || hash == HashingAlgorithmSHA1 {
		return nil, signingRefused(fmt.Sprintf("a signature with %v: only SHA-256, SHA-384 and SHA-512", opts.HashFunc()))
	}
	var padding PaddingMethod
	if _, isRSA := k.public.(*rsa.PublicKey); isRSA {
		padding = PaddingMethodPKCS1V1_5
	}
	if isPSS {
		padding = PaddingMethodPSS
		if !known {
			return nil, signingRefused("a signature with PSS without a hash: set Hash")
		}
		if pss.SaltLength != rsa.PSSSaltLengthEqualsHash && pss.SaltLength != pss.Hash.Size() {
			return nil, signingRefused("a salt of PSS that is not as long as the hash: set SaltLength to rsa.PSSSaltLengthEqualsHash")
		}
	}
	if isEd && (ed.Hash != 0 || ed.Context != "") {
		return nil, signingRefused("Ed25519ph and Ed25519ctx: only Ed25519 itself")
	}
	var signature []byte
	err := k.with(func(client *Client) error {
		return client.with(func(c *C.kmip_client) error {
			a := newArena()
			defer a.free()
			input, length := a.cBytes(data)
			if a.err != nil {
				return a.err
			}
			out := newBuffer()
			var failure *C.kmip_error
			if status := C.kmipkit_go_signing_key_sign(k.handle, c, C.uint32_t(hash), C.uint32_t(padding),
				C.bool(digested && known), input, length, &out, &failure); status != C.KMIP_STATUS_OK {
				return newError(status, failure)
			}
			signature = takeBuffer(&out)
			return nil
		})
	})
	runtime.KeepAlive(k)
	return signature, err
}

// Decrypter is the key as a crypto.Decrypter, if it is an RSA key: one Decrypt of
// the KMS for each call, with *rsa.OAEPOptions and SHA-1, SHA-256, SHA-384 or
// SHA-512. The private key must have that in its Cryptographic Usage Mask.
//
// PKCS#1 v1.5 is refused with StatusConfiguration: who can see whether it failed
// can find what others encrypted, and here the KMS says it.
//
// The key itself is not one, because crypto/tls would then try the suites of TLS
// 1.2 that exchange keys with RSA PKCS#1 v1.5, and refuse the keys that are not
// of RSA.
func (k *SigningKey) Decrypter() (crypto.Decrypter, error) {
	if k == nil || k.handle == nil {
		return nil, argumentError("no key: ReadSigningKey gives it")
	}
	if _, isRSA := k.public.(*rsa.PublicKey); !isRSA {
		return nil, signingRefused("only an RSA key decrypts")
	}
	return remoteDecrypter{k}, nil
}

type remoteDecrypter struct{ key *SigningKey }

func (d remoteDecrypter) Public() crypto.PublicKey { return d.key.public }

func (d remoteDecrypter) Decrypt(_ io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	oaep, isOAEP := opts.(*rsa.OAEPOptions)
	if !isOAEP || oaep == nil {
		return nil, signingRefused("only RSA-OAEP decrypts: give *rsa.OAEPOptions")
	}
	if len(oaep.Label) > 0 {
		return nil, signingRefused("RSA-OAEP with a label")
	}
	hash, known := kmipHash(oaep.Hash)
	mask, knownMask := kmipHash(oaep.MGFHash)
	if oaep.MGFHash == 0 {
		mask, knownMask = hash, known
	}
	if !known || !knownMask {
		return nil, signingRefused("RSA-OAEP with another hash than SHA-1, SHA-256, SHA-384 and SHA-512")
	}
	if d.key.privateKey == "" {
		// TextID("") is no identifier, and a server would take the last one of the connection.
		return nil, signingRefused("the private key has an empty identifier")
	}
	parameters := &CryptographicParameters{
		PaddingMethod:                 PaddingMethodOAEP,
		HashingAlgorithm:              hash,
		CryptographicAlgorithm:        CryptographicAlgorithmRSA,
		MaskGenerator:                 MaskGeneratorMGF1,
		MaskGeneratorHashingAlgorithm: mask,
	}
	var plain []byte
	err := d.key.with(func(client *Client) error {
		answer, err := client.Decrypt(nil, &DecryptRequest{
			UniqueIdentifier:        TextID(d.key.privateKey),
			CryptographicParameters: parameters.Item(),
			Data:                    DataBytes(nonNil(ciphertext)), // nil would send no Data.
		})
		if err != nil {
			return err
		}
		plain, err = plaintextOf(answer)
		return err
	})
	return plain, err
}

// plaintextOf is the plaintext of an answer, whose message as it arrived has it
// too and is erased.
func plaintextOf(answer *DecryptResponse) ([]byte, error) {
	defer answer.ResponseInfo.Wipe()
	if answer.Data == nil {
		return nil, &Error{Kind: StatusInvalidResponse, Message: libraryPrefix + "the answer to Decrypt has no Data"}
	}
	return answer.Data, nil
}

// with lends call a client of the pool.
func (k *SigningKey) with(call func(*Client) error) error {
	client, err := k.pool.Acquire(nil)
	if err != nil {
		return err
	}
	defer client.Close()
	return call(client)
}

func kmipHash(hash crypto.Hash) (HashingAlgorithm, bool) {
	switch hash {
	case crypto.SHA1:
		return HashingAlgorithmSHA1, true
	case crypto.SHA256:
		return HashingAlgorithmSHA256, true
	case crypto.SHA384:
		return HashingAlgorithmSHA384, true
	case crypto.SHA512:
		return HashingAlgorithmSHA512, true
	}
	return 0, false
}

func signingRefused(what string) *Error {
	return &Error{
		Kind:           StatusConfiguration,
		Message:        libraryPrefix + what,
		NothingWasSent: true,
	}
}
