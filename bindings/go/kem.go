package kmipkit

/*
#include <stdlib.h>
#include "kmipkit.h"
*/
import "C"

import (
	"context"
	"math"
	"unsafe"
)

// SharedKey is an AES key that the other side can make too: what
// [Client.EncapsulateAESKey] and [Client.DecapsulateAESKey] return. From 2.0.0 on.
//
// Rust: `kmipkit::client::SharedKey`.
type SharedKey struct {
	_ struct{}

	// Key is the AES key, Active and in the server. It is not Extractable. Its name is
	// random: give it another with ModifyAttribute.
	Key ID
	// Encapsulated is what the other side needs to make the same key: it is no secret.
	// Empty for who received it.
	Encapsulated []byte
	// KEMKey is the key of the KEM that was used, by its identifier.
	KEMKey ID
	// Left is the shared secret, if it could not be destroyed. Whoever may use it can
	// derive this key again: destroy it. Empty: nothing was left.
	Left []Left
}

// SharedKeyOptions is what a shared key is asked with; nil is the zero one.
type SharedKeyOptions struct {
	_ struct{}

	// Usage is what the key may be used for; 0: Encrypt and Decrypt.
	Usage CryptographicUsageMask
	// Call says what each request is sent with. What is of one request alone is refused.
	Call *CallOptions
}

func (o *SharedKeyOptions) usage() C.uint32_t {
	if o == nil {
		return 0
	}
	return C.uint32_t(o.Usage)
}

func (o *SharedKeyOptions) call() *CallOptions {
	if o == nil {
		return nil
	}
	return o.Call
}

func readShared(c *C.kmip_shared_key) SharedKey {
	return SharedKey{
		Key: getID(c.key), Encapsulated: getBytes(c.encapsulated), KEMKey: getID(c.kem_key), Left: readLeft(c.left),
	}
}

func readLeft(list C.kmip_left_list) []Left {
	var all []Left
	for _, l := range unsafe.Slice(list.items, int(list.count)) {
		left := Left{Name: goText(l.name), ObjectType: ObjectType(l.object_type), Sure: bool(l.sure), Why: goText(l.why)}
		if l.has_object {
			left.Object = ptrTo(getID(l.object))
		}
		all = append(all, left)
	}
	return all
}

func keyBits(bits int) (C.int32_t, error) {
	if bits < 0 || bits > math.MaxInt32 {
		return 0, argumentError("the bits of the key are 128, 192 or 256")
	}
	return C.int32_t(bits), nil
}

// EncapsulateAESKey makes a secret for the holder of the private key of publicKey, an
// ML-KEM key of the server, and derives from it an AES key of bits (128, 192 or 256) that
// stays in the server. The other side makes the same key from Encapsulated with
// [Client.DecapsulateAESKey] and the same information: bytes that say what the key is for,
// not empty, and no secret. KMIP 3.0. A convenience of this library over Encapsulate and
// Derive Key with HKDF, not an operation of KMIP.
//
// **Nothing says who the other side is.** Anyone with the public key can do this, and bytes
// that were changed on the way give another key and no error (FIPS 203): it is seen when the
// first message does not open. The pair needs the usage Key Agreement. **It was only tried on
// test servers.**
//
//	sent, err := client.EncapsulateAESKey(ctx, theirPublicKey, 256, []byte("orders, 2027"), nil)
//	// Send them sent.Encapsulated, and what sent.Key encrypts.
//
// The secret and the key are made Sensitive and not Extractable, and if the server does not
// say so of either it is an error, and both are destroyed. The secret is destroyed at the
// end. A failure after the first request has Interrupted in [ErrorValues], and in Left what
// could not be destroyed. If the key is good and the secret could not be destroyed, it is no
// error: it is in the Left of the [SharedKey]. From 2.0.0 on.
//
// Rust: `client.encapsulate_aes_key(id, bits, information)`.
func (c *Client) EncapsulateAESKey(ctx context.Context, publicKey ID, bits int, information []byte, options *SharedKeyOptions) (*SharedKey, error) {
	return c.sharedKey(ctx, publicKey, bits, information, options,
		func(client *C.kmip_client, id *C.kmip_id, bits C.int32_t, info C.kmip_bytes, _ *arena, call *C.kmip_call, out *C.kmip_shared_key, failure **C.kmip_error) C.kmip_status {
			return C.kmip_encapsulate_aes_key(client, id, bits, info.data, info.len, options.usage(), call, out, failure)
		})
}

// DecapsulateAESKey makes, with an ML-KEM private key of the server, the AES key of who sent
// encapsulated: [Client.EncapsulateAESKey] says how, with Decapsulate. The bits and the
// information have to be the same. KMIP 3.0. From 2.0.0 on.
//
// Rust: `client.decapsulate_aes_key(id, encapsulated, bits, information)`.
func (c *Client) DecapsulateAESKey(ctx context.Context, privateKey ID, encapsulated []byte, bits int, information []byte, options *SharedKeyOptions) (*SharedKey, error) {
	return c.sharedKey(ctx, privateKey, bits, information, options,
		func(client *C.kmip_client, id *C.kmip_id, bits C.int32_t, info C.kmip_bytes, a *arena, call *C.kmip_call, out *C.kmip_shared_key, failure **C.kmip_error) C.kmip_status {
			given := a.bytes(encapsulated)
			return C.kmip_decapsulate_aes_key(client, id, given.data, given.len, bits, info.data, info.len, options.usage(), call, out, failure)
		})
}

func (c *Client) sharedKey(ctx context.Context, id ID, bits int, information []byte, options *SharedKeyOptions,
	send func(*C.kmip_client, *C.kmip_id, C.int32_t, C.kmip_bytes, *arena, *C.kmip_call, *C.kmip_shared_key, **C.kmip_error) C.kmip_status) (*SharedKey, error) {
	long, err := keyBits(bits)
	if err != nil {
		return nil, err
	}
	var shared SharedKey
	err = c.run(ctx, func(client *C.kmip_client) error {
		a := newArena()
		defer a.free()
		named, info, call := a.idPointer(id), a.bytes(information), a.call(options.call())
		if a.err != nil {
			return a.err
		}
		out := C.kmip_shared_key{size: C.size_t(unsafe.Sizeof(C.kmip_shared_key{}))}
		var failure *C.kmip_error
		status := send(client, named, long, info, a, call, &out, &failure)
		if status != C.KMIP_STATUS_OK {
			return newError(status, failure)
		}
		defer C.kmip_response_free(unsafe.Pointer(&out))
		shared = readShared(&out)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &shared, nil
}
