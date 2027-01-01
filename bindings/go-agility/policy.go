package agility

// #include <stdlib.h>
// #include "kmipkit_agility.h"
// #include "shim.h"
import "C"

import (
	"fmt"
	"math"
	"slices"
	"time"
	"unsafe"
)

// Policy is a policy, read and checked (docs/agility/policy-format.md): what
// may be sent, and how each key of a recipe is made. It does not change once
// read.
type Policy struct {
	owned[*C.kmip_agility_policy]
	name, version string
	serial        uint64
	deprecated    bool
	recipes       []string
}

func newPolicy(pointer *C.kmip_agility_policy) *Policy {
	p := &Policy{
		name:       C.GoString(C.kmip_agility_policy_name(pointer)),
		version:    C.GoString(C.kmip_agility_policy_version(pointer)),
		serial:     uint64(C.kmip_agility_policy_serial(pointer)),
		deprecated: bool(C.kmip_agility_policy_deprecated(pointer)),
		recipes:    []string{},
	}
	for index := range C.kmip_agility_policy_recipe_count(pointer) {
		p.recipes = append(p.recipes, C.GoString(C.kmip_agility_policy_recipe_name(pointer, index)))
	}
	own(p, &p.owned, pointer, func(q *C.kmip_agility_policy) { C.kmip_agility_policy_free(q) })
	return p
}

// PolicyFromYAML reads and checks the policy in text. An *Error of
// StatusInvalidPolicy says where a mistake is.
func PolicyFromYAML(text string) (*Policy, error) {
	var texts cstrings
	defer texts.free()
	c := texts.text(text)
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_policy
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_from_yaml(c, &out, e)
	}); err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// PolicyFromFile reads and checks the policy in the file path.
func PolicyFromFile(path string) (*Policy, error) {
	var texts cstrings
	defer texts.free()
	c := texts.text(path)
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_policy
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_from_file(c, &out, e)
	}); err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// PolicyFromSignedYAML reads and checks the policy in text, which must be
// signed by one of keys.
func PolicyFromSignedYAML(text string, keys []*TrustedKey) (*Policy, error) {
	held, release, err := trusted(keys)
	if err != nil {
		return nil, err
	}
	defer release()
	array, free := pointers(held)
	defer free()
	var texts cstrings
	defer texts.free()
	c := texts.text(text)
	if texts.err != nil {
		return nil, texts.err
	}
	var out *C.kmip_agility_policy
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_from_signed_yaml(c, array, C.size_t(len(held)), &out, e)
	}); err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// copyOf is a copy of a policy the library lends.
func copyOf(lent *C.kmip_agility_policy) *Policy {
	return newPolicy(C.kmip_agility_policy_clone(lent))
}

// Name is what the policy says its name is.
func (p *Policy) Name() string { return p.name }

// Version is the first 16 hexadecimal digits of the SHA-256 of the text it
// was read from, signature included.
func (p *Policy) Version() string { return p.version }

// Serial is its serial.
func (p *Policy) Serial() uint64 { return p.serial }

// Deprecated is whether it says deprecated: true.
func (p *Policy) Deprecated() bool { return p.deprecated }

// Recipes are the names of its recipes, in order.
func (p *Policy) Recipes() []string { return append([]string(nil), p.recipes...) }

// Recipe is what a recipe of a policy says (Policy.Recipe). From 1.3.0 on.
type Recipe struct {
	_ struct{}

	// Name is its name in the policy.
	Name string
	// Makes is what it makes and the attributes it sets, as the request that
	// makes it: a Create, or a Create Key Pair for a pair. As written: it has
	// no name nor the mark of the policies, which Guard.KeyRequest adds.
	Makes KeyRequest
	// RotateEvery is its rotate_every: how old a key may be before
	// Guard.RotateIfDue rotates it; 0 if it is never due. One of more than 292
	// years, which a Duration cannot be, is an *Error of StatusInvalidPolicy.
	RotateEvery time.Duration
}

// Recipe is what its recipe name says; nil if it does not have it. From 1.3.0
// on.
func (p *Policy) Recipe(name string) (*Recipe, error) {
	pointer, err := p.get()
	if err != nil {
		return nil, err
	}
	defer p.done()
	var texts cstrings
	defer texts.free()
	c := texts.text(name)
	if texts.err != nil {
		return nil, texts.err
	}
	// After what fails for any name: a closed policy has no recipes to say.
	if !slices.Contains(p.recipes, name) {
		return nil, nil
	}
	made := C.kmip_agility_key_request{size: C.size_t(unsafe.Sizeof(C.kmip_agility_key_request{}))}
	var seconds C.uint64_t
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_recipe(pointer, c, &made, &seconds, e)
	}); err != nil {
		return nil, err
	}
	defer C.kmip_agility_key_request_free(&made)
	request, err := keyRequestOf(&made)
	if err != nil {
		return nil, err
	}
	if uint64(seconds) > math.MaxInt64/uint64(time.Second) {
		return nil, &Error{Kind: StatusInvalidPolicy, Message: fmt.Sprintf(
			"kmipkit-agility: the rotate_every of the recipe %q (%d seconds) is longer than a time.Duration can be", name, uint64(seconds))}
	}
	every := time.Duration(seconds) * time.Second
	return &Recipe{Name: name, Makes: request, RotateEvery: every}, nil
}

// Under is this policy limited by floor: the floor's rules come first and are
// always applied, with floor/ before their names, then this policy's own. The
// floor's recipes are not used, and of a deprecated policy only the floor is
// left. An *Error of StatusInvalidPolicy if a recipe of this policy breaks a
// rule of the floor. From 1.3.0 on.
func (p *Policy) Under(floor *Policy) (*Policy, error) {
	if floor == nil {
		return nil, argument("the floor is nil")
	}
	pointer, err := p.get()
	if err != nil {
		return nil, err
	}
	defer p.done()
	limit, err := floor.get()
	if err != nil {
		return nil, err
	}
	defer floor.done()
	var out *C.kmip_agility_policy
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_policy_under(pointer, limit, &out, e)
	}); err != nil {
		return nil, err
	}
	return newPolicy(out), nil
}

// String is its name, version and serial.
func (p *Policy) String() string {
	return fmt.Sprintf("%s %s, serial %d", p.name, p.version, p.serial)
}

// Close frees it. Closing it again does nothing.
func (p *Policy) Close() error {
	p.close()
	return nil
}

// TrustedKey is a public key signed policies are checked with.
type TrustedKey struct {
	owned[*C.kmip_agility_trusted_key]
}

// TrustedKeyFromPEM is the public key in pem, of any algorithm.
func TrustedKeyFromPEM(pem []byte) (*TrustedKey, error) {
	c := C.CBytes(pem)
	defer C.free(c)
	var out *C.kmip_agility_trusted_key
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_trusted_key_from_pem((*C.uint8_t)(c), C.size_t(len(pem)), &out, e)
	}); err != nil {
		return nil, err
	}
	k := &TrustedKey{}
	own(k, &k.owned, out, func(q *C.kmip_agility_trusted_key) { C.kmip_agility_trusted_key_free(q) })
	return k, nil
}

// Close frees it.
func (k *TrustedKey) Close() error {
	k.close()
	return nil
}

// trusted is the pointers of keys, not freed until release.
func trusted(keys []*TrustedKey) ([]*C.kmip_agility_trusted_key, func(), error) {
	held := make([]*C.kmip_agility_trusted_key, 0, len(keys))
	release := func() {
		for _, key := range keys[:len(held)] {
			key.done()
		}
	}
	for _, key := range keys {
		if key == nil {
			release()
			return nil, nil, argument("a key is nil")
		}
		pointer, err := key.get()
		if err != nil {
			release()
			return nil, nil, err
		}
		held = append(held, pointer)
	}
	return held, release, nil
}

// signers is trusted, of the keys of the option name: none if they are nil,
// and an error if they are an empty list, which would ask for no signature.
func signers(keys []*TrustedKey, name string) ([]*C.kmip_agility_trusted_key, func(), error) {
	if keys != nil && len(keys) == 0 {
		return nil, nil, argument("%s is empty: nil asks for no signature", name)
	}
	return trusted(keys)
}

// SigningKey is a private key that signs policies, of any algorithm.
type SigningKey struct {
	owned[*C.kmip_agility_signing_key]
}

// SigningKeyFromPEM is the private key in pem.
func SigningKeyFromPEM(pem []byte) (*SigningKey, error) {
	c := C.CBytes(pem)
	defer func() {
		clear(unsafe.Slice((*byte)(c), len(pem)))
		C.free(c)
	}()
	var out *C.kmip_agility_signing_key
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_signing_key_from_pem((*C.uint8_t)(c), C.size_t(len(pem)), &out, e)
	}); err != nil {
		return nil, err
	}
	k := &SigningKey{}
	own(k, &k.owned, out, func(q *C.kmip_agility_signing_key) { C.kmip_agility_signing_key_free(q) })
	return k, nil
}

// Sign is text with its signature as its last line. A key that signs a digest
// signs the SHA-256.
func (k *SigningKey) Sign(text string) (string, error) {
	return k.sign(text, func(key *C.kmip_agility_signing_key, c *C.char, out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_signing_key_sign(key, c, out, e)
	})
}

// SignWith is Sign with the digest named digest: "sha256", "sha384", "sha512",
// "sha3-256", "sha3-384", "sha3-512" or "sm3"; "" for a key that signs the
// text itself (Ed25519, ML-DSA). An *Error of StatusSignature for any other, or
// if the key does not sign that way. From 1.3.0 on.
func (k *SigningKey) SignWith(text, digest string) (string, error) {
	var texts cstrings
	defer texts.free()
	var named *C.char
	if digest != "" {
		named = texts.text(digest)
	}
	if texts.err != nil {
		return "", texts.err
	}
	return k.sign(text, func(key *C.kmip_agility_signing_key, c *C.char, out **C.char, e **C.kmip_agility_error) C.kmip_status {
		return C.kmip_agility_signing_key_sign_with(key, c, named, out, e)
	})
}

func (k *SigningKey) sign(
	text string,
	sign func(*C.kmip_agility_signing_key, *C.char, **C.char, **C.kmip_agility_error) C.kmip_status,
) (string, error) {
	pointer, err := k.get()
	if err != nil {
		return "", err
	}
	defer k.done()
	var texts cstrings
	defer texts.free()
	c := texts.text(text)
	if texts.err != nil {
		return "", texts.err
	}
	var out *C.char
	if err := call(func(e **C.kmip_agility_error) C.kmip_status {
		return sign(pointer, c, &out, e)
	}); err != nil {
		return "", err
	}
	return taken(out), nil
}

// Close frees it.
func (k *SigningKey) Close() error {
	k.close()
	return nil
}
