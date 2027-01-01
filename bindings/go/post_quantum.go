package kmipkit

/*
#include "kmipkit.h"
#include "shim.h"
*/
import "C"

import (
	"context"
	"math"
)

// What a program asks of post-quantum keys: one by its seed, and one that says for how
// long it has to protect. From 2.0.0 on.

// WithSeed makes the pair of a Create Key Pair from seed, which always makes the same one:
// of 32 bytes for ML-DSA; of 64 for ML-KEM, d and then z; and of 48, 72 or 96 for SLH-DSA.
// One of another size is refused before it is sent. KMIP 3.0.
//
// Warning: the seed is the private key. Who has it has the key, wherever the server keeps
// it. The program erases it.
//
// Rust: `.seed(seed)`. From 2.0.0 on.
func WithSeed(seed []byte) CreateKeyPairOption {
	return createKeyPairOption(func(r *CreateKeyPairRequest) { r.Seed = seed })
}

// NewPrivateKeySeedRegisterRequest is a Register of a private key of ML-DSA or ML-KEM by its
// seed, of 32 bytes for ML-DSA and of 64 for ML-KEM, d and then z. One of another size, or of
// another algorithm, is a StatusInvalidRequest error. KMIP 3.0.
//
// Warning: the seed is the private key. The program erases it.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.register_private_key_seed(algorithm, seed, usage)`. From 2.0.0 on.
func NewPrivateKeySeedRegisterRequest(algorithm CryptographicAlgorithm, seed []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterRequest, error) {
	return fileRequest(seed, options, func(list *C.kmip_attributes, object **C.kmip_item, data *C.uint8_t, size C.size_t, failure **C.kmip_error) C.kmip_status {
		return C.kmip_register_request_set_private_key_seed(nil, list, object, C.uint32_t(algorithm), data, size, C.uint32_t(usage), failure)
	})
}

// RegisterPrivateKeySeed sends NewPrivateKeySeedRegisterRequest(algorithm, seed, usage,
// options...) and waits for the answer.
//
// Rust: `client.register_private_key_seed(algorithm, seed, usage)?.send()`.
func (o operations) RegisterPrivateKeySeed(ctx context.Context, algorithm CryptographicAlgorithm, seed []byte, usage CryptographicUsageMask, options ...RegisterOption) (*RegisterResponse, error) {
	request, err := NewPrivateKeySeedRegisterRequest(algorithm, seed, usage, options...)
	if err != nil {
		return nil, err
	}
	return o.Register(ctx, request)
}

// NewPrivateKeySeedImportRequest is an Import of the key of NewPrivateKeySeedRegisterRequest,
// with the identifier that it has to have. More servers take the Register.
//
// Warning: the seed is the private key. The program erases it.
//
// The server decides whether the key may be taken out of it:
// WithAttribute(Boolean(TagSensitive, true)) lets it out only wrapped, and
// Boolean(TagExtractable, false) never.
//
// Rust: `client.import_private_key_seed(id, algorithm, seed, usage)`. From 2.0.0 on.
func NewPrivateKeySeedImportRequest(id ID, algorithm CryptographicAlgorithm, seed []byte, usage CryptographicUsageMask, options ...ImportOption) (*ImportRequest, error) {
	made, err := NewPrivateKeySeedRegisterRequest(algorithm, seed, usage)
	if err != nil {
		return nil, err
	}
	return importRequest(id, made, 0, options), nil
}

// ImportPrivateKeySeed sends NewPrivateKeySeedImportRequest(id, algorithm, seed, usage,
// options...) and waits for the answer.
//
// Rust: `client.import_private_key_seed(id, algorithm, seed, usage)?.send()`.
func (o operations) ImportPrivateKeySeed(ctx context.Context, id ID, algorithm CryptographicAlgorithm, seed []byte, usage CryptographicUsageMask, options ...ImportOption) (*ImportResponse, error) {
	request, err := NewPrivateKeySeedImportRequest(id, algorithm, seed, usage, options...)
	if err != nil {
		return nil, err
	}
	return o.Import(ctx, request)
}

// GetPrivateKeySeed takes the seed of a private key of ML-DSA or ML-KEM out of the server. Nil,
// with no error, is that the server gave the key without it. KMIP 3.0.
//
// Warning: the seed is the private key: once it is out, the server protects it no more. The
// program calls Wipe when it is done with it.
//
// Rust: `client.get_private_key_seed(key).send()`. From 2.0.0 on.
func (o operations) GetPrivateKeySeed(ctx context.Context, key ID) (Secret, error) {
	answer, err := o.Get(ctx, NewGetRequest(key, WithKeyFormat(KeyFormatTypeSeedPrivateKey)))
	if err != nil {
		return nil, err
	}
	defer answer.Wipe()
	seed, err := written(answer.Object, func(item *C.kmip_item, out *C.kmip_buffer, failure **C.kmip_error) C.kmip_status {
		return C.kmip_object_private_key_seed(item, out, failure)
	})
	if len(seed) == 0 {
		return nil, err
	}
	return seed, nil
}

// WithProtection says for how many years, 1 to 136, what the new object protects has to be
// safe, and how well, also against a quantum computer: Attributes.AddProtection. Of a pair, of
// both keys.
//
// KMIP does not say what the server does with it: it may refuse the key, which is its error as
// it came, keep what it was told, or drop it. GetProtection says what it kept.
//
// Rust: `.protected_for(years, level)`. From 2.0.0 on.
func WithProtection(years int, level ProtectionLevel) ProtectionOption {
	return ProtectionOption{years, level}
}

// ProtectionOption is what WithProtection returns. It refines Create (and its shortcuts),
// Create Key Pair, Register, and the Derive Key and the Import of a shortcut.
type ProtectionOption struct {
	years int
	level ProtectionLevel
}

func (o ProtectionOption) to(list **Attributes) { grown(list).AddProtection(o.years, o.level) }

func (o ProtectionOption) applyCreate(r *CreateRequest)               { o.to(&r.Attributes) }
func (o ProtectionOption) applyCreateKeyPair(r *CreateKeyPairRequest) { o.to(&r.CommonAttributes) }
func (o ProtectionOption) applyRegister(r *RegisterRequest)           { o.to(&r.Attributes) }
func (o ProtectionOption) applyDeriveKey(r *DeriveKeyRequest)         { o.to(&r.Attributes) }
func (o ProtectionOption) applyImport(r *ImportRequest)               { o.to(&r.Attributes) }

// AddProtection adds what WithProtection says: the attributes Protection Period, Protection
// Level and Quantum Safe, each in the place of the one that is in the list. A year is of
// 365.25 days. Another number of years is a StatusInvalidRequest error when the list is used.
//
// The NIST Security Category of KMIP 3.0 is not among them: it is a fact of the algorithm,
// which the server may set. A program that has to say it adds
// Integer(TagNISTSecurityCategory, 5).
//
// From 2.0.0 on.
func (l *Attributes) AddProtection(years int, level ProtectionLevel) *Attributes {
	// What has no place in 32 bits is more years than there are, and is refused.
	number := C.int32_t(max(math.MinInt32, min(years, math.MaxInt32)))
	made, err := filledLists(1, func(lists []*C.kmip_attributes, failure **C.kmip_error) C.kmip_status {
		return C.kmip_attributes_add_protection(lists[0], number, C.uint32_t(level), failure)
	})
	if err != nil {
		l.entries = append(l.entries, attribute{err: err})
		return l
	}
	for _, entry := range made[0].entries {
		l.entries = append(l.entries, entry)
		l.settled()
	}
	return l
}

// Protection is what a server keeps of how long and how well an object has to protect
// (GetProtection). Nil is that it does not say it, unless it is in Unread. That it says it is
// not that it does something with it. From 2.0.0 on.
type Protection struct {
	_ struct{}

	// Period is the Protection Period, in seconds. A year of WithProtection has 31,557,600.
	Period *uint32
	// Level is the Protection Level.
	Level *ProtectionLevel
	// QuantumSafe is Quantum Safe.
	QuantumSafe *bool
	// Unread are the tags of those of the three that the server gave and could not be read,
	// since they are not of the type that KMIP says. GetAttributes has them as they came.
	Unread []Tag
}

// GetProtection is what the server keeps of WithProtection, which may be nothing: a server may
// make the key and drop what it was told.
//
// Rust: `client.get_protection(id).send()`. From 2.0.0 on.
func (o operations) GetProtection(ctx context.Context, id ID) (*Protection, error) {
	request := NewGetAttributesRequest(id, WithAttributeReference(TagProtectionPeriod),
		WithAttributeReference(TagProtectionLevel), WithAttributeReference(TagQuantumSafe))
	answer := &GetAttributesResponse{}
	// What cannot be read is told, and is no error.
	keep := &CallOptions{UnreadableAttributes: UnreadableAttributesKeep}
	if err := o.send(ctx, request, answer, keep); err != nil {
		return nil, err
	}
	kept := &Protection{}
	for _, item := range answer.UnreadAttributes {
		if item.Tag == TagProtectionPeriod || item.Tag == TagProtectionLevel || item.Tag == TagQuantumSafe {
			kept.Unread = append(kept.Unread, item.Tag)
		}
	}
	if period, ok := answer.Attributes.Get(TagProtectionPeriod).AsInterval(); ok {
		kept.Period = &period
	}
	if number, ok := answer.Attributes.Get(TagProtectionLevel).AsEnumeration(); ok {
		level := ProtectionLevel(number)
		kept.Level = &level
	}
	if safe, ok := answer.Attributes.Get(TagQuantumSafe).AsBoolean(); ok {
		kept.QuantumSafe = &safe
	}
	return kept, nil
}
