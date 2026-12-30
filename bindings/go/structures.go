package kmipkit

// The structures of KMIP that requests take as an *Item, from named fields:
// a Name for Add Attribute and Modify Attribute, a Revocation Reason for
// Revoke, Cryptographic Parameters and Cryptographic Domain Parameters,
// and the objects Register takes (Symmetric Key, Private Key, Public Key,
// Secret Data, Certificate, each with its Key Block). The library writes
// them (kmip_item_name and the other functions of the C ABI), as the Rust
// API does. The rest of the structures of KMIP are in types_gen.go, which
// also reads these from an item.

/*
#include "kmipkit.h"
*/
import "C"

import "unsafe"

// Name is a Name of type Uninterpreted Text String: the attribute that Add
// Attribute and Modify Attribute take (AddAttributeRequest.NewAttribute)
// and a list of attributes holds (Attributes.AddName, for another type of
// name). It is a structure of Name Value and Name Type in KMIP 2.x and a
// Text String in 3.0: the item is written in the form of 2.x, and sent as
// the connection's version writes it. nil if value holds a zero byte or is
// not UTF-8.
func Name(value string) *Item {
	a := newArena()
	defer a.free()
	text := a.cText(value)
	if a.err != nil {
		return nil
	}
	return ownedByC(C.kmip_item_name(text))
}

// RevocationReason is a Revocation Reason, what Revoke takes
// (RevokeRequest.RevocationReason): its code and, if not empty, a message.
type RevocationReason struct {
	// Code is the Revocation Reason Code. Required.
	Code RevocationReasonCode
	// Message is the Revocation Message; left out if empty.
	Message string
}

// Item is the Revocation Reason as the request takes it; nil if Code is 0
// or Message holds a zero byte or is not UTF-8.
func (r RevocationReason) Item() *Item {
	a := newArena()
	defer a.free()
	message := a.cTextOrNil(r.Message)
	if a.err != nil {
		return nil
	}
	return ownedByC(C.kmip_item_revocation_reason(C.uint32_t(r.Code), message))
}

// CryptographicDomainParameters are the Cryptographic Domain Parameters of
// Create Key Pair, for an elliptic curve or a DSA or DH key
// (CreateKeyPairRequest's attributes).
type CryptographicDomainParameters struct {
	// RecommendedCurve is the curve; left out if 0.
	RecommendedCurve RecommendedCurve
	// QLength is the bit length of Q; nil if absent.
	QLength *int32
}

// orZero is a number for a function of C to which 0 is absent.
func orZero(value *int32) int32 {
	if value == nil {
		return 0
	}
	return *value
}

// Item is the Cryptographic Domain Parameters as an attribute
// (Attributes.Add).
func (p CryptographicDomainParameters) Item() *Item {
	if p.QLength != nil && *p.QLength == 0 {
		a := newArena()
		defer a.free()
		item, _ := typeToC(a, C.KMIP_TYPE_CRYPTOGRAPHIC_DOMAIN_PARAMETERS, unsafe.Pointer(p.toC(a)))
		return ownedByC(item)
	}
	return ownedByC(C.kmip_item_cryptographic_domain_parameters(
		C.uint32_t(p.RecommendedCurve), C.int32_t(orZero(p.QLength))))
}

// CryptographicParameters are the Cryptographic Parameters: how a key is
// used by Encrypt, Decrypt, Sign, MAC and the other operations that take
// them (EncryptRequest.CryptographicParameters...), and an attribute
// (Attributes.Add). Every field is optional: an enumeration is left out
// with 0, a number or a Boolean with nil, bytes with nil. A field of KMIP
// 3.0 makes a request of an older version fail when it is sent.
type CryptographicParameters struct {
	BlockCipherMode           BlockCipherMode
	PaddingMethod             PaddingMethod
	HashingAlgorithm          HashingAlgorithm
	KeyRoleType               KeyRoleType
	DigitalSignatureAlgorithm DigitalSignatureAlgorithm
	CryptographicAlgorithm    CryptographicAlgorithm
	// RandomIV is whether the server generates the IV.
	RandomIV *bool
	// IVLength is the length of the IV, in bits.
	IVLength *int32
	// TagLength is the length of the tag of authenticated encryption, in
	// bytes.
	TagLength *int32
	// FixedFieldLength, InvocationFieldLength and CounterLength are in
	// bits.
	FixedFieldLength      *int32
	InvocationFieldLength *int32
	CounterLength         *int32
	InitialCounterValue   *int32
	// SaltLength is the length of the salt of PSS, in bytes.
	SaltLength *int32
	// MaskGenerator is MGF1 if left out.
	MaskGenerator MaskGenerator
	// MaskGeneratorHashingAlgorithm is SHA-1 if left out.
	MaskGeneratorHashingAlgorithm HashingAlgorithm
	// PSource is the encoding input P of OAEP.
	PSource []byte
	// TrailerField is the Trailer Field of PSS.
	TrailerField *int32
	// KEMAlgorithm, from KMIP 3.0.
	KEMAlgorithm KEMAlgorithm
	// Deterministic, from KMIP 3.0.
	Deterministic *bool
	// ContextString, from KMIP 3.0.
	ContextString []byte
	// InputKeyMaterial, from KMIP 3.0.
	InputKeyMaterial Secret
	// Internal, from KMIP 3.0.
	Internal *bool
	// ExternalMu, for ML-DSA, from KMIP 3.0.
	ExternalMu *bool
	// Random, from KMIP 3.0.
	Random Secret
}

// Item is the Cryptographic Parameters as a request or a list of attributes
// takes them.
func (p CryptographicParameters) Item() *Item {
	a := newArena()
	defer a.free()
	c := (*C.kmip_cryptographic_parameters)(a.alloc(C.sizeof_kmip_cryptographic_parameters))
	c.size = C.sizeof_kmip_cryptographic_parameters
	c.block_cipher_mode = C.uint32_t(p.BlockCipherMode)
	c.padding_method = C.uint32_t(p.PaddingMethod)
	c.hashing_algorithm = C.uint32_t(p.HashingAlgorithm)
	c.key_role_type = C.uint32_t(p.KeyRoleType)
	c.digital_signature_algorithm = C.uint32_t(p.DigitalSignatureAlgorithm)
	c.cryptographic_algorithm = C.uint32_t(p.CryptographicAlgorithm)
	c.random_iv = a.optionalBool(p.RandomIV)
	c.iv_length = a.optionalInt32(p.IVLength)
	c.tag_length = a.optionalInt32(p.TagLength)
	c.fixed_field_length = a.optionalInt32(p.FixedFieldLength)
	c.invocation_field_length = a.optionalInt32(p.InvocationFieldLength)
	c.counter_length = a.optionalInt32(p.CounterLength)
	c.initial_counter_value = a.optionalInt32(p.InitialCounterValue)
	c.salt_length = a.optionalInt32(p.SaltLength)
	c.mask_generator = C.uint32_t(p.MaskGenerator)
	c.mask_generator_hashing_algorithm = C.uint32_t(p.MaskGeneratorHashingAlgorithm)
	c.p_source = a.bytes(p.PSource)
	c.trailer_field = a.optionalInt32(p.TrailerField)
	c.kem_algorithm = C.uint32_t(p.KEMAlgorithm)
	c.deterministic = a.optionalBool(p.Deterministic)
	c.context_string = a.bytes(p.ContextString)
	c.input_key_material = a.bytes(p.InputKeyMaterial)
	c.internal = a.optionalBool(p.Internal)
	c.external_mu = a.optionalBool(p.ExternalMu)
	c.random = a.bytes(p.Random)
	return ownedByC(C.kmip_item_cryptographic_parameters(c))
}

// KeyBlock is a Key Block: the key material in a format, with its algorithm
// and its length. It is what SymmetricKey, PrivateKey, PublicKey and
// SecretData hold. The key is one of three: KeyMaterial, the bytes of most
// formats; KeyMaterialStructure, for the transparent ones; or
// WrappedKeyValue, with the KeyWrappingData that says how it was wrapped.
type KeyBlock struct {
	// KeyFormatType is the format of KeyMaterial: KeyFormatTypeRaw for a
	// symmetric key, KeyFormatTypePKCS8 for a private key,
	// KeyFormatTypeX509 for a public key, KeyFormatTypeOpaque for secret
	// data... Required.
	KeyFormatType KeyFormatType
	// KeyMaterial is the key, in that format.
	KeyMaterial Secret
	// CryptographicAlgorithm is left out if 0.
	CryptographicAlgorithm CryptographicAlgorithm
	// CryptographicLength is the length of the key in bits; nil if absent.
	CryptographicLength *int32
	// KeyCompressionType is left out if 0.
	KeyCompressionType KeyCompressionType
	// KeyMaterialStructure is the key of a transparent format: the item of a
	// TransparentRSAPrivateKey, a TransparentSymmetricKey or another, or of
	// a SeedPrivateKey.
	KeyMaterialStructure *Item
	// Attributes travel with a key in the clear; usually none.
	Attributes *Attributes
	// WrappedKeyValue is the Key Value, wrapped.
	WrappedKeyValue Secret
	// KeyWrappingData says how the key is wrapped: with WrappedKeyValue.
	KeyWrappingData *KeyWrappingData
}

// Item is the Key Block; nil if it cannot be written, as without a
// KeyFormatType or a key. ToItem says why, and writes one without a key.
func (b KeyBlock) Item() *Item {
	return ownedByC(b.cItem())
}

// cItem is the Key Block in C memory, for the caller to free or give away.
func (b KeyBlock) cItem() *C.kmip_item {
	a := newArena()
	defer a.free()
	if b.KeyMaterial == nil && b.KeyMaterialStructure == nil && b.WrappedKeyValue == nil {
		return nil
	}
	item, _ := typeToC(a, C.KMIP_TYPE_KEY_BLOCK, unsafe.Pointer(b.toC(a)))
	return item
}

// SymmetricKey is a Symmetric Key: what Register takes for a key the
// program has (RegisterRequest.Object, with ObjectTypeSymmetricKey).
type SymmetricKey struct {
	KeyBlock KeyBlock
}

// Item is the Symmetric Key; nil if its Key Block cannot be written.
func (k SymmetricKey) Item() *Item {
	return keyObject(k.KeyBlock, func(block *C.kmip_item) *C.kmip_item {
		return C.kmip_item_symmetric_key(block)
	})
}

// PrivateKey is a Private Key, for Register (ObjectTypePrivateKey).
type PrivateKey struct {
	KeyBlock KeyBlock
}

// Item is the Private Key; nil if its Key Block cannot be written.
func (k PrivateKey) Item() *Item {
	return keyObject(k.KeyBlock, func(block *C.kmip_item) *C.kmip_item {
		return C.kmip_item_private_key(block)
	})
}

// PublicKey is a Public Key, for Register (ObjectTypePublicKey).
type PublicKey struct {
	KeyBlock KeyBlock
}

// Item is the Public Key; nil if its Key Block cannot be written.
func (k PublicKey) Item() *Item {
	return keyObject(k.KeyBlock, func(block *C.kmip_item) *C.kmip_item {
		return C.kmip_item_public_key(block)
	})
}

// SecretData is a Secret Data, for Register (ObjectTypeSecretData): a
// password or a seed, its key block usually in KeyFormatTypeOpaque.
type SecretData struct {
	// SecretDataType is the kind of secret. Required.
	SecretDataType SecretDataType
	KeyBlock       KeyBlock
}

// Item is the Secret Data; nil if SecretDataType is 0 or its Key Block
// cannot be written.
func (s SecretData) Item() *Item {
	return keyObject(s.KeyBlock, func(block *C.kmip_item) *C.kmip_item {
		return C.kmip_item_secret_data(C.uint32_t(s.SecretDataType), block)
	})
}

// Certificate is a Certificate, for Register (ObjectTypeCertificate).
type Certificate struct {
	// CertificateType is the kind of certificate: CertificateTypeX509.
	// Required.
	CertificateType CertificateType
	// CertificateValue is the certificate: DER for X.509. Required.
	CertificateValue []byte
}

// Item is the Certificate; nil if CertificateType is 0 or
// CertificateValue is nil.
func (c Certificate) Item() *Item {
	if c.CertificateValue == nil {
		return nil
	}
	a := newArena()
	defer a.free()
	value := a.bytes(c.CertificateValue)
	return ownedByC(C.kmip_item_certificate(C.uint32_t(c.CertificateType), value.data, value.len))
}

// AsProtocolVersion is the version a Protocol Version item says (one of
// the ProtocolVersions of a DiscoverVersionsResponse): Version21 for 2.1,
// and a version the library does not speak (1.4) the same way. Its String
// is "2.1". False if the item is not a Protocol Version.
func (i *Item) AsProtocolVersion() (Version, bool) {
	if i == nil {
		return 0, false
	}
	a := newArena()
	defer a.free()
	item := a.item(i)
	if a.err != nil {
		return 0, false
	}
	var version C.uint32_t
	if !C.kmip_item_get_protocol_version(item, &version) {
		return 0, false
	}
	return Version(version), true
}

// Versions are the versions of the response, in the server's order of
// preference: ProtocolVersions read with AsProtocolVersion. An item that
// is not a Protocol Version is left out.
func (r *DiscoverVersionsResponse) Versions() []Version {
	versions := make([]Version, 0, len(r.ProtocolVersions))
	for _, item := range r.ProtocolVersions {
		if version, ok := item.AsProtocolVersion(); ok {
			versions = append(versions, version)
		}
	}
	return versions
}

// keyObject is an object made around a Key Block, which C takes.
func keyObject(block KeyBlock, around func(*C.kmip_item) *C.kmip_item) *Item {
	key := block.cItem()
	if key == nil {
		return nil
	}
	// The object takes the key block whatever happens.
	return ownedByC(around(key))
}

// ownedByC is the Go copy of an item the library made, which is then freed
// (its memory erased); nil for null.
func ownedByC(item *C.kmip_item) *Item {
	if item == nil {
		return nil
	}
	defer C.kmip_item_free(item)
	return getItem(item)
}

// LinkTag is the tag of the attribute a link of linkType is in version:
// TagLink in 2.0 and 2.1, and in 3.0, which has an attribute for each kind
// of link, that of its kind (TagReplacementObjectLink...). What
// Attributes.Get looks for, and the AttributeReference to ask for the links
// with Get Attributes (in 2.x every Link: keep those of the type with
// Item.Link). 0 for a type 3.0 does not have.
//
// Rust: `Link::tag`.
func LinkTag(linkType LinkType, version Version) Tag {
	return Tag(C.kmip_link_tag(C.uint32_t(linkType), C.uint32_t(version)))
}

// LinkAttribute is a link to the object linkedObject as an attribute of
// version, for Attributes.Add: a Link of type linkType in 2.0 and 2.1, and
// in 3.0 the attribute of that kind of link. It fails for a type 3.0 does
// not have.
//
// Rust: `Link::new(link_type, id).to_attribute(version)`.
func LinkAttribute(linkType LinkType, linkedObject string, version Version) (*Item, error) {
	return LinkAttributeTo(linkType, TextID(linkedObject), version)
}

// LinkAttributeTo is LinkAttribute with an identifier of any kind: in KMIP 3.0, a
// ReferenceID or, with NameID, the Name of the object. It fails for a kind that
// version does not have. From 1.6.0 on.
func LinkAttributeTo(linkType LinkType, linkedObject ID, version Version) (*Item, error) {
	a := newArena()
	defer a.free()
	cLinked := a.idPointer(linkedObject)
	if a.err != nil {
		return nil, a.err
	}
	item := ownedByC(C.kmip_item_link_to(C.uint32_t(linkType), cLinked, C.uint32_t(version)))
	if item == nil {
		return nil, argumentError("no attribute is a link of type %v in KMIP %v", linkType, version)
	}
	return item, nil
}

// Link reads an attribute that is a link, whichever version it came in: a
// Link of 2.0 and 2.1, or a link attribute of 3.0 (Replacement Object
// Link...). ok is false for any other attribute and for the links only 3.0
// has (Group Link, Credential Link...).
//
// Rust: `Attribute::as_link`.
func (i *Item) Link() (linkType LinkType, linkedObject string, ok bool) {
	if i == nil {
		return 0, "", false
	}
	a := newArena()
	defer a.free()
	item := a.item(i)
	if a.err != nil {
		return 0, "", false
	}
	linkType = LinkType(C.kmip_item_link_type(item))
	if linkType == 0 {
		return 0, "", false
	}
	text := C.kmip_item_copy_linked_object(item)
	if text == nil {
		return 0, "", false
	}
	return linkType, takeText(text), true
}

// LinkedID is the identifier of the object that this attribute, a link, points to,
// with its kind, which tells the Name of the object (KMIP 3.0) from its identifier.
// ok is false for what is not a link to Link. From 1.6.0 on.
func (i *Item) LinkedID() (linkedObject ID, ok bool) {
	if i == nil {
		return ID{}, false
	}
	a := newArena()
	defer a.free()
	item := a.item(i)
	var id C.kmip_id
	if a.err != nil || !bool(C.kmip_item_copy_linked_id(item, &id)) {
		return ID{}, false
	}
	defer C.kmip_string_free(id.text)
	return getID(id), true
}

// ObjectType is the Object Type of this item as a managed object (a Symmetric Key, a
// Certificate...), read from its tag; 0 if it is not one. From 1.6.0 on.
//
// Rust: `ManagedObject::object_type_of`.
func (i *Item) ObjectType() ObjectType { return objectTypeOf(i) }
