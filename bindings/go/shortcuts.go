package kmipkit

// The shortcuts of the Rust client (docs/shortcuts.md, decision 0028): a
// constructor of the request for each of the calls every binding has,
// refined with options, and two methods where the Rust name is free in Go.
// A constructor builds the request the request form builds, field by
// field, with the same defaults as Rust: what it returns is sent, batched,
// validated and previewed as any request is.

/*
#include "kmipkit.h"
*/
import "C"

import "context"

// ---------------------------------------------------------------------------
// The options: one interface per request, so that an option given to a
// request it does not refine does not compile
// ---------------------------------------------------------------------------

// CreateOption refines the request of NewCreateRequest,
// NewSymmetricKeyRequest, NewAESKeyRequest, CreateSymmetricKey and
// CreateAESKey: WithName, WithAttribute, WithUsage, WithActive.
type CreateOption interface{ applyCreate(*CreateRequest) }

// CreateKeyPairOption refines the request of NewCreateKeyPairRequest:
// WithAttribute (both keys), WithKeyPairName, WithKeyPairUsage,
// WithPrivateKeyAttribute, WithPublicKeyAttribute, WithActive.
type CreateKeyPairOption interface{ applyCreateKeyPair(*CreateKeyPairRequest) }

// RegisterOption refines the request of NewRegisterRequest: WithName,
// WithAttribute, WithUsage, WithActive.
type RegisterOption interface{ applyRegister(*RegisterRequest) }

// LocateOption refines the request of NewLocateRequest: WithName,
// WithAttribute, WithMaximumItems, WithOffsetItems.
type LocateOption interface{ applyLocate(*LocateRequest) }

// GetOption refines the request of NewGetRequest: WithKeyFormat,
// WithKeyWrapType, WithKeyCompression, WithWrapping.
type GetOption interface{ applyGet(*GetRequest) }

// GetAttributesOption refines the request of NewGetAttributesRequest:
// WithAttributeReference.
type GetAttributesOption interface{ applyGetAttributes(*GetAttributesRequest) }

// RevokeOption refines the request of NewRevokeRequest: WithCompromisedAt.
type RevokeOption interface{ applyRevoke(*RevokeRequest) }

// ModifyAttributeOption refines the request of NewModifyAttributeRequest:
// WithReplacing.
type ModifyAttributeOption interface {
	applyModifyAttribute(*ModifyAttributeRequest)
}

// ReKeyOption refines the request of NewReKeyRequest: WithName,
// WithAttribute.
type ReKeyOption interface{ applyReKey(*ReKeyRequest) }

// CertifyOption refines the request of NewCertifyRequest: WithName,
// WithAttribute.
type CertifyOption interface{ applyCertify(*CertifyRequest) }

// EncryptOption refines the request of NewEncryptRequest: WithParameters,
// WithIV, WithAdditionalData, WithFirstPart, WithNextPart, WithLastPart.
type EncryptOption interface{ applyEncrypt(*EncryptRequest) }

// DecryptOption refines the request of NewDecryptRequest: WithParameters,
// WithIV, WithAdditionalData, WithTag, WithFirstPart, WithNextPart,
// WithLastPart.
type DecryptOption interface{ applyDecrypt(*DecryptRequest) }

// SignOption refines the request of NewSignRequest: WithParameters,
// WithFirstPart, WithNextPart, WithLastPart.
type SignOption interface{ applySign(*SignRequest) }

// SignatureVerifyOption refines the request of NewSignatureVerifyRequest:
// WithParameters, WithFirstPart, WithNextPart, WithLastPart.
type SignatureVerifyOption interface {
	applySignatureVerify(*SignatureVerifyRequest)
}

// MACOption refines the request of NewMACRequest: WithParameters,
// WithFirstPart, WithNextPart, WithLastPart.
type MACOption interface{ applyMAC(*MACRequest) }

// MACVerifyOption refines the request of NewMACVerifyRequest:
// WithParameters, WithFirstPart, WithNextPart, WithLastPart.
type MACVerifyOption interface{ applyMACVerify(*MACVerifyRequest) }

// ---------------------------------------------------------------------------
// The options that refine several requests
// ---------------------------------------------------------------------------

// AttributeOption is an attribute for the new object, or for the objects
// to find: what WithAttribute returns. It refines Create (and
// its shortcuts), Create Key Pair (for both keys: the common attributes),
// Register, Locate, Re-key and Certify.
type AttributeOption struct{ add func(*Attributes) }

// WithName gives the new object a Name of type Uninterpreted Text String,
// as Attributes.AddName writes it; for Locate, the name to look for. A key
// pair, which is two objects, takes WithKeyPairName.
//
// Rust: `.name(text)`.
func WithName(text string) NameOption {
	return NameOption{AttributeOption{func(list *Attributes) { list.AddName(text, NameTypeUninterpretedTextString) }}}
}

// NameOption is the name of an object: what WithName returns. It refines what
// AttributeOption does, but for Create Key Pair: in KMIP a name is of one
// object only.
type NameOption struct{ name AttributeOption }

func (o NameOption) applyCreate(r *CreateRequest)     { o.name.applyCreate(r) }
func (o NameOption) applyRegister(r *RegisterRequest) { o.name.applyRegister(r) }
func (o NameOption) applyLocate(r *LocateRequest)     { o.name.applyLocate(r) }
func (o NameOption) applyReKey(r *ReKeyRequest)       { o.name.applyReKey(r) }
func (o NameOption) applyCertify(r *CertifyRequest)   { o.name.applyCertify(r) }

// WithAttribute adds one more attribute: any item Attributes.Add takes, or a
// structure by its fields (CryptographicDomainParameters{...}); for
// a key pair, in the common attributes.
//
// Rust: `.attribute(attribute)`.
func WithAttribute(attribute ItemSource) AttributeOption {
	return AttributeOption{func(list *Attributes) { list.Add(itemOf(attribute)) }}
}

func (o AttributeOption) to(list **Attributes) {
	if o.add != nil {
		o.add(grown(list))
	}
}

// said is to for a new object, which has only one of some.
func (o AttributeOption) said(list **Attributes) {
	o.to(list)
	(*list).settled()
}

func (o AttributeOption) applyCreate(r *CreateRequest)               { o.said(&r.Attributes) }
func (o AttributeOption) applyCreateKeyPair(r *CreateKeyPairRequest) { o.said(&r.CommonAttributes) }
func (o AttributeOption) applyRegister(r *RegisterRequest)           { o.said(&r.Attributes) }
func (o AttributeOption) applyLocate(r *LocateRequest)               { o.to(&r.Attributes) }
func (o AttributeOption) applyReKey(r *ReKeyRequest)                 { o.to(&r.Attributes) }
func (o AttributeOption) applyCertify(r *CertifyRequest)             { o.to(&r.Attributes) }

// UsageOption is what the new object may be used for: what WithUsage
// returns. It refines Create (and its shortcuts) and Register.
type UsageOption struct{ mask CryptographicUsageMask }

// WithUsage says what the new object may be used for: the attribute
// Cryptographic Usage Mask, CryptographicUsageMaskEncrypt |
// CryptographicUsageMaskDecrypt for example. For a key pair,
// WithKeyPairUsage.
//
// Rust: `.usage(mask)`.
func WithUsage(mask CryptographicUsageMask) UsageOption { return UsageOption{mask} }

func (o UsageOption) to(list **Attributes) {
	grown(list).Add(Mask(TagCryptographicUsageMask, o.mask)).settled()
}

func (o UsageOption) applyCreate(r *CreateRequest)     { o.to(&r.Attributes) }
func (o UsageOption) applyRegister(r *RegisterRequest) { o.to(&r.Attributes) }

// CryptographicOption refines the six cryptographic requests (Encrypt,
// Decrypt, Sign, Signature Verify, MAC, MAC Verify): what WithParameters,
// WithFirstPart, WithNextPart and WithLastPart return.
type CryptographicOption struct{ set func(cryptographicFields) }

// cryptographicFields are the fields the six cryptographic requests share.
type cryptographicFields struct {
	parameters       **Item
	correlationValue *[]byte
	initIndicator    **bool
	finalIndicator   **bool
}

// WithParameters gives the Cryptographic Parameters (mode, padding, hashing
// algorithm...), as an item: CryptographicParameters{...} is an option too, without
// it. Without them, or with nil, the server uses those of the key.
//
// Rust: `.parameters(parameters)`.
func WithParameters(parameters ItemSource) CryptographicOption {
	return CryptographicOption{func(f cryptographicFields) { *f.parameters = itemOf(parameters) }}
}

// The Cryptographic Parameters are themselves an option of the six requests, as
// WithParameters with their item: NewSignRequest(key, data, parameters). If they
// cannot be written, sending the request fails and says why. From 1.7.0 on.

func (p CryptographicParameters) option() CryptographicOption { return WithParameters(p) }

func (p CryptographicParameters) applyEncrypt(r *EncryptRequest)     { p.option().applyEncrypt(r) }
func (p CryptographicParameters) applyDecrypt(r *DecryptRequest)     { p.option().applyDecrypt(r) }
func (p CryptographicParameters) applySign(r *SignRequest)           { p.option().applySign(r) }
func (p CryptographicParameters) applyMAC(r *MACRequest)             { p.option().applyMAC(r) }
func (p CryptographicParameters) applyMACVerify(r *MACVerifyRequest) { p.option().applyMACVerify(r) }
func (p CryptographicParameters) applySignatureVerify(r *SignatureVerifyRequest) {
	p.option().applySignatureVerify(r)
}

// A Key Wrapping Specification is itself an option of NewGetRequest, as
// WithWrapping with its item. From 1.7.0 on.
func (s KeyWrappingSpecification) applyGet(r *GetRequest) { WithWrapping(itemOf(s)).applyGet(r) }

// WithFirstPart marks the request as the first of several that carry the
// data in parts: Init Indicator true.
//
// Rust: `.first_part()`.
func WithFirstPart() CryptographicOption {
	return CryptographicOption{func(f cryptographicFields) { *f.initIndicator = ptrTo(true) }}
}

// WithNextPart continues the operation whose previous response had this
// Correlation Value.
//
// Rust: `.next_part(correlation_value)`.
func WithNextPart(correlationValue []byte) CryptographicOption {
	return CryptographicOption{func(f cryptographicFields) { *f.correlationValue = correlationValue }}
}

// WithLastPart marks the request as the last part, whose response has the
// final result: Final Indicator true.
//
// Rust: `.last_part()`.
func WithLastPart() CryptographicOption {
	return CryptographicOption{func(f cryptographicFields) { *f.finalIndicator = ptrTo(true) }}
}

func (o CryptographicOption) to(f cryptographicFields) {
	if o.set != nil {
		o.set(f)
	}
}

func (o CryptographicOption) applyEncrypt(r *EncryptRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

func (o CryptographicOption) applyDecrypt(r *DecryptRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

func (o CryptographicOption) applySign(r *SignRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

func (o CryptographicOption) applySignatureVerify(r *SignatureVerifyRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

func (o CryptographicOption) applyMAC(r *MACRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

func (o CryptographicOption) applyMACVerify(r *MACVerifyRequest) {
	o.to(cryptographicFields{&r.CryptographicParameters, &r.CorrelationValue, &r.InitIndicator, &r.FinalIndicator})
}

// CipherOption refines Encrypt and Decrypt: what WithIV and
// WithAdditionalData return.
type CipherOption struct{ set func(cipherFields) }

// cipherFields are the fields Encrypt and Decrypt share besides those of
// cryptographicFields.
type cipherFields struct {
	iv             *[]byte
	additionalData *[]byte
}

// WithIV gives the IV, counter or nonce (IV/Counter/Nonce): for Encrypt,
// if the mode needs one and the server should not generate it; for
// Decrypt, the one the data was encrypted with.
//
// Rust: `.iv(bytes)`.
func WithIV(iv []byte) CipherOption {
	return CipherOption{func(f cipherFields) { *f.iv = iv }}
}

// WithAdditionalData gives the data authenticated but not encrypted
// (Authenticated Encryption Additional Data, AEAD modes such as GCM).
//
// Rust: `.additional_data(bytes)`.
func WithAdditionalData(data []byte) CipherOption {
	return CipherOption{func(f cipherFields) { *f.additionalData = data }}
}

func (o CipherOption) to(f cipherFields) {
	if o.set != nil {
		o.set(f)
	}
}

func (o CipherOption) applyEncrypt(r *EncryptRequest) {
	o.to(cipherFields{&r.IVCounterNonce, &r.AuthenticatedEncryptionAdditionalData})
}

func (o CipherOption) applyDecrypt(r *DecryptRequest) {
	o.to(cipherFields{&r.IVCounterNonce, &r.AuthenticatedEncryptionAdditionalData})
}

// ---------------------------------------------------------------------------
// The options that refine one request
// ---------------------------------------------------------------------------

type createKeyPairOption func(*CreateKeyPairRequest)

func (f createKeyPairOption) applyCreateKeyPair(r *CreateKeyPairRequest) { f(r) }

// WithKeyPairName gives each key of the pair a Name of its own, in the private
// key attributes and in the public key attributes: in KMIP a name is of one
// object only.
//
// Rust: `.name(private, public)` of `create_key_pair`.
func WithKeyPairName(private, public string) CreateKeyPairOption {
	return createKeyPairOption(func(r *CreateKeyPairRequest) {
		grown(&r.PrivateKeyAttributes).AddName(private, NameTypeUninterpretedTextString)
		grown(&r.PublicKeyAttributes).AddName(public, NameTypeUninterpretedTextString)
	})
}

// WithKeyPairUsage says what each key of the pair may be used for: a
// Cryptographic Usage Mask in the private key attributes and one in the
// public key attributes, CryptographicUsageMaskSign and
// CryptographicUsageMaskVerify for example.
//
// Rust: `.usage(private, public)` of `create_key_pair`.
func WithKeyPairUsage(private, public CryptographicUsageMask) CreateKeyPairOption {
	return createKeyPairOption(func(r *CreateKeyPairRequest) {
		grown(&r.PrivateKeyAttributes).Add(Mask(TagCryptographicUsageMask, private)).settled()
		grown(&r.PublicKeyAttributes).Add(Mask(TagCryptographicUsageMask, public)).settled()
	})
}

// WithPrivateKeyAttribute adds an attribute for the private key alone.
//
// Rust: `.private_key_attribute(attribute)`.
func WithPrivateKeyAttribute(attribute ItemSource) CreateKeyPairOption {
	return createKeyPairOption(func(r *CreateKeyPairRequest) { grown(&r.PrivateKeyAttributes).Add(itemOf(attribute)).settled() })
}

// WithPublicKeyAttribute adds an attribute for the public key alone.
//
// Rust: `.public_key_attribute(attribute)`.
func WithPublicKeyAttribute(attribute ItemSource) CreateKeyPairOption {
	return createKeyPairOption(func(r *CreateKeyPairRequest) { grown(&r.PublicKeyAttributes).Add(itemOf(attribute)).settled() })
}

type locateOption func(*LocateRequest)

func (f locateOption) applyLocate(r *LocateRequest) { f(r) }

// WithMaximumItems returns at most this many identifiers: Maximum Items.
//
// Rust: `.maximum_items(n)`.
func WithMaximumItems(maximum int32) LocateOption {
	return locateOption(func(r *LocateRequest) { r.MaximumItems = ptrTo(maximum) })
}

// WithOffsetItems skips this many matches first: Offset Items.
//
// Rust: `.offset_items(n)`.
func WithOffsetItems(offset int32) LocateOption {
	return locateOption(func(r *LocateRequest) { r.OffsetItems = ptrTo(offset) })
}

type getOption func(*GetRequest)

func (f getOption) applyGet(r *GetRequest) { f(r) }

// WithKeyFormat asks for the key in this format: Key Format Type.
//
// Rust: `.key_format(format)`.
func WithKeyFormat(format KeyFormatType) GetOption {
	return getOption(func(r *GetRequest) { r.KeyFormatType = format })
}

// WithKeyWrapType asks for a key that was registered wrapped either as
// registered or unwrapped: Key Wrap Type.
//
// Rust: `.key_wrap_type(wrap_type)`.
func WithKeyWrapType(wrapType KeyWrapType) GetOption {
	return getOption(func(r *GetRequest) { r.KeyWrapType = wrapType })
}

// WithKeyCompression asks for an elliptic curve public key with this
// compression: Key Compression Type.
//
// Rust: `.key_compression(compression)`.
func WithKeyCompression(compression KeyCompressionType) GetOption {
	return getOption(func(r *GetRequest) { r.KeyCompressionType = compression })
}

// WithWrapping asks the server to wrap the key before returning it: the
// Key Wrapping Specification, KeyWrappingSpecification{...} or its item. A nil one is
// refused when the request is sent: the key would come unwrapped.
//
// Rust: `.wrapped_with(specification)`.
func WithWrapping(specification ItemSource) GetOption {
	return getOption(func(r *GetRequest) {
		r.KeyWrappingSpecification = orRefused(itemOf(specification), TagKeyWrappingSpecification)
	})
}

// orRefused is item, or if it is nil one with no type, which sending refuses: a
// Name of a text that is not UTF-8 is nil, and left out would ask for something
// else.
func orRefused(item *Item, tag Tag) *Item {
	if item == nil {
		return &Item{Tag: tag}
	}
	return item
}

type getAttributesOption func(*GetAttributesRequest)

func (f getAttributesOption) applyGetAttributes(r *GetAttributesRequest) { f(r) }

// WithAttributeReference asks for one more attribute: by its tag
// (TagState, TagName..., or a tag of a vendor), by the name of a vendor
// attribute, or by an Attribute Reference item, sent as it is (see
// AttributeReference). Without any, Get Attributes returns them all. A nil reference is refused when the request
// is sent.
//
// Rust: `.attribute(tag)` of `get_attributes`.
func WithAttributeReference(attribute AttributeReference) GetAttributesOption {
	return getAttributesOption(func(r *GetAttributesRequest) {
		r.AttributeReferences = append(r.AttributeReferences, referenceOf(attribute))
	})
}

type revokeOption func(*RevokeRequest)

func (f revokeOption) applyRevoke(r *RevokeRequest) { f(r) }

// WithCompromisedAt says when the object was compromised, in seconds since
// the Unix epoch: Compromise Occurrence Date.
//
// Rust: `.compromised_at(seconds)`.
func WithCompromisedAt(seconds int64) RevokeOption {
	return revokeOption(func(r *RevokeRequest) { r.CompromiseOccurrenceDate = ptrTo(seconds) })
}

type modifyAttributeOption func(*ModifyAttributeRequest)

func (f modifyAttributeOption) applyModifyAttribute(r *ModifyAttributeRequest) { f(r) }

// WithReplacing says which value to change, for an attribute that has
// several: Current Attribute. A nil one, as Name gives for a text that cannot
// be one, is refused when the request is sent: the server would change the
// attribute whatever its value.
//
// Rust: `.replacing(current)`.
func WithReplacing(current ItemSource) ModifyAttributeOption {
	return modifyAttributeOption(func(r *ModifyAttributeRequest) {
		r.CurrentAttribute = orRefused(itemOf(current), TagCurrentAttribute)
	})
}

type decryptOption func(*DecryptRequest)

func (f decryptOption) applyDecrypt(r *DecryptRequest) { f(r) }

// WithTag gives the authentication tag of the ciphertext (Authenticated
// Encryption Tag, AEAD modes such as GCM).
//
// Rust: `.tag(bytes)` of `decrypt`.
func WithTag(tag []byte) DecryptOption {
	return decryptOption(func(r *DecryptRequest) { r.AuthenticatedEncryptionTag = tag })
}

// ---------------------------------------------------------------------------
// The constructors: one for each start of docs/rust/shortcuts.md
// ---------------------------------------------------------------------------

// NewCreateRequest is a Create of an object of objectType, refined with
// options; nothing else is filled.
//
// Rust: `client.create(object_type)`.
func NewCreateRequest(objectType ObjectType, options ...CreateOption) *CreateRequest {
	return refinedCreate(&CreateRequest{ObjectType: objectType}, options)
}

// refinedCreate is r with options applied, in their order.
func refinedCreate(r *CreateRequest, options []CreateOption) *CreateRequest {
	for _, o := range options {
		if o != nil {
			o.applyCreate(r)
		}
	}
	return r
}

// NewSymmetricKeyRequest is a Create of a Symmetric Key for algorithm,
// length bits long: its first attributes are Cryptographic Algorithm and
// Cryptographic Length, then those of options.
//
// Rust: `client.create_symmetric_key(algorithm, length)`.
func NewSymmetricKeyRequest(algorithm CryptographicAlgorithm, length int32, options ...CreateOption) *CreateRequest {
	r := &CreateRequest{
		ObjectType: ObjectTypeSymmetricKey,
		Attributes: NewAttributes().
			Add(Enumeration(TagCryptographicAlgorithm, algorithm)).
			AddInteger(TagCryptographicLength, length),
	}
	return refinedCreate(r, options)
}

// NewAESKeyRequest is NewSymmetricKeyRequest with
// CryptographicAlgorithmAES: an AES key of 128, 192 or 256 bits.
//
// Rust: `client.create_aes_key(length)`.
func NewAESKeyRequest(length int32, options ...CreateOption) *CreateRequest {
	return NewSymmetricKeyRequest(CryptographicAlgorithmAES, length, options...)
}

// NewCreateKeyPairRequest is a Create Key Pair for algorithm, length bits
// long: Cryptographic Algorithm and Cryptographic Length are the first of
// the common attributes (for both keys), then those of options.
//
// Rust: `client.create_key_pair(algorithm, length)`.
func NewCreateKeyPairRequest(algorithm CryptographicAlgorithm, length int32, options ...CreateKeyPairOption) *CreateKeyPairRequest {
	r := &CreateKeyPairRequest{
		CommonAttributes: NewAttributes().
			Add(Enumeration(TagCryptographicAlgorithm, algorithm)).
			AddInteger(TagCryptographicLength, length),
	}
	for _, o := range options {
		if o != nil {
			o.applyCreateKeyPair(r)
		}
	}
	return r
}

// NewRegisterRequest is a Register of object (SymmetricKey{...},
// Certificate{...}...), whose Object Type is read from it: a
// Symmetric Key is of type ObjectTypeSymmetricKey. An item that is not a
// managed object leaves the Object Type 0, which sending refuses.
//
// Rust: `client.register(object)`.
func NewRegisterRequest(object ItemSource, options ...RegisterOption) *RegisterRequest {
	item := itemOf(object)
	r := &RegisterRequest{ObjectType: objectTypeOf(item), Object: item}
	for _, o := range options {
		if o != nil {
			o.applyRegister(r)
		}
	}
	return r
}

// NewLocateRequest is a Locate of the objects that have the attributes of
// options (WithName, WithAttribute); of every object, without any.
//
// Rust: `client.locate()`.
func NewLocateRequest(options ...LocateOption) *LocateRequest {
	r := &LocateRequest{}
	for _, o := range options {
		if o != nil {
			o.applyLocate(r)
		}
	}
	return r
}

// NewGetRequest is a Get of the object id.
//
// Rust: `client.get(id)`.
func NewGetRequest(id ID, options ...GetOption) *GetRequest {
	r := &GetRequest{UniqueIdentifier: given(id)}
	for _, o := range options {
		if o != nil {
			o.applyGet(r)
		}
	}
	return r
}

// NewGetAttributesRequest is a Get Attributes of the object id: those
// asked for with WithAttributeReference, or all of them.
//
// Rust: `client.get_attributes(id)`.
func NewGetAttributesRequest(id ID, options ...GetAttributesOption) *GetAttributesRequest {
	r := &GetAttributesRequest{UniqueIdentifier: given(id)}
	for _, o := range options {
		if o != nil {
			o.applyGetAttributes(r)
		}
	}
	return r
}

// NewActivateRequest is an Activate of the object id.
//
// Rust: `client.activate(id)`.
func NewActivateRequest(id ID) *ActivateRequest {
	return &ActivateRequest{UniqueIdentifier: given(id)}
}

// NewRevokeRequest is a Revoke of the object id, for reason: a Revocation
// Reason, RevocationReason{...}.
//
// Rust: `client.revoke(id, reason)`.
func NewRevokeRequest(id ID, reason ItemSource, options ...RevokeOption) *RevokeRequest {
	r := &RevokeRequest{UniqueIdentifier: given(id), RevocationReason: itemOf(reason)}
	for _, o := range options {
		if o != nil {
			o.applyRevoke(r)
		}
	}
	return r
}

// NewDestroyRequest is a Destroy of the object id.
//
// Rust: `client.destroy(id)`.
func NewDestroyRequest(id ID) *DestroyRequest {
	return &DestroyRequest{UniqueIdentifier: given(id)}
}

// NewAddAttributeRequest is an Add Attribute of attribute to the object id.
//
// Rust: `client.add_attribute(id, attribute)`.
func NewAddAttributeRequest(id ID, attribute ItemSource) *AddAttributeRequest {
	return &AddAttributeRequest{UniqueIdentifier: given(id), NewAttribute: itemOf(attribute)}
}

// NewSetAttributeRequest is a Set Attribute of attribute on the object id.
//
// Rust: `client.set_attribute(id, attribute)`.
func NewSetAttributeRequest(id ID, attribute ItemSource) *SetAttributeRequest {
	return &SetAttributeRequest{UniqueIdentifier: given(id), NewAttribute: itemOf(attribute)}
}

// NewModifyAttributeRequest is a Modify Attribute of the object id, to
// attribute; WithReplacing says which value it replaces.
//
// Rust: `client.modify_attribute(id, attribute)`.
func NewModifyAttributeRequest(id ID, attribute ItemSource, options ...ModifyAttributeOption) *ModifyAttributeRequest {
	r := &ModifyAttributeRequest{UniqueIdentifier: given(id), NewAttribute: itemOf(attribute)}
	for _, o := range options {
		if o != nil {
			o.applyModifyAttribute(r)
		}
	}
	return r
}

// NewDeleteAttributeRequest is a Delete Attribute of attribute from the
// object id: an attribute by its tag (TagContactInformation..., or a tag of
// a vendor), by the name of a vendor attribute, or by an Attribute Reference
// item, sent as it is (see AttributeReference).
//
// Rust: `client.delete_attribute(id, tag)`.
func NewDeleteAttributeRequest(id ID, attribute AttributeReference) *DeleteAttributeRequest {
	return &DeleteAttributeRequest{UniqueIdentifier: given(id), AttributeReference: referenceOf(attribute)}
}

// NewReKeyRequest is a Re-key of the symmetric key id.
//
// Rust: `client.re_key(id)`.
func NewReKeyRequest(id ID, options ...ReKeyOption) *ReKeyRequest {
	r := &ReKeyRequest{UniqueIdentifier: given(id)}
	for _, o := range options {
		if o != nil {
			o.applyReKey(r)
		}
	}
	return r
}

// NewReKeyKeyPairRequest is a Re-key Key Pair of the pair whose private key
// is privateKeyID.
//
// Rust: `client.re_key_key_pair(private_key_id)`.
func NewReKeyKeyPairRequest(privateKeyID ID) *ReKeyKeyPairRequest {
	return &ReKeyKeyPairRequest{PrivateKeyUniqueIdentifier: given(privateKeyID)}
}

// NewCertifyRequest is a Certify of the public key (or certificate request
// object) id. The zero ID, for a request that carries a certificate request
// (set CertificateRequestValue): its public key is in it.
//
// Rust: `client.certify(id)`.
func NewCertifyRequest(id ID, options ...CertifyOption) *CertifyRequest {
	r := &CertifyRequest{UniqueIdentifier: given(id)}
	for _, o := range options {
		if o != nil {
			o.applyCertify(r)
		}
	}
	return r
}

// certified is what the request certifies: with a certificate request in it,
// no identifier is needed.
func (r *CertifyRequest) certified() ID {
	if r.UniqueIdentifier.Kind == idMissing && r.CertificateRequestValue != nil {
		return ID{}
	}
	return r.UniqueIdentifier
}

// NewEncryptRequest is an Encrypt of data with the key id. For data an
// earlier item of a batch produced, set Data of the request it returns
// (DataOutputOf, DataIndex).
//
// Rust: `client.encrypt(id, data)`.
func NewEncryptRequest(id ID, data []byte, options ...EncryptOption) *EncryptRequest {
	r := &EncryptRequest{UniqueIdentifier: given(id), Data: DataBytes(data)}
	for _, o := range options {
		if o != nil {
			o.applyEncrypt(r)
		}
	}
	return r
}

// NewDecryptRequest is a Decrypt of data with the key id.
//
// Rust: `client.decrypt(id, data)`.
func NewDecryptRequest(id ID, data []byte, options ...DecryptOption) *DecryptRequest {
	r := &DecryptRequest{UniqueIdentifier: given(id), Data: DataBytes(data)}
	for _, o := range options {
		if o != nil {
			o.applyDecrypt(r)
		}
	}
	return r
}

// NewSignRequest is a Sign of data with the private key id.
//
// Rust: `client.sign(id, data)`.
func NewSignRequest(id ID, data []byte, options ...SignOption) *SignRequest {
	r := &SignRequest{UniqueIdentifier: given(id), Data: DataBytes(data)}
	for _, o := range options {
		if o != nil {
			o.applySign(r)
		}
	}
	return r
}

// NewSignatureVerifyRequest is a Signature Verify of signature, the
// signature of data, with the public key id.
//
// Rust: `client.signature_verify(id, data, signature)`.
func NewSignatureVerifyRequest(id ID, data, signature []byte, options ...SignatureVerifyOption) *SignatureVerifyRequest {
	r := &SignatureVerifyRequest{UniqueIdentifier: given(id), Data: DataBytes(data), SignatureData: signature}
	for _, o := range options {
		if o != nil {
			o.applySignatureVerify(r)
		}
	}
	return r
}

// NewMACRequest is a MAC of data with the key id.
//
// Rust: `client.mac(id, data)`.
func NewMACRequest(id ID, data []byte, options ...MACOption) *MACRequest {
	r := &MACRequest{UniqueIdentifier: given(id), Data: DataBytes(data)}
	for _, o := range options {
		if o != nil {
			o.applyMAC(r)
		}
	}
	return r
}

// NewMACVerifyRequest is a MAC Verify of mac, the MAC of data, with the key
// id.
//
// Rust: `client.mac_verify(id, data, mac)`.
func NewMACVerifyRequest(id ID, data, mac []byte, options ...MACVerifyOption) *MACVerifyRequest {
	r := &MACVerifyRequest{UniqueIdentifier: given(id), Data: DataBytes(data), MACData: mac}
	for _, o := range options {
		if o != nil {
			o.applyMACVerify(r)
		}
	}
	return r
}

// ---------------------------------------------------------------------------
// The methods, where the Rust name is free in Go
// ---------------------------------------------------------------------------

// CreateSymmetricKey sends NewSymmetricKeyRequest(algorithm, length,
// options...) and waits for the answer.
//
// Rust: `client.create_symmetric_key(algorithm, length).send()`.
func (o operations) CreateSymmetricKey(ctx context.Context, algorithm CryptographicAlgorithm, length int32, options ...CreateOption) (*CreateResponse, error) {
	return o.Create(ctx, NewSymmetricKeyRequest(algorithm, length, options...))
}

// CreateAESKey sends NewAESKeyRequest(length, options...) and waits for the
// answer: an AES key of 128, 192 or 256 bits.
//
// Rust: `client.create_aes_key(length).send()`.
func (o operations) CreateAESKey(ctx context.Context, length int32, options ...CreateOption) (*CreateResponse, error) {
	return o.Create(ctx, NewAESKeyRequest(length, options...))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// grown is the list *list, made first if it is nil.
func grown(list **Attributes) *Attributes {
	if *list == nil {
		*list = NewAttributes()
	}
	return *list
}

func ptrTo[T any](value T) *T { return &value }

// AttributeReference names an attribute where Get Attributes and Delete
// Attribute take an Attribute Reference (WithAttributeReference,
// NewDeleteAttributeRequest). It is a Tag, the attribute of that tag (a
// standard one, TagState, or one with a tag of a vendor,
// cosmian.TagCertificateAttributes), or an *Item, the Attribute Reference
// itself, sent as it is, or a VendorAttributeName, the vendor attribute with
// that name:
//
//	kmipkit.VendorAttributeName{VendorIdentification: "example", AttributeName: "tier"}
//
// No other type is one. A number written without a type is not a Tag
// here: write kmipkit.Tag(0x540001).
//
// Rust: `impl Into<AttributeReference>`, a `Tag` or an `AttributeReference`.
type AttributeReference interface{ attributeReferenceItem() *Item }

// NewAttributeReference is the Attribute Reference to an attribute: what
// Adjust Attribute takes. The attribute is its Tag (TagState...), of KMIP or
// of a vendor, or a VendorAttributeName. A number that is not a tag is
// refused when the request is sent. From 1.5.0 on.
func NewAttributeReference(attribute AttributeReference) *Item { return referenceOf(attribute) }

func (tag Tag) attributeReferenceItem() *Item    { return attributeReference(tag) }
func (item *Item) attributeReferenceItem() *Item { return item }

// referenceOf is the Attribute Reference item of attribute; nil for nil.
func referenceOf(attribute AttributeReference) *Item {
	if attribute == nil {
		return nil
	}
	return attribute.attributeReferenceItem()
}

// attributeReference is the Attribute Reference to the attribute of tag
// (kmip_item_attribute_reference). For a number that is not a tag,
// the library makes none: the reference is then written as the number, and
// sending refuses it ("0x000012 is not a tag") instead of leaving it out.
func attributeReference(tag Tag) *Item {
	if reference := ownedByC(C.kmip_item_attribute_reference(C.uint32_t(tag))); reference != nil {
		return reference
	}
	return Enumeration(TagAttributeReference, tag)
}

// objectTypeOf is the Object Type of a managed object built as an item
// (kmip_item_object_type); 0 if it is not one.
func objectTypeOf(object *Item) ObjectType {
	if object == nil {
		return 0
	}
	a := newArena()
	defer a.free()
	item := a.item(object)
	if a.err != nil {
		return 0
	}
	return ObjectType(C.kmip_item_object_type(item))
}
