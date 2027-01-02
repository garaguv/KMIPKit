package main

// Small steps most checks share: making keys on the server, reading
// attributes, building parameters. The counterpart of
// verifications/runners/c/kit.c and verifications/runners/rust/src/kit.rs.
//
// Where the Rust library has a type for each structure of KMIP (a key block,
// an attribute, cryptographic parameters), the Go binding has items
// (kmipkit.Item): a tag, a type and a value or other items inside. The
// functions here build and read the items the checks use most.
//
// Steps are methods of the session: each returns false, with the failure
// recorded, if the server or the library did not do it.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

const (
	// cipherUsage is Encrypt and Decrypt.
	cipherUsage = kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt
	// macUsage is MAC Generate and MAC Verify.
	macUsage = kmipkit.CryptographicUsageMaskMACGenerate | kmipkit.CryptographicUsageMaskMACVerify
	// wrapUsage is Wrap Key and Unwrap Key, and Encrypt and Decrypt (the
	// server wraps by encrypting).
	wrapUsage = kmipkit.CryptographicUsageMaskWrapKey | kmipkit.CryptographicUsageMaskUnwrapKey | cipherUsage
)

// ---- Bytes ---------------------------------------------------------------------

// kitBytes are bytes that are different for every seed, to use as keys and data.
func kitBytes(seed byte, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(i)*31 + seed
	}
	return out
}

// bytesEqual reports whether both have the same bytes. nil is equal only to
// another nil.
func bytesEqual(a, b []byte) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return bytes.Equal(a, b)
}

// kitHex is lower-case hexadecimal, shortened in the middle when long.
func kitHex(b []byte) string {
	all := hex.EncodeToString(b)
	if len(all) > 48 {
		return fmt.Sprintf("%s…%s (%d bytes)", all[:16], all[len(all)-16:], len(b))
	}
	return all
}

// ---- Reading items ------------------------------------------------------------

// itemsGet is the first item with this tag, or nil.
func itemsGet(items []*kmipkit.Item, tag kmipkit.Tag) *kmipkit.Item {
	for _, item := range items {
		if item.Tag == tag {
			return item
		}
	}
	return nil
}

// itemsContain reports whether one of the items is equal to item.
func itemsContain(items []*kmipkit.Item, item *kmipkit.Item) bool {
	for _, each := range items {
		if itemEqual(each, item) {
			return true
		}
	}
	return false
}

// nameText is the text of a Name. KMIP 3.0 made a Text String of what is in
// 2.x a structure with the text and its type (makeName builds the structure,
// and the library writes it as the version has it): the same name is read
// back in either form.
func nameText(item *kmipkit.Item) (string, bool) {
	if item.Tag != kmipkit.TagName {
		return "", false
	}
	if text, ok := item.AsText(); ok {
		return text, true
	}
	if childEnumeration(item, kmipkit.TagNameType) != uint32(kmipkit.NameTypeUninterpretedTextString) {
		return "", false
	}
	return item.Child(kmipkit.TagNameValue).AsText()
}

// itemEqual reports whether two items are the same: tag, type and value,
// all the way down, or the same Name in the form of two versions (nameText).
// Two items are the same if they are written the same.
func itemEqual(a, b *kmipkit.Item) bool {
	if a == nil || b == nil {
		return a == b
	}
	if name, ok := nameText(a); ok {
		if other, ok := nameText(b); ok {
			return name == other
		}
	}
	first, err := kmipkit.Encode(a, kmipkit.EncodingTTLV)
	if err != nil {
		return false
	}
	second, err := kmipkit.Encode(b, kmipkit.EncodingTTLV)
	return err == nil && bytes.Equal(first, second)
}

// childEnumeration is the value of the Enumeration tag directly inside
// parent; 0 if there is none (no enumeration of KMIP has the value 0 but
// Result Status).
func childEnumeration(parent *kmipkit.Item, tag kmipkit.Tag) uint32 {
	value, _ := parent.Child(tag).AsEnumeration()
	return value
}

// childBytes are the bytes of the Byte String or Big Integer tag directly
// inside parent; nil if there is none.
func childBytes(parent *kmipkit.Item, tag kmipkit.Tag) []byte {
	value, ok := parent.Child(tag).AsBytes()
	if ok && value == nil {
		return []byte{}
	}
	return value
}

// itemText is the text of an item (Text String, Identifier, Reference,
// Name Reference); false if it has none.
func itemText(item *kmipkit.Item) (string, bool) { return item.AsText() }

// childText is the text of the item tag directly inside parent.
func childText(parent *kmipkit.Item, tag kmipkit.Tag) (string, bool) {
	return parent.Child(tag).AsText()
}

// itemLine is an item in one line, for messages: what the library's
// description says, with its lines joined. "nothing" for nil.
func itemLine(item *kmipkit.Item) string {
	if item == nil {
		return "nothing"
	}
	described := item.String()
	var line strings.Builder
	startOfLine := true
	for i := 0; i < len(described); i++ {
		c := described[i]
		switch {
		case c == '\n':
			startOfLine = true
		case startOfLine && c == ' ':
			// The indentation says nothing in one line.
		default:
			if startOfLine && line.Len() > 0 {
				line.WriteString(", ")
			}
			startOfLine = false
			line.WriteByte(c)
		}
	}
	return line.String()
}

// itemsLine is the same for several items: "[a; b]".
func itemsLine(items []*kmipkit.Item) string {
	lines := make([]string, len(items))
	for i, item := range items {
		lines[i] = itemLine(item)
	}
	return "[" + strings.Join(lines, "; ") + "]"
}

// ---- Building items ------------------------------------------------------------

// makeName is the attribute Name, of type Uninterpreted Text String.
func makeName(name string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagName,
		kmipkit.Text(kmipkit.TagNameValue, name),
		kmipkit.Enumeration(kmipkit.TagNameType, kmipkit.NameTypeUninterpretedTextString))
}

// uniqueIdentifier is an identifier item of the type the version of the
// session gives it.
func (s *session) uniqueIdentifier(tag kmipkit.Tag, id string) *kmipkit.Item {
	item, err := kmipkit.UniqueIdentifierItem(tag, id, s.version())
	if err != nil {
		// Only an unknown version fails, and the session's is known.
		return kmipkit.Text(tag, id)
	}
	return item
}

// makeLink is a Link attribute of linkType to the object linked.
func (s *session) makeLink(linkType kmipkit.LinkType, linked string) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagLink,
		kmipkit.Enumeration(kmipkit.TagLinkType, linkType),
		s.uniqueIdentifier(kmipkit.TagLinkedObjectIdentifier, linked))
}

// linkTag is the tag of the attribute that holds a link of this type: 2.x has
// one Link with its type inside; 3.0, an attribute for each type.
func (s *session) linkTag(linkType kmipkit.LinkType) kmipkit.Tag {
	if s.version() < kmipkit.Version30 {
		return kmipkit.TagLink
	}
	switch linkType {
	case kmipkit.LinkTypeCertificateLink:
		return kmipkit.TagCertificateLink
	case kmipkit.LinkTypePrivateKeyLink:
		return kmipkit.TagPrivateKeyLink
	case kmipkit.LinkTypePublicKeyLink:
		return kmipkit.TagPublicKeyLink
	case kmipkit.LinkTypePKCS12CertificateLink:
		return kmipkit.TagPKCS12CertificateLink
	case kmipkit.LinkTypePKCS12PasswordLink:
		return kmipkit.TagPKCS12PasswordLink
	case kmipkit.LinkTypeReplacedObjectLink:
		return kmipkit.TagReplacedObjectLink
	case kmipkit.LinkTypeReplacementObjectLink:
		return kmipkit.TagReplacementObjectLink
	}
	return kmipkit.TagLink
}

// makeLinkAttribute is the attribute that says linked is linked so, as the
// version has it (linkTag).
func (s *session) makeLinkAttribute(linkType kmipkit.LinkType, linked string) *kmipkit.Item {
	tag := s.linkTag(linkType)
	if tag == kmipkit.TagLink {
		return s.makeLink(linkType, linked)
	}
	return kmipkit.Reference(tag, linked)
}

// makeReference is an Attribute Reference to a standard attribute.
func makeReference(attribute kmipkit.Tag) *kmipkit.Item {
	return kmipkit.Enumeration(kmipkit.TagAttributeReference, attribute)
}

// finishBlock adds the fields every key block ends with.
func finishBlock(block *kmipkit.Item, algorithm kmipkit.CryptographicAlgorithm, bits int32) *kmipkit.Item {
	if algorithm != 0 {
		block.Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm))
	}
	if bits != 0 {
		block.Add(kmipkit.Integer(kmipkit.TagCryptographicLength, bits))
	}
	return block
}

// makeKeyBlock is a key block whose key material is a byte string in
// format. algorithm 0 and bits 0 leave those fields out.
func makeKeyBlock(format kmipkit.KeyFormatType, material []byte, algorithm kmipkit.CryptographicAlgorithm,
	bits int32) *kmipkit.Item {
	return finishBlock(kmipkit.Structure(kmipkit.TagKeyBlock,
		kmipkit.Enumeration(kmipkit.TagKeyFormatType, format),
		kmipkit.Structure(kmipkit.TagKeyValue, kmipkit.Bytes(kmipkit.TagKeyMaterial, material))),
		algorithm, bits)
}

// makeTransparentBlock is a key block with a transparent key structure:
// material is the Key Material structure.
func makeTransparentBlock(format kmipkit.KeyFormatType, material *kmipkit.Item,
	algorithm kmipkit.CryptographicAlgorithm, bits int32) *kmipkit.Item {
	return finishBlock(kmipkit.Structure(kmipkit.TagKeyBlock,
		kmipkit.Enumeration(kmipkit.TagKeyFormatType, format),
		kmipkit.Structure(kmipkit.TagKeyValue, material)),
		algorithm, bits)
}

// makeKey is a managed object that is a key block and nothing else: tag is
// TagSymmetricKey, TagPublicKey or TagPrivateKey.
func makeKey(tag kmipkit.Tag, block *kmipkit.Item) *kmipkit.Item {
	return kmipkit.Structure(tag, block)
}

// kitSymmetricKey is a Symmetric Key with material in the Raw format.
func kitSymmetricKey(material []byte, algorithm kmipkit.CryptographicAlgorithm, bits int32) *kmipkit.Item {
	return makeKey(kmipkit.TagSymmetricKey, makeKeyBlock(kmipkit.KeyFormatTypeRaw, material, algorithm, bits))
}

// kitObjectType is the Object Type of a managed object item, from its tag;
// 0 if it is not one.
func kitObjectType(object *kmipkit.Item) kmipkit.ObjectType {
	if object == nil {
		return 0
	}
	switch object.Tag {
	case kmipkit.TagCertificate:
		return kmipkit.ObjectTypeCertificate
	case kmipkit.TagSymmetricKey:
		return kmipkit.ObjectTypeSymmetricKey
	case kmipkit.TagPublicKey:
		return kmipkit.ObjectTypePublicKey
	case kmipkit.TagPrivateKey:
		return kmipkit.ObjectTypePrivateKey
	case kmipkit.TagSplitKey:
		return kmipkit.ObjectTypeSplitKey
	case kmipkit.TagSecretData:
		return kmipkit.ObjectTypeSecretData
	case kmipkit.TagOpaqueObject:
		return kmipkit.ObjectTypeOpaqueObject
	case kmipkit.TagPGPKey:
		return kmipkit.ObjectTypePGPKey
	case kmipkit.TagCertificateRequest:
		return kmipkit.ObjectTypeCertificateRequest
	}
	return 0
}

// cryptoParameters are Cryptographic Parameters. Zero and nil mean "not
// given"; an optional number is a pointer (TagLength: ptr[int32](16)).
type cryptoParameters struct {
	BlockCipherMode               kmipkit.BlockCipherMode
	PaddingMethod                 kmipkit.PaddingMethod
	HashingAlgorithm              kmipkit.HashingAlgorithm
	KeyRoleType                   kmipkit.KeyRoleType
	DigitalSignatureAlgorithm     kmipkit.DigitalSignatureAlgorithm
	CryptographicAlgorithm        kmipkit.CryptographicAlgorithm
	RandomIV                      *bool
	IVLength                      *int32
	TagLength                     *int32
	FixedFieldLength              *int32
	InvocationFieldLength         *int32
	CounterLength                 *int32
	InitialCounterValue           *int32
	SaltLength                    *int32
	MaskGenerator                 kmipkit.MaskGenerator
	MaskGeneratorHashingAlgorithm kmipkit.HashingAlgorithm
	PSource                       []byte
	TrailerField                  *int32
}

// ptr is a pointer to a copy of value, for the optional fields.
func ptr[T any](value T) *T { return &value }

func addEnumeration(parent *kmipkit.Item, tag kmipkit.Tag, value uint32) {
	if value != 0 {
		parent.Add(kmipkit.Enumeration(tag, value))
	}
}

func addInteger(parent *kmipkit.Item, tag kmipkit.Tag, value *int32) {
	if value != nil {
		parent.Add(kmipkit.Integer(tag, *value))
	}
}

// makeParameters is the Cryptographic Parameters structure.
func makeParameters(p *cryptoParameters) *kmipkit.Item {
	// In the order the specification lists the fields.
	item := kmipkit.Structure(kmipkit.TagCryptographicParameters)
	addEnumeration(item, kmipkit.TagBlockCipherMode, uint32(p.BlockCipherMode))
	addEnumeration(item, kmipkit.TagPaddingMethod, uint32(p.PaddingMethod))
	addEnumeration(item, kmipkit.TagHashingAlgorithm, uint32(p.HashingAlgorithm))
	addEnumeration(item, kmipkit.TagKeyRoleType, uint32(p.KeyRoleType))
	addEnumeration(item, kmipkit.TagDigitalSignatureAlgorithm, uint32(p.DigitalSignatureAlgorithm))
	addEnumeration(item, kmipkit.TagCryptographicAlgorithm, uint32(p.CryptographicAlgorithm))
	if p.RandomIV != nil {
		item.Add(kmipkit.Boolean(kmipkit.TagRandomIV, *p.RandomIV))
	}
	addInteger(item, kmipkit.TagIVLength, p.IVLength)
	addInteger(item, kmipkit.TagTagLength, p.TagLength)
	addInteger(item, kmipkit.TagFixedFieldLength, p.FixedFieldLength)
	addInteger(item, kmipkit.TagInvocationFieldLength, p.InvocationFieldLength)
	addInteger(item, kmipkit.TagCounterLength, p.CounterLength)
	addInteger(item, kmipkit.TagInitialCounterValue, p.InitialCounterValue)
	addInteger(item, kmipkit.TagSaltLength, p.SaltLength)
	addEnumeration(item, kmipkit.TagMaskGenerator, uint32(p.MaskGenerator))
	addEnumeration(item, kmipkit.TagMaskGeneratorHashingAlgorithm, uint32(p.MaskGeneratorHashingAlgorithm))
	if p.PSource != nil {
		item.Add(kmipkit.Bytes(kmipkit.TagPSource, p.PSource))
	}
	addInteger(item, kmipkit.TagTrailerField, p.TrailerField)
	return item
}

// modeParameters is cryptographic parameters for a block cipher mode (padding
// 0: none). GCM has its Tag Length, which KMIP 2.1 (4.16) says SHALL be
// provided.
func modeParameters(algorithm kmipkit.CryptographicAlgorithm, mode kmipkit.BlockCipherMode,
	padding kmipkit.PaddingMethod) cryptoParameters {
	parameters := cryptoParameters{BlockCipherMode: mode, PaddingMethod: padding, CryptographicAlgorithm: algorithm}
	if mode == kmipkit.BlockCipherModeGCM {
		parameters.TagLength = ptr(int32(16))
	}
	return parameters
}

// kitMode is the same as a structure.
func kitMode(algorithm kmipkit.CryptographicAlgorithm, mode kmipkit.BlockCipherMode,
	padding kmipkit.PaddingMethod) *kmipkit.Item {
	parameters := modeParameters(algorithm, mode, padding)
	return makeParameters(&parameters)
}

// paddedParameters is cryptographic parameters naming an algorithm, a padding
// and a hash (0: not given). The paddings with a mask, OAEP and PSS, name its
// hash too, the same one: KMIP 2.1 (4.16) says SHA-1 for one that is left out,
// whatever the other is. PSS has its Salt Length too, that of the digest: one
// left out is the block size.
func paddedParameters(algorithm kmipkit.CryptographicAlgorithm, padding kmipkit.PaddingMethod,
	hash kmipkit.HashingAlgorithm) cryptoParameters {
	parameters := cryptoParameters{PaddingMethod: padding, HashingAlgorithm: hash, CryptographicAlgorithm: algorithm}
	if hash != 0 && (padding == kmipkit.PaddingMethodOAEP || padding == kmipkit.PaddingMethodPSS) {
		parameters.MaskGenerator = kmipkit.MaskGeneratorMGF1
		parameters.MaskGeneratorHashingAlgorithm = hash
	}
	if hash != 0 && padding == kmipkit.PaddingMethodPSS {
		salt := int32(32)
		switch hash {
		case kmipkit.HashingAlgorithmSHA384:
			salt = 48
		case kmipkit.HashingAlgorithmSHA512:
			salt = 64
		}
		parameters.SaltLength = &salt
	}
	return parameters
}

// kitPadded is the same as a structure.
func kitPadded(algorithm kmipkit.CryptographicAlgorithm, padding kmipkit.PaddingMethod,
	hash kmipkit.HashingAlgorithm) *kmipkit.Item {
	parameters := paddedParameters(algorithm, padding, hash)
	return makeParameters(&parameters)
}

// kitKeyAttributes are the attributes for registering a key: Cryptographic
// Algorithm, Cryptographic Length and Cryptographic Usage Mask.
func kitKeyAttributes(algorithm kmipkit.CryptographicAlgorithm, bits int32,
	usage kmipkit.CryptographicUsageMask) *kmipkit.Attributes {
	return kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm)).
		AddInteger(kmipkit.TagCryptographicLength, bits).
		Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, usage))
}

// idOrNone is the identifier of an object, or none for "": an empty TextID is
// sent, and is the identifier of nothing.
func idOrNone(id string) kmipkit.ID {
	if id == "" {
		return kmipkit.ID{}
	}
	return kmipkit.TextID(id)
}

// ---- Steps -----------------------------------------------------------------------

// createAES is Create: an AES key, named, in the Pre-Active state.
func (s *session) createAES(bits int32, usage kmipkit.CryptographicUsageMask) (string, bool) {
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, bits).
			AddName(s.newName(), 0).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, usage)),
	}, created) {
		return "", false
	}
	s.track(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// activate is Activate.
func (s *session) activate(id string) bool {
	return s.send("Activate", &kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ActivateResponse{})
}

// activeAES is Create and Activate: an AES key ready to use.
func (s *session) activeAES(bits int32, usage kmipkit.CryptographicUsageMask) (string, bool) {
	id, ok := s.createAES(bits, usage)
	return id, ok && s.activate(id)
}

// register is Register: stores object with attributes (may be nil) and a name.
func (s *session) register(object *kmipkit.Item, attributes *kmipkit.Attributes) (string, bool) {
	if attributes == nil {
		attributes = kmipkit.NewAttributes()
	}
	attributes.AddName(s.newName(), 0)
	registered := &kmipkit.RegisterResponse{}
	if !s.send("Register", &kmipkit.RegisterRequest{
		ObjectType: kitObjectType(object),
		Attributes: attributes,
		Object:     object,
	}, registered) {
		return "", false
	}
	s.track(registered.UniqueIdentifier.Text)
	return registered.UniqueIdentifier.Text, true
}

// keyBits is the Cryptographic Length of a key of length bytes: that of a
// 3DES key does not count the parity bit every byte has.
func keyBits(algorithm kmipkit.CryptographicAlgorithm, length int) int32 {
	if algorithm == kmipkit.CryptographicAlgorithmTripleDES {
		return int32(length * 7)
	}
	return int32(length * 8)
}

// registerSymmetric is Register and Activate: a symmetric key the check
// knows the bytes of.
func (s *session) registerSymmetric(algorithm kmipkit.CryptographicAlgorithm, material []byte,
	usage kmipkit.CryptographicUsageMask, parameters ...*cryptoParameters) (string, bool) {
	bits := keyBits(algorithm, len(material))
	attributes := kitKeyAttributes(algorithm, bits, usage)
	for _, each := range parameters {
		attributes.Add(makeParameters(each))
	}
	id, ok := s.register(kitSymmetricKey(material, algorithm, bits), attributes)
	return id, ok && s.activate(id)
}

// createKeyPairWith is Create Key Pair, leaving both keys Pre-Active.
// byValue: the algorithm goes as its number, unchecked, which is how an
// algorithm of a later KMIP version is put in a message of this one (the
// library does not write its name there).
func (s *session) createKeyPairWith(algorithm kmipkit.CryptographicAlgorithm, byValue bool, bits int32,
	curve kmipkit.RecommendedCurve, privateUsage, publicUsage kmipkit.CryptographicUsageMask) (string, string, bool) {
	name := s.newName()
	common := kmipkit.NewAttributes()
	if byValue {
		common.AddRaw(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm))
	} else {
		common.Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm))
	}
	if bits != 0 {
		common.AddInteger(kmipkit.TagCryptographicLength, bits)
	}
	if curve != 0 {
		common.Add(kmipkit.Structure(kmipkit.TagCryptographicDomainParameters,
			kmipkit.Enumeration(kmipkit.TagRecommendedCurve, curve)))
	}
	pair := &kmipkit.CreateKeyPairResponse{}
	if !s.send("Create Key Pair", &kmipkit.CreateKeyPairRequest{
		CommonAttributes: common,
		PrivateKeyAttributes: kmipkit.NewAttributes().
			AddName(name+"-private", 0).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, privateUsage)),
		PublicKeyAttributes: kmipkit.NewAttributes().
			AddName(name+"-public", 0).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, publicUsage)),
	}, pair) {
		return "", "", false
	}
	s.track(pair.PublicKeyUniqueIdentifier.Text)
	s.track(pair.PrivateKeyUniqueIdentifier.Text)
	return pair.PrivateKeyUniqueIdentifier.Text, pair.PublicKeyUniqueIdentifier.Text, true
}

// createKeyPair is Create Key Pair, leaving both keys Pre-Active. bits 0
// and curve 0 leave Cryptographic Length and Cryptographic Domain
// Parameters out.
func (s *session) createKeyPair(algorithm kmipkit.CryptographicAlgorithm, bits int32, curve kmipkit.RecommendedCurve,
	privateUsage, publicUsage kmipkit.CryptographicUsageMask) (string, string, bool) {
	return s.createKeyPairWith(algorithm, false, bits, curve, privateUsage, publicUsage)
}

// createKeyPairByValue is createKeyPair with the algorithm sent as its
// number, unchecked: an algorithm of a later KMIP version in a message of
// this one.
func (s *session) createKeyPairByValue(algorithm kmipkit.CryptographicAlgorithm, bits int32,
	curve kmipkit.RecommendedCurve, privateUsage, publicUsage kmipkit.CryptographicUsageMask) (string, string, bool) {
	return s.createKeyPairWith(algorithm, true, bits, curve, privateUsage, publicUsage)
}

// keyPair is Create Key Pair and Activate both keys.
func (s *session) keyPair(algorithm kmipkit.CryptographicAlgorithm, bits int32, curve kmipkit.RecommendedCurve,
	privateUsage, publicUsage kmipkit.CryptographicUsageMask) (string, string, bool) {
	private, public, ok := s.createKeyPair(algorithm, bits, curve, privateUsage, publicUsage)
	return private, public, ok && s.activate(private) && s.activate(public)
}

// keyPairByValue is createKeyPairByValue and Activate both keys.
func (s *session) keyPairByValue(algorithm kmipkit.CryptographicAlgorithm, bits int32,
	curve kmipkit.RecommendedCurve, privateUsage, publicUsage kmipkit.CryptographicUsageMask) (string, string, bool) {
	private, public, ok := s.createKeyPairByValue(algorithm, bits, curve, privateUsage, publicUsage)
	return private, public, ok && s.activate(private) && s.activate(public)
}

// attributes is Get Attributes: the attributes with these tags (all, if
// there are none).
func (s *session) attributes(id string, tags ...kmipkit.Tag) ([]*kmipkit.Item, bool) {
	references := make([]*kmipkit.Item, len(tags))
	for i, tag := range tags {
		references[i] = makeReference(tag)
	}
	answer := &kmipkit.GetAttributesResponse{}
	if !s.send("Get Attributes", &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(id),
		AttributeReferences: references,
	}, answer) {
		return nil, false
	}
	return attributeArray(answer.Attributes), true
}

// attributeArray is the attributes of a list as a slice.
func attributeArray(list *kmipkit.Attributes) []*kmipkit.Item {
	items := make([]*kmipkit.Item, list.Len())
	for i := range items {
		items[i] = list.At(i)
	}
	return items
}

// attribute is Get Attributes: the one attribute with this tag; nil if the
// object does not have it.
func (s *session) attribute(id string, tag kmipkit.Tag) (*kmipkit.Item, bool) {
	all, ok := s.attributes(id, tag)
	if !ok {
		return nil, false
	}
	return itemsGet(all, tag), true
}

// wasGone reports whether the attempt failed because the server says that it
// does not have the object, and not that this client may not see it.
func (s *session) wasGone() bool {
	switch s.refusalReason() {
	case "Item Not Found", "Object Not Found", "Object Destroyed":
		return true
	}
	return false
}

// isSealed: what AES-GCM gave is as it was asked for, a tag of 16 bytes and an IV.
func (s *session) isSealed(iv, tag []byte) bool {
	return s.ensure(len(tag) == 16, "the tag has %d bytes, and 16 were asked for", len(tag)) &&
		s.ensure(len(iv) > 0, "the IV/Counter/Nonce is empty")
}

// trackNamed tracks those of found, what Locate gives by a Name that only this
// check uses, that have it, and gives them. A server may give others too, which
// are not of the check: they are told, and never destroyed.
func (s *session) trackNamed(found []kmipkit.ID, name string) (own []string) {
	failed, before := s.failed, s.failure
	for _, id := range found {
		names, _ := s.attributes(id.Text, kmipkit.TagName)
		its := false
		for _, each := range names {
			text, ok := nameText(each)
			its = its || ok && text == name
		}
		if its {
			s.track(id.Text)
			own = append(own, id.Text)
		} else {
			s.note("Locate gives %s too, which is not of this check: it is left as it was", id.Text)
		}
	}
	s.failed, s.failure = failed, before
	return own
}

// state is Get Attributes: the State of an object.
func (s *session) state(id string) (kmipkit.State, bool) {
	found, ok := s.attribute(id, kmipkit.TagState)
	if !ok {
		return 0, false
	}
	value, ok := found.AsEnumeration()
	if !ok {
		return 0, s.failWrong("Get Attributes(State) returned %s", itemLine(found))
	}
	return kmipkit.State(value), true
}

// expectState fails unless the object is in the expected state.
func (s *session) expectState(id string, expected kmipkit.State) bool {
	found, ok := s.state(id)
	if !ok {
		return false
	}
	return s.ensure(found == expected, "the State is %s, expected %s",
		enumName(kmipkit.TagState, uint32(found)), enumName(kmipkit.TagState, uint32(expected)))
}

// revoke is Revoke with this reason.
func (s *session) revoke(id string, code kmipkit.RevocationReasonCode) bool {
	return s.send("Revoke", &kmipkit.RevokeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		RevocationReason: kmipkit.Structure(kmipkit.TagRevocationReason,
			kmipkit.Enumeration(kmipkit.TagRevocationReasonCode, code),
			kmipkit.Text(kmipkit.TagRevocationMessage, "kmipkit interoperability test")),
	}, &kmipkit.RevokeResponse{})
}

// get is Get: the object.
func (s *session) get(id string) (*kmipkit.Item, bool) {
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id)}, got) {
		return nil, false
	}
	return got.Object, true
}

// kitKeyBlock is the key block of an object, or nil if it is one that has none.
func kitKeyBlock(object *kmipkit.Item) *kmipkit.Item {
	if object == nil {
		return nil
	}
	switch object.Tag {
	case kmipkit.TagPrivateKey, kmipkit.TagPublicKey, kmipkit.TagSymmetricKey, kmipkit.TagPGPKey,
		kmipkit.TagSecretData, kmipkit.TagSplitKey:
		return object.Child(kmipkit.TagKeyBlock)
	}
	return nil
}

// kitKeyMaterial is the Key Material of a key block that is not wrapped, or nil.
func kitKeyMaterial(block *kmipkit.Item) *kmipkit.Item {
	// A wrapped key has Key Wrapping Data, and its Key Value is not to be
	// read as key material.
	if block == nil || block.Child(kmipkit.TagKeyWrappingData) != nil {
		return nil
	}
	return block.Child(kmipkit.TagKeyValue).Child(kmipkit.TagKeyMaterial)
}

// keyBytes is the key (or secret) of an object as bytes, if its key
// material is a byte string that is not wrapped; false, recording nothing,
// if it is not.
func (s *session) keyBytes(object *kmipkit.Item) ([]byte, bool) {
	key, err := kmipkit.ObjectKeyBytes(object, s.version())
	if err != nil {
		return nil, false
	}
	if key == nil {
		return []byte{}, true
	}
	return key, true
}

// getBytes is Get: the bytes of a Symmetric Key.
func (s *session) getBytes(id string) ([]byte, bool) {
	return s.bytesOf(id, kmipkit.ObjectTypeSymmetricKey)
}

// bytesOf is Get: the bytes of an object, which must be of this type.
func (s *session) bytesOf(id string, expected kmipkit.ObjectType) ([]byte, bool) {
	object, ok := s.get(id)
	if !ok || !s.ensure(kitObjectType(object) == expected, "Get returned a %s, not a %s", describe(object),
		enumName(kmipkit.TagObjectType, uint32(expected))) {
		return nil, false
	}
	block := kitKeyBlock(object)
	if block == nil {
		return nil, s.failWrong("Get returned no key block")
	}
	return s.blockBytes(block)
}

// reKey is Re-key, with an Offset and Attributes if they are not nil: the new
// key, which must be another object.
func (s *session) reKey(old string, offset *uint32, attributes *kmipkit.Attributes) (string, bool) {
	answer := &kmipkit.ReKeyResponse{}
	if !s.send("Re-key", &kmipkit.ReKeyRequest{
		UniqueIdentifier: kmipkit.TextID(old),
		Offset:           offset,
		Attributes:       attributes,
	}, answer) {
		return "", false
	}
	s.track(answer.UniqueIdentifier.Text)
	return answer.UniqueIdentifier.Text, s.ensure(answer.UniqueIdentifier.Text != old,
		"Re-key returned the same Unique Identifier")
}

// getBlock is Get in a format (0: the server's choice): the key block.
func (s *session) getBlock(id string, format kmipkit.KeyFormatType) (*kmipkit.Item, bool) {
	got := &kmipkit.GetResponse{}
	if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id), KeyFormatType: format}, got) {
		return nil, false
	}
	block := kitKeyBlock(got.Object)
	if block == nil {
		return nil, s.failWrong("Get returned no key block: %s", describe(got.Object))
	}
	return block, true
}

// publicKeyInfo is the SubjectPublicKeyInfo of a public key, by whatever name
// this server gives it: a check that tries something else does not fail for a
// format.
//
// It is the format X.509 of KMIP, whose PKCS#8 is of private keys only. A
// server that refuses it is asked as Cosmian KMS calls it, and then for the key
// as it gives it when nobody says a format.
func (s *session) publicKeyInfo(id string) ([]byte, bool) {
	block, ok := s.getBlock(id, kmipkit.KeyFormatTypeX509)
	if !ok && !s.wasRefused() {
		return nil, false
	}
	if ok {
		return s.blockBytes(block)
	}
	refused := s.failure
	s.forgive()
	block, ok = s.getBlock(id, kmipkit.KeyFormatTypePKCS8)
	if ok {
		der, ok := s.blockBytes(block)
		if ok {
			s.note("the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP " +
				"has for private keys only")
		}
		return der, ok
	}
	if !s.wasRefused() {
		return nil, false
	}
	s.forgive()
	if block, ok = s.getBlock(id, 0); !ok {
		s.forgive()
		s.setFailure(refused)
		return nil, false
	}
	format := childEnumeration(block, kmipkit.TagKeyFormatType)
	s.note("the server refuses the public key in X.509: read as it gives it, %s",
		enumName(kmipkit.TagKeyFormatType, format))
	if kmipkit.KeyFormatType(format) != kmipkit.KeyFormatTypeRaw {
		key := s.publicOf(block)
		if key == nil {
			return nil, false
		}
		der, ok := localPublicKeyToDER(key)
		return der, s.localOK(ok)
	}
	raw, ok := s.blockBytes(block)
	if !ok {
		return nil, false
	}
	// A key of RFC 8410 by the algorithm its key block says, since one of
	// SLH-DSA has as many bytes, and a post-quantum one by how many there are.
	switch of := kmipkit.CryptographicAlgorithm(childEnumeration(block, kmipkit.TagCryptographicAlgorithm)); {
	case of == kmipkit.CryptographicAlgorithmEd25519 && len(raw) == 32:
		return append([]byte("\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00"), raw...), true
	case of == kmipkit.CryptographicAlgorithmEd448 && len(raw) == 57:
		return append([]byte("\x30\x43\x30\x05\x06\x03\x2B\x65\x71\x03\x3A\x00"), raw...), true
	case of == kmipkit.CryptographicAlgorithmECDH && len(raw) == 32:
		return append([]byte("\x30\x2A\x30\x05\x06\x03\x2B\x65\x6E\x03\x21\x00"), raw...), true
	case of == kmipkit.CryptographicAlgorithmECDH && len(raw) == 56:
		return append([]byte("\x30\x42\x30\x05\x06\x03\x2B\x65\x6F\x03\x39\x00"), raw...), true
	}
	for _, known := range spkiStarts {
		if known.length == len(raw) {
			return append([]byte(known.start), raw...), true
		}
	}
	return nil, s.failWrong("the public key came as %d bytes, of no known algorithm", len(raw))
}

// blockBytes is the byte-string key material of a key block; fails the
// check if it has none.
func (s *session) blockBytes(block *kmipkit.Item) ([]byte, bool) {
	material := kitKeyMaterial(block)
	format := childEnumeration(block, kmipkit.TagKeyFormatType)
	if material != nil && material.Type == kmipkit.ItemTypeByteString {
		value, _ := material.AsBytes()
		if value == nil {
			value = []byte{}
		}
		return value, true
	}
	if material != nil && kmipkit.KeyFormatType(format) == kmipkit.KeyFormatTypeTransparentSymmetricKey &&
		material.Child(kmipkit.TagKey) != nil {
		return childBytes(material, kmipkit.TagKey), true
	}
	what := "another structure"
	if material == nil {
		what = "nothing"
	}
	return nil, s.failWrong("the key block (%s) has no byte-string key material: %s",
		enumName(kmipkit.TagKeyFormatType, format), what)
}

// describe is what an object is, without its secrets, for messages.
func describe(object *kmipkit.Item) string {
	kind := enumName(kmipkit.TagObjectType, uint32(kitObjectType(object)))
	block := kitKeyBlock(object)
	if block == nil {
		return kind
	}
	wrapped := ""
	if block.Child(kmipkit.TagKeyWrappingData) != nil {
		wrapped = " (wrapped)"
	}
	return fmt.Sprintf("%s with a %s key block%s", kind,
		enumName(kmipkit.TagKeyFormatType, childEnumeration(block, kmipkit.TagKeyFormatType)), wrapped)
}

// ---- Reading what the library rejects --------------------------------------

// tolerable is a copy of an item of a response the library rejects, made
// readable.
//
// INTEROP (2026-12-08, Cosmian KMS 5.30.0)
// Change: a copy of an item of a response in which Short Unique Identifier
// sent as a Text String becomes a Byte String, and Protection Period,
// Rotate Interval and Rotate Offset sent as Long Integers become Intervals.
// Reason: Cosmian KMS sends them so, the library rejects the whole response
// (rightly), and the checks of Export and Get Attributes could not look at
// the rest of it. The variants "as the library reads it" of those checks
// record the rejection itself.
// Standard: KMIP 2.1 section 4.47 (Short Unique Identifier is a Byte
// String), 4.38, 4.63 and 4.66 (Interval).
//
// The attributes of a later KMIP version than the message's are left out
// too: the server has no business sending them, and the library rejects
// them.
func tolerable(item *kmipkit.Item, version kmipkit.Version) *kmipkit.Item {
	switch {
	case item.Type == kmipkit.ItemTypeStructure:
		copied := kmipkit.Structure(item.Tag)
		for _, child := range item.Items {
			// A tag the standard does not define at all (a vendor's) stays.
			if item.Tag == kmipkit.TagAttributes && tagDefined(child.Tag) && !child.Tag.InVersion(version) {
				continue
			}
			copied.Add(tolerable(child, version))
		}
		return copied
	case item.Type == kmipkit.ItemTypeTextString && item.Tag == kmipkit.TagShortUniqueIdentifier:
		return kmipkit.Bytes(item.Tag, []byte(item.Text))
	case item.Type == kmipkit.ItemTypeLongInteger && (item.Tag == kmipkit.TagProtectionPeriod ||
		item.Tag == kmipkit.TagRotateInterval || item.Tag == kmipkit.TagRotateOffset):
		interval := uint32(math.MaxUint32)
		if item.Number >= 0 && item.Number <= math.MaxUint32 {
			interval = uint32(item.Number)
		}
		return kmipkit.Interval(item.Tag, interval)
	}
	return item.Clone()
}

// tagDefined reports whether the specification names the tag (in any version).
func tagDefined(tag kmipkit.Tag) bool { return !strings.HasPrefix(tag.String(), "0x") }

// sendTolerant sends a request and gives the fields of the response
// payload as the server sent them (SendRaw), after tolerable has rewritten
// them. They arrive whole the flexible way too: a raw send never sets
// attributes apart.
func (s *session) sendTolerant(step string, request kmipkit.Request) (*kmipkit.Item, bool) {
	client := s.connection()
	if client == nil {
		return nil, false
	}
	sent, err := client.SendRaw(ctx, request, nil)
	if err != nil {
		if failure(err).ConnectionFailure {
			s.reconnect()
		}
		return nil, s.failStep(step, err)
	}
	return tolerable(sent, s.version()), true
}

// exported is what Export answered, read by export.
type exported struct {
	objectType       kmipkit.ObjectType
	uniqueIdentifier string
	hasIdentifier    bool
	object           *kmipkit.Item
	attributes       []*kmipkit.Item
}

// export is Export, read tolerantly (see sendTolerant): the check "Export
// as the library reads it" records what happens without that.
func (s *session) export(request *kmipkit.ExportRequest) (exported, bool) {
	payload, ok := s.sendTolerant("Export", request)
	if !ok {
		return exported{}, false
	}
	out := exported{objectType: kmipkit.ObjectType(childEnumeration(payload, kmipkit.TagObjectType))}
	out.uniqueIdentifier, out.hasIdentifier = childText(payload, kmipkit.TagUniqueIdentifier)
	if attributes := payload.Child(kmipkit.TagAttributes); attributes != nil {
		out.attributes = attributes.Items
	}
	// The object is the field that is a managed object.
	for _, field := range payload.Items {
		if kitObjectType(field) != 0 {
			out.object = field
		}
	}
	if out.object == nil {
		return out, s.failWrong("Export: the response has no object")
	}
	return out, true
}

// allAttributes is Get Attributes for every attribute, read tolerantly.
func (s *session) allAttributes(id string) ([]*kmipkit.Item, bool) {
	payload, ok := s.sendTolerant("Get Attributes",
		&kmipkit.GetAttributesRequest{UniqueIdentifier: kmipkit.TextID(id)})
	if !ok {
		return nil, false
	}
	if attributes := payload.Child(kmipkit.TagAttributes); attributes != nil {
		return attributes.Items, true
	}
	return nil, true
}
