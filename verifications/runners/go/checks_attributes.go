package main

// Attributes: for each one the server says it supports, whether a client
// can set it, read it back and find objects by it, or, for the ones only
// the server sets, whether the server sets it.
//
// The counterpart of verifications/runners/c/checks_attributes.c and
// verifications/runners/rust/src/checks/attributes.rs.
//
// An attribute is an item here (a tag, a type and a value or other items
// inside), where the Rust library has a type for each: the tables below say
// how to build each item, and two attributes are the same if their items
// are.

import (
	"fmt"
	"strings"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

const (
	// attributeLater is a date far in the future: 1 January 2100.
	attributeLater int64 = 4102444800
	// attributeEarlier is a date in the past: 14 November 2023.
	attributeEarlier int64 = 1700000000

	attributeCertificateName = "kmipkit-interop-attributes"

	// attributeOpaqueDataType is an extension value: the standard defines
	// no Opaque Data Type.
	attributeOpaqueDataType uint32 = 0x80000001
)

// ---- Reading attributes ----------------------------------------------------

// referenceTo is how to ask for an attribute: by its tag, or, for a vendor
// attribute, by the vendor and the name.
func referenceTo(attribute *kmipkit.Item) *kmipkit.Item {
	if attribute.Tag != kmipkit.TagAttribute {
		return makeReference(attribute.Tag)
	}
	return kmipkit.Structure(kmipkit.TagAttributeReference,
		attribute.Child(kmipkit.TagVendorIdentification).Clone(),
		attribute.Child(kmipkit.TagAttributeName).Clone())
}

// requestFor is the request of Get Attributes for one attribute.
func requestFor(id string, reference *kmipkit.Item) *kmipkit.GetAttributesRequest {
	return &kmipkit.GetAttributesRequest{
		UniqueIdentifier:    kmipkit.TextID(id),
		AttributeReferences: []*kmipkit.Item{reference},
	}
}

// readAttribute is Get Attributes: what the server returns for one reference.
func (s *session) readAttribute(id string, reference *kmipkit.Item) ([]*kmipkit.Item, bool) {
	answer := &kmipkit.GetAttributesResponse{}
	if !s.send("Get Attributes", requestFor(id, reference), answer) {
		return nil, false
	}
	return attributeArray(answer.Attributes), true
}

// hasAttribute reports whether the object has the attribute with the value
// the client gave it. The server may add what it computes (the count of
// Usage Limits).
func hasAttribute(found []*kmipkit.Item, expected *kmipkit.Item) bool {
	if expected.Tag == kmipkit.TagProtectionStorageMask {
		// KMIP 3.0, 4.50: the attribute records which of the requested
		// values were used, so any of them, and only them.
		asked, ok := expected.AsInteger()
		if !ok {
			return itemsContain(found, expected)
		}
		for _, mask := range found {
			value, ok := mask.AsInteger()
			if mask.Tag == kmipkit.TagProtectionStorageMask && ok && value != 0 && value&asked == value {
				return true
			}
		}
		return false
	}
	if expected.Tag != kmipkit.TagUsageLimits {
		return itemsContain(found, expected)
	}
	for _, limits := range found {
		if limits.Tag == kmipkit.TagUsageLimits &&
			itemEqual(limits.Child(kmipkit.TagUsageLimitsTotal), expected.Child(kmipkit.TagUsageLimitsTotal)) &&
			itemEqual(limits.Child(kmipkit.TagUsageLimitsUnit), expected.Child(kmipkit.TagUsageLimitsUnit)) {
			return true
		}
	}
	return false
}

func (s *session) expectAttribute(id string, expected *kmipkit.Item) bool {
	reference := referenceTo(expected)
	found, ok := s.readAttribute(id, reference)
	if !ok {
		if s.wasLibraryError() {
			// The library cannot read the response: say whether the value
			// is there, for the report, and keep the failure (the first
			// failure of an attempt is the one that counts, so reading
			// again does not change it).
			if payload, ok := s.sendTolerant("Get Attributes", requestFor(id, reference)); ok {
				var byHand []*kmipkit.Item
				if attributes := payload.Child(kmipkit.TagAttributes); attributes != nil {
					byHand = attributes.Items
				}
				value := "another"
				if hasAttribute(byHand, expected) {
					value = "the one that was set"
				}
				s.note("read by hand, accepting the server's encoding, the value is %s", value)
			}
		}
		return false
	}
	if len(found) == 0 {
		return s.failWrong("Get Attributes does not return the attribute")
	}
	return s.ensure(hasAttribute(found, expected), "Get Attributes returns %s", itemsLine(found))
}

// createWith is Create: an AES-256 key with this attribute.
func (s *session) createWith(attribute *kmipkit.Item) (string, bool) {
	attributes := kmipkit.NewAttributes().
		Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
		AddInteger(kmipkit.TagCryptographicLength, 256)
	// The server sets the Protection Storage Mask (KMIP 2.1, 4.44): the client
	// says in Protection Storage Masks which it takes, here each one of these.
	var masks []kmipkit.ProtectionStorageMask
	if attribute.Tag == kmipkit.TagProtectionStorageMask {
		masks = []kmipkit.ProtectionStorageMask{
			kmipkit.ProtectionStorageMaskSoftware, kmipkit.ProtectionStorageMaskHardware}
	} else {
		attributes.Add(attribute.Clone())
	}
	// A key has one Cryptographic Usage Mask: the one being tried, if that
	// is the attribute.
	if attribute.Tag != kmipkit.TagCryptographicUsageMask {
		attributes.Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage))
	}
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType:             kmipkit.ObjectTypeSymmetricKey,
		Attributes:             attributes,
		ProtectionStorageMasks: masks,
	}, created) {
		return "", false
	}
	s.track(created.UniqueIdentifier.Text)
	return created.UniqueIdentifier.Text, true
}

// optionalLine is "None" or "Some(...)": how the Rust verifier prints an
// attribute that may not be there.
func optionalLine(attribute *kmipkit.Item) string {
	if attribute == nil {
		return "None"
	}
	return fmt.Sprintf("Some(%s)", itemLine(attribute))
}

// ---- Attributes a client sets ------------------------------------------------

// valueKind is what kind of value an attribute of the table has.
type valueKind int

const (
	valueDate        valueKind = iota // number: seconds since 1970
	valueText                         // text
	valueBoolean                      // number: 0 or 1
	valueEnumeration                  // number
	valueInterval                     // number: seconds
	valueMask                         // number: the bits
	valueBuilt                        // a structure: build makes it
)

// settable is when a client may set an attribute.
type settable int

const (
	settableAlways settable = iota // when the object is created and later
	// settableAtCreation: only when the object is created. Its rules say
	// "Modifiable by client: No", and a server may count an Add Attribute
	// as a change of the value it set itself ("The server policy MAY
	// further restrict these attribute characteristics", Spec 2.1,
	// Attributes).
	settableAtCreation
)

type clientAttribute struct {
	row string
	// printed is the attribute as the Rust verifier prints it: the report
	// lists what was sent with it, and both reports are to say the same.
	printed  string
	tag      kmipkit.Tag
	kind     valueKind
	number   int64
	text     string
	build    func(s *session) *kmipkit.Item
	settable settable
}

func buildAlternativeName(*session) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagAlternativeName,
		kmipkit.Text(kmipkit.TagAlternativeNameValue, "kmipkit-interop-alternative"),
		kmipkit.Enumeration(kmipkit.TagAlternativeNameType,
			kmipkit.AlternativeNameTypeUninterpretedTextString))
}

func buildApplicationInformation(*session) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagApplicationSpecificInformation,
		kmipkit.Text(kmipkit.TagApplicationNamespace, "kmipkit-interop"),
		kmipkit.Text(kmipkit.TagApplicationData, "application data"))
}

func buildParameters(*session) *kmipkit.Item {
	return makeParameters(&cryptoParameters{
		BlockCipherMode: kmipkit.BlockCipherModeCBC,
		PaddingMethod:   kmipkit.PaddingMethodPKCS5,
	})
}

func buildLink(s *session) *kmipkit.Item {
	return s.makeLink(kmipkit.LinkTypeParentLink, "kmipkit-interop-parent")
}

func buildName(*session) *kmipkit.Item {
	return makeName("kmipkit-interop-named")
}

func buildRotateName(s *session) *kmipkit.Item {
	return rotateName(s, "kmipkit-interop-rotated")
}

func rotateName(s *session, value string) *kmipkit.Item {
	// A structure with a value and a type in KMIP 2.x, like Name; KMIP 3.0
	// made it a Text String.
	if s.version() == kmipkit.Version30 {
		return kmipkit.Text(kmipkit.TagRotateName, value)
	}
	return kmipkit.Structure(kmipkit.TagRotateName,
		kmipkit.Text(kmipkit.TagRotateNameValue, value),
		kmipkit.Enumeration(kmipkit.TagRotateNameType, kmipkit.RotateNameTypeUninterpretedTextString))
}

// byTheRuleOfTheServer is the value of an attribute for which the server
// has a rule of its own, in the flexible way; nil the standard way and for
// the others.
//
// INTEROP
// Date:     2026-12-08
// Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
// Change:   the flexible way, a Rotate Name is set with Add Attribute and
//
//	is the Unique Identifier of its object, instead of a name of
//	the suite's.
//
// Reason:   the server refuses any other Rotate Name: "rotate_name must
//
//	equal the key's UID".
//
// Standard: "The key management system MAY specify rules by which the
//
//	client creates valid rotate names. Clients are informed of such
//	rules by a mechanism that is not specified by this standard."
//	(Spec 2.1, Rotate Name). The standard way stays the first one
//	tried.
func byTheRuleOfTheServer(s *session, a *clientAttribute, id string) *kmipkit.Item {
	if a.tag != kmipkit.TagRotateName || s.way != wayFlexible {
		return nil
	}
	s.note("the Rotate Name is the Unique Identifier of the object: a rule of the server")
	return rotateName(s, id)
}

// makeUsageLimits is Usage Limits of total objects, with no count: the
// server keeps it.
func makeUsageLimits(total int64) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagUsageLimits,
		kmipkit.LongInteger(kmipkit.TagUsageLimitsTotal, total),
		kmipkit.Enumeration(kmipkit.TagUsageLimitsUnit, kmipkit.UsageLimitsUnitObject))
}

func buildUsageLimits(*session) *kmipkit.Item {
	return makeUsageLimits(1000)
}

func buildVendorAttribute(*session) *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagAttribute,
		kmipkit.Text(kmipkit.TagVendorIdentification, "kmipkit"),
		kmipkit.Text(kmipkit.TagAttributeName, "interop"),
		kmipkit.Text(kmipkit.TagAttributeValue, "a vendor value"))
}

var clientAttributes = []clientAttribute{
	{row: "Activation Date",
		printed:  "ActivationDate(4102444800)",
		tag:      kmipkit.TagActivationDate,
		kind:     valueDate,
		number:   attributeLater,
		settable: settableAlways},
	{row: "Alternative Name",
		printed: "AlternativeName(AlternativeName { value: \"kmipkit-interop-alternative\", " +
			"name_type: UninterpretedTextString })",
		tag:      kmipkit.TagAlternativeName,
		kind:     valueBuilt,
		build:    buildAlternativeName,
		settable: settableAlways},
	{row: "Application Specific Information",
		printed: "ApplicationSpecificInformation(ApplicationSpecificInformation { namespace: " +
			"\"kmipkit-interop\", data: Some(\"application data\") })",
		tag:      kmipkit.TagApplicationSpecificInformation,
		kind:     valueBuilt,
		build:    buildApplicationInformation,
		settable: settableAlways},
	{row: "Comment",
		printed:  "Comment(\"a comment by kmipkit-interop\")",
		tag:      kmipkit.TagComment,
		kind:     valueText,
		text:     "a comment by kmipkit-interop",
		settable: settableAlways},
	{row: "Contact Information",
		printed:  "ContactInformation(\"kmipkit-interop@example.com\")",
		tag:      kmipkit.TagContactInformation,
		kind:     valueText,
		text:     "kmipkit-interop@example.com",
		settable: settableAlways},
	{row: "Cryptographic Parameters",
		printed: "CryptographicParameters(CryptographicParameters { block_cipher_mode: Some(Cbc), " +
			"padding_method: Some(Pkcs5), hashing_algorithm: None, key_role_type: None, " +
			"digital_signature_algorithm: None, cryptographic_algorithm: None, random_iv: None, " +
			"iv_length: None, tag_length: None, fixed_field_length: None, " +
			"invocation_field_length: None, counter_length: None, initial_counter_value: None, " +
			"salt_length: None, mask_generator: None, mask_generator_hashing_algorithm: None, " +
			"p_source: None, trailer_field: None, kem_algorithm: None, deterministic: None, " +
			"context_string: None, input_key_material: None, internal: None, external_mu: None, " +
			"random: None })",
		tag:      kmipkit.TagCryptographicParameters,
		kind:     valueBuilt,
		build:    buildParameters,
		settable: settableAlways},
	{row: "Cryptographic Usage Mask",
		printed:  "CryptographicUsageMask(CryptographicUsageMask(20))",
		tag:      kmipkit.TagCryptographicUsageMask,
		kind:     valueMask,
		number:   int64(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskWrapKey),
		settable: settableAtCreation},
	{row: "Deactivation Date",
		printed:  "DeactivationDate(4102531200)",
		tag:      kmipkit.TagDeactivationDate,
		kind:     valueDate,
		number:   attributeLater + 86400,
		settable: settableAlways},
	{row: "Description",
		printed:  "Description(\"a description by kmipkit-interop\")",
		tag:      kmipkit.TagDescription,
		kind:     valueText,
		text:     "a description by kmipkit-interop",
		settable: settableAlways},
	{row: "Extractable",
		printed:  "Extractable(false)",
		tag:      kmipkit.TagExtractable,
		kind:     valueBoolean,
		number:   0,
		settable: settableAtCreation},
	{row: "Link",
		printed: "Link(Link { link_type: ParentLink, linked_object: " +
			"Id(\"kmipkit-interop-parent\") })",
		tag:      kmipkit.TagLink,
		kind:     valueBuilt,
		build:    buildLink,
		settable: settableAlways},
	{row: "Name",
		printed: "Name(Name { value: \"kmipkit-interop-named\", name_type: " +
			"UninterpretedTextString })",
		tag:      kmipkit.TagName,
		kind:     valueBuilt,
		build:    buildName,
		settable: settableAlways},
	{row: "NIST Key Type",
		printed:  "NistKeyType(SymmetricDataEncryptionKey)",
		tag:      kmipkit.TagNISTKeyType,
		kind:     valueEnumeration,
		number:   int64(kmipkit.NISTKeyTypeSymmetricDataEncryptionKey),
		settable: settableAtCreation},
	{row: "Object Group",
		printed:  "ObjectGroup(\"kmipkit-interop-group\")",
		tag:      kmipkit.TagObjectGroup,
		kind:     valueText,
		text:     "kmipkit-interop-group",
		settable: settableAlways},
	{row: "PKCS#12 Friendly Name",
		printed:  "Pkcs12FriendlyName(\"kmipkit-interop-friendly\")",
		tag:      kmipkit.TagPKCS12FriendlyName,
		kind:     valueText,
		text:     "kmipkit-interop-friendly",
		settable: settableAlways},
	{row: "Process Start Date",
		printed:  "ProcessStartDate(4102448400)",
		tag:      kmipkit.TagProcessStartDate,
		kind:     valueDate,
		number:   attributeLater + 3600,
		settable: settableAlways},
	{row: "Protect Stop Date",
		printed:  "ProtectStopDate(4102452000)",
		tag:      kmipkit.TagProtectStopDate,
		kind:     valueDate,
		number:   attributeLater + 7200,
		settable: settableAlways},
	{row: "Protection Level",
		printed:  "ProtectionLevel(High)",
		tag:      kmipkit.TagProtectionLevel,
		kind:     valueEnumeration,
		number:   int64(kmipkit.ProtectionLevelHigh),
		settable: settableAlways},
	{row: "Protection Period",
		printed:  "ProtectionPeriod(86400)",
		tag:      kmipkit.TagProtectionPeriod,
		kind:     valueInterval,
		number:   86400,
		settable: settableAlways},
	{row: "Protection Storage Mask",
		printed:  "ProtectionStorageMask(ProtectionStorageMask(3))",
		tag:      kmipkit.TagProtectionStorageMask,
		kind:     valueMask,
		number:   int64(kmipkit.ProtectionStorageMaskSoftware | kmipkit.ProtectionStorageMaskHardware),
		settable: settableAtCreation},
	{row: "Quantum Safe",
		printed:  "QuantumSafe(true)",
		tag:      kmipkit.TagQuantumSafe,
		kind:     valueBoolean,
		number:   1,
		settable: settableAlways},
	{row: "Rotate Automatic",
		printed:  "RotateAutomatic(true)",
		tag:      kmipkit.TagRotateAutomatic,
		kind:     valueBoolean,
		number:   1,
		settable: settableAtCreation},
	{row: "Rotate Interval",
		printed:  "RotateInterval(86400)",
		tag:      kmipkit.TagRotateInterval,
		kind:     valueInterval,
		number:   86400,
		settable: settableAlways},
	{row: "Rotate Name",
		printed: "RotateName(RotateName { value: \"kmipkit-interop-rotated\", name_type: " +
			"UninterpretedTextString })",
		tag:      kmipkit.TagRotateName,
		kind:     valueBuilt,
		build:    buildRotateName,
		settable: settableAlways},
	{row: "Rotate Offset",
		printed:  "RotateOffset(3600)",
		tag:      kmipkit.TagRotateOffset,
		kind:     valueInterval,
		number:   3600,
		settable: settableAlways},
	{row: "Sensitive",
		printed:  "Sensitive(true)",
		tag:      kmipkit.TagSensitive,
		kind:     valueBoolean,
		number:   1,
		settable: settableAlways},
	{row: "Usage Limits",
		printed:  "UsageLimits(UsageLimits { total: 1000, count: None, unit: Object })",
		tag:      kmipkit.TagUsageLimits,
		kind:     valueBuilt,
		build:    buildUsageLimits,
		settable: settableAtCreation},
	{row: "Vendor Attribute",
		printed: "Vendor(VendorAttribute { vendor_identification: \"kmipkit\", attribute_name: " +
			"\"interop\", attribute_value: Some(TextString(\"a vendor value\")) })",
		tag:      kmipkit.TagAttribute,
		kind:     valueBuilt,
		build:    buildVendorAttribute,
		settable: settableAlways},
}

// item is the item of an attribute of the table.
func (a *clientAttribute) item(s *session) *kmipkit.Item {
	switch a.kind {
	case valueDate:
		return kmipkit.DateTime(a.tag, time.Unix(a.number, 0))
	case valueText:
		return kmipkit.Text(a.tag, a.text)
	case valueBoolean:
		return kmipkit.Boolean(a.tag, a.number != 0)
	case valueEnumeration:
		return kmipkit.Enumeration(a.tag, uint32(a.number))
	case valueInterval:
		return kmipkit.Interval(a.tag, uint32(a.number))
	case valueMask:
		return kmipkit.Mask(a.tag, uint32(a.number))
	}
	return a.build(s)
}

func setWithCreate(a *clientAttribute) checkBody {
	return func(s *session) bool {
		attribute := a.item(s)
		id, ok := s.createWith(attribute)
		return ok && s.expectAttribute(id, attribute)
	}
}

func setOnAnExistingObject(a *clientAttribute) checkBody {
	return func(s *session) bool {
		attribute := a.item(s)
		id, ok := s.createAES(256, cipherUsage)
		if !ok {
			return false
		}
		if ruled := byTheRuleOfTheServer(s, a, id); ruled != nil {
			attribute = ruled
		}
		if !s.send("Add Attribute", &kmipkit.AddAttributeRequest{
			UniqueIdentifier: kmipkit.TextID(id),
			NewAttribute:     attribute,
		}, &kmipkit.AddAttributeResponse{}) {
			// A server may give every object the attribute when it is
			// created (Sensitive, false): there is then nothing to add,
			// and Modify Attribute is the operation.
			if s.refusalReason() != "Attribute Single Valued" {
				return false
			}
			s.forgive()
			s.note("the object had the attribute: set with Modify Attribute")
			if !s.send("Modify Attribute", &kmipkit.ModifyAttributeRequest{
				UniqueIdentifier: kmipkit.TextID(id),
				NewAttribute:     attribute,
			}, &kmipkit.ModifyAttributeResponse{}) {
				return false
			}
		}
		return s.expectAttribute(id, attribute)
	}
}

// locateByStorage: every object has a Protection Storage Mask, so that there is
// none without it: a key is found by the mask it has, and not by the other one.
func locateByStorage(s *session, attribute *kmipkit.Item) bool {
	id, ok := s.createWith(attribute)
	if !ok {
		return false
	}
	found, ok := s.readAttribute(id, referenceTo(attribute))
	if !ok {
		return false
	}
	its := itemsGet(found, kmipkit.TagProtectionStorageMask)
	if !s.ensure(its != nil, "Get Attributes does not return the attribute") ||
		!s.ensure(hasAttribute([]*kmipkit.Item{its}, attribute), "it has %s", itemLine(its)) {
		return false
	}
	has, _ := its.AsInteger()
	asked, _ := attribute.AsInteger()
	other := asked &^ has
	if other == 0 {
		// One that has both is not found by a third.
		other = int32(kmipkit.ProtectionStorageMaskOnProcessor)
	}
	for _, wanted := range []struct {
		mask  int32
		finds bool
		how   string
	}{{has, true, "does not find"}, {other, false, "finds"}} {
		located := &kmipkit.LocateResponse{}
		mask := kmipkit.Mask(kmipkit.TagProtectionStorageMask, kmipkit.ProtectionStorageMask(wanted.mask))
		if !s.send("Locate", &kmipkit.LocateRequest{Attributes: kmipkit.NewAttributes().Add(mask)}, located) {
			return false
		}
		there := false
		for _, each := range located.UniqueIdentifiers {
			there = there || each.Text == id
		}
		if !s.ensure(there == wanted.finds, "Locate by the Protection Storage Mask %d %s the key, which has %d",
			wanted.mask, wanted.how, has) {
			return false
		}
	}
	return true
}

func locateBy(a *clientAttribute) checkBody {
	return func(s *session) bool {
		attribute := a.item(s)
		if a.tag == kmipkit.TagProtectionStorageMask {
			return locateByStorage(s, attribute)
		}
		var with string
		var ok bool
		if a.tag == kmipkit.TagRotateName && s.way == wayFlexible {
			if with, ok = s.createAES(256, cipherUsage); !ok {
				return false
			}
			if ruled := byTheRuleOfTheServer(s, a, with); ruled != nil {
				attribute = ruled
			}
			ok = s.send("Add Attribute", &kmipkit.AddAttributeRequest{
				UniqueIdentifier: kmipkit.TextID(with),
				NewAttribute:     attribute,
			}, &kmipkit.AddAttributeResponse{})
		} else {
			with, ok = s.createWith(attribute)
		}
		if !ok {
			return false
		}
		without, ok := s.createAES(256, cipherUsage)
		if !ok {
			return false
		}
		located := &kmipkit.LocateResponse{}
		if !s.send("Locate", &kmipkit.LocateRequest{
			Attributes: kmipkit.NewAttributes().Add(attribute.Clone()),
		}, located) {
			return false
		}
		findsWith, findsWithout := false, false
		for _, found := range located.UniqueIdentifiers {
			if found.Text != "" && found.Text == with {
				findsWith = true
			}
			if found.Text != "" && found.Text == without {
				findsWithout = true
			}
		}
		if !s.ensure(findsWith, "Locate does not find the object (%d others found)",
			len(located.UniqueIdentifiers)) {
			return false
		}
		return s.ensure(!findsWithout, "Locate also finds the object that does not have the attribute")
	}
}

func setByTheClient(s *session) {
	for i := range clientAttributes {
		attribute := &clientAttributes[i]
		given := "the attribute " + attribute.printed
		then := "Create another without it; Locate (the attribute)"
		if attribute.tag == kmipkit.TagProtectionStorageMask {
			given = "Protection Storage Masks: Software, Hardware"
			then = "Get Attributes (the attribute); Locate (the attribute); " +
				"Locate (the other mask, which must not find it)"
		}
		sent := fmt.Sprintf("Create (AES-256, %s); Get Attributes (the attribute)", given)
		// [attributes/set-with-create]
		// The server keeps the attribute that the Create gives, and Get Attributes gives it back
		// with the same value.
		// It makes 28 checks: Activation Date | Alternative Name | Application Specific Information
		// | Comment | and more.
		// KMIP: Create (6.1.8); Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
		// It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
		// AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
		//   <Operation type="Enumeration" value="Create"/>
		//   <RequestPayload>
		//     <ObjectType type="Enumeration" value="SymmetricKey"/>
		//     <Attributes>
		//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
		//       <CryptographicLength type="Integer" value="256"/>
		//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
		//       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaAttribute, attribute.row, "set with Create and read back", sent,
			setWithCreate(attribute))

		if attribute.settable == settableAlways {
			sent = fmt.Sprintf("Create (AES-256); Add Attribute (%s), or Modify Attribute if the "+
				"object has it already; Get Attributes (the attribute)", attribute.printed)
			// [attributes/set-on-an-object]
			// An object that exists takes the attribute, or another value of it if it has one, and
			// Get Attributes gives it back.
			// It makes 22 checks: Activation Date | Alternative Name | Application Specific
			// Information | Comment | and more.
			// KMIP: Add Attribute (6.1.2); Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40
			// in 3.0).
			// It sends, in KMIP 2.1, for Activation Date (in the others change ActivationDate,
			// AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and
			// more):
			//   <Operation type="Enumeration" value="AddAttribute"/>
			//   <RequestPayload>
			//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
			//     <NewAttribute>
			//       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
			//     </NewAttribute>
			//   </RequestPayload>
			s.check(areaAttribute, attribute.row, "set on an existing object and read back", sent,
				setOnAnExistingObject(attribute))
		}

		variant := fmt.Sprintf("by %s", attribute.row)
		if attribute.row == "Name" {
			// Another check looks for a key by its name alone.
			variant += ", beside a key without it"
		}
		sent = fmt.Sprintf("Create (AES-256, %s); %s", given, then)
		// [operations/locate/by-attribute]
		// Of two keys, Locate finds the one that has the attribute, and not the other.
		// It makes 28 checks: by Activation Date | by Alternative Name | by Application Specific
		// Information | by Comment | and more.
		// KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
		// It sends, in KMIP 2.1, for by Activation Date (in the others change ActivationDate,
		// AlternativeName, AlternativeNameType, AlternativeNameValue, ApplicationData and more):
		//   <Operation type="Enumeration" value="Locate"/>
		//   <RequestPayload>
		//     <Attributes>
		//       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
		//     </Attributes>
		//   </RequestPayload>
		s.check(areaOperation, "Locate", variant, sent, locateBy(attribute))
	}
}

// ---- Attributes the server sets ----------------------------------------------

// fixture is the object on which an attribute the server sets is read.
type fixture int

const (
	fixtureNewKey            fixture = iota // a key just created
	fixtureActiveKey                        // a key created and activated
	fixtureCompromisedKey                   // a key revoked as compromised, with a Compromise Occurrence Date
	fixtureDestroyedKey                     // a key revoked and destroyed
	fixtureReplacementKey                   // the key that replaced another in Re-key
	fixtureECPrivateKey                     // the private key of an EC P-256 pair the server generated
	fixtureCertificate                      // a registered X.509 certificate
	fixtureIssuedCertificate                // a certificate the server issued with Certify
	fixtureOpaqueObject                     // a registered opaque object
	// A certificate the server issued with Certify of a public key it
	// holds, which the certificate links to.
	fixtureKeyCertificate
	// A symmetric key registered without its Key Value, which is kept
	// elsewhere: the only object KMIP says has Key Value Present, and the
	// one a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1).
	fixtureKeyWithoutValue
)

// keyValueLocation is where the Key Value of fixtureKeyWithoutValue is said
// to be.
func keyValueLocation() *kmipkit.Item {
	return kmipkit.Structure(kmipkit.TagKeyValueLocation,
		kmipkit.Text(kmipkit.TagKeyValueLocationValue, "kmipkit-interop-elsewhere"),
		kmipkit.Enumeration(kmipkit.TagKeyValueLocationType, kmipkit.KeyValueLocationTypeUninterpretedTextString))
}

func (f fixture) sent() string {
	switch f {
	case fixtureNewKey:
		return "Create (AES-256)"
	case fixtureActiveKey:
		return "Create (AES-256); Activate"
	case fixtureCompromisedKey:
		return "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)"
	case fixtureDestroyedKey:
		return "Create (AES-256); Activate; Revoke; Destroy"
	case fixtureReplacementKey:
		return "Create (AES-256); Activate; Re-key"
	case fixtureECPrivateKey:
		return "Create Key Pair (EC, P-256)"
	case fixtureCertificate:
		return "Register (Certificate, X.509, self-signed here)"
	case fixtureIssuedCertificate:
		return "Certify (a certificate the server issues)"
	case fixtureKeyCertificate:
		return "Certify (of a public key the server holds)"
	case fixtureOpaqueObject:
		return "Register (Opaque Object)"
	case fixtureKeyWithoutValue:
		return "Register (AES-256 key without its Key Value, with a Key Value Location)"
	}
	return ""
}

// revokeAsCompromised is Revoke: the key was compromised, at a date the
// server is told.
func (s *session) revokeAsCompromised(id string) bool {
	compromisedAt := attributeEarlier
	return s.send("Revoke", &kmipkit.RevokeRequest{
		UniqueIdentifier: kmipkit.TextID(id),
		RevocationReason: kmipkit.Structure(kmipkit.TagRevocationReason,
			kmipkit.Enumeration(kmipkit.TagRevocationReasonCode, kmipkit.RevocationReasonCodeKeyCompromise),
			kmipkit.Text(kmipkit.TagRevocationMessage, "kmipkit interoperability test")),
		CompromiseOccurrenceDate: &compromisedAt,
	}, &kmipkit.RevokeResponse{})
}

// make makes the object of a fixture on the server: the object, and the public
// key it must link to ("": none), if it is made with one.
func (f fixture) make(s *session) (id, public string, ok bool) {
	switch f {
	case fixtureECPrivateKey:
		return s.createKeyPair(kmipkit.CryptographicAlgorithmEC, 256, kmipkit.RecommendedCurveP256,
			kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)
	case fixtureKeyCertificate:
		// KMIP links the certificate to the public key it certifies (2.1,
		// 6.1.7): only if the server holds that key. A PKCS#10 request has
		// its key in it, which is no object of the server.
		id, _, public, ok = s.selfSigned(attributeCertificateName)
		return id, public, ok
	}
	id, ok = f.object(s)
	return id, "", ok
}

// object makes the fixtures that are one object.
func (f fixture) object(s *session) (string, bool) {
	switch f {
	case fixtureNewKey:
		return s.createAES(256, cipherUsage)
	case fixtureActiveKey:
		return s.activeAES(256, cipherUsage)
	case fixtureCompromisedKey:
		id, ok := s.activeAES(256, cipherUsage)
		return id, ok && s.revokeAsCompromised(id)
	case fixtureDestroyedKey:
		id, ok := s.activeAES(256, cipherUsage)
		if !ok || !s.revoke(id, kmipkit.RevocationReasonCodeCessationOfOperation) {
			return "", false
		}
		return id, s.send("Destroy", &kmipkit.DestroyRequest{UniqueIdentifier: kmipkit.TextID(id)},
			&kmipkit.DestroyResponse{})
	case fixtureReplacementKey:
		old, ok := s.activeAES(256, cipherUsage)
		if !ok {
			return "", false
		}
		return s.reKey(old, nil, nil)
	case fixtureCertificate:
		der, ok := localCertificate(localRSA(), attributeCertificateName)
		if !s.localOK(ok) {
			return "", false
		}
		return s.register(kmipkit.Structure(kmipkit.TagCertificate,
			kmipkit.Enumeration(kmipkit.TagCertificateType, kmipkit.CertificateTypeX509),
			kmipkit.Bytes(kmipkit.TagCertificateValue, der)), nil)
	case fixtureIssuedCertificate:
		return s.issued(attributeCertificateName)
	case fixtureOpaqueObject:
		return s.register(kmipkit.Structure(kmipkit.TagOpaqueObject,
			kmipkit.Enumeration(kmipkit.TagOpaqueDataType, attributeOpaqueDataType),
			kmipkit.Bytes(kmipkit.TagOpaqueDataValue, kitBytes(95, 64))), nil)
	case fixtureKeyWithoutValue:
		// A key block with no Key Value: the format, the algorithm and the
		// length, and nothing else.
		block := kmipkit.Structure(kmipkit.TagKeyBlock,
			kmipkit.Enumeration(kmipkit.TagKeyFormatType, kmipkit.KeyFormatTypeRaw),
			kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES),
			kmipkit.Integer(kmipkit.TagCryptographicLength, 256))
		return s.register(makeKey(kmipkit.TagSymmetricKey, block),
			kitKeyAttributes(kmipkit.CryptographicAlgorithmAES, 256, cipherUsage).Add(keyValueLocation()))
	}
	return "", false
}

// expectation says whether the value the server set is the one it must be.
// Each function is given an attribute that already has the tag asked for.
type expectation func(attribute *kmipkit.Item) bool

func isBoolean(attribute *kmipkit.Item, expected bool) bool {
	value, ok := attribute.AsBoolean()
	return ok && value == expected
}

func isEnumeration(attribute *kmipkit.Item, expected uint32) bool {
	value, ok := attribute.AsEnumeration()
	return ok && value == expected
}

func isTrue(attribute *kmipkit.Item) bool  { return isBoolean(attribute, true) }
func isFalse(attribute *kmipkit.Item) bool { return isBoolean(attribute, false) }

func isTheCertificateName(attribute *kmipkit.Item) bool {
	return attribute.Type == kmipkit.ItemTypeTextString && attribute.Text == attributeCertificateName
}

// isOver500: a certificate of an RSA-2048 key is longer than this.
func isOver500(attribute *kmipkit.Item) bool {
	length, ok := attribute.AsInteger()
	return ok && length > 500
}

func isX509(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.CertificateTypeX509))
}

func isTheDateGiven(attribute *kmipkit.Item) bool {
	date, ok := attribute.AsDateTime()
	return ok && date.Unix() == attributeEarlier
}

func isAES(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.CryptographicAlgorithmAES))
}

func isOnP256(attribute *kmipkit.Item) bool {
	return childEnumeration(attribute, kmipkit.TagRecommendedCurve) == uint32(kmipkit.RecommendedCurveP256)
}

func is256(attribute *kmipkit.Item) bool {
	length, ok := attribute.AsInteger()
	return ok && length == 256
}

func hasADigestValue(attribute *kmipkit.Item) bool {
	return len(childBytes(attribute, kmipkit.TagDigestValue)) > 0
}

func isASymmetricKeyFormat(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.KeyFormatTypeRaw)) ||
		isEnumeration(attribute, uint32(kmipkit.KeyFormatTypeTransparentSymmetricKey))
}

func isTheLocationGiven(attribute *kmipkit.Item) bool {
	return itemEqual(attribute, keyValueLocation())
}

func isSymmetricKey(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.ObjectTypeSymmetricKey))
}

func isTheOpaqueDataType(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, attributeOpaqueDataType)
}

func isKeyCompromise(attribute *kmipkit.Item) bool {
	return childEnumeration(attribute, kmipkit.TagRevocationReasonCode) ==
		uint32(kmipkit.RevocationReasonCodeKeyCompromise)
}

func isAtLeastOne(attribute *kmipkit.Item) bool {
	generation, ok := attribute.AsInteger()
	return ok && generation >= 1
}

func isActive(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.StateActive))
}

func isDestroyed(attribute *kmipkit.Item) bool {
	return isEnumeration(attribute, uint32(kmipkit.StateDestroyed)) ||
		isEnumeration(attribute, uint32(kmipkit.StateDestroyedCompromised))
}

type serverAttribute struct {
	row     string
	tag     kmipkit.Tag
	fixture fixture
	// expected is nil when any value will do.
	expected expectation
}

var serverAttributes = []serverAttribute{
	{"Activation Date", kmipkit.TagActivationDate, fixtureActiveKey, nil},
	{"Always Sensitive", kmipkit.TagAlwaysSensitive, fixtureNewKey, isFalse},
	{"Certificate Attributes", kmipkit.TagCertificateSubjectCN, fixtureCertificate, isTheCertificateName},
	{"Certificate Attributes", kmipkit.TagCertificateIssuerCN, fixtureCertificate, isTheCertificateName},
	{"Certificate Attributes", kmipkit.TagCertificateSubjectCN, fixtureIssuedCertificate, isTheCertificateName},
	{"Certificate Length", kmipkit.TagCertificateLength, fixtureCertificate, isOver500},
	{"Certificate Length", kmipkit.TagCertificateLength, fixtureIssuedCertificate, nil},
	{"Certificate Type", kmipkit.TagCertificateType, fixtureIssuedCertificate, isX509},
	{"Digital Signature Algorithm", kmipkit.TagDigitalSignatureAlgorithm, fixtureIssuedCertificate, nil},
	{"X.509 Certificate Identifier", kmipkit.TagX509CertificateIdentifier, fixtureIssuedCertificate, nil},
	{"X.509 Certificate Issuer", kmipkit.TagX509CertificateIssuer, fixtureIssuedCertificate, nil},
	{"X.509 Certificate Subject", kmipkit.TagX509CertificateSubject, fixtureIssuedCertificate, nil},
	{"Link", kmipkit.TagLink, fixtureKeyCertificate, nil},
	{"Certificate Type", kmipkit.TagCertificateType, fixtureCertificate, isX509},
	{"Compromise Date", kmipkit.TagCompromiseDate, fixtureCompromisedKey, nil},
	{"Compromise Occurrence Date", kmipkit.TagCompromiseOccurrenceDate, fixtureCompromisedKey, isTheDateGiven},
	{"Cryptographic Algorithm", kmipkit.TagCryptographicAlgorithm, fixtureNewKey, isAES},
	{"Cryptographic Domain Parameters", kmipkit.TagCryptographicDomainParameters, fixtureECPrivateKey, isOnP256},
	{"Cryptographic Length", kmipkit.TagCryptographicLength, fixtureNewKey, is256},
	{"Deactivation Date", kmipkit.TagDeactivationDate, fixtureDestroyedKey, nil},
	{"Destroy Date", kmipkit.TagDestroyDate, fixtureDestroyedKey, nil},
	{"Digest", kmipkit.TagDigest, fixtureNewKey, hasADigestValue},
	{"Digital Signature Algorithm", kmipkit.TagDigitalSignatureAlgorithm, fixtureCertificate, nil},
	{"Extractable", kmipkit.TagExtractable, fixtureNewKey, isTrue},
	{"Fresh", kmipkit.TagFresh, fixtureNewKey, isTrue},
	{"Initial Date", kmipkit.TagInitialDate, fixtureNewKey, nil},
	{"Key Format Type", kmipkit.TagKeyFormatType, fixtureNewKey, isASymmetricKeyFormat},
	{"Key Value Location", kmipkit.TagKeyValueLocation, fixtureKeyWithoutValue, isTheLocationGiven},
	{"Key Value Present", kmipkit.TagKeyValuePresent, fixtureKeyWithoutValue, isFalse},
	{"Last Change Date", kmipkit.TagLastChangeDate, fixtureNewKey, nil},
	{"Lease Time", kmipkit.TagLeaseTime, fixtureNewKey, nil},
	{"Link", kmipkit.TagLink, fixtureECPrivateKey, nil},
	{"Never Extractable", kmipkit.TagNeverExtractable, fixtureNewKey, isFalse},
	{"Object Type", kmipkit.TagObjectType, fixtureNewKey, isSymmetricKey},
	{"Opaque Data Type", kmipkit.TagOpaqueDataType, fixtureOpaqueObject, isTheOpaqueDataType},
	{"Original Creation Date", kmipkit.TagOriginalCreationDate, fixtureNewKey, nil},
	{"Random Number Generator", kmipkit.TagRandomNumberGenerator, fixtureNewKey, nil},
	{"Revocation Reason", kmipkit.TagRevocationReason, fixtureCompromisedKey, isKeyCompromise},
	{"Rotate Date", kmipkit.TagRotateDate, fixtureReplacementKey, nil},
	{"Rotate Generation", kmipkit.TagRotateGeneration, fixtureReplacementKey, isAtLeastOne},
	{"Rotate Latest", kmipkit.TagRotateLatest, fixtureReplacementKey, isTrue},
	{"Sensitive", kmipkit.TagSensitive, fixtureNewKey, isFalse},
	{"State", kmipkit.TagState, fixtureActiveKey, isActive},
	{"State", kmipkit.TagState, fixtureDestroyedKey, isDestroyed},
	{"Unique Identifier", kmipkit.TagUniqueIdentifier, fixtureNewKey, nil},
	{"X.509 Certificate Identifier", kmipkit.TagX509CertificateIdentifier, fixtureCertificate, nil},
	{"X.509 Certificate Issuer", kmipkit.TagX509CertificateIssuer, fixtureCertificate, nil},
	{"X.509 Certificate Subject", kmipkit.TagX509CertificateSubject, fixtureCertificate, nil},
}

func setByTheServerBody(wanted *serverAttribute) checkBody {
	return func(s *session) bool {
		// Before making an object a server may refuse to make.
		if !wanted.tag.InVersion(s.version()) {
			s.setFailure(outcome{kind: outcomeNotInVersion, text: fmt.Sprintf(
				"not in this version: %s does not exist in KMIP %s", wanted.tag, versionLabel(s.version()))})
			return false
		}
		id, public, ok := wanted.fixture.make(s)
		if !ok {
			return false
		}
		found, ok := s.readAttribute(id, makeReference(wanted.tag))
		if !ok {
			return false
		}
		attribute := itemsGet(found, wanted.tag)
		if attribute == nil {
			// Lease Time need not have a value ("SHALL always have a
			// value: No"): a server that gives no leases has none, and
			// what it answers to Obtain Lease says so.
			if wanted.tag == kmipkit.TagLeaseTime &&
				!s.send("Obtain Lease", &kmipkit.ObtainLeaseRequest{UniqueIdentifier: kmipkit.TextID(id)},
					&kmipkit.ObtainLeaseResponse{}) {
				return false
			}
			return s.failWrong("Get Attributes does not return the attribute")
		}
		s.note("the server's value: %s", itemLine(attribute))
		if wanted.tag == kmipkit.TagLink && public != "" &&
			!s.ensure(itemsContain(found, s.makeLink(kmipkit.LinkTypePublicKeyLink, public)),
				"no Public Key Link to the public key: %s", itemsLine(found)) {
			return false
		}
		if wanted.tag == kmipkit.TagUniqueIdentifier {
			text, ok := itemText(attribute)
			if !s.ensure(ok && text == id, "the attribute is %s", itemLine(attribute)) {
				return false
			}
		}
		if wanted.expected == nil {
			return true
		}
		// In KMIP 3.0 Revoke leaves the object Compromised whatever the
		// reason (6.1.51), and State only for a compromise (4.67).
		compromised := wanted.tag == kmipkit.TagState &&
			isEnumeration(attribute, uint32(kmipkit.StateDestroyedCompromised))
		return s.ensure(wanted.expected(attribute) && (!compromised || s.version() >= kmipkit.Version30),
			"the attribute is %s", itemLine(attribute))
	}
}

func setByTheServer(s *session) {
	for i := range serverAttributes {
		attribute := &serverAttributes[i]
		// The name of a standard tag is always known.
		name := attribute.tag.String()
		made := attribute.fixture.sent()
		variant := fmt.Sprintf("set by the server: %s after %s", name, made)
		sent := fmt.Sprintf("%s; Get Attributes (%s)", made, name)
		// [attributes/set-by-the-server]
		// The server sets the attribute by itself after that operation, with the value that KMIP
		// says it has then.
		// It makes 48 checks: Activation Date: set by the server: Activation Date after Create
		// (AES-256); Activate | Always Sensitive: set by the server: Always Sensitive after Create
		// (AES-256) | Certificate Attributes: set by the server: Certificate Subject CN after
		// Register (Certificate, X.509, self-signed here) | Certificate Attributes: set by the
		// server: Certificate Issuer CN after Register (Certificate, X.509, self-signed here) | and
		// more.
		// KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
		// It sends, in KMIP 2.1, for Activation Date: set by the server: Activation Date after
		// Create (AES-256); Activate (in the others change AttributeReference):
		//   <Operation type="Enumeration" value="GetAttributes"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <AttributeReference type="Enumeration" value="ActivationDate"/>
		//   </RequestPayload>
		s.check(areaAttribute, attribute.row, variant, sent, setByTheServerBody(attribute))
	}
}

// ---- Special cases -------------------------------------------------------------

// rotateNameAsText: the attribute goes as an item the library does not
// check (Attributes.AddRaw): a Rotate Name written as KMIP 3.0 writes it,
// a Text String, in a message of a version where it is a structure or does
// not exist.
func rotateNameAsText(s *session) bool {
	const value = "kmipkit-interop-rotated"
	if s.version() == kmipkit.Version20 {
		s.setFailure(outcome{kind: outcomeNotInVersion,
			text: "not in this version: Rotate Name does not exist in KMIP 2.0"})
		return false
	}
	created := &kmipkit.CreateResponse{}
	if !s.send("Create", &kmipkit.CreateRequest{
		ObjectType: kmipkit.ObjectTypeSymmetricKey,
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256).
			AddRaw(kmipkit.Text(kmipkit.TagRotateName, value)).
			Add(kmipkit.Mask(kmipkit.TagCryptographicUsageMask, cipherUsage)),
	}, created) {
		return false
	}
	s.track(created.UniqueIdentifier.Text)
	id := created.UniqueIdentifier.Text
	// Read by hand: the library would refuse the answer for the same reason.
	payload, ok := s.sendTolerant("Get Attributes", requestFor(id, makeReference(kmipkit.TagRotateName)))
	if !ok {
		return false
	}
	found := false
	for _, field := range payload.Items {
		name := field.Child(kmipkit.TagRotateName)
		if name != nil && name.Type == kmipkit.ItemTypeTextString && name.Text == value {
			found = true
		}
	}
	return s.ensure(found, "Get Attributes returns %s", itemLine(payload))
}

func archiveDate(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	if !s.send("Archive", &kmipkit.ArchiveRequest{UniqueIdentifier: kmipkit.TextID(id)},
		&kmipkit.ArchiveResponse{}) {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagArchiveDate)
	if !ok {
		return false
	}
	return s.ensure(found != nil, "Get Attributes does not return the attribute")
}

func shortIdentifierAsRead(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagShortUniqueIdentifier)
	if !ok {
		return false
	}
	return s.ensure(found != nil && found.Type == kmipkit.ItemTypeByteString && len(found.Bytes) > 0,
		"Get Attributes returns %s", optionalLine(found))
}

// quoted is bytes as text between quotes, for a note; what is not printable
// ASCII is written as \xNN.
func quoted(bytes []byte) string {
	var out strings.Builder
	out.WriteString("\"")
	for _, b := range bytes {
		switch {
		case b == '"' || b == '\\':
			out.WriteByte('\\')
			out.WriteByte(b)
		case b >= 0x20 && b < 0x7F:
			out.WriteByte(b)
		default:
			fmt.Fprintf(&out, "\\x%02x", b)
		}
	}
	out.WriteString("\"")
	return out.String()
}

func shortIdentifierByHand(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	payload, ok := s.sendTolerant("Get Attributes",
		requestFor(id, makeReference(kmipkit.TagShortUniqueIdentifier)))
	if !ok {
		return false
	}
	attributes := payload.Child(kmipkit.TagAttributes)
	var first *kmipkit.Item
	if attributes != nil && len(attributes.Items) > 0 {
		first = attributes.Items[0]
	}
	if first == nil || first.Tag != kmipkit.TagShortUniqueIdentifier || first.Type != kmipkit.ItemTypeByteString {
		return s.failWrong("Get Attributes returns %s", itemLine(attributes))
	}
	identifier := first.Bytes
	s.note("%d bytes: %s", len(identifier), quoted(identifier))
	return s.ensure(len(identifier) > 0, "the Short Unique Identifier is empty")
}

// refusedInTheClear: Get must not return the key value in the clear, where it
// returns that of an ordinary key.
func (s *session) refusedInTheClear(id string) bool {
	ordinary, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	if _, ok := s.getBytes(ordinary); !ok {
		return false
	}
	if object, ok := s.get(id); ok {
		return s.failWrong("Get returns %s", describe(object))
	}
	if !s.wasRefused() {
		return false
	}
	s.note("Get is refused with %s", s.refusalReason())
	s.forgive()
	return true
}

// protectedKey is Create with one Boolean attribute; then either Get must
// be refused (thenRead 0) or the attribute thenRead must be true.
func protectedKey(createdWith kmipkit.Tag, value bool, thenRead kmipkit.Tag) checkBody {
	return func(s *session) bool {
		id, ok := s.createWith(kmipkit.Boolean(createdWith, value))
		if !ok {
			return false
		}
		if thenRead == 0 {
			return s.refusedInTheClear(id)
		}
		found, ok := s.attribute(id, thenRead)
		if !ok {
			return false
		}
		return s.ensure(found != nil && isTrue(found), "Get Attributes returns %s", optionalLine(found))
	}
}

func freshAfterGet(s *session) bool {
	id, ok := s.createAES(256, cipherUsage)
	if !ok {
		return false
	}
	if _, ok := s.get(id); !ok {
		return false
	}
	found, ok := s.attribute(id, kmipkit.TagFresh)
	if !ok {
		return false
	}
	return s.ensure(found != nil && isFalse(found), "Get Attributes returns %s", optionalLine(found))
}

func usageLimitsCount(s *session) bool {
	id, ok := s.createWith(makeUsageLimits(2))
	if !ok || !s.activate(id) {
		return false
	}
	encrypt := func(nonce byte) bool {
		return s.send("Encrypt", &kmipkit.EncryptRequest{
			UniqueIdentifier:        kmipkit.TextID(id),
			CryptographicParameters: gcm(),
			Data:                    kmipkit.DataBytes(kitBytes(96, 16)),
			IVCounterNonce:          kitBytes(nonce, 12),
		}, &kmipkit.EncryptResponse{})
	}
	if !encrypt(97) || !encrypt(98) {
		return false
	}
	third := encrypt(99)
	refusal := s.failure
	s.forgive()
	found, ok := s.attribute(id, kmipkit.TagUsageLimits)
	if !ok {
		return false
	}
	s.note("after three uses: %s", optionalLine(found))
	if third {
		return s.failWrong("a key limited to two uses encrypted three times")
	}
	s.setFailure(refusal)
	if !s.wasRefused() {
		return false
	}
	s.note("the third Encrypt is refused with %s", s.refusalReason())
	s.forgive()
	// 2.1 §4.59: the count is of the uses that remain.
	count, ok := found.Child(kmipkit.TagUsageLimitsCount).AsLongInteger()
	return s.ensure(ok && count == 0, "the Usage Limits Count is not 0 after the two uses")
}

func activationDateInThePast(s *session) bool {
	id, ok := s.createWith(kmipkit.DateTime(kmipkit.TagActivationDate, time.Unix(attributeEarlier, 0)))
	return ok && s.expectState(id, kmipkit.StateActive)
}

func specialCases(s *session) {
	// [attributes/rotate-name]
	// The server takes a Rotate Name written as a text, and gives it back.
	// KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Rotate Name", "written as a Text String, as KMIP 3.0 writes it",
		"Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read "+
			"by hand",
		rotateNameAsText)

	// [attributes/archive-date]
	// A key that was archived has the date of it.
	// KMIP: Archive (6.1.4); Archive Date (4.5).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Archive"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Archive Date", "set by the server: Archive Date after Archive",
		"Create (AES-256); Archive; Get Attributes (Archive Date)", archiveDate)

	// [attributes/short-unique-identifier/set-by-the-server-as-the-library]
	// The key has a Short Unique Identifier, as bytes, which the library reads.
	// KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Short Unique Identifier", "set by the server, as the library reads it",
		"Create (AES-256); Get Attributes (Short Unique Identifier)", shortIdentifierAsRead)
	// [attributes/short-unique-identifier/set-by-the-server-accepting-a-text]
	// The key has a Short Unique Identifier, and it is not empty, though it comes as text where
	// KMIP has bytes.
	// KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Short Unique Identifier",
		"set by the server, accepting a Text String where the standard has a Byte String",
		"Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by "+
			"hand",
		shortIdentifierByHand)

	// [attributes/sensitive]
	// Get refuses a key that was made Sensitive, when it is not asked for wrapped, and gives one
	// that was not.
	// KMIP: Sensitive (4.48 in 2.0, 4.55 in 2.1, 4.61 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
	// in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Sensitive type="Boolean" value="true"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Sensitive", "a sensitive key is not returned in the clear",
		"Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of "+
			"the first, which must fail", protectedKey(kmipkit.TagSensitive, true, 0))
	// [attributes/always-sensitive]
	// A key that was made Sensitive is Always Sensitive.
	// KMIP: Always Sensitive (4.3).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Always Sensitive", "true for a key created sensitive",
		"Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
		protectedKey(kmipkit.TagSensitive, true, kmipkit.TagAlwaysSensitive))
	// [attributes/extractable]
	// Get refuses a key that was made not Extractable, and gives one that was not.
	// KMIP: Extractable (4.23 in 2.0 and 2.1, 4.26 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25 in
	// 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <Extractable type="Boolean" value="false"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Extractable", "a key that is not extractable is not returned",
		"Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of "+
			"the first, which must fail", protectedKey(kmipkit.TagExtractable, false, 0))
	// [attributes/never-extractable]
	// A key that was made not Extractable is Never Extractable.
	// KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="NeverExtractable"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Never Extractable", "true for a key created not extractable",
		"Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
		protectedKey(kmipkit.TagExtractable, false, kmipkit.TagNeverExtractable))

	// [attributes/fresh]
	// Fresh is false once a Get has given the key.
	// KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="GetAttributes"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <AttributeReference type="Enumeration" value="Fresh"/>
	//   </RequestPayload>
	s.check(areaAttribute, "Fresh", "false once the key has been returned",
		"Create (AES-256); Get; Get Attributes (Fresh)", freshAfterGet)
	// [attributes/usage-limits]
	// A key for two objects encrypts two and refuses the third, and its count goes down.
	// KMIP: Usage Limits (4.52 in 2.0, 4.59 in 2.1, 4.69 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
	// 6.1.23 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <UsageLimits>
	//         <UsageLimitsTotal type="LongInteger" value="2"/>
	//         <UsageLimitsUnit type="Enumeration" value="Object"/>
	//       </UsageLimits>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Usage Limits", "the count goes down with use",
		"Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, "+
			"IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)",
		usageLimitsCount)
	// [attributes/activation-date]
	// A key made with an Activation Date that is past is Active at once.
	// KMIP: Activation Date (4.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Create"/>
	//   <RequestPayload>
	//     <ObjectType type="Enumeration" value="SymmetricKey"/>
	//     <Attributes>
	//       <CryptographicAlgorithm type="Enumeration" value="AES"/>
	//       <CryptographicLength type="Integer" value="256"/>
	//       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
	//       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
	//     </Attributes>
	//   </RequestPayload>
	s.check(areaAttribute, "Activation Date", "a date in the past at Create makes the key Active",
		"Create (AES-256, Activation Date in the past); Get Attributes (State)",
		activationDateInThePast)
}

func checksAttributes(s *session) {
	setByTheClient(s)
	setByTheServer(s)
	specialCases(s)
	keyDigests(s)
}

// keyDigests are the Digest of the keys the server makes: it is calculated on
// the Key Material (2.1 §4.21, 3.0 §4.24), and says that two copies are one key.
func keyDigests(s *session) {
	for _, one := range []struct {
		variant   string
		algorithm kmipkit.CryptographicAlgorithm
		bits      int32
		private   bool
	}{
		{"AES-256", kmipkit.CryptographicAlgorithmAES, 256, false},
		{"RSA-2048, the private key", kmipkit.CryptographicAlgorithmRSA, 2048, true},
		{"RSA-2048, the public key", kmipkit.CryptographicAlgorithmRSA, 2048, false},
		{"EC P-256, the private key", kmipkit.CryptographicAlgorithmEC, 256, true},
		{"EC P-256, the public key", kmipkit.CryptographicAlgorithmEC, 256, false},
	} {
		makes := "Create Key Pair"
		if one.algorithm == kmipkit.CryptographicAlgorithmAES {
			makes = "Create"
		}
		// [attributes/digest-of-the-key-material]
		// The Digest that the server says of a key is the hash of its Key Material in the format
		// that the Digest names.
		// It makes 5 checks: AES-256 | RSA-2048, the private key | RSA-2048, the public key | EC
		// P-256, the private key | and more.
		// KMIP: Digest (4.21 in 2.0 and 2.1, 4.24 in 3.0).
		// It sends, in KMIP 2.1, for AES-256:
		//   <Operation type="Enumeration" value="GetAttributes"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <AttributeReference type="Enumeration" value="Digest"/>
		//   </RequestPayload>
		s.check(areaAttribute, "Digest: of the Key Material", one.variant,
			makes+"; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with "+
				"OpenSSL",
			func(s *session) bool {
				var id string
				var ok bool
				if one.algorithm == kmipkit.CryptographicAlgorithmAES {
					id, ok = s.createAES(one.bits, cipherUsage)
				} else {
					var curve kmipkit.RecommendedCurve
					if one.algorithm == kmipkit.CryptographicAlgorithmEC {
						curve = kmipkit.RecommendedCurveP256
					}
					var private, public string
					private, public, ok = s.createKeyPair(one.algorithm, one.bits, curve, signUsage, verifyUsage)
					id = public
					if one.private {
						id = private
					}
				}
				return ok && s.digestsAreOfTheKey(id)
			})
	}
}

func (s *session) digestsAreOfTheKey(id string) bool {
	digests, ok := s.attributes(id, kmipkit.TagDigest)
	if !ok {
		return false
	}
	compared := 0
	for _, digest := range digests {
		if digest.Tag != kmipkit.TagDigest || digest.Child(kmipkit.TagDigestValue) == nil {
			continue
		}
		said := childEnumeration(digest, kmipkit.TagKeyFormatType)
		got := &kmipkit.GetResponse{}
		if !s.send("Get", &kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID(id),
			KeyFormatType: kmipkit.KeyFormatType(said)}, got) {
			return false
		}
		block := got.Object.Child(kmipkit.TagKeyBlock)
		material := block.Child(kmipkit.TagKeyValue).Child(kmipkit.TagKeyMaterial)
		if !s.ensure(material != nil, "Get returned no Key Material") {
			return false
		}
		bytes, isBytes := material.AsBytes()
		if !isBytes {
			// A structure: what is hashed is its TTLV.
			var err error
			if bytes, err = kmipkit.Encode(material, kmipkit.EncodingTTLV); err != nil {
				return s.failWrong("%v", err)
			}
		}
		hash := childEnumeration(digest, kmipkit.TagHashingAlgorithm)
		right, known := localHashed(kmipkit.HashingAlgorithm(hash), bytes)
		if !known {
			continue
		}
		format := func(value uint32) string {
			if value == 0 {
				return "no format"
			}
			return enumName(kmipkit.TagKeyFormatType, value)
		}
		if !s.ensure(bytesEqual(childBytes(digest, kmipkit.TagDigestValue), right),
			"the Digest is not the %s of the Key Material in %s, and says that it is of %s",
			enumName(kmipkit.TagHashingAlgorithm, hash), format(childEnumeration(block, kmipkit.TagKeyFormatType)),
			format(said)) {
			return false
		}
		compared++
	}
	return compared > 0 || s.failNotRun("the server gives no Digest that can be compared")
}
