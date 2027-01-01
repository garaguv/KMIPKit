package kmipkit

/*
#include "kmipkit.h"
*/
import "C"

import (
	"strconv"
	"strings"
)

// Profile is a server profile: one product at one version, whose settings
// the library keeps (docs/profiles.md): built into the library, or loaded
// from a file at run time (LoadProfile). It is chosen once, for a
// connection (Options.Profile); what the connection's options or a call
// say explicitly comes before it.
//
// A program that talks to several servers makes one client for each, with
// that server's profile, and sends the same calls to all of them: it never
// asks which server it is talking to.
type Profile struct {
	_ struct{}

	// Product is the product, as people call it: "Cosmian KMS" (any case),
	// or its Name, "cosmian_kms". FindProfile and Profiles give the first.
	Product string
	// Version is the version of the product: "5.30.0".
	Version string
}

// FindProfile is the profile of product at version, if the library has
// one, built in or loaded, with the product as the library names it
// ("Cosmian KMS" for "cosmian_kms"). A product it has no profile for, a
// version not written major.minor.patch, or a version the profile was not
// prepared for, is an error of kind StatusInvalidArgument
// that names the products or the versions it knows, and suggests the
// nearest older version for the program to ask for explicitly: a newer
// server may have fixed what a profile works around, or broken something
// else, and the library does not guess.
func FindProfile(product, version string) (*Profile, error) {
	a := newArena()
	defer a.free()
	cProduct, cVersion := a.cText(product), a.cText(version)
	if a.err != nil {
		return nil, a.err
	}
	var found *C.kmip_profile
	var failure *C.kmip_error
	if status := C.kmip_profile_find(cProduct, cVersion, &found, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return profileOf(found), nil
}

// Profiles are every profile the library has: one per product and version
// it was prepared for, those built in first, then those loaded, in the
// order they were loaded. For a program that lists them or shows what each
// sets and why (Entries). Each call reads the list again: a profile loaded
// since the last one is in it.
func Profiles() []*Profile {
	count := int(C.kmip_profile_count())
	profiles := make([]*Profile, 0, count)
	for index := range count {
		if found := C.kmip_profile_at(C.size_t(index)); found != nil {
			profiles = append(profiles, profileOf(found))
		}
	}
	return profiles
}

// LoadProfile loads the profile in the file at path (in the format of
// docs/profiles/format.md) for the rest of the program, and gives it at
// version ("1.2.0"). From then on FindProfile, Profiles, Options.Profile,
// Client.DetectProfile and the hints know it, as they know the built-in
// ones; it is never freed nor changed. The same profile loaded again is
// the one loaded first, and the file of a built-in profile gives the
// built-in one.
//
// The file is checked as strictly as a built-in profile is: it is refused,
// with an error of kind StatusInvalidArgument whose message names the
// file, the line, the column and the key, if it is not in the format, if
// it sets what a profile never sets (TLS, credentials, the server's
// address, IdentifierCheck, KeepUnreadAnswer), if it says something else
// than a profile the library has for the same product and version (but for
// a built-in one that sets nothing: the one loaded wins), or if
// the program has loaded as many as it may (256 files). A version the file
// was not prepared for is an error too, and leaves the profile loaded at
// the versions it has. Safe from any goroutine.
func LoadProfile(path, version string) (*Profile, error) {
	a := newArena()
	defer a.free()
	cPath, cVersion := a.cText(path), a.cText(version)
	if a.err != nil {
		return nil, a.err
	}
	var loaded *C.kmip_profile
	var failure *C.kmip_error
	if status := C.kmip_profile_load_file(cPath, cVersion, &loaded, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return profileOf(loaded), nil
}

// ParseProfile loads a profile from its text, as LoadProfile does from a
// file, and gives it at version: for a program that keeps its profiles
// elsewhere than in files.
func ParseProfile(text, version string) (*Profile, error) {
	a := newArena()
	defer a.free()
	cText, cVersion := a.cText(text), a.cText(version)
	if a.err != nil {
		return nil, a.err
	}
	var loaded *C.kmip_profile
	var failure *C.kmip_error
	if status := C.kmip_profile_load_text(cText, cVersion, &loaded, &failure); status != C.KMIP_STATUS_OK {
		return nil, newError(status, failure)
	}
	return profileOf(loaded), nil
}

// LoadProfileFile loads the profile in the file at path, as LoadProfile
// does, without giving it at a version: FindProfile finds it afterwards,
// at each version it was prepared for.
func LoadProfileFile(path string) error {
	a := newArena()
	defer a.free()
	cPath := a.cText(path)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_profile_load_file(cPath, nil, nil, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// LoadProfileText loads a profile from its text, as LoadProfileFile does
// from a file.
func LoadProfileText(text string) error {
	a := newArena()
	defer a.free()
	cText := a.cText(text)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_profile_load_text(cText, nil, nil, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

// ValidateProfile checks the text of a profile as LoadProfileText would,
// without loading it: nil, or an error of kind StatusInvalidArgument that
// says where (the line, the column, the key) and what is wrong. It does not
// compare it with the profiles the library has.
func ValidateProfile(text string) error {
	a := newArena()
	defer a.free()
	cText := a.cText(text)
	if a.err != nil {
		return a.err
	}
	var failure *C.kmip_error
	if status := C.kmip_profile_validate(cText, &failure); status != C.KMIP_STATUS_OK {
		return newError(status, failure)
	}
	return nil
}

func profileOf(profile *C.kmip_profile) *Profile {
	return &Profile{
		Product: goText(C.kmip_profile_product(profile)),
		Version: goText(C.kmip_profile_version(profile)),
	}
}

// known is the library's profile p names, or nil if it has none.
func (p Profile) known() *C.kmip_profile {
	a := newArena()
	defer a.free()
	cProduct, cVersion := a.cText(p.Product), a.cText(p.Version)
	if a.err != nil {
		return nil
	}
	var found *C.kmip_profile
	if C.kmip_profile_find(cProduct, cVersion, &found, nil) != C.KMIP_STATUS_OK {
		return nil
	}
	return found
}

// String is the product and its version: "Cosmian KMS 5.30.0".
func (p Profile) String() string { return p.Product + " " + p.Version }

// Name is the product in lower case with _ between its words, which
// FindProfile also accepts, and the name of the profile's function in Rust
// if it is built in: "cosmian_kms". "" for a profile the library does not
// have (one made by hand: FindProfile says why).
func (p Profile) Name() string {
	found := p.known()
	if found == nil {
		return ""
	}
	return goText(C.kmip_profile_name(found))
}

// Source is where what the profile sets was measured: the source of its
// file, as its author wrote it (for Cosmian KMS, the reports of its
// verification). "" for a profile the library does not have.
func (p Profile) Source() string {
	found := p.known()
	if found == nil {
		return ""
	}
	return goText(C.kmip_profile_source(found))
}

// BuiltIn is true for a profile built into the library, false for one
// loaded at run time (LoadProfile) and for one the library does not have.
func (p Profile) BuiltIn() bool {
	found := p.known()
	return found != nil && bool(C.kmip_profile_built_in(found))
}

// Identifies is how a server says, in its answer to Query, that it is the
// product of the profile: what Client.DetectProfile compares. Nil if the
// profile does not say (it cannot be detected), or if the library does not
// have it.
func (p Profile) Identifies() *ProfileIdentity {
	found := p.known()
	if found == nil {
		return nil
	}
	identity := C.kmip_profile_identity{size: C.sizeof_kmip_profile_identity}
	if !C.kmip_profile_identifies(found, &identity) {
		return nil
	}
	return &ProfileIdentity{
		VendorIdentification: goText(identity.vendor_identification),
		ServerName:           goText(identity.server_name),
		ProductName:          goText(identity.product_name),
		VersionFrom:          VersionFrom(identity.version_from),
	}
}

// ProfileIdentity is how a server says it is the product of a profile, in
// its answer to Query (Profile.Identifies). Each text is compared whole,
// without regard to ASCII case.
type ProfileIdentity struct {
	_ struct{}

	// VendorIdentification is the Vendor Identification the server gives:
	// "cosmian".
	VendorIdentification string
	// ServerName is the Server Name of its Server Information, or "" if
	// the profile does not compare it: "Cosmian KMS".
	ServerName string
	// ProductName is the Product Name of its Server Information, or "" if
	// the profile does not compare it.
	ProductName string
	// VersionFrom is where the answer has the version of the product.
	VersionFrom VersionFrom
}

// VersionFrom is where a server's answer to Query has the version of its
// product (ProfileIdentity.VersionFrom).
type VersionFrom uint32

// VersionFromServerVersion: the Server Version of Server Information,
// major.minor.patch.
const VersionFromServerVersion VersionFrom = C.KMIP_VERSION_FROM_SERVER_VERSION

// Vendor is the product whose extensions a connection with this profile is
// told, at the profile's version, as Options.Vendors would; nil if the
// library has no extensions of the product, or does not have the profile.
func (p Profile) Vendor() *Vendor {
	found := p.known()
	if found == nil {
		return nil
	}
	product := goText(C.kmip_profile_vendor(found))
	if product == "" {
		return nil
	}
	vendor := &Vendor{Product: product}
	parts := strings.Split(p.Version, ".")
	if len(parts) == 3 {
		var numbers [3]uint16
		for n, part := range parts {
			number, err := strconv.ParseUint(part, 10, 16)
			if err != nil {
				return vendor
			}
			numbers[n] = uint16(number)
		}
		vendor.Versioned = true
		vendor.Major, vendor.Minor, vendor.Patch = numbers[0], numbers[1], numbers[2]
	}
	return vendor
}

// Entries are the settings the profile sets, each with why: the note the
// library keeps with it. Nil for a profile the library does not have.
func (p Profile) Entries() []ProfileEntry {
	found := p.known()
	if found == nil {
		return nil
	}
	count := int(C.kmip_profile_entry_count(found))
	entries := make([]ProfileEntry, 0, count)
	for index := range count {
		entry := C.kmip_profile_entry_at(found, C.size_t(index))
		if entry == nil {
			continue
		}
		setting := goText(entry.setting)
		entries = append(entries, ProfileEntry{
			Setting: setting,
			Value:   settingValue(setting, uint32(entry.value)),
			Since:   goText(entry.since),
			Until:   goText(entry.until),
			Note: ProfileNote{
				Date:     goText(entry.date),
				Change:   goText(entry.change),
				Reason:   goText(entry.reason),
				Standard: goText(entry.standard),
				Tested:   goText(entry.tested),
			},
		})
	}
	return entries
}

// Settings are what the profile sets, 0 where it says nothing; the zero
// Settings for a profile the library does not have.
func (p Profile) Settings() Settings {
	found := p.known()
	if found == nil {
		return Settings{}
	}
	settings := C.kmip_settings{size: C.sizeof_kmip_settings}
	if status := C.kmip_profile_settings(found, &settings, nil); status != C.KMIP_STATUS_OK {
		return Settings{}
	}
	return settingsFromC(&settings)
}

// Negotiation is what the profile says of the agreement on the version of
// KMIP; 0 if it says nothing, or if the library does not have the profile.
func (p Profile) Negotiation() Negotiation {
	found := p.known()
	if found == nil {
		return 0
	}
	return Negotiation(C.kmip_profile_negotiation(found))
}

// ProfileEntry is one setting of a profile, with why the profile sets it.
type ProfileEntry struct {
	_ struct{}

	// Setting is the setting, as docs/profiles.md and the tables of the
	// profiles name it: "mask_names", "negotiation"...
	Setting string
	// Value is the value the profile gives it, as the constant of the
	// setting's own type: MaskNamesNumber (a MaskNames),
	// NegotiationUnreadableIsRefusal (a Negotiation)...
	Value any
	// Since is the first version of the product that needs it: "5.30.0".
	Since string
	// Until is the last version that needs it, or "" if the later ones the
	// profile knows need it too.
	Until string
	// Note says why.
	Note ProfileNote
}

// ProfileNote is why a profile sets a setting: the fields of the INTEROP
// note the library keeps with it (docs/interop.md).
type ProfileNote struct {
	_ struct{}

	// Date is when the behaviour of the server was observed, YYYY-MM-DD.
	Date string
	// Change is what the client does with the setting that it would not do
	// without.
	Change string
	// Reason is what the server does, as observed.
	Reason string
	// Standard is what the specification or the KMIP Profiles say, with
	// the section.
	Standard string
	// Tested is what shows it: the test that shows what the setting does
	// without the server, or the request that measured it.
	Tested string
}

// settingValue is the number of a setting as the constant of its type.
func settingValue(setting string, value uint32) any {
	switch setting {
	case "tag_names":
		return TagNames(value)
	case "enumeration_names":
		return EnumerationNames(value)
	case "mask_names":
		return MaskNames(value)
	case "extension_names":
		return ExtensionNames(value)
	case "json_numbers":
		return JSONNumbers(value)
	case "json_date_times":
		return JSONDateTimes(value)
	case "structure_types":
		return StructureTypes(value)
	case "xml_namespace":
		return XMLNamespace(value)
	case "text_reading":
		return TextReading(value)
	case "unreadable_attributes":
		return UnreadableAttributes(value)
	case "negotiation":
		return Negotiation(value)
	case "identifier_check":
		return IdentifierCheck(value)
	}
	// A setting newer than this binding: its number.
	return value
}

// Settings are the settings of a connection, a call or a profile as one
// value, each 0 when it says nothing about it: the next level decides (a
// call, then the connection, then its profile, then the standard:
// docs/profiles.md). Each is the field of Options and CallOptions of the
// same name. For a program that reads them from its configuration, gives
// them to Options, CallOptions or a Batch (SetSettings), or changes a
// connected client (Client.SetSettings). Negotiation is not here: it
// belongs to the connection, and is agreed once, when it opens.
// KeepUnreadAnswer is for diagnosing, not for a server: no profile sets it,
// nor IdentifierCheck.
type Settings struct {
	_ struct{}

	// TagNames says how the tags of KMIP are written in JSON and XML.
	TagNames TagNames
	// EnumerationNames says how enumeration values are written.
	EnumerationNames EnumerationNames
	// MaskNames says how masks are written in JSON and XML.
	MaskNames MaskNames
	// ExtensionNames says how a vendor's items are written in JSON and XML.
	ExtensionNames ExtensionNames
	// JSONNumbers says how numbers are written in JSON.
	JSONNumbers JSONNumbers
	// JSONDateTimes says how Date-Time values are written in JSON.
	JSONDateTimes JSONDateTimes
	// StructureTypes says whether structures are written with their type.
	StructureTypes StructureTypes
	// XMLNamespace says whether an XML message is in KMIP's namespace.
	XMLNamespace XMLNamespace
	// TextReading says how strictly a response in JSON or XML is read.
	TextReading TextReading
	// UnreadableAttributes says what to do with an attribute of a response
	// that cannot be read.
	UnreadableAttributes UnreadableAttributes
	// KeepUnreadAnswer is how many bytes of an answer that cannot be read
	// the error keeps (Error.UnreadAnswer), at most UnreadAnswerMax: 0 says
	// nothing; negative keeps nothing, which a call uses to turn off what
	// the connection says, and which Client.Settings reads back for a
	// connection told to keep nothing. It can hold secrets: for diagnosing
	// a server only.
	KeepUnreadAnswer int
	// IdentifierCheck says whether a response must be about the object its
	// request named. No profile sets it.
	IdentifierCheck IdentifierCheck
}

// either is first, or second where first says nothing (0).
func either[T ~uint32 | ~int](first, second T) T {
	if first != 0 {
		return first
	}
	return second
}

// Or is s, and fallback for what s does not say:
// call.Or(connection) is what a call uses.
func (s Settings) Or(fallback Settings) Settings {
	return Settings{
		TagNames:             either(s.TagNames, fallback.TagNames),
		EnumerationNames:     either(s.EnumerationNames, fallback.EnumerationNames),
		MaskNames:            either(s.MaskNames, fallback.MaskNames),
		ExtensionNames:       either(s.ExtensionNames, fallback.ExtensionNames),
		JSONNumbers:          either(s.JSONNumbers, fallback.JSONNumbers),
		JSONDateTimes:        either(s.JSONDateTimes, fallback.JSONDateTimes),
		StructureTypes:       either(s.StructureTypes, fallback.StructureTypes),
		XMLNamespace:         either(s.XMLNamespace, fallback.XMLNamespace),
		TextReading:          either(s.TextReading, fallback.TextReading),
		UnreadableAttributes: either(s.UnreadableAttributes, fallback.UnreadableAttributes),
		KeepUnreadAnswer:     either(s.KeepUnreadAnswer, fallback.KeepUnreadAnswer),
		IdentifierCheck:      either(s.IdentifierCheck, fallback.IdentifierCheck),
	}
}

// Naming is how a client with these settings writes and reads JSON and XML, the
// standard for what they do not say: for an item (EncodeNaming) or a listener
// (ListenerOptions.Naming) that should do as the client does. vendors are the
// products whose names are understood (Naming.Vendors), which are not in the
// settings. From 1.6.0 on.
func (s Settings) Naming(vendors ...string) *Naming {
	return &Naming{
		Vendors:                 vendors,
		VendorNames:             s.ExtensionNames == ExtensionNamesByName,
		HexadecimalEnumerations: s.EnumerationNames == EnumerationNamesHexadecimal,
		HexadecimalTags:         s.TagNames == TagNamesHexadecimal,
		MaskNumbers:             s.MaskNames == MaskNamesNumber,
		HexadecimalNumbers:      s.JSONNumbers == JSONNumbersHexadecimal,
		HexadecimalDateTimes:    s.JSONDateTimes == JSONDateTimesHexadecimal,
		StructureTypes:          s.StructureTypes == StructureTypesWritten,
		XMLNamespace:            s.XMLNamespace == XMLNamespaceWritten,
		StrictReading:           s.TextReading == TextReadingStrict,
	}
}

// SetSettings sets the fields of the options that s says, over what they
// said; what s does not say (0) stays.
func (o *Options) SetSettings(s Settings) {
	now := s.Or(Settings{TagNames: o.TagNames, EnumerationNames: o.EnumerationNames, MaskNames: o.MaskNames, ExtensionNames: o.ExtensionNames,
		JSONNumbers: o.JSONNumbers, JSONDateTimes: o.JSONDateTimes, StructureTypes: o.StructureTypes, XMLNamespace: o.XMLNamespace, TextReading: o.TextReading,
		UnreadableAttributes: o.UnreadableAttributes, KeepUnreadAnswer: o.KeepUnreadAnswer, IdentifierCheck: o.IdentifierCheck})
	o.TagNames, o.EnumerationNames, o.MaskNames, o.ExtensionNames = now.TagNames,
		now.EnumerationNames, now.MaskNames, now.ExtensionNames
	o.JSONNumbers, o.JSONDateTimes, o.StructureTypes, o.XMLNamespace = now.JSONNumbers,
		now.JSONDateTimes, now.StructureTypes, now.XMLNamespace
	o.TextReading, o.UnreadableAttributes = now.TextReading, now.UnreadableAttributes
	o.KeepUnreadAnswer, o.IdentifierCheck = now.KeepUnreadAnswer, now.IdentifierCheck
}

// SetSettings sets the fields of the call that s says, over what they
// said; what s does not say (0) stays.
func (o *CallOptions) SetSettings(s Settings) {
	now := s.Or(Settings{TagNames: o.TagNames, EnumerationNames: o.EnumerationNames, MaskNames: o.MaskNames, ExtensionNames: o.ExtensionNames,
		JSONNumbers: o.JSONNumbers, JSONDateTimes: o.JSONDateTimes, StructureTypes: o.StructureTypes, XMLNamespace: o.XMLNamespace, TextReading: o.TextReading,
		UnreadableAttributes: o.UnreadableAttributes, KeepUnreadAnswer: o.KeepUnreadAnswer, IdentifierCheck: o.IdentifierCheck})
	o.TagNames, o.EnumerationNames, o.MaskNames, o.ExtensionNames = now.TagNames,
		now.EnumerationNames, now.MaskNames, now.ExtensionNames
	o.JSONNumbers, o.JSONDateTimes, o.StructureTypes, o.XMLNamespace = now.JSONNumbers,
		now.JSONDateTimes, now.StructureTypes, now.XMLNamespace
	o.TextReading, o.UnreadableAttributes = now.TextReading, now.UnreadableAttributes
	o.KeepUnreadAnswer, o.IdentifierCheck = now.KeepUnreadAnswer, now.IdentifierCheck
}

// SetSettings sets the fields of the batch that s says, over what they
// said; what s does not say (0) stays.
func (b *Batch) SetSettings(s Settings) {
	now := s.Or(Settings{TagNames: b.TagNames, EnumerationNames: b.EnumerationNames, MaskNames: b.MaskNames, ExtensionNames: b.ExtensionNames,
		JSONNumbers: b.JSONNumbers, JSONDateTimes: b.JSONDateTimes, StructureTypes: b.StructureTypes, XMLNamespace: b.XMLNamespace, TextReading: b.TextReading,
		UnreadableAttributes: b.UnreadableAttributes, KeepUnreadAnswer: b.KeepUnreadAnswer, IdentifierCheck: b.IdentifierCheck})
	b.TagNames, b.EnumerationNames, b.MaskNames, b.ExtensionNames = now.TagNames,
		now.EnumerationNames, now.MaskNames, now.ExtensionNames
	b.JSONNumbers, b.JSONDateTimes, b.StructureTypes, b.XMLNamespace = now.JSONNumbers,
		now.JSONDateTimes, now.StructureTypes, now.XMLNamespace
	b.TextReading, b.UnreadableAttributes = now.TextReading, now.UnreadableAttributes
	b.KeepUnreadAnswer, b.IdentifierCheck = now.KeepUnreadAnswer, now.IdentifierCheck
}

// settingsToC writes s as the library takes it.
func settingsToC(s Settings) C.kmip_settings {
	return C.kmip_settings{
		size:                  C.sizeof_kmip_settings,
		tag_names:             C.uint32_t(s.TagNames),
		enumeration_names:     C.uint32_t(s.EnumerationNames),
		mask_names:            C.uint32_t(s.MaskNames),
		extension_names:       C.uint32_t(s.ExtensionNames),
		json_numbers:          C.uint32_t(s.JSONNumbers),
		json_date_times:       C.uint32_t(s.JSONDateTimes),
		structure_types:       C.uint32_t(s.StructureTypes),
		xml_namespace:         C.uint32_t(s.XMLNamespace),
		text_reading:          C.uint32_t(s.TextReading),
		unreadable_attributes: C.uint32_t(s.UnreadableAttributes),
		keep_unread_answer:    C.int64_t(s.KeepUnreadAnswer),
		identifier_check:      C.uint32_t(s.IdentifierCheck),
	}
}

// settingsFromC reads settings the library filled.
func settingsFromC(c *C.kmip_settings) Settings {
	return Settings{
		TagNames:             TagNames(c.tag_names),
		EnumerationNames:     EnumerationNames(c.enumeration_names),
		MaskNames:            MaskNames(c.mask_names),
		ExtensionNames:       ExtensionNames(c.extension_names),
		JSONNumbers:          JSONNumbers(c.json_numbers),
		JSONDateTimes:        JSONDateTimes(c.json_date_times),
		StructureTypes:       StructureTypes(c.structure_types),
		XMLNamespace:         XMLNamespace(c.xml_namespace),
		TextReading:          TextReading(c.text_reading),
		UnreadableAttributes: UnreadableAttributes(c.unreadable_attributes),
		KeepUnreadAnswer:     int(c.keep_unread_answer),
		IdentifierCheck:      IdentifierCheck(c.identifier_check),
	}
}
