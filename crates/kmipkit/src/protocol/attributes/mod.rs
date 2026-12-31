//! Attributes: the typed properties of managed objects.
//!
//! [`Attribute`] has one variant per attribute of the specification's *Object
//! Attributes* chapter (KMIP 2.0, 2.1 and 3.0 together), declared in one table
//! in this file: a line per attribute, giving its Rust value, how it is
//! encoded and the name of the method of [`WithAttributes`] that adds it. An attribute travels as an item with the attribute's own tag, for
//! instance inside an *Attributes* structure.
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::attributes::{Attribute, Name};
//! use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, Tag};
//!
//! let attributes = vec![
//!     Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
//!     Attribute::CryptographicLength(256),
//!     Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT),
//!     Attribute::Name(Name::new("backup key")),
//! ];
//! let tree = Attribute::encode_all(Tag::Attributes, &attributes, Version::V2_1)?;
//! assert_eq!(Attribute::decode_all(&tree, Tag::Attributes, Version::V2_1)?, attributes);
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```
//!
//! # Versions
//!
//! Whether an attribute exists in a version comes from the generated tables
//! (its tag's `VersionSet`): writing or reading *Object Group* in a 3.0
//! message, or *Public Key Link* in a 2.1 one, is
//! [`Error::NotInVersion`](super::Error::NotInVersion). Three attributes change
//! encoding instead, and their types handle it:
//!
//! | Attribute | 2.0, 2.1 | 3.0 |
//! |---|---|---|
//! | [`Name`], [`RotateName`] | structure (value and type) | Text String |
//! | *Unique Identifier* ([`Identifier`]) | Text String | Identifier |
//! | Links | one [`Link`] attribute with a *Link Type* | one attribute per kind of link |
//!
//! # Attributes this library does not know
//!
//! A vendor attribute in the standard *Attribute* structure is
//! [`Attribute::Vendor`]: [`WithAttributes::vendor_attribute`] adds one and
//! [`VendorAttribute::find`] reads the value of one. Any other item this library has no variant for (an
//! attribute of a newer KMIP version, or a vendor's own tag) is kept whole as
//! [`Attribute::Other`], so that one unknown attribute does not prevent
//! reading the rest.

mod presets;
mod structures;

pub use structures::{
    AlternativeName, ApplicationSpecificInformation, CryptographicDomainParameters,
    CryptographicParameters, DeactivationReason, Digest, KeyValueLocation, Link, Name,
    RevocationReason, RngParameters, RotateName, UsageLimits, VendorAttribute, VendorAttributeName,
    X509CertificateIdentifier, X509CertificateIssuer, X509CertificateSubject,
};

use super::fields::{self, Item, Reader, Result, Writer};
use super::layout::{
    BitMask, Boolean, ByteString, DateTime, Encoding, Enumerate, ExtensionEnumeration, Integer,
    Interval, LongInteger, TextString, Typed,
};
use super::{Enumerated, Identifier};
use crate::Version;
use crate::codec::Hidden;
use crate::spec::{self, Tag};
use crate::ttlv::{Ttlv, Value};
use structures::Pointer;

// --- The attributes ---------------------------------------------------------------

/// Declares [`Attribute`] and [`WithAttributes`]:
/// `Variant(Rust value) = Encoding => method`. The variant has the name of
/// the attribute's tag in [`Tag`]; the method is that name in snake case.
macro_rules! attributes {
    ($( $(#[$doc:meta])* $name:ident($value:ty) = $encoding:ty => $method:ident, )*) => {
        /// One attribute of a managed object.
        ///
        /// See the [module documentation](self).
        #[derive(Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Attribute {
            $( $(#[$doc])* $name($value), )*
            /// A vendor attribute, in the standard *Attribute* structure.
            Vendor(VendorAttribute),
            /// An item this library has no variant for, kept as received.
            Other(Ttlv),
        }

        // A raw item may be a key: of its bytes, only how many.
        impl ::std::fmt::Debug for Attribute {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                match self {
                    $( Attribute::$name(value) => f.debug_tuple(stringify!($name)).field(value).finish(), )*
                    Attribute::Vendor(vendor) => f.debug_tuple("Vendor").field(vendor).finish(),
                    Attribute::Other(item) => {
                        let item = Hidden(::std::slice::from_ref(item));
                        f.debug_tuple("Other").field(&item).finish()
                    }
                }
            }
        }

        /// Something attributes are added to: a list of attributes, or a
        /// client call whose request has one. It has a method for each
        /// attribute, which adds it:
        ///
        /// ```
        /// use kmipkit::protocol::attributes::{Attribute, WithAttributes};
        /// use kmipkit::spec::CryptographicAlgorithm;
        ///
        /// let attributes = Vec::new()
        ///     .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        ///     .cryptographic_length(256)
        ///     .extractable(false);
        /// assert_eq!(attributes[1], Attribute::CryptographicLength(256));
        /// ```
        ///
        /// Each method is the same as [`attribute`](WithAttributes::attribute)
        /// with the [`Attribute`] variant of the same name, and takes
        /// whatever converts into its value (a `&str` for a `String`, an
        /// enumeration value for an `Enumerated`...).
        pub trait WithAttributes: Sized {
            /// Adds an attribute: one of KMIP, or an item of a vendor (a
            /// [`Ttlv`], built from a tag of [`vendors`](crate::vendors) or
            /// by hand, or a structure of a vendor such as
            /// [`cosmian::CertificateAttributes`](crate::vendors::cosmian::CertificateAttributes)),
            /// which is [`Attribute::Other`] and is sent as it is.
            fn attribute(self, attribute: impl Into<Attribute>) -> Self;

            /// Adds a vendor attribute, by its vendor, its name and its
            /// value: `vendor_attribute(("example", "tier"), "gold")`, or
            /// `vendor_attribute(cosmian::Attribute::RequestedValidityDays, 365)`
            /// with the names of a product ([`VendorAttribute::new`]).
            fn vendor_attribute(
                self,
                name: impl Into<VendorAttributeName>,
                value: impl Into<crate::ttlv::Value>,
            ) -> Self {
                self.attribute(VendorAttribute::new(name, value))
            }

            $(
                $(#[$doc])*
                fn $method(self, value: impl Into<$value>) -> Self {
                    self.attribute(Attribute::$name(value.into()))
                }
            )*
        }

        impl Attribute {
            /// The tag this attribute is written with.
            pub fn tag(&self) -> crate::ttlv::TagId {
                match self {
                    $( Attribute::$name(_) => Tag::$name.into(), )*
                    Attribute::Vendor(_) => Tag::Attribute.into(),
                    Attribute::Other(item) => item.tag,
                }
            }

            /// Writes the attribute as one item. Fails if the attribute, or a
            /// value in it, does not exist in `version`.
            pub fn encode(&self, version: Version) -> Result<Ttlv> {
                match self {
                    $( Attribute::$name(value) => {
                        // First, so that the error names the attribute.
                        fields::check_version(Tag::$name, version)?;
                        <$encoding as Encoding>::encode(value, Tag::$name, version)
                    } )*
                    Attribute::Vendor(vendor) => vendor.encode(Tag::Attribute, version),
                    Attribute::Other(item) => Ok(item.clone()),
                }
            }

            /// Reads an attribute from one item. Fails if the attribute does
            /// not exist in `version` or is not encoded as that version
            /// defines.
            pub fn decode(item: &Ttlv, version: Version) -> Result<Attribute> {
                let Some(tag) = item.tag.known() else {
                    return Ok(Attribute::Other(item.clone()));
                };
                fields::check_version(tag, version)?;
                match tag {
                    $( Tag::$name => <$encoding as Encoding>::decode(item, tag, version).map(Attribute::$name), )*
                    Tag::Attribute => VendorAttribute::decode(item, tag, version).map(Attribute::Vendor),
                    _ => Ok(Attribute::Other(item.clone())),
                }
            }
        }
    };
}

/// An item of a vendor, or any item, as an attribute: [`Attribute::Other`],
/// sent as it is.
impl From<Ttlv> for Attribute {
    fn from(item: Ttlv) -> Attribute {
        Attribute::Other(item)
    }
}

impl WithAttributes for Vec<Attribute> {
    fn attribute(mut self, attribute: impl Into<Attribute>) -> Self {
        self.push(attribute.into());
        self
    }
}

attributes! {
    /// *Activation Date*: when the object may begin to be used.
    ActivationDate(i64) = DateTime => activation_date,
    /// *Alternative Name*.
    AlternativeName(AlternativeName) = Typed<AlternativeName> => alternative_name,
    /// *Always Sensitive*: whether *Sensitive* has always been true.
    AlwaysSensitive(bool) = Boolean => always_sensitive,
    /// *Application Specific Information*.
    ApplicationSpecificInformation(ApplicationSpecificInformation) = Typed<ApplicationSpecificInformation> => application_specific_information,
    /// *Archive Date*.
    ArchiveDate(i64) = DateTime => archive_date,
    /// *Certificate Attributes*: *Certificate Subject CN*.
    CertificateSubjectCn(String) = TextString => certificate_subject_cn,
    /// *Certificate Subject O*.
    CertificateSubjectO(String) = TextString => certificate_subject_o,
    /// *Certificate Subject OU*.
    CertificateSubjectOu(String) = TextString => certificate_subject_ou,
    /// *Certificate Subject Email*.
    CertificateSubjectEmail(String) = TextString => certificate_subject_email,
    /// *Certificate Subject C*.
    CertificateSubjectC(String) = TextString => certificate_subject_c,
    /// *Certificate Subject ST*.
    CertificateSubjectSt(String) = TextString => certificate_subject_st,
    /// *Certificate Subject L*.
    CertificateSubjectL(String) = TextString => certificate_subject_l,
    /// *Certificate Subject UID*.
    CertificateSubjectUid(String) = TextString => certificate_subject_uid,
    /// *Certificate Subject Serial Number*.
    CertificateSubjectSerialNumber(String) = TextString => certificate_subject_serial_number,
    /// *Certificate Subject Title*.
    CertificateSubjectTitle(String) = TextString => certificate_subject_title,
    /// *Certificate Subject DC*.
    CertificateSubjectDc(String) = TextString => certificate_subject_dc,
    /// *Certificate Subject DN Qualifier*.
    CertificateSubjectDnQualifier(String) = TextString => certificate_subject_dn_qualifier,
    /// *Certificate Subject DN*. KMIP 3.0.
    CertificateSubjectDn(String) = TextString => certificate_subject_dn,
    /// *Certificate Attributes*: *Certificate Issuer CN*.
    CertificateIssuerCn(String) = TextString => certificate_issuer_cn,
    /// *Certificate Issuer O*.
    CertificateIssuerO(String) = TextString => certificate_issuer_o,
    /// *Certificate Issuer OU*.
    CertificateIssuerOu(String) = TextString => certificate_issuer_ou,
    /// *Certificate Issuer Email*.
    CertificateIssuerEmail(String) = TextString => certificate_issuer_email,
    /// *Certificate Issuer C*.
    CertificateIssuerC(String) = TextString => certificate_issuer_c,
    /// *Certificate Issuer ST*.
    CertificateIssuerSt(String) = TextString => certificate_issuer_st,
    /// *Certificate Issuer L*.
    CertificateIssuerL(String) = TextString => certificate_issuer_l,
    /// *Certificate Issuer UID*.
    CertificateIssuerUid(String) = TextString => certificate_issuer_uid,
    /// *Certificate Issuer Serial Number*.
    CertificateIssuerSerialNumber(String) = TextString => certificate_issuer_serial_number,
    /// *Certificate Issuer Title*.
    CertificateIssuerTitle(String) = TextString => certificate_issuer_title,
    /// *Certificate Issuer DC*.
    CertificateIssuerDc(String) = TextString => certificate_issuer_dc,
    /// *Certificate Issuer DN Qualifier*.
    CertificateIssuerDnQualifier(String) = TextString => certificate_issuer_dn_qualifier,
    /// *Certificate Issuer DN*. KMIP 3.0.
    CertificateIssuerDn(String) = TextString => certificate_issuer_dn,
    /// *Certificate Type*.
    CertificateType(Enumerated<spec::CertificateType>) = Enumerate<spec::CertificateType> => certificate_type,
    /// *Certificate Length*, in bytes.
    CertificateLength(i32) = Integer => certificate_length,
    /// *Comment*.
    Comment(String) = TextString => comment,
    /// *Compromise Date*: when the object entered the compromised state.
    CompromiseDate(i64) = DateTime => compromise_date,
    /// *Compromise Occurrence Date*: when it was first believed compromised.
    CompromiseOccurrenceDate(i64) = DateTime => compromise_occurrence_date,
    /// *Contact Information*.
    ContactInformation(String) = TextString => contact_information,
    /// *Counters*: *Certify Counter*. KMIP 3.0.
    CertifyCounter(i64) = LongInteger => certify_counter,
    /// *Decrypt Counter*. KMIP 3.0.
    DecryptCounter(i64) = LongInteger => decrypt_counter,
    /// *Encrypt Counter*. KMIP 3.0.
    EncryptCounter(i64) = LongInteger => encrypt_counter,
    /// *Sign Counter*. KMIP 3.0.
    SignCounter(i64) = LongInteger => sign_counter,
    /// *Signature Verify Counter*. KMIP 3.0.
    SignatureVerifyCounter(i64) = LongInteger => signature_verify_counter,
    /// *Credential Type*. KMIP 3.0.
    CredentialType(Enumerated<spec::CredentialType>) = Enumerate<spec::CredentialType> => credential_type,
    /// *Cryptographic Algorithm*.
    CryptographicAlgorithm(Enumerated<spec::CryptographicAlgorithm>) = Enumerate<spec::CryptographicAlgorithm> => cryptographic_algorithm,
    /// *Cryptographic Domain Parameters*.
    CryptographicDomainParameters(CryptographicDomainParameters) = Typed<CryptographicDomainParameters> => cryptographic_domain_parameters,
    /// *Cryptographic Length*, in bits.
    CryptographicLength(i32) = Integer => cryptographic_length,
    /// *Cryptographic Parameters*.
    CryptographicParameters(CryptographicParameters) = Typed<CryptographicParameters> => cryptographic_parameters,
    /// *Cryptographic Usage Mask*: what the object may be used for.
    CryptographicUsageMask(spec::CryptographicUsageMask) = BitMask<spec::CryptographicUsageMask> => cryptographic_usage_mask,
    /// *Deactivation Date*.
    DeactivationDate(i64) = DateTime => deactivation_date,
    /// *Deactivation Reason*. KMIP 3.0.
    DeactivationReason(DeactivationReason) = Typed<DeactivationReason> => deactivation_reason,
    /// *Description*.
    Description(String) = TextString => description,
    /// *Destroy Date*.
    DestroyDate(i64) = DateTime => destroy_date,
    /// *Digest*.
    Digest(Digest) = Typed<Digest> => digest,
    /// *Digital Signature Algorithm*.
    DigitalSignatureAlgorithm(Enumerated<spec::DigitalSignatureAlgorithm>) = Enumerate<spec::DigitalSignatureAlgorithm> => digital_signature_algorithm,
    /// *Extractable*: whether the key material may leave the server.
    Extractable(bool) = Boolean => extractable,
    /// *Fresh*: whether the key material has never been given to a client.
    Fresh(bool) = Boolean => fresh,
    /// *Initial Date*: when the object was created or registered.
    InitialDate(i64) = DateTime => initial_date,
    /// *Key Format Type*.
    KeyFormatType(Enumerated<spec::KeyFormatType>) = Enumerate<spec::KeyFormatType> => key_format_type,
    /// *Key Part Identifier*. KMIP 3.0.
    KeyPartIdentifier(i32) = Integer => key_part_identifier,
    /// *Key Value Location*.
    KeyValueLocation(KeyValueLocation) = Typed<KeyValueLocation> => key_value_location,
    /// *Key Value Present*: whether the server holds the key material.
    KeyValuePresent(bool) = Boolean => key_value_present,
    /// *Last Change Date*.
    LastChangeDate(i64) = DateTime => last_change_date,
    /// *Lease Time*, in seconds.
    LeaseTime(u32) = Interval => lease_time,
    /// *Link*. KMIP 2.0 and 2.1.
    Link(Link) = Typed<Link> => link,
    /// *Links*: *Certificate Link*. KMIP 3.0, like every link below.
    CertificateLink(Identifier) = Pointer => certificate_link,
    /// *Certificate Request Link*.
    CertificateRequestLink(Identifier) = Pointer => certificate_request_link,
    /// *Child Link*.
    ChildLink(Identifier) = Pointer => child_link,
    /// *Credential Link*.
    CredentialLink(Identifier) = Pointer => credential_link,
    /// *Derivation Base Object Link* (the tag table calls it *Derivation
    /// Object Link*).
    DerivationObjectLink(Identifier) = Pointer => derivation_object_link,
    /// *Derived Object Link*.
    DerivedObjectLink(Identifier) = Pointer => derived_object_link,
    /// *Group Link*.
    GroupLink(Identifier) = Pointer => group_link,
    /// *Joined Split Key Parts Link*.
    JoinedSplitKeyPartsLink(Identifier) = Pointer => joined_split_key_parts_link,
    /// *Next Link*.
    NextLink(Identifier) = Pointer => next_link,
    /// *Parent Link*.
    ParentLink(Identifier) = Pointer => parent_link,
    /// *Password Link*.
    PasswordLink(Identifier) = Pointer => password_link,
    /// *PKCS#12 Certificate Link*.
    Pkcs12CertificateLink(Identifier) = Pointer => pkcs12_certificate_link,
    /// *PKCS#12 Password Link*.
    Pkcs12PasswordLink(Identifier) = Pointer => pkcs12_password_link,
    /// *Previous Link*.
    PreviousLink(Identifier) = Pointer => previous_link,
    /// *Private Key Link*.
    PrivateKeyLink(Identifier) = Pointer => private_key_link,
    /// *Public Key Link*.
    PublicKeyLink(Identifier) = Pointer => public_key_link,
    /// *Replaced Object Link*.
    ReplacedObjectLink(Identifier) = Pointer => replaced_object_link,
    /// *Replacement Object Link*.
    ReplacementObjectLink(Identifier) = Pointer => replacement_object_link,
    /// *Split Key Base Link*.
    SplitKeyBaseLink(Identifier) = Pointer => split_key_base_link,
    /// *Wrapping Key Link*.
    WrappingKeyLink(Identifier) = Pointer => wrapping_key_link,
    /// *Name*.
    Name(Name) = Typed<Name> => name,
    /// *Never Extractable*: whether *Extractable* has always been false.
    NeverExtractable(bool) = Boolean => never_extractable,
    /// *NIST Key Type*.
    NistKeyType(Enumerated<spec::NistKeyType>) = Enumerate<spec::NistKeyType> => nist_key_type,
    /// *NIST Security Category*. KMIP 3.0.
    NistSecurityCategory(i32) = Integer => nist_security_category,
    /// *Object Class*. KMIP 3.0.
    ObjectClass(Enumerated<spec::ObjectClass>) = Enumerate<spec::ObjectClass> => object_class,
    /// *Object Group*. KMIP 2.0 and 2.1.
    ObjectGroup(String) = TextString => object_group,
    /// *Object Type*.
    ObjectType(Enumerated<spec::ObjectType>) = Enumerate<spec::ObjectType> => object_type,
    /// *Opaque Data Type*: the specification defines no values, only the
    /// extension range.
    OpaqueDataType(u32) = ExtensionEnumeration => opaque_data_type,
    /// *Original Creation Date*.
    OriginalCreationDate(i64) = DateTime => original_creation_date,
    /// *OTP Counter*. KMIP 3.0.
    OtpCounter(Vec<u8>) = ByteString => otp_counter,
    /// *PKCS#12 Friendly Name*.
    Pkcs12FriendlyName(String) = TextString => pkcs12_friendly_name,
    /// *Process Start Date*: when the key may begin to process (decrypt,
    /// unwrap) protected data.
    ProcessStartDate(i64) = DateTime => process_start_date,
    /// *Protect Stop Date*: when the key must stop protecting (encrypting,
    /// wrapping) data.
    ProtectStopDate(i64) = DateTime => protect_stop_date,
    /// *Protection Level*.
    ProtectionLevel(Enumerated<spec::ProtectionLevel>) = Enumerate<spec::ProtectionLevel> => protection_level,
    /// *Protection Period*, in seconds.
    ProtectionPeriod(u32) = Interval => protection_period,
    /// *Protection Storage Mask*.
    ProtectionStorageMask(spec::ProtectionStorageMask) = BitMask<spec::ProtectionStorageMask> => protection_storage_mask,
    /// *Quantum Safe*.
    QuantumSafe(bool) = Boolean => quantum_safe,
    /// *Random Number Generator*: the generator that made the object.
    RandomNumberGenerator(RngParameters) = Typed<RngParameters> => random_number_generator,
    /// *Revocation Reason*.
    RevocationReason(RevocationReason) = Typed<RevocationReason> => revocation_reason,
    /// *Rotate Automatic*. KMIP 2.1 and 3.0, like every rotate attribute.
    RotateAutomatic(bool) = Boolean => rotate_automatic,
    /// *Rotate Date*.
    RotateDate(i64) = DateTime => rotate_date,
    /// *Rotate Generation*.
    RotateGeneration(i32) = Integer => rotate_generation,
    /// *Rotate Interval*, in seconds.
    RotateInterval(u32) = Interval => rotate_interval,
    /// *Rotate Latest*.
    RotateLatest(bool) = Boolean => rotate_latest,
    /// *Rotate Name*.
    RotateName(RotateName) = Typed<RotateName> => rotate_name,
    /// *Rotate Offset*, in seconds.
    RotateOffset(u32) = Interval => rotate_offset,
    /// *Sensitive*: whether the key material must be wrapped when it leaves
    /// the server.
    Sensitive(bool) = Boolean => sensitive,
    /// *Short Unique Identifier*.
    ShortUniqueIdentifier(Vec<u8>) = ByteString => short_unique_identifier,
    /// *Split Key Polynomial*. KMIP 3.0, like every split key attribute.
    SplitKeyPolynomial(Enumerated<spec::SplitKeyPolynomial>) = Enumerate<spec::SplitKeyPolynomial> => split_key_polynomial,
    /// *Split Key Method*.
    SplitKeyMethod(Enumerated<spec::SplitKeyMethod>) = Enumerate<spec::SplitKeyMethod> => split_key_method,
    /// *Split Key Parts*.
    SplitKeyParts(i32) = Integer => split_key_parts,
    /// *Split Key Threshold*.
    SplitKeyThreshold(i32) = Integer => split_key_threshold,
    /// *State*.
    State(Enumerated<spec::State>) = Enumerate<spec::State> => state,
    /// *Unique Identifier*.
    UniqueIdentifier(Identifier) = Typed<Identifier> => unique_identifier,
    /// *Usage Limits*.
    UsageLimits(UsageLimits) = Typed<UsageLimits> => usage_limits,
    /// *X.509 Certificate Identifier*.
    X509CertificateIdentifier(X509CertificateIdentifier) = Typed<X509CertificateIdentifier> => x509_certificate_identifier,
    /// *X.509 Certificate Issuer*.
    X509CertificateIssuer(X509CertificateIssuer) = Typed<X509CertificateIssuer> => x509_certificate_issuer,
    /// *X.509 Certificate Subject*.
    X509CertificateSubject(X509CertificateSubject) = Typed<X509CertificateSubject> => x509_certificate_subject,
}

impl Attribute {
    /// An *Activation Date* that has passed, which makes the new object
    /// *Active* as soon as it is there (KMIP 2.0, 2.1 and 3.0, the state model):
    /// one hour ago, as in the test cases of OASIS, so that a server whose
    /// clock is a little behind sees it in the past too.
    pub fn already_active() -> Attribute {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        Attribute::ActivationDate(now - 60 * 60)
    }

    /// What says that an object has to protect for `years`, 1 to 136, and how well, also
    /// against a quantum computer: *Protection Period*, *Protection Level* and *Quantum
    /// Safe*, which KMIP says of the other two. A year is of 365.25 days. The three are of
    /// KMIP 2.0, 2.1 and 3.0.
    ///
    /// The *NIST Security Category* of KMIP 3.0 is not among them: it is a fact of the
    /// algorithm, which the server may set. A program that has to say it adds
    /// `Attribute::NistSecurityCategory(5)`
    /// ([`nist_security_category`](WithAttributes::nist_security_category)); in 2.0 and 2.1
    /// it is refused before anything is sent.
    ///
    /// Fails for another number of years: an *Interval* has no room for more.
    pub fn protection(years: i32, level: spec::ProtectionLevel) -> Result<[Attribute; 3]> {
        const YEAR: u32 = 31_557_600;
        let period = u32::try_from(years)
            .ok()
            .and_then(|years| years.checked_mul(YEAR));
        let period = period.filter(|period| *period > 0);
        let period = period.ok_or_else(|| super::Error::Invalid {
            tag: Tag::ProtectionPeriod.into(),
            reason: format!("a key protects for 1 to 136 years, and not for {years}"),
        })?;
        Ok([
            Attribute::ProtectionPeriod(period),
            Attribute::ProtectionLevel(level.into()),
            Attribute::QuantumSafe(true),
        ])
    }

    /// Writes a structure with tag `tag` (usually *Attributes*) containing
    /// `attributes`, in order.
    pub fn encode_all(tag: Tag, attributes: &[Attribute], version: Version) -> Result<Ttlv> {
        let mut structure = Writer::new(tag, version)?;
        for attribute in attributes {
            structure.put_item(attribute.encode(version)?);
        }
        Ok(structure.finish())
    }

    /// Reads every attribute of a structure with tag `tag`.
    pub fn decode_all(item: &Ttlv, tag: Tag, version: Version) -> Result<Vec<Attribute>> {
        Reader::new(item, tag, version)?; // checks the tag and the type
        fields::structure(item)?
            .iter()
            .map(|attribute| Attribute::decode(attribute, version))
            .collect()
    }

    /// Takes out of `fields`, wherever they are (a payload, the *Key Value*
    /// of an object...), the attributes [`Attribute::decode`] cannot read
    /// in `version`, and returns them in the order they were in.
    ///
    /// Only the structures that are lists of attributes are looked at:
    /// *Attributes*, *Common Attributes*, *Private Key Attributes* and
    /// *Public Key Attributes*. What is left reads as if the server had
    /// never sent the rest.
    pub fn take_unreadable(fields: &mut [Ttlv], version: Version) -> Vec<Ttlv> {
        const LISTS: [Tag; 4] = [
            Tag::Attributes,
            Tag::CommonAttributes,
            Tag::PrivateKeyAttributes,
            Tag::PublicKeyAttributes,
        ];
        let mut unreadable = Vec::new();
        for field in fields {
            let is_list = field.tag.known().is_some_and(|tag| LISTS.contains(&tag));
            let Value::Structure(children) = &mut field.value else {
                continue;
            };
            if is_list {
                let (readable, rest) = std::mem::take(children)
                    .into_iter()
                    .partition(|child| Attribute::decode(child, version).is_ok());
                *children = readable;
                unreadable.extend::<Vec<Ttlv>>(rest);
            }
            unreadable.extend(Attribute::take_unreadable(children, version));
        }
        unreadable
    }
}
