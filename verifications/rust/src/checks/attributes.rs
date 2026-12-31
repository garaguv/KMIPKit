//! Attributes: for each one the server says it supports, whether a client
//! can set it, read it back and find objects by it, or, for the ones only
//! the server sets, whether the server sets it.

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{
    AlternativeName, ApplicationSpecificInformation, Attribute, CryptographicDomainParameters,
    CryptographicParameters, KeyValueLocation, Link, Name, RevocationReason, RotateName,
    UsageLimits, VendorAttribute,
};
use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject, OpaqueObject};
use kmipkit::protocol::operations::{
    AttributeReference, GetAttributesRequest, GetRequest, KeyPurpose,
};
use kmipkit::spec::{
    AlternativeNameType, BlockCipherMode, CertificateType, CryptographicAlgorithm,
    CryptographicUsageMask, Enumeration, KeyFormatType, KeyValueLocationType, LinkType, Mask,
    NistKeyType, ObjectType, PaddingMethod, ProtectionLevel, ProtectionStorageMask,
    RecommendedCurve, RevocationReasonCode, State, Tag, UsageLimitsUnit,
};
use kmipkit::ttlv::{self, Ttlv, Value};

use super::operations::{issued, self_signed};
use crate::harness::{Area, Checked, Fail, Outcome, Session, ensure};
use crate::kit::{self, cipher_usage};
use crate::local;

const AREA: Area = Area::Attribute;

/// A date far in the future: 1 January 2100.
const LATER: i64 = 4_102_444_800;

pub fn run(s: &mut Session) {
    set_by_the_client(s);
    set_by_the_server(s);
    special_cases(s);
    digests(s);
}

/// The *Digest* of the keys the server makes: it is calculated on the *Key
/// Material* (2.1 §4.21, 3.0 §4.24), and says that two copies are one key.
fn digests(s: &mut Session) {
    use CryptographicAlgorithm as A;
    let sign = [CryptographicUsageMask::SIGN, CryptographicUsageMask::VERIFY];
    for (variant, algorithm, bits, private) in [
        ("AES-256", A::Aes, 256, false),
        ("RSA-2048, the private key", A::Rsa, 2048, true),
        ("RSA-2048, the public key", A::Rsa, 2048, false),
        ("EC P-256, the private key", A::Ec, 256, true),
        ("EC P-256, the public key", A::Ec, 256, false),
    ] {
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
        s.check(
            AREA,
            "Digest: of the Key Material",
            variant,
            &format!(
                "{}; Get Attributes (Digest); Get in the format the Digest says; the hash of its Key Material with \
                 OpenSSL",
                if algorithm == A::Aes {
                    "Create"
                } else {
                    "Create Key Pair"
                }
            ),
            |s| {
                let id = if algorithm == A::Aes {
                    kit::create_aes(s, bits, cipher_usage())?
                } else {
                    let curve = (algorithm == A::Ec).then(|| RecommendedCurve::P256.into());
                    let made =
                        kit::create_key_pair(s, algorithm, Some(bits), curve, sign[0], sign[1])?;
                    if private { made.0 } else { made.1 }
                };
                let mut compared = 0;
                for attribute in kit::attributes(s, &id, &[Tag::Digest])? {
                    let Attribute::Digest(digest) = attribute else {
                        continue;
                    };
                    let Some(value) = &digest.digest_value else {
                        continue;
                    };
                    let request = GetRequest {
                        unique_identifier: Some(id.clone()),
                        key_format_type: digest.key_format_type,
                        ..GetRequest::default()
                    };
                    let (format, bytes) = key_material(&kit::send_raw(s, "Get", request)?)?;
                    let hash = digest.hashing_algorithm;
                    let Some(right) = hash.known().and_then(|hash| local::hashed(hash, &bytes))
                    else {
                        continue;
                    };
                    ensure(*value == right, || {
                        format!(
                            "the Digest is not the {hash} of the Key Material in {format}, and \
                             says that it is of {}",
                            digest
                                .key_format_type
                                .map_or("no format".into(), |of| of.to_string())
                        )
                    })?;
                    compared += 1;
                }
                if compared == 0 {
                    let why = "the server gives no Digest that can be compared";
                    return Err(Fail(Outcome::NotRun(why.into())));
                }
                Ok(())
            },
        );
    }
}

/// The *Key Format Type* and what a *Digest* is made of, in what a *Get*
/// gives: the bytes of the *Key Material*, or its TTLV if it is a structure.
fn key_material(payload: &[Ttlv]) -> Checked<(String, Vec<u8>)> {
    let block = payload
        .iter()
        .find_map(|object| object.child(Tag::KeyBlock));
    let material = block
        .and_then(|block| block.child(Tag::KeyValue))
        .and_then(|value| value.child(Tag::KeyMaterial))
        .ok_or_else(|| Fail::wrong("Get returned no Key Material"))?;
    let format = block.and_then(|block| block.child(Tag::KeyFormatType));
    let format = match format.map(|format| &format.value) {
        Some(Value::Enumeration(format)) => KeyFormatType::from_value(*format)
            .map_or_else(|| format!("{format:#010x}"), |known| known.name().into()),
        _ => "no format".into(),
    };
    let bytes = match &material.value {
        Value::ByteString(bytes) => bytes.to_vec(),
        _ => ttlv::encode(material).map_err(|error| Fail::wrong(error.to_string()))?,
    };
    Ok((format, bytes))
}

/// How to ask for an attribute.
fn reference(attribute: &Attribute) -> AttributeReference {
    match attribute {
        Attribute::Vendor(vendor) => AttributeReference::Vendor {
            vendor_identification: vendor.vendor_identification.clone(),
            attribute_name: vendor.attribute_name.clone(),
        },
        other => AttributeReference::Standard(other.tag()),
    }
}

fn read(
    s: &mut Session,
    id: &Identifier,
    reference: AttributeReference,
) -> Checked<Vec<Attribute>> {
    Ok(s.go("Get Attributes", |c| {
        c.get_attributes(id).attribute(reference)
    })?
    .attributes)
}

fn is_of_the_masks(found: ProtectionStorageMask, asked: ProtectionStorageMask) -> bool {
    found != ProtectionStorageMask::default() && (found & asked) == found
}

/// Whether the object has the attribute with the value the client gave it.
/// The server may add what it computes (the count of Usage Limits).
fn has(found: &[Attribute], expected: &Attribute) -> bool {
    found.iter().any(|attribute| match (attribute, expected) {
        (Attribute::UsageLimits(found), Attribute::UsageLimits(expected)) => {
            found.total == expected.total && found.unit == expected.unit
        }
        // KMIP 3.0, 4.50: the attribute records which of the requested
        // values were used, so any of them, and only them.
        (Attribute::ProtectionStorageMask(found), Attribute::ProtectionStorageMask(asked)) => {
            is_of_the_masks(*found, *asked)
        }
        _ => attribute == expected,
    })
}

fn expect_attribute(s: &mut Session, id: &Identifier, expected: &Attribute) -> Checked {
    let found = match read(s, id, reference(expected)) {
        Ok(found) => found,
        Err(Fail(Outcome::Library { step, error })) => {
            // The library cannot read the response: say whether the value
            // is there, for the report, and keep the failure.
            let request = GetAttributesRequest {
                unique_identifier: Some(id.clone()),
                attribute_references: vec![reference(expected)],
            };
            if let Ok(answer) = kit::send_tolerant(s, "Get Attributes", &request) {
                s.note(format!(
                    "read by hand, accepting the server's encoding, the value is {}",
                    if has(&answer.attributes, expected) {
                        "the one that was set"
                    } else {
                        "another"
                    }
                ));
            }
            return Err(Fail(Outcome::Library { step, error }));
        }
        Err(other) => return Err(other),
    };
    ensure(has(&found, expected), || {
        if found.is_empty() {
            "Get Attributes does not return the attribute".into()
        } else {
            format!("Get Attributes returns {found:?}")
        }
    })
}

/// When a client may set an attribute.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Settable {
    /// When the object is created and later.
    Always,
    /// Only when the object is created: its rules say "Modifiable by
    /// client: No", and a server may count an Add Attribute as a change of
    /// the value it set itself ("The server policy MAY further restrict
    /// these attribute characteristics", Spec 2.1, Attributes).
    AtCreation,
}

/// The value of an attribute for which the server has a rule of its own,
/// in the flexible way; `None` the standard way and for the others.
///
// INTEROP
// Date:     2026-12-08
// Server:   Cosmian KMS 5.30.0 (and its develop branch of that date)
// Change:   the flexible way, a Rotate Name is set with Add Attribute and
//           is the Unique Identifier of its object, instead of a name of
//           the suite's.
// Reason:   the server refuses any other Rotate Name: "rotate_name must
//           equal the key's UID".
// Standard: "The key management system MAY specify rules by which the
//           client creates valid rotate names. Clients are informed of such
//           rules by a mechanism that is not specified by this standard."
//           (Spec 2.1, Rotate Name). The standard way stays the first one
//           tried.
fn by_the_rule_of_the_server(
    s: &mut Session,
    attribute: &Attribute,
    id: &Identifier,
) -> Option<Attribute> {
    match attribute {
        Attribute::RotateName(_) if s.flexible() => {
            s.note("the Rotate Name is the Unique Identifier of the object: a rule of the server");
            Some(Attribute::RotateName(RotateName::new(id.to_string())))
        }
        _ => None,
    }
}

fn set_by_the_client(s: &mut Session) {
    use Settable::{Always, AtCreation};
    let attributes: Vec<(&str, Attribute, Settable)> = vec![
        ("Activation Date", Attribute::ActivationDate(LATER), Always),
        (
            "Alternative Name",
            Attribute::AlternativeName(AlternativeName {
                value: "kmipkit-interop-alternative".into(),
                name_type: AlternativeNameType::UninterpretedTextString.into(),
            }),
            Always,
        ),
        (
            "Application Specific Information",
            Attribute::ApplicationSpecificInformation(ApplicationSpecificInformation {
                namespace: "kmipkit-interop".into(),
                data: Some("application data".into()),
            }),
            Always,
        ),
        (
            "Comment",
            Attribute::Comment("a comment by kmipkit-interop".into()),
            Always,
        ),
        (
            "Contact Information",
            Attribute::ContactInformation("kmipkit-interop@example.com".into()),
            Always,
        ),
        (
            "Cryptographic Parameters",
            Attribute::CryptographicParameters(CryptographicParameters {
                block_cipher_mode: Some(BlockCipherMode::Cbc.into()),
                padding_method: Some(PaddingMethod::Pkcs5.into()),
                ..CryptographicParameters::default()
            }),
            Always,
        ),
        (
            "Cryptographic Usage Mask",
            Attribute::CryptographicUsageMask(
                CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::WRAP_KEY,
            ),
            AtCreation,
        ),
        (
            "Deactivation Date",
            Attribute::DeactivationDate(LATER + 86_400),
            Always,
        ),
        (
            "Description",
            Attribute::Description("a description by kmipkit-interop".into()),
            Always,
        ),
        ("Extractable", Attribute::Extractable(false), AtCreation),
        (
            "Link",
            Attribute::Link(Link {
                link_type: LinkType::ParentLink.into(),
                linked_object: Identifier::from("kmipkit-interop-parent"),
            }),
            Always,
        ),
        (
            "Name",
            Attribute::Name(Name::new("kmipkit-interop-named")),
            Always,
        ),
        (
            "NIST Key Type",
            Attribute::NistKeyType(NistKeyType::SymmetricDataEncryptionKey.into()),
            AtCreation,
        ),
        (
            "Object Group",
            Attribute::ObjectGroup("kmipkit-interop-group".into()),
            Always,
        ),
        (
            "PKCS#12 Friendly Name",
            Attribute::Pkcs12FriendlyName("kmipkit-interop-friendly".into()),
            Always,
        ),
        (
            "Process Start Date",
            Attribute::ProcessStartDate(LATER + 3_600),
            Always,
        ),
        (
            "Protect Stop Date",
            Attribute::ProtectStopDate(LATER + 7_200),
            Always,
        ),
        (
            "Protection Level",
            Attribute::ProtectionLevel(ProtectionLevel::High.into()),
            Always,
        ),
        (
            "Protection Period",
            Attribute::ProtectionPeriod(86_400),
            Always,
        ),
        (
            "Protection Storage Mask",
            Attribute::ProtectionStorageMask(
                ProtectionStorageMask::SOFTWARE | ProtectionStorageMask::HARDWARE,
            ),
            AtCreation,
        ),
        ("Quantum Safe", Attribute::QuantumSafe(true), Always),
        (
            "Rotate Automatic",
            Attribute::RotateAutomatic(true),
            AtCreation,
        ),
        ("Rotate Interval", Attribute::RotateInterval(86_400), Always),
        (
            "Rotate Name",
            Attribute::RotateName(RotateName::new("kmipkit-interop-rotated")),
            Always,
        ),
        ("Rotate Offset", Attribute::RotateOffset(3_600), Always),
        ("Sensitive", Attribute::Sensitive(true), Always),
        (
            "Usage Limits",
            Attribute::UsageLimits(UsageLimits {
                total: 1000,
                count: None,
                unit: UsageLimitsUnit::Object.into(),
            }),
            AtCreation,
        ),
        (
            "Vendor Attribute",
            Attribute::Vendor(VendorAttribute {
                vendor_identification: "kmipkit".into(),
                attribute_name: "interop".into(),
                attribute_value: Some(Value::TextString("a vendor value".into())),
            }),
            Always,
        ),
    ];

    for (row, attribute, settable) in attributes {
        let storage = matches!(attribute, Attribute::ProtectionStorageMask(_));
        let given = if storage {
            "Protection Storage Masks: Software, Hardware".to_owned()
        } else {
            format!("the attribute {attribute:?}")
        };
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
        //       <ActivationDate type="DateTime" value="2100-01-01T00:00:00+00:00"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA,
            row,
            "set with Create and read back",
            &format!("Create (AES-256, {given}); Get Attributes (the attribute)"),
            |s| {
                let id = create_with(s, &attribute)?;
                expect_attribute(s, &id, &attribute)
            },
        );
        if settable == Settable::Always {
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
            s.check(
                AREA,
                row,
                "set on an existing object and read back",
                &format!("Create (AES-256); Add Attribute ({attribute:?}), or Modify Attribute if the object has it already; Get Attributes (the attribute)"),
                |s| {
                    let id = kit::create_aes(s, 256, cipher_usage())?;
                    let attribute = by_the_rule_of_the_server(s, &attribute, &id)
                        .unwrap_or_else(|| attribute.clone());
                    // A server may give every object the attribute when it
                    // is created (Sensitive, false): there is then nothing
                    // to add, and Modify Attribute is the operation.
                    match s.go("Add Attribute", |c| c.add_attribute(&id, attribute.clone())) {
                        Err(Fail(Outcome::Refused { reason, .. }))
                            if reason == "Attribute Single Valued" =>
                        {
                            s.note("the object had the attribute: set with Modify Attribute");
                            s.go("Modify Attribute", |c| {
                                c.modify_attribute(&id, attribute.clone())
                            })?;
                        }
                        other => {
                            other?;
                        }
                    }
                    expect_attribute(s, &id, &attribute)
                },
            );
        }
        let then = if storage {
            "Get Attributes (the attribute); Locate (the attribute); Locate (the other mask, which must not find it)"
        } else {
            "Create another without it; Locate (the attribute)"
        };
        // Another check looks for a key by its name alone.
        let by = match row {
            "Name" => "by Name, beside a key without it".to_owned(),
            _ => format!("by {row}"),
        };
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
        s.check(
            Area::Operation,
            "Locate",
            &by,
            &format!("Create (AES-256, {given}); {then}"),
            |s| {
                if let Attribute::ProtectionStorageMask(asked) = attribute {
                    return locate_by_storage(s, asked);
                }
                let mut attribute = attribute.clone();
                let with = if matches!(attribute, Attribute::RotateName(_)) && s.flexible() {
                    let with = kit::create_aes(s, 256, cipher_usage())?;
                    if let Some(ruled) = by_the_rule_of_the_server(s, &attribute, &with) {
                        attribute = ruled;
                    }
                    s.go("Add Attribute", |c| {
                        c.add_attribute(&with, attribute.clone())
                    })?;
                    with
                } else {
                    create_with(s, &attribute)?
                };
                let without = kit::create_aes(s, 256, cipher_usage())?;
                let found = s
                    .go("Locate", |c| c.locate().attribute(attribute.clone()))?
                    .unique_identifiers;
                ensure(found.contains(&with), || {
                    format!(
                        "Locate does not find the object ({} others found)",
                        found.len()
                    )
                })?;
                ensure(!found.contains(&without), || {
                    "Locate also finds the object that does not have the attribute".into()
                })
            },
        );
    }
}

/// Every object has a *Protection Storage Mask*, so that there is none without
/// it: a key is found by the mask it has, and not by the other one.
fn locate_by_storage(s: &mut Session, asked: ProtectionStorageMask) -> Checked {
    let id = create_with(s, &Attribute::ProtectionStorageMask(asked))?;
    let found = read(s, &id, Tag::ProtectionStorageMask.into())?;
    let has = found.iter().find_map(|attribute| match attribute {
        Attribute::ProtectionStorageMask(has) => Some(*has),
        _ => None,
    });
    let has = has.ok_or_else(|| Fail::wrong("Get Attributes does not return the attribute"))?;
    ensure(is_of_the_masks(has, asked), || format!("it has {has:?}"))?;
    // One that has both is not found by a third.
    let other = match asked.bits() & !has.bits() {
        0 => ProtectionStorageMask::ON_PROCESSOR,
        other => ProtectionStorageMask::from_bits(other),
    };
    for (mask, finds) in [(has, true), (other, false)] {
        let mask = Attribute::ProtectionStorageMask(mask);
        let located = s.go("Locate", |c| c.locate().attribute(mask.clone()))?;
        ensure(located.unique_identifiers.contains(&id) == finds, || {
            let how = if finds { "does not find" } else { "finds" };
            format!("Locate by {mask:?} {how} the key, which has {has:?}")
        })?;
    }
    Ok(())
}

/// *Create*: an AES-256 key with this attribute. The server sets the
/// *Protection Storage Mask* (KMIP 2.1, 4.44): the client says in *Protection
/// Storage Masks* which it takes, here each one of these.
fn create_with(s: &mut Session, attribute: &Attribute) -> Checked<Identifier> {
    if let Attribute::ProtectionStorageMask(asked) = attribute {
        let each = [
            ProtectionStorageMask::SOFTWARE,
            ProtectionStorageMask::HARDWARE,
        ];
        let masks = each.into_iter().filter(|mask| *asked & *mask == *mask);
        let masks = Some(masks.collect());
        let created = s.go("Create", |c| {
            c.create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .with(|request| request.protection_storage_masks = masks)
        })?;
        s.track(&created.unique_identifier);
        return Ok(created.unique_identifier);
    }
    let usage = match attribute {
        Attribute::CryptographicUsageMask(_) => None,
        _ => Some(cipher_usage()),
    };
    let created = s.go("Create", |c| {
        let call = c
            .create_aes_key(256, KeyPurpose::Encrypt)
            .unwrap()
            .attribute(attribute.clone());
        match usage {
            Some(usage) => call.usage(usage),
            None => call,
        }
    })?;
    s.track(&created.unique_identifier);
    Ok(created.unique_identifier)
}

/// The object on which an attribute the server sets is read.
#[derive(Clone, Copy)]
enum Fixture {
    /// A key just created.
    NewKey,
    /// A key created and activated.
    ActiveKey,
    /// A key revoked as compromised, with a Compromise Occurrence Date.
    CompromisedKey,
    /// A key revoked and destroyed.
    DestroyedKey,
    /// The key that replaced another in Re-key.
    ReplacementKey,
    /// The private key of an EC P-256 pair the server generated.
    EcPrivateKey,
    /// A registered X.509 certificate.
    Certificate,
    /// A certificate the server issued with Certify.
    IssuedCertificate,
    /// A certificate the server issued with Certify of a public key it
    /// holds, which the certificate links to.
    KeyCertificate,
    /// A registered opaque object.
    OpaqueObject,
    /// A symmetric key registered without its Key Value, which is kept
    /// elsewhere: the only object KMIP says has Key Value Present, and the
    /// one a client gives a Key Value Location (4.28 and 4.27 of KMIP 2.1).
    KeyWithoutValue,
}

/// Where the Key Value of [`Fixture::KeyWithoutValue`] is said to be.
fn key_value_location() -> KeyValueLocation {
    KeyValueLocation {
        value: "kmipkit-interop-elsewhere".into(),
        location_type: KeyValueLocationType::UninterpretedTextString.into(),
    }
}

impl Fixture {
    fn sent(self) -> &'static str {
        match self {
            Fixture::NewKey => "Create (AES-256)",
            Fixture::ActiveKey => "Create (AES-256); Activate",
            Fixture::CompromisedKey => {
                "Create (AES-256); Activate; Revoke (Key Compromise, Compromise Occurrence Date)"
            }
            Fixture::DestroyedKey => "Create (AES-256); Activate; Revoke; Destroy",
            Fixture::ReplacementKey => "Create (AES-256); Activate; Re-key",
            Fixture::EcPrivateKey => "Create Key Pair (EC, P-256)",
            Fixture::Certificate => "Register (Certificate, X.509, self-signed here)",
            Fixture::IssuedCertificate => "Certify (a certificate the server issues)",
            Fixture::KeyCertificate => "Certify (of a public key the server holds)",
            Fixture::OpaqueObject => "Register (Opaque Object)",
            Fixture::KeyWithoutValue => {
                "Register (AES-256 key without its Key Value, with a Key Value Location)"
            }
        }
    }

    /// The object, and the public key it must link to, if it is made with
    /// one.
    fn make(self, s: &mut Session) -> Checked<(Identifier, Option<Identifier>)> {
        let id = match self {
            Fixture::NewKey => kit::create_aes(s, 256, cipher_usage()),
            Fixture::ActiveKey => kit::active_aes(s, 256, cipher_usage()),
            Fixture::CompromisedKey => {
                let id = kit::active_aes(s, 256, cipher_usage())?;
                let reason = RevocationReason {
                    code: RevocationReasonCode::KeyCompromise.into(),
                    message: Some("kmipkit interoperability test".into()),
                };
                s.go("Revoke", |c| {
                    c.revoke(&id, reason).compromised_at(1_700_000_000)
                })?;
                Ok(id)
            }
            Fixture::DestroyedKey => {
                let id = kit::active_aes(s, 256, cipher_usage())?;
                kit::revoke(s, &id, RevocationReasonCode::CessationOfOperation)?;
                s.go("Destroy", |c| c.destroy(&id))?;
                Ok(id)
            }
            Fixture::ReplacementKey => {
                let old = kit::active_aes(s, 256, cipher_usage())?;
                kit::re_key(s, &old, |_| ())
            }
            Fixture::EcPrivateKey => {
                let (private, public) = kit::create_key_pair(
                    s,
                    CryptographicAlgorithm::Ec,
                    Some(256),
                    Some(RecommendedCurve::P256.into()),
                    CryptographicUsageMask::SIGN,
                    CryptographicUsageMask::VERIFY,
                )?;
                return Ok((private, Some(public)));
            }
            Fixture::Certificate => {
                let der = local::ok(local::certificate(local::rsa(), CERTIFICATE_NAME))?;
                kit::register(
                    s,
                    ManagedObject::Certificate(Certificate {
                        certificate_type: CertificateType::X509.into(),
                        certificate_value: der,
                    }),
                    Vec::new(),
                )
            }
            Fixture::IssuedCertificate => issued(s, CERTIFICATE_NAME),
            // KMIP links the certificate to the public key it certifies
            // (2.1, 6.1.7): only if the server holds that key. A PKCS#10
            // request has its key in it, which is no object of the server.
            Fixture::KeyCertificate => {
                let (certificate, _private, public) = self_signed(s, CERTIFICATE_NAME)?;
                return Ok((certificate, Some(public)));
            }
            Fixture::OpaqueObject => kit::register(
                s,
                ManagedObject::OpaqueObject(OpaqueObject {
                    opaque_data_type: OPAQUE_DATA_TYPE,
                    opaque_data_value: kit::bytes(95, 64).into(),
                }),
                Vec::new(),
            ),
            Fixture::KeyWithoutValue => kit::register(
                s,
                ManagedObject::SymmetricKey(KeyBlock {
                    key_format_type: KeyFormatType::Raw.into(),
                    key_compression_type: None,
                    key_value: None,
                    cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
                    cryptographic_length: Some(256),
                    key_wrapping_data: None,
                }),
                vec![
                    Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
                    Attribute::CryptographicLength(256),
                    Attribute::CryptographicUsageMask(cipher_usage()),
                    Attribute::KeyValueLocation(key_value_location()),
                ],
            ),
        }?;
        Ok((id, None))
    }
}

const CERTIFICATE_NAME: &str = "kmipkit-interop-attributes";

/// An extension value: the standard defines no Opaque Data Type.
const OPAQUE_DATA_TYPE: u32 = 0x8000_0001;

/// Whether the value the server set is the one it must be; `None` when any
/// value will do.
type Expected = Option<fn(&Attribute) -> bool>;

fn set_by_the_server(s: &mut Session) {
    use Fixture as F;
    let attributes: Vec<(&str, Tag, Fixture, Expected)> = vec![
        ("Activation Date", Tag::ActivationDate, F::ActiveKey, None),
        (
            "Always Sensitive",
            Tag::AlwaysSensitive,
            F::NewKey,
            Some(|a| *a == Attribute::AlwaysSensitive(false)),
        ),
        (
            "Certificate Attributes",
            Tag::CertificateSubjectCn,
            F::Certificate,
            Some(|a| *a == Attribute::CertificateSubjectCn(CERTIFICATE_NAME.into())),
        ),
        (
            "Certificate Attributes",
            Tag::CertificateIssuerCn,
            F::Certificate,
            Some(|a| *a == Attribute::CertificateIssuerCn(CERTIFICATE_NAME.into())),
        ),
        (
            "Certificate Attributes",
            Tag::CertificateSubjectCn,
            F::IssuedCertificate,
            Some(|a| *a == Attribute::CertificateSubjectCn(CERTIFICATE_NAME.into())),
        ),
        (
            "Certificate Length",
            Tag::CertificateLength,
            F::Certificate,
            Some(|a| matches!(a, Attribute::CertificateLength(length) if *length > 500)),
        ),
        (
            "Certificate Length",
            Tag::CertificateLength,
            F::IssuedCertificate,
            None,
        ),
        (
            "Certificate Type",
            Tag::CertificateType,
            F::IssuedCertificate,
            Some(|a| *a == Attribute::CertificateType(CertificateType::X509.into())),
        ),
        (
            "Digital Signature Algorithm",
            Tag::DigitalSignatureAlgorithm,
            F::IssuedCertificate,
            None,
        ),
        (
            "X.509 Certificate Identifier",
            Tag::X509CertificateIdentifier,
            F::IssuedCertificate,
            None,
        ),
        (
            "X.509 Certificate Issuer",
            Tag::X509CertificateIssuer,
            F::IssuedCertificate,
            None,
        ),
        (
            "X.509 Certificate Subject",
            Tag::X509CertificateSubject,
            F::IssuedCertificate,
            None,
        ),
        ("Link", Tag::Link, F::KeyCertificate, None),
        (
            "Certificate Type",
            Tag::CertificateType,
            F::Certificate,
            Some(|a| *a == Attribute::CertificateType(CertificateType::X509.into())),
        ),
        (
            "Compromise Date",
            Tag::CompromiseDate,
            F::CompromisedKey,
            None,
        ),
        (
            "Compromise Occurrence Date",
            Tag::CompromiseOccurrenceDate,
            F::CompromisedKey,
            Some(|a| *a == Attribute::CompromiseOccurrenceDate(1_700_000_000)),
        ),
        (
            "Cryptographic Algorithm",
            Tag::CryptographicAlgorithm,
            F::NewKey,
            Some(|a| *a == Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into())),
        ),
        (
            "Cryptographic Domain Parameters",
            Tag::CryptographicDomainParameters,
            F::EcPrivateKey,
            Some(
                |a| matches!(a, Attribute::CryptographicDomainParameters(CryptographicDomainParameters { recommended_curve: Some(curve), .. }) if *curve == RecommendedCurve::P256),
            ),
        ),
        (
            "Cryptographic Length",
            Tag::CryptographicLength,
            F::NewKey,
            Some(|a| *a == Attribute::CryptographicLength(256)),
        ),
        (
            "Deactivation Date",
            Tag::DeactivationDate,
            F::DestroyedKey,
            None,
        ),
        ("Destroy Date", Tag::DestroyDate, F::DestroyedKey, None),
        (
            "Digest",
            Tag::Digest,
            F::NewKey,
            Some(
                |a| matches!(a, Attribute::Digest(digest) if digest.digest_value.as_ref().is_some_and(|value| !value.is_empty())),
            ),
        ),
        (
            "Digital Signature Algorithm",
            Tag::DigitalSignatureAlgorithm,
            F::Certificate,
            None,
        ),
        (
            "Extractable",
            Tag::Extractable,
            F::NewKey,
            Some(|a| *a == Attribute::Extractable(true)),
        ),
        (
            "Fresh",
            Tag::Fresh,
            F::NewKey,
            Some(|a| *a == Attribute::Fresh(true)),
        ),
        ("Initial Date", Tag::InitialDate, F::NewKey, None),
        (
            "Key Format Type",
            Tag::KeyFormatType,
            F::NewKey,
            Some(
                |a| matches!(a, Attribute::KeyFormatType(format) if *format == KeyFormatType::Raw || *format == KeyFormatType::TransparentSymmetricKey),
            ),
        ),
        (
            "Key Value Location",
            Tag::KeyValueLocation,
            F::KeyWithoutValue,
            Some(|a| *a == Attribute::KeyValueLocation(key_value_location())),
        ),
        (
            "Key Value Present",
            Tag::KeyValuePresent,
            F::KeyWithoutValue,
            Some(|a| *a == Attribute::KeyValuePresent(false)),
        ),
        ("Last Change Date", Tag::LastChangeDate, F::NewKey, None),
        ("Lease Time", Tag::LeaseTime, F::NewKey, None),
        ("Link", Tag::Link, F::EcPrivateKey, None),
        (
            "Never Extractable",
            Tag::NeverExtractable,
            F::NewKey,
            Some(|a| *a == Attribute::NeverExtractable(false)),
        ),
        (
            "Object Type",
            Tag::ObjectType,
            F::NewKey,
            Some(|a| *a == Attribute::ObjectType(ObjectType::SymmetricKey.into())),
        ),
        (
            "Opaque Data Type",
            Tag::OpaqueDataType,
            F::OpaqueObject,
            Some(|a| *a == Attribute::OpaqueDataType(OPAQUE_DATA_TYPE)),
        ),
        (
            "Original Creation Date",
            Tag::OriginalCreationDate,
            F::NewKey,
            None,
        ),
        (
            "Random Number Generator",
            Tag::RandomNumberGenerator,
            F::NewKey,
            None,
        ),
        (
            "Revocation Reason",
            Tag::RevocationReason,
            F::CompromisedKey,
            Some(
                |a| matches!(a, Attribute::RevocationReason(reason) if reason.code == RevocationReasonCode::KeyCompromise),
            ),
        ),
        ("Rotate Date", Tag::RotateDate, F::ReplacementKey, None),
        (
            "Rotate Generation",
            Tag::RotateGeneration,
            F::ReplacementKey,
            Some(|a| matches!(a, Attribute::RotateGeneration(generation) if *generation >= 1)),
        ),
        (
            "Rotate Latest",
            Tag::RotateLatest,
            F::ReplacementKey,
            Some(|a| *a == Attribute::RotateLatest(true)),
        ),
        (
            "Sensitive",
            Tag::Sensitive,
            F::NewKey,
            Some(|a| *a == Attribute::Sensitive(false)),
        ),
        (
            "State",
            Tag::State,
            F::ActiveKey,
            Some(|a| *a == Attribute::State(State::Active.into())),
        ),
        (
            "State",
            Tag::State,
            F::DestroyedKey,
            Some(|a| {
                matches!(a, Attribute::State(state)
                    if *state == State::Destroyed || *state == State::DestroyedCompromised)
            }),
        ),
        ("Unique Identifier", Tag::UniqueIdentifier, F::NewKey, None),
        (
            "X.509 Certificate Identifier",
            Tag::X509CertificateIdentifier,
            F::Certificate,
            None,
        ),
        (
            "X.509 Certificate Issuer",
            Tag::X509CertificateIssuer,
            F::Certificate,
            None,
        ),
        (
            "X.509 Certificate Subject",
            Tag::X509CertificateSubject,
            F::Certificate,
            None,
        ),
    ];
    for (row, tag, fixture, expected) in attributes {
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
        s.check(
            AREA,
            row,
            &format!("set by the server: {} after {}", tag.name(), fixture.sent()),
            &format!("{}; Get Attributes ({})", fixture.sent(), tag.name()),
            |s| {
                // Before making an object a server may refuse to make.
                if !tag.is_defined_in(s.version()) {
                    return Err(Fail(Outcome::NotInVersion(format!(
                        "{} does not exist in KMIP {}",
                        tag.name(),
                        s.version()
                    ))));
                }
                let (id, public) = fixture.make(s)?;
                let found = read(s, &id, tag.into())?;
                let Some(attribute) = found.iter().find(|attribute| attribute.tag() == tag) else {
                    // Lease Time need not have a value ("SHALL always have
                    // a value: No"): a server that gives no leases has
                    // none, and what it answers to Obtain Lease says so.
                    if tag == Tag::LeaseTime {
                        s.go("Obtain Lease", |c| c.obtain_lease(&id))?;
                    }
                    return Err(Fail::wrong("Get Attributes does not return the attribute"));
                };
                s.note(format!("the server's value: {attribute:?}"));
                if tag == Tag::Link
                    && let Some(public) = public
                {
                    let link = Attribute::Link(Link::new(LinkType::PublicKeyLink, public));
                    ensure(found.contains(&link), || {
                        format!("no Public Key Link to the public key: {found:?}")
                    })?;
                }
                if tag == Tag::UniqueIdentifier {
                    ensure(
                        *attribute == Attribute::UniqueIdentifier(id.clone()),
                        || format!("the attribute is {attribute:?}"),
                    )?;
                }
                // In KMIP 3.0 Revoke leaves the object Compromised whatever the
                // reason (6.1.51), and State only for a compromise (4.67).
                if *attribute == Attribute::State(State::DestroyedCompromised.into()) {
                    ensure(s.version() >= Version::V3_0, || {
                        format!("the attribute is {attribute:?}")
                    })?;
                }
                match expected {
                    Some(expected) => ensure(expected(attribute), || {
                        format!("the attribute is {attribute:?}")
                    }),
                    None => Ok(()),
                }
            },
        );
    }
}

fn special_cases(s: &mut Session) {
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
    //       <RotateName type="TextString" value="kmipkit-interop-rotated"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Rotate Name",
        "written as a Text String, as KMIP 3.0 writes it",
        "Create (AES-256, Rotate Name as a Text String); Get Attributes (Rotate Name), read by hand",
        |s| {
            if s.version() < Version::V2_1 {
                return Err(Fail(Outcome::NotInVersion(format!(
                    "Rotate Name does not exist in KMIP {}",
                    s.version()
                ))));
            }
            let value = "kmipkit-interop-rotated";
            let attribute = Attribute::Other(Ttlv::new(Tag::RotateName, Value::TextString(value.into())));
            let id = create_with(s, &attribute)?;
            let request = GetAttributesRequest {
                unique_identifier: Some(id.clone()),
                attribute_references: vec![Tag::RotateName.into()],
            };
            let fields = kit::send_raw(s, "Get Attributes", request)?;
            let found = fields
                .iter()
                .filter_map(|field| field.child(Tag::RotateName))
                .any(|item| item.value == Value::TextString(value.into()));
            ensure(found, || {
                format!("Get Attributes returns {fields:?}")
            })
        },
    );

    // [attributes/archive-date]
    // A key that was archived has the date of it.
    // KMIP: Archive (6.1.4); Archive Date (4.5).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Archive"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Archive Date",
        "set by the server: Archive Date after Archive",
        "Create (AES-256); Archive; Get Attributes (Archive Date)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            s.go("Archive", |c| c.archive(&id))?;
            let found = kit::attribute(s, &id, Tag::ArchiveDate)?;
            ensure(found.is_some(), || {
                "Get Attributes does not return the attribute".into()
            })
        },
    );

    // [attributes/short-unique-identifier/set-by-the-server-as-the-library]
    // The key has a Short Unique Identifier, as bytes, which the library reads.
    // KMIP: Short Unique Identifier (4.49 in 2.0, 4.56 in 2.1, 4.62 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="ShortUniqueIdentifier"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Short Unique Identifier",
        "set by the server, as the library reads it",
        "Create (AES-256); Get Attributes (Short Unique Identifier)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let found = kit::attribute(s, &id, Tag::ShortUniqueIdentifier)?;
            ensure(
                matches!(&found, Some(Attribute::ShortUniqueIdentifier(short)) if !short.is_empty()),
                || format!("Get Attributes returns {found:?}"),
            )
        },
    );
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
    s.check(
        AREA,
        "Short Unique Identifier",
        "set by the server, accepting a Text String where the standard has a Byte String",
        "Create (AES-256); Get Attributes (Short Unique Identifier); the response is read by hand",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let request = GetAttributesRequest {
                unique_identifier: Some(id.clone()),
                attribute_references: vec![Tag::ShortUniqueIdentifier.into()],
            };
            let found = kit::send_tolerant(s, "Get Attributes", &request)?.attributes;
            let Some(Attribute::ShortUniqueIdentifier(short)) = found.first() else {
                return Err(Fail::wrong(format!("Get Attributes returns {found:?}")));
            };
            s.note(format!(
                "{} bytes: {:?}",
                short.len(),
                String::from_utf8_lossy(short)
            ));
            ensure(!short.is_empty(), || {
                "the Short Unique Identifier is empty".into()
            })
        },
    );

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
    //       <Sensitive type="Boolean" value="true"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Sensitive",
        "a sensitive key is not returned in the clear",
        "Create (AES-256, Sensitive true); Create (AES-256); Get of the second, which must work; Get of the first, which must fail",
        |s| {
            let id = create_with(s, &Attribute::Sensitive(true))?;
            refused_in_the_clear(s, &id)
        },
    );
    // [attributes/always-sensitive]
    // A key that was made Sensitive is Always Sensitive.
    // KMIP: Always Sensitive (4.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="AlwaysSensitive"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Always Sensitive",
        "true for a key created sensitive",
        "Create (AES-256, Sensitive true); Get Attributes (Always Sensitive)",
        |s| {
            let id = create_with(s, &Attribute::Sensitive(true))?;
            let found = kit::attribute(s, &id, Tag::AlwaysSensitive)?;
            ensure(found == Some(Attribute::AlwaysSensitive(true)), || {
                format!("Get Attributes returns {found:?}")
            })
        },
    );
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
    //       <Extractable type="Boolean" value="false"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Extractable",
        "a key that is not extractable is not returned",
        "Create (AES-256, Extractable false); Create (AES-256); Get of the second, which must work; Get of the first, which must fail",
        |s| {
            let id = create_with(s, &Attribute::Extractable(false))?;
            refused_in_the_clear(s, &id)
        },
    );
    // [attributes/never-extractable]
    // A key that was made not Extractable is Never Extractable.
    // KMIP: Never Extractable (4.33 in 2.0 and 2.1, 4.37 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="NeverExtractable"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Never Extractable",
        "true for a key created not extractable",
        "Create (AES-256, Extractable false); Get Attributes (Never Extractable)",
        |s| {
            let id = create_with(s, &Attribute::Extractable(false))?;
            let found = kit::attribute(s, &id, Tag::NeverExtractable)?;
            ensure(found == Some(Attribute::NeverExtractable(true)), || {
                format!("Get Attributes returns {found:?}")
            })
        },
    );
    // [attributes/fresh]
    // Fresh is false once a Get has given the key.
    // KMIP: Fresh (4.24 in 2.0 and 2.1, 4.27 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="GetAttributes"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <AttributeReference type="Enumeration" value="Fresh"/>
    //   </RequestPayload>
    s.check(
        AREA,
        "Fresh",
        "false once the key has been returned",
        "Create (AES-256); Get; Get Attributes (Fresh)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            kit::get(s, &id)?;
            let found = kit::attribute(s, &id, Tag::Fresh)?;
            ensure(found == Some(Attribute::Fresh(false)), || {
                format!("Get Attributes returns {found:?}")
            })
        },
    );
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
    //       <UsageLimits>
    //         <UsageLimitsTotal type="LongInteger" value="2"/>
    //         <UsageLimitsUnit type="Enumeration" value="Object"/>
    //       </UsageLimits>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Usage Limits",
        "the count goes down with use",
        "Create (AES-256, Usage Limits: 2 objects); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) three times; Get Attributes (Usage Limits)",
        |s| {
            let limits = Attribute::UsageLimits(UsageLimits {
                total: 2,
                count: None,
                unit: UsageLimitsUnit::Object.into(),
            });
            let id = create_with(s, &limits)?;
            kit::activate(s, &id)?;
            let encrypt = |s: &mut Session, nonce| {
                s.go("Encrypt", |c| {
                    c.encrypt(&id, kit::bytes(96, 16))
                        .parameters(kit::mode(
                            CryptographicAlgorithm::Aes,
                            BlockCipherMode::Gcm,
                            None,
                        ))
                        .iv(kit::bytes(nonce, 12))
                })
            };
            encrypt(s, 97)?;
            encrypt(s, 98)?;
            let third = encrypt(s, 99);
            let found = kit::attribute(s, &id, Tag::UsageLimits)?;
            s.note(format!("after three uses: {found:?}"));
            match third {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("the third Encrypt is refused with {reason}"));
                }
                Err(other) => return Err(other),
                Ok(_) => {
                    return Err(Fail::wrong(
                        "a key limited to two uses encrypted three times",
                    ));
                }
            }
            // 2.1 §4.59: the count is of the uses that remain.
            ensure(
                matches!(&found, Some(Attribute::UsageLimits(limits)) if limits.count == Some(0)),
                || "the Usage Limits Count is not 0 after the two uses".into(),
            )
        },
    );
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
    //       <ActivationDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Activation Date",
        "a date in the past at Create makes the key Active",
        "Create (AES-256, Activation Date in the past); Get Attributes (State)",
        |s| {
            let id = create_with(s, &Attribute::ActivationDate(1_700_000_000))?;
            kit::expect_state(s, &id, State::Active)
        },
    );
}

/// *Get* must not return the key value in the clear, where it returns that
/// of an ordinary key.
fn refused_in_the_clear(s: &mut Session, id: &Identifier) -> Checked {
    let ordinary = kit::create_aes(s, 256, cipher_usage())?;
    kit::get_bytes(s, &ordinary)?;
    match s.go("Get", |c| c.get(id)) {
        Err(Fail(Outcome::Refused { reason, .. })) => {
            s.note(format!("Get is refused with {reason}"));
            Ok(())
        }
        Err(other) => Err(other),
        Ok(got) => Err(Fail::wrong(format!(
            "Get returns {}",
            kit::describe(&got.object)
        ))),
    }
}
