//! Managed objects, base objects, transparent key structures and key format
//! types.

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Link, VendorAttribute};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::objects::{
    Certificate, CertificateRequest, KeyBlock, KeyMaterial, ManagedObject, OpaqueObject, PgpKey,
    SecretData, SplitKey,
};
use kmipkit::protocol::operations::AttributeReference;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    BlockCipherMode, CertificateRequestType, CertificateType, CryptographicAlgorithm,
    CryptographicUsageMask, HashingAlgorithm, KeyCompressionType, KeyFormatType, LinkType,
    ObjectType, QueryFunction, RecommendedCurve, SecretDataType, SplitKeyMethod, Tag,
    ValidityIndicator,
};
use kmipkit::ttlv::Value;
use openssl::bn::{BigNum, BigNumContext};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{HasPublic, PKey, Private, Public};
use openssl::rsa::Rsa;

use super::operations::{expect_invalid, get_certificate, link_attribute};
use crate::harness::{Area, Checked, Fail, Outcome, Reach, Session, ensure};
use crate::kit::{self, cipher_usage, mac_usage};
use crate::local;
use crate::options::option;

pub fn run(s: &mut Session) {
    object_types(s);
    base_objects(s);
    transparent_keys(s);
    symmetric_formats(s);
    rsa_formats(s);
    ec_formats(s);
    other_formats(s);
}

const SIGN: CryptographicUsageMask = CryptographicUsageMask::SIGN;
const VERIFY: CryptographicUsageMask = CryptographicUsageMask::VERIFY;

/// A positive number as KMIP writes a Big Integer: two's complement, so
/// with a zero byte in front when its top bit is set.
fn signed(number: &openssl::bn::BigNumRef) -> Vec<u8> {
    let mut bytes = number.to_vec();
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        bytes.insert(0, 0);
    }
    bytes
}

fn big(bytes: &[u8]) -> BigNum {
    BigNum::from_slice(bytes).expect("a number")
}

fn nid(curve: Enumerated<RecommendedCurve>) -> Checked<Nid> {
    match curve.known() {
        Some(RecommendedCurve::P256) => Ok(Nid::X9_62_PRIME256V1),
        Some(RecommendedCurve::P384) => Ok(Nid::SECP384R1),
        Some(RecommendedCurve::P521) => Ok(Nid::SECP521R1),
        Some(RecommendedCurve::Secp256k1) => Ok(Nid::SECP256K1),
        Some(RecommendedCurve::P224) => Ok(Nid::SECP224R1),
        Some(RecommendedCurve::P192) => Ok(Nid::X9_62_PRIME192V1),
        Some(RecommendedCurve::Brainpoolp256r1) => Ok(Nid::BRAINPOOL_P256R1),
        _ => Err(Fail::wrong(format!("the key is on the curve {curve}"))),
    }
}

/// The private key in a key block, read as its format says, whose numbers
/// must fit together.
pub fn private_of(block: &KeyBlock) -> Checked<PKey<Private>> {
    let key = read_private(block)?;
    ensure(local::ok(works(&key))?, || {
        "the private key does not belong to its public key".into()
    })?;
    Ok(key)
}

/// Whether the private part of an RSA or EC key is the one of its public
/// part, which is all that comparing public keys looks at.
fn works(key: &PKey<Private>) -> Result<bool, openssl::error::ErrorStack> {
    if let Ok(ec) = key.ec_key() {
        return Ok(ec.check_key().is_ok());
    }
    let rsa = key.rsa()?;
    if rsa.p().is_some() {
        return rsa.check_key();
    }
    let (hash, scheme) = (
        Some(HashingAlgorithm::Sha256),
        Some(local::RsaScheme::Pkcs1),
    );
    let data = b"signed with the key returned";
    let signature = local::sign(key, hash, scheme, data)?;
    let public = PKey::public_key_from_der(&key.public_key_to_der()?)?;
    local::verify(&public, hash, scheme, data, &signature)
}

fn read_private(block: &KeyBlock) -> Checked<PKey<Private>> {
    let format = block.key_format_type;
    match block.key_material() {
        Some(KeyMaterial::Bytes(der)) => match format.known() {
            Some(KeyFormatType::Pkcs1) => Rsa::private_key_from_der(der).and_then(PKey::from_rsa),
            Some(KeyFormatType::Pkcs8) => PKey::private_key_from_pkcs8(der),
            Some(KeyFormatType::ECPrivateKey) => {
                EcKey::private_key_from_der(der).and_then(PKey::from_ec_key)
            }
            _ => PKey::private_key_from_der(der),
        }
        .map_err(|e| Fail::wrong(format!("OpenSSL cannot read the {format} private key: {e}"))),
        Some(KeyMaterial::TransparentRsaPrivateKey {
            modulus,
            private_exponent: Some(d),
            public_exponent: Some(e),
            p: Some(p),
            q: Some(q),
            prime_exponent_p: Some(dp),
            prime_exponent_q: Some(dq),
            crt_coefficient: Some(qi),
        }) => {
            let rsa = local::ok(Rsa::from_private_components(
                big(modulus),
                big(e),
                big(d),
                big(p),
                big(q),
                big(dp),
                big(dq),
                big(qi),
            ))?;
            local::ok(PKey::from_rsa(rsa))
        }
        Some(KeyMaterial::TransparentRsaPrivateKey {
            modulus,
            private_exponent: Some(d),
            public_exponent: Some(e),
            ..
        }) => {
            // Without the CRT values OpenSSL can still hold the key.
            let builder = local::ok(openssl::rsa::RsaPrivateKeyBuilder::new(
                big(modulus),
                big(e),
                big(d),
            ))?;
            local::ok(PKey::from_rsa(builder.build()))
        }
        Some(KeyMaterial::TransparentEcPrivateKey {
            recommended_curve,
            d,
        }) => {
            let group = local::ok(EcGroup::from_curve_name(nid(*recommended_curve)?))?;
            let d = big(d);
            let mut ctx = local::ok(BigNumContext::new())?;
            let mut point = local::ok(EcPoint::new(&group))?;
            local::ok(point.mul_generator2(&group, &d, &mut ctx))?;
            local::ok(PKey::from_ec_key(local::ok(
                EcKey::from_private_components(&group, &d, &point),
            )?))
        }
        _ => Err(Fail::wrong(format!(
            "the {format} key block does not hold a private key this suite can read"
        ))),
    }
}

/// The public key in a key block, read as its format says.
pub fn public_of(block: &KeyBlock) -> Checked<PKey<Public>> {
    let format = block.key_format_type;
    match block.key_material() {
        Some(KeyMaterial::Bytes(der)) => if format == KeyFormatType::Pkcs1 {
            Rsa::public_key_from_der_pkcs1(der).and_then(PKey::from_rsa)
        } else {
            // A SubjectPublicKeyInfo.
            PKey::public_key_from_der(der)
        }
        .map_err(|e| Fail::wrong(format!("OpenSSL cannot read the {format} public key: {e}"))),
        Some(KeyMaterial::TransparentRsaPublicKey {
            modulus,
            public_exponent,
        }) => local::ok(local::rsa_public(modulus, public_exponent)),
        Some(KeyMaterial::TransparentEcPublicKey {
            recommended_curve,
            q_string,
        }) => local::ok(local::ec_public(nid(*recommended_curve)?, q_string)),
        _ => Err(Fail::wrong(format!(
            "the {format} key block does not hold a public key this suite can read"
        ))),
    }
}

/// The public key `id` of the server.
fn public_key(s: &mut Session, id: &Identifier) -> Checked<PKey<Public>> {
    let der = kit::public_key_info(s, id)?;
    PKey::public_key_from_der(&der)
        .map_err(|e| Fail::wrong(format!("OpenSSL cannot read the public key: {e}")))
}

/// KMIP says of *PKCS#8* that it is an encoded private key: a server that
/// refuses to have a public key so does nothing wrong. The first time, the
/// standard way, it may be refused for something else.
fn of_private_keys(s: &Session, result: Checked) -> Checked {
    match result {
        Err(Fail(refused @ Outcome::Refused { .. })) if s.flexible() => Err(Fail(
            Outcome::NotInVersion(format!("KMIP has PKCS#8 for private keys only ({refused})")),
        )),
        result => result,
    }
}

fn expect_format(block: &KeyBlock, format: KeyFormatType) -> Checked {
    ensure(block.key_format_type == format, || {
        format!(
            "the key came in the format {}, expected {}",
            block.key_format_type,
            Enumerated::Known(format)
        )
    })
}

fn same_key<T: HasPublic, U: HasPublic>(found: &PKey<T>, expected: &PKey<U>) -> Checked {
    ensure(found.public_eq(expected), || {
        "the key returned is not the key that was stored".into()
    })
}

/// Registers the local RSA key pair (PKCS#8 and SubjectPublicKeyInfo).
pub fn register_rsa(s: &mut Session) -> Checked<(Identifier, Identifier)> {
    let key = local::rsa();
    let private = kit::register(
        s,
        ManagedObject::PrivateKey(kit::key_block(
            KeyFormatType::Pkcs8,
            &local::ok(key.private_key_to_pkcs8())?,
            CryptographicAlgorithm::Rsa,
            2048,
        )),
        kit::key_attributes(
            CryptographicAlgorithm::Rsa,
            2048,
            SIGN | CryptographicUsageMask::DECRYPT | CryptographicUsageMask::UNWRAP_KEY,
        ),
    )?;
    let public = kit::register(
        s,
        ManagedObject::PublicKey(kit::key_block(
            KeyFormatType::X509,
            &local::ok(key.public_key_to_der())?,
            CryptographicAlgorithm::Rsa,
            2048,
        )),
        kit::key_attributes(
            CryptographicAlgorithm::Rsa,
            2048,
            VERIFY | CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::WRAP_KEY,
        ),
    )?;
    kit::activate(s, &private)?;
    kit::activate(s, &public)?;
    Ok((private, public))
}

/// The KMIP algorithm and length of a local EC key on `curve`.
fn ec_bits(curve: Nid) -> i32 {
    match curve {
        Nid::SECP384R1 => 384,
        Nid::SECP521R1 => 521,
        _ => 256,
    }
}

/// Registers the local EC key pair on `curve` (PKCS#8 and
/// SubjectPublicKeyInfo).
pub fn register_ec(s: &mut Session, curve: Nid) -> Checked<(Identifier, Identifier)> {
    let key = local::ec(curve);
    let bits = ec_bits(curve);
    let private = kit::register(
        s,
        ManagedObject::PrivateKey(kit::key_block(
            KeyFormatType::Pkcs8,
            &local::ok(key.private_key_to_pkcs8())?,
            CryptographicAlgorithm::Ec,
            bits,
        )),
        kit::key_attributes(
            CryptographicAlgorithm::Ec,
            bits,
            SIGN | CryptographicUsageMask::DECRYPT | CryptographicUsageMask::UNWRAP_KEY,
        ),
    )?;
    let public = kit::register(
        s,
        ManagedObject::PublicKey(kit::key_block(
            KeyFormatType::X509,
            &local::ok(key.public_key_to_der())?,
            CryptographicAlgorithm::Ec,
            bits,
        )),
        kit::key_attributes(
            CryptographicAlgorithm::Ec,
            bits,
            VERIFY | CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::WRAP_KEY,
        ),
    )?;
    kit::activate(s, &private)?;
    kit::activate(s, &public)?;
    Ok((private, public))
}

// --- Managed objects -----------------------------------------------------------------

fn object_types(s: &mut Session) {
    const AREA: Area = Area::ObjectType;

    s.check(
        AREA,
        "Symmetric Key",
        "Create and Get",
        "Create (Symmetric Key, AES-256); Get",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let object = kit::get(s, &id)?;
            ensure(object.object_type() == ObjectType::SymmetricKey, || {
                format!("Get returned a {}", kit::describe(&object))
            })
        },
    );
    s.check(
        AREA,
        "Symmetric Key",
        "Register and Get",
        "Register (Symmetric Key, Raw); Get",
        |s| {
            let material = kit::bytes(20, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            ensure(kit::get_bytes(s, &id)? == material, || {
                "Get returned other key material".into()
            })
        },
    );

    s.check(
        AREA,
        "Secret Data",
        "Register and Get",
        "Register (Secret Data, Password, Raw); Get",
        |s| {
            let secret = b"a secret that is not a key".to_vec();
            let object = ManagedObject::SecretData(SecretData {
                secret_data_type: SecretDataType::Password.into(),
                key_block: KeyBlock {
                    cryptographic_algorithm: None,
                    cryptographic_length: None,
                    ..KeyBlock::raw(secret.clone(), CryptographicAlgorithm::Aes, 0)
                },
            });
            let id = kit::register(
                s,
                object,
                vec![Attribute::CryptographicUsageMask(
                    CryptographicUsageMask::DERIVE_KEY,
                )],
            )?;
            let got = kit::get(s, &id)?;
            let ManagedObject::SecretData(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            ensure(got.secret_data_type == SecretDataType::Password, || {
                format!("the Secret Data Type is {}", got.secret_data_type)
            })?;
            ensure(kit::block_bytes(&got.key_block)? == secret, || {
                "Get returned another secret".into()
            })
        },
    );
    s.check(
        AREA,
        "Secret Data",
        "Create and Get",
        "Create (Secret Data, Cryptographic Length 256); Get",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| {
                    c.create(ObjectType::SecretData)
                        .attribute(Attribute::CryptographicLength(256))
                        .usage(CryptographicUsageMask::DERIVE_KEY)
                        .name(name)
                })?
                .unique_identifier;
            s.track(&id);
            let got = kit::get(s, &id)?;
            let ManagedObject::SecretData(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            let length = kit::block_bytes(&got.key_block)?.len();
            ensure(length == 32, || {
                format!("the secret has {length} bytes, expected 32")
            })
        },
    );
    s.also(Area::KeyGeneration, "Secret Data (Create)");

    s.check(
        AREA,
        "Private Key",
        "Create Key Pair and Get",
        "Create Key Pair (RSA 2048); Get the private key",
        |s| {
            let (private, public) = kit::create_key_pair(
                s,
                CryptographicAlgorithm::Rsa,
                Some(2048),
                None,
                SIGN,
                VERIFY,
            )?;
            let private = private_of(&kit::get_block(s, &private, None)?)?;
            let public = public_of(&kit::get_block(s, &public, None)?)?;
            same_key(&private, &public)
        },
    );
    s.also(AREA, "Public Key");
    s.check(
        AREA,
        "Private Key",
        "Register and Get",
        "Register (Private Key, RSA 2048, PKCS#8); Get",
        |s| {
            let (private, _public) = register_rsa(s)?;
            let object = kit::get(s, &private)?;
            ensure(object.object_type() == ObjectType::PrivateKey, || {
                format!("Get returned a {}", kit::describe(&object))
            })?;
            let block = object.key_block().expect("a private key has a key block");
            same_key(&private_of(block)?, local::rsa())
        },
    );
    s.check(
        AREA,
        "Public Key",
        "Register and Get",
        "Register (Public Key, RSA 2048, SubjectPublicKeyInfo as X.509); Get",
        |s| {
            let (_private, public) = register_rsa(s)?;
            let object = kit::get(s, &public)?;
            ensure(object.object_type() == ObjectType::PublicKey, || {
                format!("Get returned a {}", kit::describe(&object))
            })?;
            let block = object.key_block().expect("a public key has a key block");
            same_key(&public_of(block)?, local::rsa())
        },
    );

    s.check(
        AREA,
        "Certificate",
        "Register and Get",
        "Register (Certificate, X.509 DER); Get",
        |s| {
            let der = local::ok(local::certificate(
                local::rsa(),
                "kmipkit-interop-certificate",
            ))?;
            let id = kit::register(
                s,
                ManagedObject::Certificate(Certificate {
                    certificate_type: CertificateType::X509.into(),
                    certificate_value: der.clone(),
                }),
                Vec::new(),
            )?;
            let got = kit::get(s, &id)?;
            let ManagedObject::Certificate(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            ensure(got.certificate_type == CertificateType::X509, || {
                format!("the Certificate Type is {}", got.certificate_type)
            })?;
            ensure(got.certificate_value == der, || {
                "Get returned another certificate".into()
            })
        },
    );
    s.also(Area::KeyFormat, "Certificate: X.509");

    s.check(
        AREA,
        "Certificate Request",
        "Register and Get",
        "Register (Certificate Request, PKCS#10 DER); Get",
        |s| {
            let der = local::ok(local::certificate_request(
                local::rsa(),
                "kmipkit-interop-request",
            ))?;
            let id = kit::register(
                s,
                ManagedObject::CertificateRequest(CertificateRequest {
                    certificate_request_type: CertificateRequestType::Pkcs10.into(),
                    certificate_request_value: der.clone(),
                }),
                Vec::new(),
            )?;
            let got = kit::get(s, &id)?;
            let ManagedObject::CertificateRequest(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            ensure(
                got.certificate_request_type == CertificateRequestType::Pkcs10,
                || {
                    format!(
                        "the Certificate Request Type is {}",
                        got.certificate_request_type
                    )
                },
            )?;
            ensure(got.certificate_request_value == der, || {
                "Get returned another certificate request".into()
            })
        },
    );
    s.also(Area::KeyFormat, "Certificate Request: PKCS#10");

    s.check(
        AREA,
        "Opaque Object",
        "Register and Get",
        "Register (Opaque Object, a vendor Opaque Data Type); Get",
        |s| {
            let value = kit::bytes(21, 100);
            // An extension value: the standard defines no Opaque Data Type.
            let data_type = 0x8000_0001;
            let id = kit::register(
                s,
                ManagedObject::OpaqueObject(OpaqueObject {
                    opaque_data_type: data_type,
                    opaque_data_value: value.clone().into(),
                }),
                Vec::new(),
            )?;
            let got = kit::get(s, &id)?;
            let ManagedObject::OpaqueObject(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            ensure(got.opaque_data_value.to_vec() == value, || {
                "Get returned other data".into()
            })?;
            ensure(got.opaque_data_type == data_type, || {
                format!("the Opaque Data Type is {:#010X}", got.opaque_data_type)
            })
        },
    );

    s.check(
        AREA,
        "Split Key",
        "Register and Get",
        "Register (Split Key: part 1 of 3, threshold 3, XOR, Raw key block); Get",
        |s| {
            let material = kit::bytes(22, 32);
            let split = SplitKey {
                split_key_parts: 3,
                key_part_identifier: 1,
                split_key_threshold: 3,
                split_key_method: SplitKeyMethod::Xor.into(),
                prime_field_size: None,
                key_block: KeyBlock::raw(material.clone(), CryptographicAlgorithm::Aes, 256),
            };
            let id = kit::register(
                s,
                ManagedObject::SplitKey(split.clone()),
                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage()),
            )?;
            let got = kit::get(s, &id)?;
            let ManagedObject::SplitKey(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            ensure(
                (
                    got.split_key_parts,
                    got.key_part_identifier,
                    got.split_key_threshold,
                ) == (3, 1, 3)
                    && got.split_key_method == SplitKeyMethod::Xor,
                || format!("the split key came back with other values: {got:?}"),
            )?;
            ensure(kit::block_bytes(&got.key_block)? == material, || {
                "Get returned other key material".into()
            })
        },
    );

    s.check(
        AREA,
        "PGP Key",
        "Create, Get, and Register what Get returned",
        "Create (PGP Key, RSA 2048); Get; Register (PGP Key, the same key block); Get",
        |s| {
            let name = s.name();
            let id = s
                .go("Create", |c| {
                    c.create(ObjectType::PgpKey)
                        .attribute(Attribute::CryptographicAlgorithm(
                            CryptographicAlgorithm::Rsa.into(),
                        ))
                        .attribute(Attribute::CryptographicLength(2048))
                        .name(name)
                })?
                .unique_identifier;
            s.track(&id);
            let got = kit::get(s, &id)?;
            let ManagedObject::PgpKey(key) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            s.note(format!(
                "PGP Key Version {}, key block format {}",
                key.pgp_key_version, key.key_block.key_format_type
            ));
            let copy = kit::register(s, ManagedObject::PgpKey(key.clone()), Vec::new())?;
            let again = kit::get(s, &copy)?;
            let ManagedObject::PgpKey(again) = &again else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&again)
                )));
            };
            ensure(again.pgp_key_version == key.pgp_key_version, || {
                format!(
                    "the registered copy has PGP Key Version {}",
                    again.pgp_key_version
                )
            })?;
            ensure(
                again.key_block.key_material() == key.key_block.key_material(),
                || "the registered copy has other key material".into(),
            )
        },
    );
    s.check(
        AREA,
        "PGP Key",
        "Register a key block made here",
        "Register (PGP Key, version 4, Raw key block with arbitrary bytes)",
        |s| {
            let key = PgpKey {
                pgp_key_version: 4,
                key_block: KeyBlock {
                    cryptographic_algorithm: Some(CryptographicAlgorithm::Rsa.into()),
                    cryptographic_length: Some(2048),
                    ..KeyBlock::raw(kit::bytes(23, 64), CryptographicAlgorithm::Rsa, 2048)
                },
            };
            match kit::register(s, ManagedObject::PgpKey(key), Vec::new()) {
                // The server parses the key and these bytes are not one;
                // what matters is that the request was understood.
                Err(Fail(Outcome::Refused {
                    reason, message, ..
                })) if reason != "Operation Not Supported" && reason != "Invalid Message" => {
                    s.note(format!(
                        "refused as not an OpenPGP key: {reason}: {message}"
                    ));
                    Ok(())
                }
                other => other.map(|_| ()),
            }
        },
    );
}

// --- Base objects ---------------------------------------------------------------------

fn base_objects(s: &mut Session) {
    const AREA: Area = Area::BaseObject;

    s.check(
        AREA,
        "Attribute",
        "a vendor attribute, set with Create and read back",
        "Create with an Attribute structure (Vendor Identification, Attribute Name, Attribute Value: Text String); Get Attributes (Attribute Reference: vendor, name)",
        |s| {
            let vendor = VendorAttribute {
                vendor_identification: "kmipkit".into(),
                attribute_name: "interop-note".into(),
                attribute_value: Some(Value::TextString("set by the client".into())),
            };
            let id = s
                .go("Create", |c| {
                    c.create_aes_key(256)
                        .usage(cipher_usage())
                        .attribute(Attribute::Vendor(vendor.clone()))
                })?
                .unique_identifier;
            s.track(&id);
            let answer = s.go("Get Attributes", |c| {
                c.get_attributes(&id).attribute(AttributeReference::Vendor {
                    vendor_identification: "kmipkit".into(),
                    attribute_name: "interop-note".into(),
                })
            })?;
            ensure(answer.attributes.contains(&Attribute::Vendor(vendor.clone())), || {
                format!("Get Attributes returned {:?}", answer.attributes)
            })
        },
    );
    s.also(Area::Attribute, "Vendor Attribute");

    s.check(
        AREA,
        "Credential",
        "Username and Password in the request header",
        "Query with a Credential (Username and Password)",
        |s| {
            s.with_credential(Credential::UsernameAndPassword {
                username: "kmipkit".into(),
                password: Some("not checked by a server that trusts the certificate".into()),
            })?;
            let result = s.go("Query", |c| {
                c.query([QueryFunction::QueryServerInformation])
            });
            s.reconnect();
            result.map(|_| ())
        },
    );
    s.check(
        AREA,
        "Credential",
        "Device in the request header",
        "Query with a Credential (Device: serial number, password, device, network, machine and media identifiers)",
        |s| {
            s.with_credential(Credential::Device {
                device_serial_number: Some("kmipkit-interop-serial".into()),
                password: Some("not checked by a server that trusts the certificate".into()),
                device_identifier: Some("kmipkit-interop-device".into()),
                network_identifier: Some("kmipkit-interop-network".into()),
                machine_identifier: Some("kmipkit-interop-machine".into()),
                media_identifier: Some("kmipkit-interop-media".into()),
            })?;
            let result = s.go("Query", |c| {
                c.query([QueryFunction::QueryServerInformation])
            });
            s.reconnect();
            result.map(|_| ())
        },
    );
    s.check(
        AREA,
        "Credential",
        "none in the request header",
        "Query (Server Information) without a Credential, even if --username gives one",
        |s| {
            if option("username").is_none() {
                s.note("no request of this run has a Credential (no --username)");
            }
            s.reach(Reach {
                no_credential: true,
                ..Reach::default()
            });
            s.go("Query", |c| {
                c.query([QueryFunction::QueryServerInformation])
            })
            .map(|_| ())
        },
    );

    s.check(
        AREA,
        "Nonce",
        "IV/Counter/Nonce given by the client",
        "Register (AES-256); Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes); compare with OpenSSL",
        |s| {
            let material = kit::bytes(24, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let plaintext = b"the nonce is the client's";
            let iv = kit::bytes(25, 12);
            let parameters = kit::mode(CryptographicAlgorithm::Aes, BlockCipherMode::Gcm, None);
            let encrypted = s.go("Encrypt", |c| {
                c.encrypt(&id, &plaintext[..])
                    .parameters(parameters)
                    .iv(iv.clone())
            })?;
            let (ciphertext, tag) = local::ok(local::seal(
                local::aes_gcm(&material),
                &material,
                &iv,
                &[],
                plaintext,
            ))?;
            ensure(encrypted.data == Some(ciphertext.into()), || {
                "the ciphertext is not AES-GCM under the IV the client gave".into()
            })?;
            ensure(encrypted.authenticated_encryption_tag == Some(tag), || {
                "the tag is not the one OpenSSL computes".into()
            })
        },
    );

    s.check(
        AREA,
        "Authenticated Encryption Additional Data",
        "AES-GCM with additional data",
        "Register (AES-256); Encrypt (AES, GCM, Random IV, Additional Data); open with OpenSSL; Decrypt with the same Additional Data, then with other (must fail)",
        |s| {
            let material = kit::bytes(26, 32);
            let id = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let plaintext = b"bound to its header";
            let aad = b"header".to_vec();
            let parameters = || kit::mode(CryptographicAlgorithm::Aes, BlockCipherMode::Gcm, None);
            let encrypted = s.go("Encrypt", |c| {
                c.encrypt(&id, &plaintext[..])
                    .parameters(kit::gcm())
                    .additional_data(aad.clone())
            })?;
            let ciphertext = encrypted.data.ok_or_else(|| Fail::wrong("no Data"))?;
            let iv = encrypted.iv_counter_nonce.ok_or_else(|| Fail::wrong("no IV/Counter/Nonce"))?;
            let tag = encrypted
                .authenticated_encryption_tag
                .ok_or_else(|| Fail::wrong("no Authenticated Encryption Tag"))?;
            let opened = local::open(local::aes_gcm(&material), &material, &iv, &aad, &ciphertext, &tag);
            ensure(opened.as_deref().ok() == Some(&plaintext[..]), || {
                "OpenSSL cannot open the ciphertext with the same additional data".into()
            })?;
            let decrypt = |s: &mut Session, step: &str, aad: &[u8]| {
                s.go(step, |c| {
                    c.decrypt(&id, ciphertext.to_vec())
                        .parameters(parameters())
                        .iv(iv.clone())
                        .tag(tag.clone())
                        .additional_data(aad.to_vec())
                })
            };
            let same = decrypt(s, "Decrypt with the same additional data", &aad)?;
            ensure(same.data == Some(plaintext.into()), || {
                "Decrypt returned other data".into()
            })?;
            match decrypt(s, "Decrypt with other additional data", b"another header") {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!("Decrypt with other additional data: {reason}"));
                    Ok(())
                }
                Err(other) => Err(other),
                Ok(_) => Err(Fail::wrong("Decrypt accepted other additional data")),
            }
        },
    );

    s.check(
        AREA,
        "Correlation Value",
        "Hash in three parts",
        "Hash (SHA-256, Init Indicator, \"a\"); Hash (Correlation Value, \"b\"); Hash (Correlation Value, Final Indicator, \"c\"); compare with SHA-256 of \"abc\"",
        |s| {
            let parameters = || CryptographicParameters {
                hashing_algorithm: Some(HashingAlgorithm::Sha256.into()),
                ..CryptographicParameters::default()
            };
            let first = s.go("Hash (Init)", |c| c.hash(parameters(), &b"a"[..]).first_part())?;
            let correlation = first
                .correlation_value
                .ok_or_else(|| Fail::wrong("no Correlation Value after Init Indicator"))?;
            let middle = s.go("Hash (middle)", |c| {
                c.hash(parameters(), &b"b"[..]).next_part(correlation.clone())
            })?;
            let correlation = middle.correlation_value.unwrap_or(correlation);
            let last = s.go("Hash (Final)", |c| {
                c.hash(parameters(), &b"c"[..])
                    .next_part(correlation)
                    .last_part()
            })?;
            let expected = local::hashed(HashingAlgorithm::Sha256, b"abc").expect("SHA-256");
            ensure(last.data == Some(expected.into()), || {
                "the digest of the parts is not SHA-256 of the whole".into()
            })
        },
    );
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");

    s.check(
        AREA,
        "Correlation Value",
        "MAC in three parts",
        "Register (HMAC-SHA256 key); MAC (Init Indicator); MAC (Correlation Value); MAC (Correlation Value, Final Indicator); compare with OpenSSL",
        |s| {
            let material = kit::bytes(27, 32);
            let id = kit::register_symmetric(s, CryptographicAlgorithm::HmacSha256, &material, mac_usage())?;
            let parameters = || kit::padded(CryptographicAlgorithm::HmacSha256, None, None);
            let first = s.go("MAC (Init)", |c| {
                c.mac(&id, &b"one "[..]).parameters(parameters()).first_part()
            })?;
            let correlation = first
                .correlation_value
                .ok_or_else(|| Fail::wrong("no Correlation Value after Init Indicator"))?;
            let middle = s.go("MAC (middle)", |c| {
                c.mac(&id, &b"two "[..])
                    .parameters(parameters())
                    .next_part(correlation.clone())
            })?;
            let correlation = middle.correlation_value.unwrap_or(correlation);
            let last = s.go("MAC (Final)", |c| {
                c.mac(&id, &b"three"[..])
                    .parameters(parameters())
                    .next_part(correlation)
                    .last_part()
            })?;
            let expected = local::hmac(HashingAlgorithm::Sha256, &material, b"one two three");
            ensure(last.mac_data == expected, || {
                "the MAC of the parts is not the MAC of the whole".into()
            })
        },
    );
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");

    s.check(
        AREA,
        "Correlation Value",
        "Encrypt and Decrypt in parts (AES-256-CBC)",
        "Register (AES-256); Encrypt (CBC, PKCS5, IV, Init Indicator); Encrypt (Correlation Value, Final Indicator); the same with Decrypt; compare with OpenSSL",
        |s| {
            let material = kit::bytes(28, 32);
            let id = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let iv = kit::bytes(29, 16);
            let parameters = || {
                kit::mode(
                    CryptographicAlgorithm::Aes,
                    BlockCipherMode::Cbc,
                    Some(kmipkit::spec::PaddingMethod::Pkcs5),
                )
            };
            let (head, tail) = (kit::bytes(30, 32), kit::bytes(31, 20));
            let first = s.go("Encrypt (Init)", |c| {
                c.encrypt(&id, head.clone())
                    .parameters(parameters())
                    .iv(iv.clone())
                    .first_part()
            })?;
            let correlation = first
                .correlation_value
                .clone()
                .ok_or_else(|| Fail::wrong("no Correlation Value after Init Indicator"))?;
            let last = s.go("Encrypt (Final)", |c| {
                c.encrypt(&id, tail.clone())
                    .parameters(parameters())
                    .next_part(correlation)
                    .last_part()
            })?;
            let mut ciphertext = first.data.map(|d| d.to_vec()).unwrap_or_default();
            ciphertext.extend(last.data.map(|d| d.to_vec()).unwrap_or_default());
            let whole = [head.clone(), tail.clone()].concat();
            let expected = local::ok(local::crypt(
                openssl::symm::Cipher::aes_256_cbc(),
                openssl::symm::Mode::Encrypt,
                &material,
                Some(&iv),
                &whole,
                true,
            ))?;
            ensure(ciphertext == expected, || {
                "the ciphertext of the parts is not the ciphertext of the whole".into()
            })?;

            let (head, tail) = ciphertext.split_at(32);
            let first = s.go("Decrypt (Init)", |c| {
                c.decrypt(&id, head.to_vec())
                    .parameters(parameters())
                    .iv(iv.clone())
                    .first_part()
            })?;
            let correlation = first
                .correlation_value
                .clone()
                .ok_or_else(|| Fail::wrong("no Correlation Value after Init Indicator"))?;
            let last = s.go("Decrypt (Final)", |c| {
                c.decrypt(&id, tail.to_vec())
                    .parameters(parameters())
                    .next_part(correlation)
                    .last_part()
            })?;
            let mut plaintext = first.data.map(|d| d.to_vec()).unwrap_or_default();
            plaintext.extend(last.data.map(|d| d.to_vec()).unwrap_or_default());
            ensure(plaintext == whole, || {
                "the plaintext of the parts is not the plaintext of the whole".into()
            })
        },
    );
    s.also(AREA, "Init Indicator");
    s.also(AREA, "Final Indicator");
}

// --- Transparent key structures -------------------------------------------------------

fn numbers(key: &PKey<Private>) -> Rsa<Private> {
    key.rsa().expect("an RSA key")
}

fn transparent_keys(s: &mut Session) {
    const AREA: Area = Area::TransparentKey;

    s.check(
        AREA,
        "Symmetric Key",
        "Register in this structure, Get in it and in Raw",
        "Register (Symmetric Key, Transparent Symmetric Key); Get (Key Format Type Raw); Get (Key Format Type Transparent Symmetric Key)",
        |s| {
            let material = kit::bytes(40, 32);
            let block = kit::transparent_block(
                KeyMaterial::TransparentSymmetricKey {
                    key: material.clone().into(),
                },
                CryptographicAlgorithm::Aes,
                256,
            );
            let id = kit::register(
                s,
                ManagedObject::SymmetricKey(block),
                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage()),
            )?;
            let raw = kit::get_block(s, &id, Some(KeyFormatType::Raw))?;
            expect_format(&raw, KeyFormatType::Raw)?;
            ensure(kit::block_bytes(&raw)? == material, || {
                "Get returned other key material".into()
            })?;
            let transparent = kit::get_block(s, &id, Some(KeyFormatType::TransparentSymmetricKey))?;
            expect_format(&transparent, KeyFormatType::TransparentSymmetricKey)?;
            ensure(
                matches!(transparent.key_material(), Some(KeyMaterial::TransparentSymmetricKey { key }) if key.to_vec() == material),
                || "the transparent structure holds other key material".into(),
            )
        },
    );
    s.also(Area::KeyFormat, "Symmetric Key: Transparent Symmetric Key");

    s.check(
        AREA,
        "RSA Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent RSA Private Key with every field); Get (PKCS#8); Get (Transparent RSA Private Key)",
        |s| {
            let rsa = numbers(local::rsa());
            let secret = |n: Option<&openssl::bn::BigNumRef>| n.map(|n| signed(n).into());
            let material = KeyMaterial::TransparentRsaPrivateKey {
                modulus: signed(rsa.n()),
                private_exponent: Some(signed(rsa.d()).into()),
                public_exponent: Some(signed(rsa.e())),
                p: secret(rsa.p()),
                q: secret(rsa.q()),
                prime_exponent_p: secret(rsa.dmp1()),
                prime_exponent_q: secret(rsa.dmq1()),
                crt_coefficient: secret(rsa.iqmp()),
            };
            let id = kit::register(
                s,
                ManagedObject::PrivateKey(kit::transparent_block(material, CryptographicAlgorithm::Rsa, 2048)),
                kit::key_attributes(CryptographicAlgorithm::Rsa, 2048, SIGN),
            )?;
            same_key(&private_of(&kit::get_block(s, &id, Some(KeyFormatType::Pkcs8))?)?, local::rsa())?;
            let transparent = kit::get_block(s, &id, Some(KeyFormatType::TransparentRsaPrivateKey))?;
            expect_format(&transparent, KeyFormatType::TransparentRsaPrivateKey)?;
            same_key(&private_of(&transparent)?, local::rsa())
        },
    );
    s.also(
        Area::KeyFormat,
        "RSA Private Key: Transparent RSA Private Key",
    );
    s.check(
        AREA,
        "RSA Private Key",
        "Get a key the server generated",
        "Create Key Pair (RSA 2048); Get private (Transparent RSA Private Key); Get public (Transparent RSA Public Key); compare the moduli",
        |s| {
            let (private, public) =
                kit::create_key_pair(s, CryptographicAlgorithm::Rsa, Some(2048), None, SIGN, VERIFY)?;
            let private = kit::get_block(s, &private, Some(KeyFormatType::TransparentRsaPrivateKey))?;
            expect_format(&private, KeyFormatType::TransparentRsaPrivateKey)?;
            let public = kit::get_block(s, &public, Some(KeyFormatType::TransparentRsaPublicKey))?;
            expect_format(&public, KeyFormatType::TransparentRsaPublicKey)?;
            same_key(&private_of(&private)?, &public_of(&public)?)
        },
    );
    s.also(AREA, "RSA Public Key");

    s.check(
        AREA,
        "RSA Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent RSA Public Key); Get (X.509); Get (Transparent RSA Public Key)",
        |s| {
            let rsa = numbers(local::rsa());
            let material = KeyMaterial::TransparentRsaPublicKey {
                modulus: signed(rsa.n()),
                public_exponent: signed(rsa.e()),
            };
            let id = kit::register(
                s,
                ManagedObject::PublicKey(kit::transparent_block(material, CryptographicAlgorithm::Rsa, 2048)),
                kit::key_attributes(CryptographicAlgorithm::Rsa, 2048, VERIFY),
            )?;
            same_key(&public_key(s, &id)?, local::rsa())?;
            let transparent = kit::get_block(s, &id, Some(KeyFormatType::TransparentRsaPublicKey))?;
            expect_format(&transparent, KeyFormatType::TransparentRsaPublicKey)?;
            same_key(&public_of(&transparent)?, local::rsa())
        },
    );
    s.also(
        Area::KeyFormat,
        "RSA Public Key: Transparent RSA Public Key",
    );

    s.check(
        AREA,
        "EC Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent EC Private Key, P-256); Get (PKCS#8); Get (Transparent EC Private Key)",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let d = signed(local::ok(key.ec_key())?.private_key());
            let material = KeyMaterial::TransparentEcPrivateKey {
                recommended_curve: RecommendedCurve::P256.into(),
                d: d.into(),
            };
            let id = kit::register(
                s,
                ManagedObject::PrivateKey(kit::transparent_block(material, CryptographicAlgorithm::Ec, 256)),
                kit::key_attributes(CryptographicAlgorithm::Ec, 256, SIGN),
            )?;
            same_key(&private_of(&kit::get_block(s, &id, Some(KeyFormatType::Pkcs8))?)?, key)?;
            let transparent = kit::get_block(s, &id, Some(KeyFormatType::TransparentEcPrivateKey))?;
            expect_format(&transparent, KeyFormatType::TransparentEcPrivateKey)?;
            same_key(&private_of(&transparent)?, key)
        },
    );
    s.also(
        Area::KeyFormat,
        "EC Private Key: Transparent EC Private Key",
    );
    s.check(
        AREA,
        "EC Private Key",
        "Get a key the server generated",
        "Create Key Pair (EC, P-256); Get private (Transparent EC Private Key); Get public (Transparent EC Public Key); compare",
        |s| {
            let (private, public) = kit::create_key_pair(
                s,
                CryptographicAlgorithm::Ec,
                Some(256),
                Some(RecommendedCurve::P256.into()),
                SIGN,
                VERIFY,
            )?;
            let private = kit::get_block(s, &private, Some(KeyFormatType::TransparentEcPrivateKey))?;
            expect_format(&private, KeyFormatType::TransparentEcPrivateKey)?;
            let public = kit::get_block(s, &public, Some(KeyFormatType::TransparentEcPublicKey))?;
            expect_format(&public, KeyFormatType::TransparentEcPublicKey)?;
            same_key(&private_of(&private)?, &public_of(&public)?)
        },
    );
    s.also(AREA, "EC Public Key");

    s.check(
        AREA,
        "EC Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent EC Public Key, P-256, uncompressed point); Get (Transparent EC Public Key)",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let material = KeyMaterial::TransparentEcPublicKey {
                recommended_curve: RecommendedCurve::P256.into(),
                q_string: local::ok(local::ec_point(key))?,
            };
            let id = kit::register(
                s,
                ManagedObject::PublicKey(kit::transparent_block(material, CryptographicAlgorithm::Ec, 256)),
                kit::key_attributes(CryptographicAlgorithm::Ec, 256, VERIFY),
            )?;
            let transparent = kit::get_block(s, &id, Some(KeyFormatType::TransparentEcPublicKey))?;
            expect_format(&transparent, KeyFormatType::TransparentEcPublicKey)?;
            same_key(&public_of(&transparent)?, key)
        },
    );
    s.also(Area::KeyFormat, "EC Public Key: Transparent EC Public Key");

    s.check(
        AREA,
        "DSA Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent DSA Private Key, 2048 bits); Get",
        |s| {
            let dsa = local::dsa();
            let material = KeyMaterial::TransparentDsaPrivateKey {
                p: signed(dsa.p()),
                q: signed(dsa.q()),
                g: signed(dsa.g()),
                x: signed(dsa.priv_key()).into(),
            };
            let id = kit::register(
                s,
                ManagedObject::PrivateKey(kit::transparent_block(
                    material.clone(),
                    CryptographicAlgorithm::Dsa,
                    2048,
                )),
                kit::key_attributes(CryptographicAlgorithm::Dsa, 2048, SIGN),
            )?;
            let got = kit::get_block(s, &id, None)?;
            expect_format(&got, KeyFormatType::TransparentDsaPrivateKey)?;
            ensure(same_numbers(got.key_material(), &material), || {
                "Get returned another DSA key".into()
            })
        },
    );
    s.also(
        Area::KeyFormat,
        "DSA Private Key: Transparent DSA Private Key",
    );

    s.check(
        AREA,
        "DSA Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent DSA Public Key, 2048 bits); Get",
        |s| {
            let dsa = local::dsa();
            let material = KeyMaterial::TransparentDsaPublicKey {
                p: signed(dsa.p()),
                q: signed(dsa.q()),
                g: signed(dsa.g()),
                y: signed(dsa.pub_key()),
            };
            let id = kit::register(
                s,
                ManagedObject::PublicKey(kit::transparent_block(
                    material.clone(),
                    CryptographicAlgorithm::Dsa,
                    2048,
                )),
                kit::key_attributes(CryptographicAlgorithm::Dsa, 2048, VERIFY),
            )?;
            let got = kit::get_block(s, &id, None)?;
            expect_format(&got, KeyFormatType::TransparentDsaPublicKey)?;
            ensure(same_numbers(got.key_material(), &material), || {
                "Get returned another DSA key".into()
            })
        },
    );
    s.also(
        Area::KeyFormat,
        "DSA Public Key: Transparent DSA Public Key",
    );

    let dh = || {
        let params = openssl::dh::Dh::get_2048_256().expect("the RFC 5114 group");
        params.generate_key().expect("a DH key")
    };
    s.check(
        AREA,
        "DH Private Key",
        "Register in this structure and Get",
        "Register (Private Key, Transparent DH Private Key, RFC 5114 2048-bit group); Get",
        |s| {
            let key = dh();
            let material = KeyMaterial::TransparentDhPrivateKey {
                p: signed(key.prime_p()),
                q: key.prime_q().map(signed),
                g: signed(key.generator()),
                j: None,
                x: signed(key.private_key()).into(),
            };
            let id = kit::register(
                s,
                ManagedObject::PrivateKey(kit::transparent_block(
                    material.clone(),
                    CryptographicAlgorithm::Dh,
                    2048,
                )),
                kit::key_attributes(
                    CryptographicAlgorithm::Dh,
                    2048,
                    CryptographicUsageMask::KEY_AGREEMENT,
                ),
            )?;
            let got = kit::get_block(s, &id, None)?;
            expect_format(&got, KeyFormatType::TransparentDhPrivateKey)?;
            ensure(same_numbers(got.key_material(), &material), || {
                "Get returned another DH key".into()
            })
        },
    );
    s.check(
        AREA,
        "DH Public Key",
        "Register in this structure and Get",
        "Register (Public Key, Transparent DH Public Key, RFC 5114 2048-bit group); Get",
        |s| {
            let key = dh();
            let material = KeyMaterial::TransparentDhPublicKey {
                p: signed(key.prime_p()),
                q: key.prime_q().map(signed),
                g: signed(key.generator()),
                j: None,
                y: signed(key.public_key()),
            };
            let id = kit::register(
                s,
                ManagedObject::PublicKey(kit::transparent_block(
                    material.clone(),
                    CryptographicAlgorithm::Dh,
                    2048,
                )),
                kit::key_attributes(
                    CryptographicAlgorithm::Dh,
                    2048,
                    CryptographicUsageMask::KEY_AGREEMENT,
                ),
            )?;
            let got = kit::get_block(s, &id, None)?;
            expect_format(&got, KeyFormatType::TransparentDhPublicKey)?;
            ensure(same_numbers(got.key_material(), &material), || {
                "Get returned another DH key".into()
            })
        },
    );
}

/// Whether two DSA or DH structures hold the same numbers, whatever their
/// leading zeros. The *Q* of a DH key is optional, and not compared.
fn same_numbers(found: Option<&KeyMaterial>, expected: &KeyMaterial) -> bool {
    let all = |material: &KeyMaterial| -> Option<Vec<BigNum>> {
        match material {
            KeyMaterial::TransparentDsaPrivateKey { p, q, g, x } => {
                Some(vec![big(p), big(q), big(g), big(x)])
            }
            KeyMaterial::TransparentDsaPublicKey { p, q, g, y } => {
                Some(vec![big(p), big(q), big(g), big(y)])
            }
            KeyMaterial::TransparentDhPrivateKey { p, g, x, .. } => {
                Some(vec![big(p), big(g), big(x)])
            }
            KeyMaterial::TransparentDhPublicKey { p, g, y, .. } => {
                Some(vec![big(p), big(g), big(y)])
            }
            _ => None,
        }
    };
    found.and_then(all) == all(expected)
}

// --- Key format types -----------------------------------------------------------------

fn symmetric_formats(s: &mut Session) {
    const AREA: Area = Area::KeyFormat;

    s.check(
        AREA,
        "Symmetric Key: Raw",
        "the default format of Get",
        "Create (AES-256); Get without Key Format Type",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            expect_format(&kit::get_block(s, &id, None)?, KeyFormatType::Raw)
        },
    );
    s.check(
        AREA,
        "Symmetric Key: Raw",
        "Get and Export asking for the format",
        "Register (AES-256, Raw); Get (Key Format Type Raw); Export (Key Format Type Raw)",
        |s| {
            let material = kit::bytes(41, 32);
            let id =
                kit::register_symmetric(s, CryptographicAlgorithm::Aes, &material, cipher_usage())?;
            let block = kit::get_block(s, &id, Some(KeyFormatType::Raw))?;
            expect_format(&block, KeyFormatType::Raw)?;
            ensure(kit::block_bytes(&block)? == material, || {
                "Get returned other key material".into()
            })?;
            let exported = kit::export(s, &id, |r| {
                r.key_format_type = Some(KeyFormatType::Raw.into())
            })?;
            ensure(exported.object.key_bytes() == Some(&material[..]), || {
                format!("Export returned {}", kit::describe(&exported.object))
            })
        },
    );
    s.check(
        AREA,
        "Symmetric Key: Transparent Symmetric Key",
        "Get a key the server generated",
        "Create (AES-256); Get; Get (Key Format Type Transparent Symmetric Key)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let raw = kit::get_bytes(s, &id)?;
            let block = kit::get_block(s, &id, Some(KeyFormatType::TransparentSymmetricKey))?;
            expect_format(&block, KeyFormatType::TransparentSymmetricKey)?;
            ensure(kit::block_bytes(&block)? == raw, || {
                "the transparent structure holds other key material".into()
            })
        },
    );
    s.also(Area::TransparentKey, "Symmetric Key");
    s.check(
        AREA,
        "Symmetric Key: Opaque",
        "Get asking for the format",
        "Create (AES-256); Get (Key Format Type Opaque)",
        |s| {
            let id = kit::create_aes(s, 256, cipher_usage())?;
            let block = kit::get_block(s, &id, Some(KeyFormatType::Opaque))?;
            expect_format(&block, KeyFormatType::Opaque)
        },
    );

    s.check(
        AREA,
        "Secret Data: Raw",
        "the default format of Get",
        "Register (Secret Data, Raw); Get without Key Format Type",
        |s| {
            let id = super::operations::register_password(s, b"a password")?;
            let got = kit::get(s, &id)?;
            let ManagedObject::SecretData(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            expect_format(&got.key_block, KeyFormatType::Raw)
        },
    );
    s.check(
        AREA,
        "Secret Data: Opaque",
        "Register in the format and Get",
        "Register (Secret Data, Opaque key block); Get",
        |s| {
            let secret = kit::bytes(42, 24);
            let object = ManagedObject::SecretData(SecretData {
                secret_data_type: SecretDataType::Password.into(),
                key_block: KeyBlock {
                    cryptographic_algorithm: None,
                    cryptographic_length: None,
                    ..kit::key_block(
                        KeyFormatType::Opaque,
                        &secret,
                        CryptographicAlgorithm::Aes,
                        0,
                    )
                },
            });
            let id = kit::register(s, object, Vec::new())?;
            let got = kit::get(s, &id)?;
            let ManagedObject::SecretData(got) = &got else {
                return Err(Fail::wrong(format!(
                    "Get returned a {}",
                    kit::describe(&got)
                )));
            };
            s.note(format!("returned as {}", got.key_block.key_format_type));
            ensure(kit::block_bytes(&got.key_block)? == secret, || {
                "Get returned another secret".into()
            })
        },
    );
}

/// *Get* and *Export* a key in `format`, checking it is the local key.
fn fetch_in_format<T: HasPublic>(
    s: &mut Session,
    id: &Identifier,
    format: KeyFormatType,
    private: bool,
    expected: &PKey<T>,
) -> Checked {
    let block = kit::get_block(s, id, Some(format))?;
    expect_format(&block, format)?;
    if private {
        same_key(&private_of(&block)?, expected)?;
    } else {
        same_key(&public_of(&block)?, expected)?;
    }
    let exported = kit::export(s, id, |r| r.key_format_type = Some(format.into()))?;
    let block = exported
        .object
        .key_block()
        .ok_or_else(|| Fail::wrong("Export returned no key block"))?;
    expect_format(block, format)?;
    if private {
        same_key(&private_of(block)?, expected)
    } else {
        same_key(&public_of(block)?, expected)
    }
}

/// *Register* a key in `format` and *Get* it: a private key in PKCS#8, a
/// public one in X.509.
#[allow(clippy::too_many_arguments)]
fn register_in_format<T: HasPublic>(
    s: &mut Session,
    format: KeyFormatType,
    der: &[u8],
    algorithm: CryptographicAlgorithm,
    bits: i32,
    private: bool,
    expected: &PKey<T>,
) -> Checked {
    let block = kit::key_block(format, der, algorithm, bits);
    let (object, usage) = if private {
        (ManagedObject::PrivateKey(block), SIGN)
    } else {
        (ManagedObject::PublicKey(block), VERIFY)
    };
    let id = kit::register(s, object, kit::key_attributes(algorithm, bits, usage))?;
    if !private {
        return same_key(&public_key(s, &id)?, expected);
    }
    let block = kit::get_block(s, &id, Some(KeyFormatType::Pkcs8))?;
    expect_format(&block, KeyFormatType::Pkcs8)?;
    same_key(&private_of(&block)?, expected)
}

fn rsa_formats(s: &mut Session) {
    const AREA: Area = Area::KeyFormat;
    let key = local::rsa();

    s.check(
        AREA,
        "RSA Private Key: PKCS#1",
        "the default format of Get",
        "Register (RSA private key, PKCS#8); Get without Key Format Type",
        |s| {
            let (private, _public) = register_rsa(s)?;
            let block = kit::get_block(s, &private, None)?;
            expect_format(&block, KeyFormatType::Pkcs1)?;
            same_key(&private_of(&block)?, key)
        },
    );
    s.check(
        AREA,
        "RSA Public Key: PKCS#1",
        "the default format of Get",
        "Register (RSA public key, SubjectPublicKeyInfo); Get without Key Format Type",
        |s| {
            let (_private, public) = register_rsa(s)?;
            let block = kit::get_block(s, &public, None)?;
            expect_format(&block, KeyFormatType::Pkcs1)?;
            same_key(&public_of(&block)?, key)
        },
    );

    let private_formats = [
        ("RSA Private Key: PKCS#1", KeyFormatType::Pkcs1),
        ("RSA Private Key: PKCS#8", KeyFormatType::Pkcs8),
        (
            "RSA Private Key: Transparent RSA Private Key",
            KeyFormatType::TransparentRsaPrivateKey,
        ),
    ];
    for (row, format) in private_formats {
        s.check(
            AREA,
            row,
            "Get and Export asking for the format",
            &format!(
                "Register (RSA private key, PKCS#8); Get (Key Format Type {}); Export (the same)",
                Enumerated::Known(format)
            ),
            |s| {
                let (private, _public) = register_rsa(s)?;
                fetch_in_format(s, &private, format, true, key)
            },
        );
    }
    let public_formats = [
        ("RSA Public Key: PKCS#1", KeyFormatType::Pkcs1),
        ("RSA Public Key: PKCS#8", KeyFormatType::Pkcs8),
        (
            "RSA Public Key: Transparent RSA Public Key",
            KeyFormatType::TransparentRsaPublicKey,
        ),
        ("RSA Public Key: X.509", KeyFormatType::X509),
    ];
    for (row, format) in public_formats {
        s.check(
            AREA,
            row,
            "Get and Export asking for the format",
            &format!("Register (RSA public key, SubjectPublicKeyInfo); Get (Key Format Type {}); Export (the same)", Enumerated::Known(format)),
            |s| {
                let (_private, public) = register_rsa(s)?;
                let fetched = fetch_in_format(s, &public, format, false, key);
                if format == KeyFormatType::Pkcs8 {
                    return of_private_keys(s, fetched);
                }
                fetched
            },
        );
    }

    s.check(
        AREA,
        "RSA Private Key: PKCS#1",
        "Register in the format and Get",
        "Register (RSA private key, PKCS#1 RSAPrivateKey); Get (PKCS#8)",
        |s| {
            let der = local::ok(numbers(key).private_key_to_der())?;
            register_in_format(
                s,
                KeyFormatType::Pkcs1,
                &der,
                CryptographicAlgorithm::Rsa,
                2048,
                true,
                key,
            )
        },
    );
    s.check(
        AREA,
        "RSA Private Key: PKCS#8",
        "Register in the format and Get",
        "Register (RSA private key, PKCS#8 PrivateKeyInfo); Get (PKCS#8)",
        |s| {
            let der = local::ok(key.private_key_to_pkcs8())?;
            register_in_format(
                s,
                KeyFormatType::Pkcs8,
                &der,
                CryptographicAlgorithm::Rsa,
                2048,
                true,
                key,
            )
        },
    );
    s.check(
        AREA,
        "RSA Public Key: PKCS#1",
        "Register in the format and Get",
        "Register (RSA public key, PKCS#1 RSAPublicKey); Get (X.509)",
        |s| {
            let der = local::ok(numbers(key).public_key_to_der_pkcs1())?;
            register_in_format(
                s,
                KeyFormatType::Pkcs1,
                &der,
                CryptographicAlgorithm::Rsa,
                2048,
                false,
                key,
            )
        },
    );
    s.check(
        AREA,
        "RSA Public Key: PKCS#8",
        "Register in the format and Get",
        "Register (RSA public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
        |s| {
            let der = local::ok(key.public_key_to_der())?;
            let done = register_in_format(
                s,
                KeyFormatType::Pkcs8,
                &der,
                CryptographicAlgorithm::Rsa,
                2048,
                false,
                key,
            );
            of_private_keys(s, done)
        },
    );
    s.check(
        AREA,
        "RSA Public Key: X.509",
        "Register in the format and Get",
        "Register (RSA public key, SubjectPublicKeyInfo as X.509); Get (the same)",
        |s| {
            let der = local::ok(key.public_key_to_der())?;
            register_in_format(
                s,
                KeyFormatType::X509,
                &der,
                CryptographicAlgorithm::Rsa,
                2048,
                false,
                key,
            )
        },
    );
}

fn ec_formats(s: &mut Session) {
    const AREA: Area = Area::KeyFormat;
    let curve = Nid::X9_62_PRIME256V1;
    let key = local::ec(curve);

    s.check(
        AREA,
        "EC Private Key: Transparent EC Private Key",
        "the default format of Get",
        "Register (EC P-256 private key, PKCS#8); Get without Key Format Type",
        |s| {
            let (private, _public) = register_ec(s, curve)?;
            let block = kit::get_block(s, &private, None)?;
            expect_format(&block, KeyFormatType::TransparentEcPrivateKey)?;
            same_key(&private_of(&block)?, key)
        },
    );
    s.check(
        AREA,
        "EC Public Key: Transparent EC Public Key",
        "the default format of Get",
        "Register (EC P-256 public key, SubjectPublicKeyInfo); Get without Key Format Type",
        |s| {
            let (_private, public) = register_ec(s, curve)?;
            let block = kit::get_block(s, &public, None)?;
            expect_format(&block, KeyFormatType::TransparentEcPublicKey)?;
            same_key(&public_of(&block)?, key)
        },
    );

    let private_formats = [
        (
            "EC Private Key: Transparent EC Private Key",
            KeyFormatType::TransparentEcPrivateKey,
        ),
        ("EC Private Key: PKCS#8", KeyFormatType::Pkcs8),
        ("EC Private Key: ECPrivateKey", KeyFormatType::ECPrivateKey),
    ];
    for (row, format) in private_formats {
        s.check(
            AREA,
            row,
            "Get and Export asking for the format",
            &format!("Register (EC P-256 private key, PKCS#8); Get (Key Format Type {}); Export (the same)", Enumerated::Known(format)),
            |s| {
                let (private, _public) = register_ec(s, curve)?;
                fetch_in_format(s, &private, format, true, key)
            },
        );
    }
    let public_formats = [
        (
            "EC Public Key: Transparent EC Public Key",
            KeyFormatType::TransparentEcPublicKey,
        ),
        ("EC Public Key: PKCS#8", KeyFormatType::Pkcs8),
        ("EC Public Key: X.509", KeyFormatType::X509),
    ];
    for (row, format) in public_formats {
        s.check(
            AREA,
            row,
            "Get and Export asking for the format",
            &format!("Register (EC P-256 public key, SubjectPublicKeyInfo); Get (Key Format Type {}); Export (the same)", Enumerated::Known(format)),
            |s| {
                let (_private, public) = register_ec(s, curve)?;
                let fetched = fetch_in_format(s, &public, format, false, key);
                if format == KeyFormatType::Pkcs8 {
                    return of_private_keys(s, fetched);
                }
                fetched
            },
        );
    }

    s.check(
        AREA,
        "EC Private Key: PKCS#8",
        "Register in the format and Get",
        "Register (EC P-256 private key, PKCS#8); Get (PKCS#8)",
        |s| {
            let der = local::ok(key.private_key_to_pkcs8())?;
            register_in_format(
                s,
                KeyFormatType::Pkcs8,
                &der,
                CryptographicAlgorithm::Ec,
                256,
                true,
                key,
            )
        },
    );
    s.check(
        AREA,
        "EC Private Key: ECPrivateKey",
        "Register in the format and Get",
        "Register (EC P-256 private key, SEC 1 ECPrivateKey); Get (PKCS#8)",
        |s| {
            let der = local::ok(local::ok(key.ec_key())?.private_key_to_der())?;
            register_in_format(
                s,
                KeyFormatType::ECPrivateKey,
                &der,
                CryptographicAlgorithm::Ec,
                256,
                true,
                key,
            )
        },
    );
    s.check(
        AREA,
        "EC Public Key: PKCS#8",
        "Register in the format and Get",
        "Register (EC P-256 public key, SubjectPublicKeyInfo as PKCS#8); Get (X.509)",
        |s| {
            let der = local::ok(key.public_key_to_der())?;
            let done = register_in_format(
                s,
                KeyFormatType::Pkcs8,
                &der,
                CryptographicAlgorithm::Ec,
                256,
                false,
                key,
            );
            of_private_keys(s, done)
        },
    );
    s.check(
        AREA,
        "EC Public Key: X.509",
        "Register in the format and Get",
        "Register (EC P-256 public key, SubjectPublicKeyInfo as X.509); Get (the same)",
        |s| {
            let der = local::ok(key.public_key_to_der())?;
            register_in_format(
                s,
                KeyFormatType::X509,
                &der,
                CryptographicAlgorithm::Ec,
                256,
                false,
                key,
            )
        },
    );

    s.check(
        AREA,
        "Key Compression Type: EC Public Key Type Uncompressed",
        "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type Uncompressed)",
        |s| {
            let (_private, public) = register_ec(s, curve)?;
            let got = s.go("Get", |c| {
                c.get(&public)
                    .key_format(KeyFormatType::TransparentEcPublicKey)
                    .key_compression(KeyCompressionType::EcPublicKeyTypeUncompressed)
            })?;
            let block = got.object.key_block().ok_or_else(|| Fail::wrong("no key block"))?;
            ensure(
                matches!(block.key_material(), Some(KeyMaterial::TransparentEcPublicKey { q_string, .. }) if q_string.first() == Some(&4) && q_string.len() == 65),
                || "the point is not an uncompressed P-256 point".into(),
            )?;
            same_key(&public_of(block)?, key)
        },
    );
    s.check(
        AREA,
        "Key Compression Type: EC Public Key Type X9.62 Compressed Prime",
        "Get asking for it",
        "Register (EC P-256 public key); Get (Key Format Type Transparent EC Public Key, Key Compression Type X9.62 Compressed Prime)",
        |s| {
            let (_private, public) = register_ec(s, curve)?;
            let got = s.go("Get", |c| {
                c.get(&public)
                    .key_format(KeyFormatType::TransparentEcPublicKey)
                    .key_compression(KeyCompressionType::EcPublicKeyTypeX9_62CompressedPrime)
            })?;
            let block = got.object.key_block().ok_or_else(|| Fail::wrong("no key block"))?;
            ensure(
                matches!(block.key_material(), Some(KeyMaterial::TransparentEcPublicKey { q_string, .. }) if matches!(q_string.first(), Some(2 | 3)) && q_string.len() == 33),
                || "the point is not a compressed P-256 point".into(),
            )?;
            same_key(&public_of(block)?, key)
        },
    );
}

fn other_formats(s: &mut Session) {
    const AREA: Area = Area::KeyFormat;

    s.check(
        AREA,
        "Private Key: PKCS#12",
        "Import an archive with a key and its certificate",
        "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let password = "kmipkit-interop-password";
            let archive = local::ok(local::pkcs12(key, password))?;
            let secret = super::operations::register_password(s, password.as_bytes())?;
            let object = ManagedObject::PrivateKey(kit::key_block(
                KeyFormatType::Pkcs12,
                &archive,
                CryptographicAlgorithm::Ec,
                256,
            ));
            let new_id = s.name();
            let version = s.version();
            let (_, link) = link_attribute(version, LinkType::Pkcs12PasswordLink, &secret);
            let imported =
                s.go("Import", |c| c.import(new_id.as_str(), object).attribute(link))?;
            s.track(&imported.unique_identifier);
            // Cosmian KMS also makes a public key, which no Link of the
            // private key names: "<identifier>_pk".
            if s.server_is("cosmian") {
                s.track(&format!("{new_id}_pk").as_str().into());
            }
            let block = kit::get_block(s, &imported.unique_identifier, Some(KeyFormatType::Pkcs8))?;
            same_key(&private_of(&block)?, key)?;
            let kinds = [LinkType::Pkcs12CertificateLink, LinkType::CertificateLink];
            // In 2.x both are in Link.
            let mut tags: Vec<Tag> =
                kinds.iter().filter_map(|kind| Link::tag(*kind, version)).collect();
            tags.dedup();
            let links = kit::attributes(s, &imported.unique_identifier, &tags)?;
            s.note(format!("links of the private key: {links:?}"));
            let mut certificate = None;
            for link in links.iter().filter_map(Attribute::as_link) {
                let linked = Identifier::from(link.linked_object.to_string());
                if linked == secret {
                    continue;
                }
                s.track(&linked);
                if kinds.iter().any(|kind| link.link_type == *kind) {
                    certificate = Some(linked);
                }
            }
            let certificate = certificate.ok_or_else(|| {
                Fail::wrong(format!("the private key has no link to its certificate: {links:?}"))
            })?;
            let expected = local::ok(
                Pkcs12::from_der(&archive).and_then(|archive| archive.parse2(password)),
            )?
            .cert
            .expect("the archive has a certificate");
            let found = get_certificate(s, &certificate)?;
            ensure(local::ok(found.to_der())? == local::ok(expected.to_der())?, || {
                "the certificate it links to is not the one of the archive".into()
            })
        },
    );
    // The way Cosmian KMS documents: only against it (`--vendor cosmian`).
    if s.server_is("cosmian") {
        s.check(
        AREA,
        "Private Key: PKCS#12",
        "Import with the password in the link, as Cosmian documents",
        "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let password = "kmipkit-interop-password";
            let archive = local::ok(local::pkcs12(key, password))?;
            let object = ManagedObject::PrivateKey(kit::key_block(
                KeyFormatType::Pkcs12,
                &archive,
                CryptographicAlgorithm::Ec,
                256,
            ));
            let new_id = s.name();
            let imported = s.go("Import", |c| {
                c.import(new_id.as_str(), object).attribute(Attribute::Link(Link {
                    link_type: LinkType::Pkcs12PasswordLink.into(),
                    linked_object: password.into(),
                }))
            })?;
            s.track(&imported.unique_identifier);
            s.track(&format!("{new_id}_pk").as_str().into());
            let links = kit::attributes(s, &imported.unique_identifier, &[Tag::Link])?;
            for link in &links {
                if let Attribute::Link(link) = link {
                    s.track(&link.linked_object);
                }
            }
            let block = kit::get_block(s, &imported.unique_identifier, Some(KeyFormatType::Pkcs8))?;
            same_key(&private_of(&block)?, key)
        },
    );
    }

    // Verifying with the registered certificate shows the server reads the
    // key inside an X.509 certificate.
    s.check(
        AREA,
        "Certificate: X.509",
        "Signature Verify with a registered certificate",
        "Register (Certificate, X.509, RSA, Cryptographic Usage Mask Verify); Activate; Signature Verify (PKCS#1 v1.5, SHA-256) with the certificate's identifier (valid, then altered data)",
        |s| {
            let key = local::rsa();
            let der = local::ok(local::certificate(key, "kmipkit-interop-verify"))?;
            let id = kit::register(
                s,
                ManagedObject::Certificate(Certificate {
                    certificate_type: CertificateType::X509.into(),
                    certificate_value: der,
                }),
                vec![Attribute::CryptographicUsageMask(VERIFY)],
            )?;
            let _ = kit::activate(s, &id);
            let data = b"verified with a certificate";
            let signature = local::ok(local::sign(
                key,
                Some(HashingAlgorithm::Sha256),
                Some(local::RsaScheme::Pkcs1),
                data,
            ))?;
            let verify = |s: &mut Session, step: &str, data: &[u8]| {
                let parameters = kit::padded(
                    CryptographicAlgorithm::Rsa,
                    Some(kmipkit::spec::PaddingMethod::Pkcs1V1_5),
                    Some(HashingAlgorithm::Sha256),
                );
                Ok(s.go(step, |c| {
                    c.signature_verify(&id, data, signature.clone()).parameters(parameters)
                })?
                .validity_indicator)
            };
            let indicator = verify(s, "Signature Verify", data)?;
            ensure(indicator == Some(ValidityIndicator::Valid.into()), || {
                format!("a valid signature gives {indicator:?}")
            })?;
            let what = "Signature Verify of altered data";
            expect_invalid(s, what, |s| verify(s, what, b"something else"))
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The private part is looked at too, with the CRT values and without.
    #[test]
    fn a_private_key_of_another_public_key_is_not_accepted() {
        let rsa = numbers(local::rsa());
        let mut wrong = rsa.d().to_owned().unwrap();
        wrong.sub_word(2).unwrap();
        let block = |d: &openssl::bn::BigNumRef, p: Option<&openssl::bn::BigNumRef>| {
            let number = |n: Option<&openssl::bn::BigNumRef>| p.and(n).map(|n| signed(n).into());
            let material = KeyMaterial::TransparentRsaPrivateKey {
                modulus: signed(rsa.n()),
                private_exponent: Some(signed(d).into()),
                public_exponent: Some(signed(rsa.e())),
                p: number(rsa.p()),
                q: number(rsa.q()),
                prime_exponent_p: number(rsa.dmp1()),
                prime_exponent_q: number(rsa.dmq1()),
                crt_coefficient: number(rsa.iqmp()),
            };
            kit::transparent_block(material, CryptographicAlgorithm::Rsa, 2048)
        };
        for primes in [rsa.p(), None] {
            assert!(private_of(&block(rsa.d(), primes)).is_ok());
            assert!(private_of(&block(&wrong, primes)).is_err());
        }
        let ec = local::ec(Nid::X9_62_PRIME256V1);
        let sec1 = ec.ec_key().unwrap().private_key_to_der().unwrap();
        let read = |format| {
            private_of(&kit::key_block(
                format,
                &sec1,
                CryptographicAlgorithm::Ec,
                256,
            ))
        };
        assert!(read(KeyFormatType::ECPrivateKey).is_ok());
        assert!(read(KeyFormatType::Pkcs8).is_err());
    }
}
