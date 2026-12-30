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

/// A public key of RFC 4880, with the name `kmipkit-interop`: a new one, of
/// nobody.
const OPENPGP: &str = "\
-----BEGIN PGP PUBLIC KEY BLOCK-----\n\
\n\
mQENBGs08xkBCAC5XWQtrUWdhRbApIeX+gzKvIuT+95qc7iJ+I2D/vEvbLRwAhTx\n\
91y3/4dBs/6m8Na0doB8/MuUOkwK2IpqjcXZF+nYahly7iFCH4dWxe09hKEokgj5\n\
pBhcPEi6OLJjmP74A54uzIq8+EwYPoRyVVn+po70d1nzfpMYrweVmbf2zQGZiwRZ\n\
rdevS0eAvhWvbYrC+8YkprsR+53BR1quuf0ZYOdTIYoRTn2yWyKHmf92Z2Zo13Ys\n\
R1dDDGIhNgNdzVTz0W3xx7JNAexss2cNhOVwFqQKMpxKxoS9wkicJcanHucsblS/\n\
vnITE39SwcXW9ksn9ZrovErmrYK/XeQXer8bABEBAAG0D2ttaXBraXQtaW50ZXJv\n\
cIkBTgQTAQoAOBYhBK/zfNXaXgikxy6BI6V7fzY34IxYBQJrNPMZAhsDBQsJCAcC\n\
BhUKCQgLAgQWAgMBAh4BAheAAAoJEKV7fzY34IxY7j4IAI3QZ5HxgL8Vf4xKR5kQ\n\
T1fk5+hXSnYOfZwGki3IkoaWS8skQIeko2B9HA2INBq7lIOlkijG2NPrY4Lm4y4V\n\
QjX8YPpKMXXVoYssZqi8u52758xnkizG3cd2RSNy1BXUCXl8BIUc8nxgWciHgkve\n\
qm4jafeZqHHkZ95oen61gYxfhHpCEhDT+h9h87jFTBcCNIq8eFXU33INfa0WAgIu\n\
pmSws92NvWtrQyTbyFg/qaJQVbFBzN9xOla/v/ZT28BlacFbC/CGUgNxK08iAQzp\n\
bhvrrAN3nhWtA15Fms+72Kq4CW9T3Jg0jrLAGYWURSLirvL9Xnt1kwhP007pHWsh\n\
8qQ=\n\
=1heq\n\
-----END PGP PUBLIC KEY BLOCK-----";

/// The packets of an OpenPGP key, armored or not. A server may write the armor
/// again: other lines, other headers, no checksum (RFC 9580, 6.1).
fn openpgp_packets(key: &[u8]) -> Vec<u8> {
    let armor = String::from_utf8_lossy(key);
    if !armor
        .trim_start()
        .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    {
        return key.to_vec();
    }
    let body = armor
        .lines()
        .map(str::trim)
        .filter(|line| !(line.starts_with("-----") || line.starts_with('=') || line.contains(':')));
    openssl::base64::decode_block(&body.collect::<String>()).unwrap_or_default()
}

/// The password of the archives of the checks.
const PASSWORD: &str = "kmipkit-interop-password";

/// Tracks an object that a *Link* of the imported key names, or that the server
/// may have made by another name, if it is of the archive, its certificate or its public key: the server made it. Another is
/// told, and never destroyed.
fn track_linked(s: &mut Session, id: &Identifier, archive: &[u8]) -> Checked {
    let archive = local::ok(Pkcs12::from_der(archive).and_then(|it| it.parse2(PASSWORD)))?;
    let certificate = archive.cert.expect("the archive has a certificate");
    let key = archive.pkey.expect("the archive has a key");
    let its = match s.go("Get", |c| c.get(id)).map(|got| got.object) {
        Ok(ManagedObject::Certificate(its)) => {
            its.certificate_value == local::ok(certificate.to_der())?
        }
        Ok(ManagedObject::PublicKey(block)) => {
            public_of(&block).is_ok_and(|its| its.public_eq(&key))
        }
        Err(Fail(Outcome::Refused { reason, .. })) if kit::is_gone(&reason) => return Ok(()),
        _ => false,
    };
    if its {
        s.track(id);
    } else {
        s.note(format!(
            "the server has {id}, which is not of the archive: it is left as it was"
        ));
    }
    Ok(())
}

/// Registers the local RSA public key as a wrapping key, with these
/// *Cryptographic Parameters* as an attribute.
pub fn register_rsa_public(
    s: &mut Session,
    parameters: CryptographicParameters,
) -> Checked<Identifier> {
    let mut attributes = kit::key_attributes(
        CryptographicAlgorithm::Rsa,
        2048,
        VERIFY | CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::WRAP_KEY,
    );
    attributes.push(Attribute::CryptographicParameters(parameters));
    let block = kit::key_block(
        KeyFormatType::X509,
        &local::ok(local::rsa().public_key_to_der())?,
        CryptographicAlgorithm::Rsa,
        2048,
    );
    let public = kit::register(s, ManagedObject::PublicKey(block), attributes)?;
    kit::activate(s, &public)?;
    Ok(public)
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

    // [managed-objects/symmetric-key/create-and-get]
    // Get gives a Symmetric Key for a key that the server made.
    // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Create (6.1.8).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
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
    // [managed-objects/symmetric-key/register-and-get]
    // Get gives the same bytes that were registered.
    // KMIP: Symmetric Key (2.9 in 2.0 and 2.1, 2.2.9 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
    // 2.1, 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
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

    // [managed-objects/secret-data/register-and-get]
    // Get gives the same Secret Data, a password: its type and its bytes.
    // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SecretData"/>
    //     <Attributes>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SecretData>
    //       <SecretDataType type="Enumeration" value="Password"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(26 bytes)"/>
    //         </KeyValue>
    //       </KeyBlock>
    //     </SecretData>
    //   </RequestPayload>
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
    // [managed-objects/secret-data/create-and-get]
    // The server makes a secret of 256 bits, and Get gives it as Secret Data of 32 bytes.
    // It makes 2 checks: Secret Data | Secret Data (Create).
    // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Create (6.1.8).
    // It sends, in KMIP 2.1, for Secret Data:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SecretData"/>
    //     <Attributes>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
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

    // [managed-objects/private-key/create-key-pair-and-get]
    // Get gives the private key of a pair that the server made, and it is that of its public key.
    // It makes 2 checks: Private Key | Public Key.
    // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1,
    // 6.1.11 in 3.0).
    // It sends, in KMIP 2.1, for Private Key:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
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
    // [managed-objects/private-key/register-and-get]
    // Get gives the same private key that was registered.
    // KMIP: Private Key (2.5 in 2.0 and 2.1, 2.2.5 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign Decrypt UnwrapKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_8"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1216 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [managed-objects/public-key]
    // Get gives the same public key that was registered.
    // KMIP: Public Key (2.6 in 2.0 and 2.1, 2.2.6 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PublicKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Verify Encrypt WrapKey"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PublicKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="X_509"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(294 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PublicKey>
    //   </RequestPayload>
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

    // [managed-objects/certificate]
    // Get gives the same X.509 certificate that was registered, byte for byte.
    // It makes 2 checks: Certificate | Certificate: X.509.
    // KMIP: Certificate (2.1 in 2.0 and 2.1, 2.2.1 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1, for Certificate:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="Certificate"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <Certificate>
    //       <CertificateType type="Enumeration" value="X_509"/>
    //       <CertificateValue type="ByteString" value="(bytes)"/>
    //     </Certificate>
    //   </RequestPayload>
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

    // [managed-objects/certificate-request]
    // Get gives the same PKCS#10 request that was registered, byte for byte.
    // It makes 2 checks: Certificate Request | Certificate Request: PKCS#10.
    // KMIP: Certificate Request (2.2 in 2.0 and 2.1, 2.2.2 in 3.0); Register (6.1.39 in 2.0, 6.1.43
    // in 2.1, 6.1.50 in 3.0).
    // It sends, in KMIP 2.1, for Certificate Request:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="CertificateRequest"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <CertificateRequest>
    //       <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    //       <CertificateRequestValue type="ByteString" value="(667 bytes)"/>
    //     </CertificateRequest>
    //   </RequestPayload>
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

    // [managed-objects/opaque-object]
    // Get gives the same bytes that were registered, and their type, which is of a vendor.
    // KMIP: Opaque Object (2.3 in 2.0 and 2.1, 2.2.3 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in
    // 2.1, 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="OpaqueObject"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <OpaqueObject>
    //       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    //       <OpaqueDataValue type="ByteString" value="(100 bytes)"/>
    //     </OpaqueObject>
    //   </RequestPayload>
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

    // [managed-objects/split-key/register-and-get]
    // Get gives the same part of a key that was registered: which one it is, of how many, the
    // threshold and its bytes.
    // KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SplitKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SplitKey>
    //       <SplitKeyParts type="Integer" value="3"/>
    //       <KeyPartIdentifier type="Integer" value="1"/>
    //       <SplitKeyThreshold type="Integer" value="3"/>
    //       <SplitKeyMethod type="Enumeration" value="XOR"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SplitKey>
    //   </RequestPayload>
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

    // [managed-objects/pgp-key/create-get-and-register-what-get]
    // The server makes a PGP key, and what Get gives of it can be registered again as it came.
    // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Create (6.1.8).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PGPKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //   </RequestPayload>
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
    // [managed-objects/pgp-key/register-a-key-block-made-here]
    // The server takes a PGP key whose bytes it is not asked to understand.
    // KMIP: PGP Key (2.4 in 2.0 and 2.1, 2.2.4 in 3.0); Register (6.1.39 in 2.0, 6.1.43 in 2.1,
    // 6.1.50 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PGPKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PGPKey>
    //       <PGPKeyVersion type="Integer" value="4"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Raw"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(928 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PGPKey>
    //   </RequestPayload>
    s.check(
        AREA,
        "PGP Key",
        "Register a key block made here",
        "Register (PGP Key, version 4, an ASCII-armored public key of RFC 4880); Get, which gives the same key",
        |s| {
            let key = PgpKey {
                pgp_key_version: 4,
                key_block: KeyBlock::raw(OPENPGP.as_bytes(), CryptographicAlgorithm::Rsa, 2048),
            };
            let attributes = kit::key_attributes(
                CryptographicAlgorithm::Rsa,
                2048,
                CryptographicUsageMask::VERIFY,
            );
            let id = kit::register(s, ManagedObject::PgpKey(key), attributes)?;
            let got = kit::get(s, &id)?;
            let ManagedObject::PgpKey(key) = &got else {
                return Err(Fail::wrong(format!("Get returned a {}", kit::describe(&got))));
            };
            ensure(key.pgp_key_version == 4, || {
                format!("the key returned has PGP Key Version {}", key.pgp_key_version)
            })?;
            let got = openpgp_packets(got.key_bytes().unwrap_or_default());
            ensure(got == openpgp_packets(OPENPGP.as_bytes()), || {
                "the key returned is not the key that was stored".into()
            })
        },
    );
}

// --- Base objects ---------------------------------------------------------------------

fn base_objects(s: &mut Session) {
    const AREA: Area = Area::BaseObject;

    // [base-objects/attribute]
    // The server keeps an attribute of a vendor that it does not know, and gives it back with its
    // value.
    // It makes 2 checks: Attribute | Vendor Attribute.
    // KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Attribute Reference (5.5).
    // It sends, in KMIP 2.1, for Attribute:
    //   <Operation type="Enumeration" value="Create"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Attribute>
    //         <VendorIdentification type="TextString" value="kmipkit"/>
    //         <AttributeName type="TextString" value="interop-note"/>
    //         <AttributeValue type="TextString" value="set by the client"/>
    //       </Attribute>
    //     </Attributes>
    //   </RequestPayload>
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

    // [base-objects/credential/username-and-password-in-the-request]
    // The server answers a request with a user name and a password: those of --username, if it
    // gives them.
    // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <Authentication>
    //         <Credential>
    //           <CredentialType type="Enumeration" value="UsernameAndPassword"/>
    //           <CredentialValue>
    //             <Username type="TextString" value="kmipkit-interop-user"/>
    //             <Password type="TextString"
    //                 value="not checked by a server that trusts the certificate"/>
    //           </CredentialValue>
    //         </Credential>
    //       </Authentication>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA,
        "Credential",
        "Username and Password in the request header",
        "Query with a Credential (Username and Password)",
        |s| {
            s.with_credential(Credential::UsernameAndPassword {
                username: "kmipkit-interop-user".into(),
                password: Some("not checked by a server that trusts the certificate".into()),
            })?;
            let result = s.go("Query", |c| {
                c.query([QueryFunction::QueryServerInformation])
            });
            s.reconnect();
            result.map(|_| ())
        },
    );
    // [base-objects/credential/device-in-the-request-header]
    // The server answers a request whose client says which device it is.
    // KMIP: Credential (9.11 in 2.0 and 2.1, 9.9 in 3.0); Authentication (9.4).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <Authentication>
    //         <Credential>
    //           <CredentialType type="Enumeration" value="Device"/>
    //           <CredentialValue>
    //             <DeviceSerialNumber type="TextString" value="kmipkit-interop-serial"/>
    //             <Password type="TextString"
    //                 value="not checked by a server that trusts the certificate"/>
    //             <DeviceIdentifier type="TextString" value="kmipkit-interop-device"/>
    //             <NetworkIdentifier type="TextString" value="kmipkit-interop-network"/>
    //             <MachineIdentifier type="TextString" value="kmipkit-interop-machine"/>
    //             <MediaIdentifier type="TextString" value="kmipkit-interop-media"/>
    //           </CredentialValue>
    //         </Credential>
    //       </Authentication>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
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
    // [base-objects/credential/none-in-the-request-header]
    // The server answers a client that sends no Credential, and is known by its certificate alone.
    // KMIP: Authentication (9.4).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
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

    // [base-objects/nonce]
    // With the IV that the client gives, the server encrypts as OpenSSL does: the same bytes and
    // the same tag.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(25 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="1938577695B4D3F211304F6E"/>
    //   </RequestPayload>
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

    // [base-objects/authenticated-encryption-additional-data]
    // The additional data protects the message: OpenSSL opens it with them, and Decrypt gives the
    // data with the same ones and refuses others.
    // KMIP: Authenticated Encryption Additional Data (7.1 in 2.0, 7.3 in 2.1 and 3.0); Encrypt
    // (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <RandomIV type="Boolean" value="true"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(19 bytes)"/>
    //     <AuthenticatedEncryptionAdditionalData type="ByteString" value="686561646572"/>
    //   </RequestPayload>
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
            kit::is_sealed(&iv, &tag)?;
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

    // [base-objects/correlation-value/hash-in-three-parts]
    // A hash made in three requests is that of the three parts together. The server gives a
    // Correlation Value with the first, and the others carry it.
    // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
    // in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Hash (6.1.23
    // in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
    // It sends, in KMIP 2.1, for Correlation Value:
    //   <Operation type="Enumeration" value="Hash"/>
    //   <RequestPayload>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="61"/>
    //     <InitIndicator type="Boolean" value="true"/>
    //   </RequestPayload>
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

    // [base-objects/correlation-value/mac-in-three-parts]
    // A MAC made in three requests is the one that OpenSSL computes of the three parts together.
    // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
    // in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); MAC (6.1.31 in
    // 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
    // It sends, in KMIP 2.1, for Correlation Value:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="6F6E6520"/>
    //     <InitIndicator type="Boolean" value="true"/>
    //   </RequestPayload>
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

    // [base-objects/correlation-value/encrypt-and-decrypt-in-parts-aes-256]
    // Data encrypted in several requests are what OpenSSL gives for all of it, and are decrypted in
    // several requests too.
    // It makes 3 checks: Correlation Value | Init Indicator | Final Indicator.
    // KMIP: Correlation Value (7.4 in 2.0, 7.8 in 2.1 and 3.0); Init Indicator (7.13 in 2.0, 7.17
    // in 2.1, 7.18 in 3.0); Final Indicator (7.10 in 2.0, 7.14 in 2.1, 7.15 in 3.0); Encrypt
    // (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0).
    // It sends, in KMIP 2.1, for Correlation Value:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="CBC"/>
    //       <PaddingMethod type="Enumeration" value="PKCS5"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="1D3C5B7A99B8D7F61534537291B0CFEE"/>
    //     <InitIndicator type="Boolean" value="true"/>
    //   </RequestPayload>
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

    // [transparent-keys/symmetric-key]
    // A key registered in this structure is given back in it and as its bytes.
    // It makes 2 checks: Symmetric Key | Symmetric Key: Transparent Symmetric Key.
    // KMIP: Transparent Symmetric Key (3.4 in 2.0 and 2.1, 3.5 in 3.0).
    // It sends, in KMIP 2.1, for Symmetric Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SymmetricKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <Key type="ByteString" value="(32 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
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

    // [transparent-keys/rsa-private-key/register-in-this-structure-and-get]
    // A key registered with all its numbers is the same key in PKCS#8 and in this structure.
    // It makes 2 checks: RSA Private Key | RSA Private Key: Transparent RSA Private Key.
    // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <Modulus type="BigInteger" value="(264 bytes)"/>
    //             <PrivateExponent type="BigInteger" value="(256 bytes)"/>
    //             <PublicExponent type="BigInteger" value="0000000000010001"/>
    //             <P type="BigInteger" value="(136 bytes)"/>
    //             <Q type="BigInteger" value="(136 bytes)"/>
    //             <PrimeExponentP type="BigInteger" value="(128 bytes)"/>
    //             <PrimeExponentQ type="BigInteger" value="(136 bytes)"/>
    //             <CRTCoefficient type="BigInteger" value="(136 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [transparent-keys/rsa-private-key/get-a-key-the-server-generated]
    // Both keys of a pair that the server made are given in their structures, with the same
    // modulus.
    // It makes 2 checks: RSA Private Key | RSA Public Key.
    // KMIP: Transparent RSA Private Key (3.7 in 2.0 and 2.1, 3.8 in 3.0); Transparent RSA Public
    // Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="TransparentRSAPrivateKey"/>
    //   </RequestPayload>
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

    // [transparent-keys/rsa-public-key]
    // A key registered with its two numbers is the same key in X.509 and in this structure.
    // It makes 2 checks: RSA Public Key | RSA Public Key: Transparent RSA Public Key.
    // KMIP: Transparent RSA Public Key (3.8 in 2.0 and 2.1, 3.9 in 3.0).
    // It sends, in KMIP 2.1, for RSA Public Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PublicKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PublicKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentRSAPublicKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <Modulus type="BigInteger" value="(264 bytes)"/>
    //             <PublicExponent type="BigInteger" value="0000000000010001"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PublicKey>
    //   </RequestPayload>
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

    // [transparent-keys/ec-private-key/register-in-this-structure-and-get]
    // A key registered with its curve and its number is the same key in PKCS#8 and in this
    // structure.
    // It makes 2 checks: EC Private Key | EC Private Key: Transparent EC Private Key.
    // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0).
    // It sends, in KMIP 2.1, for EC Private Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <RecommendedCurve type="Enumeration" value="P_256"/>
    //             <D type="BigInteger" value="(32 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [transparent-keys/ec-private-key/get-a-key-the-server-generated]
    // Both keys of a pair that the server made are given in their structures: the point of the
    // public key is that of the private one.
    // It makes 2 checks: EC Private Key | EC Public Key.
    // KMIP: Transparent EC Private Key (3.11 in 2.0 and 2.1, 3.12 in 3.0); Transparent EC Public
    // Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
    // It sends, in KMIP 2.1, for EC Private Key:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="TransparentECPrivateKey"/>
    //   </RequestPayload>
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

    // [transparent-keys/ec-public-key]
    // A key registered with its curve and its point is given back with the same ones.
    // It makes 2 checks: EC Public Key | EC Public Key: Transparent EC Public Key.
    // KMIP: Transparent EC Public Key (3.12 in 2.0 and 2.1, 3.13 in 3.0).
    // It sends, in KMIP 2.1, for EC Public Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PublicKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PublicKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <RecommendedCurve type="Enumeration" value="P_256"/>
    //             <QString type="ByteString" value="(65 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </PublicKey>
    //   </RequestPayload>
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

    // [transparent-keys/dsa-private-key]
    // A key registered with its numbers is given back with the same ones.
    // It makes 2 checks: DSA Private Key | DSA Private Key: Transparent DSA Private Key.
    // KMIP: Transparent DSA Private Key (3.5 in 2.0 and 2.1, 3.6 in 3.0).
    // It sends, in KMIP 2.1, for DSA Private Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentDSAPrivateKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <P type="BigInteger" value="(264 bytes)"/>
    //             <Q type="BigInteger" value="(40 bytes)"/>
    //             <G type="BigInteger" value="(264 bytes)"/>
    //             <X type="BigInteger" value="(32 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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

    // [transparent-keys/dsa-public-key]
    // A key registered with its numbers is given back with the same ones.
    // It makes 2 checks: DSA Public Key | DSA Public Key: Transparent DSA Public Key.
    // KMIP: Transparent DSA Public Key (3.6 in 2.0 and 2.1, 3.7 in 3.0).
    // It sends, in KMIP 2.1, for DSA Public Key:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PublicKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Verify"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PublicKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentDSAPublicKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <P type="BigInteger" value="(264 bytes)"/>
    //             <Q type="BigInteger" value="(40 bytes)"/>
    //             <G type="BigInteger" value="(264 bytes)"/>
    //             <Y type="BigInteger" value="(264 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="DSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PublicKey>
    //   </RequestPayload>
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
    // [transparent-keys/dh-private-key]
    // A key registered with its numbers is given back with the same ones.
    // KMIP: Transparent DH Private Key (3.9 in 2.0 and 2.1, 3.10 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentDHPrivateKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <P type="BigInteger" value="(264 bytes)"/>
    //             <Q type="BigInteger" value="(40 bytes)"/>
    //             <G type="BigInteger" value="(256 bytes)"/>
    //             <X type="BigInteger" value="(32 bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [transparent-keys/dh-public-key]
    // A key registered with its numbers is given back with the same ones.
    // KMIP: Transparent DH Public Key (3.10 in 2.0 and 2.1, 3.11 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PublicKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="DH"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="KeyAgreement"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PublicKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="TransparentDHPublicKey"/>
    //         <KeyValue>
    //           <KeyMaterial>
    //             <P type="BigInteger" value="(264 bytes)"/>
    //             <Q type="BigInteger" value="(40 bytes)"/>
    //             <G type="BigInteger" value="(256 bytes)"/>
    //             <Y type="BigInteger" value="(bytes)"/>
    //           </KeyMaterial>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="DH"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PublicKey>
    //   </RequestPayload>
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

    // [key-formats/symmetric-key-raw/the-default-format-of-get]
    // Get without a format gives a symmetric key as its bytes: Raw.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
    // [key-formats/symmetric-key-raw/get-and-export-asking-for-the-format]
    // Get and Export give the bytes that were registered when they are asked for Raw.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24 in
    // 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="Raw"/>
    //   </RequestPayload>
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
    // [key-formats/symmetric-key-transparent-symmetric-key]
    // A key that the server made is the same in this structure and as its bytes.
    // It makes 2 checks: Symmetric Key: Transparent Symmetric Key | Symmetric Key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent Symmetric Key (3.4 in 2.0 and
    // 2.1, 3.5 in 3.0).
    // It sends, in KMIP 2.1, for Symmetric Key: Transparent Symmetric Key:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="TransparentSymmetricKey"/>
    //   </RequestPayload>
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
    // [key-formats/symmetric-key-opaque]
    // The server gives a symmetric key as Opaque when it is asked for so.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="Opaque"/>
    //   </RequestPayload>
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

    // [key-formats/secret-data-raw]
    // Get without a format gives a secret as its bytes: Raw.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in
    // 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
    // [key-formats/secret-data-opaque]
    // A secret registered as Opaque is given back with the same bytes.
    // KMIP: Secret Data (2.7 in 2.0 and 2.1, 2.2.7 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
    // 4.29 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SecretData"/>
    //     <Attributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <SecretData>
    //       <SecretDataType type="Enumeration" value="Password"/>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="Opaque"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(24 bytes)"/>
    //         </KeyValue>
    //       </KeyBlock>
    //     </SecretData>
    //   </RequestPayload>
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

    // [key-formats/default-format-of-a-generated-pair]
    // Get without a format gives a key of a pair in the one that KMIP says is the default of its
    // type.
    // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
    // [key-formats/default-format-of-a-generated-pair]
    // Get without a format gives a key of a pair in the one that KMIP says is the default of its
    // type.
    // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
        // [key-formats/get-and-export-in-the-format]
        // Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
        // key that was registered.
        // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
        // Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
        //   </RequestPayload>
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
        // [key-formats/get-and-export-in-the-format]
        // Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
        // key that was registered.
        // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
        // Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
        //   </RequestPayload>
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

    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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

    // [key-formats/default-format-of-a-generated-pair]
    // Get without a format gives a key of a pair in the one that KMIP says is the default of its
    // type.
    // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
    // [key-formats/default-format-of-a-generated-pair]
    // Get without a format gives a key of a pair in the one that KMIP says is the default of its
    // type.
    // It makes 4 checks: RSA Private Key: PKCS#1 | RSA Public Key: PKCS#1 | EC Private Key:
    // Transparent EC Private Key | EC Public Key: Transparent EC Public Key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29
    // in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //   </RequestPayload>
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
        // [key-formats/get-and-export-in-the-format]
        // Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
        // key that was registered.
        // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
        // Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
        //   </RequestPayload>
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
        // [key-formats/get-and-export-in-the-format]
        // Get and Export give the key in the format they are asked for, and OpenSSL reads in it the
        // key that was registered.
        // It makes 13 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Private Key:
        // Transparent RSA Private Key | RSA Public Key: PKCS#1 | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Export (6.1.18 in 2.0 and 2.1, 6.1.24
        // in 3.0); Key Format Type (4.26 in 2.0 and 2.1, 4.29 in 3.0).
        // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change KeyFormatType):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyFormatType type="Enumeration" value="PKCS_1"/>
        //   </RequestPayload>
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

    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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
    // [key-formats/register-and-get-in-the-format]
    // The server takes a key in that format, and gives the same key in PKCS#8 if it is private and
    // in X.509 if it is public.
    // It makes 9 checks: RSA Private Key: PKCS#1 | RSA Private Key: PKCS#8 | RSA Public Key: PKCS#1
    // | RSA Public Key: PKCS#8 | and more.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
    // and 2.1, 4.29 in 3.0).
    // It sends, in KMIP 2.1, for RSA Private Key: PKCS#1 (in the others change
    // CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, KeyFormatType,
    // KeyMaterial and more):
    //   <Operation type="Enumeration" value="Register"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <CryptographicLength type="Integer" value="2048"/>
    //       <CryptographicUsageMask type="Integer" value="Sign"/>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_1"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(1190 bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //         <CryptographicLength type="Integer" value="2048"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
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

    // [key-formats/key-compression-type-ec-public-key-type]
    // The server gives the point of a public key with its two coordinates when it is asked for so.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
    // 2.1, 3.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeUncompressed"/>
    //   </RequestPayload>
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
    // [key-formats/key-compression-type-ec-public-key-type-2]
    // The server gives the point of a public key compressed, with one coordinate, when it is asked
    // for so.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Transparent EC Public Key (3.12 in 2.0 and
    // 2.1, 3.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="TransparentECPublicKey"/>
    //     <KeyCompressionType type="Enumeration" value="ECPublicKeyTypeX9_62CompressedPrime"/>
    //   </RequestPayload>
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

    // [key-formats/private-key-pkcs-12]
    // From an archive whose password is in a secret of the server, it takes the key and its
    // certificate: the key has a Link to the certificate, which is that of the archive.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //       </Link>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
    s.check(
        AREA,
        "Private Key: PKCS#12",
        "Import an archive with a key and its certificate",
        "Register (Secret Data: the password); Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link to the secret); Get; Get Attributes (Link); Get of the certificate it links to, which must be the one of the archive",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let archive = local::ok(local::pkcs12(key, PASSWORD))?;
            let secret = super::operations::register_password(s, PASSWORD.as_bytes())?;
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
                track_linked(s, &format!("{new_id}_pk").as_str().into(), &archive)?;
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
                track_linked(s, &linked, &archive)?;
                if kinds.iter().any(|kind| link.link_type == *kind) {
                    certificate = Some(linked);
                }
            }
            let certificate = certificate.ok_or_else(|| {
                Fail::wrong(format!("the private key has no link to its certificate: {links:?}"))
            })?;
            let expected = local::ok(
                Pkcs12::from_der(&archive).and_then(|archive| archive.parse2(PASSWORD)),
            )?
            .cert
            .expect("the archive has a certificate");
            let found = get_certificate(s, &certificate)?;
            ensure(local::ok(found.to_der())? == local::ok(expected.to_der())?, || {
                "the certificate it links to is not the one of the archive".into()
            })
        },
    );
    // [vendor-cosmian/import-a-pkcs-12-with-its-password]
    // Cosmian KMS takes the password of an archive in the Link itself: the key can be read, and has
    // a Link to its certificate.
    // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Link (4.31 in 2.0 and 2.1).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Import"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    //     <ObjectType type="Enumeration" value="PrivateKey"/>
    //     <Attributes>
    //       <Link>
    //         <LinkType type="Enumeration" value="PKCS_12PasswordLink"/>
    //         <LinkedObjectIdentifier type="TextString" value="kmipkit-interop-password"/>
    //       </Link>
    //     </Attributes>
    //     <PrivateKey>
    //       <KeyBlock>
    //         <KeyFormatType type="Enumeration" value="PKCS_12"/>
    //         <KeyValue>
    //           <KeyMaterial type="ByteString" value="(bytes)"/>
    //         </KeyValue>
    //         <CryptographicAlgorithm type="Enumeration" value="EC"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //       </KeyBlock>
    //     </PrivateKey>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "Import: a PKCS#12 with its password in the link",
        "an EC P-256 key",
        "Import (Private Key, PKCS#12 key block, Link PKCS#12 Password Link whose Linked Object Identifier is the password itself); Get",
        |s| {
            let key = local::ec(Nid::X9_62_PRIME256V1);
            let archive = local::ok(local::pkcs12(key, PASSWORD))?;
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
                    linked_object: PASSWORD.into(),
                }))
            })?;
            s.track(&imported.unique_identifier);
            track_linked(s, &format!("{new_id}_pk").as_str().into(), &archive)?;
            let links = kit::attributes(s, &imported.unique_identifier, &[Tag::Link])?;
            for link in &links {
                if let Attribute::Link(link) = link {
                    track_linked(s, &link.linked_object, &archive)?;
                }
            }
            let block = kit::get_block(s, &imported.unique_identifier, Some(KeyFormatType::Pkcs8))?;
            same_key(&private_of(&block)?, key)
        },
    );

    // Verifying with the registered certificate shows the server reads the
    // key inside an X.509 certificate.
    // [key-formats/certificate-x-509]
    // A signature is verified with a certificate that was registered: Valid for its data, and not
    // for other data.
    // KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Certificate (2.1 in 2.0
    // and 2.1, 2.2.1 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="SignatureVerify"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(27 bytes)"/>
    //     <SignatureData type="ByteString" value="(256 bytes)"/>
    //   </RequestPayload>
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
