//! Algorithms and modes: key generation, key pairs, encryption, signatures,
//! MACs, hashes, key derivation and key wrapping.
//!
//! Wherever OpenSSL has the algorithm, the server's result is compared with
//! what OpenSSL computes, in both directions.

use kmipkit::byok;
use kmipkit::jws::JwsKey;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::objects::{
    KeyBlock, KeyInformation, KeyValue, KeyWrappingData, ManagedObject,
};
use kmipkit::protocol::operations::{DerivationParameters, KeyWrappingSpecification};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod,
    DigitalSignatureAlgorithm, EncodingOption, Enumeration, HashingAlgorithm, KeyFormatType,
    KeyWrapType, LinkType, ObjectType, PaddingMethod, RecommendedCurve, Tag, ValidityIndicator,
    WrappingMethod,
};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::symm::{Cipher, Mode};

use super::objects::{private_of, register_ec, register_rsa, register_rsa_public};
use super::operations::{expect_link, register_password};
use super::versions::kem_usage;
use crate::harness::{Area, Checked, Fail, Outcome, Session, ensure};
use crate::kit::{self, cipher_usage, mac_usage, wrap_usage};
use crate::local::{self, RsaScheme};

pub fn run(s: &mut Session) {
    key_generation(s);
    key_pairs(s);
    symmetric_encryption(s);
    asymmetric_encryption(s);
    signatures(s);
    macs(s);
    hashes(s);
    derivations(s);
    wrapping(s);
}

const SIGN: CryptographicUsageMask = CryptographicUsageMask::SIGN;
const VERIFY: CryptographicUsageMask = CryptographicUsageMask::VERIFY;

/// An algorithm of a later KMIP version, as the number the server reads: the
/// library does not write its name in a 2.x message.
fn by_value(algorithm: CryptographicAlgorithm) -> Enumerated<CryptographicAlgorithm> {
    Enumerated::Unknown(algorithm.value())
}

// --- Create ----------------------------------------------------------------------------

fn key_generation(s: &mut Session) {
    use CryptographicAlgorithm as A;
    let keys: [(&str, A, i32, CryptographicUsageMask); 18] = [
        ("AES-128", A::Aes, 128, cipher_usage()),
        ("AES-192", A::Aes, 192, cipher_usage()),
        ("AES-256", A::Aes, 256, cipher_usage()),
        ("AES-512 (for XTS)", A::Aes, 512, cipher_usage()),
        ("ChaCha20-256", A::ChaCha20, 256, cipher_usage()),
        (
            "ChaCha20-Poly1305-256",
            A::ChaCha20Poly1305,
            256,
            cipher_usage(),
        ),
        ("HMAC-SHA1", A::HmacSha1, 160, mac_usage()),
        ("HMAC-SHA224", A::HmacSha224, 224, mac_usage()),
        ("HMAC-SHA256", A::HmacSha256, 256, mac_usage()),
        ("HMAC-SHA384", A::HmacSha384, 384, mac_usage()),
        ("HMAC-SHA512", A::HmacSha512, 512, mac_usage()),
        ("HMAC-SHA3-256", A::HmacSha3_256, 256, mac_usage()),
        ("HMAC-SHA3-512", A::HmacSha3_512, 512, mac_usage()),
        // The length the test cases of the standard give a three-key 3DES key
        // (SKFF-M-4-21 and the others of the kind).
        ("3DES-168", A::TripleDes, 168, cipher_usage()),
        ("Camellia-256", A::Camellia, 256, cipher_usage()),
        ("ARIA-256", A::Aria, 256, cipher_usage()),
        ("SM4-128", A::Sm4, 128, cipher_usage()),
        ("Twofish-256", A::Twofish, 256, cipher_usage()),
    ];
    for (row, algorithm, bits, usage) in keys {
        // [key-generation/create]
        // The server makes a key of that algorithm: Get gives as many bytes as its length says, and
        // its attributes are those that were asked for.
        // It makes 18 checks: AES-128 | AES-192 | AES-256 | AES-512 (for XTS) | and more.
        // KMIP: Create (6.1.8); Cryptographic Algorithm (4.13 in 2.0 and 2.1, 4.15 in 3.0);
        // Cryptographic Length (4.15 in 2.0 and 2.1, 4.17 in 3.0).
        // It sends, in KMIP 2.1, for AES-128 (in the others change CryptographicAlgorithm,
        // CryptographicLength, CryptographicUsageMask):
        //   <Operation type="Enumeration" value="Create"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //       <Name>
        //         <NameValue type="TextString" value="$NAME_0"/>
        //         <NameType type="Enumeration" value="UninterpretedTextString"/>
        //       </Name>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            Area::KeyGeneration,
            row,
            "Create and Get",
            &format!(
                "Create (Symmetric Key, {}, {bits}); Get; Get Attributes (Cryptographic Algorithm, Cryptographic Length)",
                algorithm.name()
            ),
            |s| {
                let name = s.name();
                let id = s
                    .go("Create", |c| {
                        c.create(ObjectType::SymmetricKey)
                            .attribute(Attribute::CryptographicAlgorithm(algorithm.into()))
                            .attribute(Attribute::CryptographicLength(bits))
                            .usage(usage)
                            .name(name)
                    })?
                    .unique_identifier;
                s.track(&id);
                let key = kit::get_bytes(s, &id)?;
                ensure(kit::key_bits(algorithm, key.len()) == bits, || {
                    format!("the key has {} bits", key.len() * 8)
                })?;
                let found = kit::attributes(s, &id, &[Tag::CryptographicAlgorithm, Tag::CryptographicLength])?;
                ensure(
                    found.contains(&Attribute::CryptographicAlgorithm(algorithm.into()))
                        && found.contains(&Attribute::CryptographicLength(bits)),
                    || format!("the attributes are {found:?}"),
                )
            },
        );
    }
}

// --- Create Key Pair -------------------------------------------------------------------

/// What the public key of a generated pair must be.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Rsa(u32),
    Ec(Nid),
    Other(Id),
    Dsa(u32),
    Dh(u32),
    /// An algorithm this OpenSSL may not have: how the SubjectPublicKeyInfo
    /// starts, up to the key, and the bytes of the key.
    Spki(&'static [u8], usize),
}

/// FIPS 203, 204 and 205, with the object identifiers NIST gives them.
pub(super) const ML_KEM_768: Kind = Kind::Spki(
    b"\x30\x82\x04\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02\x03\x82\x04\xA1\x00",
    1184,
);
pub(super) const ML_DSA_65: Kind = Kind::Spki(
    b"\x30\x82\x07\xB2\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xA1\x00",
    1952,
);
const ML_KEM_512: Kind = Kind::Spki(
    b"\x30\x82\x03\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x01\x03\x82\x03\x21\x00",
    800,
);
const ML_KEM_1024: Kind = Kind::Spki(
    b"\x30\x82\x06\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x03\x03\x82\x06\x21\x00",
    1568,
);
const ML_DSA_44: Kind = Kind::Spki(
    b"\x30\x82\x05\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00",
    1312,
);
const ML_DSA_87: Kind = Kind::Spki(
    b"\x30\x82\x0A\x32\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0A\x21\x00",
    2592,
);
const SLH_DSA_SHA2_128S: Kind = Kind::Spki(
    b"\x30\x30\x30\x0B\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x14\x03\x21\x00",
    32,
);

/// The SubjectPublicKeyInfo of a public key that came as its bytes: one of
/// RFC 8410 by the algorithm its key block says, since one of SLH-DSA has as
/// many, and a post-quantum one by how many there are.
pub fn public_key_info(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    raw: &[u8],
) -> Checked<Vec<u8>> {
    let start: &[u8] = match (algorithm, raw.len()) {
        (Some(Enumerated::Known(CryptographicAlgorithm::Ed25519)), 32) => {
            b"\x30\x2A\x30\x05\x06\x03\x2B\x65\x70\x03\x21\x00"
        }
        (Some(Enumerated::Known(CryptographicAlgorithm::Ed448)), 57) => {
            b"\x30\x43\x30\x05\x06\x03\x2B\x65\x71\x03\x3A\x00"
        }
        (Some(Enumerated::Known(CryptographicAlgorithm::Ecdh)), 32) => {
            b"\x30\x2A\x30\x05\x06\x03\x2B\x65\x6E\x03\x21\x00"
        }
        (Some(Enumerated::Known(CryptographicAlgorithm::Ecdh)), 56) => {
            b"\x30\x42\x30\x05\x06\x03\x2B\x65\x6F\x03\x39\x00"
        }
        _ => b"",
    };
    if !start.is_empty() {
        return Ok([start, raw].concat());
    }
    [
        ML_KEM_512,
        ML_KEM_768,
        ML_KEM_1024,
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
        SLH_DSA_SHA2_128S,
    ]
    .iter()
    .find_map(|kind| match kind {
        Kind::Spki(start, length) if *length == raw.len() => Some([start, raw].concat()),
        _ => None,
    })
    .ok_or_else(|| {
        Fail::wrong(format!(
            "the public key came as {} bytes, of no known algorithm",
            raw.len()
        ))
    })
}

fn key_pairs(s: &mut Session) {
    use CryptographicAlgorithm as A;
    use RecommendedCurve as C;
    type Pair = (
        &'static str,
        &'static str,
        Enumerated<A>,
        Option<i32>,
        Option<C>,
        Kind,
    );
    let pairs: Vec<Pair> = vec![
        (
            "RSA-1024",
            "RSA",
            A::Rsa.into(),
            Some(1024),
            None,
            Kind::Rsa(1024),
        ),
        (
            "RSA-2048",
            "RSA",
            A::Rsa.into(),
            Some(2048),
            None,
            Kind::Rsa(2048),
        ),
        (
            "RSA-3072",
            "RSA",
            A::Rsa.into(),
            Some(3072),
            None,
            Kind::Rsa(3072),
        ),
        (
            "RSA-4096",
            "RSA",
            A::Rsa.into(),
            Some(4096),
            None,
            Kind::Rsa(4096),
        ),
        (
            "EC P-192",
            "EC",
            A::Ec.into(),
            Some(192),
            Some(C::P192),
            Kind::Ec(Nid::X9_62_PRIME192V1),
        ),
        (
            "EC P-224",
            "EC",
            A::Ec.into(),
            Some(224),
            Some(C::P224),
            Kind::Ec(Nid::SECP224R1),
        ),
        (
            "EC P-256",
            "EC",
            A::Ec.into(),
            Some(256),
            Some(C::P256),
            Kind::Ec(Nid::X9_62_PRIME256V1),
        ),
        (
            "EC P-256",
            "ECDSA",
            A::Ecdsa.into(),
            Some(256),
            Some(C::P256),
            Kind::Ec(Nid::X9_62_PRIME256V1),
        ),
        (
            "EC P-256",
            "ECDH",
            A::Ecdh.into(),
            Some(256),
            Some(C::P256),
            Kind::Ec(Nid::X9_62_PRIME256V1),
        ),
        (
            "EC P-256",
            "EC, the curve implied by the length",
            A::Ec.into(),
            Some(256),
            None,
            Kind::Ec(Nid::X9_62_PRIME256V1),
        ),
        (
            "EC P-384",
            "EC",
            A::Ec.into(),
            Some(384),
            Some(C::P384),
            Kind::Ec(Nid::SECP384R1),
        ),
        (
            "EC P-521",
            "EC",
            A::Ec.into(),
            Some(521),
            Some(C::P521),
            Kind::Ec(Nid::SECP521R1),
        ),
        (
            "EC secp256k1",
            "EC",
            A::Ec.into(),
            Some(256),
            Some(C::Secp256k1),
            Kind::Ec(Nid::SECP256K1),
        ),
        (
            "EC brainpoolP256r1",
            "EC",
            A::Ec.into(),
            Some(256),
            Some(C::Brainpoolp256r1),
            Kind::Ec(Nid::BRAINPOOL_P256R1),
        ),
        (
            "X25519",
            "ECDH with CURVE25519",
            A::Ecdh.into(),
            Some(256),
            Some(C::Curve25519),
            Kind::Other(Id::X25519),
        ),
        (
            "X25519",
            "EC with CURVE25519",
            A::Ec.into(),
            Some(256),
            Some(C::Curve25519),
            Kind::Other(Id::X25519),
        ),
        (
            "X448",
            "ECDH with CURVE448",
            A::Ecdh.into(),
            Some(448),
            Some(C::Curve448),
            Kind::Other(Id::X448),
        ),
        (
            "Ed25519",
            "Cryptographic Algorithm Ed25519",
            A::Ed25519.into(),
            Some(256),
            None,
            Kind::Other(Id::ED25519),
        ),
        (
            "Ed25519",
            "Cryptographic Algorithm Ed25519 with CURVE25519",
            A::Ed25519.into(),
            Some(256),
            Some(C::Curve25519),
            Kind::Other(Id::ED25519),
        ),
        (
            "Ed448",
            "Cryptographic Algorithm Ed448",
            A::Ed448.into(),
            Some(456),
            None,
            Kind::Other(Id::ED448),
        ),
        (
            "DSA-2048",
            "DSA",
            A::Dsa.into(),
            Some(2048),
            None,
            Kind::Dsa(2048),
        ),
        (
            "DH-2048",
            "DH",
            A::Dh.into(),
            Some(2048),
            None,
            Kind::Dh(2048),
        ),
        (
            "ML-KEM-512",
            "by name",
            A::MlKem512.into(),
            None,
            None,
            ML_KEM_512,
        ),
        (
            "ML-KEM-512",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlKem512),
            None,
            None,
            ML_KEM_512,
        ),
        (
            "ML-KEM-768",
            "by name",
            A::MlKem768.into(),
            None,
            None,
            ML_KEM_768,
        ),
        (
            "ML-KEM-768",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlKem768),
            None,
            None,
            ML_KEM_768,
        ),
        (
            "ML-KEM-1024",
            "by name",
            A::MlKem1024.into(),
            None,
            None,
            ML_KEM_1024,
        ),
        (
            "ML-KEM-1024",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlKem1024),
            None,
            None,
            ML_KEM_1024,
        ),
        (
            "ML-DSA-44",
            "by name",
            A::MlDsa44.into(),
            None,
            None,
            ML_DSA_44,
        ),
        (
            "ML-DSA-44",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlDsa44),
            None,
            None,
            ML_DSA_44,
        ),
        (
            "ML-DSA-65",
            "by name",
            A::MlDsa65.into(),
            None,
            None,
            ML_DSA_65,
        ),
        (
            "ML-DSA-65",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlDsa65),
            None,
            None,
            ML_DSA_65,
        ),
        (
            "ML-DSA-87",
            "by name",
            A::MlDsa87.into(),
            None,
            None,
            ML_DSA_87,
        ),
        (
            "ML-DSA-87",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::MlDsa87),
            None,
            None,
            ML_DSA_87,
        ),
        (
            "SLH-DSA-SHA2-128s",
            "by name",
            A::SlhDsaSha2_128s.into(),
            None,
            None,
            SLH_DSA_SHA2_128S,
        ),
        (
            "SLH-DSA-SHA2-128s",
            "by the KMIP 3.0 value, in this version's message",
            by_value(A::SlhDsaSha2_128s),
            None,
            None,
            SLH_DSA_SHA2_128S,
        ),
    ];
    for (row, variant, algorithm, bits, curve, kind) in pairs {
        let sent = format!(
            "Create Key Pair (Cryptographic Algorithm {algorithm}{}{}); Get the public key (PKCS#8); Get Attributes (Link)",
            bits.map_or(String::new(), |b| format!(", Cryptographic Length {b}")),
            curve.map_or(String::new(), |c| format!(
                ", Recommended Curve {}",
                c.name()
            )),
        );
        // [key-pairs/create]
        // The server makes a pair of that algorithm: each key has a Link to the other, and OpenSSL
        // reads the public one as a key of that algorithm, length or curve.
        // It makes 36 checks: RSA-1024: RSA | RSA-2048: RSA | RSA-3072: RSA | RSA-4096: RSA | and
        // more.
        // KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Cryptographic Domain
        // Parameters (4.14 in 2.0 and 2.1, 4.16 in 3.0).
        // It sends, in KMIP 2.1, for RSA-1024: RSA (in the others change CryptographicAlgorithm,
        // CryptographicDomainParameters, CryptographicLength, CryptographicUsageMask, Name and
        // more):
        //   <Operation type="Enumeration" value="CreateKeyPair"/>
        //   <RequestPayload>
        //     <CommonAttributes>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <CryptographicLength type="Integer" value="1024"/>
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
        s.check(Area::KeyPair, row, variant, &sent, |s| {
            let (private_usage, public_usage) = match kind {
                Kind::Other(Id::X25519 | Id::X448) => (
                    CryptographicUsageMask::DECRYPT,
                    CryptographicUsageMask::ENCRYPT,
                ),
                Kind::Dh(_) => (
                    CryptographicUsageMask::KEY_AGREEMENT,
                    CryptographicUsageMask::KEY_AGREEMENT,
                ),
                ML_KEM_512 | ML_KEM_768 | ML_KEM_1024 => kem_usage(),
                _ => (SIGN, VERIFY),
            };
            let (private, public) = kit::create_key_pair(
                s,
                algorithm,
                bits,
                curve.map(Into::into),
                private_usage,
                public_usage,
            )?;
            expect_link(s, &private, LinkType::PublicKeyLink, &public)?;
            expect_link(s, &public, LinkType::PrivateKeyLink, &private)?;
            let der = kit::public_key_info(s, &public)?;
            if let Kind::Spki(start, length) = kind {
                return ensure(
                    der.starts_with(start) && der.len() == start.len() + length,
                    || {
                        format!(
                            "the public key is not a SubjectPublicKeyInfo of {row}: {}",
                            kit::hex(&der)
                        )
                    },
                );
            }
            let key = PKey::public_key_from_der(&der).map_err(|error| {
                Fail::wrong(format!("OpenSSL cannot read the public key: {error}"))
            })?;
            match kind {
                Kind::Rsa(bits) => ensure(key.id() == Id::RSA && key.bits() == bits, || {
                    format!("the public key is {:?} of {} bits", key.id(), key.bits())
                }),
                Kind::Ec(nid) => {
                    let curve = key.ec_key().ok().and_then(|ec| ec.group().curve_name());
                    ensure(curve == Some(nid), || {
                        format!("the public key is {:?} on {curve:?}", key.id())
                    })
                }
                Kind::Other(id) => ensure(key.id() == id, || {
                    format!("the public key is {:?}, expected {id:?}", key.id())
                }),
                Kind::Dsa(bits) => ensure(key.id() == Id::DSA && key.bits() == bits, || {
                    format!("the public key is {:?} of {} bits", key.id(), key.bits())
                }),
                Kind::Dh(bits) => ensure(
                    matches!(key.id(), Id::DH | Id::DHX) && key.bits() == bits,
                    || format!("the public key is {:?} of {} bits", key.id(), key.bits()),
                ),
                Kind::Spki(..) => unreachable!("compared above"),
            }
        });
    }
}

// --- Encrypt and Decrypt ---------------------------------------------------------------

/// A symmetric cipher to check against OpenSSL.
struct Symmetric {
    area: Area,
    row: &'static str,
    variant: &'static str,
    key_algorithm: CryptographicAlgorithm,
    key_bytes: usize,
    parameters: CryptographicParameters,
    iv_bytes: usize,
    plaintext_bytes: usize,
    /// The OpenSSL cipher, and whether it pads.
    local: Option<(Cipher, bool)>,
    aead: bool,
}

fn symmetric_encryption(s: &mut Session) {
    use BlockCipherMode as M;
    use CryptographicAlgorithm as A;
    let aes = |mode: M, padding: Option<PaddingMethod>| kit::mode(A::Aes, mode, padding);
    let plain = |algorithm: A| kit::padded(algorithm, None, None);
    let ciphers = vec![
        Symmetric {
            area: Area::Encryption,
            row: "AES-GCM",
            variant: "AES-128",
            key_algorithm: A::Aes,
            key_bytes: 16,
            parameters: aes(M::Gcm, None),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_128_gcm(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-GCM",
            variant: "AES-192",
            key_algorithm: A::Aes,
            key_bytes: 24,
            parameters: aes(M::Gcm, None),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_192_gcm(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-GCM",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Gcm, None),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_gcm(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CBC (PKCS#5 padding)",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Cbc, Some(PaddingMethod::Pkcs5)),
            iv_bytes: 16,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_cbc(), true)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CBC (PKCS#5 padding)",
            variant: "AES-128",
            key_algorithm: A::Aes,
            key_bytes: 16,
            parameters: aes(M::Cbc, Some(PaddingMethod::Pkcs5)),
            iv_bytes: 16,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_128_cbc(), true)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CBC (no padding)",
            variant: "AES-256, Padding Method None",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Cbc, Some(PaddingMethod::None)),
            iv_bytes: 16,
            plaintext_bytes: 48,
            local: Some((Cipher::aes_256_cbc(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CBC (PKCS#5 padding)",
            variant: "AES-256, no Padding Method: the server pads (the standard gives no default)",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Cbc, None),
            iv_bytes: 16,
            plaintext_bytes: 48,
            local: Some((Cipher::aes_256_cbc(), true)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-ECB",
            variant: "AES-256, Padding Method None",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Ecb, Some(PaddingMethod::None)),
            iv_bytes: 0,
            plaintext_bytes: 48,
            local: Some((Cipher::aes_256_ecb(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-ECB",
            variant: "AES-256, PKCS5",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Ecb, Some(PaddingMethod::Pkcs5)),
            iv_bytes: 0,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_ecb(), true)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CTR",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Ctr, None),
            iv_bytes: 16,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_ctr(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CFB",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Cfb, None),
            iv_bytes: 16,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_cfb128(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-OFB",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Ofb, None),
            iv_bytes: 16,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_ofb(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-CCM",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Ccm, None),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::aes_256_ccm(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-XTS",
            variant: "a 512-bit key",
            key_algorithm: A::Aes,
            key_bytes: 64,
            parameters: aes(M::Xts, None),
            iv_bytes: 16,
            plaintext_bytes: 48,
            local: Some((Cipher::aes_256_xts(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES-XTS",
            variant: "a 256-bit key",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::Xts, None),
            iv_bytes: 16,
            plaintext_bytes: 48,
            local: Some((Cipher::aes_128_xts(), false)),
            aead: false,
        },
        // KMIP has no Block Cipher Mode for GCM-SIV.
        Symmetric {
            area: Area::VendorCosmian,
            row: "AES-GCM-SIV",
            variant: "AES-256, Cosmian's Block Cipher Mode 0x80000002",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: kit::mode(A::Aes, Enumerated::Unknown(0x8000_0002), None),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: None,
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES Key Wrap (RFC 3394) as a mode of Encrypt",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::NISTKeyWrap, None),
            iv_bytes: 0,
            plaintext_bytes: 32,
            local: None,
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "AES Key Wrap with Padding (RFC 5649) as a mode of Encrypt",
            variant: "AES-256",
            key_algorithm: A::Aes,
            key_bytes: 32,
            parameters: aes(M::AESKeyWrapPadding, None),
            iv_bytes: 0,
            plaintext_bytes: 20,
            local: None,
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "ChaCha20-Poly1305",
            variant: "a ChaCha20-Poly1305 key",
            key_algorithm: A::ChaCha20Poly1305,
            key_bytes: 32,
            parameters: plain(A::ChaCha20Poly1305),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::chacha20_poly1305(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "ChaCha20-Poly1305",
            variant: "a ChaCha20 key, Cryptographic Algorithm ChaCha20Poly1305",
            key_algorithm: A::ChaCha20,
            key_bytes: 32,
            parameters: plain(A::ChaCha20Poly1305),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::chacha20_poly1305(), false)),
            aead: true,
        },
        Symmetric {
            area: Area::Encryption,
            row: "ChaCha20",
            variant: "a 12-byte nonce (RFC 8439)",
            key_algorithm: A::ChaCha20,
            key_bytes: 32,
            parameters: plain(A::ChaCha20),
            iv_bytes: 12,
            plaintext_bytes: 45,
            local: Some((Cipher::chacha20(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "ChaCha20",
            variant: "an 8-byte nonce (the original ChaCha20)",
            key_algorithm: A::ChaCha20,
            key_bytes: 32,
            parameters: plain(A::ChaCha20),
            iv_bytes: 8,
            plaintext_bytes: 45,
            local: Some((Cipher::chacha20(), false)),
            aead: false,
        },
        Symmetric {
            area: Area::Encryption,
            row: "3DES-CBC",
            variant: "a 192-bit key, PKCS5",
            key_algorithm: A::TripleDes,
            key_bytes: 24,
            parameters: kit::mode(A::TripleDes, M::Cbc, Some(PaddingMethod::Pkcs5)),
            iv_bytes: 8,
            plaintext_bytes: 45,
            local: Some((Cipher::des_ede3_cbc(), true)),
            aead: false,
        },
    ];
    for cipher in ciphers {
        symmetric(s, &cipher);
    }
    // What a server does then says something of it, and is no failure.
    // [encryption/aes-gcm]
    // With the Tag Length, the server gives the ciphertext and the tag that OpenSSL computes.
    // Without it, which KMIP says has to be given with GCM, it refuses, or gives the same
    // ciphertext and that tag, whole or its start.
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
    //     <Data type="ByteString" value="(45 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
    //   </RequestPayload>
    s.check(
        Area::Encryption,
        "AES-GCM",
        "AES-256, without Tag Length",
        "Register (AES key of 256 bits); Activate; Encrypt (AES, GCM, IV/Counter/Nonce, Tag Length 16), which must work; Encrypt (another IV/Counter/Nonce, no Tag Length): it is refused, or the ciphertext and the tag are those OpenSSL computes",
        |s| {
            let material = kit::bytes(50, 32);
            let id = kit::register_symmetric(s, A::Aes, &material, cipher_usage())?;
            let plaintext = kit::bytes(51, 45);
            let seal =
                |iv| local::ok(local::seal(Cipher::aes_256_gcm(), &material, iv, &[], &plaintext));
            let encrypt = |s: &mut Session, iv: &[u8], tag_length| {
                let parameters = CryptographicParameters {
                    tag_length,
                    ..kit::mode(A::Aes, M::Gcm, None)
                };
                s.go("Encrypt", |c| {
                    c.encrypt(&id, plaintext.clone())
                        .parameters(parameters)
                        .iv(iv)
                })
            };
            let iv = kit::bytes(52, 12);
            let (ciphertext, expected) = seal(&iv)?;
            // Without this, a server that has no AES-GCM would pass.
            let whole = encrypt(s, &iv, Some(16))?;
            ensure(
                whole.data.as_ref().is_some_and(|data| **data == ciphertext)
                    && whole.authenticated_encryption_tag.as_deref() == Some(&expected[..]),
                || "with a Tag Length, it is not what OpenSSL computes".into(),
            )?;
            // A key takes an IV only once (NIST SP 800-38D, 8), so this has another.
            let iv = kit::bytes(53, 12);
            let (ciphertext, expected) = seal(&iv)?;
            let encrypted = match encrypt(s, &iv, None) {
                Err(Fail(Outcome::Refused { reason, .. })) => {
                    s.note(format!(
                        "refused with {reason}: KMIP 2.1 (4.16) says that it SHALL be provided"
                    ));
                    return Ok(());
                }
                encrypted => encrypted?,
            };
            let tag = encrypted.authenticated_encryption_tag.unwrap_or_default();
            s.note(format!("the server takes it, with a tag of {} bytes", tag.len()));
            ensure(encrypted.data.as_ref().is_some_and(|data| **data == ciphertext), || {
                "the ciphertext is not the one OpenSSL computes".into()
            })?;
            ensure(tag.len() >= 4 && expected.starts_with(&tag), || {
                "the tag is not the one OpenSSL computes".into()
            })
        },
    );
}

/// What AES-256-GCM-SIV (RFC 8452) gives for the key, the nonce and the data
/// of [`symmetric`]: the ciphertext and the tag, computed with OpenSSL 3.5,
/// since older ones do not have it.
const GCM_SIV: (&[u8; 45], &[u8; 16]) = (
    b"\x8a\xe9\x23\xe8\xee\x2f\x12\x45\x62\x11\x55\x70\x17\x70\xe4\
      \xa8\xea\x18\x1d\x1c\x92\x84\xff\x68\x1b\x79\xcc\x15\x9b\x6e\
      \x10\x28\xf6\xc6\x92\xe9\x98\x89\x8c\x38\x95\x07\x70\x25\x4e",
    b"\x75\xdb\x0f\xd5\xe1\x61\x9d\x83\x1e\x48\xed\x14\xc7\x24\x5d\x44",
);

fn symmetric(s: &mut Session, cipher: &Symmetric) {
    let what = format!(
        "Cryptographic Algorithm {}{}{}",
        cipher
            .parameters
            .cryptographic_algorithm
            .map_or(String::new(), |a| a.to_string()),
        cipher
            .parameters
            .block_cipher_mode
            .map_or(String::new(), |m| format!(", Block Cipher Mode {m}")),
        cipher
            .parameters
            .padding_method
            .map_or(String::new(), |p| format!(", Padding Method {p}")),
    );
    let sent = format!(
        "Register ({} key of {} bits); Activate; Encrypt ({what}, IV/Counter/Nonce of {} bytes, {} bytes of data) compared with OpenSSL; Decrypt of OpenSSL's ciphertext",
        cipher.key_algorithm.name(),
        kit::key_bits(cipher.key_algorithm, cipher.key_bytes),
        cipher.iv_bytes,
        cipher.plaintext_bytes
    );
    // [encryption/symmetric]
    // With a key that was registered, the server encrypts what OpenSSL gives with the same key, IV
    // and data, and decrypts it again.
    // It makes 23 checks: AES-GCM: AES-128 | AES-GCM: AES-192 | AES-GCM: AES-256 | AES-CBC (PKCS#5
    // padding): AES-256 | and more.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1, for AES-GCM: AES-128 (in the others change BlockCipherMode,
    // CryptographicAlgorithm, Data, IVCounterNonce, PaddingMethod and more):
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(45 bytes)"/>
    //     <IVCounterNonce type="ByteString" value="34537291B0CFEE0D2C4B6A89"/>
    //   </RequestPayload>
    s.check(cipher.area, cipher.row, cipher.variant, &sent, |s| {
        let material = kit::bytes(50, cipher.key_bytes);
        let id = kit::register_symmetric(s, cipher.key_algorithm, &material, cipher_usage())?;
        let plaintext = kit::bytes(51, cipher.plaintext_bytes);
        let iv = kit::bytes(52, cipher.iv_bytes);
        let encrypted = s.go("Encrypt", |c| {
            let call = c
                .encrypt(&id, plaintext.clone())
                .parameters(cipher.parameters.clone());
            if iv.is_empty() {
                call
            } else {
                call.iv(iv.clone())
            }
        })?;
        let ciphertext = encrypted
            .data
            .clone()
            .ok_or_else(|| Fail::wrong("no Data"))?
            .to_vec();
        let tag = encrypted.authenticated_encryption_tag.clone();
        if cipher.aead {
            ensure(tag.is_some(), || {
                "no Authenticated Encryption Tag in the response".into()
            })?;
        }
        if let Some(returned) = &encrypted.iv_counter_nonce {
            ensure(*returned == iv, || {
                "the response has another IV/Counter/Nonce than the request".into()
            })?;
        }

        // The server's ciphertext is the one OpenSSL computes.
        let (expected, expected_tag) = match (cipher.local, cipher.aead) {
            (Some((local, _)), true) => {
                let (ciphertext, tag) =
                    local::ok(local::seal(local, &material, &iv, &[], &plaintext))?;
                (ciphertext, Some(tag))
            }
            (Some((local, padding)), false) => {
                // OpenSSL's ChaCha20 takes the block counter, zero, in
                // front of the nonce.
                let counter = if cipher.row == "ChaCha20" {
                    16 - iv.len()
                } else {
                    0
                };
                let iv = [vec![0; counter], iv.clone()].concat();
                let iv = (!iv.is_empty()).then_some(&iv[..]);
                (
                    local::ok(local::crypt(
                        local,
                        Mode::Encrypt,
                        &material,
                        iv,
                        &plaintext,
                        padding,
                    ))?,
                    None,
                )
            }
            (None, _) => match cipher
                .parameters
                .block_cipher_mode
                .and_then(Enumerated::known)
            {
                Some(BlockCipherMode::NISTKeyWrap) => (
                    local::ok(local::aes_wrap(&material, &plaintext, false))?,
                    None,
                ),
                Some(BlockCipherMode::AESKeyWrapPadding) => (
                    local::ok(local::aes_wrap(&material, &plaintext, true))?,
                    None,
                ),
                _ => (GCM_SIV.0.to_vec(), Some(GCM_SIV.1.to_vec())),
            },
        };
        ensure(ciphertext == expected, || {
            format!(
                "the ciphertext ({}) is not the one OpenSSL computes ({})",
                kit::hex(&ciphertext),
                kit::hex(&expected)
            )
        })?;
        if expected_tag.is_some() {
            ensure(tag == expected_tag, || {
                "the tag is not the one OpenSSL computes".into()
            })?;
        }

        // And the server decrypts it.
        let tag = expected_tag.or(tag);
        let decrypted = s.go("Decrypt", |c| {
            let mut call = c
                .decrypt(&id, expected)
                .parameters(cipher.parameters.clone());
            if !iv.is_empty() {
                call = call.iv(iv.clone());
            }
            if let Some(tag) = tag {
                call = call.tag(tag);
            }
            call
        })?;
        ensure(decrypted.data == Some(plaintext.into()), || {
            "Decrypt returned other data".into()
        })
    });
}

/// Encrypts with one key and decrypts with the other, on the server.
fn round_trip(
    s: &mut Session,
    encryption_key: &Identifier,
    decryption_key: &Identifier,
    parameters: Option<CryptographicParameters>,
) -> Checked {
    let plaintext = kit::bytes(53, 32);
    let encrypted = s.go("Encrypt", |c| {
        let call = c.encrypt(encryption_key, plaintext.clone());
        match parameters.clone() {
            Some(parameters) => call.parameters(parameters),
            None => call,
        }
    })?;
    let ciphertext = encrypted
        .data
        .ok_or_else(|| Fail::wrong("no Data"))?
        .to_vec();
    ensure(ciphertext != plaintext, || {
        "the data came back as it was sent".into()
    })?;
    s.note(format!(
        "{} bytes of ciphertext for 32 of plaintext; IV/Counter/Nonce {}, tag {}",
        ciphertext.len(),
        encrypted
            .iv_counter_nonce
            .as_ref()
            .map_or("absent".into(), |iv| format!("{} bytes", iv.len())),
        encrypted
            .authenticated_encryption_tag
            .as_ref()
            .map_or("absent".into(), |t| format!("{} bytes", t.len())),
    ));
    let decrypted = s.go("Decrypt", |c| {
        let mut call = c.decrypt(decryption_key, ciphertext);
        if let Some(parameters) = parameters.clone() {
            call = call.parameters(parameters);
        }
        if let Some(iv) = encrypted.iv_counter_nonce.clone() {
            call = call.iv(iv);
        }
        if let Some(tag) = encrypted.authenticated_encryption_tag.clone() {
            call = call.tag(tag);
        }
        call
    })?;
    ensure(decrypted.data == Some(plaintext.into()), || {
        "Decrypt returned other data".into()
    })
}

fn oaep(hash: HashingAlgorithm) -> CryptographicParameters {
    kit::padded(
        CryptographicAlgorithm::Rsa,
        Some(PaddingMethod::Oaep),
        Some(hash),
    )
}

/// The same parameters with nothing of the mask.
fn maskless(parameters: CryptographicParameters) -> CryptographicParameters {
    CryptographicParameters {
        mask_generator: None,
        mask_generator_hashing_algorithm: None,
        ..parameters
    }
}

/// A check whose request leaves out the *Mask Generator Hashing Algorithm*,
/// with SHA-256 for the message. The standard says two things of it: SHA-1
/// (KMIP 2.1, 4.16), and SHA-256 in the test case CS-AC-M-2. Either is right,
/// and a note says which it is.
fn with_either_mask(
    s: &mut Session,
    body: impl Fn(&mut Session, HashingAlgorithm) -> Checked,
) -> Checked {
    let mut hash = HashingAlgorithm::Sha1;
    let mut result = body(s, hash);
    if matches!(result, Err(Fail(Outcome::Wrong(_)))) {
        hash = HashingAlgorithm::Sha256;
        result = body(s, hash);
    }
    if result.is_ok() {
        s.note(format!(
            "without a Mask Generator Hashing Algorithm this server takes {}",
            hash.name()
        ));
    }
    result
}

/// RSA between the server and OpenSSL, in the two directions.
fn rsa_both_ways(
    s: &mut Session,
    parameters: &CryptographicParameters,
    hash: Option<HashingAlgorithm>,
    mask: Option<HashingAlgorithm>,
) -> Checked {
    let (private, public) = register_rsa(s)?;
    let plaintext = kit::bytes(54, 32);
    let encrypted = s.go("Encrypt", |c| {
        c.encrypt(&public, plaintext.clone())
            .parameters(parameters.clone())
    })?;
    let ciphertext = encrypted.data.ok_or_else(|| Fail::wrong("no Data"))?;
    let opened = local::rsa_decrypt_masked(local::rsa(), hash, mask, &ciphertext);
    ensure(opened.as_ref().ok() == Some(&plaintext), || {
        "OpenSSL cannot decrypt what the server encrypted with these parameters".into()
    })?;
    let ciphertext = local::rsa_encrypt_masked(local::rsa(), hash, mask, &plaintext);
    let ciphertext = local::ok(ciphertext)?;
    let decrypted = s.go("Decrypt", |c| {
        c.decrypt(&private, ciphertext)
            .parameters(parameters.clone())
    })?;
    ensure(decrypted.data == Some(plaintext.into()), || {
        "Decrypt returned other data".into()
    })
}

fn asymmetric_encryption(s: &mut Session) {
    use HashingAlgorithm as H;
    let rsa: Vec<(&str, String, CryptographicParameters, Option<H>)> =
        [H::Sha1, H::Sha256, H::Sha384, H::Sha512]
            .into_iter()
            .map(|hash| {
                (
                    "RSA-OAEP",
                    format!("Hashing Algorithm {}", hash.name()),
                    oaep(hash),
                    Some(hash),
                )
            })
            .chain([(
                "RSA PKCS#1 v1.5",
                "Padding Method PKCS1 v1.5".to_string(),
                kit::padded(
                    CryptographicAlgorithm::Rsa,
                    Some(PaddingMethod::Pkcs1V1_5),
                    None,
                ),
                None,
            )])
            .collect();
    for (row, variant, parameters, hash) in rsa {
        // [encryption/rsa]
        // OpenSSL decrypts what the server encrypts with the public key, and the server decrypts
        // with the private one what OpenSSL encrypts.
        // It makes 5 checks: RSA-OAEP: Hashing Algorithm SHA-1 | RSA-OAEP: Hashing Algorithm
        // SHA-256 | RSA-OAEP: Hashing Algorithm SHA-384 | RSA-OAEP: Hashing Algorithm SHA-512 | and
        // more.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for RSA-OAEP: Hashing Algorithm SHA-1 (in the others change
        // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm, PaddingMethod):
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="OAEP"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_1"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Encryption,
            row,
            &variant,
            "Register an RSA-2048 pair made here; Activate; Encrypt with the public key and decrypt with OpenSSL; encrypt with OpenSSL and Decrypt with the private key",
            |s| rsa_both_ways(s, &parameters, hash, hash),
        );
    }
    // [encryption/rsa-oaep]
    // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    // the server took that one or the hash of OAEP.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    // and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="OAEP"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Encryption,
        "RSA-OAEP",
        "SHA-256, without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        |s| {
            with_either_mask(s, |s, mask| {
                rsa_both_ways(s, &maskless(oaep(H::Sha256)), Some(H::Sha256), Some(mask))
            })
        },
    );

    // KMIP does not say how data is encrypted with these keys: each product
    // has its own way.
    // [vendor-cosmian/rsa-oaep-with-aes-128-gcm-hybrid]
    // Cosmian KMS encrypts data longer than an RSA key with a new AES key, which it encrypts with
    // the RSA one: Decrypt gives the data back.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Encrypt"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "RSA-OAEP with AES-128-GCM (hybrid)",
        "an RSA key, Cryptographic Algorithm AES",
        "Register an RSA-2048 pair; Activate; Encrypt with the public key (Cryptographic Algorithm AES); Decrypt with the private key",
        |s| {
            let (private, public) = register_rsa(s)?;
            let parameters = kit::padded(CryptographicAlgorithm::Aes, None, None);
            round_trip(s, &public, &private, Some(parameters))
        },
    );
    for (variant, curve) in [
        ("P-256", RecommendedCurve::P256),
        ("P-384", RecommendedCurve::P384),
        ("P-521", RecommendedCurve::P521),
    ] {
        let bits = if curve == RecommendedCurve::P521 {
            521
        } else if curve == RecommendedCurve::P384 {
            384
        } else {
            256
        };
        // [vendor-cosmian/ecies]
        // Cosmian KMS encrypts with a public key of a curve, with a scheme that KMIP does not have:
        // Decrypt gives the data back.
        // It makes 3 checks: P-256 | P-384 | P-521.
        // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
        // 6.1.16 in 3.0).
        // It sends, in KMIP 2.1, for P-256:
        //   <Operation type="Enumeration" value="Encrypt"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(32 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::VendorCosmian,
            "ECIES (NIST curves)",
            variant,
            "Create Key Pair (EC, the curve; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key",
            |s| {
                let (private, public) = kit::key_pair(
                    s,
                    CryptographicAlgorithm::Ec,
                    Some(bits),
                    Some(curve.into()),
                    CryptographicUsageMask::DECRYPT,
                    CryptographicUsageMask::ENCRYPT,
                )?;
                round_trip(s, &public, &private, None)
            },
        );
    }
    // [vendor-cosmian/salsa-sealed-box-x25519]
    // Cosmian KMS encrypts with an X25519 public key, with a scheme that KMIP does not have:
    // Decrypt gives the data back.
    // KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16
    // in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicDomainParameters>
    //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    //       </CryptographicDomainParameters>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Decrypt"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="Encrypt"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        Area::VendorCosmian,
        "Salsa sealed box (X25519)",
        "an X25519 pair",
        "Create Key Pair (ECDH, CURVE25519; Encrypt / Decrypt); Activate; Encrypt with the public key, no Cryptographic Parameters; Decrypt with the private key",
        |s| {
            let (private, public) = kit::key_pair(
                s,
                CryptographicAlgorithm::Ecdh,
                Some(256),
                Some(RecommendedCurve::Curve25519.into()),
                CryptographicUsageMask::DECRYPT,
                CryptographicUsageMask::ENCRYPT,
            )?;
            round_trip(s, &public, &private, None)
        },
    );
}

// --- Sign and Signature Verify -----------------------------------------------------------

/// Signs on the server and verifies here, signs here and verifies on the
/// server, and checks that the server rejects a signature of other data.
#[allow(clippy::too_many_arguments)]
fn sign_both_ways(
    s: &mut Session,
    private: &Identifier,
    public: &Identifier,
    key: &PKey<Private>,
    parameters: &CryptographicParameters,
    hash: Option<HashingAlgorithm>,
    scheme: Option<RsaScheme>,
) -> Checked {
    let data = b"the message both ends sign".to_vec();
    let signed = s.go("Sign", |c| {
        c.sign(private, data.clone()).parameters(parameters.clone())
    })?;
    let signature = signed
        .signature_data
        .ok_or_else(|| Fail::wrong("no Signature Data"))?;
    let valid = verify_here(s, key, hash, scheme, &data, &signature)?;
    ensure(valid, || {
        format!(
            "OpenSSL does not accept the server's signature for these parameters; {}",
            what_it_is(key, &data, &signature)
        )
    })?;

    let signature = local::ok(local::sign(key, hash, scheme, &data))?;
    let verified = s.go("Signature Verify", |c| {
        c.signature_verify(public, data.clone(), signature.clone())
            .parameters(parameters.clone())
    })?;
    ensure(
        verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
        || {
            format!(
                "a signature made by OpenSSL gives {:?}",
                verified.validity_indicator
            )
        },
    )?;
    match s.go("Signature Verify of other data", |c| {
        c.signature_verify(public, &b"another message"[..], signature.clone())
            .parameters(parameters.clone())
    }) {
        Ok(answer) => ensure(
            answer.validity_indicator == Some(ValidityIndicator::Invalid.into()),
            || {
                format!(
                    "a signature of other data gives {:?}",
                    answer.validity_indicator
                )
            },
        ),
        Err(Fail(Outcome::Refused { reason, .. })) => {
            s.note(format!(
                "a signature of other data is refused with {reason} instead of answered Invalid"
            ));
            Ok(())
        }
        Err(other) => Err(other),
    }
}

/// Verifies with OpenSSL. An ECDSA signature may come as the two numbers one
/// after the other instead of as the usual DER structure.
fn verify_here(
    s: &mut Session,
    key: &PKey<Private>,
    hash: Option<HashingAlgorithm>,
    scheme: Option<RsaScheme>,
    data: &[u8],
    signature: &[u8],
) -> Checked<bool> {
    if local::verify(key, hash, scheme, data, signature).unwrap_or(false) {
        return Ok(true);
    }
    if key.id() == Id::EC && signature.len() == 2 * key.bits().div_ceil(8) as usize {
        let (r, t) = signature.split_at(signature.len() / 2);
        let r = local::ok(openssl::bn::BigNum::from_slice(r))?;
        let t = local::ok(openssl::bn::BigNum::from_slice(t))?;
        let der = local::ok(
            local::ok(openssl::ecdsa::EcdsaSig::from_private_components(r, t))?.to_der(),
        )?;
        if local::verify(key, hash, scheme, data, &der).unwrap_or(false) {
            s.note("the ECDSA signature is r || s, not the DER structure");
            return Ok(true);
        }
    }
    Ok(false)
}

/// Says which signature scheme a signature the check did not expect is
/// valid under, if any of the usual ones.
fn what_it_is(key: &PKey<Private>, data: &[u8], signature: &[u8]) -> String {
    use HashingAlgorithm as H;
    let schemes: &[Option<RsaScheme>] = if key.id() == Id::RSA {
        &[Some(RsaScheme::Pkcs1), Some(RsaScheme::Pss)]
    } else {
        &[None]
    };
    for scheme in schemes {
        for hash in [H::Sha1, H::Sha256, H::Sha384, H::Sha512] {
            if local::verify(key, Some(hash), *scheme, data, signature).unwrap_or(false) {
                let scheme = match scheme {
                    Some(RsaScheme::Pkcs1) => "RSA PKCS#1 v1.5 with ",
                    Some(_) => "RSASSA-PSS with ",
                    None => "ECDSA with ",
                };
                return format!("it is a valid {scheme}{} signature", hash.name());
            }
        }
    }
    "it is not valid under PKCS#1 v1.5, PSS or ECDSA with SHA-1, SHA-256, SHA-384 or SHA-512 either"
        .into()
}

/// The header and the claims of a token, as JWS signs them.
const JWS_SIGNING_INPUT: &[u8] = b"eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhbmEifQ";

fn signatures(s: &mut Session) {
    use DigitalSignatureAlgorithm as D;
    use HashingAlgorithm as H;
    let by_algorithm = |algorithm: D| CryptographicParameters {
        digital_signature_algorithm: Some(algorithm.into()),
        ..CryptographicParameters::default()
    };
    let rsa = |padding: PaddingMethod, hash: H| {
        kit::padded(CryptographicAlgorithm::Rsa, Some(padding), Some(hash))
    };

    let rsa_cases: Vec<(&str, &str, CryptographicParameters, H, RsaScheme)> = vec![
        (
            "RSASSA-PSS, SHA-256",
            "Padding Method PSS and Hashing Algorithm",
            rsa(PaddingMethod::Pss, H::Sha256),
            H::Sha256,
            RsaScheme::Pss,
        ),
        (
            "RSASSA-PSS, SHA-256",
            "Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm",
            CryptographicParameters {
                padding_method: None,
                cryptographic_algorithm: None,
                digital_signature_algorithm: Some(D::RsassaPss.into()),
                ..rsa(PaddingMethod::Pss, H::Sha256)
            },
            H::Sha256,
            RsaScheme::Pss,
        ),
        (
            "RSASSA-PSS, SHA-384",
            "Padding Method PSS and Hashing Algorithm",
            rsa(PaddingMethod::Pss, H::Sha384),
            H::Sha384,
            RsaScheme::Pss,
        ),
        (
            "RSASSA-PSS, SHA-512",
            "Padding Method PSS and Hashing Algorithm",
            rsa(PaddingMethod::Pss, H::Sha512),
            H::Sha512,
            RsaScheme::Pss,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-1",
            "Padding Method PKCS1 v1.5 and Hashing Algorithm",
            rsa(PaddingMethod::Pkcs1V1_5, H::Sha1),
            H::Sha1,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-256",
            "Padding Method PKCS1 v1.5 and Hashing Algorithm",
            rsa(PaddingMethod::Pkcs1V1_5, H::Sha256),
            H::Sha256,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-256",
            "Digital Signature Algorithm SHA-256 with RSA Encryption",
            by_algorithm(D::Sha256WithRsaEncryption),
            H::Sha256,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-384",
            "Padding Method PKCS1 v1.5 and Hashing Algorithm",
            rsa(PaddingMethod::Pkcs1V1_5, H::Sha384),
            H::Sha384,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-384",
            "Digital Signature Algorithm SHA-384 with RSA Encryption",
            by_algorithm(D::Sha384WithRsaEncryption),
            H::Sha384,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-512",
            "Padding Method PKCS1 v1.5 and Hashing Algorithm",
            rsa(PaddingMethod::Pkcs1V1_5, H::Sha512),
            H::Sha512,
            RsaScheme::Pkcs1,
        ),
        (
            "RSA PKCS#1 v1.5, SHA-512",
            "Digital Signature Algorithm SHA-512 with RSA Encryption",
            by_algorithm(D::Sha512WithRsaEncryption),
            H::Sha512,
            RsaScheme::Pkcs1,
        ),
    ];
    for (row, variant, parameters, hash, scheme) in rsa_cases {
        // [signatures/rsa]
        // OpenSSL verifies what the server signs with an RSA key that was registered, and the
        // server what OpenSSL signs. A signature of other data is not Valid.
        // It makes 11 checks: RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm |
        // RSASSA-PSS, SHA-256: Digital Signature Algorithm RSASSA-PSS and Hashing Algorithm |
        // RSASSA-PSS, SHA-384: Padding Method PSS and Hashing Algorithm | RSASSA-PSS, SHA-512:
        // Padding Method PSS and Hashing Algorithm | and more.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 2.1, for RSASSA-PSS, SHA-256: Padding Method PSS and Hashing Algorithm
        // (in the others change CryptographicAlgorithm, DigitalSignatureAlgorithm,
        // HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm and more):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PSS"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //       <SaltLength type="Integer" value="32"/>
        //       <MaskGenerator type="Enumeration" value="MGF1"/>
        //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(26 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Signature,
            row,
            variant,
            "Register an RSA-2048 pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data",
            |s| {
                let (private, public) = register_rsa(s)?;
                sign_both_ways(s, &private, &public, local::rsa(), &parameters, Some(hash), Some(scheme))
            },
        );
    }

    // [signatures/rsassa-pss-without-the-hash-of-the-mask]
    // The same without the hash of the mask, which KMIP says is SHA-1 then: the report says whether
    // the server took that one or the hash of the signature.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(26 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Signature,
        "RSASSA-PSS, SHA-256",
        "without Mask Generator Hashing Algorithm",
        "The same with nothing of the mask in the Cryptographic Parameters: it is SHA-1 or SHA-256",
        |s| {
            with_either_mask(s, |s, mask| {
                let (private, public) = register_rsa(s)?;
                sign_both_ways(
                    s,
                    &private,
                    &public,
                    local::rsa(),
                    &maskless(rsa(PaddingMethod::Pss, H::Sha256)),
                    Some(H::Sha256),
                    Some(RsaScheme::PssMasked(mask)),
                )
            })
        },
    );

    let ecdsa = |hash: H| kit::padded(CryptographicAlgorithm::Ecdsa, None, Some(hash));
    let ec_cases: Vec<(&str, &str, Nid, CryptographicParameters, H)> = vec![
        (
            "ECDSA P-256, SHA-256",
            "Cryptographic Algorithm ECDSA and Hashing Algorithm",
            Nid::X9_62_PRIME256V1,
            ecdsa(H::Sha256),
            H::Sha256,
        ),
        (
            "ECDSA P-256, SHA-256",
            "Digital Signature Algorithm ECDSA with SHA256",
            Nid::X9_62_PRIME256V1,
            by_algorithm(D::EcdsaWithSha256),
            H::Sha256,
        ),
        (
            "ECDSA P-256, SHA-256",
            "no Cryptographic Parameters",
            Nid::X9_62_PRIME256V1,
            CryptographicParameters::default(),
            H::Sha256,
        ),
        (
            "ECDSA P-384, SHA-384",
            "Cryptographic Algorithm ECDSA and Hashing Algorithm",
            Nid::SECP384R1,
            ecdsa(H::Sha384),
            H::Sha384,
        ),
        (
            "ECDSA P-384, SHA-384",
            "Digital Signature Algorithm ECDSA with SHA384",
            Nid::SECP384R1,
            by_algorithm(D::EcdsaWithSha384),
            H::Sha384,
        ),
        (
            "ECDSA P-521, SHA-512",
            "Cryptographic Algorithm ECDSA and Hashing Algorithm",
            Nid::SECP521R1,
            ecdsa(H::Sha512),
            H::Sha512,
        ),
        (
            "ECDSA P-521, SHA-512",
            "Digital Signature Algorithm ECDSA with SHA512",
            Nid::SECP521R1,
            by_algorithm(D::EcdsaWithSha512),
            H::Sha512,
        ),
        (
            "ECDSA secp256k1, SHA-256",
            "Cryptographic Algorithm ECDSA and Hashing Algorithm",
            Nid::SECP256K1,
            ecdsa(H::Sha256),
            H::Sha256,
        ),
    ];
    for (row, variant, curve, parameters, hash) in ec_cases {
        // [signatures/ec]
        // OpenSSL verifies what the server signs with an EC key that was registered, and the server
        // what OpenSSL signs. A signature of other data is not Valid.
        // It makes 8 checks: ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and Hashing
        // Algorithm | ECDSA P-256, SHA-256: Digital Signature Algorithm ECDSA with SHA256 | ECDSA
        // P-256, SHA-256: no Cryptographic Parameters | ECDSA P-384, SHA-384: Cryptographic
        // Algorithm ECDSA and Hashing Algorithm | and more.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18
        // in 3.0).
        // It sends, in KMIP 2.1, for ECDSA P-256, SHA-256: Cryptographic Algorithm ECDSA and
        // Hashing Algorithm (in the others change CryptographicAlgorithm,
        // DigitalSignatureAlgorithm, HashingAlgorithm):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(26 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Signature,
            row,
            variant,
            "Register an EC pair made here; Activate; Sign and verify with OpenSSL; sign with OpenSSL and Signature Verify; Signature Verify of other data",
            |s| {
                let (private, public) = register_ec(s, curve)?;
                sign_both_ways(s, &private, &public, local::ec(curve), &parameters, Some(hash), None)
            },
        );
    }

    for (row, algorithm, bits) in [
        ("Ed25519", CryptographicAlgorithm::Ed25519, 256),
        ("Ed448", CryptographicAlgorithm::Ed448, 456),
    ] {
        // [signatures/edwards-curves]
        // OpenSSL verifies the signature with the public key of a pair that the server made. The
        // key says how to sign: the request has no parameters.
        // It makes 2 checks: Ed25519 | Ed448.
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
        // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
        // It sends, in KMIP 2.1, for Ed25519:
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <Data type="ByteString" value="(28 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Signature,
            row,
            "a pair the server generates",
            "Create Key Pair (the algorithm); Activate; Sign with no Cryptographic Parameters; Get the public key and verify with OpenSSL; Signature Verify (valid, then other data)",
            |s| {
                let (private, public) = kit::key_pair(s, algorithm, Some(bits), None, SIGN, VERIFY)?;
                server_signature(s, &private, &public, None, true)
            },
        );
    }

    // [signatures/digested-data/rsassa-pss]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PSS"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //       <SaltLength type="Integer" value="32"/>
    //       <MaskGenerator type="Enumeration" value="MGF1"/>
    //       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Signature,
        "Digested Data (RSASSA-PSS, SHA-256)",
        "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PSS, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        |s| {
            let (private, public) = register_rsa(s)?;
            let parameters = rsa(PaddingMethod::Pss, H::Sha256);
            digested(s, &private, &public, local::rsa(), &parameters, Some(RsaScheme::Pss))
        },
    );
    // [signatures/digested-data/rsa-pkcs-1-v1-5]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
    //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Signature,
        "Digested Data (RSA PKCS#1 v1.5, SHA-256)",
        "the digest computed here",
        "Register an RSA-2048 pair; Activate; Sign (Digested Data: SHA-256 of the message; PKCS#1 v1.5, SHA-256, also by the Digital Signature Algorithm); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        |s| {
            let (private, public) = register_rsa(s)?;
            let parameters = CryptographicParameters {
                digital_signature_algorithm: Some(D::Sha256WithRsaEncryption.into()),
                ..rsa(PaddingMethod::Pkcs1V1_5, H::Sha256)
            };
            digested(s, &private, &public, local::rsa(), &parameters, Some(RsaScheme::Pkcs1))
        },
    );
    // [signatures/digested-data/ecdsa]
    // The server signs a digest that is computed here, and does not hash it again: OpenSSL verifies
    // the signature over the message.
    // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    // 6.1.56 in 2.1, 6.1.63 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Sign"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
    //     </CryptographicParameters>
    //     <DigestedData type="ByteString" value="(32 bytes)"/>
    //   </RequestPayload>
    s.check(
        Area::Signature,
        "Digested Data (ECDSA P-256, SHA-256)",
        "the digest computed here",
        "Register an EC P-256 pair; Activate; Sign (Digested Data: SHA-256 of the message; ECDSA, SHA-256); verify with OpenSSL over the message; Signature Verify (Digested Data)",
        |s| {
            let curve = Nid::X9_62_PRIME256V1;
            let (private, public) = register_ec(s, curve)?;
            digested(s, &private, &public, local::ec(curve), &ecdsa(H::Sha256), None)
        },
    );

    for (row, algorithm) in [
        ("ML-DSA-65", CryptographicAlgorithm::MlDsa65),
        ("SLH-DSA-SHA2-128s", CryptographicAlgorithm::SlhDsaSha2_128s),
    ] {
        for (variant, algorithm) in [
            ("by name", algorithm.into()),
            (
                "by the KMIP 3.0 value, in this version's message",
                by_value(algorithm),
            ),
        ] {
            // [signatures/post-quantum]
            // A signature of a pair that the server made is Valid for its data, and is not for
            // other data. In KMIP 2.x the algorithm has no name: a check sends the number it has in
            // 3.0.
            // It makes 4 checks: ML-DSA-65: by name | ML-DSA-65: by the KMIP 3.0 value, in this
            // version's message | SLH-DSA-SHA2-128s: by name | SLH-DSA-SHA2-128s: by the KMIP 3.0
            // value, in this version's message.
            // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in
            // 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
            // 3.0).
            // It sends, in KMIP 2.1, for ML-DSA-65: by the KMIP 3.0 value, in this version's
            // message (in the others change CryptographicAlgorithm, Name, NameType, NameValue):
            //   <Operation type="Enumeration" value="CreateKeyPair"/>
            //   <RequestPayload>
            //     <CommonAttributes>
            //       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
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
                Area::Signature,
                row,
                variant,
                &format!(
                    "Create Key Pair ({row}); Activate; Sign with no Cryptographic Parameters; \
                     Signature Verify (valid, then other data)"
                ),
                |s| {
                    let (private, public) = kit::key_pair(s, algorithm, None, None, SIGN, VERIFY)?;
                    server_signature(s, &private, &public, None, false)
                },
            );
        }
    }

    let curve = Some(RecommendedCurve::P256);
    for (row, name, algorithm, bits, curve) in [
        (
            "JWS: RS256",
            "RS256",
            CryptographicAlgorithm::Rsa,
            2048,
            None,
        ),
        (
            "JWS: PS256",
            "PS256",
            CryptographicAlgorithm::Rsa,
            2048,
            None,
        ),
        (
            "JWS: ES256",
            "ES256",
            CryptographicAlgorithm::Ec,
            256,
            curve,
        ),
        (
            "JWS: EdDSA (Ed25519)",
            "EdDSA",
            CryptographicAlgorithm::Ed25519,
            256,
            None,
        ),
    ] {
        // [signing-tokens/generated-pair]
        // With a key of the KMS and the parameters of docs/jwt.md, the signature is the one of a
        // JSON Web Token of that algorithm: OpenSSL verifies it with the public key.
        // It makes 4 checks: JWS: RS256 | JWS: PS256 | JWS: ES256 | JWS: EdDSA (Ed25519).
        // KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16
        // in 2.0 and 2.1, 4.18 in 3.0).
        // It sends, in KMIP 2.1, for JWS: RS256 (in the others change CryptographicAlgorithm,
        // CryptographicParameters, DigitalSignatureAlgorithm, HashingAlgorithm, MaskGenerator and
        // more):
        //   <Operation type="Enumeration" value="Sign"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
        //       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
        //       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(39 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Tokens,
            row,
            "a pair the server generates",
            "Create Key Pair; Activate; Get the public key; Sign (the parameters docs/jwt.md gives); verify with OpenSSL the signature as JWS writes it",
            |s| {
                let (private, public) =
                    kit::key_pair(s, algorithm, Some(bits), curve.map(Into::into), SIGN, VERIFY)?;
                let read = JwsKey::read(s.client()?, &public, Some(name));
                let key = s.keep(read).map_err(|e| Session::fail("Read the public key", e))?;
                // The library verifies the signature before it gives it.
                let signed = key.sign(s.client()?, &private, JWS_SIGNING_INPUT);
                s.keep(signed).map_err(|e| Session::fail("Sign", e))?;
                Ok(())
            },
        );
    }
}

/// Signs and verifies on the server with a key it generated; with `here`,
/// OpenSSL verifies the signature too, with the public key the server
/// returns.
pub(super) fn server_signature(
    s: &mut Session,
    private: &Identifier,
    public: &Identifier,
    parameters: Option<CryptographicParameters>,
    here: bool,
) -> Checked {
    let data = b"the message the server signs".to_vec();
    let signed = s.go("Sign", |c| {
        let call = c.sign(private, data.clone());
        match parameters.clone() {
            Some(parameters) => call.parameters(parameters),
            None => call,
        }
    })?;
    let signature = signed
        .signature_data
        .ok_or_else(|| Fail::wrong("no Signature Data"))?;
    s.note(format!("a signature of {} bytes", signature.len()));
    if here {
        let spki = kit::public_key_info(s, public)?;
        let key = local::ok(PKey::public_key_from_der(&spki))?;
        let valid = local::ok(local::verify(&key, None, None, &data, &signature))?;
        ensure(valid, || {
            "OpenSSL does not accept the server's signature".into()
        })?;
    }
    let verify = |s: &mut Session, data: Vec<u8>, step: &str| {
        s.go(step, |c| {
            let call = c.signature_verify(public, data, signature.clone());
            match parameters.clone() {
                Some(parameters) => call.parameters(parameters),
                None => call,
            }
        })
    };
    let verified = verify(s, data.clone(), "Signature Verify")?;
    ensure(
        verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
        || {
            format!(
                "the server's own signature gives {:?}",
                verified.validity_indicator
            )
        },
    )?;
    match verify(
        s,
        b"another message".to_vec(),
        "Signature Verify of other data",
    ) {
        Ok(answer) => ensure(
            answer.validity_indicator == Some(ValidityIndicator::Invalid.into()),
            || {
                format!(
                    "a signature of other data gives {:?}",
                    answer.validity_indicator
                )
            },
        ),
        Err(Fail(Outcome::Refused { reason, .. })) => {
            s.note(format!(
                "a signature of other data is refused with {reason} instead of answered Invalid"
            ));
            Ok(())
        }
        Err(other) => Err(other),
    }
}

fn digested(
    s: &mut Session,
    private: &Identifier,
    public: &Identifier,
    key: &PKey<Private>,
    parameters: &CryptographicParameters,
    scheme: Option<RsaScheme>,
) -> Checked {
    let data = b"the message whose digest is signed".to_vec();
    let digest = local::hashed(HashingAlgorithm::Sha256, &data).expect("SHA-256");
    let signed = s.go("Sign", |c| {
        c.sign(private, Vec::new())
            .with(|request| {
                request.data = None;
                request.digested_data = Some(digest.clone());
            })
            .parameters(parameters.clone())
    })?;
    let signature = signed
        .signature_data
        .ok_or_else(|| Fail::wrong("no Signature Data"))?;
    let valid = verify_here(
        s,
        key,
        Some(HashingAlgorithm::Sha256),
        scheme,
        &data,
        &signature,
    )?;
    ensure(valid, || {
        "OpenSSL does not accept the signature as one of the message with that digest".into()
    })?;
    let signature = local::ok(local::sign(
        key,
        Some(HashingAlgorithm::Sha256),
        scheme,
        &data,
    ))?;
    let verified = s.go("Signature Verify", |c| {
        c.signature_verify(public, Vec::new(), signature)
            .with(|request| {
                request.data = None;
                request.digested_data = Some(digest.clone());
            })
            .parameters(parameters.clone())
    })?;
    ensure(
        verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
        || format!("a valid signature gives {:?}", verified.validity_indicator),
    )
}

// --- MAC and MAC Verify ------------------------------------------------------------------

fn macs(s: &mut Session) {
    use CryptographicAlgorithm as A;
    use HashingAlgorithm as H;
    let hmacs = [
        ("HMAC-MD5", A::HmacMd5, H::Md5),
        ("HMAC-SHA1", A::HmacSha1, H::Sha1),
        ("HMAC-SHA224", A::HmacSha224, H::Sha224),
        ("HMAC-SHA256", A::HmacSha256, H::Sha256),
        ("HMAC-SHA384", A::HmacSha384, H::Sha384),
        ("HMAC-SHA512", A::HmacSha512, H::Sha512),
        ("HMAC-SHA3-224", A::HmacSha3_224, H::Sha3_224),
        ("HMAC-SHA3-256", A::HmacSha3_256, H::Sha3_256),
        ("HMAC-SHA3-384", A::HmacSha3_384, H::Sha3_384),
        ("HMAC-SHA3-512", A::HmacSha3_512, H::Sha3_512),
    ];
    for (row, algorithm, hash) in hmacs {
        let variants = [
            (
                "Cryptographic Algorithm in the parameters",
                Some(kit::padded(algorithm, None, None)),
            ),
            ("no Cryptographic Parameters: the key's algorithm", None),
            (
                "Hashing Algorithm in the parameters",
                Some(CryptographicParameters {
                    hashing_algorithm: Some(hash.into()),
                    ..CryptographicParameters::default()
                }),
            ),
        ];
        for (variant, parameters) in variants {
            // [macs/hmac]
            // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid
            // for it and not for other data. The algorithm is said in one of three ways.
            // It makes 30 checks: HMAC-MD5: Cryptographic Algorithm in the parameters | HMAC-MD5:
            // no Cryptographic Parameters: the key's algorithm | HMAC-MD5: Hashing Algorithm in the
            // parameters | HMAC-SHA1: Cryptographic Algorithm in the parameters | and more.
            // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
            // 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
            // 3.0).
            // It sends, in KMIP 2.1, for HMAC-MD5: Cryptographic Algorithm in the parameters (in
            // the others change CryptographicAlgorithm, CryptographicParameters, HashingAlgorithm):
            //   <Operation type="Enumeration" value="MAC"/>
            //   <RequestPayload>
            //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            //     <CryptographicParameters>
            //       <CryptographicAlgorithm type="Enumeration" value="HMAC_MD5"/>
            //     </CryptographicParameters>
            //     <Data type="ByteString" value="(31 bytes)"/>
            //   </RequestPayload>
            s.check(
                Area::Mac,
                row,
                variant,
                "Register (a 256-bit key of the HMAC algorithm); Activate; MAC compared with OpenSSL; MAC Verify (valid, then other data)",
                |s| {
                    let material = kit::bytes(60, 32);
                    let id = kit::register_symmetric(s, algorithm, &material, mac_usage())?;
                    let data = b"the data both ends authenticate".to_vec();
                    let mac = s.go("MAC", |c| {
                        let call = c.mac(&id, data.clone());
                        match parameters.clone() {
                            Some(parameters) => call.parameters(parameters),
                            None => call,
                        }
                    })?;
                    let mac = mac.mac_data.ok_or_else(|| Fail::wrong("no MAC Data"))?;
                    let expected = local::hmac(hash, &material, &data)
                        .ok_or_else(|| Fail::wrong("this OpenSSL does not have the hash"))?;
                    ensure(mac == expected, || {
                        format!("MAC Data is {}, OpenSSL computes {}", kit::hex(&mac), kit::hex(&expected))
                    })?;
                    mac_verify(s, &id, &data, &expected, parameters.clone())
                },
            );
        }
    }

    for bytes in [16, 24, 32] {
        // [macs/aes-cmac]
        // The MAC is the one that OpenSSL computes with the same key, and MAC Verify says Valid for
        // it and not for other data.
        // It makes 3 checks: AES-128 | AES-192 | AES-256.
        // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0,
        // 6.1.33 in 2.1, 6.1.39 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in
        // 3.0).
        // It sends, in KMIP 2.1, for AES-128:
        //   <Operation type="Enumeration" value="MAC"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <CryptographicParameters>
        //       <BlockCipherMode type="Enumeration" value="CMAC"/>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(31 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Mac,
            "AES-CMAC",
            &format!("AES-{}", bytes * 8),
            "Register (AES key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode CMAC) compared with OpenSSL; MAC Verify (valid, then other data)",
            |s| {
                let material = kit::bytes(61, bytes);
                let id = kit::register_symmetric(s, A::Aes, &material, mac_usage())?;
                let data = b"the data both ends authenticate".to_vec();
                let parameters = kit::mode(A::Aes, BlockCipherMode::Cmac, None);
                let mac = s.go("MAC", |c| c.mac(&id, data.clone()).parameters(parameters.clone()))?;
                let mac = mac.mac_data.ok_or_else(|| Fail::wrong("no MAC Data"))?;
                let expected = local::ok(local::cmac(&material, &data))?;
                ensure(mac == expected, || {
                    format!("MAC Data is {}, OpenSSL computes {}", kit::hex(&mac), kit::hex(&expected))
                })?;
                mac_verify(s, &id, &data, &expected, Some(parameters))
            },
        );
    }

    // [vendor-cosmian/aes-gmac-the-iv-before-the-tag]
    // Cosmian KMS puts the IV before the tag in the MAC, since the answer of KMIP has no place for
    // it: OpenSSL computes the same tag with that IV.
    // KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0); MAC Verify (6.1.32 in 2.0, 6.1.33 in
    // 2.1, 6.1.39 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="MAC"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <CryptographicParameters>
    //       <BlockCipherMode type="Enumeration" value="GCM"/>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <TagLength type="Integer" value="16"/>
    //     </CryptographicParameters>
    //     <Data type="ByteString" value="(31 bytes)"/>
    //   </RequestPayload>
    s.check(
        // The answer of MAC has no place for an IV: where it goes is its own.
        Area::VendorCosmian,
        "AES-GMAC, the IV before the tag",
        "AES-256",
        "Register (AES-256 key, MAC Generate | MAC Verify); Activate; MAC (AES, Block Cipher Mode GCM); check IV || tag with OpenSSL; MAC Verify (valid, then other data)",
        |s| {
            let material = kit::bytes(62, 32);
            let id = kit::register_symmetric(s, A::Aes, &material, mac_usage())?;
            let data = b"the data both ends authenticate".to_vec();
            let parameters = kit::mode(A::Aes, BlockCipherMode::Gcm, None);
            let mac = s.go("MAC", |c| c.mac(&id, data.clone()).parameters(parameters.clone()))?;
            let mac = mac.mac_data.ok_or_else(|| Fail::wrong("no MAC Data"))?;
            ensure(mac.len() == 28, || format!("MAC Data has {} bytes, expected IV (12) and tag (16)", mac.len()))?;
            let (iv, tag) = mac.split_at(12);
            // GMAC is GCM over no plaintext, with the data as additional data.
            let (_, expected) = local::ok(local::seal(Cipher::aes_256_gcm(), &material, iv, &data, &[]))?;
            ensure(tag == expected, || "the tag is not the GMAC OpenSSL computes".into())?;
            mac_verify(s, &id, &data, &mac, Some(parameters))
        },
    );
}

fn mac_verify(
    s: &mut Session,
    id: &Identifier,
    data: &[u8],
    mac: &[u8],
    parameters: Option<CryptographicParameters>,
) -> Checked {
    let verify = |s: &mut Session, data: Vec<u8>, step: &str| {
        s.go(step, |c| {
            let call = c.mac_verify(id, data, mac.to_vec());
            match parameters.clone() {
                Some(parameters) => call.parameters(parameters),
                None => call,
            }
        })
    };
    let verified = verify(s, data.to_vec(), "MAC Verify")?;
    ensure(
        verified.validity_indicator == Some(ValidityIndicator::Valid.into()),
        || format!("a valid MAC gives {:?}", verified.validity_indicator),
    )?;
    match verify(s, b"other data".to_vec(), "MAC Verify of other data") {
        Ok(answer) => ensure(
            answer.validity_indicator == Some(ValidityIndicator::Invalid.into()),
            || {
                format!(
                    "the MAC of other data gives {:?}",
                    answer.validity_indicator
                )
            },
        ),
        Err(Fail(Outcome::Refused { reason, .. })) => {
            s.note(format!(
                "the MAC of other data is refused with {reason} instead of answered Invalid"
            ));
            Ok(())
        }
        Err(other) => Err(other),
    }
}

// --- Hash --------------------------------------------------------------------------------

fn hashes(s: &mut Session) {
    use HashingAlgorithm as H;
    let algorithms = [
        ("MD5", H::Md5),
        ("SHA-1", H::Sha1),
        ("SHA-224", H::Sha224),
        ("SHA-256", H::Sha256),
        ("SHA-384", H::Sha384),
        ("SHA-512", H::Sha512),
        ("SHA-512/224", H::Sha512_224),
        ("SHA-512/256", H::Sha512_256),
        ("SHA3-224", H::Sha3_224),
        ("SHA3-256", H::Sha3_256),
        ("SHA3-384", H::Sha3_384),
        ("SHA3-512", H::Sha3_512),
        ("RIPEMD-160", H::Ripemd160),
    ];
    for (row, algorithm) in algorithms {
        // [hashes/one-request]
        // The hash is the one that OpenSSL computes of the same data.
        // It makes 13 checks: MD5 | SHA-1 | SHA-224 | SHA-256 | and more.
        // KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0); Hashing Algorithm Enumeration
        // (11.21 in 2.0 and 2.1, 11.23 in 3.0).
        // It sends, in KMIP 2.1, for MD5 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="Hash"/>
        //   <RequestPayload>
        //     <CryptographicParameters>
        //       <HashingAlgorithm type="Enumeration" value="MD5"/>
        //     </CryptographicParameters>
        //     <Data type="ByteString" value="(43 bytes)"/>
        //   </RequestPayload>
        s.check(
            Area::Hash,
            row,
            "one request",
            "Hash (the Hashing Algorithm, 43 bytes of data); compare with OpenSSL",
            |s| {
                let data = b"The quick brown fox jumps over the lazy dog".to_vec();
                let parameters = CryptographicParameters {
                    hashing_algorithm: Some(algorithm.into()),
                    ..CryptographicParameters::default()
                };
                let hashed = s.go("Hash", |c| c.hash(parameters, data.clone()))?;
                let digest = hashed.data.ok_or_else(|| Fail::wrong("no Data"))?.to_vec();
                match local::hashed(algorithm, &data) {
                    Some(expected) => ensure(digest == expected, || {
                        format!(
                            "the digest is {}, OpenSSL computes {}",
                            kit::hex(&digest),
                            kit::hex(&expected)
                        )
                    }),
                    None => {
                        s.note(
                            "this OpenSSL does not have the algorithm: the digest is not compared",
                        );
                        Ok(())
                    }
                }
            },
        );
    }
}

// --- Derive Key --------------------------------------------------------------------------

fn derive(
    s: &mut Session,
    base: &Identifier,
    method: DerivationMethod,
    parameters: DerivationParameters,
    bits: i32,
) -> Checked<Vec<u8>> {
    let derived = s.go("Derive Key", |c| {
        c.derive_key(ObjectType::SymmetricKey, base, method, parameters)
            .attribute(Attribute::CryptographicAlgorithm(
                CryptographicAlgorithm::Aes.into(),
            ))
            .attribute(Attribute::CryptographicLength(bits))
            .usage(cipher_usage())
    })?;
    s.track(&derived.unique_identifier);
    kit::get_bytes(s, &derived.unique_identifier)
}

fn hashing(hash: HashingAlgorithm) -> Option<CryptographicParameters> {
    Some(CryptographicParameters {
        hashing_algorithm: Some(hash.into()),
        ..CryptographicParameters::default()
    })
}

/// A 256-bit AES key the check knows, allowed to derive keys.
fn derivation_base(s: &mut Session, material: &[u8]) -> Checked<Identifier> {
    kit::register_symmetric(
        s,
        CryptographicAlgorithm::Aes,
        material,
        CryptographicUsageMask::DERIVE_KEY | cipher_usage(),
    )
}

fn derivations(s: &mut Session) {
    use HashingAlgorithm as H;
    const AREA: Area = Area::Derivation;

    for (row, hash) in [
        ("PBKDF2, SHA-1", H::Sha1),
        ("PBKDF2, SHA-256", H::Sha256),
        ("PBKDF2, SHA-512", H::Sha512),
    ] {
        // [derivations/pbkdf2]
        // The key derived from a password is the one that OpenSSL derives with the same salt,
        // iterations and hash.
        // It makes 3 checks: PBKDF2, SHA-1 | PBKDF2, SHA-256 | PBKDF2, SHA-512.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for PBKDF2, SHA-1 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="PBKDF2"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_1"/>
        //       </CryptographicParameters>
        //       <Salt type="ByteString" value="466584A3C2E1001F3E5D7C9BBAD9F817"/>
        //       <IterationCount type="Integer" value="1000"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA,
            row,
            "from Secret Data, 1000 iterations",
            "Register (Secret Data, Password); Activate; Derive Key (PBKDF2, the Hashing Algorithm, Salt, Iteration Count 1000; AES-256); Get; compare with OpenSSL",
            |s| {
                let password = b"correct horse battery staple".to_vec();
                let base = register_password(s, &password)?;
                let salt = kit::bytes(70, 16);
                let parameters = DerivationParameters {
                    cryptographic_parameters: hashing(hash),
                    initialization_vector: None,
                    derivation_data: Vec::new(),
                    salt: Some(salt.clone()),
                    iteration_count: Some(1000),
                };
                let key = derive(s, &base, DerivationMethod::Pbkdf2, parameters, 256)?;
                let expected = local::pbkdf2(hash, &password, &salt, 1000, 32);
                ensure(Some(&key) == expected.as_ref(), || {
                    "the derived key is not what OpenSSL derives".into()
                })
            },
        );
    }

    for (row, hash) in [("HKDF, SHA-256", H::Sha256), ("HKDF, SHA-512", H::Sha512)] {
        // [derivations/hkdf]
        // The key is the one that OpenSSL derives with the same salt and hash. The Derivation Data
        // are the `info` of HKDF.
        // It makes 2 checks: HKDF, SHA-256 | HKDF, SHA-512.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for HKDF, SHA-256 (in the others change HashingAlgorithm):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="HKDF"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //       </CryptographicParameters>
        //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
        //       <Salt type="ByteString" value="486786A5C4E30221405F7E9DBCDBFA19"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA,
            row,
            "with Salt and Derivation Data as info",
            "Register (AES-256, Derive Key); Activate; Derive Key (HKDF, the Hashing Algorithm, Salt, Derivation Data; AES-256); Get; compare with OpenSSL",
            |s| {
                let material = kit::bytes(71, 32);
                let base = derivation_base(s, &material)?;
                let salt = kit::bytes(72, 16);
                let info = b"kmipkit-interop".to_vec();
                let parameters = DerivationParameters {
                    cryptographic_parameters: hashing(hash),
                    initialization_vector: None,
                    derivation_data: vec![info.clone().into()],
                    salt: Some(salt.clone()),
                    iteration_count: None,
                };
                let key = derive(s, &base, DerivationMethod::Hkdf, parameters, 256)?;
                let expected = local::ok(local::hkdf(hash, &material, &salt, &info, 32))?;
                ensure(key == expected, || {
                    "the derived key is not what OpenSSL derives".into()
                })
            },
        );
    }

    // [derivations/hash-sha-256]
    // The key is the start of the hash of the base key.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="HASH"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "HASH, SHA-256",
        "the hash of the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HASH, SHA-256; AES-128); Get; compare with the first 16 bytes of SHA-256 of the key",
        |s| {
            let material = kit::bytes(73, 32);
            let base = derivation_base(s, &material)?;
            let parameters = DerivationParameters {
                cryptographic_parameters: hashing(H::Sha256),
                initialization_vector: None,
                derivation_data: Vec::new(),
                salt: None,
                iteration_count: None,
            };
            let key = derive(s, &base, DerivationMethod::Hash, parameters, 128)?;
            let expected = local::hashed(H::Sha256, &material).expect("SHA-256");
            ensure(key == expected[..16], || {
                "the derived key is not the truncated hash of the base key".into()
            })
        },
    );
    // [derivations/hmac-sha-256]
    // The key is the start of the HMAC of the Derivation Data with the base key.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="DeriveKey"/>
    //   <RequestPayload>
    //     <ObjectType type="Enumeration" value="SymmetricKey"/>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <DerivationMethod type="Enumeration" value="HMAC"/>
    //     <DerivationParameters>
    //       <CryptographicParameters>
    //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //       </CryptographicParameters>
    //       <DerivationData type="ByteString" value="6B6D69706B69742D696E7465726F70"/>
    //     </DerivationParameters>
    //     <Attributes>
    //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //       <CryptographicLength type="Integer" value="128"/>
    //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //     </Attributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "HMAC, SHA-256",
        "HMAC of the Derivation Data under the base key",
        "Register (AES-256, Derive Key); Activate; Derive Key (HMAC, SHA-256, Derivation Data; AES-128); Get; compare with the first 16 bytes of the HMAC",
        |s| {
            let material = kit::bytes(74, 32);
            let base = derivation_base(s, &material)?;
            let data = b"kmipkit-interop".to_vec();
            let parameters = DerivationParameters {
                cryptographic_parameters: hashing(H::Sha256),
                initialization_vector: None,
                derivation_data: vec![data.clone().into()],
                salt: None,
                iteration_count: None,
            };
            let key = derive(s, &base, DerivationMethod::Hmac, parameters, 128)?;
            let expected = local::hmac(H::Sha256, &material, &data).expect("HMAC-SHA256");
            ensure(key == expected[..16], || {
                "the derived key is not the truncated HMAC of the derivation data".into()
            })
        },
    );

    // [derivations/asymmetric-key]
    // Two pairs agree on one secret, from both sides, and another pair does not get it. It is
    // looked at in the keys derived from it, because the secret may not leave the server.
    // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    // 7.12 in 2.1, 7.13 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="CreateKeyPair"/>
    //   <RequestPayload>
    //     <CommonAttributes>
    //       <CryptographicAlgorithm type="Enumeration" value="ECDH"/>
    //       <CryptographicLength type="Integer" value="256"/>
    //       <CryptographicDomainParameters>
    //         <RecommendedCurve type="Enumeration" value="CURVE25519"/>
    //       </CryptographicDomainParameters>
    //     </CommonAttributes>
    //     <PrivateKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-private"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    //     </PrivateKeyAttributes>
    //     <PublicKeyAttributes>
    //       <Name>
    //         <NameValue type="TextString" value="$NAME_0-public"/>
    //         <NameType type="Enumeration" value="UninterpretedTextString"/>
    //       </Name>
    //       <CryptographicUsageMask type="Integer" value="DeriveKey KeyAgreement"/>
    //     </PublicKeyAttributes>
    //   </RequestPayload>
    s.check(
        AREA,
        "Asymmetric Key",
        "key agreement between two X25519 pairs, from both sides",
        "Create Key Pair twice (ECDH, CURVE25519, Key Agreement | Derive Key); Activate; Derive Key (Asymmetric Key; private key of one, public key of the other; Secret Data of 256 bits) from each side; Derive Key (HKDF, SHA-256; AES-256) from each secret; Get both keys; compare; the same from the first side with a third pair, which must give another key",
        |s| {
            let usage = CryptographicUsageMask::KEY_AGREEMENT | CryptographicUsageMask::DERIVE_KEY;
            let pair = |s: &mut Session| {
                kit::key_pair(
                    s,
                    CryptographicAlgorithm::Ecdh,
                    Some(256),
                    Some(RecommendedCurve::Curve25519.into()),
                    usage,
                    usage,
                )
            };
            let (private_a, public_a) = pair(s)?;
            let (private_b, public_b) = pair(s)?;
            let agree = |s: &mut Session, private: &Identifier, public: &Identifier| {
                let parameters = DerivationParameters {
                    cryptographic_parameters: None,
                    initialization_vector: None,
                    derivation_data: Vec::new(),
                    salt: None,
                    iteration_count: None,
                };
                let derived = s.go("Derive Key", |c| {
                    c.derive_key(
                        ObjectType::SecretData,
                        private,
                        DerivationMethod::AsymmetricKey,
                        parameters,
                    )
                    .with(|request| request.unique_identifiers.push(public.clone()))
                    .attribute(Attribute::CryptographicLength(256))
                    .usage(CryptographicUsageMask::DERIVE_KEY)
                })?;
                s.track(&derived.unique_identifier);
                kit::activate(s, &derived.unique_identifier)?;
                // The server does not let the shared secret out (Not
                // Extractable), so a key derived from it is compared.
                let parameters = DerivationParameters {
                    cryptographic_parameters: hashing(H::Sha256),
                    initialization_vector: None,
                    derivation_data: vec![b"kmipkit-interop".to_vec().into()],
                    salt: Some(kit::bytes(78, 16)),
                    iteration_count: None,
                };
                derive(
                    s,
                    &derived.unique_identifier,
                    DerivationMethod::Hkdf,
                    parameters,
                    256,
                )
            };
            let one = agree(s, &private_a, &public_b)?;
            let other = agree(s, &private_b, &public_a)?;
            ensure(one.len() == 32 && one == other, || {
                "the two sides derive different keys".into()
            })?;
            let (_private_c, public_c) = pair(s)?;
            let third = agree(s, &private_a, &public_c)?;
            ensure(third != one, || {
                "the key agreed with a third pair is the same".into()
            })
        },
    );

    let others = [
        ("ENCRYPT", DerivationMethod::Encrypt),
        ("NIST 800-108-C", DerivationMethod::Nist800_108C),
        ("NIST 800-108-F", DerivationMethod::Nist800_108F),
        ("NIST 800-108-DPI", DerivationMethod::Nist800_108Dpi),
        (
            "AWS Signature Version 4",
            DerivationMethod::AwsSignatureVersion4,
        ),
    ];
    for (row, method) in others {
        // The standard leaves open what the others give (the counter, the
        // label).
        let proof = if method == DerivationMethod::Encrypt {
            "Get; compare with OpenSSL"
        } else {
            "Get; the same request again, which must give the same key; the same with other Derivation Data, which must give another key"
        };
        // This one has its three Derivation Data, in order: the Date, the
        // Region and the Service (KMIP 2.1, 7.12). It is HMAC with SHA-256.
        let aws = method == DerivationMethod::AwsSignatureVersion4;
        let sent = if aws {
            "the method, SHA-256, Derivation Data: a date, a region and a service"
        } else {
            "the method, AES CBC / SHA-256 parameters, Initialization Vector, Derivation Data"
        };
        // [derivations/from-a-key]
        // The key is the one that is computed here in the same way if KMIP says enough to do it; if
        // not, the same request gives the same key, and other data another one.
        // It makes 5 checks: ENCRYPT | NIST 800-108-C | NIST 800-108-F | NIST 800-108-DPI | and
        // more.
        // KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in
        // 2.0, 7.12 in 2.1, 7.13 in 3.0).
        // It sends, in KMIP 2.1, for ENCRYPT (in the others change BlockCipherMode, DerivationData,
        // DerivationMethod, InitializationVector):
        //   <Operation type="Enumeration" value="DeriveKey"/>
        //   <RequestPayload>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <DerivationMethod type="Enumeration" value="ENCRYPT"/>
        //     <DerivationParameters>
        //       <CryptographicParameters>
        //         <BlockCipherMode type="Enumeration" value="CBC"/>
        //         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       </CryptographicParameters>
        //       <InitializationVector type="ByteString" value="4C6B8AA9C8E70625446382A1C0DFFE1D"/>
        //       <DerivationData type="ByteString" value="4D6C8BAAC9E80726456483A2C1E0FF1E"/>
        //     </DerivationParameters>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="128"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //   </RequestPayload>
        s.check(
            AREA,
            row,
            "from an AES-256 key",
            &format!(
                "Register (AES-256, Derive Key); Activate; Derive Key ({sent}; AES-128); {proof}"
            ),
            |s| {
                let material = kit::bytes(75, 32);
                let base = derivation_base(s, &material)?;
                let (iv, data) = (kit::bytes(76, 16), kit::bytes(77, 16));
                if aws {
                    let parameters = |region: &str| DerivationParameters {
                        cryptographic_parameters: hashing(H::Sha256),
                        initialization_vector: None,
                        derivation_data: ["20150830", region, "iam"]
                            .map(|part| part.as_bytes().to_vec().into())
                            .into(),
                        salt: None,
                        iteration_count: None,
                    };
                    let region = [parameters("us-east-1"), parameters("eu-west-1")];
                    return repeatable(s, &base, method, region);
                }
                let parameters = |data: Vec<u8>| DerivationParameters {
                    cryptographic_parameters: Some(CryptographicParameters {
                        block_cipher_mode: Some(BlockCipherMode::Cbc.into()),
                        hashing_algorithm: Some(H::Sha256.into()),
                        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
                        ..CryptographicParameters::default()
                    }),
                    initialization_vector: Some(iv.clone()),
                    derivation_data: vec![data.into()],
                    salt: None,
                    iteration_count: None,
                };
                if method == DerivationMethod::Encrypt {
                    let key = derive(s, &base, method, parameters(data.clone()), 128)?;
                    ensure(key.len() == 16, || {
                        format!("the derived key has {} bytes", key.len())
                    })?;
                    let expected = local::ok(local::crypt(
                        Cipher::aes_256_cbc(),
                        Mode::Encrypt,
                        &material,
                        Some(&iv),
                        &data,
                        false,
                    ))?;
                    return ensure(key == expected, || {
                        "the derived key is not the Derivation Data encrypted with the base key"
                            .into()
                    });
                }
                let data = [parameters(data), parameters(kit::bytes(79, 16))];
                repeatable(s, &base, method, data)
            },
        );
    }
}

/// Derives an AES-128 key with the first parameters, twice, and with the other
/// ones: the first two are the same key, and the third is another.
fn repeatable(
    s: &mut Session,
    base: &Identifier,
    method: DerivationMethod,
    [parameters, others]: [DerivationParameters; 2],
) -> Checked {
    let mut keys = Vec::new();
    for parameters in [&parameters, &parameters, &others] {
        let key = derive(s, base, method, parameters.clone(), 128)?;
        ensure(key.len() == 16, || {
            format!("the derived key has {} bytes", key.len())
        })?;
        keys.push(key);
        ensure(keys.len() != 2 || keys[0] == keys[1], || {
            "the same request gives another key".into()
        })?;
    }
    ensure(keys[0] != keys[2], || {
        "other Derivation Data gives the same key".into()
    })
}

// --- Key wrapping ------------------------------------------------------------------------

fn specification(
    kek: &Identifier,
    parameters: Option<CryptographicParameters>,
    encoding: Option<EncodingOption>,
) -> KeyWrappingSpecification {
    KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: kek.clone(),
            cryptographic_parameters: parameters,
        }),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: encoding.map(Into::into),
    }
}

/// The wrapped bytes of a key block, which must say how it was wrapped.
fn wrapped_bytes(object: &ManagedObject) -> Checked<(Vec<u8>, KeyWrappingData)> {
    let block = object
        .key_block()
        .ok_or_else(|| Fail::wrong("the response has no key block"))?;
    let data = block.key_wrapping_data.clone().ok_or_else(|| {
        Fail::wrong("the key block has no Key Wrapping Data: the key came unwrapped")
    })?;
    match &block.key_value {
        Some(KeyValue::Wrapped(bytes)) => Ok((bytes.to_vec(), data)),
        _ => Err(Fail::wrong(
            "the key block has Key Wrapping Data, and a Key Value that is a structure instead of the wrapped bytes",
        )),
    }
}

/// *Key Wrapping Data* must say how the key was encoded before it was
/// wrapped: without an *Encoding Option*, in TTLV (2.1 §3.1, Key Wrapping
/// Data).
fn expect_encoding(data: &KeyWrappingData, expected: EncodingOption) -> Checked {
    let said = data
        .encoding_option
        .unwrap_or(EncodingOption::TtlvEncoding.into());
    ensure(said == expected, || {
        format!(
            "Key Wrapping Data says {said}{}, and the key is wrapped with {}",
            if data.encoding_option.is_none() {
                " (it has no Encoding Option)"
            } else {
                ""
            },
            Enumerated::Known(expected)
        )
    })
}

/// A symmetric wrapping scheme to check against OpenSSL.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    KeyWrap,
    KeyWrapPadded,
    /// The IV in *Key Wrapping Data*, "if required by the wrapping method"
    /// (KMIP 2.1, 3.3), and the tag after the ciphertext.
    Gcm,
    /// The IV before the ciphertext, and nothing in *Key Wrapping Data*.
    GcmIvInside,
}

impl Scheme {
    fn parameters(self) -> CryptographicParameters {
        let mode = match self {
            Scheme::KeyWrap => BlockCipherMode::NISTKeyWrap,
            Scheme::KeyWrapPadded => BlockCipherMode::AESKeyWrapPadding,
            Scheme::Gcm | Scheme::GcmIvInside => BlockCipherMode::Gcm,
        };
        kit::mode(CryptographicAlgorithm::Aes, mode, None)
    }

    fn unwrap(self, kek: &[u8], wrapped: &[u8], data: &KeyWrappingData) -> Checked<Vec<u8>> {
        match self {
            Scheme::KeyWrap => local::aes_unwrap(kek, wrapped, false).map_err(|_| {
                Fail::wrong("OpenSSL cannot unwrap the key with AES Key Wrap (RFC 3394)")
            }),
            Scheme::KeyWrapPadded => local::aes_unwrap(kek, wrapped, true).map_err(|_| {
                Fail::wrong(
                    "OpenSSL cannot unwrap the key with AES Key Wrap with Padding (RFC 5649)",
                )
            }),
            Scheme::Gcm => {
                let iv = data.iv_counter_nonce.as_ref().ok_or_else(|| {
                    Fail::wrong("no IV/Counter/Nonce in Key Wrapping Data: nobody can unwrap it")
                })?;
                let (ciphertext, tag) = wrapped.split_at(wrapped.len().saturating_sub(16));
                kit::is_sealed(iv, tag)?;
                local::open(Cipher::aes_256_gcm(), kek, iv, &[], ciphertext, tag).map_err(|_| {
                    Fail::wrong(
                        "OpenSSL cannot open the wrapped key with the IV of Key Wrapping Data",
                    )
                })
            }
            Scheme::GcmIvInside => {
                ensure(wrapped.len() > 28, || "the wrapped key is too short".into())?;
                let (iv, rest) = wrapped.split_at(12);
                let (ciphertext, tag) = rest.split_at(rest.len() - 16);
                local::open(Cipher::aes_256_gcm(), kek, iv, &[], ciphertext, tag).map_err(|_| {
                    Fail::wrong("OpenSSL cannot open the wrapped key as IV || ciphertext || tag")
                })
            }
        }
    }

    fn wrap(self, kek: &[u8], key: &[u8]) -> Checked<(Vec<u8>, Option<Vec<u8>>)> {
        match self {
            Scheme::KeyWrap => Ok((local::ok(local::aes_wrap(kek, key, false))?, None)),
            Scheme::KeyWrapPadded => Ok((local::ok(local::aes_wrap(kek, key, true))?, None)),
            Scheme::Gcm | Scheme::GcmIvInside => {
                let iv = kit::bytes(80, 12);
                let (ciphertext, tag) =
                    local::ok(local::seal(Cipher::aes_256_gcm(), kek, &iv, &[], key))?;
                Ok(match self {
                    Scheme::Gcm => ([ciphertext, tag].concat(), Some(iv)),
                    _ => ([iv, ciphertext, tag].concat(), None),
                })
            }
        }
    }
}

/// Registers the key encryption key and the key to wrap, both known here. A
/// server wraps only with *Cryptographic Parameters* that the wrapping key has
/// as an attribute (KMIP 2.1, 7.18), so it is given those of `scheme`.
fn wrapping_pair(
    s: &mut Session,
    scheme: Scheme,
) -> Checked<(Identifier, Vec<u8>, Identifier, Vec<u8>)> {
    let kek_material = kit::bytes(81, 32);
    let kek = kit::register_symmetric_with(
        s,
        CryptographicAlgorithm::Aes,
        &kek_material,
        wrap_usage(),
        scheme.parameters(),
    )?;
    let key_material = kit::bytes(82, 32);
    let key = kit::register_symmetric(
        s,
        CryptographicAlgorithm::Aes,
        &key_material,
        cipher_usage(),
    )?;
    Ok((kek, kek_material, key, key_material))
}

fn wrapping(s: &mut Session) {
    const AREA: Area = Area::Wrapping;
    let symmetric = [
        (AREA, "AES Key Wrap (RFC 3394)", Scheme::KeyWrap),
        (
            AREA,
            "AES Key Wrap with Padding (RFC 5649)",
            Scheme::KeyWrapPadded,
        ),
        (AREA, "AES-GCM", Scheme::Gcm),
        (
            Area::VendorCosmian,
            "Key wrapping: AES-GCM, the IV inside the wrapped key",
            Scheme::GcmIvInside,
        ),
    ];
    for (area, row, scheme) in symmetric {
        // [wrapping/aes-get]
        // OpenSSL unwraps with the wrapping key what Get gives, and has the bytes of the key.
        // It makes 6 checks: AES Key Wrap (RFC 3394) | Key Wrapping Data | Key Wrapping
        // Specification | AES Key Wrap with Padding (RFC 5649) | and more.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // TagLength):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            area,
            row,
            "Get wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Get (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
            |s| {
                let (kek, kek_material, key, key_material) = wrapping_pair(s, scheme)?;
                let spec = specification(&kek, Some(scheme.parameters()), Some(EncodingOption::NoEncoding));
                let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
                let (wrapped, data) = wrapped_bytes(&got.object)?;
                ensure(data.wrapping_method == WrappingMethod::Encrypt, || {
                    format!("the Wrapping Method is {}", data.wrapping_method)
                })?;
                expect_encoding(&data, EncodingOption::NoEncoding)?;
                let unwrapped = scheme.unwrap(&kek_material, &wrapped, &data)?;
                ensure(unwrapped == key_material, || {
                    format!(
                        "what OpenSSL unwraps ({} bytes) is not the key",
                        unwrapped.len()
                    )
                })
            },
        );
        if scheme == Scheme::KeyWrap {
            s.also(Area::BaseObject, "Key Wrapping Data");
            s.also(Area::BaseObject, "Key Wrapping Specification");
        }
        // [wrapping/aes-export]
        // OpenSSL unwraps with the wrapping key what Export gives, and has the bytes of the key.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // TagLength):
        //   <Operation type="Enumeration" value="Export"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            area,
            row,
            "Export wrapped, Encoding Option No Encoding; unwrap with OpenSSL",
            "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key (AES-256); Activate; Export (Key Wrapping Specification: Encrypt, the wrapping key, the mode, No Encoding); unwrap with OpenSSL",
            |s| {
                let (kek, kek_material, key, key_material) = wrapping_pair(s, scheme)?;
                let spec = specification(&kek, Some(scheme.parameters()), Some(EncodingOption::NoEncoding));
                let exported = kit::export(s, &key, |r| r.key_wrapping_specification = Some(spec))?;
                let (wrapped, data) = wrapped_bytes(&exported.object)?;
                expect_encoding(&data, EncodingOption::NoEncoding)?;
                let unwrapped = scheme.unwrap(&kek_material, &wrapped, &data)?;
                ensure(unwrapped == key_material, || "what OpenSSL unwraps is not the key".into())
            },
        );
        // [wrapping/aes-register]
        // The server unwraps a key that OpenSSL wrapped: Get gives its bytes if it is asked for it
        // not wrapped, and the wrapped ones if it is asked for it as it was registered.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3);
        // Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // IVCounterNonce, KeyValue, TagLength):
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
        //         <KeyValue type="ByteString" value="(40 bytes)"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //         <KeyWrappingData>
        //           <WrappingMethod type="Enumeration" value="Encrypt"/>
        //           <EncryptionKeyInformation>
        //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //             <CryptographicParameters>
        //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //             </CryptographicParameters>
        //           </EncryptionKeyInformation>
        //           <EncodingOption type="Enumeration" value="NoEncoding"/>
        //         </KeyWrappingData>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(
            area,
            row,
            "Register a key wrapped with OpenSSL; Get it unwrapped and as registered",
            "Register a wrapping key; wrap a key with OpenSSL; Register (Key Value: the wrapped bytes; Key Wrapping Data: Encrypt, the wrapping key, the mode, No Encoding); Get (Key Wrap Type Not Wrapped); Get (Key Wrap Type As Registered)",
            |s| {
                let kek_material = kit::bytes(83, 32);
                let kek = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &kek_material, wrap_usage())?;
                let key_material = kit::bytes(84, 32);
                let (wrapped, iv) = scheme.wrap(&kek_material, &key_material)?;
                let block = wrapped_block(&kek, scheme.parameters(), &wrapped, iv);
                let id = kit::register(
                    s,
                    ManagedObject::SymmetricKey(block),
                    kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage()),
                )?;
                let plain = s.go("Get (Not Wrapped)", |c| c.get(&id).key_wrap_type(KeyWrapType::NotWrapped))?;
                ensure(plain.object.key_bytes() == Some(&key_material[..]), || {
                    format!("Get (Not Wrapped) returned {}", kit::describe(&plain.object))
                })?;
                let registered = s.go("Get (As Registered)", |c| {
                    c.get(&id).key_wrap_type(KeyWrapType::AsRegistered)
                })?;
                let (bytes, _) = wrapped_bytes(&registered.object)?;
                ensure(bytes == wrapped, || {
                    "Get (As Registered) returned other bytes than the ones registered".into()
                })
            },
        );
        // [wrapping/aes-import]
        // Import takes a key that OpenSSL wrapped, and keeps it not wrapped: Get gives its bytes.
        // It makes 4 checks: AES Key Wrap (RFC 3394) | AES Key Wrap with Padding (RFC 5649) |
        // AES-GCM | Key wrapping: AES-GCM, the IV inside the wrapped key.
        // KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for AES Key Wrap (RFC 3394) (in the others change BlockCipherMode,
        // IVCounterNonce, KeyValue, TagLength):
        //   <Operation type="Enumeration" value="Import"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$NAME_0"/>
        //     <ObjectType type="Enumeration" value="SymmetricKey"/>
        //     <KeyWrapType type="Enumeration" value="NotWrapped"/>
        //     <Attributes>
        //       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //       <CryptographicLength type="Integer" value="256"/>
        //       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //     </Attributes>
        //     <SymmetricKey>
        //       <KeyBlock>
        //         <KeyFormatType type="Enumeration" value="Raw"/>
        //         <KeyValue type="ByteString" value="(40 bytes)"/>
        //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //         <CryptographicLength type="Integer" value="256"/>
        //         <KeyWrappingData>
        //           <WrappingMethod type="Enumeration" value="Encrypt"/>
        //           <EncryptionKeyInformation>
        //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //             <CryptographicParameters>
        //               <BlockCipherMode type="Enumeration" value="NISTKeyWrap"/>
        //               <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //             </CryptographicParameters>
        //           </EncryptionKeyInformation>
        //           <EncodingOption type="Enumeration" value="NoEncoding"/>
        //         </KeyWrappingData>
        //       </KeyBlock>
        //     </SymmetricKey>
        //   </RequestPayload>
        s.check(
            area,
            row,
            "Import a key wrapped with OpenSSL, unwrapping it (Key Wrap Type Not Wrapped)",
            "Register a wrapping key; wrap a key with OpenSSL; Import (Key Wrap Type Not Wrapped; the wrapped key block); Get",
            |s| {
                let kek_material = kit::bytes(85, 32);
                let kek = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &kek_material, wrap_usage())?;
                let key_material = kit::bytes(86, 32);
                let (wrapped, iv) = scheme.wrap(&kek_material, &key_material)?;
                let block = wrapped_block(&kek, scheme.parameters(), &wrapped, iv);
                let new_id = s.name();
                let imported = s.go("Import", |c| {
                    c.import(new_id.as_str(), ManagedObject::SymmetricKey(block))
                        .with(|request| {
                            request.key_wrap_type = Some(KeyWrapType::NotWrapped.into());
                            request.attributes =
                                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage());
                        })
                })?;
                s.track(&imported.unique_identifier);
                let got = kit::get(s, &imported.unique_identifier)?;
                ensure(got.key_bytes() == Some(&key_material[..]), || {
                    format!("Get returned {}", kit::describe(&got))
                })
            },
        );
    }

    // [wrapping/encoding-option-ttlv-encoding/get-wrapped-encoding-option-ttlv]
    // What is wrapped is the whole Key Value, in TTLV: OpenSSL unwraps it, and it can be read and
    // has the bytes of the key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="TTLVEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA,
        "Encoding Option: TTLV Encoding",
        "Get wrapped, Encoding Option TTLV Encoding",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, TTLV Encoding); unwrap with OpenSSL; decode the TTLV",
        |s| {
            let (kek, kek_material, key, key_material) = wrapping_pair(s, Scheme::KeyWrapPadded)?;
            let spec = specification(
                &kek,
                Some(Scheme::KeyWrapPadded.parameters()),
                Some(EncodingOption::TtlvEncoding),
            );
            let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
            let (wrapped, data) = wrapped_bytes(&got.object)?;
            let unwrapped = Scheme::KeyWrapPadded.unwrap(&kek_material, &wrapped, &data)?;
            expect_encoding(&data, EncodingOption::TtlvEncoding)?;
            expect_ttlv_key_value(s, &unwrapped, &key_material)
        },
    );
    // [wrapping/encoding-option-ttlv-encoding/get-wrapped-with-no-encoding-option]
    // With no Encoding Option it is TTLV Encoding, as KMIP says: what is wrapped is the whole Key
    // Value.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Encoding Option Enumeration (11.18 in 2.0 and 2.1, 11.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA,
        "Encoding Option: TTLV Encoding",
        "Get wrapped with no Encoding Option (the standard's default is TTLV Encoding)",
        "Register a wrapping key (with the parameters as its Cryptographic Parameters) and a key; Activate; Get (Key Wrapping Specification: Encrypt, AES Key Wrap with Padding, no Encoding Option); unwrap with OpenSSL; decode the TTLV",
        |s| {
            let (kek, kek_material, key, key_material) = wrapping_pair(s, Scheme::KeyWrapPadded)?;
            let spec = specification(&kek, Some(Scheme::KeyWrapPadded.parameters()), None);
            let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
            let (wrapped, data) = wrapped_bytes(&got.object)?;
            s.note(format!("Encoding Option in the response: {:?}", data.encoding_option));
            let unwrapped = Scheme::KeyWrapPadded.unwrap(&kek_material, &wrapped, &data)?;
            if unwrapped == key_material {
                expect_encoding(&data, EncodingOption::NoEncoding)?;
                s.note("the server chose No Encoding and said so");
                return Ok(());
            }
            expect_encoding(&data, EncodingOption::TtlvEncoding)?;
            expect_ttlv_key_value(s, &unwrapped, &key_material)
        },
    );

    let rsa_schemes: [(Area, &str, &str, CryptographicParameters); 4] = [
        (AREA, "RSA-OAEP", "SHA-256", oaep(HashingAlgorithm::Sha256)),
        (AREA, "RSA-OAEP", "SHA-1", oaep(HashingAlgorithm::Sha1)),
        (
            AREA,
            "RSA PKCS#1 v1.5",
            "Padding Method PKCS1 v1.5",
            kit::padded(
                CryptographicAlgorithm::Rsa,
                Some(PaddingMethod::Pkcs1V1_5),
                None,
            ),
        ),
        (
            Area::VendorCosmian,
            "Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP)",
            "Padding Method None, SHA-256",
            kit::padded(
                CryptographicAlgorithm::Rsa,
                Some(PaddingMethod::None),
                Some(HashingAlgorithm::Sha256),
            ),
        ),
    ];
    for (area, row, variant, parameters) in rsa_schemes {
        // [wrapping/rsa-get]
        // OpenSSL decrypts with the private key what Get gives wrapped with the public one, and has
        // the bytes of the key.
        // It makes 4 checks: RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL | RSA-OAEP: Get
        // wrapped (SHA-1); unwrap with OpenSSL | RSA PKCS#1 v1.5: Get wrapped (Padding Method PKCS1
        // v1.5); unwrap with OpenSSL | Key wrapping: RSA-AES (CKM_RSA_AES_KEY_WRAP): Get wrapped
        // (Padding Method None, SHA-256); unwrap with OpenSSL.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in
        // 2.0, 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
        // It sends, in KMIP 2.1, for RSA-OAEP: Get wrapped (SHA-256); unwrap with OpenSSL (in the
        // others change HashingAlgorithm, MaskGenerator, MaskGeneratorHashingAlgorithm,
        // PaddingMethod):
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //         <CryptographicParameters>
        //           <PaddingMethod type="Enumeration" value="OAEP"/>
        //           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        //           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        //           <MaskGenerator type="Enumeration" value="MGF1"/>
        //           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        //         </CryptographicParameters>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            area,
            row,
            &format!("Get wrapped ({variant}); unwrap with OpenSSL"),
            "Register an RSA-2048 public key made here (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: Encrypt, the RSA key, the parameters, No Encoding); unwrap with OpenSSL",
            |s| {
                let public = register_rsa_public(s, parameters.clone())?;
                let key_material = kit::bytes(87, 32);
                let key = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &key_material, cipher_usage())?;
                let spec = specification(&public, Some(parameters.clone()), Some(EncodingOption::NoEncoding));
                let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
                let (wrapped, data) = wrapped_bytes(&got.object)?;
                expect_encoding(&data, EncodingOption::NoEncoding)?;
                let hash = parameters.hashing_algorithm.and_then(Enumerated::known);
                let unwrapped = if parameters.padding_method == Some(PaddingMethod::None.into()) {
                    // RSA-OAEP of an AES key, then that key wrapping ours
                    // with RFC 5649.
                    ensure(wrapped.len() > 256, || {
                        format!("the wrapped key has only {} bytes", wrapped.len())
                    })?;
                    let (encapsulated, rest) = wrapped.split_at(256);
                    let aes = local::rsa_decrypt(local::rsa(), hash, encapsulated)
                        .map_err(|_| Fail::wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP"))?;
                    local::aes_unwrap(&aes, rest, true)
                        .map_err(|_| Fail::wrong("OpenSSL cannot unwrap the rest with RFC 5649"))?
                } else {
                    local::rsa_decrypt(local::rsa(), hash, &wrapped)
                        .map_err(|_| Fail::wrong("OpenSSL cannot decrypt the wrapped key with these parameters"))?
                };
                ensure(unwrapped == key_material, || "what OpenSSL unwraps is not the key".into())
            },
        );
    }
    // [wrapping/wrapped-for-a-cloud-rsa-oaep-then-rfc]
    // A private key goes out as the clouds take it: wrapped by a new AES key, and that one by an
    // RSA key. OpenSSL opens both, and has the key.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyFormatType type="Enumeration" value="PKCS_8"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="Encrypt"/>
    //       <EncryptionKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         </CryptographicParameters>
    //       </EncryptionKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA,
        "Wrapped for a cloud (RSA-OAEP, then RFC 5649)",
        "a private key, PKCS#8; unwrap with OpenSSL",
        "Register an RSA-2048 pair made here; Activate; Register a public key; Create an AES-256 key; Get it wrapped (RSA-OAEP, SHA-256); Get the private key wrapped by it (PKCS#8, AES Key Wrap with Padding); unwrap both with OpenSSL",
        |s| {
            let (private, _public) = register_rsa(s)?;
            let cloud = local::ok(local::rsa().public_key_to_der())?;
            // The library asks for the two wrappings and reads nothing: OpenSSL opens them.
            let result = byok::wrap(s.client()?, &private, byok::Cloud::Aws, &cloud);
            let wrapped = s.keep(result).map_err(|e| Session::fail("Wrap for a cloud", e))?;
            ensure(wrapped.len() > 256, || {
                format!("the wrapped key has only {} bytes", wrapped.len())
            })?;
            let (ephemeral, rest) = wrapped.split_at(256);
            let aes = local::rsa_decrypt(local::rsa(), Some(HashingAlgorithm::Sha256), ephemeral)
                .map_err(|_| Fail::wrong("OpenSSL cannot decrypt the first 256 bytes with RSA-OAEP"))?;
            let unwrapped = local::aes_unwrap(&aes, rest, true)
                .map_err(|_| Fail::wrong("OpenSSL cannot unwrap the rest with RFC 5649"))?;
            // Its bytes may be others: PKCS#8 has more than one way to write a key.
            let rsa = CryptographicAlgorithm::Rsa;
            let key = private_of(&kit::key_block(KeyFormatType::Pkcs8, &unwrapped, rsa, 2048))?;
            ensure(key.public_eq(local::rsa()), || "what OpenSSL unwraps is not the key".into())
        },
    );
    // [wrapping/rsa-oaep]
    // The server unwraps with its private key what OpenSSL wrapped with the public one: Get gives
    // the bytes of the key.
    // KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Wrapping Data (3.3).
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
    //         <KeyValue type="ByteString" value="(bytes)"/>
    //         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //         <CryptographicLength type="Integer" value="256"/>
    //         <KeyWrappingData>
    //           <WrappingMethod type="Enumeration" value="Encrypt"/>
    //           <EncryptionKeyInformation>
    //             <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //             <CryptographicParameters>
    //               <PaddingMethod type="Enumeration" value="OAEP"/>
    //               <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    //               <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    //               <MaskGenerator type="Enumeration" value="MGF1"/>
    //               <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    //             </CryptographicParameters>
    //           </EncryptionKeyInformation>
    //           <EncodingOption type="Enumeration" value="NoEncoding"/>
    //         </KeyWrappingData>
    //       </KeyBlock>
    //     </SymmetricKey>
    //   </RequestPayload>
    s.check(
        AREA,
        "RSA-OAEP",
        "Register a key wrapped with OpenSSL (SHA-256); Get it unwrapped",
        "Register an RSA-2048 pair made here; wrap a key with OpenSSL (RSA-OAEP, SHA-256); Register (the wrapped bytes; Key Wrapping Data naming the private key); Get (Key Wrap Type Not Wrapped)",
        |s| {
            let (private, _public) = register_rsa(s)?;
            let key_material = kit::bytes(88, 32);
            let wrapped = local::ok(local::rsa_encrypt(local::rsa(), Some(HashingAlgorithm::Sha256), &key_material))?;
            let block = wrapped_block(&private, oaep(HashingAlgorithm::Sha256), &wrapped, None);
            let id = kit::register(
                s,
                ManagedObject::SymmetricKey(block),
                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage()),
            )?;
            let plain = s.go("Get (Not Wrapped)", |c| c.get(&id).key_wrap_type(KeyWrapType::NotWrapped))?;
            ensure(plain.object.key_bytes() == Some(&key_material[..]), || {
                format!("Get (Not Wrapped) returned {}", kit::describe(&plain.object))
            })
        },
    );

    let pairs: [(&str, &str, CryptographicAlgorithm, RecommendedCurve); 2] = [
        (
            "ECIES (NIST curves)",
            "P-256",
            CryptographicAlgorithm::Ec,
            RecommendedCurve::P256,
        ),
        (
            "Salsa sealed box (X25519)",
            "X25519",
            CryptographicAlgorithm::Ecdh,
            RecommendedCurve::Curve25519,
        ),
    ];
    for (row, variant, algorithm, curve) in pairs {
        // [vendor-cosmian/wrapped-with-a-public-key]
        // Cosmian KMS wraps a key with a public key of a curve, with a scheme that KMIP does not
        // have, and unwraps it with the private one: the key is the same.
        // It makes 2 checks: ECIES (NIST curves): Get wrapped with a P-256 public key; Import it
        // back with the private key | Salsa sealed box (X25519): Get wrapped with a X25519 public
        // key; Import it back with the private key.
        // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Import (6.1.24 in 2.0, 6.1.25 in 2.1,
        // 6.1.31 in 3.0); Key Wrapping Specification (7.14 in 2.0, 7.18 in 2.1, 7.19 in 3.0).
        // It sends, in KMIP 2.1, for ECIES (NIST curves): Get wrapped with a P-256 public key;
        // Import it back with the private key:
        //   <Operation type="Enumeration" value="Get"/>
        //   <RequestPayload>
        //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        //     <KeyWrappingSpecification>
        //       <WrappingMethod type="Enumeration" value="Encrypt"/>
        //       <EncryptionKeyInformation>
        //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        //       </EncryptionKeyInformation>
        //       <EncodingOption type="Enumeration" value="NoEncoding"/>
        //     </KeyWrappingSpecification>
        //   </RequestPayload>
        s.check(
            Area::VendorCosmian,
            row,
            &format!("Get wrapped with a {variant} public key; Import it back with the private key"),
            "Create Key Pair; Activate; Register an AES-256 key; Get (Key Wrapping Specification: Encrypt, the public key, No Encoding); Import (Key Wrap Type Not Wrapped; the wrapped block naming the private key); Get",
            |s| {
                let (private, public) = kit::key_pair(
                    s,
                    algorithm,
                    Some(256),
                    Some(curve.into()),
                    CryptographicUsageMask::DECRYPT | CryptographicUsageMask::UNWRAP_KEY,
                    CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::WRAP_KEY,
                )?;
                let key_material = kit::bytes(89, 32);
                let key = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &key_material, cipher_usage())?;
                let spec = specification(&public, None, Some(EncodingOption::NoEncoding));
                let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
                let (wrapped, data) = wrapped_bytes(&got.object)?;
                expect_encoding(&data, EncodingOption::NoEncoding)?;
                ensure(wrapped != key_material, || "the key came back unwrapped".into())?;
                let mut block = got.object.key_block().expect("checked above").clone();
                block.key_wrapping_data = Some(KeyWrappingData {
                    encryption_key_information: Some(KeyInformation {
                        unique_identifier: private.clone(),
                        cryptographic_parameters: None,
                    }),
                    ..data
                });
                let new_id = s.name();
                let imported = s.go("Import", |c| {
                    c.import(new_id.as_str(), ManagedObject::SymmetricKey(block))
                        .with(|request| {
                            request.key_wrap_type = Some(KeyWrapType::NotWrapped.into());
                            request.attributes =
                                kit::key_attributes(CryptographicAlgorithm::Aes, 256, cipher_usage());
                        })
                })?;
                s.track(&imported.unique_identifier);
                let again = kit::get(s, &imported.unique_identifier)?;
                ensure(again.key_bytes() == Some(&key_material[..]), || {
                    format!("Get returned {}", kit::describe(&again))
                })
            },
        );
    }

    // [wrapping/wrapping-method-mac-sign]
    // Get gives the key with a MAC over it, which is the one that OpenSSL computes.
    // KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Wrapping Specification (7.14 in 2.0,
    // 7.18 in 2.1, 7.19 in 3.0); Key Wrapping Data (3.3).
    // It sends, in KMIP 2.1:
    //   <Operation type="Enumeration" value="Get"/>
    //   <RequestPayload>
    //     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    //     <KeyWrappingSpecification>
    //       <WrappingMethod type="Enumeration" value="MACSign"/>
    //       <MACSignatureKeyInformation>
    //         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    //         <CryptographicParameters>
    //           <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    //         </CryptographicParameters>
    //       </MACSignatureKeyInformation>
    //       <EncodingOption type="Enumeration" value="NoEncoding"/>
    //     </KeyWrappingSpecification>
    //   </RequestPayload>
    s.check(
        AREA,
        "Wrapping Method: MAC/sign",
        "Get with a MAC over the key",
        "Register an HMAC-SHA256 key (with the parameters as its Cryptographic Parameters) and an AES-256 key; Activate; Get (Key Wrapping Specification: MAC/sign, MAC/Signature Key Information, No Encoding); compare the key and the MAC with OpenSSL",
        |s| {
            let (mac_material, key_material) = (kit::bytes(90, 32), kit::bytes(91, 32));
            let parameters = kit::padded(CryptographicAlgorithm::HmacSha256, None, None);
            let mac_key = kit::register_symmetric_with(s, CryptographicAlgorithm::HmacSha256, &mac_material, mac_usage(), parameters.clone())?;
            let key = kit::register_symmetric(s, CryptographicAlgorithm::Aes, &key_material, cipher_usage())?;
            let spec = KeyWrappingSpecification {
                wrapping_method: WrappingMethod::MacSign.into(),
                encryption_key_information: None,
                mac_signature_key_information: Some(KeyInformation {
                    unique_identifier: mac_key.clone(),
                    cryptographic_parameters: Some(parameters),
                }),
                attribute_names: Vec::new(),
                encoding_option: Some(EncodingOption::NoEncoding.into()),
            };
            let got = s.go("Get", |c| c.get(&key).wrapped_with(spec))?;
            let block = got.object.key_block().ok_or_else(|| Fail::wrong("no key block"))?;
            let data = block
                .key_wrapping_data
                .as_ref()
                .ok_or_else(|| Fail::wrong("the key block has no Key Wrapping Data"))?;
            ensure(data.wrapping_method == WrappingMethod::MacSign, || {
                format!("the Wrapping Method is {}", data.wrapping_method)
            })?;
            ensure(
                data.mac_signature_key_information
                    .as_ref()
                    .is_some_and(|information| information.unique_identifier == mac_key),
                || "Key Wrapping Data does not name the MAC key".into(),
            )?;
            // Nothing is encrypted: the key is there, as it is.
            let found = match &block.key_value {
                Some(KeyValue::Wrapped(bytes)) => bytes.to_vec(),
                _ => kit::block_bytes(block)?,
            };
            ensure(found == key_material, || "Get returned other key material".into())?;
            let expected = local::hmac(HashingAlgorithm::Sha256, &mac_material, &key_material);
            ensure(data.mac_signature == expected, || {
                "the MAC/Signature is not the HMAC-SHA256 of the key".into()
            })
        },
    );
}

/// A key block holding a wrapped key and saying how it was wrapped.
fn wrapped_block(
    kek: &Identifier,
    parameters: CryptographicParameters,
    wrapped: &[u8],
    iv: Option<Vec<u8>>,
) -> KeyBlock {
    KeyBlock {
        key_format_type: KeyFormatType::Raw.into(),
        key_compression_type: None,
        key_value: Some(KeyValue::Wrapped(wrapped.into())),
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        cryptographic_length: Some(256),
        key_wrapping_data: Some(KeyWrappingData {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: kek.clone(),
                cryptographic_parameters: Some(parameters),
            }),
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: iv,
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        }),
    }
}

/// The unwrapped bytes must be the TTLV encoding of a Key Value with the
/// key.
fn expect_ttlv_key_value(s: &mut Session, unwrapped: &[u8], key_material: &[u8]) -> Checked {
    let item = kmipkit::ttlv::decode(unwrapped).map_err(|error| {
        Fail::wrong(format!(
            "the unwrapped data ({} bytes) is not TTLV: {error}",
            unwrapped.len()
        ))
    })?;
    ensure(item.tag == Tag::KeyValue, || {
        format!("the unwrapped TTLV is a {}, expected a Key Value", item.tag)
    })?;
    let material = item
        .child(Tag::KeyMaterial)
        .ok_or_else(|| Fail::wrong("the Key Value has no Key Material"))?;
    s.note("the unwrapped data is a TTLV-encoded Key Value");
    match &material.value {
        kmipkit::ttlv::Value::ByteString(bytes) => ensure(bytes == key_material, || {
            "the Key Material is not the key".into()
        }),
        _ => {
            let inner = material.child(Tag::Key).map(|child| &child.value);
            ensure(
                matches!(inner, Some(kmipkit::ttlv::Value::ByteString(bytes)) if bytes == key_material),
                || "the Key Material structure does not hold the key".into(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_raw_public_key_is_of_the_algorithm_its_key_block_says() {
        for (algorithm, id) in [
            (CryptographicAlgorithm::Ed25519, Id::ED25519),
            (CryptographicAlgorithm::Ed448, Id::ED448),
            (CryptographicAlgorithm::Ecdh, Id::X25519),
            (CryptographicAlgorithm::Ecdh, Id::X448),
        ] {
            let key = match id {
                Id::ED25519 => PKey::generate_ed25519(),
                Id::ED448 => PKey::generate_ed448(),
                Id::X25519 => PKey::generate_x25519(),
                _ => PKey::generate_x448(),
            };
            let key = key.unwrap();
            let info = public_key_info(Some(algorithm.into()), &key.raw_public_key().unwrap());
            assert_eq!(info.unwrap(), key.public_key_to_der().unwrap(), "{id:?}");
        }
        // As many bytes as one of Ed25519.
        let info = public_key_info(
            Some(CryptographicAlgorithm::SlhDsaSha2_128s.into()),
            &[0; 32],
        );
        assert!(info.unwrap().starts_with(b"\x30\x30"));
    }
}
