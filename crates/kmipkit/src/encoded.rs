//! Keys and certificates as files have them, in PEM or in DER: the *Register*
//! of one, and the text of one that a server gave.
//!
//! Nothing here asks for anything on the terminal: an encrypted key without its
//! passphrase is an error. No error says what the bytes were.

use openssl::error::ErrorStack;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef, Private};
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Req};

use crate::client::unsent;
use crate::protocol;
use crate::protocol::Identifier;
use crate::protocol::attributes::Attribute;
use crate::protocol::objects::{
    Certificate, KeyBlock, KeyInformation, KeyMaterial, KeyValue, KeyWrappingData, ManagedObject,
};
use crate::protocol::operations::{CertifyRequest, ImportRequest, RegisterRequest, WrapMode};
use crate::signing::{PublicKey, transparent_ec_private};
use crate::spec::{
    CertificateRequestType, CertificateType, CryptographicAlgorithm, CryptographicUsageMask,
    EncodingOption, Enumeration as _, KeyFormatType, KeyWrapType, Mask as _, Tag, WrappingMethod,
};
use crate::transport::tls::{ALGORITHM_NOT_THERE, lacks_an_algorithm};
use crate::{Error, Secret};

fn unreadable(what: &str) -> Error {
    Error::Key(format!("no {what} can be read in the bytes given").into())
}

/// Whether the bytes are PEM, which has only one block of a kind: whoever gives
/// two would not know which was taken.
fn is_pem(bytes: &[u8], kinds: &[&str], what: &str) -> Result<bool, Error> {
    let count = |text: &str| {
        let text = text.as_bytes();
        bytes.windows(text.len()).filter(|at| *at == text).count()
    };
    if count("-----BEGIN ") == 0 {
        return Ok(false);
    }
    let found: usize = kinds
        .iter()
        .map(|kind| count(&format!("-----BEGIN {kind}-----")))
        .sum();
    match found {
        1 => Ok(true),
        0 => Err(unreadable(what)),
        _ => Err(Error::Key(
            format!("the PEM has {found} of what is asked for, a {what}: give one").into(),
        )),
    }
}

/// What is in a value of DER, and what comes after it, if its tag is `tag`.
fn inside(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[found, first], rest) = der.split_first_chunk::<2>()?;
    let (size, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (size, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            let size = size
                .iter()
                .fold(0, |all, byte| all << 8 | usize::from(*byte));
            (size, rest)
        }
        _ => return None,
    };
    rest.split_at_checked(size).filter(|_| found == tag)
}

/// The bytes of a structure of DER and nothing more: OpenSSL reads it and says
/// nothing of what comes after.
fn whole<'a>(der: &'a [u8], what: &str) -> Result<&'a [u8], Error> {
    match inside(der, 0x30) {
        Some((_, [])) => Ok(der),
        Some(_) => Err(Error::Key(
            format!("there are more bytes after the {what}: give it alone").into(),
        )),
        None => Err(unreadable(what)),
    }
}

/// Whether the bytes are a PrivateKeyInfo, not encrypted, of an algorithm that
/// this OpenSSL may not have: a number, the algorithm and the key.
fn is_pkcs8(der: &[u8]) -> bool {
    let read = || {
        let (all, _) = inside(der, 0x30)?;
        let (_, rest) = inside(all, 0x02)?;
        let (_, rest) = inside(rest, 0x30)?;
        inside(rest, 0x04)
    };
    read().is_some()
}

const PRIVATE_KEYS: [&str; 5] = [
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "RSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "DSA PRIVATE KEY",
];

/// A private key in PEM or DER: PKCS#8, encrypted or not, PKCS#1 or SEC 1.
fn private_key(bytes: &[u8], passphrase: Option<&str>) -> Result<PKey<Private>, Error> {
    let asked = std::cell::Cell::new(false);
    // Without it OpenSSL would ask for one on the terminal.
    let fill = |room: &mut [u8]| {
        asked.set(true);
        let text = passphrase.unwrap_or_default().as_bytes();
        let fits = room.get_mut(..text.len()).filter(|_| !text.is_empty());
        fits.ok_or_else(ErrorStack::get)?.copy_from_slice(text);
        Ok(text.len())
    };
    let read = if is_pem(bytes, &PRIVATE_KEYS, "private key")? {
        PKey::private_key_from_pem_callback(bytes, fill)
    } else {
        let bytes = whole(bytes, "private key")?;
        PKey::private_key_from_der(bytes)
            .or_else(|_| PKey::private_key_from_pkcs8_callback(bytes, fill))
    };
    read.map_err(|error| match (asked.get(), passphrase) {
        // One before a wrong passphrase, which is what it would look like.
        (true, Some(_)) if lacks_an_algorithm(&error) => {
            Error::Key(format!("the encrypted private key {ALGORITHM_NOT_THERE}").into())
        }
        (true, None) => Error::Key("the private key is encrypted: its passphrase is needed".into()),
        (true, Some(_)) => {
            Error::Key("the private key is not opened by the passphrase given".into())
        }
        (false, _) => unreadable("private key"),
    })
}

/// The algorithm of a key and its length in bits. One this does not know is
/// refused: a server cannot change it later.
fn described<T: HasPublic>(
    key: &PKeyRef<T>,
    raw: Option<usize>,
) -> Result<(CryptographicAlgorithm, i32), Error> {
    use CryptographicAlgorithm as A;
    let unknown = || {
        Error::Key(
            "the algorithm of the key is not known here: register it as an object, with its \
             algorithm and its length"
                .into(),
        )
    };
    let bits = |bits: u32| i32::try_from(bits).map_err(|_| unknown());
    match key.id() {
        Id::RSA | Id::RSA_PSS => return Ok((A::Rsa, bits(key.bits())?)),
        Id::EC => return Ok((A::Ec, bits(key.bits())?)),
        Id::DSA => return Ok((A::Dsa, bits(key.bits())?)),
        Id::DH => return Ok((A::Dh, bits(key.bits())?)),
        Id::X25519 => return Ok((A::X25519, 256)),
        Id::X448 => return Ok((A::X448, 448)),
        _ => {}
    }
    // The others are known by what their public key starts with.
    let der = key.public_key_to_der().map_err(|_| unknown())?;
    let algorithm = crate::signing::plain_algorithm(&der).ok_or_else(unknown)?;
    let length = match algorithm {
        A::Ed25519 => 256,
        A::Ed448 => 448,
        // KMIP 3.0 has for the post-quantum ones the size of this key, not one of the pair.
        _ => bits(raw.ok_or_else(unknown)? as u32 * 8)?,
    };
    Ok((algorithm, length))
}

fn with_usage(
    object: ManagedObject,
    usage: CryptographicUsageMask,
) -> Result<RegisterRequest, Error> {
    if usage.is_empty() {
        return Err(Error::InvalidRequest(protocol::Error::Invalid {
            tag: Tag::CryptographicUsageMask.into(),
            reason: "Register requires what the object may be used for".into(),
        }));
    }
    Ok(RegisterRequest {
        object_type: object.object_type().into(),
        attributes: vec![Attribute::CryptographicUsageMask(usage)],
        object,
        protection_storage_masks: None,
    })
}

/// Refuses an algorithm that is not of a symmetric key, or that has none of
/// `size` bytes.
fn symmetric(algorithm: CryptographicAlgorithm, size: usize) -> Result<(), Error> {
    use CryptographicAlgorithm as A;
    let fits = match algorithm {
        A::Aes | A::Camellia | A::Aria => matches!(size, 16 | 24 | 32),
        A::TripleDes => matches!(size, 16 | 24),
        A::Sm4 => size == 16,
        A::ChaCha20 | A::ChaCha20Poly1305 => size == 32,
        other if other.name().starts_with("HMAC-") => (1..1 << 16).contains(&size),
        other => {
            return Err(Error::Key(
                format!(
                    "{} is not of the symmetric keys that are registered from their bytes: \
                 register it as an object",
                    other.name()
                )
                .into(),
            ));
        }
    };
    if !fits {
        return Err(Error::Key(
            format!("{} has no key of {size} bytes", algorithm.name()).into(),
        ));
    }
    Ok(())
}

/// The *Register* of a key or of a certificate as a file has it, with all that
/// KMIP requires of it.
impl RegisterRequest {
    /// A symmetric key from its bytes, for `usage`. Its length is that of the
    /// bytes.
    ///
    /// Fails if `algorithm` is not AES, Triple DES, Camellia, ARIA, SM4,
    /// ChaCha20, ChaCha20-Poly1305 or an HMAC, if it has no key of that length,
    /// or if `usage` is empty. A key of another algorithm is registered as an
    /// object ([`Client::register`](crate::Client::register)).
    pub fn symmetric_key(
        algorithm: CryptographicAlgorithm,
        key: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<RegisterRequest, Error> {
        unsent(|| {
            let key = key.into();
            symmetric(algorithm, key.len())?;
            let bits = key.len() as i32 * 8;
            let block = KeyBlock::raw(key, algorithm, bits);
            with_usage(ManagedObject::SymmetricKey(block), usage)
        })
    }

    /// A private key in PEM or DER, for `usage`: PKCS#8, PKCS#1 or SEC 1. It is
    /// sent in PKCS#8, not encrypted, with its algorithm and its length.
    ///
    /// `passphrase` opens one that is encrypted; without it that is an error,
    /// and nothing is asked for on the terminal. Fails also if the bytes have no
    /// private key, or more than one, if its algorithm is not known here (those
    /// known are RSA, elliptic curves, DSA, DH, Ed25519, Ed448, X25519, X448
    /// and, with OpenSSL 3.5 or later, ML-DSA, ML-KEM and SLH-DSA), or if `usage` is
    /// empty.
    pub fn private_key(
        key: &[u8],
        usage: CryptographicUsageMask,
        passphrase: Option<&str>,
    ) -> Result<RegisterRequest, Error> {
        unsent(|| {
            let key = private_key(key, passphrase)?;
            let raw = key.raw_private_key().ok().map(Secret::new);
            let (algorithm, length) = described(&key, raw.map(|raw| raw.len()))?;
            let der = key
                .private_key_to_pkcs8()
                .map_err(|_| unreadable("private key"))?;
            let block = KeyBlock::new(KeyFormatType::Pkcs8, der)
                .cryptographic_algorithm(algorithm)
                .cryptographic_length(length);
            with_usage(ManagedObject::PrivateKey(block), usage)
        })
    }

    /// A public key in PEM or DER, for `usage`: a SubjectPublicKeyInfo (`PUBLIC
    /// KEY`) or an RSA one of PKCS#1. It is sent in *X.509*, the format of KMIP
    /// for the first. Fails as [`private_key`](Self::private_key) does.
    pub fn public_key(key: &[u8], usage: CryptographicUsageMask) -> Result<RegisterRequest, Error> {
        unsent(|| {
            let what = "public key";
            let read = if is_pem(key, &["PUBLIC KEY", "RSA PUBLIC KEY"], what)? {
                PKey::public_key_from_pem(key)
            } else {
                let key = whole(key, what)?;
                PKey::public_key_from_der(key)
                    .or_else(|_| Rsa::public_key_from_der_pkcs1(key).and_then(PKey::from_rsa))
            };
            let key = read.map_err(|_| unreadable(what))?;
            let raw = key.raw_public_key().ok().map(|raw| raw.len());
            let (algorithm, length) = described(&key, raw)?;
            let der = key.public_key_to_der().map_err(|_| unreadable(what))?;
            let block = KeyBlock::new(KeyFormatType::X509, der)
                .cryptographic_algorithm(algorithm)
                .cryptographic_length(length);
            with_usage(ManagedObject::PublicKey(block), usage)
        })
    }

    /// An X.509 certificate in PEM or DER, whose key is for `usage`: *Verify*,
    /// for one that signs. With it go the attributes that KMIP requires of a
    /// certificate, its *Certificate Length* and the algorithm and the length of
    /// its key, and its *Certificate Type*.
    ///
    /// Fails if the bytes have no certificate or, in PEM, more than one: each of a
    /// chain is registered on its own. It fails also as
    /// [`public_key`](Self::public_key) does, for its key.
    pub fn certificate(
        certificate: &[u8],
        usage: CryptographicUsageMask,
    ) -> Result<RegisterRequest, Error> {
        unsent(|| {
            let what = "certificate";
            let read = if is_pem(certificate, &["CERTIFICATE"], what)? {
                X509::from_pem(certificate)
            } else {
                X509::from_der(whole(certificate, what)?)
            };
            let read = read.map_err(|_| unreadable(what))?;
            let der = read.to_der().map_err(|_| unreadable(what))?;
            let key = read.public_key().map_err(|_| unreadable(what))?;
            let raw = key.raw_public_key().ok().map(|raw| raw.len());
            let (algorithm, length) = described(&key, raw)?;
            let size = i32::try_from(der.len()).map_err(|_| unreadable(what))?;
            let object = ManagedObject::Certificate(Certificate::new(CertificateType::X509, der));
            let mut request = with_usage(object, usage)?;
            request.attributes.extend([
                Attribute::CertificateType(CertificateType::X509.into()),
                Attribute::CertificateLength(size),
                Attribute::CryptographicAlgorithm(algorithm.into()),
                Attribute::CryptographicLength(length),
            ]);
            Ok(request)
        })
    }
}

/// What a file has of an object: its DER, and the words of its PEM.
fn encoded(object: &ManagedObject) -> Result<(Secret<Vec<u8>>, &'static str), Error> {
    match object {
        ManagedObject::Certificate(its) if its.certificate_type == CertificateType::X509 => {
            let der = whole(&its.certificate_value, "certificate")?;
            X509::from_der(der).map_err(|_| unreadable("certificate"))?;
            Ok((der.to_vec().into(), "CERTIFICATE"))
        }
        ManagedObject::CertificateRequest(its)
            if its.certificate_request_type == CertificateRequestType::Pkcs10 =>
        {
            let der = whole(&its.certificate_request_value, "certificate request")?;
            X509Req::from_der(der).map_err(|_| unreadable("certificate request"))?;
            Ok((der.to_vec().into(), "CERTIFICATE REQUEST"))
        }
        ManagedObject::PublicKey(block) => {
            let key = PublicKey::of_block(block)?;
            Ok((key.der.into(), "PUBLIC KEY"))
        }
        ManagedObject::PrivateKey(block) => {
            let format = block.key_format_type;
            let key = match (block.key_material(), format.known()) {
                (Some(KeyMaterial::Bytes(bytes)), Some(KeyFormatType::Pkcs8)) => {
                    whole(bytes, "private key")?;
                    if !is_pkcs8(bytes) {
                        return Err(unreadable("private key"));
                    }
                    return Ok((bytes.clone(), "PRIVATE KEY"));
                }
                (
                    Some(KeyMaterial::Bytes(bytes)),
                    Some(KeyFormatType::Pkcs1 | KeyFormatType::ECPrivateKey),
                ) => PKey::private_key_from_der(whole(bytes, "private key")?),
                (
                    Some(KeyMaterial::TransparentEcPrivateKey {
                        recommended_curve,
                        d,
                    }),
                    _,
                ) => {
                    let key = transparent_ec_private(recommended_curve.known(), d);
                    // Of a curve of the server's own, for example.
                    Ok(key.map_err(|_| not_in_a_file(&format.to_string()))?)
                }
                _ => return Err(not_in_a_file(&format.to_string())),
            };
            let der = key.and_then(|key| key.private_key_to_pkcs8());
            let der = der.map_err(|_| unreadable("private key"))?.into();
            Ok((der, "PRIVATE KEY"))
        }
        other => Err(Error::Key(
            format!(
                "a {} has no PEM nor DER here: only an X.509 certificate, a PKCS#10 request, a \
             public key and a private one have",
                other.object_type().name()
            )
            .into(),
        )),
    }
}

fn not_in_a_file(format: &str) -> Error {
    Error::Key(format!(
        "the private key came in the format {format}, or wrapped: ask the server for it with the \
         Key Format Type PKCS_8"
    ).into())
}

/// The object as a file has it.
impl ManagedObject {
    /// The DER of an X.509 certificate, of a PKCS#10 request, of a public key
    /// (SubjectPublicKeyInfo) or of a private one (PKCS#8, not encrypted), which is
    /// read in PKCS#8, PKCS#1, *ECPrivateKey* or *Transparent EC Private Key*.
    ///
    /// Fails with [`Error::Key`] if it is another object, is wrapped, or came in
    /// a format this does not read: then a *Get* with the *Key Format Type* PKCS#8
    /// or X.509 may give it.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), Box<dyn std::error::Error>> {
    /// let certificate = client.get("the-certificate-id").send()?.object;
    /// std::fs::write("server.pem", certificate.to_pem()?.as_bytes())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn to_der(&self) -> Result<Secret<Vec<u8>>, Error> {
        unsent(|| Ok(encoded(self)?.0))
    }

    /// The same as [`to_der`](Self::to_der) in PEM: the text of a `.pem` file. The
    /// one of a private key is a secret, and is erased when it is dropped.
    pub fn to_pem(&self) -> Result<Secret<String>, Error> {
        unsent(|| {
            let (der, label) = encoded(self)?;
            let text = Secret::new(openssl::base64::encode_block(&der));
            // With room, so that it does not leave copies as it grows.
            let mut pem =
                String::with_capacity(text.len() + text.len() / 64 + 2 * label.len() + 40);
            pem.push_str(&format!("-----BEGIN {label}-----\n"));
            let mut rest = text.as_str();
            while !rest.is_empty() {
                let (line, after) = rest.split_at(rest.len().min(64));
                pem.push_str(line);
                pem.push('\n');
                rest = after;
            }
            pem.push_str(&format!("-----END {label}-----\n"));
            Ok(Secret::new(pem))
        })
    }
}

/// A symmetric key that came wrapped: of `length` bits, with the key
/// `wrapping_key` of the server that receives it, and alone (*No Encoding*).
fn wrapped_block(
    algorithm: CryptographicAlgorithm,
    length: i32,
    wrapped: Vec<u8>,
    wrapping_key: Identifier,
    how: WrapMode,
) -> Result<KeyBlock, Error> {
    let size = usize::try_from(length).unwrap_or(0);
    if size % 8 != 0 {
        return Err(Error::Key(
            format!("a key is of whole bytes, and not of {length} bits").into(),
        ));
    }
    symmetric(algorithm, size / 8)?;
    // What wraps a key adds to it: one of its own size may be in clear.
    if wrapped.len() <= size / 8 {
        return Err(Error::Key(
            format!(
                "{} bytes are not a key of {length} bits wrapped with another, which is longer: \
             one in clear is registered from its bytes",
                wrapped.len()
            )
            .into(),
        ));
    }
    let mut block = KeyBlock::raw(Vec::new(), algorithm, length);
    block.key_value = Some(KeyValue::Wrapped(wrapped.into()));
    block.key_wrapping_data = Some(KeyWrappingData {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(KeyInformation {
            unique_identifier: wrapping_key,
            // Said, since not every server takes those of the wrapping key without them,
            // as KMIP 2.1 3.3 has it.
            cryptographic_parameters: how.parameters(),
        }),
        mac_signature_key_information: None,
        mac_signature: None,
        iv_counter_nonce: None,
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    });
    Ok(block)
}

impl RegisterRequest {
    /// A symmetric key of `algorithm` and `length` bits that came wrapped with
    /// another, which the server has as `wrapping_key`: `wrapped` is what
    /// [`Client::get_wrapped_key`](crate::Client::get_wrapped_key) gives, the bytes
    /// of the key wrapped alone, as `how` says.
    ///
    /// Fails if the algorithm is not one of
    /// [`symmetric_key`](Self::symmetric_key), if it has no key of that length, if
    /// `wrapped` is not longer than the key, or if `usage` is empty.
    pub fn wrapped_key(
        algorithm: CryptographicAlgorithm,
        length: i32,
        wrapped: impl Into<Vec<u8>>,
        wrapping_key: impl Into<Identifier>,
        usage: CryptographicUsageMask,
        how: WrapMode,
    ) -> Result<RegisterRequest, Error> {
        unsent(|| {
            let block = wrapped_block(algorithm, length, wrapped.into(), wrapping_key.into(), how)?;
            with_usage(ManagedObject::SymmetricKey(block), usage)
        })
    }
}

impl ImportRequest {
    /// The same key as [`RegisterRequest::wrapped_key`], with the identifier it
    /// has to have. The server is asked to unwrap it before it stores it (*Key
    /// Wrap Type* *Not Wrapped*), so that it can be used there.
    pub fn wrapped_key(
        unique_identifier: impl Into<Identifier>,
        algorithm: CryptographicAlgorithm,
        length: i32,
        wrapped: impl Into<Vec<u8>>,
        wrapping_key: impl Into<Identifier>,
        usage: CryptographicUsageMask,
        how: WrapMode,
    ) -> Result<ImportRequest, Error> {
        let made =
            RegisterRequest::wrapped_key(algorithm, length, wrapped, wrapping_key, usage, how)?;
        Ok(ImportRequest {
            unique_identifier: unique_identifier.into(),
            object_type: made.object_type,
            replace_existing: None,
            key_wrap_type: Some(KeyWrapType::NotWrapped.into()),
            attributes: made.attributes,
            object: made.object,
        })
    }
}

impl CertifyRequest {
    /// A certificate for the certificate request (CSR) that a file has in PEM or
    /// DER, a PKCS#10 one. It is sent in DER. Fails if the bytes have none, or
    /// more than one.
    pub fn csr(csr: &[u8]) -> Result<CertifyRequest, Error> {
        unsent(|| {
            let what = "certificate request";
            let kinds = ["CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"];
            let read = if is_pem(csr, &kinds, what)? {
                X509Req::from_pem(csr)
            } else {
                X509Req::from_der(whole(csr, what)?)
            };
            let der = read.and_then(|csr| csr.to_der());
            Ok(CertifyRequest {
                certificate_request_type: Some(CertificateRequestType::Pkcs10.into()),
                certificate_request_value: Some(der.map_err(|_| unreadable(what))?),
                ..CertifyRequest::default()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The algorithms that only KMIP 3.0 has: the length of a key of ML-DSA is
    /// that of its own bytes.
    #[test]
    fn keys_of_kmip_3_have_their_algorithm_and_length() {
        let x25519 = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x6e\x03\x21\x00";
        let ml_dsa_44 =
            b"\x30\x82\x05\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11\x03\x82\x05\x21\x00";
        for (start, size, algorithm) in [
            (x25519.as_slice(), 32, CryptographicAlgorithm::X25519),
            (ml_dsa_44, 1312, CryptographicAlgorithm::MlDsa44),
        ] {
            let der = [start, &vec![7; size]].concat();
            let made = RegisterRequest::public_key(&der, CryptographicUsageMask::VERIFY);
            // The FIPS provider of OpenSSL has not all: what it has not is refused.
            if PKey::public_key_from_der(&der).is_err() && crate::fips_state().in_use {
                assert!(matches!(made, Err(Error::Key(_))));
                continue;
            }
            let made = made.unwrap();
            let block = made.object.key_block().unwrap();
            assert_eq!(block.cryptographic_algorithm, Some(algorithm.into()));
            assert_eq!(block.cryptographic_length, Some(size as i32 * 8));
            assert_eq!(made.object.to_der().unwrap().to_vec(), der);
        }
    }

    /// A length of DER that is not there, or that does not end, reads nothing.
    #[test]
    fn der_is_read_only_whole() {
        assert!(whole(&[0x30, 1, 5], "key").is_ok());
        assert!(whole(&[0x30, 0x81, 1, 5], "key").is_ok());
        let wrong: [&[u8]; 8] = [
            &[],
            &[0x30],
            &[0x30, 2, 5],
            &[0x30, 1, 5, 0],
            &[0x31, 1, 5],
            &[0x30, 0x80, 5, 0, 0],
            &[0x30, 0x82, 1],
            &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 5],
        ];
        for der in wrong {
            assert!(whole(der, "key").is_err(), "{der:?}");
        }
    }
}
