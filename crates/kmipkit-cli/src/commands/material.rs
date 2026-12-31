//! An object of the server as a file has it: the PEM or the DER of a key, the
//! bytes of any other; and a key wrapped by another on its way.

use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{
    KeyBlock, KeyInformation, KeyMaterial, KeyValue, KeyWrappingData, ManagedObject,
};
use kmipkit::protocol::operations::KeyWrappingSpecification;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, EncodingOption, Enumeration, HashingAlgorithm,
    KeyFormatType, WrappingMethod,
};
use kmipkit::{Client, Secret};
use openssl::error::ErrorStack;
use openssl::pkey::{HasPublic, Id, PKey, PKeyRef};

use super::{describe, named, positive};
use crate::args::{Args, Flag, flag};
use crate::{Failure, items, server};

/// `--key-format`.
pub const KEY_FORMAT: Flag = flag(
    "key-format",
    "NAME",
    "How the file has the key: pem, der (PKCS#8 for a private key, X.509 for a public one), or a Key Format Type of KMIP: raw, pkcs1, pkcs8, ecprivatekey, x509... Default: raw to import, and to export, as the server has it.",
);
/// `--wrapped-with`.
pub const WRAPPED_WITH: Flag = flag(
    "wrapped-with",
    "ID",
    "The key of the server that wraps the other on its way, which is then never in clear here.",
);
/// `--wrap-mode`.
pub const WRAP_MODE: Flag = flag(
    "wrap-mode",
    "NAME",
    "How an AES key of --wrapped-with wraps: aes-key-wrap-padding (RFC 5649, default) or nist-key-wrap (RFC 3394). An RSA one uses OAEP with SHA-256.",
);
/// `--passphrase-file`.
pub const PASSPHRASE_FILE: Flag = flag(
    "passphrase-file",
    "FILE",
    "The passphrase of an encrypted private key, in a file that only its owner can read.",
);

/// What `--key-format` asks for.
#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    /// Nothing: the default.
    Unsaid,
    /// PEM.
    Pem,
    /// The DER that PEM has inside.
    Der,
    /// A *Key Format Type* of KMIP.
    Kmip(KeyFormatType),
}

/// The value of `--key-format`.
pub fn format(args: &Args) -> Result<Format, Failure> {
    let Some(text) = args.value("key-format") else {
        return Ok(Format::Unsaid);
    };
    Ok(match text.to_ascii_lowercase().as_str() {
        "pem" => Format::Pem,
        "der" => Format::Der,
        _ => match named::<KeyFormatType>("key-format", text)? {
            KeyFormatType::Raw => Format::Kmip(KeyFormatType::Raw),
            format if is_bytes(format) => Format::Kmip(format),
            _ => {
                return Err(Failure::Usage(format!(
                    "--key-format {text}: its key is not bytes but several numbers; kmipkit send, or kmipkit object backup, has it whole"
                )));
            }
        },
    })
}

/// Whether the key of a format is bytes, and not a structure.
fn is_bytes(format: KeyFormatType) -> bool {
    !format.name().starts_with("Transparent") && format != KeyFormatType::SeedPrivateKey
}

/// The length that every key of an algorithm has, if it has a number.
pub fn fixed_length(algorithm: CryptographicAlgorithm) -> Option<i32> {
    use CryptographicAlgorithm as A;
    match algorithm {
        A::Ed25519 | A::X25519 => Some(256),
        A::Ed448 | A::X448 => Some(448),
        _ => None,
    }
}

// --- A key of a file -------------------------------------------------------

/// The key of the file `path`, as `--key-format` says it is.
pub fn read_key(args: &Args, path: &str) -> Result<ManagedObject, Failure> {
    let said = args.value("algorithm");
    let said = said
        .map(|text| named::<CryptographicAlgorithm>("algorithm", text))
        .transpose()?;
    let length = positive(args, "length")?;
    let format = format(args)?;
    let wrapped = args.value("wrapped-with").is_some();
    let symmetric = matches!(format, Format::Unsaid | Format::Kmip(KeyFormatType::Raw));
    if symmetric && said.is_some_and(super::objects::is_pair) {
        return Err(Failure::Usage(
            "the raw bytes that key import takes are of a symmetric key: that of a pair is in PEM or DER (--key-format pem)".into(),
        ));
    }
    if args.value("passphrase-file").is_some() && !matches!(format, Format::Pem | Format::Der) {
        return Err(Failure::Usage(
            "--passphrase-file is of a private key with --key-format pem or der".into(),
        ));
    }
    if wrapped && matches!(format, Format::Pem | Format::Der) {
        return Err(Failure::Usage(
            "a wrapped key is bytes that nobody reads here: --key-format says the Key Format Type it has inside, raw or pkcs8".into(),
        ));
    }
    let bytes = items::bytes(path)?;
    if bytes.is_empty() {
        return Err(Failure::Other(format!("{path}: it is empty"), None));
    }
    if wrapped {
        return wrapped_key(path, bytes, format, said, length);
    }
    let too_long = || Failure::Usage(format!("{path}: too long"));
    match format {
        Format::Unsaid | Format::Kmip(KeyFormatType::Raw) => {
            let bits = i32::try_from(bytes.len() * 8).map_err(|_| too_long())?;
            let algorithm = said.unwrap_or(CryptographicAlgorithm::Aes);
            // The bytes of these have parity, which their length does not count.
            let parity = [
                CryptographicAlgorithm::Des,
                CryptographicAlgorithm::TripleDes,
            ];
            let other = length.filter(|length| (*length as usize).div_ceil(8) != bytes.len());
            if let Some(length) = other.filter(|_| !parity.contains(&algorithm)) {
                return Err(Failure::Usage(format!(
                    "--length {length}: the key of {path} has {bits} bits"
                )));
            }
            let block = KeyBlock::raw(bytes, algorithm, length.unwrap_or(bits));
            Ok(ManagedObject::SymmetricKey(block))
        }
        Format::Pem | Format::Der => {
            let read = Read::of(args, path, &bytes, format)?;
            let to = if read.private {
                KeyFormatType::Pkcs8
            } else {
                KeyFormatType::X509
            };
            let algorithm = said.or(read.algorithm).ok_or_else(|| {
                Failure::Usage(format!(
                    "{path}: which algorithm it is of is not known here: --algorithm says it"
                ))
            })?;
            let mut block = KeyBlock::new(to, read.der).cryptographic_algorithm(algorithm);
            block.cryptographic_length = length.or(fixed_length(algorithm)).or(read.length);
            Ok(object(read.private, block))
        }
        Format::Kmip(format) => {
            // Sent as it is; what OpenSSL reads in it is not asked for.
            let read = Read::of(args, path, &bytes, Format::Der).ok();
            let private = read
                .as_ref()
                .map_or(format != KeyFormatType::X509, |read| read.private);
            let mut block = KeyBlock::new(format, bytes);
            if let Some(algorithm) = said.or(read.as_ref().and_then(|read| read.algorithm)) {
                block = block.cryptographic_algorithm(algorithm);
                let read = read.and_then(|read| read.length);
                block.cryptographic_length = length.or(fixed_length(algorithm)).or(read);
            }
            if format == KeyFormatType::Opaque {
                return Ok(ManagedObject::SymmetricKey(block));
            }
            Ok(object(private, block))
        }
    }
}

fn object(private: bool, block: KeyBlock) -> ManagedObject {
    if private {
        ManagedObject::PrivateKey(block)
    } else {
        ManagedObject::PublicKey(block)
    }
}

/// A key that came wrapped, which is registered so. What is inside, only its
/// owner knows; with which key, `key import` adds.
fn wrapped_key(
    path: &str,
    bytes: Secret<Vec<u8>>,
    format: Format,
    said: Option<CryptographicAlgorithm>,
    length: Option<i32>,
) -> Result<ManagedObject, Failure> {
    let format = match format {
        Format::Kmip(format) => format,
        _ => KeyFormatType::Raw,
    };
    let algorithm = match said {
        Some(algorithm) => algorithm,
        None if format == KeyFormatType::Raw => CryptographicAlgorithm::Aes,
        None => {
            return Err(Failure::Usage(
                "--wrapped-with: --algorithm has to say of which the key is".into(),
            ));
        }
    };
    // Eight bytes more than the key, which is of a length of AES.
    let of_aes = match bytes.len() {
        size @ (24 | 32 | 40) if algorithm == CryptographicAlgorithm::Aes => Some(size as i32 - 8),
        _ => None,
    };
    let length = length
        .or(fixed_length(algorithm))
        .or(of_aes.map(|size| size * 8))
        .ok_or_else(|| {
            Failure::Usage(format!(
                "{path}: --length has to say the bits of the key, which is wrapped"
            ))
        })?;
    let mut block = KeyBlock::new(format, Vec::new())
        .cryptographic_algorithm(algorithm)
        .cryptographic_length(length);
    block.key_value = Some(KeyValue::Wrapped(bytes));
    Ok(match format {
        KeyFormatType::Raw | KeyFormatType::Opaque => ManagedObject::SymmetricKey(block),
        KeyFormatType::X509 => ManagedObject::PublicKey(block),
        _ => ManagedObject::PrivateKey(block),
    })
}

/// The algorithm of a key, if the openssl crate has a name for it.
pub fn algorithm_of<T: HasPublic>(key: &PKeyRef<T>) -> Option<CryptographicAlgorithm> {
    use CryptographicAlgorithm as A;
    match key.id() {
        Id::RSA | Id::RSA_PSS => Some(A::Rsa),
        Id::EC => Some(A::Ec),
        Id::DSA => Some(A::Dsa),
        Id::DH => Some(A::Dh),
        Id::ED25519 => Some(A::Ed25519),
        Id::ED448 => Some(A::Ed448),
        Id::X25519 => Some(A::X25519),
        Id::X448 => Some(A::X448),
        _ => None,
    }
}

/// A key that OpenSSL read.
struct Read {
    private: bool,
    /// In PKCS#8, or in X.509 (SubjectPublicKeyInfo).
    der: Secret<Vec<u8>>,
    algorithm: Option<CryptographicAlgorithm>,
    length: Option<i32>,
}

impl Read {
    fn of(args: &Args, path: &str, bytes: &[u8], format: Format) -> Result<Read, Failure> {
        let get = |name: &str| args.value(name).map(str::to_string);
        let passphrase = server::secret("--", "passphrase", get)?;
        // Without one OpenSSL would ask for it on the terminal.
        let fill = |room: &mut [u8]| {
            let text = passphrase.as_ref().map_or(&[][..], |text| text.as_bytes());
            let fits = room.get_mut(..text.len()).filter(|_| !text.is_empty());
            fits.ok_or_else(ErrorStack::get)?.copy_from_slice(text);
            Ok(text.len())
        };
        let (private, public) = match format {
            Format::Pem => (
                PKey::private_key_from_pem_callback(bytes, fill),
                PKey::public_key_from_pem(bytes),
            ),
            _ if passphrase.is_some() => (
                PKey::private_key_from_pkcs8_callback(bytes, fill),
                PKey::public_key_from_der(bytes),
            ),
            _ => (
                PKey::private_key_from_der(bytes),
                PKey::public_key_from_der(bytes),
            ),
        };
        let other = |error: ErrorStack| Failure::Other(format!("{path}: {error}"), None);
        if let Ok(key) = private {
            let raw = key.raw_private_key().ok().map(Secret::new);
            let der = key.private_key_to_pkcs8().map_err(other)?;
            return Ok(Read::new(&key, der, raw.map(|raw| raw.len()), true));
        }
        if let Ok(key) = public {
            let raw = key.raw_public_key().ok().map(|raw| raw.len());
            let der = key.public_key_to_der().map_err(other)?;
            return Ok(Read::new(&key, der, raw, false));
        }
        let hint = "openssl pkey -in FILE -text says what a file has; an encrypted key needs --passphrase-file, and a certificate, kmipkit certificate import";
        Err(Failure::Other(
            format!("{path}: no private nor public key can be read in it"),
            Some(hint.into()),
        ))
    }

    fn new<T: HasPublic>(
        key: &PKeyRef<T>,
        der: Vec<u8>,
        raw: Option<usize>,
        private: bool,
    ) -> Read {
        use CryptographicAlgorithm as A;
        let algorithm = algorithm_of(key);
        let length = match algorithm {
            Some(A::Rsa | A::Ec | A::Dsa | A::Dh) => i32::try_from(key.bits()).ok(),
            // The size of this key, as KMIP 3.0 6.1.11 has it for ML-DSA and its like.
            _ => raw.and_then(|bytes| i32::try_from(bytes * 8).ok()),
        };
        Read {
            private,
            der: der.into(),
            algorithm,
            length,
        }
    }
}

// --- A key wrapped by another ----------------------------------------------

/// The key of `--wrapped-with`, if it is given, and how it wraps.
pub fn wrapping(client: &mut Client, args: &Args) -> Result<Option<KeyInformation>, Failure> {
    let mode = args.value("wrap-mode");
    let mode = mode
        .map(|text| named::<BlockCipherMode>("wrap-mode", text))
        .transpose()?;
    let Some(id) = args.value("wrapped-with") else {
        return match mode {
            Some(_) => Err(Failure::Usage("--wrap-mode is of --wrapped-with".into())),
            None => Ok(None),
        };
    };
    let id = Identifier::from(id);
    let its = describe(client, &id)?["algorithm"].take();
    let parameters = if its == CryptographicAlgorithm::Rsa.name() {
        if mode.is_some() {
            return Err(Failure::Usage(format!(
                "--wrap-mode is of an AES key, and {id} is an RSA one"
            )));
        }
        CryptographicParameters::rsa_oaep(HashingAlgorithm::Sha256, HashingAlgorithm::Sha256, [])
            .expect("SHA-256 is of OAEP")
    } else {
        // Said by name: what a server does if it is not told may be another.
        CryptographicParameters {
            cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
            block_cipher_mode: Some(mode.unwrap_or(BlockCipherMode::AESKeyWrapPadding).into()),
            ..Default::default()
        }
    };
    Ok(Some(KeyInformation {
        unique_identifier: id,
        cryptographic_parameters: Some(parameters),
    }))
}

/// What asks for a key wrapped `with` another: the key alone, and not a
/// structure of KMIP with it inside.
pub fn specification(with: KeyInformation) -> KeyWrappingSpecification {
    KeyWrappingSpecification {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(with),
        mac_signature_key_information: None,
        attribute_names: Vec::new(),
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    }
}

/// The same, said of a key that is wrapped already.
pub fn wrapping_data(with: KeyInformation) -> KeyWrappingData {
    KeyWrappingData {
        wrapping_method: WrappingMethod::Encrypt.into(),
        encryption_key_information: Some(with),
        mac_signature_key_information: None,
        mac_signature: None,
        iv_counter_nonce: None,
        encoding_option: Some(EncodingOption::NoEncoding.into()),
    }
}

/// Whether the server says that it wrapped in another way than it was asked.
fn otherwise(asked: &CryptographicParameters, used: &CryptographicParameters) -> bool {
    fn other<T: PartialEq>(asked: Option<T>, used: Option<T>) -> bool {
        asked.zip(used).is_some_and(|(asked, used)| asked != used)
    }
    // Without the hash of the mask of OAEP, it is SHA-1 (KMIP 2.1 4.16).
    let mask = (used.mask_generator_hashing_algorithm).or(Some(HashingAlgorithm::Sha1.into()));
    other(asked.cryptographic_algorithm, used.cryptographic_algorithm)
        || other(asked.block_cipher_mode, used.block_cipher_mode)
        || other(asked.padding_method, used.padding_method)
        || other(asked.hashing_algorithm, used.hashing_algorithm)
        || other(asked.mask_generator, used.mask_generator)
        || other(asked.mask_generator_hashing_algorithm, mask)
}

/// The bytes of an object that was asked for wrapped as `with` says: an
/// error if the server did something else, for nobody would find out until the
/// key is needed.
pub fn wrapped_bytes<'a>(
    object: &'a ManagedObject,
    with: &KeyInformation,
) -> Result<&'a [u8], Failure> {
    let wrong = |why: &str| {
        Err(Failure::Other(
            format!("{why}. Nothing is written"),
            Some("the server does not wrap as it was asked; another --wrapped-with or --wrap-mode may do".into()),
        ))
    };
    let Some(KeyBlock {
        key_value: Some(KeyValue::Wrapped(bytes)),
        key_wrapping_data: Some(how),
        ..
    }) = object.key_block()
    else {
        return wrong("the server gave the object without wrapping it");
    };
    if how.wrapping_method != WrappingMethod::Encrypt
        || how
            .encoding_option
            .is_none_or(|option| option != EncodingOption::NoEncoding)
    {
        return wrong("the server does not say that it wrapped the key alone (No Encoding)");
    }
    let used = how.encryption_key_information.as_ref();
    let id = with.unique_identifier.to_string();
    let Some(used) = used.filter(|used| used.unique_identifier.to_string() == id) else {
        return wrong("the server does not say that it wrapped it with that key");
    };
    let both = (with.cryptographic_parameters.as_ref()).zip(used.cryptographic_parameters.as_ref());
    if let Some((asked, used)) = both
        && otherwise(asked, used)
    {
        return wrong(match used.mask_generator_hashing_algorithm {
            None if asked.mask_generator_hashing_algorithm.is_some() => {
                "the server says that it wrapped it in another way: it names no hash for the mask of OAEP, which in KMIP is SHA-1"
            }
            _ => "the server says that it wrapped it in another way",
        });
    }
    Ok(bytes)
}

/// Refuses a key that is not in the format that was asked for: whoever reads the
/// file would take it for another thing.
pub fn in_format(object: &ManagedObject, wanted: Option<KeyFormatType>) -> Result<(), Failure> {
    let its = object.key_block().map(|block| block.key_format_type);
    match its.zip(wanted) {
        Some((its, wanted)) if its != wanted => Err(Failure::Other(
            format!(
                "the server gave the key as {its}, and not as {}. Nothing is written",
                wanted.name()
            ),
            Some("without --key-format it is written as the server has it".into()),
        )),
        _ => Ok(()),
    }
}

// --- What a file is written with -------------------------------------------

/// The bytes of any object that is not wrapped, and the name of their format,
/// if they have one.
pub fn clear_bytes(object: &ManagedObject) -> Option<(&[u8], Option<String>)> {
    Some(match object {
        ManagedObject::Certificate(its) => (
            &its.certificate_value[..],
            Some(its.certificate_type.to_string()),
        ),
        ManagedObject::CertificateRequest(its) => (
            &its.certificate_request_value[..],
            Some(its.certificate_request_type.to_string()),
        ),
        ManagedObject::OpaqueObject(its) => (&its.opaque_data_value[..], None),
        object => {
            let block = object.key_block()?;
            match block.key_material()? {
                KeyMaterial::Bytes(bytes) => (&bytes[..], Some(block.key_format_type.to_string())),
                _ => return None,
            }
        }
    })
}

/// The PEM of an object whose bytes are `der`, if it has one.
pub fn pem(object: &ManagedObject, der: &[u8]) -> Option<Secret<String>> {
    let format = object.key_block().and_then(|b| b.key_format_type.known());
    let label = match (object, format) {
        (ManagedObject::Certificate(_), _) => "CERTIFICATE",
        (ManagedObject::CertificateRequest(_), _) => "CERTIFICATE REQUEST",
        (ManagedObject::PrivateKey(_), Some(KeyFormatType::Pkcs8)) => "PRIVATE KEY",
        (ManagedObject::PrivateKey(_), Some(KeyFormatType::Pkcs1)) => "RSA PRIVATE KEY",
        (ManagedObject::PrivateKey(_), Some(KeyFormatType::ECPrivateKey)) => "EC PRIVATE KEY",
        (ManagedObject::PublicKey(_), Some(KeyFormatType::X509)) => "PUBLIC KEY",
        (ManagedObject::PublicKey(_), Some(KeyFormatType::Pkcs1)) => "RSA PUBLIC KEY",
        _ => return None,
    };
    let encoded = Secret::new(openssl::base64::encode_block(der));
    // With room, so that it does not leave copies as it grows.
    let mut text = String::with_capacity(encoded.len() + encoded.len() / 64 + 2 * label.len() + 40);
    text.push_str(&format!("-----BEGIN {label}-----\n"));
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        text.push_str(line);
        text.push('\n');
        rest = after;
    }
    text.push_str(&format!("-----END {label}-----\n"));
    Some(Secret::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked() -> KeyInformation {
        KeyInformation {
            unique_identifier: "kek".into(),
            cryptographic_parameters: Some(
                CryptographicParameters::new().block_cipher_mode(BlockCipherMode::NISTKeyWrap),
            ),
        }
    }

    fn given(used: Option<KeyInformation>) -> ManagedObject {
        let mut block = KeyBlock::new(KeyFormatType::Raw, Vec::new());
        block.key_value = Some(KeyValue::Wrapped(vec![1; 24].into()));
        block.key_wrapping_data = used.map(wrapping_data);
        ManagedObject::SymmetricKey(block)
    }

    #[test]
    fn a_key_wrapped_in_another_way_is_refused() {
        assert!(wrapped_bytes(&given(Some(asked())), &asked()).is_ok());
        // Nor does KMIP have the server say how.
        let mut silent = asked();
        silent.cryptographic_parameters = None;
        assert!(wrapped_bytes(&given(Some(silent)), &asked()).is_ok());
        let mut other = asked();
        other.cryptographic_parameters = Some(
            CryptographicParameters::new().block_cipher_mode(BlockCipherMode::AESKeyWrapPadding),
        );
        assert!(wrapped_bytes(&given(Some(other)), &asked()).is_err());
        assert!(wrapped_bytes(&given(None), &asked()).is_err());
    }

    /// Whoever opens it with SHA-256 in the mask, as it was asked for, could not.
    #[test]
    fn a_key_wrapped_with_the_hash_of_the_mask_left_out_is_refused() {
        let sha256 = HashingAlgorithm::Sha256;
        let oaep = CryptographicParameters::rsa_oaep(sha256, sha256, []).unwrap();
        let mut asked = asked();
        asked.cryptographic_parameters = Some(oaep.clone());
        assert!(wrapped_bytes(&given(Some(asked.clone())), &asked).is_ok());
        let mut used = asked.clone();
        used.cryptographic_parameters = Some(CryptographicParameters {
            mask_generator_hashing_algorithm: None,
            ..oaep
        });
        let Err(Failure::Other(why, _)) = wrapped_bytes(&given(Some(used)), &asked) else {
            panic!("it is taken")
        };
        assert!(
            why.contains("SHA-1") && why.contains("Nothing is written"),
            "{why}"
        );
    }

    #[test]
    fn a_key_in_another_format_is_refused() {
        let key = |format| ManagedObject::PrivateKey(KeyBlock::new(format, vec![1]));
        assert!(in_format(&key(KeyFormatType::Pkcs8), Some(KeyFormatType::Pkcs8)).is_ok());
        assert!(in_format(&key(KeyFormatType::Pkcs1), None).is_ok());
        assert!(in_format(&key(KeyFormatType::Pkcs1), Some(KeyFormatType::Pkcs8)).is_err());
    }
}
