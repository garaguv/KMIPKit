//! A post-quantum private key by its seed: the few bytes from which ML-KEM (FIPS
//! 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) make the whole key. KMIP 3.0.
//!
//! The seed is the private key: it is a [`Secret`], and no error says it.

use super::{GetRequest, ImportRequest, RegisterRequest};
use crate::Secret;
use crate::protocol::attributes::Attribute;
use crate::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use crate::protocol::{Error, Identifier};
use crate::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration as _, KeyFormatType, Mask as _, Tag,
};
use crate::ttlv::{Ttlv, Value};

fn invalid(tag: Tag, reason: impl Into<String>) -> Error {
    Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    }
}

/// The bytes of the seed of an algorithm; and, if a key of it can be given as its
/// seed, those of the whole private key (FIPS 203, table 3; FIPS 204, table 2; FIPS
/// 205, section 9.1).
fn sizes(algorithm: CryptographicAlgorithm) -> Option<(usize, Option<i32>)> {
    use CryptographicAlgorithm as A;
    Some(match algorithm {
        A::MlDsa44 => (32, Some(2560)),
        A::MlDsa65 => (32, Some(4032)),
        A::MlDsa87 => (32, Some(4896)),
        A::MlKem512 => (64, Some(1632)),
        A::MlKem768 => (64, Some(2400)),
        A::MlKem1024 => (64, Some(3168)),
        other => match other.name().strip_prefix("SLH-DSA-")?.split_once('-')?.1 {
            "128s" | "128f" => (48, None),
            "192s" | "192f" => (72, None),
            "256s" | "256f" => (96, None),
            _ => return None,
        },
    })
}

/// Refuses a seed of another size than that of `algorithm`, whose is `size`.
fn check(algorithm: CryptographicAlgorithm, size: usize, seed: &[u8]) -> Result<(), Error> {
    if seed.len() == size {
        return Ok(());
    }
    let (name, given) = (algorithm.name(), seed.len());
    Err(invalid(
        Tag::Seed,
        format!("the seed of {name} has {size} bytes, and not {given}"),
    ))
}

/// Refuses the *Seed* of a *Create Key Pair*, before it is sent, if it is not as long as
/// that of its algorithm. One of an algorithm whose seed is not known here is sent.
pub(crate) fn check_sent(payload: &[Ttlv]) -> Result<(), Error> {
    let seed = payload.iter().find(|item| item.tag == Tag::Seed);
    let Some(Value::ByteString(seed)) = seed.map(|item| &item.value) else {
        return Ok(());
    };
    let attributes = payload.iter().filter_map(|item| match &item.value {
        Value::Structure(fields) => Some(fields),
        _ => None,
    });
    let algorithm = attributes.flatten().find_map(|item| match &item.value {
        Value::Enumeration(value) if item.tag == Tag::CryptographicAlgorithm => {
            CryptographicAlgorithm::from_value(*value)
        }
        _ => None,
    });
    match algorithm.and_then(|own| Some((own, sizes(own)?.0))) {
        Some((algorithm, size)) => check(algorithm, size, seed),
        None => Ok(()),
    }
}

impl RegisterRequest {
    /// A private key of ML-KEM or ML-DSA by its seed, for `usage`, in the format *Seed
    /// Private Key*. Its *Cryptographic Length* is that of the whole key, as KMIP 3.0
    /// asks. The seed is of 32 bytes for ML-DSA, and of 64 for ML-KEM, *d*
    /// and then *z*.
    ///
    /// KMIP advises to give the whole key too, for the servers that need it. This gives
    /// only the seed: a program that has the key writes both, with
    /// [`KeyMaterial::SeedPrivateKey`].
    ///
    /// Fails for another algorithm, for a seed of another size, and if `usage` is
    /// empty.
    pub fn private_key_seed(
        algorithm: CryptographicAlgorithm,
        seed: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<RegisterRequest, Error> {
        let seed = seed.into();
        let Some((size, Some(length))) = sizes(algorithm) else {
            return Err(invalid(
                Tag::CryptographicAlgorithm,
                format!(
                    "only ML-DSA and ML-KEM have a private key that is given as its seed, and not {}",
                    algorithm.name()
                ),
            ));
        };
        check(algorithm, size, &seed)?;
        if usage.is_empty() {
            return Err(invalid(
                Tag::CryptographicUsageMask,
                "Register requires what the object may be used for",
            ));
        }
        let mut block = KeyBlock::raw(Vec::new(), algorithm, length * 8);
        block.key_format_type = KeyFormatType::SeedPrivateKey.into();
        block.key_value = Some(KeyValue::Plain {
            key_material: KeyMaterial::SeedPrivateKey {
                seed: Some(seed),
                key: None,
            },
            attributes: Vec::new(),
        });
        let object = ManagedObject::PrivateKey(block);
        Ok(RegisterRequest {
            object_type: object.object_type().into(),
            attributes: vec![Attribute::CryptographicUsageMask(usage)],
            object,
            protection_storage_masks: None,
        })
    }
}

impl ImportRequest {
    /// The key of [`RegisterRequest::private_key_seed`], with the identifier that it has
    /// to have. A server that has *Import* may not take a private key so: *Register*
    /// is taken by more.
    pub fn private_key_seed(
        unique_identifier: impl Into<Identifier>,
        algorithm: CryptographicAlgorithm,
        seed: impl Into<Secret<Vec<u8>>>,
        usage: CryptographicUsageMask,
    ) -> Result<ImportRequest, Error> {
        let made = RegisterRequest::private_key_seed(algorithm, seed, usage)?;
        Ok(ImportRequest {
            unique_identifier: unique_identifier.into(),
            object_type: made.object_type,
            replace_existing: None,
            key_wrap_type: None,
            attributes: made.attributes,
            object: made.object,
        })
    }
}

impl GetRequest {
    /// A private key in the format that has its seed, *Seed Private Key*.
    pub fn private_key_seed(unique_identifier: impl Into<Identifier>) -> GetRequest {
        GetRequest {
            unique_identifier: Some(unique_identifier.into()),
            key_format_type: Some(KeyFormatType::SeedPrivateKey.into()),
            ..GetRequest::default()
        }
    }
}

impl ManagedObject {
    /// The seed of a private key that came as [`GetRequest::private_key_seed`] asks, or
    /// `None` if the server gave the key without it, which KMIP lets it do: it was not
    /// made from one, for example. Fails if the object came in another format, or if the
    /// seed is not as long as that of its algorithm.
    pub fn private_key_seed(&self) -> Result<Option<Secret<Vec<u8>>>, Error> {
        match self.key_block().and_then(KeyBlock::key_material) {
            Some(KeyMaterial::SeedPrivateKey { seed, .. }) => {
                let own = self
                    .key_block()
                    .and_then(|block| block.cryptographic_algorithm);
                let own = own.and_then(|own| own.known());
                if let (Some(own), Some(seed)) = (own, seed)
                    && let Some((size, _)) = sizes(own)
                {
                    check(own, size, seed)?;
                }
                Ok(seed.clone())
            }
            _ => Err(invalid(
                Tag::KeyFormatType,
                "the server did not give the key in the format that has its seed, Seed Private Key",
            )),
        }
    }
}
