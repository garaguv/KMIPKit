//! What [`FakeServer::post_quantum`] turns on: Create Key Pair of ML-DSA, SLH-DSA,
//! ML-KEM and its hybrids X25519MLKEM768 and SECP256R1MLKEM768, by a seed too, Sign,
//! with HashML-DSA and contexts, Signature Verify, Encapsulate, Decapsulate, Derive Key (the
//! method *HMAC*, with SHA-256), and Encrypt and Decrypt with AES-GCM.
//!
//! Every result is a real one, unlike the rest of the fake server's: ML-DSA
//! and ML-KEM are those of the program `openssl` (3.5 or later: the crate
//! `openssl` has no safe call for ML-KEM, and the workspace has no unsafe
//! code), the hybrids and HashML-DSA are made here of what it has, HMAC and AES-GCM those of the crate. [`available`] says whether
//! this machine has that program; without it there is no such server, and
//! the tests that need one say so and are skipped.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::{KeyMaterial, KeyValue, SecretData};
use kmipkit::protocol::operations::{
    DecapsulateRequest, DecapsulateResponse, DeriveKeyRequest, DeriveKeyResponse,
    EncapsulateRequest, EncapsulateResponse,
};
use kmipkit::spec::{
    CryptographicUsageMask, DerivationMethod, Enumeration, KeyFormatType, Mask, SecretDataType,
};
use openssl::bn::BigNumContext;
use openssl::derive::Deriver;
use openssl::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::symm::Cipher;

use super::*;

/// Whether the program `openssl` has ML-DSA and ML-KEM.
pub fn available() -> bool {
    ["ML-DSA-65", "ML-KEM-768"].iter().all(|algorithm| {
        Command::new("openssl")
            .args(["genpkey", "-algorithm", algorithm])
            .output()
            .is_ok_and(|made| made.status.success())
    })
}

/// A directory for the files of one run of `openssl`, removed when dropped.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Folder {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("kmipkit-post-quantum-{}-{number}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        fs::create_dir_all(&folder).unwrap();
        Folder(folder)
    }

    fn write(&self, name: &str, contents: &[u8]) {
        fs::write(self.0.join(name), contents).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    /// Whether `openssl` with `arguments`, split at the spaces, succeeds.
    fn openssl(&self, arguments: &str) -> bool {
        let run = Command::new("openssl")
            .args(arguments.split(' '))
            .current_dir(&self.0)
            .output();
        run.unwrap().status.success()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn refused(message: &str) -> Failure {
    (ResultReason::CryptographicFailure, message.to_string())
}

fn bytes(data: Option<Data>) -> Result<Vec<u8>, Failure> {
    match data {
        Some(Data::Bytes(data)) => Ok(data.to_vec()),
        _ => Err((ResultReason::InvalidField, "the Data is missing".into())),
    }
}

/// The name in `openssl` of an algorithm that has one key, and not two: those of
/// ML-DSA, SLH-DSA and ML-KEM are the names of KMIP.
fn name_of(algorithm: CryptographicAlgorithm) -> Option<&'static str> {
    let name = algorithm.name();
    let has = ["ML-DSA-", "SLH-DSA-", "ML-KEM-"];
    has.iter()
        .any(|family| name.starts_with(family))
        .then_some(name)
}

/// The end of the object identifier of an algorithm with a seed (RFC 9881 and RFC
/// 9935), and how long its seed is.
fn with_seed(algorithm: CryptographicAlgorithm) -> Option<([u8; 2], u8)> {
    use CryptographicAlgorithm as A;
    Some(match algorithm {
        A::MlDsa44 => ([3, 17], 32),
        A::MlDsa65 => ([3, 18], 32),
        A::MlDsa87 => ([3, 19], 32),
        A::MlKem512 => ([4, 1], 64),
        A::MlKem768 => ([4, 2], 64),
        A::MlKem1024 => ([4, 3], 64),
        _ => return None,
    })
}

/// PKCS#8 with the seed alone.
fn of_seed(([family, set], length): ([u8; 2], u8), seed: &[u8]) -> Vec<u8> {
    let start = [
        0x30,
        length + 20,
        2,
        1,
        0,
        0x30,
        11,
        6,
        9,
        0x60,
        0x86,
        0x48,
        1,
        0x65,
        3,
        4,
        family,
        set,
        4,
        length + 2,
        0x80,
        length,
    ];
    [&start, seed].concat()
}

/// What is in a value of DER, and what comes after it.
fn inside(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[_, first], rest) = der.split_first_chunk::<2>()?;
    let (size, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        _ => {
            let (size, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
            (
                size.iter()
                    .fold(0, |all, byte| all << 8 | usize::from(*byte)),
                rest,
            )
        }
    };
    rest.split_at_checked(size)
}

/// The seed, if it has one, and the key of a PKCS#8 as `openssl` writes it.
fn parts(der: &[u8]) -> Option<(Option<Vec<u8>>, Vec<u8>)> {
    let (all, _) = inside(der)?;
    let (_, rest) = inside(all)?; // the version
    let (_, rest) = inside(rest)?; // the algorithm
    let (key, _) = inside(rest)?;
    if key.first() != Some(&0x30) || inside(key).is_none_or(|(_, after)| !after.is_empty()) {
        return Some((None, key.to_vec()));
    }
    let (seed, rest) = inside(inside(key)?.0)?;
    Some((Some(seed.to_vec()), inside(rest)?.0.to_vec()))
}

/// A post-quantum private key in the format asked for: PKCS#8 or, since KMIP
/// 3.0, *Seed Private Key*. Any other object or format, as it is.
pub(super) fn in_format(
    object: ManagedObject,
    attributes: &[Attribute],
    format: Option<Enumerated<KeyFormatType>>,
) -> Result<ManagedObject, Failure> {
    // The bytes of a public key, which are at the end of its SubjectPublicKeyInfo.
    let raw = format.is_some_and(|format| format == KeyFormatType::Raw);
    if let ManagedObject::PublicKey(block) = &object
        && raw
        && block.key_format_type == KeyFormatType::X509
        && let Some(algorithm) = algorithm_of(attributes).filter(|own| name_of(*own).is_some())
        && let Some(KeyMaterial::Bytes(der)) = block.key_material()
    {
        let bits = inside(der).and_then(|(all, _)| inside(inside(all)?.1));
        let key = bits.expect("an SPKI").0[1..].to_vec();
        let length = i32::try_from(key.len() * 8).expect("a small one");
        return Ok(ManagedObject::PublicKey(KeyBlock::raw(
            key, algorithm, length,
        )));
    }
    let ManagedObject::PrivateKey(block) = &object else {
        return Ok(object);
    };
    let of_block = || block.cryptographic_algorithm?.known();
    let Some(algorithm) = algorithm_of(attributes).or_else(of_block) else {
        return Ok(object);
    };
    if name_of(algorithm).is_none() {
        return Ok(object);
    }
    let unreadable = || refused("the private key has no seed where it is expected");
    let block = match (
        format.and_then(|format| format.known()),
        block.key_material(),
    ) {
        (Some(KeyFormatType::Pkcs8), Some(KeyMaterial::SeedPrivateKey { seed, .. })) => {
            let of = with_seed(algorithm).ok_or_else(unreadable)?;
            let seed = seed.as_ref().filter(|seed| seed.len() == usize::from(of.1));
            let seed = seed.ok_or_else(unreadable)?;
            KeyBlock::new(KeyFormatType::Pkcs8, of_seed(of, seed))
        }
        (Some(KeyFormatType::SeedPrivateKey), Some(KeyMaterial::Bytes(der))) => {
            let (seed, key) = parts(der).ok_or_else(unreadable)?;
            let mut block = KeyBlock::new(KeyFormatType::SeedPrivateKey, Vec::new());
            block.key_value = Some(KeyValue::Plain {
                key_material: KeyMaterial::SeedPrivateKey {
                    seed: seed.map(Into::into),
                    key: Some(key.into()),
                },
                attributes: Vec::new(),
            });
            block
        }
        _ => return Ok(object),
    };
    Ok(ManagedObject::PrivateKey(
        block.cryptographic_algorithm(algorithm),
    ))
}

/// The hybrids of TLS (draft-ietf-tls-ecdhe-mlkem): ML-KEM-768 and an exchange of a
/// curve, whose keys, messages and secrets are one after the other. `openssl` has them
/// for TLS alone, and writes no key of them, so they are made here of their two parts.
struct Hybrid {
    /// P-256, whose part goes first; or X25519, whose part goes last.
    p256: bool,
}

/// The size of a public key of ML-KEM-768, and of what it encapsulates.
const ML_KEM_KEY: usize = 1184;
const ML_KEM_DATA: usize = 1088;

fn wrong(error: ErrorStack) -> Failure {
    refused(&error.to_string())
}

impl Hybrid {
    fn of(algorithm: Option<CryptographicAlgorithm>) -> Option<Hybrid> {
        match algorithm? {
            CryptographicAlgorithm::X25519mlkem768 => Some(Hybrid { p256: false }),
            CryptographicAlgorithm::Secp256r1mlkem768 => Some(Hybrid { p256: true }),
            _ => None,
        }
    }

    /// The part of ML-KEM and that of the curve, in the order of this hybrid.
    fn joined(&self, kem: &[u8], curve: &[u8]) -> Vec<u8> {
        match self.p256 {
            true => [curve, kem].concat(),
            false => [kem, curve].concat(),
        }
    }

    /// The two parts of what `joined` made, that of ML-KEM of `size` bytes.
    fn split<'a>(&self, all: &'a [u8], size: usize) -> Result<(&'a [u8], &'a [u8]), Failure> {
        let at = if self.p256 {
            all.len().checked_sub(size)
        } else {
            Some(size)
        };
        let (first, last) = (at.and_then(|at| all.split_at_checked(at)))
            .ok_or_else(|| refused("not of this hybrid"))?;
        Ok(if self.p256 {
            (last, first)
        } else {
            (first, last)
        })
    }

    fn curve_key(&self) -> Result<PKey<Private>, ErrorStack> {
        match self.p256 {
            true => {
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                PKey::from_ec_key(EcKey::generate(&group)?)
            }
            false => PKey::generate_x25519(),
        }
    }

    /// The public key of the curve, as the message of TLS has it.
    fn curve_public(&self, key: &PKey<Private>) -> Result<Vec<u8>, ErrorStack> {
        if !self.p256 {
            return key.raw_public_key();
        }
        let (key, mut context) = (key.ec_key()?, BigNumContext::new()?);
        let form = PointConversionForm::UNCOMPRESSED;
        key.public_key().to_bytes(key.group(), form, &mut context)
    }

    fn agreed(&self, own: &PKey<Private>, public: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let public = match self.p256 {
            true => {
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                let point = EcPoint::from_bytes(&group, public, &mut *BigNumContext::new()?)?;
                PKey::from_ec_key(EcKey::from_public_key(&group, &point)?)?
            }
            false => PKey::public_key_from_raw_bytes(public, Id::X25519)?,
        };
        let mut deriver = Deriver::new(own)?;
        deriver.set_peer(&public)?;
        deriver.derive_to_vec()
    }

    /// A pair: the private key as this server keeps it, the PKCS#8 of both parts, that of
    /// ML-KEM first and after its size; and the public one.
    fn pair(&self, folder: &Folder) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        if !folder.openssl("genpkey -algorithm ML-KEM-768 -outform DER -out private")
            || !folder.openssl("pkey -inform DER -in private -pubout -outform DER -out public")
        {
            return Err(refused("openssl made no key pair"));
        }
        let (kem, spki) = (folder.read("private"), folder.read("public"));
        let curve = self.curve_key().map_err(wrong)?;
        let public = self.curve_public(&curve).map_err(wrong)?;
        let curve = curve.private_key_to_pkcs8().map_err(wrong)?;
        let size = u32::try_from(kem.len()).expect("a small one").to_be_bytes();
        let kem_public = &spki[spki.len() - ML_KEM_KEY..];
        Ok((
            [&size, &kem[..], &curve].concat(),
            self.joined(kem_public, &public),
        ))
    }

    /// The data and the secret.
    fn encapsulate(&self, folder: &Folder, public: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
        let (kem, curve) = self.split(public, ML_KEM_KEY)?;
        folder.write("key", &[ML_KEM_768_PUBLIC, kem].concat());
        if !folder.openssl(ENCAPSULATES) {
            return Err(refused("openssl does not encapsulate with this key"));
        }
        let own = self.curve_key().map_err(wrong)?;
        let sent = self.curve_public(&own).map_err(wrong)?;
        let agreed = self.agreed(&own, curve).map_err(wrong)?;
        Ok((
            self.joined(&folder.read("data"), &sent),
            self.joined(&folder.read("secret"), &agreed),
        ))
    }

    fn decapsulate(&self, folder: &Folder, key: &[u8], data: &[u8]) -> Result<Vec<u8>, Failure> {
        let (size, rest) = key.split_first_chunk::<4>().expect("made by `pair`");
        let (kem, curve) = rest.split_at(u32::from_be_bytes(*size) as usize);
        let (kem_data, sent) = self.split(data, ML_KEM_DATA)?;
        folder.write("key", kem);
        folder.write("data", kem_data);
        if !folder.openssl(DECAPSULATES) {
            return Err(refused("openssl does not decapsulate this"));
        }
        let curve = PKey::private_key_from_der(curve).map_err(wrong)?;
        let agreed = self.agreed(&curve, sent).map_err(wrong)?;
        Ok(self.joined(&folder.read("secret"), &agreed))
    }
}

const ENCAPSULATES: &str = "pkeyutl -encap -pubin -keyform DER -inkey key -out data -secret secret";
const DECAPSULATES: &str = "pkeyutl -decap -keyform DER -inkey key -in data -secret secret";
/// How the SubjectPublicKeyInfo of ML-KEM-768 starts, up to the key (RFC 9935).
const ML_KEM_768_PUBLIC: &[u8] =
    b"\x30\x82\x04\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x04\x02\x03\x82\x04\xa1\x00";

/// What ML-DSA signs of the hash of a message (HashML-DSA, FIPS 204, algorithm 4, with
/// SHA-512), which `openssl` does not make: it is given to it ready.
fn hashed(message: &[u8], context: &[u8]) -> Vec<u8> {
    let start = [1, u8::try_from(context.len()).expect("255 at most")];
    // The object identifier of SHA-512.
    let hash = b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03";
    [&start, context, hash, &openssl::sha::sha512(message)].concat()
}

/// The data to sign or to verify, as `openssl` takes it, and what it is told of it.
fn to_sign(
    data: Option<Data>,
    parameters: Option<&CryptographicParameters>,
) -> Result<(Vec<u8>, String), Failure> {
    let data = bytes(data)?;
    let asked = parameters.and_then(|own| own.cryptographic_algorithm?.known());
    if asked.is_some_and(|own| own.name().starts_with("Hash-ML-DSA-")) {
        let context = parameters
            .and_then(|own| own.context_string.clone())
            .unwrap_or_default();
        return Ok((
            hashed(&data, &context),
            " -pkeyopt message-encoding:0".into(),
        ));
    }
    if asked.is_some_and(|own| own.name().starts_with("Hash-")) {
        return Err(refused("this server signs no other hash"));
    }
    Ok((data, context_of(parameters)))
}

impl FakeServer {
    /// The bytes of the key `id`, if it is Active and has *Key Agreement* or
    /// one of `others`: KMIP does not say which one a KEM needs.
    fn for_a_kem(&self, id: &str, others: [CryptographicUsageMask; 2]) -> Result<Vec<u8>, Failure> {
        let first = self.usable(id, CryptographicUsageMask::KEY_AGREEMENT);
        first
            .or_else(|_| self.usable(id, others[0]))
            .or_else(|_| self.usable(id, others[1]))
    }

    /// The bytes of the key `id`, if it is Active and has one of `usage`.
    pub(super) fn usable(
        &self,
        id: &str,
        usage: CryptographicUsageMask,
    ) -> Result<Vec<u8>, Failure> {
        let stored = self.object(id)?;
        let allowed = stored.attributes.iter().any(
            |attribute| matches!(attribute, Attribute::CryptographicUsageMask(mask) if mask.contains(usage)),
        );
        if !allowed {
            let reason = ResultReason::IncompatibleCryptographicUsageMask;
            return Err((reason, format!("{id} is not for {usage:?}")));
        }
        let active = stored.state == State::Active
            || stored.attributes.iter().any(
                |attribute| matches!(attribute, Attribute::ActivationDate(date) if *date <= today()),
            );
        if !active {
            let reason = ResultReason::WrongKeyLifecycleState;
            return Err((reason, format!("{id} is not active")));
        }
        let object = match self.post_quantum {
            true => in_format(
                stored.object.clone(),
                &stored.attributes,
                Some(KeyFormatType::Pkcs8.into()),
            )?,
            false => stored.object.clone(),
        };
        let object = moving::in_pkcs8(object);
        Ok(object.key_bytes().unwrap_or_default().to_vec())
    }

    pub(super) fn pq_create_key_pair(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateKeyPairRequest::decode(fields, version).map_err(invalid)?;
        self.free_for_two(&request)?;
        let common = request.common_attributes.unwrap_or_default();
        let algorithm = common.iter().find_map(|attribute| match attribute {
            Attribute::CryptographicAlgorithm(algorithm) => algorithm.known(),
            _ => None,
        });
        let folder = Folder::new();
        if self.pretends_kem && algorithm == Some(CryptographicAlgorithm::MlKem768) {
            folder.write("private", &real::random_key(256));
            folder.write("public", &real::random_key(256));
        } else if let Some(hybrid) = Hybrid::of(algorithm) {
            let (private, public) = hybrid.pair(&folder)?;
            folder.write("private", &private);
            folder.write("public", &public);
        } else {
            let name = algorithm.and_then(name_of).ok_or_else(|| {
                let what = "only ML-DSA, SLH-DSA, ML-KEM and the two hybrids of ML-KEM";
                (ResultReason::InvalidField, what.to_string())
            })?;
            let seed = request.seed.as_ref().map(|seed| {
                let size = match name {
                    name if name.starts_with("ML-DSA") => 32,
                    name if name.starts_with("ML-KEM") => 64,
                    name if name.contains("-128") => 48,
                    name if name.contains("-192") => 72,
                    _ => 96,
                };
                if seed.len() != size {
                    let what = format!("the seed of {name} has {size} bytes");
                    return Err((ResultReason::InvalidField, what));
                }
                let digits: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();
                Ok(format!(" -pkeyopt hexseed:{digits}"))
            });
            let seed = seed.transpose()?.unwrap_or_default();
            if !folder.openssl(&format!(
                "genpkey -algorithm {name} -outform DER -out private{seed}"
            )) || !folder
                .openssl("pkey -inform DER -in private -pubout -outform DER -out public")
            {
                return Err(refused("openssl made no key pair"));
            }
        }
        // The two keys of a hybrid have no format of their own but their bytes.
        let formats = match Hybrid::of(algorithm) {
            Some(_) => (KeyFormatType::Raw, KeyFormatType::Raw),
            None => (KeyFormatType::Pkcs8, KeyFormatType::X509),
        };
        let block = |file: &str, format: KeyFormatType| {
            let mut block = KeyBlock::opaque(folder.read(file));
            block.key_format_type = format.into();
            block.cryptographic_algorithm = algorithm.map(Into::into);
            block
        };
        let with = |own: Option<Vec<Attribute>>| [common.clone(), own.unwrap_or_default()].concat();
        let private = self.store(
            ManagedObject::PrivateKey(block("private", formats.0)),
            with(request.private_key_attributes),
        );
        let public = self.store(
            ManagedObject::PublicKey(block("public", formats.1)),
            with(request.public_key_attributes),
        );
        self.link(&private, LinkType::PublicKeyLink, &public, version);
        self.link(&public, LinkType::PrivateKeyLink, &private, version);
        CreateKeyPairResponse {
            private_key_unique_identifier: private.into(),
            public_key_unique_identifier: public.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_sign(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let key = self.usable(&id, CryptographicUsageMask::SIGN)?;
        if PKey::private_key_from_der(&key).is_ok_and(|key| key.rsa().is_ok()) {
            let response = SignResponse {
                signature_data: Some(real::sign(&key, &request, false)?),
                unique_identifier: Some(id.into()),
                ..Default::default()
            };
            return response.encode(version).map_err(invalid);
        }
        let folder = Folder::new();
        folder.write("key", &key);
        let (data, told) = to_sign(request.data, request.cryptographic_parameters.as_ref())?;
        folder.write("data", &data);
        if !folder.openssl(&format!(
            "pkeyutl -sign -rawin -keyform DER -inkey key -in data -out signature{told}"
        )) {
            return Err(refused("openssl does not sign with this key"));
        }
        let response = SignResponse {
            signature_data: Some(folder.read("signature")),
            unique_identifier: Some(id.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn pq_signature_verify(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignatureVerifyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let key = self.usable(&id, CryptographicUsageMask::VERIFY)?;
        let valid = if PKey::public_key_from_der(&key).is_ok_and(|key| key.rsa().is_ok()) {
            real::verify(&key, &request)?
        } else {
            let folder = Folder::new();
            folder.write("key", &key);
            let (data, told) = to_sign(request.data, request.cryptographic_parameters.as_ref())?;
            folder.write("data", &data);
            folder.write("signature", &request.signature_data.unwrap_or_default());
            folder.openssl(&format!(
                "pkeyutl -verify -rawin -pubin -keyform DER -inkey key -in data \
                 -sigfile signature{told}"
            ))
        };
        let validity = match valid {
            true => spec::ValidityIndicator::Valid,
            false => spec::ValidityIndicator::Invalid,
        };
        let response = SignatureVerifyResponse {
            unique_identifier: Some(id.into()),
            validity_indicator: Some(validity.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    /// The *Secret Data* of a shared secret: its identifier.
    fn keep_secret(&mut self, secret: Vec<u8>, attributes: Option<Vec<Attribute>>) -> String {
        let secret = SecretData::new(SecretDataType::Seed, KeyBlock::opaque(secret));
        self.store(
            ManagedObject::SecretData(secret),
            attributes.unwrap_or_default(),
        )
    }

    pub(super) fn pq_encapsulate(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = EncapsulateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(Some(request.unique_identifier))?;
        let folder = Folder::new();
        let key = self.for_a_kem(
            &id,
            [
                CryptographicUsageMask::ENCRYPT,
                CryptographicUsageMask::WRAP_KEY,
            ],
        )?;
        let (data, secret) = match Hybrid::of(self.algorithm(&id, &None)) {
            Some(hybrid) => hybrid.encapsulate(&folder, &key)?,
            None if self.pretends_kem => {
                let data = real::random_key(1088 * 8);
                let secret = openssl::sha::sha256(&data).to_vec();
                (data, secret)
            }
            None => {
                folder.write("key", &key);
                if !folder.openssl(ENCAPSULATES) {
                    return Err(refused("openssl does not encapsulate with this key"));
                }
                (folder.read("data"), folder.read("secret"))
            }
        };
        let secret = self.keep_secret(secret, request.attributes);
        EncapsulateResponse {
            unique_identifier: secret.into(),
            data: data.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_decapsulate(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DecapsulateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(Some(request.unique_identifier))?;
        let folder = Folder::new();
        let key = self.for_a_kem(
            &id,
            [
                CryptographicUsageMask::DECRYPT,
                CryptographicUsageMask::UNWRAP_KEY,
            ],
        )?;
        let secret = match Hybrid::of(self.algorithm(&id, &None)) {
            Some(hybrid) => hybrid.decapsulate(&folder, &key, &request.data)?,
            None if self.pretends_kem => openssl::sha::sha256(&request.data).to_vec(),
            None => {
                folder.write("key", &key);
                folder.write("data", &request.data);
                if !folder.openssl(DECAPSULATES) {
                    return Err(refused("openssl does not decapsulate this"));
                }
                folder.read("secret")
            }
        };
        let secret = self.keep_secret(secret, request.attributes);
        DecapsulateResponse {
            unique_identifier: secret.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    /// The method *HMAC*: the HMAC-SHA-256 of the *Derivation Data* with the
    /// secret as its key. And *HKDF*, with SHA-256 and no *Salt*.
    pub(super) fn pq_derive_key(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DeriveKeyRequest::decode(fields, version).map_err(invalid)?;
        if request.derivation_method == DerivationMethod::Hkdf
            || self.derives && request.derivation_method != DerivationMethod::Hmac
        {
            return self.derive_key(fields, version);
        }
        let [secret] = &request.unique_identifiers[..] else {
            return Err((ResultReason::InvalidField, "one secret".into()));
        };
        let id = self.target(Some(secret.clone()))?;
        let secret = self.usable(&id, CryptographicUsageMask::DERIVE_KEY)?;
        if request.derivation_method != DerivationMethod::Hmac
            || length_of(&request.attributes) != Some(256)
        {
            let message = "only the Derivation Method HMAC, for 256 bits";
            return Err((ResultReason::InvalidField, message.into()));
        }
        let data = &request.derivation_parameters.derivation_data;
        let data: Vec<u8> = data.iter().flat_map(|part| part.to_vec()).collect();
        let key = hmac(&secret, &data);
        let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, 256);
        let id = self.store(ManagedObject::SymmetricKey(key), request.attributes);
        DeriveKeyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        }
        .encode(version)
        .map_err(invalid)
    }

    pub(super) fn pq_encrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = EncryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let key = self.usable(&id, CryptographicUsageMask::ENCRYPT)?;
        let parameters = self.parameters(&id, request.cryptographic_parameters)?;
        let iv = match request.iv_counter_nonce {
            Some(iv) => iv,
            None if parameters.random_iv == Some(true) || self.makes_ivs => real::random_iv(),
            None => return Err(no_iv()),
        };
        let mut tag = vec![0; 16];
        let additional = request.authenticated_encryption_additional_data;
        let data = openssl::symm::encrypt_aead(
            gcm(&key),
            &key,
            Some(&iv),
            &additional.unwrap_or_default(),
            &bytes(request.data)?,
            &mut tag,
        )
        .map_err(|_| refused("not encrypted"))?;
        let response = EncryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            iv_counter_nonce: Some(iv),
            authenticated_encryption_tag: Some(tag),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn pq_decrypt(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DecryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let key = self.usable(&id, CryptographicUsageMask::DECRYPT)?;
        self.parameters(&id, request.cryptographic_parameters)?;
        let additional = request.authenticated_encryption_additional_data;
        let data = openssl::symm::decrypt_aead(
            gcm(&key),
            &key,
            request.iv_counter_nonce.as_deref(),
            &additional.unwrap_or_default(),
            &bytes(request.data)?,
            &request.authenticated_encryption_tag.unwrap_or_default(),
        )
        .map_err(|_| refused("the tag is not of this data and this key"))?;
        let response = DecryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }
}

/// The option of `pkeyutl` for the *Context String* of KMIP 3.0.
fn context_of(parameters: Option<&CryptographicParameters>) -> String {
    let context = parameters.and_then(|parameters| parameters.context_string.as_ref());
    context.map_or(String::new(), |context| {
        let hexadecimal: String = context.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(" -pkeyopt hexcontext-string:{hexadecimal}")
    })
}

/// AES-GCM for a key as long as this.
fn gcm(key: &[u8]) -> Cipher {
    match key.len() {
        16 => Cipher::aes_128_gcm(),
        24 => Cipher::aes_192_gcm(),
        _ => Cipher::aes_256_gcm(),
    }
}

/// HKDF-SHA-256 (RFC 5869) without a salt: its first 32 bytes.
pub fn hkdf(secret: &[u8], information: &[u8]) -> Vec<u8> {
    hmac(&hmac(&[0; 32], secret), &[information, &[1]].concat())
}

pub(super) fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = openssl::pkey::PKey::hmac(key).unwrap();
    let digest = openssl::hash::MessageDigest::sha256();
    let mut signer = openssl::sign::Signer::new(digest, &key).unwrap();
    signer.sign_oneshot_to_vec(data).unwrap()
}
