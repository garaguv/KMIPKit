//! What moving objects between two servers needs (`kmipkit::transfer`), as
//! KMIP says it, when [`FakeServer::moves`] is not [`Moves::No`]: *Export* and
//! *Import*; *Register* with its dates, its wrapped keys and, in KMIP 3.0, its
//! *Unique Identifier*; every attribute when *Get Attributes* asks for none; the
//! *Digest*; archived objects; the attributes that Activate, Revoke and
//! Deactivate set; and the refusal of the attributes only a server sets.
//!
//! The other fields of [`FakeServer`] that this reads make it a server that
//! does some of it badly.

use kmipkit::protocol::attributes::{
    AlternativeName, CryptographicParameters, DeactivationReason, Digest, Name,
};
use kmipkit::protocol::objects::{
    KeyMaterial, KeyValue, KeyWrappingData, OpaqueObject, SecretData,
};
use kmipkit::protocol::operations::{ExportRequest, ExportResponse, ImportRequest, ImportResponse};
use kmipkit::spec::{
    BlockCipherMode, CryptographicUsageMask as Usage, HashingAlgorithm, KeyFormatType, KeyWrapType,
    SecretDataType, StorageStatusMask,
};
use openssl::bn::{BigNum, BigNumContext};
use openssl::cipher::Cipher;
use openssl::cipher_ctx::CipherCtx;
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::md::Md;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::pkey_ctx::PkeyCtx;
use openssl::rsa::Padding;

use super::jose::refused;
use super::*;

/// Whether the server is one that objects are moved from or to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moves {
    /// No: it is the simple server the other tests know.
    No,
    /// With *Get* and *Register*.
    GetAndRegister,
    /// With *Export* and *Import* too.
    ExportAndImport,
}

/// Attributes *Register* cannot be given (KMIP 2.1 §4, *Initially set by*).
fn is_of_the_server(attribute: &Attribute) -> bool {
    matches!(
        attribute,
        Attribute::State(_)
            | Attribute::InitialDate(_)
            | Attribute::Digest(_)
            | Attribute::ObjectType(_)
            | Attribute::LastChangeDate(_)
            | Attribute::CompromiseDate(_)
            | Attribute::CompromiseOccurrenceDate(_)
            | Attribute::RevocationReason(_)
            | Attribute::DeactivationReason(_)
            | Attribute::AlwaysSensitive(_)
            | Attribute::NeverExtractable(_)
    )
}

impl FakeServer {
    pub(super) fn moves(&self) -> bool {
        self.moves != Moves::No
    }

    /// Why the material of `id` may not be given, in clear or wrapped.
    pub(super) fn may_leave(&self, id: &str, wrapped: bool) -> Result<(), Failure> {
        let its = &self.object(id)?.attributes;
        if self.archived.iter().any(|archived| archived == id) {
            return Err((ResultReason::ObjectArchived, format!("{id} is archived")));
        }
        if its.contains(&Attribute::Extractable(false)) {
            let reason = ResultReason::NotExtractable;
            return Err((reason, format!("{id} is not extractable")));
        }
        if !wrapped && !self.gives_sensitive && its.contains(&Attribute::Sensitive(true)) {
            return Err((ResultReason::Sensitive, format!("{id} is sensitive")));
        }
        Ok(())
    }

    /// Every attribute of `id`, as a server that says all of them.
    pub(super) fn says(&self, id: &str) -> Result<Vec<Attribute>, Failure> {
        let stored = self.object(id)?;
        let mut all = stored.all_attributes();
        all.retain(|attribute| !self.hides.iter().any(|tag| attribute.tag() == *tag));
        let (bytes, format) = match &stored.object {
            ManagedObject::Certificate(certificate) => (&certificate.certificate_value[..], None),
            ManagedObject::OpaqueObject(object) => (&object.opaque_data_value[..], None),
            object => match (object.key_bytes(), object.key_block()) {
                (Some(bytes), Some(block)) => (bytes, Some(block.key_format_type)),
                _ => return Ok(all),
            },
        };
        // *Import* keeps the one it is given (KMIP 2.1 §6.1.25).
        let has_digest = |attribute: &Attribute| matches!(attribute, Attribute::Digest(_));
        if self.digests && !all.iter().any(has_digest) {
            all.push(Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: Some(openssl::sha::sha256(bytes).to_vec()),
                key_format_type: format,
            }));
        }
        Ok(all)
    }

    pub(super) fn export(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = ExportRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        self.may_leave(&id, request.key_wrapping_specification.is_some())?;
        let mut object = self.object(&id)?.object.clone();
        if request.key_format_type == Some(KeyFormatType::Pkcs8.into()) {
            object = in_pkcs8(object);
        }
        if let Some(wrapping) = request.key_wrapping_specification {
            object = self.wrapped(&id, object, wrapping, version)?;
        }
        let response = ExportResponse {
            object_type: object.object_type().into(),
            attributes: self.says(&id)?,
            unique_identifier: id.into(),
            object,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    pub(super) fn import(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = ImportRequest::decode(fields, version).map_err(invalid)?;
        let given = request.unique_identifier.to_string();
        if self.objects.contains_key(&given) {
            if request.replace_existing != Some(true) {
                let reason = ResultReason::ObjectAlreadyExists;
                return Err((reason, format!("{given} exists")));
            }
            self.objects.remove(&given);
        }
        let mut object = request.object;
        let is_wrapped = object
            .key_block()
            .is_some_and(|b| b.key_wrapping_data.is_some());
        if is_wrapped != request.key_wrap_type.is_some() {
            let reason = ResultReason::InvalidField;
            return Err((reason, "Key Wrap Type goes with a wrapped key".into()));
        }
        if request.key_wrap_type == Some(KeyWrapType::NotWrapped.into()) {
            object = self.unwrapped(object)?;
        }
        let state = request
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::State(state) => state.known(),
                _ => None,
            });
        let mut attributes = request.attributes;
        attributes.retain(|attribute| !matches!(attribute, Attribute::State(_)));
        self.free(&attributes, "")?;
        let mut id = self.keep_moved(object, attributes);
        if self.keeps_identifiers {
            self.renumber(&id, &given);
            id = given;
        }
        if let Some(state) = state.filter(|_| self.keeps_states) {
            self.object_mut(&id)?.state = state;
        }
        let response = ImportResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Keeps an object, without its *Alternative Names* if the server has none.
    fn keep_moved(&mut self, object: ManagedObject, mut attributes: Vec<Attribute>) -> String {
        if !self.keeps_alternative_names {
            attributes.retain(|attribute| !matches!(attribute, Attribute::AlternativeName(_)));
        }
        self.store(object, attributes)
    }

    /// Register, by the rules: its identifier.
    pub(super) fn register_moved(
        &mut self,
        object: ManagedObject,
        mut attributes: Vec<Attribute>,
        version: Version,
    ) -> Result<String, Failure> {
        if let Some(attribute) = attributes.iter().find(|a| is_of_the_server(a)) {
            let reason = ResultReason::ReadOnlyAttribute;
            return Err((reason, format!("{} is the server's", attribute.tag())));
        }
        let mut given = None;
        attributes.retain(|attribute| match attribute {
            Attribute::UniqueIdentifier(id) => {
                given = Some(id.to_string());
                false
            }
            _ => true,
        });
        if let Some(id) = &given {
            if version < Version::V3_0 {
                let reason = ResultReason::ReadOnlyAttribute;
                return Err((reason, "Unique Identifier is the server's".into()));
            }
            if self.objects.contains_key(id) {
                return Err((ResultReason::ObjectAlreadyExists, format!("{id} exists")));
            }
        }
        if let Some(tag) = (self.refuses_attributes.iter())
            .find(|tag| attributes.iter().any(|attribute| attribute.tag() == **tag))
        {
            let reason = ResultReason::ReadOnlyAttribute;
            return Err((reason, format!("{tag:?} is the server's")));
        }
        self.free(&attributes, "")?;
        let now = today();
        let mut state = State::PreActive;
        for attribute in &attributes {
            match attribute {
                Attribute::ActivationDate(date) | Attribute::DeactivationDate(date)
                    if *date <= now && self.refuses_past_dates =>
                {
                    let reason = ResultReason::InvalidField;
                    return Err((reason, "a date that is past".into()));
                }
                Attribute::ActivationDate(date) if *date <= now && state == State::PreActive => {
                    state = State::Active;
                }
                Attribute::DeactivationDate(date) if *date <= now => state = State::Deactivated,
                _ => {}
            }
        }
        // KMIP 2.1 §6.1.43: what is registered wrapped links to its key.
        let wrapping = (object.key_block())
            .and_then(|block| block.key_wrapping_data.as_ref())
            .and_then(|how| how.encryption_key_information.as_ref())
            .map(|key| key.unique_identifier.to_string());
        // So that it can be used here.
        let object = match self.derives && wrapping.is_some() {
            true => self.unwrapped(object)?,
            false => object,
        };
        let mut id = self.keep_moved(object, attributes);
        if let Some(given) = given {
            self.renumber(&id, &given);
            id = given;
        }
        if !self.active_keys {
            self.object_mut(&id)?.state = state;
        }
        if let Some(wrapping) = wrapping {
            let link = Link::new(LinkType::WrappingKeyLink, wrapping.as_str());
            let link = link.to_attribute(version).map_err(invalid)?;
            self.object_mut(&id)?.attributes.push(link);
        }
        Ok(id)
    }

    /// `object`, unwrapped with the key it says.
    fn unwrapped(&self, mut object: ManagedObject) -> Result<ManagedObject, Failure> {
        let field = |why: &str| (ResultReason::InvalidField, why.to_string());
        let open = |block: &mut KeyBlock| -> Result<(), Failure> {
            let how: KeyWrappingData =
                (block.key_wrapping_data.take()).ok_or_else(|| field("it is not wrapped"))?;
            let with = (how.encryption_key_information).ok_or_else(|| field("with what?"))?;
            let key = self.usable(&with.unique_identifier.to_string(), Usage::UNWRAP_KEY)?;
            let private = PKey::private_key_from_der(&key).ok();
            // Those of the wrapping key, if they are not said (KMIP 2.1 3.3).
            let its = || {
                let stored = self.object(&with.unique_identifier.to_string()).ok()?;
                stored
                    .attributes
                    .iter()
                    .find_map(|attribute| match attribute {
                        Attribute::CryptographicParameters(its) => Some(its.clone()),
                        _ => None,
                    })
            };
            let mode = (with.cryptographic_parameters.clone())
                .or_else(its)
                .and_then(|parameters| parameters.block_cipher_mode?.known());
            let Some(KeyValue::Wrapped(wrapped)) = &block.key_value else {
                return Err(field("it is not wrapped"));
            };
            if self.imports_wrapped_bytes {
                let bytes = wrapped.to_vec();
                block.key_value = KeyBlock::new(block.key_format_type, bytes).key_value;
                return Ok(());
            }
            // Of the pair that puts the wrapping key in both servers.
            if let Some(private) = private {
                let open = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
                    let mut context = PkeyCtx::new(&private)?;
                    context.decrypt_init()?;
                    context.set_rsa_padding(Padding::PKCS1_OAEP)?;
                    context.set_rsa_oaep_md(Md::sha256())?;
                    context.set_rsa_mgf1_md(Md::sha256())?;
                    let mut plain = Vec::new();
                    context.decrypt_to_vec(wrapped, &mut plain)?;
                    Ok(plain)
                };
                let plain = open().map_err(refused)?;
                block.key_value = KeyBlock::new(block.key_format_type, plain).key_value;
                return Ok(());
            }
            let cipher = match (mode, key.len()) {
                (Some(BlockCipherMode::AESKeyWrapPadding), 32) => Cipher::aes_256_wrap_pad(),
                (Some(BlockCipherMode::NISTKeyWrap), 32) => Cipher::aes_256_wrap(),
                _ => return Err(refused("only AES-256 Key Wrap, with padding or without")),
            };
            let unwrap = || -> Result<Vec<u8>, openssl::error::ErrorStack> {
                let mut context = CipherCtx::new()?;
                context.decrypt_init(Some(cipher), Some(&key), None)?;
                let mut plain = Vec::new();
                context.cipher_update_vec(wrapped, &mut plain)?;
                context.cipher_final_vec(&mut plain)?;
                Ok(plain)
            };
            let plain = unwrap().map_err(refused)?;
            block.key_value = KeyBlock::new(block.key_format_type, plain).key_value;
            Ok(())
        };
        match &mut object {
            ManagedObject::SymmetricKey(block)
            | ManagedObject::PrivateKey(block)
            | ManagedObject::PublicKey(block) => open(block)?,
            ManagedObject::SecretData(secret) => open(&mut secret.key_block)?,
            _ => return Err(field("this server does not unwrap that")),
        }
        Ok(object)
    }

    /// What Activate, Revoke and Deactivate leave written.
    pub(super) fn note(&mut self, id: &str, noted: Vec<Attribute>) {
        if !self.moves() {
            return;
        }
        let object = self.objects.get_mut(id).expect("an object just changed");
        for attribute in noted {
            object.attributes.retain(|its| its.tag() != attribute.tag());
            object.attributes.push(attribute);
        }
    }

    /// Puts an object there, as if it had always been: its identifier is `id`.
    pub fn place(
        &mut self,
        id: &str,
        object: ManagedObject,
        state: State,
        attributes: Vec<Attribute>,
    ) {
        let made = self.store(object, attributes);
        self.renumber(&made, id);
        self.objects.get_mut(id).expect("the object").state = state;
    }

    /// Has the KMS key of docs/envelope/vectors/suite-2 (`kms-key` of its list).
    pub fn holds_vector_key(&mut self) {
        let key = KeyBlock::raw(
            (0x80..0xa0).collect::<Vec<u8>>(),
            CryptographicAlgorithm::Aes,
            256,
        );
        let usage = Usage::ENCRYPT | Usage::DECRYPT;
        let its = key_attributes("vectors", CryptographicAlgorithm::Aes, 256, usage);
        self.place(
            "vector-kms-key",
            ManagedObject::SymmetricKey(key),
            State::Active,
            its,
        );
    }

    /// The attributes, the state and the bytes of the object `id`.
    pub fn look(&self, id: &str) -> Option<(Vec<Attribute>, State, Option<Vec<u8>>)> {
        let stored = self.objects.get(id)?;
        let bytes = match &stored.object {
            ManagedObject::OpaqueObject(object) => Some(object.opaque_data_value.to_vec()),
            object => object.key_bytes().map(<[u8]>::to_vec),
        };
        Some((stored.attributes.clone(), stored.state, bytes))
    }

    /// Changes the attributes and the state of the object `id`, as another program
    /// would, or takes it away if `how` says so.
    pub fn change(&mut self, id: &str, how: impl FnOnce(&mut Vec<Attribute>, &mut State) -> bool) {
        let stored = self.objects.get_mut(id).expect("the object");
        if !how(&mut stored.attributes, &mut stored.state) {
            self.objects.remove(id);
        }
    }

    /// Every identifier it has.
    pub fn identifiers(&self) -> Vec<String> {
        self.objects.keys().cloned().collect()
    }
}

/// A P-256 private key that is kept as a structure, in PKCS#8; of one with its
/// seed, its key, taken as if it was; any other object, as it is.
pub(super) fn in_pkcs8(object: ManagedObject) -> ManagedObject {
    let d = match object.key_block().and_then(KeyBlock::key_material) {
        Some(KeyMaterial::TransparentEcPrivateKey { d, .. }) => BigNum::from_slice(d).unwrap(),
        Some(KeyMaterial::SeedPrivateKey { key: Some(key), .. }) => {
            let block = KeyBlock::new(KeyFormatType::Pkcs8, key.to_vec());
            return ManagedObject::PrivateKey(block);
        }
        _ => return object,
    };
    let curve = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let mut q = EcPoint::new(&curve).unwrap();
    let mut context = BigNumContext::new().unwrap();
    q.mul_generator2(&curve, &d, &mut context).unwrap();
    let key = EcKey::from_private_components(&curve, &d, &q).unwrap();
    let der = PKey::from_ec_key(key).unwrap().private_key_to_pkcs8();
    let block = KeyBlock::new(KeyFormatType::Pkcs8, der.unwrap());
    ManagedObject::PrivateKey(block.cryptographic_algorithm(CryptographicAlgorithm::Ec))
}

/// The bytes of the key that wraps the others, in both servers.
pub const KEK: [u8; 32] = *b"the wrapping key of both servers";
/// The bytes of the AES key `aes` of [`source`]: what no journal, report nor
/// error may have.
pub const AES: [u8; 32] = *b"an AES key nobody must ever see!";
/// The bytes of the secret `password` of [`source`].
pub const PASSWORD: &[u8] = b"correct horse battery staple";
/// When the objects of [`source`] were made.
pub const MADE: i64 = 1_500_000_000;

fn key_wrap() -> Attribute {
    Attribute::CryptographicParameters(CryptographicParameters {
        cryptographic_algorithm: Some(CryptographicAlgorithm::Aes.into()),
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding.into()),
        ..Default::default()
    })
}

/// The attributes of a key.
pub fn key_attributes(
    name: &str,
    algorithm: CryptographicAlgorithm,
    length: i32,
    usage: Usage,
) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicAlgorithm(algorithm.into()),
        Attribute::CryptographicLength(length),
        Attribute::CryptographicUsageMask(usage),
        Attribute::Name(Name::new(name)),
        Attribute::InitialDate(MADE),
    ]
}

/// A server of `versions` with the wrapping key, `id`, and nothing else.
pub fn with_wrapping_key(versions: &[Version], moves: Moves, id: &str) -> FakeServer {
    let mut server = FakeServer::new(versions);
    server.signs_tokens = true;
    server.moves = moves;
    server.sends_unreadable_attribute = false;
    let key = KeyBlock::raw(KEK.to_vec(), CryptographicAlgorithm::Aes, 256);
    let mut its = key_attributes(
        "transfer-wrapping-key",
        CryptographicAlgorithm::Aes,
        256,
        Usage::WRAP_KEY | Usage::UNWRAP_KEY,
    );
    its.push(key_wrap());
    server.place(id, ManagedObject::SymmetricKey(key), State::Active, its);
    server
}

/// A server with some of each: `kek-source`, the wrapping key; `aes`, Active;
/// `aes-old`, Deactivated, which `aes` replaced; `aes-leaked`, Compromised;
/// `rsa-private` and `rsa-public`, a pair; `password`, Pre-Active; `opaque`, an
/// Opaque Object; and `hsm-only`, which may not leave.
pub fn source(versions: &[Version], moves: Moves) -> FakeServer {
    let mut server = with_wrapping_key(versions, moves, "kek-source");
    server.authenticates = true;
    let version = versions[0];
    let link = |kind, to: &str| Link::new(kind, to).to_attribute(version).unwrap();
    let cipher = Usage::ENCRYPT | Usage::DECRYPT;
    let aes = |bytes: [u8; 32]| {
        let key = KeyBlock::raw(bytes.to_vec(), CryptographicAlgorithm::Aes, 256);
        ManagedObject::SymmetricKey(key)
    };
    let of = |name: &str| key_attributes(name, CryptographicAlgorithm::Aes, 256, cipher);

    let mut its = of("payments");
    its.extend([
        Attribute::Name(Name::new("payments-2026")),
        Attribute::ActivationDate(MADE + 10),
        Attribute::ContactInformation("ops@example.com".into()),
        link(LinkType::ReplacedObjectLink, "aes-old"),
    ]);
    server.place("aes", aes(AES), State::Active, its);

    let mut its = of("payments-old");
    its.extend([
        Attribute::ActivationDate(MADE + 10),
        Attribute::DeactivationDate(MADE + 20),
        link(LinkType::ReplacementObjectLink, "aes"),
    ]);
    if version >= Version::V3_0 {
        its.push(Attribute::DeactivationReason(DeactivationReason {
            code: spec::DeactivationReasonCode::Unspecified.into(),
            message: None,
        }));
    } else {
        its.push(Attribute::RevocationReason(
            kmipkit::protocol::attributes::RevocationReason::new(RevocationReasonCode::Superseded),
        ));
    }
    server.place("aes-old", aes([7; 32]), State::Deactivated, its);

    let mut its = of("leaked");
    its.extend([
        Attribute::ActivationDate(MADE + 10),
        Attribute::CompromiseDate(MADE + 30),
        Attribute::CompromiseOccurrenceDate(MADE + 20),
        Attribute::RevocationReason(kmipkit::protocol::attributes::RevocationReason::new(
            RevocationReasonCode::KeyCompromise,
        )),
    ]);
    server.place("aes-leaked", aes([8; 32]), State::Compromised, its);

    let pair = &*super::wrapping::CLOUD_KEY;
    let private = KeyBlock::new(KeyFormatType::Pkcs8, pair.private_key_to_pkcs8().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(3072);
    let public = KeyBlock::new(KeyFormatType::X509, pair.public_key_to_der().unwrap())
        .cryptographic_algorithm(CryptographicAlgorithm::Rsa)
        .cryptographic_length(3072);
    let rsa = |name: &str, usage| key_attributes(name, CryptographicAlgorithm::Rsa, 3072, usage);
    let mut its = rsa("signer", Usage::SIGN);
    its.extend([
        Attribute::ActivationDate(MADE + 10),
        link(LinkType::PublicKeyLink, "rsa-public"),
    ]);
    let private = ManagedObject::PrivateKey(private);
    server.place("rsa-private", private, State::Active, its);
    let mut its = rsa("signer-public", Usage::VERIFY);
    its.extend([
        Attribute::ActivationDate(MADE + 10),
        link(LinkType::PrivateKeyLink, "rsa-private"),
    ]);
    let public = ManagedObject::PublicKey(public);
    server.place("rsa-public", public, State::Active, its);

    let secret = ManagedObject::SecretData(SecretData {
        secret_data_type: SecretDataType::Password.into(),
        key_block: KeyBlock::opaque(PASSWORD.to_vec()),
    });
    let its = vec![
        Attribute::Name(Name::new("database")),
        Attribute::InitialDate(MADE),
    ];
    server.place("password", secret, State::PreActive, its);

    let opaque = ManagedObject::OpaqueObject(OpaqueObject {
        opaque_data_type: 0,
        opaque_data_value: b"whatever the application keeps".to_vec().into(),
    });
    let its = vec![
        Attribute::Name(Name::new("settings")),
        Attribute::InitialDate(MADE),
    ];
    server.place("opaque", opaque, State::PreActive, its);

    let mut its = of("root");
    its.push(Attribute::Extractable(false));
    server.place("hsm-only", aes([9; 32]), State::Active, its);
    server
}

/// Whether `attributes` has the mark of a transfer from `source` of `id`.
pub fn marked(attributes: &[Attribute], source: &str, id: &str) -> bool {
    let mark = format!("kmipkit-transfer:{source}:{id}");
    attributes.iter().any(|attribute| {
        matches!(attribute, Attribute::AlternativeName(AlternativeName { value, .. }) if *value == mark)
    })
}

/// Whether `storage` asks for an object that is archived, destroyed or neither.
pub(super) fn is_asked(
    storage: Option<StorageStatusMask>,
    archived: bool,
    destroyed: bool,
) -> bool {
    use kmipkit::spec::Mask;
    let storage = storage.unwrap_or(StorageStatusMask::ON_LINE_STORAGE);
    storage.contains(match (destroyed, archived) {
        (true, _) => StorageStatusMask::DESTROYED_STORAGE,
        (_, true) => StorageStatusMask::ARCHIVAL_STORAGE,
        _ => StorageStatusMask::ON_LINE_STORAGE,
    })
}
