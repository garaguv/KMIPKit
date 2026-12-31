//! Small steps most checks share: making keys on the server, reading
//! attributes, building parameters.

use kmipkit::Version;
use kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, CryptographicParameters, Name, RevocationReason,
};
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, ExportRequest, ExportResponse, GetAttributesRequest, KeyPurpose,
    Operation, Payload, ReKeyRequest,
};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, Enumeration, HashingAlgorithm,
    KeyFormatType, MaskGenerator, ObjectType, PaddingMethod, RecommendedCurve,
    RevocationReasonCode, State, Tag,
};
use kmipkit::ttlv::{Ttlv, Value};

use crate::harness::{Checked, Fail, Outcome, Session, ensure};
use crate::{checks, local};

/// Encrypt and Decrypt.
pub fn cipher_usage() -> CryptographicUsageMask {
    CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT
}

/// MAC Generate and MAC Verify.
pub fn mac_usage() -> CryptographicUsageMask {
    CryptographicUsageMask::MAC_GENERATE | CryptographicUsageMask::MAC_VERIFY
}

/// Wrap Key and Unwrap Key, and Encrypt and Decrypt (the server wraps by
/// encrypting).
pub fn wrap_usage() -> CryptographicUsageMask {
    CryptographicUsageMask::WRAP_KEY | CryptographicUsageMask::UNWRAP_KEY | cipher_usage()
}

/// Bytes that are different for every `seed`, to use as keys and data.
pub fn bytes(seed: u8, length: usize) -> Vec<u8> {
    (0..length)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// *Create*: an AES key, named, in the Pre-Active state.
pub fn create_aes(
    s: &mut Session,
    bits: i32,
    usage: CryptographicUsageMask,
) -> Checked<Identifier> {
    let name = s.name();
    let created = s.go("Create", |c| {
        c.create_aes_key(bits, KeyPurpose::Encrypt)
            .unwrap()
            .name(name)
            .usage(usage)
    })?;
    s.track(&created.unique_identifier);
    Ok(created.unique_identifier)
}

/// *Activate*.
pub fn activate(s: &mut Session, id: &Identifier) -> Checked {
    s.go("Activate", |c| c.activate(id)).map(|_| ())
}

/// *Create* and *Activate*: an AES key ready to use.
pub fn active_aes(
    s: &mut Session,
    bits: i32,
    usage: CryptographicUsageMask,
) -> Checked<Identifier> {
    let id = create_aes(s, bits, usage)?;
    activate(s, &id)?;
    Ok(id)
}

/// The *Cryptographic Length* of a key of this many bytes: that of a 3DES
/// key does not count the parity bit every byte has.
pub fn key_bits(algorithm: CryptographicAlgorithm, bytes: usize) -> i32 {
    let per_byte = match algorithm {
        CryptographicAlgorithm::TripleDes => 7,
        _ => 8,
    };
    (bytes * per_byte) as i32
}

/// *Register* and *Activate*: a symmetric key the check knows the bytes of.
pub fn register_symmetric(
    s: &mut Session,
    algorithm: CryptographicAlgorithm,
    material: &[u8],
    usage: CryptographicUsageMask,
) -> Checked<Identifier> {
    let bits = key_bits(algorithm, material.len());
    let key = KeyBlock::raw(material, algorithm, bits);
    let id = register(
        s,
        ManagedObject::SymmetricKey(key),
        vec![
            Attribute::CryptographicAlgorithm(algorithm.into()),
            Attribute::CryptographicLength(bits),
            Attribute::CryptographicUsageMask(usage),
        ],
    )?;
    activate(s, &id)?;
    Ok(id)
}

/// The same, with *Cryptographic Parameters* as an attribute of the key.
pub fn register_symmetric_with(
    s: &mut Session,
    algorithm: CryptographicAlgorithm,
    material: &[u8],
    usage: CryptographicUsageMask,
    parameters: CryptographicParameters,
) -> Checked<Identifier> {
    let bits = key_bits(algorithm, material.len());
    let mut attributes = key_attributes(algorithm, bits, usage);
    attributes.push(Attribute::CryptographicParameters(parameters));
    let key = ManagedObject::SymmetricKey(KeyBlock::raw(material, algorithm, bits));
    let id = register(s, key, attributes)?;
    activate(s, &id)?;
    Ok(id)
}

/// *Register*: stores `object` with `attributes` and a name.
pub fn register(
    s: &mut Session,
    object: ManagedObject,
    attributes: Vec<Attribute>,
) -> Checked<Identifier> {
    let name = s.name();
    let registered = s.go("Register", |c| {
        c.register(object)
            .with(|request| request.attributes = attributes)
            .name(name)
    })?;
    s.track(&registered.unique_identifier);
    Ok(registered.unique_identifier)
}

/// A key block whose key material is a byte string in `format`.
pub fn key_block(
    format: KeyFormatType,
    material: &[u8],
    algorithm: CryptographicAlgorithm,
    bits: i32,
) -> KeyBlock {
    KeyBlock {
        key_format_type: format.into(),
        key_compression_type: None,
        key_value: Some(KeyValue::Plain {
            key_material: KeyMaterial::Bytes(material.into()),
            attributes: Vec::new(),
        }),
        cryptographic_algorithm: Some(algorithm.into()),
        cryptographic_length: Some(bits),
        key_wrapping_data: None,
    }
}

/// A key block with a transparent key structure.
pub fn transparent_block(
    material: KeyMaterial,
    algorithm: CryptographicAlgorithm,
    bits: i32,
) -> KeyBlock {
    let format = material.format().expect("a transparent structure");
    KeyBlock {
        key_format_type: format.into(),
        key_compression_type: None,
        key_value: Some(KeyValue::Plain {
            key_material: material,
            attributes: Vec::new(),
        }),
        cryptographic_algorithm: Some(algorithm.into()),
        cryptographic_length: Some(bits),
        key_wrapping_data: None,
    }
}

/// The attributes for registering an asymmetric key.
pub fn key_attributes(
    algorithm: CryptographicAlgorithm,
    bits: i32,
    usage: CryptographicUsageMask,
) -> Vec<Attribute> {
    vec![
        Attribute::CryptographicAlgorithm(algorithm.into()),
        Attribute::CryptographicLength(bits),
        Attribute::CryptographicUsageMask(usage),
    ]
}

/// *Create Key Pair* and *Activate* both keys. Returns the private and the
/// public key.
pub fn key_pair(
    s: &mut Session,
    algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    bits: Option<i32>,
    curve: Option<Enumerated<RecommendedCurve>>,
    private: CryptographicUsageMask,
    public: CryptographicUsageMask,
) -> Checked<(Identifier, Identifier)> {
    let (private, public) = create_key_pair(s, algorithm, bits, curve, private, public)?;
    activate(s, &private)?;
    activate(s, &public)?;
    Ok((private, public))
}

/// *Create Key Pair*, leaving both keys Pre-Active.
pub fn create_key_pair(
    s: &mut Session,
    algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    bits: Option<i32>,
    curve: Option<Enumerated<RecommendedCurve>>,
    private: CryptographicUsageMask,
    public: CryptographicUsageMask,
) -> Checked<(Identifier, Identifier)> {
    let algorithm = algorithm.into();
    let name = s.name();
    let mut common = vec![Attribute::CryptographicAlgorithm(algorithm)];
    if let Some(bits) = bits {
        common.push(Attribute::CryptographicLength(bits));
    }
    if let Some(curve) = curve {
        common.push(Attribute::CryptographicDomainParameters(
            CryptographicDomainParameters {
                qlength: None,
                recommended_curve: Some(curve),
            },
        ));
    }
    let request = CreateKeyPairRequest {
        common_attributes: Some(common),
        private_key_attributes: Some(vec![
            Attribute::Name(Name::new(format!("{name}-private"))),
            Attribute::CryptographicUsageMask(private),
        ]),
        public_key_attributes: Some(vec![
            Attribute::Name(Name::new(format!("{name}-public"))),
            Attribute::CryptographicUsageMask(public),
        ]),
        ..CreateKeyPairRequest::default()
    };
    let pair = s.send("Create Key Pair", &request)?;
    s.track(&pair.public_key_unique_identifier);
    s.track(&pair.private_key_unique_identifier);
    Ok((
        pair.private_key_unique_identifier,
        pair.public_key_unique_identifier,
    ))
}

/// *Get Attributes*: the attributes with these tags.
pub fn attributes(s: &mut Session, id: &Identifier, tags: &[Tag]) -> Checked<Vec<Attribute>> {
    let answer = s.go("Get Attributes", |c| {
        let mut call = c.get_attributes(id);
        for tag in tags {
            call = call.attribute(*tag);
        }
        call
    })?;
    Ok(answer.attributes)
}

/// *Get Attributes*: the one attribute with this tag, if the object has it.
pub fn attribute(s: &mut Session, id: &Identifier, tag: Tag) -> Checked<Option<Attribute>> {
    let found = attributes(s, id, &[tag])?;
    Ok(found.into_iter().find(|attribute| attribute.tag() == tag))
}

/// Whether the server says that it does not have the object, and not that this
/// client may not see it.
pub fn is_gone(reason: &str) -> bool {
    ["Item Not Found", "Object Not Found", "Object Destroyed"].contains(&reason)
}

/// What AES-GCM gave is as it was asked for: a tag of 16 bytes, and an IV.
pub fn is_sealed(iv: &[u8], tag: &[u8]) -> Checked {
    ensure(tag.len() == 16, || {
        format!("the tag has {} bytes, and 16 were asked for", tag.len())
    })?;
    ensure(!iv.is_empty(), || "the IV/Counter/Nonce is empty".into())
}

/// Tracks those of `found`, what *Locate* gives by a *Name* that only this
/// check uses, that have it, and gives them. A server may give others too,
/// which are not of the check: they are told, and never destroyed.
pub fn track_named(s: &mut Session, found: &[Identifier], name: &str) -> Vec<Identifier> {
    let mut own = Vec::new();
    for id in found {
        let has = |its: &Attribute| matches!(its, Attribute::Name(its) if its.value == name);
        if attributes(s, id, &[Tag::Name]).is_ok_and(|names| names.iter().any(has)) {
            s.track(id);
            own.push(id.clone());
        } else {
            s.note(format!(
                "Locate gives {id} too, which is not of this check: it is left as it was"
            ));
        }
    }
    own
}

/// *Get Attributes*: the *State* of an object.
pub fn state(s: &mut Session, id: &Identifier) -> Checked<Enumerated<State>> {
    match attribute(s, id, Tag::State)? {
        Some(Attribute::State(state)) => Ok(state),
        other => Err(Fail::wrong(format!(
            "Get Attributes(State) returned {other:?}"
        ))),
    }
}

/// Fails unless the object is in `expected` state.
pub fn expect_state(s: &mut Session, id: &Identifier, expected: State) -> Checked {
    let found = state(s, id)?;
    ensure(found == expected, || {
        format!(
            "the State is {found}, expected {}",
            Enumerated::Known(expected)
        )
    })
}

/// *Revoke* with this reason.
pub fn revoke(s: &mut Session, id: &Identifier, code: RevocationReasonCode) -> Checked {
    let reason = RevocationReason {
        code: code.into(),
        message: Some("kmipkit interoperability test".into()),
    };
    s.go("Revoke", |c| c.revoke(id, reason)).map(|_| ())
}

/// *Get*: the object.
pub fn get(s: &mut Session, id: &Identifier) -> Checked<ManagedObject> {
    Ok(s.go("Get", |c| c.get(id))?.object)
}

/// *Get*: the bytes of a Symmetric Key.
pub fn get_bytes(s: &mut Session, id: &Identifier) -> Checked<Vec<u8>> {
    bytes_of(s, id, ObjectType::SymmetricKey)
}

/// *Get*: the bytes of an object, which must be of this type.
pub fn bytes_of(s: &mut Session, id: &Identifier, expected: ObjectType) -> Checked<Vec<u8>> {
    let object = get(s, id)?;
    ensure(object.object_type() == expected, || {
        format!(
            "Get returned a {}, not a {}",
            describe(&object),
            Enumerated::Known(expected)
        )
    })?;
    match object.key_block() {
        Some(block) => block_bytes(block),
        None => Err(Fail::wrong("Get returned no key block")),
    }
}

/// *Re-key*, refined by `refine`: the new key, which must be another object.
pub fn re_key(
    s: &mut Session,
    old: &Identifier,
    refine: impl FnOnce(&mut ReKeyRequest),
) -> Checked<Identifier> {
    let new = s
        .go("Re-key", |c| c.re_key(old).with(refine))?
        .unique_identifier;
    s.track(&new);
    ensure(new != *old, || {
        "Re-key returned the same Unique Identifier".into()
    })?;
    Ok(new)
}

/// *Get* in a format: the key block.
pub fn get_block(
    s: &mut Session,
    id: &Identifier,
    format: Option<KeyFormatType>,
) -> Checked<KeyBlock> {
    let object = s
        .go("Get", |c| {
            let call = c.get(id);
            match format {
                Some(format) => call.key_format(format),
                None => call,
            }
        })?
        .object;
    object
        .key_block()
        .cloned()
        .ok_or_else(|| Fail::wrong(format!("Get returned no key block: {}", describe(&object))))
}

/// The SubjectPublicKeyInfo of a public key, by whatever name this server
/// gives it: a check that tries something else does not fail for a format.
///
/// It is the format *X.509* of KMIP, whose *PKCS#8* is of private keys only.
/// A server that refuses it is asked as Cosmian KMS calls it, and then for
/// the key as it gives it when nobody says a format.
pub fn public_key_info(s: &mut Session, id: &Identifier) -> Checked<Vec<u8>> {
    let refused = match get_block(s, id, Some(KeyFormatType::X509)) {
        Err(refused @ Fail(Outcome::Refused { .. })) => refused,
        block => return block_bytes(&block?),
    };
    match get_block(s, id, Some(KeyFormatType::Pkcs8)) {
        Err(Fail(Outcome::Refused { .. })) => {}
        block => {
            let bytes = block_bytes(&block?)?;
            s.note(
                "the server refuses the public key in X.509 and gives it as PKCS#8, a name KMIP \
                 has for private keys only",
            );
            return Ok(bytes);
        }
    }
    let Ok(block) = get_block(s, id, None) else {
        return Err(refused);
    };
    s.note(format!(
        "the server refuses the public key in X.509: read as it gives it, {}",
        block.key_format_type
    ));
    if block.key_format_type == KeyFormatType::Raw {
        return checks::algorithms::public_key_info(
            block.cryptographic_algorithm,
            &block_bytes(&block)?,
        );
    }
    local::ok(checks::objects::public_of(&block)?.public_key_to_der())
}

/// The byte-string key material of a key block.
pub fn block_bytes(block: &KeyBlock) -> Checked<Vec<u8>> {
    match block.key_material() {
        Some(KeyMaterial::Bytes(bytes)) => Ok(bytes.to_vec()),
        Some(KeyMaterial::TransparentSymmetricKey { key }) => Ok(key.to_vec()),
        other => Err(Fail::wrong(format!(
            "the key block ({}) has no byte-string key material: {}",
            block.key_format_type,
            other.map_or("nothing", |_| "another structure")
        ))),
    }
}

/// What an object is, without its secrets, for messages.
pub fn describe(object: &ManagedObject) -> String {
    match object.key_block() {
        Some(block) => format!(
            "{} with a {} key block{}",
            Enumerated::Known(object.object_type()),
            block.key_format_type,
            if block.key_wrapping_data.is_some() {
                " (wrapped)"
            } else {
                ""
            }
        ),
        None => Enumerated::Known(object.object_type()).to_string(),
    }
}

/// AES-GCM with an IV the server chooses: some servers refuse to choose the
/// parameters, or the IV, without being asked.
pub fn gcm() -> CryptographicParameters {
    CryptographicParameters {
        random_iv: Some(true),
        ..mode(CryptographicAlgorithm::Aes, BlockCipherMode::Gcm, None)
    }
}

/// Cryptographic parameters for a block cipher mode. GCM has its *Tag
/// Length*, which KMIP 2.1 (4.16) says SHALL be provided.
pub fn mode(
    algorithm: CryptographicAlgorithm,
    mode: impl Into<Enumerated<BlockCipherMode>>,
    padding: Option<PaddingMethod>,
) -> CryptographicParameters {
    let mode = mode.into();
    CryptographicParameters {
        block_cipher_mode: Some(mode),
        tag_length: (mode == BlockCipherMode::Gcm).then_some(16),
        padding_method: padding.map(Into::into),
        cryptographic_algorithm: Some(algorithm.into()),
        ..CryptographicParameters::default()
    }
}

/// Cryptographic parameters naming an algorithm, a padding and a hash. The
/// paddings with a mask, OAEP and PSS, name its hash too, the same one: KMIP
/// 2.1 (4.16) says SHA-1 for one that is left out, whatever the other is. PSS
/// has its Salt Length too, that of the digest: one left out is the block size.
pub fn padded(
    algorithm: impl Into<Enumerated<CryptographicAlgorithm>>,
    padding: Option<PaddingMethod>,
    hash: Option<HashingAlgorithm>,
) -> CryptographicParameters {
    let masked = matches!(padding, Some(PaddingMethod::Oaep | PaddingMethod::Pss));
    let mask = hash.filter(|_| masked);
    CryptographicParameters {
        padding_method: padding.map(Into::into),
        hashing_algorithm: hash.map(Into::into),
        mask_generator: mask.map(|_| MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: mask.map(Into::into),
        salt_length: hash
            .filter(|_| padding == Some(PaddingMethod::Pss))
            .and_then(local::digest)
            .map(|digest| digest.size() as i32),
        cryptographic_algorithm: Some(algorithm.into()),
        ..CryptographicParameters::default()
    }
}

/// Lower-case hexadecimal, shortened in the middle when long.
pub fn hex(bytes: &[u8]) -> String {
    let all: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if all.len() > 48 {
        format!(
            "{}…{} ({} bytes)",
            &all[..16],
            &all[all.len() - 16..],
            bytes.len()
        )
    } else {
        all
    }
}

/// Rewrites what Cosmian KMS 5.30.0 sends in a way the library rejects, so
/// that the rest of a response can be read: *Short Unique Identifier* as a
/// Text String (the standard says Byte String), and *Protection Period*,
/// *Rotate Interval* and *Rotate Offset* as Long Integers (the standard
/// says Interval). Attributes of a later KMIP version than the message's
/// (*Rotate Generation* in a KMIP 2.0 response) are left out.
fn tolerable(item: &Ttlv, version: Version) -> Ttlv {
    match &item.value {
        Value::Structure(children) => Ttlv::structure(
            item.tag,
            children
                .iter()
                .filter(|child| {
                    item.tag != Tag::Attributes
                        || child
                            .tag
                            .known()
                            .is_none_or(|tag| tag.is_defined_in(version))
                })
                .map(|child| tolerable(child, version))
                .collect(),
        ),
        Value::TextString(text) if item.tag == Tag::ShortUniqueIdentifier => {
            Ttlv::new(item.tag, Value::ByteString(text.as_bytes().to_vec()))
        }
        Value::LongInteger(seconds)
            if [
                Tag::ProtectionPeriod,
                Tag::RotateInterval,
                Tag::RotateOffset,
            ]
            .into_iter()
            .any(|tag| item.tag == tag) =>
        {
            Ttlv::new(
                item.tag,
                Value::Interval(u32::try_from(*seconds).unwrap_or(u32::MAX)),
            )
        }
        _ => item.clone(),
    }
}

/// Sends a request and gives the fields of the response payload as the
/// server sent them, unread: whole the flexible way too, since a raw send
/// never sets attributes apart (`Client::send_raw`).
pub fn send_raw<O: Operation>(s: &mut Session, step: &str, request: O) -> Checked<Vec<Ttlv>> {
    Ok(s.send_raw(step, &request)?.children().to_vec())
}

/// Sends a request and reads the response after [`tolerable`] has rewritten
/// it.
pub fn send_tolerant<O: Operation + Clone>(
    s: &mut Session,
    step: &str,
    request: &O,
) -> Checked<O::Response> {
    let fields = send_raw(s, step, request.clone())?;
    read_tolerant::<O>(s, step, &fields)
}

/// Reads the fields of a response as [`send_tolerant`] does.
fn read_tolerant<O: Operation>(s: &Session, step: &str, fields: &[Ttlv]) -> Checked<O::Response> {
    let version = s.version();
    let fields: Vec<Ttlv> = fields
        .iter()
        .map(|field| tolerable(field, version))
        .collect();
    <O::Response as Payload>::decode(&fields, version).map_err(|error| {
        Fail(Outcome::Library {
            step: step.into(),
            error: format!(
                "the response cannot be read, even accepting the encodings of `kit::tolerable`: {error}"
            ),
        })
    })
}

/// *Export*, refined by `refine`. The response is read tolerantly (see
/// [`tolerable`]): the check "Export as the library reads it" records what
/// happens without that.
pub fn export(
    s: &mut Session,
    id: &Identifier,
    refine: impl FnOnce(&mut ExportRequest),
) -> Checked<ExportResponse> {
    let mut request = ExportRequest {
        unique_identifier: Some(id.clone()),
        ..ExportRequest::default()
    };
    refine(&mut request);
    let fields = send_raw(s, "Export", request)?;
    // A response without the object is the server's to answer for, as the
    // other languages, which read the payload as items, say it.
    ensure(
        fields
            .iter()
            .any(|field| field.tag.known().is_some_and(ManagedObject::is_object_tag)),
        || "Export: the response has no object".into(),
    )?;
    read_tolerant::<ExportRequest>(s, "Export", &fields)
}

/// *Get Attributes* for every attribute, read tolerantly (see
/// [`tolerable`]).
pub fn all_attributes(s: &mut Session, id: &Identifier) -> Checked<Vec<Attribute>> {
    let request = GetAttributesRequest {
        unique_identifier: Some(id.clone()),
        attribute_references: Vec::new(),
    };
    Ok(send_tolerant(s, "Get Attributes", &request)?.attributes)
}
