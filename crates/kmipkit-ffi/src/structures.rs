//! The structures of KMIP that almost every program builds, as items made
//! from named fields: what the typed Rust API has as types
//! (`kmipkit::protocol::attributes::CryptographicParameters`,
//! `kmipkit::protocol::objects::KeyBlock`...), given to C as the
//! `kmip_item` a request takes. Each is written by the Rust type, so that
//! what the specification says of it is decided there.
//!
//! Every function returns an item for the caller to free with
//! `kmip_item_free` (or to give to a request or a list), or null if what it
//! was given is not valid: a null structure or one without its size, text
//! that is not UTF-8, a value the structure does not take.

use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::ptr;
use std::sync::Mutex;

use kmipkit::Version;
use kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, Link, Name, RevocationReason,
};
use kmipkit::protocol::objects::{Certificate, KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::protocol::operations::{AttributeReference, ProtocolVersion};
use kmipkit::protocol::{Enumerated, Identifier, Item};
use kmipkit::spec::{Enumeration, LinkType, Tag};
use kmipkit::ttlv::{TagId, Ttlv, Value};
use kmipkit::vendors::cosmian;

use crate::convert::{
    Context, KMIP_ID_INDEX, KMIP_ID_NAME, KMIP_ID_PLACEHOLDER, KMIP_ID_REFERENCE, KMIP_ID_TEXT,
    get, kmip_id,
};
use crate::item::kmip_item;
use crate::memory::{self, kmip_bytes, kmip_owner};
use crate::operations::Structure;
use crate::status::{guard_pointer, guard_value};

fn give(item: Ttlv) -> *mut kmip_item {
    Box::into_raw(Box::new(item))
}

/// An enumeration of a structure: 0, which no enumeration of KMIP has, is
/// none.
fn optional<T: kmipkit::spec::Enumeration>(value: u32) -> Option<Enumerated<T>> {
    (value != 0).then(|| Enumerated::from_value(value))
}

/// # Safety
/// `bytes` are bytes of the caller.
unsafe fn read(bytes: kmip_bytes) -> Option<Vec<u8>> {
    // SAFETY: the caller's promise.
    unsafe { bytes.read() }.ok().flatten()
}

/// A *Name* of type *Uninterpreted Text String*: the attribute that
/// *Add Attribute*, *Modify Attribute* and a list of attributes take. It is a
/// structure of *Name Value* and *Name Type* in KMIP 2.x and a Text String
/// in 3.0: either form is sent as the connection's version writes it.
/// Null if `value` is null or not UTF-8.
///
/// # Safety
/// `value` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_name(value: *const c_char) -> *mut kmip_item {
    guard_pointer(|| {
        // SAFETY: the caller's promise.
        let value = unsafe { memory::text(value) }.ok()??;
        Name::new(value)
            .encode(Tag::Name, Version::V2_1)
            .ok()
            .map(give)
    })
}

/// A *Revocation Reason*, what *Revoke* takes: its code
/// (`KMIP_REVOCATION_REASON_CODE_*`) and, if `message` is not null, a
/// *Revocation Message*. Null if `code` is 0 or `message` is not UTF-8.
///
/// # Safety
/// `message` is null or C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_revocation_reason(
    code: u32,
    message: *const c_char,
) -> *mut kmip_item {
    guard_pointer(|| {
        let code = optional(code)?;
        // SAFETY: the caller's promise.
        let message = unsafe { memory::text(message) }.ok()?;
        RevocationReason::new(code)
            .with(|made| made.message = message)
            .encode(Tag::RevocationReason, Version::LATEST)
            .ok()
            .map(give)
    })
}

/// An *Attribute Reference* to an attribute by its tag: a standard one
/// (`KMIP_TAG_STATE`...) or one with a tag of a vendor (Rust's
/// `AttributeReference::Standard`). What *Delete Attribute* and
/// *Adjust Attribute* take, and each of the `attribute_references` of
/// *Get Attributes*. For a vendor's attribute named by its vendor and name,
/// `kmip_item_vendor_attribute_reference` (kmipkit_operations.h). Null if
/// `attribute_tag` is not a tag, or is of no attribute in any version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_attribute_reference(attribute_tag: u32) -> *mut kmip_item {
    guard_pointer(|| {
        let tag = TagId::new(attribute_tag).ok()?;
        // The same item in every version; but a version refuses the
        // attributes it does not have, and the latest has not all of them
        // (Link is of 2.x only).
        Version::ALL.iter().copied().rev().find_map(|version| {
            AttributeReference::Standard(tag)
                .encode(Tag::AttributeReference, version)
                .ok()
                .map(give)
        })
    })
}

/// The tag of the attribute a link of `link_type` (`KMIP_LINK_TYPE_*`) is in
/// KMIP `version` (`KMIP_VERSION_*`): `KMIP_TAG_LINK` in 2.0 and 2.1, and in
/// 3.0, which has an attribute for each kind of link, that of its kind
/// (`KMIP_TAG_REPLACEMENT_OBJECT_LINK`...). What `kmip_attributes_get`
/// looks for, and what `kmip_item_attribute_reference` takes to ask for
/// the links with *Get Attributes* (in 2.x, every *Link*: keep those of
/// the type with `kmip_item_link_type`). 0 for a type 3.0 does not have, or
/// an unknown version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_link_tag(link_type: u32, version: u32) -> u32 {
    guard_value(0, || {
        let Ok(version) = crate::client::version(version) else {
            return 0;
        };
        Link::tag(Enumerated::<LinkType>::from_value(link_type), version)
            .map_or(0, |tag| tag.value())
    })
}

/// A link to the object `linked_object` as an attribute of KMIP `version`
/// (`KMIP_VERSION_*`), for `kmip_attributes_add_item`: a *Link* of type
/// `link_type` (`KMIP_LINK_TYPE_*`) in 2.0 and 2.1, and in 3.0 the attribute
/// of that kind of link. Null if 3.0 has no attribute for the type, or an
/// argument is not valid.
///
/// # Safety
/// `linked_object` is C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_link(
    link_type: u32,
    linked_object: *const c_char,
    version: u32,
) -> *mut kmip_item {
    guard_pointer(|| {
        let version = crate::client::version(version).ok()?;
        let link_type = LinkType::from_value(link_type)?;
        // SAFETY: the caller's promise.
        let linked_object = unsafe { memory::text(linked_object) }.ok()??;
        linked(link_type, linked_object.into(), version)
    })
}

fn linked(link_type: LinkType, to: Identifier, version: Version) -> Option<*mut kmip_item> {
    let attribute = Link::new(link_type, to).to_attribute(version).ok()?;
    attribute.encode(version).ok().map(give)
}

/// `kmip_item_link` to an identifier of any kind (`KMIP_ID_*`): in KMIP 3.0, a
/// *Reference* or, with `KMIP_ID_NAME`, the *Name* of the object. Null too if
/// `version` has not that kind. From 1.6.0 on.
///
/// # Safety
/// `linked_object` is null or an identifier of the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_link_to(
    link_type: u32,
    linked_object: *const kmip_id,
    version: u32,
) -> *mut kmip_item {
    guard_pointer(|| {
        let version = crate::client::version(version).ok()?;
        let link_type = LinkType::from_value(link_type)?;
        let to = get::given_id(linked_object, "linked_object").ok()?;
        linked(link_type, to, version)
    })
}

/// The link an attribute says, whichever version it came in.
fn link_of(item: *const kmip_item) -> Option<Link> {
    let item = crate::item::given(item).ok()??;
    Version::ALL
        .iter()
        .copied()
        .rev()
        .find_map(|version| Attribute::decode(item, version).ok())
        .and_then(|attribute| attribute.as_link())
}

/// The *Link Type* (`KMIP_LINK_TYPE_*`) of an attribute that is a link: a
/// *Link* of 2.0 and 2.1, or a link attribute of 3.0 (*Replacement Object
/// Link*...), read the same. 0 for any other attribute, for null, and for
/// the links only 3.0 has (*Group Link*, *Credential Link*...).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_link_type(attribute: *const kmip_item) -> u32 {
    guard_value(0, || {
        link_of(attribute).map_or(0, |link| link.link_type.value())
    })
}

/// The identifier of the object an attribute that is a link points to (as
/// `kmip_item_link_type` reads it), for the caller to free with
/// `kmip_string_free`; null if it is not such a link, or if the identifier
/// has a zero byte, which C text cannot hold.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_copy_linked_object(attribute: *const kmip_item) -> *mut c_char {
    guard_value(ptr::null_mut(), || {
        match link_of(attribute).map(|link| link.linked_object) {
            Some(Identifier::Id(id) | Identifier::Reference(id) | Identifier::Name(id))
                if !id.contains('\0') =>
            {
                memory::owned_text(&id)
            }
            _ => ptr::null_mut(),
        }
    })
}

/// `kmip_item_copy_linked_object`, with the kind of the identifier
/// (`KMIP_ID_*`), which tells the *Name* of an object (KMIP 3.0) from its
/// identifier. `id->text` is for the caller to free with `kmip_string_free`: null
/// for the kinds that have a `number` instead. False, and `id` untouched, if the
/// attribute is not such a link, or its identifier has a zero byte. From 1.6.0
/// on.
///
/// # Safety
/// `attribute` is null or an item of this library; `id` null or a place for one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_copy_linked_id(
    attribute: *const kmip_item,
    id: *mut kmip_id,
) -> bool {
    guard_value(false, || {
        let Some(link) = link_of(attribute).filter(|_| !id.is_null()) else {
            return false;
        };
        let (kind, text, number) = match &link.linked_object {
            Identifier::Id(text) => (KMIP_ID_TEXT, Some(text), 0),
            Identifier::Reference(text) => (KMIP_ID_REFERENCE, Some(text), 0),
            Identifier::Name(text) => (KMIP_ID_NAME, Some(text), 0),
            Identifier::Placeholder(value) => {
                (KMIP_ID_PLACEHOLDER, None, value.value().cast_signed())
            }
            Identifier::Index(index) => (KMIP_ID_INDEX, None, *index),
            _ => return false,
        };
        if text.is_some_and(|text| text.contains('\0')) {
            return false;
        }
        let text = text.map_or(ptr::null_mut(), |text| memory::owned_text(text));
        // SAFETY: the caller gave a place for one.
        unsafe { id.write(kmip_id { text, kind, number }) };
        true
    })
}

/// The *Object Type* (`KMIP_OBJECT_TYPE_*`) of a managed object built as
/// an item (`kmip_item_symmetric_key`, `kmip_item_certificate`...), read
/// from its tag: what `object_type` of `kmip_register_request` must say for
/// it. 0 if `object` is null or not a managed object.
///
/// # Safety
/// `object` is null or an item of this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_object_type(object: *const kmip_item) -> u32 {
    guard_value(0, || {
        crate::item::borrowed(object)
            .and_then(|item| item.tag.known())
            .and_then(ManagedObject::object_type_of)
            .map_or(0, |object_type| object_type.value())
    })
}

/// *Cryptographic Domain Parameters*, what *Create Key Pair* takes for an
/// elliptic curve or a DSA or DH key: a curve (`KMIP_RECOMMENDED_CURVE_*`)
/// and the bit length of Q. 0 leaves either out: a length that is really 0 is
/// added with `kmip_item_add` to a structure of the program's own.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_cryptographic_domain_parameters(
    recommended_curve: u32,
    qlength: i32,
) -> *mut kmip_item {
    guard_pointer(|| {
        CryptographicDomainParameters::default()
            .with(|made| {
                made.qlength = (qlength != 0).then_some(qlength);
                made.recommended_curve = optional(recommended_curve);
            })
            .encode(Tag::CryptographicDomainParameters, Version::LATEST)
            .ok()
            .map(give)
    })
}

/// *Cryptographic Parameters*: how a key is used by *Encrypt*, *Sign*,
/// *MAC* and the other operations that take them, and an attribute. Every
/// field is optional: an enumeration is left out with 0, a number or a
/// Boolean with a null pointer, bytes with null `data`. Start from
/// `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT` and set what is wanted.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_cryptographic_parameters {
    /// `sizeof(kmip_cryptographic_parameters)`: set by
    /// `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT`.
    pub size: usize,
    /// *Block Cipher Mode* (`KMIP_BLOCK_CIPHER_MODE_*`).
    pub block_cipher_mode: u32,
    /// *Padding Method* (`KMIP_PADDING_METHOD_*`).
    pub padding_method: u32,
    /// *Hashing Algorithm* (`KMIP_HASHING_ALGORITHM_*`).
    pub hashing_algorithm: u32,
    /// *Key Role Type* (`KMIP_KEY_ROLE_TYPE_*`).
    pub key_role_type: u32,
    /// *Digital Signature Algorithm* (`KMIP_DIGITAL_SIGNATURE_ALGORITHM_*`).
    pub digital_signature_algorithm: u32,
    /// *Cryptographic Algorithm* (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`).
    pub cryptographic_algorithm: u32,
    /// *Random IV*: whether the server generates the IV.
    pub random_iv: *const bool,
    /// *IV Length*, in bits (96 for GCM).
    pub iv_length: *const i32,
    /// *Tag Length*, in bytes, for authenticated encryption.
    pub tag_length: *const i32,
    /// *Fixed Field Length*, in bits.
    pub fixed_field_length: *const i32,
    /// *Invocation Field Length*, in bits.
    pub invocation_field_length: *const i32,
    /// *Counter Length*, in bits.
    pub counter_length: *const i32,
    /// *Initial Counter Value*.
    pub initial_counter_value: *const i32,
    /// *Salt Length*, in bytes.
    pub salt_length: *const i32,
    /// *Mask Generator* (`KMIP_MASK_GENERATOR_*`); MGF1 if absent.
    pub mask_generator: u32,
    /// *Mask Generator Hashing Algorithm*; SHA-1 if absent.
    pub mask_generator_hashing_algorithm: u32,
    /// *P Source*: the encoding input P of OAEP.
    pub p_source: kmip_bytes,
    /// *Trailer Field* of PSS.
    pub trailer_field: *const i32,
    /// *KEM Algorithm* (`KMIP_KEM_ALGORITHM_*`). KMIP 3.0.
    pub kem_algorithm: u32,
    /// *Deterministic*. KMIP 3.0.
    pub deterministic: *const bool,
    /// *Context String*. KMIP 3.0.
    pub context_string: kmip_bytes,
    /// *Input Key Material*. KMIP 3.0.
    pub input_key_material: kmip_bytes,
    /// *Internal*. KMIP 3.0.
    pub internal: *const bool,
    /// *External Mu*, for ML-DSA. KMIP 3.0.
    pub external_mu: *const bool,
    /// *Random*. KMIP 3.0.
    pub random: kmip_bytes,
    /// What the fields point into when the library filled the structure
    /// (`kmip_cryptographic_parameters_from_item`), which
    /// `kmip_cryptographic_parameters_free` frees. Null in one of the caller.
    pub owner: *mut kmip_owner,
}

/// The *Cryptographic Parameters* `parameters` says, as an item: for the
/// `cryptographic_parameters` of a request, or an attribute
/// (`kmip_attributes_add_item`). A field of KMIP 3.0 makes a request of an
/// older version fail when it is sent, as the Rust API does. Null if
/// `parameters` is null or does not start from its `_INIT` macro.
///
/// # Safety
/// `parameters` is null or points to a structure from
/// `KMIP_CRYPTOGRAPHIC_PARAMETERS_INIT` whose pointers are null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_cryptographic_parameters(
    parameters: *const kmip_cryptographic_parameters,
) -> *mut kmip_item {
    guard_pointer(|| {
        // SAFETY: the caller's promise; the structure starts with its size.
        let c: kmip_cryptographic_parameters = unsafe { memory::sized(parameters) }.ok()?;
        let version = Version::LATEST;
        c.read(Context { version })
            .ok()?
            .encode(Tag::CryptographicParameters, version)
            .ok()
            .map(give)
    })
}

/// A *Key Block* in the clear, not wrapped: the `key_material` bytes in the
/// format `key_format_type` (`KMIP_KEY_FORMAT_TYPE_RAW`, `_OPAQUE`,
/// `_PKCS_8`, `_PKCS_1`, `_X_509`...), with its algorithm
/// (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) and its length in bits, each left out
/// with 0. A length that is really 0 is added with `kmip_item_add`. What
/// `kmip_item_symmetric_key` and the others below hold. Null if
/// `key_format_type` is 0 or `key_material` is null.
///
/// # Safety
/// `key_material` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_key_block(
    key_format_type: u32,
    key_material: *const u8,
    len: usize,
    cryptographic_algorithm: u32,
    cryptographic_length: i32,
) -> *mut kmip_item {
    guard_pointer(|| {
        let key_format_type = optional(key_format_type)?;
        // SAFETY: the caller's promise.
        let material = unsafe {
            read(kmip_bytes {
                data: key_material,
                len,
            })
        }?;
        KeyBlock::new(key_format_type, Vec::new())
            .with(|made| {
                made.key_value = Some(KeyValue::Plain {
                    key_material: KeyMaterial::Bytes(material.into()),
                    attributes: Vec::new(),
                });
                made.cryptographic_algorithm = optional(cryptographic_algorithm);
                made.cryptographic_length =
                    (cryptographic_length != 0).then_some(cryptographic_length);
            })
            .encode(Tag::KeyBlock, Version::LATEST)
            .ok()
            .map(give)
    })
}

/// An object around a key block the caller gives away (`key_block`, from
/// `kmip_item_key_block`): it is not to be used or freed afterwards,
/// whatever the result.
///
/// # Safety
/// `key_block` is null or an item the caller owns and gives.
unsafe fn holding(object: Tag, key_block: *mut kmip_item, before: Vec<Ttlv>) -> *mut kmip_item {
    if key_block.is_null() {
        return ptr::null_mut();
    }
    // SAFETY: the caller owns the item and gives it.
    let key_block = unsafe { Box::from_raw(key_block) };
    guard_pointer(|| {
        if key_block.tag != Tag::KeyBlock || crate::item::unfit(&key_block).is_some() {
            return None;
        }
        let mut fields = before;
        fields.push(*key_block);
        Some(give(Ttlv::new(object, Value::Structure(fields))))
    })
}

/// A *Symmetric Key*: what *Register* takes for a key the program has
/// (`object` of `kmip_register_request`, with `object_type`
/// `KMIP_OBJECT_TYPE_SYMMETRIC_KEY`). The key block is given away, as
/// `kmip_item_add` gives a child. Null if `key_block` is null or not a key
/// block.
///
/// # Safety
/// `key_block` is null or an item the caller owns and gives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_symmetric_key(key_block: *mut kmip_item) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { holding(Tag::SymmetricKey, key_block, Vec::new()) }
    })
}

/// A *Private Key* around a key block given away, as
/// `kmip_item_symmetric_key`.
///
/// # Safety
/// `key_block` is null or an item the caller owns and gives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_private_key(key_block: *mut kmip_item) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { holding(Tag::PrivateKey, key_block, Vec::new()) }
    })
}

/// A *Public Key* around a key block given away, as
/// `kmip_item_symmetric_key`.
///
/// # Safety
/// `key_block` is null or an item the caller owns and gives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_public_key(key_block: *mut kmip_item) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        // SAFETY: the caller's promise.
        unsafe { holding(Tag::PublicKey, key_block, Vec::new()) }
    })
}

/// A *Secret Data* of type `secret_data_type`
/// (`KMIP_SECRET_DATA_TYPE_PASSWORD`...) around a key block given away
/// (usually in the *Opaque* format), as `kmip_item_symmetric_key`. Null if
/// the type is 0 or `key_block` is null or not a key block.
///
/// # Safety
/// `key_block` is null or an item the caller owns and gives.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_secret_data(
    secret_data_type: u32,
    key_block: *mut kmip_item,
) -> *mut kmip_item {
    guard_value(std::ptr::null_mut(), || {
        if secret_data_type == 0 {
            // SAFETY: the caller gives the item whatever the result.
            unsafe { crate::item::kmip_item_free(key_block) };
            return ptr::null_mut();
        }
        let kind = Ttlv::new(Tag::SecretDataType, Value::Enumeration(secret_data_type));
        // SAFETY: the caller's promise.
        unsafe { holding(Tag::SecretData, key_block, vec![kind]) }
    })
}

/// A *Certificate* of type `certificate_type`
/// (`KMIP_CERTIFICATE_TYPE_X_509`...) with its `value` (DER for X.509): what
/// *Register* takes for a certificate. Null if the type is 0 or `value` is
/// null.
///
/// # Safety
/// `value` points to `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_certificate(
    certificate_type: u32,
    value: *const u8,
    len: usize,
) -> *mut kmip_item {
    guard_pointer(|| {
        // SAFETY: the caller's promise.
        let value = unsafe { read(kmip_bytes { data: value, len }) }?;
        let object =
            ManagedObject::Certificate(Certificate::new(optional(certificate_type)?, value));
        object.encode(Version::LATEST).ok().map(give)
    })
}

/// The version a *Protocol Version* item says (one of the `protocol_versions`
/// of a Discover Versions response), as the header numbers versions:
/// major × 256 + minor, `KMIP_VERSION_2_1` for 2.1. A server may list
/// versions this library does not speak (1.4): they are numbered the same
/// way. `kmip_version_name` writes it as people do. False, and `version`
/// untouched, if the item is not a Protocol Version.
///
/// # Safety
/// `item` is null or an item of this library; `version` null or a place
/// for one number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_get_protocol_version(
    item: *const kmip_item,
    version: *mut u32,
) -> bool {
    guard_value(false, || {
        let Some(item) = crate::item::borrowed(item) else {
            return false;
        };
        let Ok(read) = ProtocolVersion::decode(item, Tag::ProtocolVersion, Version::V2_1) else {
            return false;
        };
        let (Ok(major), Ok(minor)) = (u8::try_from(read.major), u8::try_from(read.minor)) else {
            return false;
        };
        if version.is_null() {
            return false;
        }
        // SAFETY: the caller gave a place for one number.
        unsafe { version.write((u32::from(major) << 8) | u32::from(minor)) };
        true
    })
}

/// The names of the versions given so far: each is made once and lives as
/// long as the library.
static VERSION_NAMES: Mutex<BTreeMap<u32, &'static std::ffi::CStr>> = Mutex::new(BTreeMap::new());

/// A version as people write it: `"2.1"` for `KMIP_VERSION_2_1` (or a
/// number from `kmip_client_version`, `kmip_item_get_protocol_version`),
/// `"1.4"` for a version this library does not speak. The text belongs to
/// the library and lives as long as it: it is not freed. Null if `version`
/// is above 0xFFFF.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_version_name(version: u32) -> *const c_char {
    guard_value(std::ptr::null(), || {
        if version > 0xFFFF {
            return ptr::null();
        }
        let mut names = VERSION_NAMES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let name = names.entry(version).or_insert_with(|| {
            let text = format!("{}.{}", version >> 8, version & 0xFF);
            let text = CString::new(text).expect("digits and a dot");
            Box::leak(text.into_boxed_c_str())
        });
        name.as_ptr()
    })
}

/// The fields of Cosmian KMS's *Certificate Attributes* (its tag 0x540001):
/// the subject and issuer of the certificate *Certify* makes, as that
/// server reads them, which it wants instead of the attributes KMIP
/// defines for them, *Certificate Subject CN* and the others
/// (`docs/interop.md`). Each is C text, and null is an empty field. Start
/// from `KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_cosmian_certificate_attributes {
    /// `sizeof(kmip_cosmian_certificate_attributes)`: set by
    /// `KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT`.
    pub size: usize,
    /// *Certificate Subject CN*: the common name.
    pub subject_cn: *const c_char,
    /// *Certificate Subject O*: the organization.
    pub subject_o: *const c_char,
    /// *Certificate Subject OU*: the organizational unit.
    pub subject_ou: *const c_char,
    /// *Certificate Subject Email*.
    pub subject_email: *const c_char,
    /// *Certificate Subject C*: the country.
    pub subject_c: *const c_char,
    /// *Certificate Subject ST*: the state or province.
    pub subject_st: *const c_char,
    /// *Certificate Subject L*: the locality.
    pub subject_l: *const c_char,
    /// *Certificate Subject UID*.
    pub subject_uid: *const c_char,
    /// *Certificate Subject Serial Number*.
    pub subject_serial_number: *const c_char,
    /// *Certificate Subject Title*.
    pub subject_title: *const c_char,
    /// *Certificate Subject DC*: the domain component.
    pub subject_dc: *const c_char,
    /// *Certificate Subject DN Qualifier*.
    pub subject_dn_qualifier: *const c_char,
    /// *Certificate Issuer CN*.
    pub issuer_cn: *const c_char,
    /// *Certificate Issuer O*.
    pub issuer_o: *const c_char,
    /// *Certificate Issuer OU*.
    pub issuer_ou: *const c_char,
    /// *Certificate Issuer Email*.
    pub issuer_email: *const c_char,
    /// *Certificate Issuer C*.
    pub issuer_c: *const c_char,
    /// *Certificate Issuer ST*.
    pub issuer_st: *const c_char,
    /// *Certificate Issuer L*.
    pub issuer_l: *const c_char,
    /// *Certificate Issuer UID*.
    pub issuer_uid: *const c_char,
    /// *Certificate Issuer Serial Number*.
    pub issuer_serial_number: *const c_char,
    /// *Certificate Issuer Title*.
    pub issuer_title: *const c_char,
    /// *Certificate Issuer DC*.
    pub issuer_dc: *const c_char,
    /// *Certificate Issuer DN Qualifier*.
    pub issuer_dn_qualifier: *const c_char,
}

/// Cosmian KMS's *Certificate Attributes* structure with every field, the
/// empty ones too, as `kmipkit::vendors::cosmian::CertificateAttributes`
/// writes it: an attribute of the vendor for a *Certify* request, added to
/// its list with `kmip_attributes_add_item` as any attribute (Rust's
/// `.attribute(subject)`). Null if `attributes` is null, does not start
/// from its `_INIT` macro, or has text that is not UTF-8.
///
/// # Safety
/// `attributes` is null or points to a structure from
/// `KMIP_COSMIAN_CERTIFICATE_ATTRIBUTES_INIT` whose texts are null or C text.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_item_cosmian_certificate_attributes(
    attributes: *const kmip_cosmian_certificate_attributes,
) -> *mut kmip_item {
    guard_pointer(|| {
        // SAFETY: the caller's promise; the structure starts with its size.
        let c: kmip_cosmian_certificate_attributes = unsafe { memory::sized(attributes) }.ok()?;
        // SAFETY: the caller's promise: each text is null or C text.
        let text =
            |field: *const c_char| unsafe { memory::text(field) }.map(Option::unwrap_or_default);
        let mut typed = cosmian::CertificateAttributes::default();
        typed.subject_cn = text(c.subject_cn).ok()?;
        typed.subject_o = text(c.subject_o).ok()?;
        typed.subject_ou = text(c.subject_ou).ok()?;
        typed.subject_email = text(c.subject_email).ok()?;
        typed.subject_c = text(c.subject_c).ok()?;
        typed.subject_st = text(c.subject_st).ok()?;
        typed.subject_l = text(c.subject_l).ok()?;
        typed.subject_uid = text(c.subject_uid).ok()?;
        typed.subject_serial_number = text(c.subject_serial_number).ok()?;
        typed.subject_title = text(c.subject_title).ok()?;
        typed.subject_dc = text(c.subject_dc).ok()?;
        typed.subject_dn_qualifier = text(c.subject_dn_qualifier).ok()?;
        typed.issuer_cn = text(c.issuer_cn).ok()?;
        typed.issuer_o = text(c.issuer_o).ok()?;
        typed.issuer_ou = text(c.issuer_ou).ok()?;
        typed.issuer_email = text(c.issuer_email).ok()?;
        typed.issuer_c = text(c.issuer_c).ok()?;
        typed.issuer_st = text(c.issuer_st).ok()?;
        typed.issuer_l = text(c.issuer_l).ok()?;
        typed.issuer_uid = text(c.issuer_uid).ok()?;
        typed.issuer_serial_number = text(c.issuer_serial_number).ok()?;
        typed.issuer_title = text(c.issuer_title).ok()?;
        typed.issuer_dc = text(c.issuer_dc).ok()?;
        typed.issuer_dn_qualifier = text(c.issuer_dn_qualifier).ok()?;
        Some(give(typed.to_ttlv()))
    })
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::attributes::CryptographicParameters;

    use super::*;
    use kmipkit::protocol::objects::SecretData;
    use kmipkit::spec::{
        BlockCipherMode, CryptographicAlgorithm, Enumeration, KeyFormatType, ObjectType,
        RecommendedCurve, RevocationReasonCode, SecretDataType,
    };

    fn is_secret_data(item: &Ttlv, version: Version) -> bool {
        matches!(
            ManagedObject::decode(item, version),
            Ok(ManagedObject::SecretData(SecretData { .. }))
        )
    }

    fn owned(item: *mut kmip_item) -> Ttlv {
        assert!(!item.is_null());
        // SAFETY: an item these functions returned.
        *unsafe { Box::from_raw(item) }
    }

    #[test]
    fn each_structure_is_what_the_rust_type_reads() {
        // SAFETY: valid arguments.
        unsafe {
            let name = owned(kmip_item_name(c"backups".as_ptr()));
            for version in [Version::V2_0, Version::V2_1] {
                assert_eq!(
                    Name::decode(&name, Tag::Name, version).unwrap().value,
                    "backups"
                );
            }
            let reason = owned(kmip_item_revocation_reason(
                RevocationReasonCode::CessationOfOperation.value(),
                ptr::null(),
            ));
            let reason = RevocationReason::decode(&reason, Tag::RevocationReason, Version::V2_1);
            assert_eq!(
                reason.unwrap().code,
                RevocationReasonCode::CessationOfOperation
            );
            let domain = owned(kmip_item_cryptographic_domain_parameters(
                RecommendedCurve::P256.value(),
                0,
            ));
            let domain = CryptographicDomainParameters::decode(
                &domain,
                Tag::CryptographicDomainParameters,
                Version::V2_1,
            )
            .unwrap();
            assert_eq!(domain.recommended_curve.unwrap(), RecommendedCurve::P256);
            assert_eq!(domain.qlength, None);

            let tag_length = 16;
            let parameters = kmip_cryptographic_parameters {
                size: size_of::<kmip_cryptographic_parameters>(),
                cryptographic_algorithm: CryptographicAlgorithm::Aes.value(),
                block_cipher_mode: BlockCipherMode::Gcm.value(),
                tag_length: &tag_length,
                ..std::mem::zeroed()
            };
            let item = owned(kmip_item_cryptographic_parameters(&parameters));
            let read =
                CryptographicParameters::decode(&item, Tag::CryptographicParameters, Version::V2_1)
                    .unwrap();
            assert_eq!(read.block_cipher_mode.unwrap(), BlockCipherMode::Gcm);
            assert_eq!(read.tag_length, Some(16));
            assert_eq!(read.padding_method, None);
            // Without its size: not a structure of the caller.
            let unset = kmip_cryptographic_parameters {
                size: 0,
                ..parameters
            };
            assert!(kmip_item_cryptographic_parameters(&unset).is_null());

            let key = [7u8; 32];
            let block = kmip_item_key_block(
                KeyFormatType::Raw.value(),
                key.as_ptr(),
                key.len(),
                CryptographicAlgorithm::Aes.value(),
                256,
            );
            let object = owned(kmip_item_symmetric_key(block));
            let object = ManagedObject::decode(&object, Version::V2_1).unwrap();
            assert_eq!(object.object_type(), ObjectType::SymmetricKey);
            assert_eq!(object.key_bytes(), Some(&key[..]));

            let block = kmip_item_key_block(KeyFormatType::Opaque.value(), key.as_ptr(), 4, 0, 0);
            let secret = owned(kmip_item_secret_data(
                SecretDataType::Password.value(),
                block,
            ));
            assert!(is_secret_data(&secret, Version::V2_1));
            // A key block of the wrong tag is refused, and given away all
            // the same.
            let other = crate::item::kmip_item_structure(Tag::Name.value());
            assert!(kmip_item_private_key(other).is_null());

            let certificate = owned(kmip_item_certificate(1, key.as_ptr(), 3));
            let certificate = ManagedObject::decode(&certificate, Version::V2_1).unwrap();
            assert_eq!(certificate.object_type(), ObjectType::Certificate);
        }
    }

    #[test]
    fn versions_are_written_as_people_write_them() {
        let item = ProtocolVersion::new(1, 4)
            .encode(Tag::ProtocolVersion, Version::V2_1)
            .unwrap();
        let mut version = 0;
        // SAFETY: valid arguments.
        unsafe {
            assert!(kmip_item_get_protocol_version(&item, &mut version));
            assert_eq!(version, 0x0104);
            let name = std::ffi::CStr::from_ptr(kmip_version_name(version));
            assert_eq!(name.to_str().unwrap(), "1.4");
            let again = kmip_version_name(0x0201);
            assert_eq!(std::ffi::CStr::from_ptr(again).to_str().unwrap(), "2.1");
            assert_eq!(again, kmip_version_name(0x0201), "made once");
            assert!(kmip_version_name(0x1_0000).is_null());
            assert!(!kmip_item_get_protocol_version(
                &Ttlv::new(Tag::Name, Value::Integer(1)),
                &mut version
            ));
        }
    }

    #[test]
    fn cosmian_certificate_attributes_have_every_field() {
        // SAFETY: valid arguments.
        unsafe {
            let fields = kmip_cosmian_certificate_attributes {
                size: size_of::<kmip_cosmian_certificate_attributes>(),
                subject_cn: c"signer".as_ptr(),
                ..std::mem::zeroed()
            };
            let item = owned(kmip_item_cosmian_certificate_attributes(&fields));
            assert_eq!(item.children().len(), 24);
            assert_eq!(item.children()[0].value, Value::TextString("signer".into()));
        }
    }
}
