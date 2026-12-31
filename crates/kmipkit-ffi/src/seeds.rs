//! A post-quantum private key by its seed (docs/shortcuts.md), and what says for how
//! many years a key has to protect.
//!
//! The seed is the private key: the copies made of it here are erased, and no error says
//! it.

use std::mem::offset_of;
use std::ptr;

use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{ImportRequest, RegisterRequest};
use kmipkit::spec::{CryptographicUsageMask, Enumeration, KeyFormatType, Mask};
use kmipkit::{Error, Version};

use crate::attributes::kmip_attributes;
use crate::convert::{get, in_any_version, kmip_id};
use crate::encoded::set;
use crate::envelope::lent;
use crate::generated::get::kmip_get_request;
use crate::generated::import::kmip_import_request;
use crate::generated::register::kmip_register_request;
use crate::item::{kmip_item, required};
use crate::memory::kmip_buffer;
use crate::parameters::known;
use crate::shortcuts::reaching;
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// Fills `request` as Rust's `client.register_private_key_seed(algorithm, seed, usage)`: a
/// *Register* of the private key of ML-DSA or ML-KEM that the `seed_len` bytes of `seed`
/// make, in the format *Seed Private Key*. The seed is of 32
/// bytes for ML-DSA, and of 64 for ML-KEM, *d* and then *z*, and is copied into `object`, which
/// `kmip_item_free` erases. The rest is as in `kmip_register_request_set_symmetric_key`.
/// KMIP 3.0.
///
/// WARNING: the seed is the private key.
///
/// The server decides whether the key may be taken out of it;
/// `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
/// wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
///
/// Another algorithm, a seed of another size, and no usage fail with
/// `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`; `seed` points to `seed_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_private_key_seed(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    algorithm: u32,
    seed: *const u8,
    seed_len: usize,
    usage: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            let seed = lent(seed, seed_len, "seed")?;
            let usage = CryptographicUsageMask::from_bits(usage);
            let algorithm = known(algorithm, "algorithm")?;
            let made = RegisterRequest::private_key_seed(algorithm, seed, usage)?;
            set(request, attributes, object, &made)
        }
    })
}

/// Fills `request` as Rust's `client.import_private_key_seed(id, algorithm, seed, usage)`: an
/// *Import* of the key of `kmip_register_request_set_private_key_seed`, with the identifier
/// `id`, which the request takes as it is. `request` comes from `KMIP_IMPORT_REQUEST_INIT`,
/// and is not null. The rest is as there. From 2.0.0 on.
///
/// # Safety
/// As `kmip_register_request_set_private_key_seed`; `id` is an identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_import_request_set_private_key_seed(
    request: *mut kmip_import_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    id: *const kmip_id,
    algorithm: u32,
    seed: *const u8,
    seed_len: usize,
    usage: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let name = get::given_id(id, "id")?;
        // SAFETY: the caller's promises.
        unsafe {
            let seed = lent(seed, seed_len, "seed")?;
            let usage = CryptographicUsageMask::from_bits(usage);
            let algorithm = known(algorithm, "algorithm")?;
            let made = ImportRequest::private_key_seed(name, algorithm, seed, usage)?;
            let last = offset_of!(kmip_import_request, object);
            reaching(request, last, size_of::<*const kmip_item>())?;
            let stored = RegisterRequest {
                object_type: made.object_type,
                attributes: made.attributes,
                object: made.object,
                protection_storage_masks: None,
            };
            set(ptr::null_mut(), attributes, object, &stored)?;
            let request = &mut *request;
            request.unique_identifier = *id;
            request.object_type = made.object_type.value();
            request.attributes = attributes.cast_const();
            request.object = (*object).cast_const();
        }
        Ok(())
    })
}

/// Fills `request` as Rust's `client.get_private_key_seed(key)`: a *Get* of the private key
/// `key` in the format that has its seed, *Seed Private Key*. `request` comes from
/// `KMIP_GET_REQUEST_INIT`. `kmip_object_private_key_seed` reads the answer. KMIP 3.0.
///
/// WARNING: the seed is the private key: once it is out, the server protects it no more.
/// From 2.0.0 on.
///
/// # Safety
/// `request` is a request of the program that starts with its size; `key` an identifier;
/// `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_get_request_set_private_key_seed(
    request: *mut kmip_get_request,
    key: *const kmip_id,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        get::given_id(key, "key")?;
        // SAFETY: the caller's promises.
        unsafe {
            let last = offset_of!(kmip_get_request, key_format_type);
            reaching(request, last, size_of::<u32>())?;
            (*request).unique_identifier = *key;
            (*request).key_format_type = KeyFormatType::SeedPrivateKey.value();
        }
        Ok(())
    })
}

/// The seed of a private key, from the `object` of the answer to a request of
/// `kmip_get_request_set_private_key_seed`: `seed` receives it, to free with
/// `kmip_buffer_free`, which erases it. If the server gave the key without its seed, which
/// KMIP lets it do, it goes well and `seed` stays empty (`data` null). An object in another
/// format fails with `KMIP_STATUS_INVALID_RESPONSE`. From 2.0.0 on.
///
/// # Safety
/// `object` is an item of this library; `seed` a buffer from `KMIP_BUFFER_INIT`; `error`
/// null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_object_private_key_seed(
    object: *const kmip_item,
    seed: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(object).map_err(|failure| failure.at("object"))?;
        if seed.is_null() {
            return Err(Failure::argument("seed is required"));
        }
        let object = in_any_version(|version| ManagedObject::decode(item, version))?;
        let found = object.private_key_seed().map_err(Error::InvalidResponse)?;
        match found {
            // SAFETY: the caller's promise.
            Some(found) => unsafe { kmip_buffer::give(seed, found.to_vec()) },
            None => Ok(()),
        }
    })
}

/// Adds what says that a key has to protect for `years`, 1 to 136, and how well (`level`,
/// `KMIP_PROTECTION_LEVEL_*`), also against a quantum computer: the attributes *Protection
/// Period*, *Protection Level* and *Quantum Safe*, as Rust's `.protected_for(years, level)`.
/// Each takes the place of the one that is in the list. A year is of 365.25 days.
///
/// KMIP does not say what the server does with them: it may refuse an algorithm that does
/// not reach, or only keep them. The *NIST Security Category* of KMIP 3.0 is not among them:
/// it is a fact of the algorithm, which the server may set. A program that has to say it
/// writes `kmip_attributes_add_integer(attributes, KMIP_TAG_NIST_SECURITY_CATEGORY, 5)`.
///
/// Another number of years fails with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
///
/// # Safety
/// `attributes` is a list of the program; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_attributes_add_protection(
    attributes: *mut kmip_attributes,
    years: i32,
    level: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let made = Attribute::protection(years, known(level, "level")?)?;
        // SAFETY: the caller's promise.
        let list = unsafe { attributes.as_mut() }
            .ok_or_else(|| Failure::argument("attributes is required: kmip_attributes_new"))?;
        for attribute in made {
            list.say(attribute.encode(Version::LATEST)?);
        }
        Ok(())
    })
}
