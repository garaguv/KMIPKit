//! What programs ask for most (docs/shortcuts.md): data encrypted and decrypted
//! in one call, an object by its name, a key derived or wrapped with another, a
//! certificate for a request, and whether a server is ready for post-quantum
//! cryptography.
//!
//! Each but the last fills a request that the program declared from its `_INIT`
//! macro, which is then sent, batched or sent without waiting as any other. What
//! the answer has to have is checked by a function of its own, which takes only
//! numbers: a program that decrypts later has the encrypted data in its database,
//! and not in a response.

use std::ffi::{CString, c_char};
use std::mem::offset_of;
use std::ptr::{self, addr_of_mut};
use std::sync::LazyLock;

use kmipkit::client::{EncryptedData, Found, PostQuantumReadiness};
use kmipkit::protocol::Item as _;
use kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::protocol::operations::{
    CertifyRequest, DeriveKeyRequest, GetRequest, ImportRequest, RegisterRequest, WrapMode,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, Mask, StorageStatusMask, Tag,
};
use kmipkit::{Error, Version};

use crate::attributes::kmip_attributes;
use crate::client::{hand_over, kmip_client, place_for};
use crate::convert::{KMIP_DATA_BYTES, get, in_any_version, kmip_data, kmip_id};
use crate::encoded::set;
use crate::envelope::lent;
use crate::generated::certify::kmip_certify_request;
use crate::generated::decrypt::kmip_decrypt_request;
use crate::generated::derive_key::kmip_derive_key_request;
use crate::generated::encrypt::{kmip_encrypt_request, kmip_encrypt_response};
use crate::generated::get::kmip_get_request;
use crate::generated::import::kmip_import_request;
use crate::generated::locate::kmip_locate_request;
use crate::generated::register::kmip_register_request;
use crate::item::{kmip_item, required};
use crate::memory::{self, kmip_buffer, kmip_bytes, kmip_list};
use crate::parameters::known;
use crate::shortcuts::{first, purpose_of, reaching};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// Where data of no bytes is: a null pointer is no data at all.
static NOTHING: u8 = 0;

fn data_of(data: *const u8, len: usize) -> kmip_data {
    kmip_data {
        data: if len == 0 { &raw const NOTHING } else { data },
        len,
        kind: KMIP_DATA_BYTES,
        number: 0,
    }
}

/// The parameters of an authenticated encryption, by its algorithm.
fn aead(algorithm: u32, random_iv: bool) -> Result<CryptographicParameters, Failure> {
    match known(algorithm, "algorithm")? {
        CryptographicAlgorithm::Aes => Ok(CryptographicParameters::aes_gcm(random_iv)),
        CryptographicAlgorithm::ChaCha20Poly1305 => {
            Ok(CryptographicParameters::chacha20_poly1305(random_iv))
        }
        _ => Err(Failure::argument(
            "algorithm is KMIP_CRYPTOGRAPHIC_ALGORITHM_AES, for AES-GCM, or \
             KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305",
        )),
    }
}

/// Fills `request` as Rust's `client.encrypt_aes_gcm(key, data)`, with `algorithm`
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`, or `client.encrypt_chacha20_poly1305(key,
/// data)`, with `KMIP_CRYPTOGRAPHIC_ALGORITHM_CHACHA20POLY1305`: an *Encrypt* of the
/// `data_len` bytes of `data` with `key`, whose nonce the server makes. The
/// `additional_len` bytes of `additional` go with the encrypted data without being
/// encrypted, and are given again to decrypt it; null and 0 for none.
///
/// `parameters` receives the *Cryptographic Parameters*, which the program frees
/// with `kmip_item_free` after the request is sent. The request points to them, and to
/// `key`, `data` and `additional`, which stay the program's until then. `request` comes
/// from `KMIP_ENCRYPT_REQUEST_INIT`.
///
/// The answer has all that decrypting needs (`unique_identifier`, `iv_counter_nonce`,
/// `data` and `authenticated_encryption_tag`), and `kmip_encrypted_check` says whether
/// the server gave it all: ask it before the data is thrown away.
///
/// The data goes to the server, so it is of what fits in a message, and a key is for
/// less than 2^32 of them (NIST SP 800-38D). For more, for files and for what
/// another program opens there is `kmip_envelope_seal`. From 2.0.0 on.
///
/// ```c
/// kmip_encrypt_request encrypt = KMIP_ENCRYPT_REQUEST_INIT;
/// kmip_encrypt_response encrypted = KMIP_ENCRYPT_RESPONSE_INIT;
/// kmip_item *parameters = NULL;
/// kmip_encrypt_request_set_aead(&encrypt, &parameters, KMIP_CRYPTOGRAPHIC_ALGORITHM_AES,
///                               &key, data, data_len, NULL, 0, &error);
/// kmip_encrypt(client, &encrypt, &encrypted, &error);
/// kmip_encrypted_check(encrypted.iv_counter_nonce.len,
///                      encrypted.authenticated_encryption_tag.len,
///                      encrypted.data.len, data_len, &error);
/// kmip_item_free(parameters);
/// ```
///
/// # Safety
/// `request` is a request of the program that starts with its size; `parameters` a place
/// for a pointer; `key` an identifier; `data` and `additional` point to their bytes;
/// `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_encrypt_request_set_aead(
    request: *mut kmip_encrypt_request,
    parameters: *mut *mut kmip_item,
    algorithm: u32,
    key: *const kmip_id,
    data: *const u8,
    data_len: usize,
    additional: *const u8,
    additional_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(parameters)?;
        get::given_id(key, "key")?;
        let made = aead(algorithm, true)?.encode(Tag::CryptographicParameters, Version::LATEST)?;
        // SAFETY: the caller's promises.
        unsafe {
            lent(data, data_len, "data")?;
            lent(additional, additional_len, "additional")?;
            let last = offset_of!(
                kmip_encrypt_request,
                authenticated_encryption_additional_data
            );
            reaching(request, last, size_of::<kmip_bytes>())?;
            hand_over(parameters, made)?;
            let request = &mut *request;
            request.unique_identifier = *key;
            request.cryptographic_parameters = (*parameters).cast_const();
            request.data = data_of(data, data_len);
            if additional_len != 0 {
                request.authenticated_encryption_additional_data = kmip_bytes {
                    data: additional,
                    len: additional_len,
                };
            }
        }
        Ok(())
    })
}

/// Whether the answer to a request of `kmip_encrypt_request_set_aead` has all that
/// decrypting needs, by the bytes of each part: a nonce of 12 (`iv_len`), a tag of 16
/// (`tag_len`) and as many of encrypted data (`encrypted_len`) as were given to encrypt
/// (`data_len`). If not, it fails with `KMIP_STATUS_INVALID_RESPONSE`, and the encrypted
/// data could never be decrypted. From 2.0.0 on.
///
/// # Safety
/// `error` is null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_encrypted_check(
    iv_len: usize,
    tag_len: usize,
    encrypted_len: usize,
    data_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        Ok(EncryptedData::check_answer(
            iv_len,
            tag_len,
            encrypted_len,
            data_len,
        )?)
    })
}

/// Fills `request` as Rust's `client.decrypt_aes_gcm(&encrypted)` or
/// `client.decrypt_chacha20_poly1305(&encrypted)`, by the `algorithm`: a *Decrypt* of
/// what a request of `kmip_encrypt_request_set_aead` gave. `encrypted` is the answer to
/// it, or one that the program fills from `KMIP_ENCRYPT_RESPONSE_INIT` with what it
/// kept: `unique_identifier`, `iv_counter_nonce`, `data` and
/// `authenticated_encryption_tag`. `additional` is what was given to encrypt it.
///
/// If any of them is not the same, the server refuses, and nothing is decrypted.
/// `kmip_decrypted_check` says whether the answer is whole. The rest is as in
/// `kmip_encrypt_request_set_aead`; `encrypted` too stays the program's until the
/// request is sent. A nonce that is not of 12 bytes, or a tag that is not of 16, fails
/// with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
///
/// # Safety
/// As `kmip_encrypt_request_set_aead`; `encrypted` is a response that starts with its
/// size.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_decrypt_request_set_aead(
    request: *mut kmip_decrypt_request,
    parameters: *mut *mut kmip_item,
    algorithm: u32,
    encrypted: *const kmip_encrypt_response,
    additional: *const u8,
    additional_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(parameters)?;
        if encrypted.is_null() {
            return Err(Failure::argument("encrypted is required"));
        }
        // SAFETY: the caller's promise.
        let encrypted: kmip_encrypt_response = unsafe { memory::sized_known(encrypted) }?;
        let (iv, tag) = (
            encrypted.iv_counter_nonce,
            encrypted.authenticated_encryption_tag,
        );
        EncryptedData::check_given(iv.len, tag.len)?;
        get::given_id(&raw const encrypted.unique_identifier, "unique_identifier")?;
        let made = aead(algorithm, false)?.encode(Tag::CryptographicParameters, Version::LATEST)?;
        // SAFETY: the caller's promises.
        unsafe {
            lent(additional, additional_len, "additional")?;
            let last = offset_of!(kmip_decrypt_request, authenticated_encryption_tag);
            reaching(request, last, size_of::<kmip_bytes>())?;
            hand_over(parameters, made)?;
            let request = &mut *request;
            request.unique_identifier = encrypted.unique_identifier;
            request.cryptographic_parameters = (*parameters).cast_const();
            request.data = data_of(encrypted.data.data, encrypted.data.len);
            request.iv_counter_nonce = iv;
            request.authenticated_encryption_tag = tag;
            if additional_len != 0 {
                request.authenticated_encryption_additional_data = kmip_bytes {
                    data: additional,
                    len: additional_len,
                };
            }
        }
        Ok(())
    })
}

/// Whether a nonce of `iv_len` bytes and a tag of `tag_len` are whole, 12 and 16, for
/// who fills a *Decrypt* by hand. If not, it fails with
/// `KMIP_STATUS_INVALID_REQUEST`: a server might take a shorter tag, which is easier
/// to guess. `kmip_decrypt_request_set_aead` asks it. From 2.0.0 on.
///
/// # Safety
/// `error` is null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_decrypt_check(
    iv_len: usize,
    tag_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || Ok(EncryptedData::check_given(iv_len, tag_len)?))
}

/// Whether a request of `kmip_encrypt_request_set_aead` (`encrypts`) or of
/// `kmip_decrypt_request_set_aead`, with the same `algorithm`, still says what they
/// filled, after the program changed it: the same *Cryptographic Parameters*
/// (`parameters`), all the data in one part (`in_parts`: whether it has an *Init
/// Indicator*, a *Final Indicator* or a *Correlation Value*), and a nonce of `iv_len`
/// bytes and a tag of `tag_len`. To encrypt the server makes the nonce, so `iv_len` is 0,
/// and `tag_len` is not looked at. If not, it fails with `KMIP_STATUS_INVALID_REQUEST`.
/// From 2.0.0 on.
///
/// # Safety
/// `parameters` is null or an item of this library; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_aead_check(
    algorithm: u32,
    encrypts: bool,
    parameters: *const kmip_item,
    in_parts: bool,
    iv_len: usize,
    tag_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let its = aead(algorithm, encrypts)?;
        let sent = crate::item::given(parameters)?.map(|item| {
            in_any_version(|version| {
                CryptographicParameters::decode(item, Tag::CryptographicParameters, version)
            })
        });
        let (sent, tag) = (sent.transpose()?, (!encrypts).then_some(tag_len));
        Ok(EncryptedData::check_sent(
            &its,
            sent.as_ref(),
            in_parts,
            iv_len,
            tag,
        )?)
    })
}

/// Whether an answer of `data_len` bytes to a request of
/// `kmip_decrypt_request_set_aead` has all of the `encrypted_len` that were encrypted.
/// If not, it fails with `KMIP_STATUS_INVALID_RESPONSE`. From 2.0.0 on.
///
/// # Safety
/// `error` is null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_decrypted_check(
    data_len: usize,
    encrypted_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        Ok(EncryptedData::check_decrypted(data_len, encrypted_len)?)
    })
}

/// On-line and archived.
static EVERY_STORAGE: LazyLock<u32> = LazyLock::new(|| {
    (StorageStatusMask::ON_LINE_STORAGE | StorageStatusMask::ARCHIVAL_STORAGE).bits()
});

/// Fills `request` as Rust's `client.find_by_name(name)`: a *Locate* of what is named
/// `name`, of any type, on-line or archived. A certificate, or a key of a pair, may
/// have the same name as a key. The name goes in `attributes`
/// (`kmip_attributes_new`), which stays the program's, and which the request points to.
/// `request` comes from `KMIP_LOCATE_REQUEST_INIT`.
///
/// How many there are, `kmip_located_one` says. From 2.0.0 on.
///
/// ```c
/// kmip_locate_request_set_name(&locate, attributes, "backups", &error);
/// kmip_locate(client, &locate, &located, &error);
/// bool one = false;
/// kmip_located_one(located.unique_identifiers.count, located.located_items, &one, &error);
/// if (one) use(&located.unique_identifiers.items[0]);
/// ```
///
/// # Safety
/// `request` is a request of the program that starts with its size; `attributes` a list of
/// the program; `name` a text; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_locate_request_set_name(
    request: *mut kmip_locate_request,
    attributes: *mut kmip_attributes,
    name: *const c_char,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::attributes::{Attribute, Name};

    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            let name = memory::required_text(name).map_err(|failure| failure.at("name"))?;
            let last = offset_of!(kmip_locate_request, attributes);
            reaching(request, last, size_of::<*const kmip_attributes>())?;
            let name = [Attribute::Name(Name::new(name))];
            first(attributes, "attributes", &name)?;
            addr_of_mut!((*request).storage_status_mask).write(&raw const *EVERY_STORAGE);
            addr_of_mut!((*request).attributes).write(attributes.cast_const());
        }
        Ok(())
    })
}

/// Whether the `count` identifiers of an answer to *Locate* are the only object there
/// is: `one` is true only if there is one and the *Located Items* of the answer, or
/// null, do not say that there are more. False with a `count` of 0 is that there is
/// none, and with another that there are several, among which the program chooses. An
/// answer that says that it found some and gives none fails with
/// `KMIP_STATUS_INVALID_RESPONSE`, and `one` is false. From 2.0.0 on.
///
/// # Safety
/// `located_items` is null or points to a number; `one` is a place for a `bool`; `error`
/// null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_located_one(
    count: usize,
    located_items: *const i32,
    one: *mut bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let located = unsafe { located_items.as_ref() }.copied();
        // SAFETY: as above.
        let one = unsafe { one.as_mut() }.ok_or_else(|| Failure::argument("one is required"))?;
        *one = false;
        *one = Found::is_one(count, located)?;
        Ok(())
    })
}

/// What two functions of *Derive Key* do with what each made.
struct Derived {
    request: *mut kmip_derive_key_request,
    attributes: *mut kmip_attributes,
    parameters: *mut *mut kmip_item,
    from: *const kmip_id,
}

impl Derived {
    /// # Safety
    /// As `kmip_derive_key_request_set_aes_hkdf`.
    unsafe fn set(
        &self,
        of: impl FnOnce(kmipkit::protocol::Identifier) -> Result<DeriveKeyRequest, Failure>,
    ) -> Result<(), Failure> {
        let (request, from) = (self.request, self.from);
        place_for(self.parameters)?;
        // Of a binding, which fills the request itself.
        let name = match request.is_null() && from.is_null() {
            true => "a".into(),
            false => get::given_id(from, "from")?,
        };
        let made = of(name)?;
        let parameters =
            (made.derivation_parameters).encode(Tag::DerivationParameters, Version::LATEST)?;
        // SAFETY: the caller's promise.
        unsafe {
            if !request.is_null() {
                let last = offset_of!(kmip_derive_key_request, attributes);
                reaching(request, last, size_of::<*const kmip_attributes>())?;
            }
            first(self.attributes, "attributes", &made.attributes)?;
            hand_over(self.parameters, parameters)?;
            if !request.is_null() {
                let request = &mut *request;
                request.object_type = made.object_type.value();
                request.unique_identifiers = kmip_list {
                    items: from,
                    count: 1,
                };
                request.derivation_method = made.derivation_method.value();
                request.derivation_parameters = (*self.parameters).cast_const();
                request.attributes = self.attributes.cast_const();
            }
        }
        Ok(())
    }
}

/// `KMIP_HASHING_ALGORITHM_*`, or 0 for the one of the library.
fn hash_of(hash: u32) -> Result<Option<HashingAlgorithm>, Failure> {
    match hash {
        0 => Ok(None),
        hash => known(hash, "hash").map(Some),
    }
}

/// Fills `request` as Rust's `client.derive_aes_key_hkdf(from, length, purpose, salt,
/// info, hash)`: a *Derive Key* of an AES key of 128, 192 or 256 bits (`length`) for
/// `purpose`, `KMIP_KEY_PURPOSE_ENCRYPT` or `KMIP_KEY_PURPOSE_WRAP`, with HKDF (RFC 5869)
/// from `from`, a key or a secret of the server that is for *Derive Key*. `salt` and
/// `info` may be null and 0; `info` says what this key is for, so that another gives
/// another key. `hash` is a `KMIP_HASHING_ALGORITHM_*`, or 0 for SHA-256.
///
/// What it says of the key goes first in `attributes` (`kmip_attributes_new`), to which
/// the program adds the rest and which it frees. `parameters` receives the *Derivation
/// Parameters*, which it frees with `kmip_item_free`. The request points to both, and to
/// `from`, until it is sent. It comes from `KMIP_DERIVE_KEY_REQUEST_INIT`, or is null:
/// then only the two are filled, and `from` may be null.
///
/// The server decides whether the key may be taken out of it;
/// `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
/// wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
///
/// Another length or purpose, SHA-1, and a hash that KMIP has no HMAC with fail with
/// `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size; `attributes` a
/// list of the program; `parameters` a place for a pointer; `from` an identifier; `salt`
/// and `info` point to their bytes; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_derive_key_request_set_aes_hkdf(
    request: *mut kmip_derive_key_request,
    attributes: *mut kmip_attributes,
    parameters: *mut *mut kmip_item,
    from: *const kmip_id,
    length: i32,
    purpose: u32,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    hash: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let (purpose, hash) = (purpose_of(purpose)?, hash_of(hash)?);
        let into = Derived {
            request,
            attributes,
            parameters,
            from,
        };
        // SAFETY: the caller's promises.
        unsafe {
            let salt = lent(salt, salt_len, "salt")?;
            let info = lent(info, info_len, "info")?;
            into.set(|from| {
                let made = DeriveKeyRequest::aes_hkdf(from, length, purpose, salt, info, hash);
                Ok(made.map_err(Error::InvalidRequest)?)
            })
        }
    })
}

/// Fills `request` as Rust's `client.derive_aes_key_pbkdf2(password, length, purpose,
/// salt, iterations, hash)`: a *Derive Key* of an AES key with PBKDF2 (RFC 8018) from a
/// password that the server has as the *Secret Data* `password`, for *Derive Key*: KMIP
/// takes an object, and not the text. `salt` is of 16 bytes or more, at random, and is
/// kept to derive the same key again. `iterations` is 0 for 600,000, and `hash` 0 for
/// SHA-256. The rest is as in `kmip_derive_key_request_set_aes_hkdf`.
///
/// WARNING: with fewer iterations than today's advice, 600,000 with SHA-256, a password
/// is guessed sooner. Say another number only for a key that was derived with it.
///
/// A shorter salt, and less than 1,000 iterations (NIST SP 800-132), fail with
/// `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0 on.
///
/// # Safety
/// As `kmip_derive_key_request_set_aes_hkdf`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_derive_key_request_set_aes_pbkdf2(
    request: *mut kmip_derive_key_request,
    attributes: *mut kmip_attributes,
    parameters: *mut *mut kmip_item,
    password: *const kmip_id,
    length: i32,
    purpose: u32,
    salt: *const u8,
    salt_len: usize,
    iterations: i32,
    hash: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let (purpose, hash) = (purpose_of(purpose)?, hash_of(hash)?);
        let rounds = (iterations != 0).then_some(iterations);
        let into = Derived {
            request,
            attributes,
            parameters,
            from: password,
        };
        // SAFETY: the caller's promises.
        unsafe {
            let salt = lent(salt, salt_len, "salt")?;
            into.set(|from| {
                let made = DeriveKeyRequest::aes_pbkdf2(from, length, purpose, salt, rounds, hash);
                Ok(made.map_err(Error::InvalidRequest)?)
            })
        }
    })
}

/// AES Key Wrap with padding (RFC 5649), which takes a key of any size, and is what
/// `kmip_create_request_set_aes_key` gives a key to wrap.
pub const KMIP_WRAP_MODE_PADDED: u32 = 0;
/// AES Key Wrap (RFC 3394), which takes a key of 16 bytes or more, in eights.
pub const KMIP_WRAP_MODE_UNPADDED: u32 = 1;
/// It is not said, and the server takes what the wrapping key says: for a key that is not
/// of AES, or a server that refuses the other two.
pub const KMIP_WRAP_MODE_OF_THE_KEY: u32 = 2;

fn mode_of(how: u32) -> Result<WrapMode, Failure> {
    Ok(match how {
        KMIP_WRAP_MODE_PADDED => WrapMode::Padded,
        KMIP_WRAP_MODE_UNPADDED => WrapMode::Unpadded,
        KMIP_WRAP_MODE_OF_THE_KEY => WrapMode::OfTheKey,
        _ => return Err(Failure::argument("how is not one of KMIP_WRAP_MODE_*")),
    })
}

/// Fills `request` as Rust's `client.get_wrapped_key(key, wrapping_key, how)`: a *Get* of
/// `key` wrapped with `wrapping_key`, both of the server, alone (*No Encoding*). `how` is
/// `KMIP_WRAP_MODE_PADDED`, which is what a key made to wrap has, or another of
/// `KMIP_WRAP_MODE_*`; a server refuses a way that the wrapping key does not say in its
/// *Cryptographic Parameters*.
///
/// `specification` receives the *Key Wrapping Specification*, which the program frees
/// with `kmip_item_free` after the request is sent. `request` comes from
/// `KMIP_GET_REQUEST_INIT`, or is null: then only that is filled, and `key` may be null.
///
/// `kmip_object_wrapped_key` reads the answer: use it, since a server may give the key
/// in clear. From 2.0.0 on.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size;
/// `specification` a place for a pointer; `key` and `wrapping_key` identifiers; `error`
/// null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_get_request_set_wrapped(
    request: *mut kmip_get_request,
    specification: *mut *mut kmip_item,
    key: *const kmip_id,
    wrapping_key: *const kmip_id,
    how: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(specification)?;
        let how = mode_of(how)?;
        let with = get::given_id(wrapping_key, "wrapping_key")?;
        if !request.is_null() {
            get::given_id(key, "key")?;
        }
        let made = GetRequest::wrapped("a", with, how).key_wrapping_specification;
        let made = made.expect("asked for wrapped");
        let made = in_any_version(|version| made.encode(Tag::KeyWrappingSpecification, version))?;
        // SAFETY: the caller's promises.
        unsafe {
            if !request.is_null() {
                let last = offset_of!(kmip_get_request, key_wrapping_specification);
                reaching(request, last, size_of::<*const kmip_item>())?;
            }
            hand_over(specification, made)?;
            if !request.is_null() {
                (*request).unique_identifier = *key;
                (*request).key_wrapping_specification = (*specification).cast_const();
            }
        }
        Ok(())
    })
}

/// The bytes of a key that came wrapped alone with `wrapping_key`, from the `object` of
/// the answer to a request of `kmip_get_request_set_wrapped`, with the same `how`. `out` is freed with
/// `kmip_buffer_free`. If the key is in clear, or if the server says that it wrapped it
/// another way or with another key, it fails with `KMIP_STATUS_INVALID_RESPONSE`. From
/// 2.0.0 on.
///
/// # Safety
/// `object` is an item of this library; `wrapping_key` an identifier; `out` a buffer from
/// `KMIP_BUFFER_INIT`; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_object_wrapped_key(
    object: *const kmip_item,
    wrapping_key: *const kmip_id,
    how: u32,
    out: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = required(object).map_err(|failure| failure.at("object"))?;
        let with = get::given_id(wrapping_key, "wrapping_key")?;
        let how = mode_of(how)?;
        if out.is_null() {
            return Err(Failure::argument("out is required"));
        }
        let object = in_any_version(|version| ManagedObject::decode(item, version))?;
        // SAFETY: the caller's promise.
        unsafe { kmip_buffer::give(out, object.wrapped_key(&with, how)?) }
    })
}

/// Fills `request` as Rust's `client.register_wrapped_key(algorithm, length, wrapped,
/// wrapping_key, usage, how)`: a *Register* of a symmetric key of `algorithm`
/// (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) and `length` bits that came wrapped, alone, with
/// `wrapping_key` of the server: what `kmip_object_wrapped_key` gives, or another
/// program. `how` it was wrapped is one of `KMIP_WRAP_MODE_*`.
/// The rest is as in `kmip_register_request_set_symmetric_key`.
///
/// The server decides whether the key may be taken out of it;
/// `kmip_attributes_add_boolean(attributes, KMIP_TAG_SENSITIVE, true)` lets it out only
/// wrapped, and `KMIP_TAG_EXTRACTABLE` with `false` never.
///
/// Bytes that are not longer than the key, which may be in clear, an algorithm that is
/// not of a symmetric key, and a length that it has not, fail with
/// `KMIP_STATUS_CONFIGURATION`; no usage, with `KMIP_STATUS_INVALID_REQUEST`. From 2.0.0
/// on.
///
/// # Safety
/// As `kmip_register_request_set_symmetric_key`; `wrapping_key` is an identifier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_wrapped_key(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    algorithm: u32,
    length: i32,
    wrapped: *const u8,
    wrapped_len: usize,
    wrapping_key: *const kmip_id,
    usage: u32,
    how: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let wrapped = unsafe { lent(wrapped, wrapped_len, "wrapped") }?;
        let algorithm = known(algorithm, "algorithm")?;
        let with = get::given_id(wrapping_key, "wrapping_key")?;
        let usage = CryptographicUsageMask::from_bits(usage);
        let how = mode_of(how)?;
        let made = RegisterRequest::wrapped_key(algorithm, length, wrapped, with, usage, how)?;
        // SAFETY: the caller's promises.
        unsafe { set(request, attributes, object, &made) }
    })
}

/// Fills `request` as Rust's `client.import_wrapped_key(id, algorithm, length, wrapped,
/// wrapping_key, usage, how)`: an *Import* of the key of
/// `kmip_register_request_set_wrapped_key`, with the identifier `id`, which the server
/// has to unwrap before it stores it (*Key Wrap Type* *Not Wrapped*). `request` comes from
/// `KMIP_IMPORT_REQUEST_INIT`, and is not null. The rest is as there. From 2.0.0 on.
///
/// # Safety
/// As `kmip_register_request_set_wrapped_key`; `id` is an identifier, which the request
/// takes as it is.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_import_request_set_wrapped_key(
    request: *mut kmip_import_request,
    attributes: *mut kmip_attributes,
    object: *mut *mut kmip_item,
    id: *const kmip_id,
    algorithm: u32,
    length: i32,
    wrapped: *const u8,
    wrapped_len: usize,
    wrapping_key: *const kmip_id,
    usage: u32,
    how: u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        let wrapped = unsafe { lent(wrapped, wrapped_len, "wrapped") }?;
        let algorithm = known(algorithm, "algorithm")?;
        let with = get::given_id(wrapping_key, "wrapping_key")?;
        let name = get::given_id(id, "id")?;
        let usage = CryptographicUsageMask::from_bits(usage);
        let how = mode_of(how)?;
        let made = ImportRequest::wrapped_key(name, algorithm, length, wrapped, with, usage, how)?;
        // SAFETY: the caller's promises.
        unsafe {
            let last = offset_of!(kmip_import_request, object);
            reaching(request, last, size_of::<*const kmip_item>())?;
            let stored = RegisterRequest::new(made.object_type, made.object)
                .with(|stored| stored.attributes = made.attributes);
            set(ptr::null_mut(), attributes, object, &stored)?;
            let request = &mut *request;
            request.unique_identifier = *id;
            request.object_type = made.object_type.value();
            request.key_wrap_type = made.key_wrap_type.map_or(0, |of| of.value());
            request.attributes = attributes.cast_const();
            request.object = (*object).cast_const();
        }
        Ok(())
    })
}

/// Fills `request` as Rust's `client.certify_csr(csr)`: a *Certify* of the certificate
/// request (CSR, PKCS#10) that the `csr_len` bytes of `csr` have in PEM or DER, as a file
/// has it. It is sent in DER, which `der` receives, to free with `kmip_buffer_free` after
/// the request is sent. `request` comes from `KMIP_CERTIFY_REQUEST_INIT`, or is null: then
/// only `der` is filled, and the request has the *Certificate Request Type*
/// `KMIP_CERTIFICATE_REQUEST_TYPE_PKCS_10`.
///
/// Bytes with no request, or with more than one, fail with `KMIP_STATUS_CONFIGURATION`.
/// The answer has the identifier of the certificate, which `kmip_get` gives and
/// `kmip_item_to_pem` writes. From 2.0.0 on.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size; `der` a buffer
/// from `KMIP_BUFFER_INIT`; `csr` points to `csr_len` bytes; `error` null or a place for
/// an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_certify_request_set_csr(
    request: *mut kmip_certify_request,
    der: *mut kmip_buffer,
    csr: *const u8,
    csr_len: usize,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises.
        unsafe {
            let made = CertifyRequest::csr(lent(csr, csr_len, "csr")?)?;
            if der.is_null() {
                return Err(Failure::argument("der is required"));
            }
            if !request.is_null() {
                let last = offset_of!(kmip_certify_request, certificate_request_value);
                reaching(request, last, size_of::<kmip_bytes>())?;
            }
            let value = made.certificate_request_value.unwrap_or_default();
            kmip_buffer::give(der, value)?;
            if !request.is_null() {
                let kind = made.certificate_request_type.map_or(0, |of| of.value());
                (*request).certificate_request_type = kind;
                (*request).certificate_request_value = kmip_bytes {
                    data: (*der).data,
                    len: (*der).len,
                };
            }
        }
        Ok(())
    })
}

/// Whether a server is ready for post-quantum cryptography, as far as it says so
/// (`kmip_post_quantum_readiness`). Freed with `kmip_readiness_free`.
pub struct kmip_readiness {
    readiness: PostQuantumReadiness,
    explanation: CString,
}

impl kmip_readiness {
    pub(crate) fn new(readiness: PostQuantumReadiness) -> kmip_readiness {
        kmip_readiness {
            explanation: memory::c_string(&readiness.explanation),
            readiness,
        }
    }
}

/// The server does not say it, so it is not known.
pub const KMIP_READINESS_NOT_KNOWN: u32 = 0;
/// It is.
pub const KMIP_READINESS_YES: u32 = 1;
/// It is not.
pub const KMIP_READINESS_NO: u32 = 2;

/// All of the three that follow: no if one is not, and not known if one is not known
/// and none is no.
pub const KMIP_READINESS_OF_ALL: u32 = 0;
/// This connection agreed on its keys with a post-quantum group: what goes through it
/// now is safe from who records it to open it later.
pub const KMIP_READINESS_OF_CONNECTION: u32 = 1;
/// The server says that it is quantum safe: its *Quantum Safe Capability*, or the
/// profile *Quantum Safe Server*.
pub const KMIP_READINESS_OF_SERVER: u32 = 2;
/// It can agree on a secret with ML-KEM and the like: *Encapsulate* and *Decapsulate*,
/// of KMIP 3.0.
pub const KMIP_READINESS_OF_ENCAPSULATION: u32 = 3;

/// Whether the server is ready for post-quantum cryptography, as Rust's
/// `client.post_quantum_readiness()`: what it says in *Query*, and what TLS agreed on for
/// this connection. What it does not say is not known, and the answer says so.
/// `readiness` receives it, to free with `kmip_readiness_free`. A refusal of *Query* is
/// the error of that call. From 2.0.0 on.
///
/// ```c
/// kmip_readiness *readiness = NULL;
/// if (kmip_post_quantum_readiness(client, &readiness, &error) == KMIP_STATUS_OK) {
///     printf("%s\n", kmip_readiness_explanation(readiness));
/// }
/// kmip_readiness_free(readiness);
/// ```
///
/// # Safety
/// `client` is a client of the program; `readiness` a place for a pointer; `error` null or
/// a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_post_quantum_readiness(
    client: *mut kmip_client,
    readiness: *mut *mut kmip_readiness,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        place_for(readiness)?;
        // SAFETY: the caller's promise.
        let client = unsafe { kmip_client::of(client) }?;
        let found = client.post_quantum_readiness()?;
        hand_over(readiness, kmip_readiness::new(found))
    })
}

/// One of the answers: `KMIP_READINESS_YES`, `_NO` or `_NOT_KNOWN`, for a
/// `KMIP_READINESS_OF_*`. Not known if `readiness` is null or `of` is another number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_readiness_answer(readiness: *const kmip_readiness, of: u32) -> u32 {
    guard_value(KMIP_READINESS_NOT_KNOWN, || {
        // SAFETY: null, or one of this library that is alive (kmipkit.h).
        let readiness = unsafe { readiness.as_ref() }.map(|own| &own.readiness);
        let answer = readiness.and_then(|own| match of {
            KMIP_READINESS_OF_ALL => own.ready,
            KMIP_READINESS_OF_CONNECTION => own.connection,
            KMIP_READINESS_OF_SERVER => own.server,
            KMIP_READINESS_OF_ENCAPSULATION => own.encapsulation,
            _ => None,
        });
        match answer {
            None => KMIP_READINESS_NOT_KNOWN,
            Some(true) => KMIP_READINESS_YES,
            Some(false) => KMIP_READINESS_NO,
        }
    })
}

/// The same in plain words, for people. Null if `readiness` is null. It lives as long as
/// `readiness`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_readiness_explanation(
    readiness: *const kmip_readiness,
) -> *const c_char {
    guard_value(ptr::null(), || {
        // SAFETY: null, or one of this library that is alive (kmipkit.h).
        let readiness = unsafe { readiness.as_ref() };
        readiness.map_or(ptr::null(), |own| own.explanation.as_ptr())
    })
}

/// Frees what `kmip_post_quantum_readiness` gave. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_readiness_free(readiness: *mut kmip_readiness) {
    guard_void(|| {
        if !readiness.is_null() {
            // SAFETY: one of this library, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(readiness) });
        }
    })
}
