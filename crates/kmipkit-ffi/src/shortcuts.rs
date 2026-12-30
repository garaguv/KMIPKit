//! The shortcuts of the Rust client that fill a request with more than the
//! values they are given (docs/shortcuts.md): `client.create_aes_key(256)`
//! is a *Create* of a *Symmetric Key* whose attributes say AES and 256
//! bits. In C each fills a request the program declared from its `_INIT`
//! macro, which is then sent, batched or sent without waiting as any other
//! (`kmip_create`, `kmip_batch_add_create`, `kmip_async_create`).
//!
//! The attributes the shortcut adds go into a list of the program
//! (`kmip_attributes_new`), which the request then points to, and to which
//! the program adds the rest (`kmip_attributes_add_name`,
//! `kmip_attributes_add_usage`...): the list belongs to the program, which
//! frees it after the request is sent.
//!
//! The shortcuts that only copy their arguments into fields
//! (`client.encrypt(id, data)`) have no function: in C they are the fields
//! of the request.

use std::ffi::c_char;
use std::mem::offset_of;
use std::ptr::addr_of_mut;

use kmipkit::spec::{CryptographicAlgorithm, Enumeration, ObjectType, Tag};
use kmipkit::ttlv::{Ttlv, Value};

use crate::attributes::kmip_attributes;
use crate::client::kmip_client;
use crate::convert::kmip_id;
use crate::generated::create::kmip_create_request;
use crate::generated::create_key_pair::kmip_create_key_pair_request;
use crate::generated::destroy::kmip_destroy_response;
use crate::generated::register::kmip_register_request;
use crate::item::kmip_item;
use crate::memory::{check_size, kmip_buffer, kmip_bytes};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// Checks that the program's request reaches past the field at `offset` of
/// `width` bytes: it was declared from its `_INIT` macro, with a header that
/// has the field.
///
/// # Safety
/// `request` is null or points to a structure whose first field is its size.
unsafe fn reaching<T>(request: *mut T, offset: usize, width: usize) -> Result<(), Failure> {
    // SAFETY: the caller's promise.
    unsafe { check_size(request.cast_const(), offset + width) }.map(drop)
}

/// Puts the algorithm and the length of a new key first in `attributes`,
/// before what the program added already, as `create_symmetric_key` and
/// `create_key_pair` do in Rust.
///
/// # Safety
/// `attributes` is null or a list of the program.
unsafe fn algorithm_and_length(
    attributes: *mut kmip_attributes,
    algorithm: u32,
    length: i32,
) -> Result<(), Failure> {
    if attributes.is_null() {
        return Err(Failure::argument(
            "attributes is required: kmip_attributes_new",
        ));
    }
    if algorithm == 0 {
        return Err(Failure::argument(
            "algorithm is required: a KMIP_CRYPTOGRAPHIC_ALGORITHM_*",
        ));
    }
    // SAFETY: a list of the program (above).
    let attributes = unsafe { &mut *attributes };
    attributes.put_first(vec![
        Ttlv::new(Tag::CryptographicAlgorithm, Value::Enumeration(algorithm)),
        Ttlv::new(Tag::CryptographicLength, Value::Integer(length)),
    ]);
    Ok(())
}

/// Fills `request` as Rust's `client.create_symmetric_key(algorithm,
/// length)`: a *Create* of a *Symmetric Key* (`object_type`), whose
/// attributes are those of `attributes` with, put first, *Cryptographic
/// Algorithm* `algorithm` (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`) and
/// *Cryptographic Length* `length` in bits. `request->attributes` then
/// points to `attributes`, which stays the program's: it adds the name and
/// the usage (`kmip_attributes_add_name`, `kmip_attributes_add_usage`) and
/// frees it after the request is sent.
///
/// `request` comes from `KMIP_CREATE_REQUEST_INIT`. Fails with
/// `KMIP_STATUS_INVALID_ARGUMENT` if it does not, or if `attributes` is
/// null or `algorithm` 0.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size;
/// `attributes` null or a list of the program; `error` null or a place for
/// an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_create_request_set_symmetric_key(
    request: *mut kmip_create_request,
    attributes: *mut kmip_attributes,
    algorithm: u32,
    length: i32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            reaching(
                request,
                offset_of!(kmip_create_request, attributes),
                size_of::<*const kmip_attributes>(),
            )?;
            algorithm_and_length(attributes, algorithm, length)?;
            addr_of_mut!((*request).object_type).write(ObjectType::SymmetricKey.value());
            addr_of_mut!((*request).attributes).write(attributes.cast_const());
        }
        Ok(())
    })
}

/// Fills `request` as Rust's `client.create_aes_key(length)`:
/// `kmip_create_request_set_symmetric_key` with
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_AES`. `length` is 128, 192 or 256.
///
/// ```c
/// kmip_attributes *attributes = kmip_attributes_new();
/// kmip_create_request create = KMIP_CREATE_REQUEST_INIT;
/// kmip_create_request_set_aes_key(&create, attributes, 256, &error);
/// kmip_attributes_add_name(attributes, "backups", 0);
/// kmip_attributes_add_usage(attributes, KMIP_CRYPTOGRAPHIC_USAGE_MASK_ENCRYPT |
///                                       KMIP_CRYPTOGRAPHIC_USAGE_MASK_DECRYPT);
/// kmip_create(client, &create, &created, &error);
/// kmip_attributes_free(attributes);
/// ```
///
/// # Safety
/// As `kmip_create_request_set_symmetric_key`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_create_request_set_aes_key(
    request: *mut kmip_create_request,
    attributes: *mut kmip_attributes,
    length: i32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    // SAFETY: the caller's promise.
    unsafe {
        kmip_create_request_set_symmetric_key(
            request,
            attributes,
            CryptographicAlgorithm::Aes.value(),
            length,
            error,
        )
    }
}

/// Fills `request` as Rust's `client.create_key_pair(algorithm, length)`:
/// a *Create Key Pair* whose common attributes (for both keys) are those of
/// `common_attributes` with, put first, *Cryptographic Algorithm*
/// `algorithm` (`KMIP_CRYPTOGRAPHIC_ALGORITHM_RSA`...) and *Cryptographic
/// Length* `length`. `request->common_attributes` then points to
/// `common_attributes`, which stays the program's. What each key may be
/// used for goes in lists of their own, `private_key_attributes` and
/// `public_key_attributes` (`kmip_attributes_add_usage`): Rust's
/// `.usage(private, public)`.
///
/// `request` comes from `KMIP_CREATE_KEY_PAIR_REQUEST_INIT`. Fails with
/// `KMIP_STATUS_INVALID_ARGUMENT` if it does not, or if
/// `common_attributes` is null or `algorithm` 0.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size;
/// `common_attributes` null or a list of the program; `error` null or a
/// place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_create_key_pair_request_set_algorithm(
    request: *mut kmip_create_key_pair_request,
    common_attributes: *mut kmip_attributes,
    algorithm: u32,
    length: i32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            reaching(
                request,
                offset_of!(kmip_create_key_pair_request, common_attributes),
                size_of::<*const kmip_attributes>(),
            )?;
            algorithm_and_length(common_attributes, algorithm, length)?;
            addr_of_mut!((*request).common_attributes).write(common_attributes.cast_const());
        }
        Ok(())
    })
}

/// Fills `request` as Rust's `client.register(object)`: a *Register* of
/// `object` (`kmip_item_symmetric_key`, `kmip_item_certificate`...), whose
/// *Object Type* is that of the object (`kmip_item_object_type`), with the
/// attributes of `attributes` (the name and the usage are added to it with
/// `kmip_attributes_add_name` and `kmip_attributes_add_usage`; null leaves
/// `request->attributes` as it was). The object and the list stay the
/// program's, which frees them after the request is sent.
///
/// `request` comes from `KMIP_REGISTER_REQUEST_INIT`. Fails with
/// `KMIP_STATUS_INVALID_ARGUMENT` if it does not, or if `object` is null
/// or not a managed object.
///
/// # Safety
/// `request` is null or a request of the program that starts with its size;
/// `attributes` null or a list of the program; `object` null or an item of
/// this library; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_register_request_set_object(
    request: *mut kmip_register_request,
    attributes: *mut kmip_attributes,
    object: *const kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promise.
        unsafe {
            reaching(
                request,
                offset_of!(kmip_register_request, object),
                size_of::<*const kmip_item>(),
            )?;
            let object_type = crate::structures::kmip_item_object_type(object);
            if object_type == 0 {
                return Err(Failure::argument(
                    "object is required: a managed object (kmip_item_symmetric_key...)",
                ));
            }
            addr_of_mut!((*request).object_type).write(object_type);
            if !attributes.is_null() {
                addr_of_mut!((*request).attributes).write(attributes.cast_const());
            }
            addr_of_mut!((*request).object).write(object);
        }
        Ok(())
    })
}

/// Revokes the object `unique_identifier` if it is Active, then destroys
/// it: Rust's `client.retire(id, reason)`, a convenience of this library
/// over standard operations, not an operation of KMIP. KMIP destroys an
/// object only in the Pre-Active or Deactivated state (KMIP 2.1, section
/// 6.1.15), and a Compromised one becomes Destroyed Compromised (the state
/// model, section 4.57), so an Active object must be revoked first; and a
/// server may refuse to revoke an object that is not Active (Cosmian KMS
/// 5.30.0 refuses it for a Pre-Active one, unless the reason is a
/// compromise). So it sends, in this order, each in a message of its own:
///
/// 1. *Get Attributes* of the object's *State*, unless `state` gives it
///    (`KMIP_STATE_*`; 0: read it). Only the state is read: an attribute
///    of the answer that cannot be read is set aside
///    (`KMIP_UNREADABLE_ATTRIBUTES_KEEP`) whatever the options say;
/// 2. only if the state is *Active*, *Revoke* with `reason`
///    (`kmip_item_revocation_reason`); in KMIP 3.0, where *Revoke* always
///    makes the object Compromised (section 6.1.51), *Deactivate* unless
///    `reason` is a compromise, with the message of `reason` or the name of
///    its code;
/// 3. *Destroy*, whose response fills `response`, from
///    `KMIP_DESTROY_RESPONSE_INIT` and freed with `kmip_response_free`.
///
/// An object whose state the server does not give is destroyed without
/// revoking it. The first request that fails ends the call with its error,
/// and what was done stays done. `reason` stays the caller's.
///
/// ```c
/// kmip_item *reason =
///     kmip_item_revocation_reason(KMIP_REVOCATION_REASON_CODE_CESSATION_OF_OPERATION, NULL);
/// kmip_destroy_response destroyed = KMIP_DESTROY_RESPONSE_INIT;
/// kmip_retire(client, &created.unique_identifier, reason, 0, &destroyed, &error);
/// kmip_response_free(&destroyed);
/// kmip_item_free(reason);
/// ```
///
/// The object is named to the server as `unique_identifier` says, by its text
/// or, in KMIP 3.0, by a *Reference* or a *Name*. A place in a batch
/// (`KMIP_ID_PLACEHOLDER`, `KMIP_ID_INDEX`) names nothing in a message of its
/// own: it fails with `KMIP_STATUS_INVALID_REQUEST`, and nothing is sent.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if
/// `client`, `unique_identifier` or `reason` is null, `unique_identifier` has
/// no text, `reason` is not a *Revocation Reason*, or `response` does not come
/// from its `_INIT` macro.
///
/// # Safety
/// `client` is null or a client of the caller; `unique_identifier` null or
/// an identifier; `reason` null or an item of this library; `response` null or a
/// response of the caller that starts with its size; `error` null or a
/// place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_retire(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    reason: *const kmip_item,
    state: u32,
    response: *mut kmip_destroy_response,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::protocol::attributes::RevocationReason;
    use kmipkit::protocol::{Enumerated, Item as _};

    guard(error, || {
        // SAFETY: the caller's promises (above), for each.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { crate::operations::check_response(response.cast()) }?;
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let reason = crate::item::required(reason).map_err(|failure| failure.at("reason"))?;
        let reason = RevocationReason::decode(reason, Tag::RevocationReason, client.version())
            .map_err(|error| Failure::detailed(&error).at("reason"))?;
        let mut call = client.retire(id, reason);
        if state != 0 {
            call = call.state(Enumerated::from_value(state));
        }
        let destroyed = call.send()?;
        let context = crate::convert::Context {
            version: client.version(),
        };
        // SAFETY: the response of Destroy (above).
        unsafe {
            crate::operations::give::<kmip_destroy_response>(response.cast(), &destroyed, context)
        }
    })
}

// ---------------------------------------------------------------------------
// Level-1 Zero-KMIP C ABI: CryptographicParameters presets (1.1),
// PQC selectors/validators (1.6.2-1.6.3), and high-level Client shortcuts
// ---------------------------------------------------------------------------

fn encode_params_item(
    params: kmipkit::protocol::attributes::CryptographicParameters,
) -> Result<*mut kmip_item, Failure> {
    use kmipkit::protocol::Item as _;
    let item = params
        .encode(Tag::CryptographicParameters, kmipkit::Version::LATEST)
        .map_err(|e| Failure::detailed(&e))?;
    Ok(Box::into_raw(Box::new(item)))
}

fn give_item(out: *mut *mut kmip_item, item: *mut kmip_item) -> Result<(), Failure> {
    if out.is_null() {
        // SAFETY: `item` was just boxed by `encode_params_item`.
        unsafe { drop(Box::from_raw(item)) };
        return Err(Failure::argument("out is required"));
    }
    // SAFETY: caller provided a valid out pointer.
    unsafe { out.write(item) };
    Ok(())
}

/// Level-1 preset: AES-GCM encryption parameters (`iv_length = 96` bits,
/// `tag_length = 16` bytes, `random_iv = true`). Caller frees `*out` with
/// `kmip_item_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_gcm(
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = encode_params_item(
            kmipkit::protocol::attributes::CryptographicParameters::aes_gcm(),
        )?;
        give_item(out, item)
    })
}

/// Level-1 preset: AES-GCM decryption parameters (`iv_length = 96` bits,
/// `tag_length = 16` bytes, no random IV). Caller frees `*out` with `kmip_item_free`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_gcm_for_decrypt(
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let item = encode_params_item(
            kmipkit::protocol::attributes::CryptographicParameters::aes_gcm_for_decrypt(),
        )?;
        give_item(out, item)
    })
}

/// Level-1 preset: AES-CCM parameters with validated nonce bits (56..=104,
/// multiple of 8) and tag bytes (4..=16, even).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_ccm(
    iv_bits: i32,
    tag_bytes: i32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let params = kmipkit::protocol::attributes::CryptographicParameters::aes_ccm(
            iv_bits, tag_bytes,
        )
        .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: AES-CBC with PKCS#5 padding (`random_iv = true` if `for_encrypt`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_cbc_pkcs5(
    for_encrypt: bool,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let params = if for_encrypt {
            kmipkit::protocol::attributes::CryptographicParameters::aes_cbc_pkcs5()
        } else {
            kmipkit::protocol::attributes::CryptographicParameters::aes_cbc_pkcs5_for_decrypt()
        };
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: AES-CTR with explicit `counter_length` (bits) and
/// `initial_counter_value`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_ctr(
    counter_length: i32,
    initial_counter_value: i32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let params = kmipkit::protocol::attributes::CryptographicParameters::aes_ctr(
            counter_length,
            initial_counter_value,
        )
        .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: AES-XTS parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_xts(
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        give_item(
            out,
            encode_params_item(kmipkit::protocol::attributes::CryptographicParameters::aes_xts())?,
        )
    })
}

/// Level-1 preset: AES Key Wrap (`padded == false` -> NIST KW, `padded == true` -> KWP).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_aes_kw(
    padded: bool,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let params = if padded {
            kmipkit::protocol::attributes::CryptographicParameters::aes_kwp()
        } else {
            kmipkit::protocol::attributes::CryptographicParameters::aes_kw()
        };
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: ChaCha20-Poly1305 AEAD parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_chacha20_poly1305(
    random_iv: bool,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        give_item(
            out,
            encode_params_item(
                kmipkit::protocol::attributes::CryptographicParameters::chacha20_poly1305(
                    random_iv,
                ),
            )?,
        )
    })
}

/// Level-1 preset: RSA-OAEP with explicit `hashing_algorithm` (used for both
/// OAEP and MGF1).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_rsa_oaep(
    hashing_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let hash = kmipkit::spec::HashingAlgorithm::from_value(hashing_algorithm)
            .ok_or_else(|| Failure::argument("invalid hashing_algorithm"))?;
        give_item(
            out,
            encode_params_item(kmipkit::protocol::attributes::CryptographicParameters::rsa_oaep(
                hash,
            ))?,
        )
    })
}

/// Level-1 preset: RSA-PSS with explicit `hashing_algorithm` and `salt_length`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_rsa_pss(
    hashing_algorithm: u32,
    salt_length: i32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let hash = kmipkit::spec::HashingAlgorithm::from_value(hashing_algorithm)
            .ok_or_else(|| Failure::argument("invalid hashing_algorithm"))?;
        let params = kmipkit::protocol::attributes::CryptographicParameters::rsa_pss(
            hash,
            salt_length,
        )
        .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: RSA PKCS#1 v1.5 signing/verification parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_rsa_pkcs1_v15(
    hashing_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let hash = kmipkit::spec::HashingAlgorithm::from_value(hashing_algorithm)
            .ok_or_else(|| Failure::argument("invalid hashing_algorithm"))?;
        let params = kmipkit::protocol::attributes::CryptographicParameters::rsa_pkcs1_v15(hash)
            .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: ECDSA signing/verification parameters.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_ecdsa(
    hashing_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let hash = kmipkit::spec::HashingAlgorithm::from_value(hashing_algorithm)
            .ok_or_else(|| Failure::argument("invalid hashing_algorithm"))?;
        let params = kmipkit::protocol::attributes::CryptographicParameters::ecdsa(hash)
            .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: EdDSA parameters (`ed448 == false` -> Ed25519, `true` -> Ed448).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_eddsa(
    ed448: bool,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let params = if ed448 {
            kmipkit::protocol::attributes::CryptographicParameters::ed448()
        } else {
            kmipkit::protocol::attributes::CryptographicParameters::ed25519()
        };
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: HMAC parameters for `hashing_algorithm`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_hmac(
    hashing_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let hash = kmipkit::spec::HashingAlgorithm::from_value(hashing_algorithm)
            .ok_or_else(|| Failure::argument("invalid hashing_algorithm"))?;
        let params = kmipkit::protocol::attributes::CryptographicParameters::hmac(hash)
            .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: CMAC parameters for block cipher (`AES` or `3DES`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_cmac(
    cipher_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let alg = CryptographicAlgorithm::from_value(cipher_algorithm)
            .ok_or_else(|| Failure::argument("invalid cipher_algorithm"))?;
        let params = kmipkit::protocol::attributes::CryptographicParameters::cmac(alg)
            .map_err(|e| Failure::detailed(&e))?;
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 preset: KEM family parameters (`kem_algorithm` is
/// `KMIP_KEM_ALGORITHM_MLKEM`, `DHKEM`, or `RSASVE`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_params_kem(
    kem_algorithm: u32,
    out: *mut *mut kmip_item,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        let kem = kmipkit::spec::KemAlgorithm::from_value(kem_algorithm)
            .ok_or_else(|| Failure::argument("invalid kem_algorithm"))?;
        let params = match kem {
            kmipkit::spec::KemAlgorithm::Mlkem => {
                kmipkit::protocol::attributes::CryptographicParameters::ml_kem()
            }
            kmipkit::spec::KemAlgorithm::Dhkem => {
                kmipkit::protocol::attributes::CryptographicParameters::dh_kem()
            }
            kmipkit::spec::KemAlgorithm::Rsasve => {
                kmipkit::protocol::attributes::CryptographicParameters::rsa_sve()
            }
            _ => return Err(Failure::argument("unsupported kem_algorithm")),
        };
        give_item(out, encode_params_item(params)?)
    })
}

/// Level-1 PQC selector: resolves a FIPS 205 SLH-DSA configuration
/// (`shake`: false = SHA2, true = SHAKE; `category`: 1, 3, or 5; `fast`: false = small,
/// true = fast; `prehash`: false = pure, true = pre-hash) to its KMIP 3.0
/// `KMIP_CRYPTOGRAPHIC_ALGORITHM_*` value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_slh_dsa_algorithm(
    shake: bool,
    category: u32,
    fast: bool,
    prehash: bool,
    out_algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use kmipkit::shortcuts::{SlhDsaFamily, SlhDsaMode, SlhDsaSelector, SlhDsaSpeed};

    guard(error, || {
        if out_algorithm.is_null() {
            return Err(Failure::argument("out_algorithm is required"));
        }
        let sel = SlhDsaSelector::new(
            if shake {
                SlhDsaFamily::Shake
            } else {
                SlhDsaFamily::Sha2
            },
            u8::try_from(category).unwrap_or(0),
            if fast {
                SlhDsaSpeed::Fast
            } else {
                SlhDsaSpeed::Small
            },
            if prehash {
                SlhDsaMode::PreHash
            } else {
                SlhDsaMode::Pure
            },
        );
        let alg = sel.algorithm().map_err(|e| Failure::detailed(&e))?;
        // SAFETY: caller provided non-null out_algorithm.
        unsafe { out_algorithm.write(alg.value()) };
        Ok(())
    })
}

/// Level-1 PQC selector: resolves NIST security category (1, 3, or 5) to
/// ML-KEM-512, ML-KEM-768, or ML-KEM-1024 (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_ml_kem_for_nist_category(
    category: u32,
    out_algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if out_algorithm.is_null() {
            return Err(Failure::argument("out_algorithm is required"));
        }
        let alg = kmipkit::protocol::contract::ml_kem_for_nist_category(
            u8::try_from(category).unwrap_or(0),
        )
        .map_err(|e| Failure::detailed(&e))?;
        // SAFETY: caller provided non-null out_algorithm.
        unsafe { out_algorithm.write(alg.value()) };
        Ok(())
    })
}

/// Level-1 PQC selector: resolves NIST security category (2, 3, or 5) to
/// ML-DSA-44, ML-DSA-65, or ML-DSA-87 (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_ml_dsa_for_nist_category(
    category: u32,
    out_algorithm: *mut u32,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if out_algorithm.is_null() {
            return Err(Failure::argument("out_algorithm is required"));
        }
        let alg = kmipkit::protocol::contract::ml_dsa_for_nist_category(
            u8::try_from(category).unwrap_or(0),
        )
        .map_err(|e| Failure::detailed(&e))?;
        // SAFETY: caller provided non-null out_algorithm.
        unsafe { out_algorithm.write(alg.value()) };
        Ok(())
    })
}

/// Level-1 Zero-KMIP shortcut: encrypts `plaintext` with AES-GCM (96-bit random
/// IV, 16-byte tag) and optional `aad`, returning ciphertext, IV, and tag in
/// caller-owned `kmip_buffer`s (initialized with `KMIP_BUFFER_INIT` and freed
/// with `kmip_buffer_free`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kmip_client_encrypt_aes_gcm(
    client: *mut kmip_client,
    key_id: *const kmip_id,
    plaintext: kmip_bytes,
    aad: kmip_bytes,
    out_ciphertext: *mut kmip_buffer,
    out_iv: *mut kmip_buffer,
    out_tag: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe {
            kmip_buffer::check(out_ciphertext)?;
            kmip_buffer::check(out_iv)?;
            kmip_buffer::check(out_tag)?;
        }
        let id = crate::convert::get::given_id(key_id, "key_id")?;
        let pt = unsafe { plaintext.read() }?.unwrap_or_default();
        let aad_opt = unsafe { aad.read() }?;
        let res = client.encrypt_aes_gcm(id, pt, aad_opt)?;
        unsafe {
            kmip_buffer::give(out_ciphertext, res.ciphertext)?;
            kmip_buffer::give(out_iv, res.iv)?;
            kmip_buffer::give(out_tag, res.tag)?;
        }
        Ok(())
    })
}

/// Level-1 Zero-KMIP shortcut: decrypts an AES-GCM ciphertext with IV, tag, and
/// optional AAD, returning plaintext in `out_plaintext` (`kmip_buffer_free`).
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn kmip_client_decrypt_aes_gcm(
    client: *mut kmip_client,
    key_id: *const kmip_id,
    ciphertext: kmip_bytes,
    iv: kmip_bytes,
    tag: kmip_bytes,
    aad: kmip_bytes,
    out_plaintext: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;
    use kmipkit::shortcuts::AeadCiphertext;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_plaintext)? };
        let id = crate::convert::get::given_id(key_id, "key_id")?;
        let ct = AeadCiphertext {
            ciphertext: unsafe { ciphertext.read() }?.unwrap_or_default(),
            iv: unsafe { iv.read() }?.unwrap_or_default(),
            tag: unsafe { tag.read() }?.unwrap_or_default(),
        };
        let aad_opt = unsafe { aad.read() }?;
        let pt = client.decrypt_aes_gcm(id, &ct, aad_opt)?;
        unsafe { kmip_buffer::give(out_plaintext, pt.as_slice().to_vec()) }
    })
}

/// Level-1 Zero-KMIP shortcut: seals `plaintext` for `public_key_id` using KMIP
/// 3.0 KEM + local AES-256-GCM into a versioned binary `PqcSealedBundle`
/// written to `out_bundle` (`kmip_buffer_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_seal_pqc(
    client: *mut kmip_client,
    public_key_id: *const kmip_id,
    plaintext: kmip_bytes,
    aad: kmip_bytes,
    out_bundle: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_bundle)? };
        let id = crate::convert::get::given_id(public_key_id, "public_key_id")?;
        let pt = unsafe { plaintext.lent() }?.unwrap_or(&[]);
        let aad_slice = unsafe { aad.lent() }?.unwrap_or(&[]);
        let bundle = client.seal_pqc(id, pt, aad_slice)?;
        unsafe { kmip_buffer::give(out_bundle, bundle.to_bytes()) }
    })
}

/// Level-1 Zero-KMIP shortcut: opens a binary `PqcSealedBundle` using
/// `private_key_id` and `aad`, writing plaintext into `out_plaintext`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_open_pqc(
    client: *mut kmip_client,
    private_key_id: *const kmip_id,
    bundle_bytes: kmip_bytes,
    aad: kmip_bytes,
    out_plaintext: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;
    use kmipkit::shortcuts::PqcSealedBundle;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_plaintext)? };
        let id = crate::convert::get::given_id(private_key_id, "private_key_id")?;
        let raw = unsafe { bundle_bytes.lent() }?.unwrap_or(&[]);
        let bundle = PqcSealedBundle::from_bytes(raw)?;
        let aad_slice = unsafe { aad.lent() }?.unwrap_or(&[]);
        let pt = client.open_pqc(id, &bundle, aad_slice)?;
        unsafe { kmip_buffer::give(out_plaintext, pt.as_slice().to_vec()) }
    })
}

/// Level-1 Zero-KMIP shortcut: retrieves `length` random bytes from the server
/// RNG into `out_bytes` (`kmip_buffer_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_random_bytes(
    client: *mut kmip_client,
    length: i32,
    out_bytes: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_bytes)? };
        let bytes = client.random_bytes(length)?;
        unsafe { kmip_buffer::give(out_bytes, bytes.as_slice().to_vec()) }
    })
}

/// Level-1 Zero-KMIP shortcut: fetches a public key as SPKI PEM into `out_pem`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_get_public_key_pem(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    out_pem: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_pem)? };
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let pem = client.get_public_key_pem(id)?;
        unsafe { kmip_buffer::give(out_pem, pem.into_bytes()) }
    })
}

/// Level-1 Zero-KMIP shortcut: fetches an X.509 certificate as PEM into `out_pem`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_get_certificate_pem(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    out_pem: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_pem)? };
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let pem = client.get_certificate_pem(id)?;
        unsafe { kmip_buffer::give(out_pem, pem.into_bytes()) }
    })
}

/// Level-1 Zero-KMIP shortcut: explicitly extracts raw symmetric key bytes
/// into `out_bytes` (`kmip_buffer_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_get_raw_symmetric_key(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    out_bytes: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_bytes)? };
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let key = client.get_raw_symmetric_key(id)?;
        unsafe { kmip_buffer::give(out_bytes, key.as_slice().to_vec()) }
    })
}

/// Level-1 Zero-KMIP shortcut: explicitly extracts a PKCS#8 private key as PEM
/// into `out_pem` (`kmip_buffer_free`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_get_private_key_pkcs8_pem(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    out_pem: *mut kmip_buffer,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_pem)? };
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let pem = client.get_private_key_pkcs8_pem(id)?;
        unsafe { kmip_buffer::give(out_pem, pem.as_bytes().to_vec()) }
    })
}

/// Level-1 Zero-KMIP shortcut: finds or creates-and-activates an AES key by
/// `name`, returning its identifier UTF-8 bytes in `out_id` and whether it was
/// newly created in `out_created`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_get_or_create_aes_key(
    client: *mut kmip_client,
    name: *const c_char,
    bits: i32,
    usage_mask: u32,
    out_id: *mut kmip_buffer,
    out_created: *mut bool,
    error: *mut *mut kmip_error,
) -> kmip_status {
    use crate::memory::kmip_buffer;
    use kmipkit::spec::{CryptographicUsageMask, Mask as _};

    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { kmip_buffer::check(out_id)? };
        let name = unsafe { crate::memory::text(name) }?
            .ok_or_else(|| Failure::argument("name is required"))?;
        let res = client.get_or_create_aes_key(
            &name,
            bits,
            CryptographicUsageMask::from_bits(usage_mask),
        )?;
        if !out_created.is_null() {
            // SAFETY: caller provided non-null bool pointer.
            unsafe { out_created.write(res.created) };
        }
        let text = match res.unique_identifier {
            kmipkit::protocol::Identifier::Id(s)
            | kmipkit::protocol::Identifier::Reference(s)
            | kmipkit::protocol::Identifier::Name(s) => s,
            other => format!("{other:?}"),
        };
        unsafe { kmip_buffer::give(out_id, text.into_bytes()) }
    })
}

/// Level-1 Zero-KMIP shortcut: executes an explicit purge (`Deactivate` if
/// active -> `Destroy` -> `Obliterate`) on `unique_identifier` (KMIP 3.0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_purge_and_obliterate(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: caller's promises.
        let client = unsafe { kmip_client::of(client) }?;
        let id = crate::convert::get::given_id(unique_identifier, "unique_identifier")?;
        let plan = client.plan_purge_and_obliterate(id)?;
        client.execute_purge_and_obliterate(&plan)?;
        Ok(())
    })
}
