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
use crate::memory::check_size;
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
