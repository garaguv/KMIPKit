//! Destroying an object and all trace of it (`kmipkit::Client::plan_purge` and
//! `purge`): `kmip_plan_purge`, `kmip_purge`. Without waiting,
//! `kmip_async_plan_purge` and `kmip_async_purge`.

use std::ffi::{c_char, c_void};

use kmipkit::client::{PurgePlan, Purged};
use kmipkit::protocol::attributes::RevocationReason;
use kmipkit::protocol::{Identifier, Item as _};
use kmipkit::spec::{Enumeration, Tag};

use crate::client::kmip_client;
use crate::convert::{Context, get, kmip_id, put};
use crate::item::kmip_item;
use crate::memory::{self, kmip_bytes, kmip_list, kmip_owner};
use crate::operations::{Structure, check_response, give, kmip_call};
use crate::status::{Failure, guard, kmip_done, kmip_error, kmip_status};

/// What an object is linked to (`kmip_purge_plan.links`). From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_purge_link {
    /// `sizeof(kmip_purge_link)` of the library that made it.
    pub size: usize,
    /// How (`KMIP_LINK_TYPE_*`).
    pub link_type: u32,
    /// To which object.
    pub object: kmip_id,
}

/// What `kmip_purge` would do to an object, and all that it compares before:
/// what `kmip_plan_purge` read. Of one moment: it is not for later, nor for a
/// second time. Freed with `kmip_response_free`. From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_purge_plan {
    /// `sizeof(kmip_purge_plan)`: set by `KMIP_PURGE_PLAN_INIT`.
    pub size: usize,
    /// What the fields point to.
    pub owner: *mut kmip_owner,
    /// The plan, as `kmip_purge` reads it: **only this field**. The others are for
    /// the program and for a person, and changing them changes nothing.
    pub plan: kmip_bytes,
    /// All of it as text of several lines, for a person to read before saying yes.
    pub text: *const c_char,
    /// The version of KMIP of the connection, as `"3.0"`.
    pub kmip_version: *const c_char,
    /// Who the server says it is, or null: its *Vendor Identification*. With the
    /// two after it, what tells one server from another.
    pub vendor_identification: *const c_char,
    /// Its *Server Name*, or null.
    pub server_name: *const c_char,
    /// Its *Server Serial Number*, or null.
    pub server_serial_number: *const c_char,
    /// The object, as the server identifies it.
    pub unique_identifier: kmip_id,
    /// Its *Object Type* (`KMIP_OBJECT_TYPE_*`).
    pub object_type: u32,
    /// When it was made: its *Initial Date*, in seconds since 1970.
    pub initial_date: i64,
    /// Its *State* (`KMIP_STATE_*`).
    pub state: u32,
    /// Its names.
    pub names: kmip_list<*const c_char>,
    /// Its *Cryptographic Algorithm* (`KMIP_CRYPTOGRAPHIC_ALGORITHM_*`), or 0.
    pub cryptographic_algorithm: u32,
    /// Its *Cryptographic Length*, or 0.
    pub cryptographic_length: i32,
    /// What it is linked to, which stays as it is.
    pub links: kmip_list<kmip_purge_link>,
    /// Why, as the program said it (`KMIP_REVOCATION_REASON_CODE_*`), or 0.
    pub reason_code: u32,
    /// The message of that reason, or null.
    pub reason_message: *const c_char,
    /// What would be asked for, in order (`KMIP_OPERATION_*`).
    pub steps: kmip_list<u32>,
}

/// What `kmip_purge` did. Freed with `kmip_response_free`. From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_purged {
    /// `sizeof(kmip_purged)`: set by `KMIP_PURGED_INIT`.
    pub size: usize,
    /// What the fields point to.
    pub owner: *mut kmip_owner,
    /// The object that was.
    pub unique_identifier: kmip_id,
    /// What was done to it, in order.
    pub done: kmip_list<kmip_done>,
    /// Whether the server, asked after, says that there is no such object: that it
    /// no longer shows it to this client, and nothing of its disks.
    pub confirmed: bool,
}

// SAFETY: integers and pointers: all valid when zero.
unsafe impl Structure for kmip_purge_plan {
    type Rust = PurgePlan;

    fn read(&self, _: Context) -> Result<PurgePlan, Failure> {
        // SAFETY: bytes of the caller (kmipkit.h).
        let bytes = unsafe { self.plan.lent() }.map_err(|failure| failure.at("plan"))?;
        PurgePlan::from_bytes(bytes.unwrap_or_default())
            .ok_or_else(|| Failure::argument("plan: it is not one that kmip_plan_purge gave"))
    }

    fn write(
        &mut self,
        plan: &PurgePlan,
        owner: &mut kmip_owner,
        context: Context,
    ) -> Result<(), Failure> {
        self.plan = owner.bytes(&plan.to_bytes()?);
        self.text = owner.text(&plan.to_string());
        self.kmip_version = owner.text(&plan.version.to_string());
        self.vendor_identification =
            put::optional_text(&plan.vendor_identification, owner, context)?;
        self.server_name = put::optional_text(&plan.server_name, owner, context)?;
        self.server_serial_number = put::optional_text(&plan.server_serial_number, owner, context)?;
        self.unique_identifier = put::id(&plan.unique_identifier, owner, context)?;
        self.object_type = plan.object_type.value();
        self.initial_date = plan.initial_date;
        self.state = plan.state.value();
        let names: Vec<String> = plan.names.iter().map(|name| name.value.clone()).collect();
        self.names = put::texts(&names, owner, context)?;
        self.cryptographic_algorithm = plan.cryptographic_algorithm.map_or(0, |it| it.value());
        self.cryptographic_length = plan.cryptographic_length.unwrap_or_default();
        let mut links = Vec::with_capacity(plan.links.len());
        for link in &plan.links {
            links.push(kmip_purge_link {
                size: size_of::<kmip_purge_link>(),
                link_type: link.link_type.value(),
                object: put::id(&link.linked_object, owner, context)?,
            });
        }
        self.links = owner.list(links);
        if let Some(reason) = &plan.reason {
            self.reason_code = reason.code.value();
            self.reason_message = put::optional_text(&reason.message, owner, context)?;
        }
        self.steps = owner.list(plan.steps.iter().map(|step| step.value()).collect());
        self.size = size_of::<Self>();
        Ok(())
    }
}

// SAFETY: integers, booleans and pointers: all valid when zero.
unsafe impl Structure for kmip_purged {
    type Rust = Purged;

    fn read(&self, _: Context) -> Result<Purged, Failure> {
        Err(Failure::argument("what a purge did is not read"))
    }

    fn write(
        &mut self,
        purged: &Purged,
        owner: &mut kmip_owner,
        context: Context,
    ) -> Result<(), Failure> {
        self.unique_identifier = put::id(&purged.unique_identifier, owner, context)?;
        let mut done = Vec::with_capacity(purged.done.len());
        for one in &purged.done {
            done.push(kmip_done {
                size: size_of::<kmip_done>(),
                operation: one.operation.value(),
                has_object: one.object.is_some(),
                object: put::optional_id(&one.object, owner, context)?,
                sure: one.sure,
            });
        }
        self.done = owner.list(done);
        self.confirmed = purged.confirmed;
        self.size = size_of::<Self>();
        Ok(())
    }
}

/// Reads the object and the reason of a plan.
///
/// # Safety
/// `reason` is null or an item of this library.
pub(crate) unsafe fn asked(
    unique_identifier: *const kmip_id,
    reason: *const kmip_item,
    context: Context,
) -> Result<(Identifier, Option<RevocationReason>), Failure> {
    let id = get::given_id(unique_identifier, "unique_identifier")?;
    let reason = get::optional_item(&reason, context)?
        .map(|reason| RevocationReason::decode(&reason, Tag::RevocationReason, context.version))
        .transpose()
        .map_err(|error| Failure::detailed(&error).at("reason"))?;
    Ok((id, reason))
}

/// Reads the plan of a purge.
///
/// # Safety
/// `plan` is null or a plan of the caller that starts with its size.
pub(crate) unsafe fn planned(
    plan: *const kmip_purge_plan,
    context: Context,
) -> Result<PurgePlan, Failure> {
    // SAFETY: the caller's promise.
    let plan: kmip_purge_plan =
        unsafe { memory::sized(plan) }.map_err(|failure| failure.at("plan"))?;
    plan.read(context)
}

/// Says what `kmip_purge` would do to the object `unique_identifier`, and
/// **changes nothing**: it reads who the server is, what it does and what the
/// object is, and fills `plan`, from `KMIP_PURGE_PLAN_INIT` and freed with
/// `kmip_response_free`. A convenience of this library, not an operation of KMIP.
///
/// The steps depend on the *State*: *Deactivate* if it is *Active*, or *Revoke* if
/// `reason` (`kmip_item_revocation_reason`, or null) is a compromise; *Destroy*,
/// unless it is destroyed already; and *Obliterate*. The reason is sent only with
/// the first. `call` says what each request is sent with, or null; an asynchronous
/// indicator, extensions and `values_as_given` are of one request, and are refused.
///
/// KMIP 3.0 only: before it there is no *Obliterate*, and it is
/// `KMIP_STATUS_INVALID_REQUEST` with nothing sent; so is a server that does not
/// list one of the steps in its *Query*. A type, a state, a date or a name that the
/// server does not say, or that cannot be read, is `KMIP_STATUS_INVALID_RESPONSE`.
///
/// ```c
/// kmip_purge_plan plan = KMIP_PURGE_PLAN_INIT;
/// if (kmip_plan_purge(client, &id, NULL, NULL, &plan, &error) == KMIP_STATUS_OK) {
///     puts(plan.text);
///     kmip_purged purged = KMIP_PURGED_INIT;
///     if (yes && kmip_purge(client, &plan, NULL, &purged, &error) == KMIP_STATUS_OK)
///         puts(purged.confirmed ? "gone" : "not confirmed");
///     kmip_response_free(&purged);
///     kmip_response_free(&plan);
/// }
/// ```
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
/// `unique_identifier` is null, it has no text, `reason` is not a *Revocation
/// Reason*, or `plan` does not come from its `_INIT` macro. From 2.0.0 on.
///
/// # Safety
/// `client` is null or a client of the caller; `unique_identifier` null or an
/// identifier; `reason` null or an item of this library; `call` and `plan` null or
/// structures of the caller that start with their size; `error` null or a place for
/// an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_plan_purge(
    client: *mut kmip_client,
    unique_identifier: *const kmip_id,
    reason: *const kmip_item,
    call: *const kmip_call,
    plan: *mut kmip_purge_plan,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises (above), for each.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { check_response(plan.cast::<c_void>()) }?;
        let version = client.version();
        let context = Context { version };
        let (id, reason) = unsafe { asked(unique_identifier, reason, context) }?;
        let options = unsafe { kmip_call::read(call, context) }?;
        let made = client.plan_purge_with(id, reason, &options)?;
        // SAFETY: a plan (above).
        unsafe { give::<kmip_purge_plan>(plan.cast(), &made, context) }
    })
}

/// Destroys the object of `plan` and has the server erase all trace of it, **for
/// ever**: the steps of the plan, all of them and no other. It fills `purged`, from
/// `KMIP_PURGED_INIT` and freed with `kmip_response_free`.
///
/// Before the first it reads again who the server is and what the object is. If
/// anything is not as in the plan (another server or version, another state, a name
/// that it did not have, no such object), it is `KMIP_STATUS_PLAN_CHANGED`, and
/// nothing was touched. Every step is sent once. If one is refused or has no answer
/// no other is sent, and the error has `interrupted` in `kmip_error_get_values`, with
/// what was done and whether it is sure. After either, make another plan.
///
/// **KMIP has no request that compares and destroys.** Between the last reading and
/// *Destroy* there is a moment in which another program can begin to use the object,
/// or give it a name, and it is destroyed all the same; or put another in its place
/// with the same identifier, and then that one is. While a purge runs, nobody else
/// should change the object.
///
/// **What only the object opens is lost**: data, and every key that was wrapped with it,
/// which KMIP does not list. The audit log and the backups of the server stay, and so do the links of other
/// objects to it, the keys derived from it and the copies given out or wrapped.
///
/// Fails with `KMIP_STATUS_INVALID_ARGUMENT`, and sends nothing, if `client` or
/// `plan` is null, `plan` is not one that `kmip_plan_purge` gave, or `purged` does not
/// come from its `_INIT` macro. From 2.0.0 on.
///
/// # Safety
/// `client` is null or a client of the caller; `plan` null or a plan of the caller,
/// not freed; `call` and `purged` null or structures of the caller that start with
/// their size; `error` null or a place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_purge(
    client: *mut kmip_client,
    plan: *const kmip_purge_plan,
    call: *const kmip_call,
    purged: *mut kmip_purged,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises (above), for each.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { check_response(purged.cast::<c_void>()) }?;
        let version = client.version();
        let context = Context { version };
        let plan = unsafe { planned(plan, context) }?;
        let options = unsafe { kmip_call::read(call, context) }?;
        let done = client.purge_with(&plan, &options)?;
        // SAFETY: what a purge did (above).
        unsafe { give::<kmip_purged>(purged.cast(), &done, context) }
    })
}
