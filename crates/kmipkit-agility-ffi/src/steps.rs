//! Keys by name, their rotation and the inventory. A client of the core's
//! library is not one of this library's: each has its own copy of the code.
//! So the procedure runs here a request at a time
//! (`kmipkit_agility::Steps`), and the caller sends each request with its
//! client: the header's `kmip_agility_run`, or a binding (decisions 0039 and
//! 0040). So do the certificates of a server and their renewal, which need no
//! guard (decision 0059).

use std::ffi::{CString, c_char};
use std::mem::ManuallyDrop;
use std::ptr;
use std::time::Duration;

use kmipkit::client::Left;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{Enumeration, Tag};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Secret, Version};
use kmipkit_agility::{
    Asked, Encrypted, InventoryOptions, KeyError, KeySignature, MigrateOptions, Next, OldKey,
    ReencryptOptions, RenewOptions, RotateOptions, RotationProblemKind, SendAnswer, SendFailure,
    SignWith, SignatureCheck, Step, Steps, StepsError, VerifyOptions, identifier_kind,
};
use zeroize::Zeroizing;

use crate::{
    Failure, array_at, bytes_at, call, free_bytes, give_bytes, guard_at, guard_value, guard_void,
    kmip_agility_error, kmip_agility_guard, kmip_agility_string_free, kmip_status, required, sized,
    sized_mut, str_at, text,
};

const NOT_FOUND: kmip_status = 125;
const SEVERAL: kmip_status = 126;
const NOT_AS_RECIPE: kmip_status = 127;
const NOT_KNOWN: kmip_status = 128;
const EXPIRED: kmip_status = 129;
const SENDING: kmip_status = 130;
const UNFINISHED: kmip_status = 131;
const PLAINTEXT_NEEDED: kmip_status = 132;
const WRONG_DATA: kmip_status = 133;
const NOT_VERIFIED: kmip_status = 134;
const INTERRUPTED: kmip_status = 135;

const THROUGH_THE_CLIENT: u32 = 1;
const ONE_IS_ENOUGH: u32 = 2;
const ACCEPT_DENIED: u32 = 4;
const WITHOUT_PRIVATE_KEY: u32 = 8;
const WITHOUT_TRIAL: u32 = 16;

/// The core's `kmip_bytes`: bytes that are lent, null for none.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_bytes {
    /// The bytes.
    pub data: *const u8,
    /// How many.
    pub len: usize,
}

/// The core's `kmip_id`: an identifier, and what it is (`KMIP_ID_*`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct kmip_id {
    /// The text; null for no identifier.
    pub text: *const c_char,
    /// `KMIP_ID_TEXT` or `KMIP_ID_REFERENCE`.
    pub kind: u32,
    /// Of the kinds that are not a text: none here.
    pub number: i32,
}

/// The core's `kmip_left`: an object that a call left in the server.
#[repr(C)]
pub struct kmip_left {
    /// `sizeof(kmip_left)` of the library that made it.
    pub size: usize,
    /// Whether its identifier is known.
    pub has_object: bool,
    /// Its identifier.
    pub object: kmip_id,
    /// Its *Name*; null if it has none.
    pub name: *const c_char,
    /// What it is (`KMIP_OBJECT_TYPE_*`).
    pub object_type: u32,
    /// False: it may exist, now or in a while.
    pub sure: bool,
    /// Why it was not taken away.
    pub why: *const c_char,
}

const NO_ID: kmip_id = kmip_id {
    text: ptr::null(),
    kind: 0,
    number: 0,
};

const NO_BYTES: kmip_bytes = kmip_bytes {
    data: ptr::null(),
    len: 0,
};

/// Data a key encrypted, and what opens it (`kmip_agility_encrypted`).
#[repr(C)]
pub struct kmip_agility_encrypted {
    /// `sizeof(kmip_agility_encrypted)`.
    pub size: usize,
    /// The key.
    pub unique_identifier: kmip_id,
    /// The data.
    pub data: kmip_bytes,
    /// The *IV/Counter/Nonce*.
    pub iv_counter_nonce: kmip_bytes,
    /// The *Authenticated Encryption Tag*.
    pub authenticated_encryption_tag: kmip_bytes,
    /// The *Authenticated Encryption Additional Data*.
    pub authenticated_encryption_additional_data: kmip_bytes,
    /// The *Cryptographic Parameters*, in TTLV.
    pub cryptographic_parameters: kmip_bytes,
}

/// A key to sign with (`kmip_agility_sign_with`).
#[repr(C)]
pub struct kmip_agility_sign_with {
    /// `sizeof(kmip_agility_sign_with)`.
    pub size: usize,
    /// Its recipe.
    pub recipe: *const c_char,
    /// Its name.
    pub name: *const c_char,
    /// The *Cryptographic Parameters*, in TTLV.
    pub cryptographic_parameters: kmip_bytes,
}

/// A signature, and what verifies it (`kmip_agility_signature`).
#[repr(C)]
pub struct kmip_agility_signature {
    /// `sizeof(kmip_agility_signature)`.
    pub size: usize,
    /// The public key.
    pub public_key: kmip_id,
    /// The signature.
    pub signature: kmip_bytes,
    /// The *Cryptographic Parameters*, in TTLV.
    pub cryptographic_parameters: kmip_bytes,
}

/// What to do, and with what (`kmip_agility_task`).
#[repr(C)]
pub struct kmip_agility_task {
    /// `sizeof(kmip_agility_task)`: set by `KMIP_AGILITY_TASK_INIT`.
    pub size: usize,
    /// `KMIP_AGILITY_TASK_*`.
    pub kind: u32,
    /// The *Maximum Items* of each *Locate* of an inventory; 0: 500.
    pub page_size: u32,
    /// The recipe of a rotation.
    pub recipe: *const c_char,
    /// The name of the key; null for an inventory.
    pub name: *const c_char,
    /// The *Offset* of a rotation, in seconds; null for none.
    pub offset: *const u32,
    /// `KMIP_AGILITY_OPTION_*`, of the tasks that have them.
    pub options: u32,
    /// What is encrypted again.
    pub encrypted: *const kmip_agility_encrypted,
    /// The *Cryptographic Parameters* to encrypt it with, in TTLV.
    pub cryptographic_parameters: kmip_bytes,
    /// What is signed, or was.
    pub data: kmip_bytes,
    /// The two keys that sign.
    pub keys: [*const kmip_agility_sign_with; 2],
    /// The two signatures to verify.
    pub signatures: [*const kmip_agility_signature; 2],
    /// The old keys whose data is encrypted again; null: those that the one in
    /// use replaced.
    pub old_keys: *const *const kmip_agility_old_key,
    /// How many.
    pub old_keys_count: usize,
}

/// An old key, and the parameters of its data (`kmip_agility_old_key`).
#[repr(C)]
pub struct kmip_agility_old_key {
    /// `sizeof(kmip_agility_old_key)`: set by `KMIP_AGILITY_OLD_KEY_INIT`.
    pub size: usize,
    /// The key.
    pub unique_identifier: kmip_id,
    /// The *Cryptographic Parameters* its data has to say, in TTLV; null: none.
    pub cryptographic_parameters: kmip_bytes,
}

/// How an inventory, or the certificates of a server, are read
/// (`kmip_agility_inventory_options`).
#[repr(C)]
pub struct kmip_agility_inventory_options {
    /// `sizeof(kmip_agility_inventory_options)`: set by
    /// `KMIP_AGILITY_INVENTORY_OPTIONS_INIT`.
    pub size: usize,
    /// The *Maximum Items* of each *Locate*; 0: 500.
    pub page_size: u32,
    /// How long it may take in all, in milliseconds; 0: an hour; negative: as
    /// long as it takes.
    pub time_limit_ms: i64,
}

/// Why a request has no answer (`kmip_agility_failure`).
#[repr(C)]
pub struct kmip_agility_failure {
    /// The caller's `sizeof`.
    pub size: usize,
    /// Why, in words.
    pub message: *const c_char,
    /// The *Asynchronous Correlation Value*; null: none.
    pub correlation_value: kmip_bytes,
    /// The status of its error; 0: not known.
    pub status: kmip_status,
    /// The *Result Status*; 0: none.
    pub result_status: u32,
    /// The *Result Reason*; 0: none.
    pub result_reason: u32,
    /// Whether the connection failed.
    pub connection_lost: bool,
    /// Whether the server received nothing.
    pub nothing_was_sent: bool,
}

/// How a certificate is renewed (`kmip_agility_renewal`).
#[repr(C)]
pub struct kmip_agility_renewal {
    /// `sizeof(kmip_agility_renewal)`: set by `KMIP_AGILITY_RENEWAL_INIT`.
    pub size: usize,
    /// The certificate to renew.
    pub certificate: kmip_id,
    /// The *Offset*, in seconds; null for none.
    pub offset: *const u32,
    /// The public key of a new pair; none for the same key.
    pub public_key: kmip_id,
    /// A PKCS#10 request, DER or PEM; null for none.
    pub certificate_request: kmip_bytes,
    /// The attributes of the request, an *Attributes* structure in TTLV;
    /// null for none.
    pub attributes: kmip_bytes,
}

/// A request to send, or the end (`kmip_agility_step`).
#[repr(C)]
pub struct kmip_agility_step {
    /// `sizeof(kmip_agility_step)`: set by `KMIP_AGILITY_STEP_INIT`.
    pub size: usize,
    /// The operation to send (`KMIP_OPERATION_*`); 0 at the end.
    pub operation: u32,
    /// *Maximum Items*, of a *Locate*; 0 if absent.
    pub maximum_items: i32,
    /// *Offset Items*, of a *Locate*; 0 if absent.
    pub offset_items: i32,
    /// *Offset*, of a *Re-key*, if `has_offset`.
    pub offset: u32,
    /// Whether the request has an *Offset*.
    pub has_offset: bool,
    /// At the end of a rotation, the `KMIP_AGILITY_PROBLEM_*` it has.
    pub problems: u32,
    /// The object the request is about; at the end, the key.
    pub unique_identifier: kmip_id,
    /// At the end, the public key of a new pair.
    pub public_key: kmip_id,
    /// The attributes of the request, or the references to them, in an
    /// *Attributes* structure in TTLV.
    pub items: *mut u8,
    /// Their length.
    pub items_len: usize,
    /// At the end, the answer of a rotation, an inventory, the certificates
    /// or a renewal.
    pub json: *mut c_char,
    /// The other fields of the request, in a *Request Payload* in TTLV: they
    /// may have a plaintext, and are wiped when freed.
    pub fields: *mut u8,
    /// Their length.
    pub fields_len: usize,
    /// Whether the batch item says *Ephemeral*.
    pub ephemeral: bool,
    /// The next request of the same message; null if there is no other.
    pub next: *mut kmip_agility_step,
    /// At the end, what was encrypted again.
    pub encrypted: *const kmip_agility_encrypted,
    /// At the end, the two signatures.
    pub signatures: [*const kmip_agility_signature; 2],
    /// At the end, what each signature is (`KMIP_AGILITY_CHECK_*`).
    pub checks: [u32; 2],
    /// Why, of those that are denied or unknown.
    pub check_whys: [*const c_char; 2],
    /// What the pointers of the end point to.
    pub owner: *mut kmip_agility_owner,
    /// Asked for: the request is sent only once.
    pub send_once: bool,
    /// At the end, whether this task made the key.
    pub created: bool,
    /// At the end, what it may have made besides.
    pub left: *const kmip_left,
    /// How many.
    pub left_count: usize,
}

/// What a step points to (`kmip_agility_owner`).
#[derive(Default)]
pub struct kmip_agility_owner {
    encrypted: Option<kmip_agility_encrypted>,
    signatures: Vec<kmip_agility_signature>,
    texts: Vec<CString>,
    bytes: Vec<Vec<u8>>,
    left: Vec<kmip_left>,
}

impl kmip_agility_owner {
    fn left(&mut self, left: Left) -> Result<(), Failure> {
        let object = left.object.as_ref().map(|id| self.id(id)).transpose()?;
        let left = kmip_left {
            size: size_of::<kmip_left>(),
            has_object: object.is_some(),
            object: object.unwrap_or(NO_ID),
            name: left.name.map_or(ptr::null(), |name| self.text(text(name))),
            object_type: left.object_type.value(),
            sure: left.sure,
            why: self.text(text(left.why)),
        };
        self.left.push(left);
        Ok(())
    }

    /// The pointer is taken once the text is in its place: to move a
    /// `CString` invalidates those taken before.
    fn text(&mut self, value: CString) -> *const c_char {
        self.texts.push(value);
        self.texts[self.texts.len() - 1].as_ptr()
    }

    fn id(&mut self, id: &Identifier) -> Result<kmip_id, Failure> {
        Ok(kmip_id {
            text: self.text(identifier(id)?),
            kind: identifier_kind(id),
            number: 0,
        })
    }

    fn bytes(&mut self, value: Vec<u8>) -> kmip_bytes {
        if value.is_empty() {
            // Rust's own pointer is an address nothing lives at, which a
            // language that looks at every pointer (Go) does not accept.
            return kmip_bytes { data: &0, len: 0 };
        }
        let (data, len) = (value.as_ptr(), value.len());
        self.bytes.push(value);
        kmip_bytes { data, len }
    }

    fn some(&mut self, value: Option<Vec<u8>>) -> kmip_bytes {
        value.map_or(NO_BYTES, |value| self.bytes(value))
    }

    fn parameters(
        &mut self,
        value: Option<CryptographicParameters>,
        version: Version,
    ) -> Result<kmip_bytes, Failure> {
        let Some(value) = value else {
            return Ok(NO_BYTES);
        };
        let item = Attribute::CryptographicParameters(value).encode(version);
        let item = item.map_err(|why| Failure::new(crate::INTERNAL, why.to_string()))?;
        Ok(self.bytes(encoded(&item)?))
    }
}

impl kmip_agility_step {
    /// One of `size` that holds nothing.
    fn empty(size: usize) -> kmip_agility_step {
        kmip_agility_step {
            size,
            operation: 0,
            maximum_items: 0,
            offset_items: 0,
            offset: 0,
            has_offset: false,
            problems: 0,
            unique_identifier: NO_ID,
            public_key: NO_ID,
            items: ptr::null_mut(),
            items_len: 0,
            json: ptr::null_mut(),
            fields: ptr::null_mut(),
            fields_len: 0,
            ephemeral: false,
            next: ptr::null_mut(),
            encrypted: ptr::null(),
            signatures: [ptr::null(); 2],
            checks: [0; 2],
            check_whys: [ptr::null(); 2],
            owner: ptr::null_mut(),
            send_once: false,
            created: false,
            left: ptr::null(),
            left_count: 0,
        }
    }

    /// Writes `request` here.
    fn ask(&mut self, request: Step) -> Result<(), Failure> {
        // Both first: nothing is left to free if one fails.
        let items = encoded(&Ttlv::structure(Tag::Attributes, request.items))?;
        let fields = encoded(&Ttlv::structure(Tag::RequestPayload, request.fields))?;
        (self.items, self.items_len) = give_bytes(items);
        (self.fields, self.fields_len) = give_bytes(fields);
        self.operation = request.operation.value();
        self.maximum_items = request.maximum_items.unwrap_or(0);
        self.offset_items = request.offset_items.unwrap_or(0);
        self.has_offset = request.offset.is_some();
        self.offset = request.offset.unwrap_or(0);
        self.unique_identifier = kmip_id {
            text: owned(request.unique_identifier),
            kind: u32::from(request.reference),
            number: 0,
        };
        self.ephemeral = request.ephemeral;
        self.send_once = request.send_once;
        Ok(())
    }

    /// Frees what it points to, and empties it.
    ///
    /// # Safety
    ///
    /// Its pointers are those `kmip_agility_steps_next` gave.
    unsafe fn release(&mut self) {
        // SAFETY: the caller's promise.
        unsafe {
            kmip_agility_string_free(self.unique_identifier.text.cast_mut());
            kmip_agility_string_free(self.public_key.text.cast_mut());
            kmip_agility_string_free(self.json);
            free_bytes(self.items, self.items_len);
            free_bytes(self.fields, self.fields_len);
            if !self.owner.is_null() {
                drop(Box::from_raw(self.owner));
            }
            if !self.next.is_null() {
                Box::from_raw(self.next).release();
            }
        }
        *self = kmip_agility_step::empty(self.size);
    }
}

fn encoded(item: &Ttlv) -> Result<Vec<u8>, Failure> {
    ttlv::encode(item).map_err(|why| Failure::new(crate::INTERNAL, why.to_string()))
}

/// An identifier a server gave, for C: one with a zero byte is refused, since
/// changed or cut it would name another object.
fn identifier(id: &Identifier) -> Result<CString, Failure> {
    CString::new(id.to_string()).map_err(|_| {
        let why = format!("the identifier {id:?} has a zero byte, which C text cannot hold");
        kmipkit::Error::UnexpectedResponse(why).into()
    })
}

/// The same with its kind.
fn told(id: &Identifier) -> Result<Told, Failure> {
    Ok(Told(kmip_id {
        text: identifier(id)?.into_raw(),
        kind: identifier_kind(id),
        number: 0,
    }))
}

fn owned(text_of: Option<String>) -> *mut c_char {
    text_of.map_or(ptr::null_mut(), given)
}

/// A task under way (`kmip_agility_steps`).
pub struct kmip_agility_steps {
    steps: Steps,
    version: Version,
    /// The answers of the requests given last, until the next step.
    answers: Vec<Answer>,
}

enum Answer {
    /// It may have a plaintext.
    Payload(Zeroizing<Vec<u8>>),
    Failed(SendFailure),
}

impl Answer {
    fn told(&self) -> SendAnswer<'_> {
        match self {
            Answer::Payload(bytes) => SendAnswer::Payload(bytes),
            Answer::Failed(why) => SendAnswer::Failed(why),
        }
    }
}

/// An identifier that owns its text ([`told`]).
struct Told(kmip_id);

impl Told {
    /// For who frees its text with `kmip_agility_string_free`.
    fn into_raw(self) -> kmip_id {
        ManuallyDrop::new(self).0
    }
}

impl Drop for Told {
    fn drop(&mut self) {
        // SAFETY: made by `told`, and freed here only.
        unsafe { kmip_agility_string_free(self.0.text.cast_mut()) };
    }
}

/// What an error says besides its text.
#[derive(Default)]
pub(crate) struct Found {
    named: Option<Told>,
    replaced: Vec<Told>,
    waiting: Vec<Told>,
    checks: Option<[(u32, CString); 2]>,
    several: Vec<Told>,
    /// Its `left`, and their texts.
    owner: kmip_agility_owner,
    during: u32,
    may_repeat: bool,
    /// Which of the failures told it is of, 1 being the last; 0: of none.
    cause: usize,
}

impl Found {
    fn of(error: KeyError) -> Result<Option<Box<Found>>, Failure> {
        let texts = |ids: Vec<Identifier>| ids.iter().map(told).collect::<Result<_, _>>();
        let found = match error {
            KeyError::Unfinished(unfinished) => Found {
                named: unfinished.named.as_ref().map(told).transpose()?,
                replaced: texts(unfinished.replaced)?,
                waiting: texts(unfinished.waiting)?,
                ..Found::default()
            },
            KeyError::Several { ids, made, .. } => {
                let mut found = Found {
                    several: texts(ids)?,
                    ..Found::default()
                };
                made.map_or(Ok(()), |made| found.owner.left(*made))?;
                found
            }
            KeyError::Interrupted(it) => {
                let mut found = Found {
                    during: it.during.value(),
                    may_repeat: it.may_repeat,
                    ..Found::default()
                };
                for left in it.left {
                    found.owner.left(left)?;
                }
                found
            }
            KeyError::NotVerified { checks, .. } => Found {
                checks: match checks {
                    Some(checks) => Some(checks.map(check)),
                    None => return Ok(None),
                },
                ..Found::default()
            },
            _ => return Ok(None),
        };
        Ok(Some(Box::new(found)))
    }
}

/// `KMIP_AGILITY_CHECK_*`, and why.
fn check(check: SignatureCheck) -> (u32, CString) {
    match check {
        SignatureCheck::Valid => (1, CString::default()),
        SignatureCheck::Invalid => (2, CString::default()),
        SignatureCheck::Denied(why) => (3, text(why)),
        SignatureCheck::Unknown(why) => (4, text(why)),
        // Of a later kmipkit-agility: whatever it is, not known here.
        other => (4, text(other.to_string())),
    }
}

impl From<StepsError> for Failure {
    fn from(error: StepsError) -> Failure {
        let status = match error {
            StepsError::Key(KeyError::Client(error)) => return error.into(),
            StepsError::Misused(why) => return Failure::argument(why),
            StepsError::Sending => SENDING,
            StepsError::Key(KeyError::NotFound(_)) => NOT_FOUND,
            StepsError::Key(KeyError::Several { .. }) => SEVERAL,
            StepsError::Key(KeyError::Interrupted(_)) => INTERRUPTED,
            StepsError::Key(KeyError::NotAsRecipe(_)) => NOT_AS_RECIPE,
            StepsError::Key(KeyError::Expired(_)) => EXPIRED,
            StepsError::Key(KeyError::Unfinished(_)) => UNFINISHED,
            StepsError::Key(KeyError::PlaintextNeeded(_)) => PLAINTEXT_NEEDED,
            StepsError::Key(KeyError::WrongData(_)) => WRONG_DATA,
            StepsError::Key(KeyError::NotVerified { .. }) => NOT_VERIFIED,
            // NotKnown, or a kind this library does not know: nothing was
            // rotated.
            _ => NOT_KNOWN,
        };
        let mut failure = Failure::new(status, error.to_string());
        if let StepsError::Key(error) = error {
            match Found::of(error) {
                Ok(found) => failure.found = found,
                Err(why) => {
                    return Failure::new(
                        why.status,
                        format!("{}; {}", why.message, failure.message),
                    );
                }
            }
        }
        failure
    }
}

/// What `read` gives of what `error` says besides its text, or `fallback`.
unsafe fn found<T>(
    error: *const kmip_agility_error,
    fallback: T,
    read: impl FnOnce(&Found) -> Option<T>,
) -> T {
    let value = guard_value(None, || {
        // SAFETY: null or an error of this library.
        read(unsafe { error.as_ref() }?.found.as_deref()?)
    });
    value.unwrap_or(fallback)
}

/// Of an unfinished migration, the *Active* key with the name, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_named(
    error: *const kmip_agility_error,
) -> *const kmip_id {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            Some(&raw const it.named.as_ref()?.0)
        })
    }
}

/// Of an unfinished migration, the keys the new ones replace.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_replaced(
    error: *const kmip_agility_error,
    index: usize,
) -> *const kmip_id {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            Some(&raw const it.replaced.get(index)?.0)
        })
    }
}

/// Of an unfinished migration, the keys that wait for the name.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_waiting(
    error: *const kmip_agility_error,
    index: usize,
) -> *const kmip_id {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            Some(&raw const it.waiting.get(index)?.0)
        })
    }
}

/// Of several objects with the name, each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_several(
    error: *const kmip_agility_error,
    index: usize,
) -> *const kmip_id {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            Some(&raw const it.several.get(index)?.0)
        })
    }
}

/// What the task made and is in the server, or may be.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_left(
    error: *const kmip_agility_error,
    index: usize,
) -> *const kmip_left {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            it.owner.left.get(index).map(ptr::from_ref)
        })
    }
}

/// Of an interrupted task, the operation that did not go well.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_during(error: *const kmip_agility_error) -> u32 {
    // SAFETY: the caller's contract, passed on.
    unsafe { found(error, 0, |it| Some(it.during)) }
}

/// The same, whether to do the task again can make nothing twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_may_repeat(error: *const kmip_agility_error) -> bool {
    // SAFETY: the caller's contract, passed on.
    unsafe { found(error, false, |it| Some(it.may_repeat)) }
}

/// Which of the failures told to the task it is of, 1 being the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_cause(error: *const kmip_agility_error) -> usize {
    // SAFETY: the caller's contract, passed on.
    unsafe { found(error, 0, |it| Some(it.cause)) }
}

/// Of two signatures that were not verified, what each is.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_check(
    error: *const kmip_agility_error,
    index: usize,
) -> u32 {
    // SAFETY: the caller's contract, passed on.
    unsafe { found(error, 0, |it| Some(it.checks.as_ref()?.get(index)?.0)) }
}

/// The same, why; null if it was not looked at.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_error_check_why(
    error: *const kmip_agility_error,
    index: usize,
) -> *const c_char {
    // SAFETY: the caller's contract, passed on.
    unsafe {
        found(error, ptr::null(), |it| {
            Some(it.checks.as_ref()?.get(index)?.1.as_ptr())
        })
    }
}

/// The bytes `value` lends, which are required: there may be none, but null
/// is a field that was not given, and is not signed for an empty text.
unsafe fn lent<'a>(value: kmip_bytes, what: &str) -> Result<&'a [u8], Failure> {
    if value.data.is_null() {
        return Err(Failure::argument(format!("{what} is null")));
    }
    // SAFETY: the caller's contract, passed on.
    unsafe { bytes_at(value.data, value.len, what) }
}

/// The same, `None` if they are null.
unsafe fn lent_or_none(value: kmip_bytes, what: &str) -> Result<Option<Vec<u8>>, Failure> {
    if value.data.is_null() && value.len == 0 {
        return Ok(None);
    }
    // SAFETY: the caller's contract, passed on.
    Ok(Some(unsafe { lent(value, what) }?.to_vec()))
}

/// The *Cryptographic Parameters* in `value`, or `None`.
unsafe fn parameters_at(
    value: kmip_bytes,
    version: Version,
) -> Result<Option<CryptographicParameters>, Failure> {
    let wrong = |why: String| {
        Failure::argument(format!(
            "cryptographic_parameters is not a Cryptographic Parameters structure in TTLV: {why}"
        ))
    };
    // SAFETY: the caller's contract, passed on.
    let Some(bytes) = (unsafe { lent_or_none(value, "cryptographic_parameters") })? else {
        return Ok(None);
    };
    let item = ttlv::decode(&bytes).map_err(|why| wrong(why.to_string()))?;
    match Attribute::decode(&item, version) {
        Ok(Attribute::CryptographicParameters(parameters)) => Ok(Some(parameters)),
        Ok(_) => Err(wrong("it is another item".to_string())),
        Err(why) => Err(wrong(why.to_string())),
    }
}

/// The structure at `pointer`, which may not be null.
unsafe fn one<T>(pointer: *const T, what: &str) -> Result<T, Failure> {
    // SAFETY: the caller's contract, passed on.
    unsafe { sized(pointer, what) }?.ok_or_else(|| Failure::argument(format!("{what} is null")))
}

/// The identifier of a structure.
unsafe fn named(id: kmip_id, what: &str) -> Result<Identifier, Failure> {
    // SAFETY: the caller's contract, passed on.
    let text = unsafe { str_at(id.text, what) }?.to_string();
    match id.kind {
        0 => Ok(Identifier::Id(text)),
        1 => Ok(Identifier::Reference(text)),
        _ => Err(Failure::argument(format!(
            "{what} is an identifier: its kind is KMIP_ID_TEXT or KMIP_ID_REFERENCE"
        ))),
    }
}

unsafe fn encrypted_at(
    pointer: *const kmip_agility_encrypted,
    version: Version,
) -> Result<Encrypted, Failure> {
    // SAFETY: the caller's contract, for the structure and what it has.
    unsafe {
        let it = one(pointer, "task.encrypted")?;
        let id = named(it.unique_identifier, "encrypted.unique_identifier")?;
        let mut encrypted = Encrypted::new(id, lent(it.data, "encrypted.data")?);
        encrypted.iv_counter_nonce = lent_or_none(it.iv_counter_nonce, "iv_counter_nonce")?;
        encrypted.authenticated_encryption_tag =
            lent_or_none(it.authenticated_encryption_tag, "the tag")?;
        encrypted.authenticated_encryption_additional_data = lent_or_none(
            it.authenticated_encryption_additional_data,
            "the additional data",
        )?;
        encrypted.cryptographic_parameters = parameters_at(it.cryptographic_parameters, version)?;
        Ok(encrypted)
    }
}

/// The old keys of a task.
unsafe fn old_keys_at(
    keys: *const *const kmip_agility_old_key,
    count: usize,
    version: Version,
) -> Result<Vec<OldKey>, Failure> {
    // SAFETY: the header says it has that many pointers.
    let keys = unsafe { array_at(keys, count, "task.old_keys") }?;
    let read = |key: &*const kmip_agility_old_key| {
        // SAFETY: the caller's contract, for each structure and what it has.
        unsafe {
            let it = one(*key, "a key of task.old_keys")?;
            let mut key = OldKey::new(named(it.unique_identifier, "old_key.unique_identifier")?);
            key.cryptographic_parameters = parameters_at(it.cryptographic_parameters, version)?;
            Ok(key)
        }
    };
    keys.iter().map(read).collect()
}

unsafe fn sign_with_at(
    pointer: *const kmip_agility_sign_with,
    version: Version,
) -> Result<SignWith, Failure> {
    // SAFETY: the caller's contract, for the structure and what it has.
    unsafe {
        let it = one(pointer, "task.keys")?;
        let mut with = SignWith::new(
            str_at(it.recipe, "keys.recipe")?,
            str_at(it.name, "keys.name")?,
        );
        with.cryptographic_parameters = parameters_at(it.cryptographic_parameters, version)?;
        Ok(with)
    }
}

unsafe fn signature_at(
    pointer: *const kmip_agility_signature,
    version: Version,
) -> Result<KeySignature, Failure> {
    // SAFETY: the caller's contract, for the structure and what it has.
    unsafe {
        let it = one(pointer, "task.signatures")?;
        let mut signature = KeySignature::new(
            named(it.public_key, "signatures.public_key")?,
            lent(it.signature, "signatures.signature")?,
        );
        signature.cryptographic_parameters = parameters_at(it.cryptographic_parameters, version)?;
        Ok(signature)
    }
}

/// `options`, if they are among `known`.
fn options_of(options: u32, known: u32) -> Result<u32, Failure> {
    match options & !known {
        0 => Ok(options),
        other => Err(Failure::argument(format!(
            "task.options has {other:#x}, which is not a KMIP_AGILITY_OPTION_* of this task"
        ))),
    }
}

/// Begins `task` with a client that speaks the KMIP version `version`:
/// nothing is sent yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_guard_start(
    guard: *const kmip_agility_guard,
    task: *const kmip_agility_task,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        // SAFETY: the header's contract for the arguments.
        let guard = unsafe { guard_at(guard) }?;
        let task = unsafe { one(task, "task") }?;
        let version = version_of(version)?;
        // SAFETY: the header's contract for the texts of the task.
        let name = || unsafe { str_at(task.name, "task.name") }.map(str::to_string);
        // SAFETY: the same.
        let recipe = || unsafe { str_at(task.recipe, "task.recipe") }.map(str::to_string);
        // SAFETY: the header's contract for the bytes of the task.
        let data =
            || unsafe { lent(task.data, "task.data") }.map(|data| Secret::new(data.to_vec()));
        let asked = match task.kind {
            1 => Asked::Key { name: name()? },
            2 | 3 => {
                let mut options = RotateOptions::default();
                // SAFETY: null or a number of the caller's.
                options.offset = unsafe { task.offset.as_ref() }.copied();
                Asked::Rotate {
                    recipe: recipe()?,
                    name: name()?,
                    options,
                    if_due: task.kind == 3,
                }
            }
            4 => Asked::Inventory(pages_of(task.page_size)),
            5 => {
                let asked = options_of(task.options, WITHOUT_TRIAL)?;
                Asked::Migrate {
                    recipe: recipe()?,
                    name: name()?,
                    options: MigrateOptions::default().trial(asked & WITHOUT_TRIAL == 0),
                }
            }
            6 => {
                let asked = options_of(task.options, THROUGH_THE_CLIENT)?;
                let mut options = ReencryptOptions::default();
                options.through_the_client = asked & THROUGH_THE_CLIENT != 0;
                // SAFETY: the header's contract for what the task points to.
                let data = unsafe {
                    options.cryptographic_parameters =
                        parameters_at(task.cryptographic_parameters, version)?;
                    options.old_keys = old_keys_at(task.old_keys, task.old_keys_count, version)?;
                    encrypted_at(task.encrypted, version)?
                };
                Asked::Reencrypt {
                    recipe: recipe()?,
                    name: name()?,
                    data,
                    options,
                }
            }
            7 => {
                let [one, other] = task.keys;
                // SAFETY: the same.
                let keys = unsafe { [sign_with_at(one, version)?, sign_with_at(other, version)?] };
                Asked::SignDual {
                    keys,
                    data: data()?,
                }
            }
            8 => {
                let known = ONE_IS_ENOUGH | ACCEPT_DENIED | WITHOUT_PRIVATE_KEY;
                let asked = options_of(task.options, known)?;
                let mut options = VerifyOptions::default();
                options.one_is_enough = asked & ONE_IS_ENOUGH != 0;
                options.accept_denied = asked & ACCEPT_DENIED != 0;
                options.without_private_key = asked & WITHOUT_PRIVATE_KEY != 0;
                let [one, other] = task.signatures;
                // SAFETY: the same.
                let signatures =
                    unsafe { [signature_at(one, version)?, signature_at(other, version)?] };
                Asked::VerifyDual {
                    data: data()?,
                    signatures,
                    options,
                }
            }
            9 => Asked::KeyOrCreate {
                recipe: recipe()?,
                name: name()?,
            },
            10 => Asked::PlanMigration {
                recipe: recipe()?,
                name: name()?,
            },
            other => {
                return Err(Failure::argument(format!(
                    "{other} is not a KMIP_AGILITY_TASK_*"
                )));
            }
        };
        // SAFETY: checked not null.
        unsafe { *out = started(guard.steps(asked, version), version) };
        Ok(())
    })
}

/// `steps` for the caller, to free with `kmip_agility_steps_free`.
// shortcut: `version` is the connection's and every answer is read in it
// (`read`, in steps.rs of kmipkit-agility); the version of an answer needs
// a field in `kmip_agility_steps_answer`, if a real server answers in
// another.
fn started(steps: Steps, version: Version) -> *mut kmip_agility_steps {
    Box::into_raw(Box::new(kmip_agility_steps {
        steps,
        version,
        answers: Vec::new(),
    }))
}

/// Begins to read the keys of a server without policies, as
/// `kmip_agility_guard_start` begins a task.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_inventory_start(
    page_size: u32,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        let version = version_of(version)?;
        let steps = Steps::inventory(pages_of(page_size), version);
        // SAFETY: checked not null.
        unsafe { *out = started(steps, version) };
        Ok(())
    })
}

/// How an inventory is read; 0: the default.
fn pages_of(page_size: u32) -> InventoryOptions {
    InventoryOptions::default().page_size(page_size)
}

/// The options at `options`; null: the defaults.
unsafe fn inventory_options_at(
    options: *const kmip_agility_inventory_options,
) -> Result<InventoryOptions, Failure> {
    // SAFETY: the header's contract for `options`.
    let Some(given) = (unsafe { sized(options, "options") })? else {
        return Ok(InventoryOptions::default());
    };
    let limit = u64::try_from(given.time_limit_ms).map_or(Duration::MAX, Duration::from_millis);
    Ok(pages_of(given.page_size).time_limit(limit))
}

/// Begins an inventory with its `options`: of the policies of `guard` or, if
/// it is null, without policies.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_inventory_start_with(
    guard: *const kmip_agility_guard,
    options: *const kmip_agility_inventory_options,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        let version = version_of(version)?;
        // SAFETY: the header's contract for `options`.
        let options = unsafe { inventory_options_at(options) }?;
        let steps = if guard.is_null() {
            Steps::inventory(options, version)
        } else {
            // SAFETY: the header's contract for `guard`.
            unsafe { guard_at(guard) }?.steps(Asked::Inventory(options), version)
        };
        // SAFETY: checked not null.
        unsafe { *out = started(steps, version) };
        Ok(())
    })
}

/// `kmip_agility_certificates_start` with its `options`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_certificates_start_with(
    within_seconds: u64,
    options: *const kmip_agility_inventory_options,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        let version = version_of(version)?;
        // SAFETY: the header's contract for `options`.
        let options = unsafe { inventory_options_at(options) }?;
        let within = Duration::from_secs(within_seconds);
        let steps = Steps::certificates(within, options, version);
        // SAFETY: checked not null.
        unsafe { *out = started(steps, version) };
        Ok(())
    })
}

/// Begins to read the certificates of a server, as `kmip_agility_guard_start`
/// begins a task: those that end in `within_seconds` are marked.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_certificates_start(
    within_seconds: u64,
    page_size: u32,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        let version = version_of(version)?;
        let within = Duration::from_secs(within_seconds);
        let steps = Steps::certificates(within, pages_of(page_size), version);
        // SAFETY: checked not null.
        unsafe { *out = started(steps, version) };
        Ok(())
    })
}

/// Begins the renewal of a certificate, in the same way.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_renewal_start(
    renewal: *const kmip_agility_renewal,
    version: u32,
    out: *mut *mut kmip_agility_steps,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        required(out, "out")?;
        let version = version_of(version)?;
        let mut options = RenewOptions::default();
        // SAFETY: the header's contract for the structure and what it has.
        let certificate = unsafe {
            let it = one(renewal, "renewal")?;
            options.offset = it.offset.as_ref().copied();
            if !it.public_key.text.is_null() || it.public_key.kind != 0 {
                options.public_key = Some(named(it.public_key, "renewal.public_key")?);
            }
            options.certificate_request =
                lent_or_none(it.certificate_request, "renewal.certificate_request")?;
            if let Some(bytes) = lent_or_none(it.attributes, "renewal.attributes")? {
                let wrong = |why: String| {
                    Failure::argument(format!(
                        "renewal.attributes is not an Attributes structure in TTLV: {why}"
                    ))
                };
                let item = ttlv::decode(&bytes).map_err(|why| wrong(why.to_string()))?;
                options.attributes = Attribute::decode_all(&item, Tag::Attributes, version)
                    .map_err(|why| wrong(why.to_string()))?;
            }
            named(it.certificate, "renewal.certificate")?
        };
        let steps = Steps::renew_certificate(certificate, options, version);
        // SAFETY: checked not null.
        unsafe { *out = started(steps, version) };
        Ok(())
    })
}

/// The version `number` (`KMIP_VERSION_*`) says.
pub(crate) fn version_of(number: u32) -> Result<Version, Failure> {
    Version::from_parts((number >> 8) as i32, (number & 0xff) as i32)
        .ok_or_else(|| Failure::argument(format!("{number:#06x} is not a KMIP_VERSION_*")))
}

/// Gives the answer of a request of the last step: its payload, or why
/// there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_steps_answer(
    steps: *mut kmip_agility_steps,
    payload: *const u8,
    len: usize,
    failure: *const kmip_agility_failure,
) {
    guard_void(|| {
        // SAFETY: null or a task of this library, which no other thread uses.
        let Some(steps) = (unsafe { steps.as_mut() }) else {
            return;
        };
        // Whatever they hold, they are the answer: the new key of a rotation
        // must not be lost for a text or a null.
        // SAFETY: the header's contract for `failure`.
        let answer = match unsafe { failure_at(failure) } {
            Some(why) => Answer::Failed(why),
            None if payload.is_null() => {
                Answer::Failed(SendFailure::new("the program gave no answer"))
            }
            None => {
                // SAFETY: the header says `payload` has `len` bytes.
                let bytes = unsafe { std::slice::from_raw_parts(payload, len) };
                Answer::Payload(Zeroizing::new(bytes.to_vec()))
            }
        };
        steps.answers.push(answer);
    })
}

/// Why a request has no answer; `None` if `failure` is null. One that cannot be
/// read is a failure all the same, that says so.
unsafe fn failure_at(failure: *const kmip_agility_failure) -> Option<SendFailure> {
    // SAFETY: the caller's contract, passed on.
    let its = match unsafe { sized(failure, "failure") } {
        Ok(its) => its?,
        Err(why) => return Some(SendFailure::new(why.message)),
    };
    let message = if its.message.is_null() {
        "the request failed".to_string()
    } else {
        // SAFETY: not null, and the header says it ends with a zero byte.
        let message = unsafe { std::ffi::CStr::from_ptr(its.message) };
        message.to_string_lossy().into_owned()
    };
    let mut why = SendFailure::new(message);
    why.status = its.status;
    why.connection_lost = its.connection_lost;
    why.nothing_was_sent = its.nothing_was_sent;
    why.result_status = (its.result_status != 0).then(|| Enumerated::from_value(its.result_status));
    why.result_reason = (its.result_reason != 0).then(|| Enumerated::from_value(its.result_reason));
    // SAFETY: the header's contract for its bytes.
    let value = unsafe { lent_or_none(its.correlation_value, "failure.correlation_value") };
    why.correlation_value = value.ok().flatten();
    Some(why)
}

/// Receives in `out` what comes after the answers given, or the first time:
/// the next request, or the end.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_steps_next(
    steps: *mut kmip_agility_steps,
    out: *mut kmip_agility_step,
    error: *mut *mut kmip_agility_error,
) -> kmip_status {
    call(error, || {
        // SAFETY: null or a task of this library, which no other thread uses.
        let steps = unsafe { steps.as_mut() };
        // Taken first, whatever comes: after a misuse they are all given again.
        let answers = steps.map(|steps| (std::mem::take(&mut steps.answers), steps));
        // SAFETY: the caller's structure.
        let step = unsafe { sized_mut(out, "out") }?;
        // Emptied first: what a reused structure points to is not the
        // library's to free.
        *step = kmip_agility_step::empty(step.size);
        let (answers, steps) = answers.ok_or_else(|| Failure::argument("steps is null"))?;
        let given: Vec<_> = answers.iter().map(Answer::told).collect();
        let answer = match &given[..] {
            [] => None,
            [one] => Some(*one),
            several => Some(SendAnswer::Together(several)),
        };
        let next = steps.steps.next(answer).map_err(|why| {
            let mut failure = Failure::from(why);
            if steps.steps.cause() != 0 {
                failure.found.get_or_insert_default().cause = steps.steps.cause();
            }
            failure
        });
        match next? {
            Next::Send(request) => step.ask(request)?,
            Next::SendTogether(requests) => {
                // From the last to the first, each pointing to the one after.
                let mut requests = requests.into_iter().rev().peekable();
                while let Some(request) = requests.next() {
                    if let Err(why) = step.ask(request) {
                        // SAFETY: what this call wrote.
                        unsafe { step.release() };
                        return Err(why);
                    }
                    if requests.peek().is_some() {
                        let empty = kmip_agility_step::empty(step.size);
                        let mut after = std::mem::replace(step, empty);
                        // This one is the library's, whatever the caller's has.
                        after.size = size_of::<kmip_agility_step>();
                        step.next = Box::into_raw(Box::new(after));
                    }
                }
            }
            Next::Done(done) => {
                let mut owner = kmip_agility_owner::default();
                if let Some(encrypted) = done.encrypted {
                    let parameters = encrypted.cryptographic_parameters;
                    owner.encrypted = Some(kmip_agility_encrypted {
                        size: size_of::<kmip_agility_encrypted>(),
                        unique_identifier: owner.id(&encrypted.unique_identifier)?,
                        data: owner.bytes(encrypted.data),
                        iv_counter_nonce: owner.some(encrypted.iv_counter_nonce),
                        authenticated_encryption_tag: owner
                            .some(encrypted.authenticated_encryption_tag),
                        authenticated_encryption_additional_data: owner
                            .some(encrypted.authenticated_encryption_additional_data),
                        cryptographic_parameters: owner.parameters(parameters, steps.version)?,
                    });
                }
                for signature in done.signatures.into_iter().flatten() {
                    let parameters = signature.cryptographic_parameters;
                    let signature = kmip_agility_signature {
                        size: size_of::<kmip_agility_signature>(),
                        public_key: owner.id(&signature.public_key)?,
                        signature: owner.bytes(signature.signature),
                        cryptographic_parameters: owner.parameters(parameters, steps.version)?,
                    };
                    owner.signatures.push(signature);
                }
                for (index, (kind, why)) in
                    (done.checks.into_iter().flatten().map(check)).enumerate()
                {
                    step.checks[index] = kind;
                    step.check_whys[index] = owner.text(why);
                }
                done.left.into_iter().try_for_each(|it| owner.left(it))?;
                if let Some(key) = done.key {
                    let public_key = key.public_key.as_ref().map(told).transpose()?;
                    step.unique_identifier = told(&key.unique_identifier)?.into_raw();
                    step.public_key = public_key.map_or(NO_ID, Told::into_raw);
                }
                // Nothing fails from here on: what is written is the caller's.
                step.created = done.created;
                step.json = owned(done.json);
                step.problems = done.problems.iter().fold(0, |all, kind| all | bit(*kind));
                if owner.texts.is_empty() {
                    return Ok(()); // of a task that gives none of these
                }
                let owner = Box::into_raw(Box::new(owner));
                step.owner = owner;
                // SAFETY: just made, and not changed until it is freed.
                let owner = unsafe { &*owner };
                step.encrypted = owner.encrypted.as_ref().map_or(ptr::null(), ptr::from_ref);
                step.left_count = owner.left.len();
                if !owner.left.is_empty() {
                    step.left = owner.left.as_ptr();
                }
                for (index, signature) in owner.signatures.iter().enumerate() {
                    step.signatures[index] = signature;
                }
            }
            _ => {
                return Err(Failure::new(
                    crate::INTERNAL,
                    "a step this library does not know",
                ));
            }
        }
        Ok(())
    })
}

/// `KMIP_AGILITY_PROBLEM_*`.
fn bit(kind: RotationProblemKind) -> u32 {
    match kind {
        RotationProblemKind::NameNotMoved => 1,
        RotationProblemKind::NotActive => 1 << 1,
        RotationProblemKind::Dates => 1 << 2,
        RotationProblemKind::ReplacedNotActive => 1 << 3,
        RotationProblemKind::NotMarked => 1 << 4,
        RotationProblemKind::Unread => 1 << 5,
        RotationProblemKind::NotAsRecipe => 1 << 6,
        RotationProblemKind::NotLinked => 1 << 7,
        RotationProblemKind::OtherNames => 1 << 8,
        RotationProblemKind::NotAsReplaced => 1 << 9,
        RotationProblemKind::NotTried => 1 << 10,
        RotationProblemKind::WrongAnswer => 1 << 11,
        // Of a later kmipkit-agility: there is a problem, whatever it is.
        _ => 1 << 31,
    }
}

/// `value` for the caller, to free with `kmip_agility_string_free`.
fn given(value: String) -> *mut c_char {
    CString::into_raw(text(value))
}

/// Frees what a step points to, and empties it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_step_free(step: *mut kmip_agility_step) {
    guard_void(|| {
        // SAFETY: null or the caller's structure.
        let Ok(step) = (unsafe { sized_mut(step, "step") }) else {
            return;
        };
        // SAFETY: what `kmip_agility_steps_next` gave.
        unsafe { step.release() };
    })
}

/// Frees a task under way, ended or not. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_agility_steps_free(steps: *mut kmip_agility_steps) {
    guard_void(|| {
        if !steps.is_null() {
            // SAFETY: a task this library began, not freed before.
            drop(unsafe { Box::from_raw(steps) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each thing that the error of the client says is kept, and what cannot be read is
    /// a failure all the same.
    #[test]
    fn a_failure_is_read_whole() {
        let value = [7u8, 0, 7];
        let mut told = kmip_agility_failure {
            size: size_of::<kmip_agility_failure>(),
            message: c"not yet".as_ptr(),
            correlation_value: kmip_bytes {
                data: value.as_ptr(),
                len: value.len(),
            },
            status: 8,
            result_status: 2,
            result_reason: 0x1234_5678,
            connection_lost: true,
            nothing_was_sent: true,
        };
        // SAFETY: what it points to lives in this function.
        let read = unsafe { failure_at(&told) }.unwrap();
        let mut expected = SendFailure::new("not yet");
        expected.status = 8;
        expected.connection_lost = true;
        expected.nothing_was_sent = true;
        expected.result_status = Some(Enumerated::from_value(2));
        expected.result_reason = Some(Enumerated::from_value(0x1234_5678));
        expected.correlation_value = Some(value.to_vec());
        assert_eq!(read, expected);
        told.size = 1;
        // SAFETY: the same.
        let read = unsafe { failure_at(&told) }.unwrap();
        assert!(
            !read.nothing_was_sent && read.message.contains("size"),
            "{read:?}"
        );
        // SAFETY: null is taken.
        assert!(unsafe { failure_at(ptr::null()) }.is_none());
    }

    /// Under Miri (`cargo +nightly miri test -p kmipkit-agility-ffi --lib
    /// end_points`), also that no text moved after its pointer was taken.
    #[test]
    fn what_the_end_points_to_is_there() {
        let mut owner = kmip_agility_owner::default();
        let whys = ["one", "two", "three", "four", "five"].map(|why| (why, owner.text(text(why))));
        let empty = owner.some(Some(Vec::new()));
        let owner = Box::new(owner);
        for (why, pointer) in whys {
            // SAFETY: the owner is alive.
            let read = unsafe { std::ffi::CStr::from_ptr(pointer) };
            assert_eq!(read.to_str(), Ok(why));
        }
        // Present, at an address that something lives at.
        assert!(empty.len == 0 && empty.data as usize > 4096);
        drop(owner);
    }

    /// The statuses and the bits are those of the header, all different.
    #[test]
    fn every_kind_is_one_of_the_header() {
        let header = include_str!("../include/kmipkit_agility.h").replace("\r\n", "\n");
        let defines = |name: &str, value: u32| {
            let line = format!("#define KMIP_AGILITY_{name} {value}u\n");
            assert!(header.contains(&line), "{line}");
        };
        let why = String::new;
        for (error, name, status) in [
            (KeyError::NotFound(why()), "NOT_FOUND", 125),
            (KeyError::NotAsRecipe(why()), "NOT_AS_RECIPE", 127),
            (KeyError::NotKnown(why()), "NOT_KNOWN", 128),
            (KeyError::Expired(why()), "EXPIRED", 129),
            (KeyError::PlaintextNeeded(why()), "PLAINTEXT_NEEDED", 132),
            (KeyError::WrongData(why()), "WRONG_DATA", 133),
        ] {
            assert_eq!(Failure::from(StepsError::Key(error)).status, status);
            defines(&format!("STATUS_{name}"), status);
        }
        assert_eq!(Failure::from(StepsError::Sending).status, 130);
        defines("STATUS_SENDING", 130);
        // Those with data are made by the library alone: tests/c/migration.c.
        defines("STATUS_UNFINISHED", UNFINISHED);
        defines("STATUS_NOT_VERIFIED", NOT_VERIFIED);
        defines("STATUS_SEVERAL", SEVERAL);
        defines("STATUS_INTERRUPTED", INTERRUPTED);
        for (name, option) in [
            ("THROUGH_THE_CLIENT", THROUGH_THE_CLIENT),
            ("ONE_IS_ENOUGH", ONE_IS_ENOUGH),
            ("ACCEPT_DENIED", ACCEPT_DENIED),
            ("WITHOUT_PRIVATE_KEY", WITHOUT_PRIVATE_KEY),
            ("WITHOUT_TRIAL", WITHOUT_TRIAL),
        ] {
            defines(&format!("OPTION_{name}"), option);
        }
        for (it, name) in [
            (SignatureCheck::Valid, "VALID"),
            (SignatureCheck::Invalid, "INVALID"),
            (SignatureCheck::Denied(why()), "DENIED"),
            (SignatureCheck::Unknown(why()), "UNKNOWN"),
        ] {
            defines(&format!("CHECK_{name}"), check(it).0);
        }
        for (kind, name) in [
            (RotationProblemKind::NameNotMoved, "NAME_NOT_MOVED"),
            (RotationProblemKind::NotActive, "NOT_ACTIVE"),
            (RotationProblemKind::Dates, "DATES"),
            (
                RotationProblemKind::ReplacedNotActive,
                "REPLACED_NOT_ACTIVE",
            ),
            (RotationProblemKind::NotMarked, "NOT_MARKED"),
            (RotationProblemKind::Unread, "UNREAD"),
            (RotationProblemKind::NotAsRecipe, "NOT_AS_RECIPE"),
            (RotationProblemKind::NotLinked, "NOT_LINKED"),
            (RotationProblemKind::OtherNames, "OTHER_NAMES"),
            (RotationProblemKind::NotAsReplaced, "NOT_AS_REPLACED"),
            (RotationProblemKind::NotTried, "NOT_TRIED"),
            (RotationProblemKind::WrongAnswer, "WRONG_ANSWER"),
        ] {
            defines(&format!("PROBLEM_{name}"), bit(kind));
        }
    }
}
