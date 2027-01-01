//! Rotating a key or a pair in one call (`kmipkit::Client::rotate_key`): `kmip_rotate_key`.
//! Without waiting, `kmip_async_rotate_key`.

use std::ffi::c_char;

use kmipkit::client::{Done, Interrupted, KeyProblemKind, Left, RotatedKey};
use kmipkit::protocol::{self, Identifier};
use kmipkit::spec::{Enumeration as _, ObjectType, Operation, State, Tag};

use crate::client::kmip_client;
use crate::convert::{Context, get, kmip_id, put};
use crate::memory::{kmip_list, kmip_owner};
use crate::operations::{Structure, check_response, give, kmip_call};
use crate::status::{Failure, guard, kmip_error, kmip_status};

/// The new key has not a name of the one it replaces, or not alone: another program
/// rotated that one first, or the server does not move names. From 2.0.0 on.
pub const KMIP_KEY_PROBLEM_NAME_NOT_MOVED: u32 = 1;
/// The new key is not *Active*. From 2.0.0 on.
pub const KMIP_KEY_PROBLEM_NOT_ACTIVE: u32 = 2;
/// The *Protect Stop Date* or the *Deactivation Date* of the new key has passed. From
/// 2.0.0 on.
pub const KMIP_KEY_PROBLEM_DATES: u32 = 3;
/// Something could not be read, so it is not known to be right. From 2.0.0 on.
pub const KMIP_KEY_PROBLEM_UNREAD: u32 = 4;
/// The new key is not of the type, the algorithm, the length or the usage of the one it
/// replaces; or it may leave the server, and that one could not; or the server answered
/// with the one to replace. It was not activated. From 2.0.0 on.
pub const KMIP_KEY_PROBLEM_NOT_AS_REPLACED: u32 = 5;

/// Something that is not as it should be although the new key was made
/// (`kmip_rotated_key.problems`). From 2.0.0 on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_key_problem {
    /// `sizeof(kmip_key_problem)` of the library that made it.
    pub size: usize,
    /// What it is (`KMIP_KEY_PROBLEM_*`), for a program to decide by.
    pub kind: u32,
    /// The same in words, with the identifier of the key.
    pub message: *const c_char,
}

/// What `kmip_rotate_key` did: the server has the new key, whatever `problems` says. It
/// comes from `KMIP_ROTATED_KEY_INIT` and is freed with `kmip_response_free`. From 2.0.0
/// on.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_rotated_key {
    /// `sizeof(kmip_rotated_key)`: set by `KMIP_ROTATED_KEY_INIT`.
    pub size: usize,
    /// What the other fields point to.
    pub owner: *mut kmip_owner,
    /// The new key; of a pair, the private one.
    pub unique_identifier: kmip_id,
    /// Whether it is a pair, and so `public_key` and `replaced_public_key` are there.
    pub is_pair: bool,
    /// Of a pair, the new public key.
    pub public_key: kmip_id,
    /// The state of the new key (`KMIP_STATE_*`); 0 if it could not be read.
    pub state: u32,
    /// Of a pair, the state of the new public key; 0 if it could not be read.
    pub public_state: u32,
    /// The key it replaces, which the server keeps: what decrypts the data that was
    /// encrypted before.
    pub replaced: kmip_id,
    /// Of a pair, the public key that was replaced.
    pub replaced_public_key: kmip_id,
    /// The state the server left the replaced key in; 0 if it could not be read.
    pub replaced_state: u32,
    /// Of a pair, the state of the replaced public key; 0 if it could not be read.
    pub replaced_public_state: u32,
    /// What is not as it should be although the new key was made. Empty if nothing is.
    pub problems: kmip_list<kmip_key_problem>,
}

fn number_of(kind: KeyProblemKind) -> u32 {
    match kind {
        KeyProblemKind::NameNotMoved => KMIP_KEY_PROBLEM_NAME_NOT_MOVED,
        KeyProblemKind::NotActive => KMIP_KEY_PROBLEM_NOT_ACTIVE,
        KeyProblemKind::Dates => KMIP_KEY_PROBLEM_DATES,
        KeyProblemKind::NotAsReplaced => KMIP_KEY_PROBLEM_NOT_AS_REPLACED,
        // `Unread`, and what this does not know: it is not known to be right.
        _ => KMIP_KEY_PROBLEM_UNREAD,
    }
}

// SAFETY: integers, booleans and pointers: all valid when zero.
unsafe impl Structure for kmip_rotated_key {
    type Rust = RotatedKey;

    fn read(&self, _: Context) -> Result<RotatedKey, Failure> {
        Err(Failure::argument(
            "the library makes it, and does not read it",
        ))
    }

    fn write(
        &mut self,
        rust: &RotatedKey,
        owner: &mut kmip_owner,
        context: Context,
    ) -> Result<(), Failure> {
        let state = |state: Option<State>| state.map_or(0, |state| state.value());
        self.unique_identifier = put::id(&rust.unique_identifier, owner, context)?;
        self.is_pair = rust.public_key.is_some();
        self.public_key = put::optional_id(&rust.public_key, owner, context)?;
        (self.state, self.public_state) = (state(rust.state), state(rust.public_state));
        self.replaced = put::id(&rust.replaced, owner, context)?;
        self.replaced_public_key = put::optional_id(&rust.replaced_public_key, owner, context)?;
        self.replaced_state = state(rust.replaced_state);
        self.replaced_public_state = state(rust.replaced_public_state);
        let problems = (rust.problems.iter())
            .map(|problem| kmip_key_problem {
                size: size_of::<kmip_key_problem>(),
                kind: number_of(problem.kind),
                message: owner.text(&problem.message),
            })
            .collect();
        self.problems = owner.list(problems);
        self.size = size_of::<Self>();
        Ok(())
    }
}

/// What a rotation did, if C can hold each of its identifiers. If not, an error that says it:
/// the key was replaced, and who is not told may replace it again.
pub(crate) fn held(rotated: RotatedKey) -> Result<RotatedKey, Failure> {
    let ids = [
        Some(&rotated.unique_identifier),
        rotated.public_key.as_ref(),
        Some(&rotated.replaced),
        rotated.replaced_public_key.as_ref(),
    ];
    let not_held = |id: &&Identifier| id.to_string().contains('\0');
    let Some(wrong) = ids.into_iter().flatten().find(not_held) else {
        return Ok(rotated);
    };
    let error = kmipkit::Error::InvalidResponse(protocol::Error::Invalid {
        tag: Tag::UniqueIdentifier.into(),
        reason: format!(
            "{:?} has a zero byte, which C text cannot hold",
            wrong.to_string()
        ),
    });
    let said = |id: &Identifier, state: Option<State>| {
        let state = state.map_or("not known", State::name);
        format!("{:?} (its state: {state})", id.to_string())
    };
    let mut message = format!(
        "{:?} was replaced by {}",
        rotated.replaced.to_string(),
        said(&rotated.unique_identifier, rotated.state)
    );
    let (operation, object_type) = match &rotated.public_key {
        Some(public) => {
            let public = said(public, rotated.public_state);
            message.push_str(&format!(", with its public key {public}"));
            (Operation::ReKeyKeyPair, ObjectType::PrivateKey)
        }
        None => (Operation::ReKey, ObjectType::SymmetricKey),
    };
    message.push_str(": do not rotate again");
    for problem in &rotated.problems {
        message.push_str(&format!("; {problem}"));
    }
    let left = |object_type, id: &Identifier| {
        let mut left = Left::new(object_type, "it is the new key");
        left.object = Some(id.clone());
        left
    };
    let mut done = Done::new(operation);
    done.object = Some(rotated.replaced.clone());
    let mut of = Interrupted::new(operation, message, error);
    of.may_repeat = false;
    of.done = vec![done];
    of.left = vec![left(object_type, &rotated.unique_identifier)];
    let public = rotated.public_key.as_ref();
    (of.left).extend(public.map(|id| left(ObjectType::PublicKey, id)));
    Err(Failure::Library(of.into()))
}

/// Replaces `key` with a new key of the same kind, which takes its name: a symmetric key with
/// *Re-key*, and a pair, by its private key, with *Re-key Key Pair*. It fills `rotated`, from
/// `KMIP_ROTATED_KEY_INIT` and freed with `kmip_response_free`. A convenience of this library
/// over those operations of KMIP.
///
/// `key` is an identifier, or a name (`KMIP_ID_NAME`): then the library looks for the one
/// *Active* key with that name, in every version of KMIP, and it is an error if there is none
/// or more than one. `call` says what each request is sent with, or null; what is of one
/// request alone is refused.
///
/// ```c
/// kmip_rotated_key rotated = KMIP_ROTATED_KEY_INIT;
/// const kmip_id key = {.kind = KMIP_ID_NAME, .text = "payments"};
/// if (kmip_rotate_key(client, &key, NULL, &rotated, &error) == KMIP_STATUS_OK) {
///     printf("%s takes the place of %s\n", rotated.unique_identifier.text, rotated.replaced.text);
///     for (size_t each = 0; each < rotated.problems.count; each++)
///         fprintf(stderr, "%s\n", rotated.problems.items[each].message);
/// }
/// kmip_response_free(&rotated);
/// ```
///
/// Before anything changes it reads the key. It fails with `KMIP_STATUS_REFUSED`, and nothing
/// was done, if it is not *Active*; if it was replaced already, and then the error says by
/// which key; if it is neither a symmetric key nor the private key of a pair; or if the new key
/// could not protect data, since *Re-key* gives it the *Protect Stop Date* and the
/// *Deactivation Date* of the old one. What the server does not say and has to be known is
/// `KMIP_STATUS_INVALID_RESPONSE`.
///
/// **Once the new key is made it does not fail**: what goes wrong then is in
/// `rotated->problems`. Look at them: with `KMIP_KEY_PROBLEM_NAME_NOT_MOVED`, say, the new key
/// is not the one that the name leads to. The new key is activated if the server did not, but
/// not if its algorithm, its length or its usage are others.
///
/// **The old key stays** as the server leaves it, neither revoked nor destroyed: what was
/// encrypted with it needs it. Keep with the data the identifier of the key that encrypted it,
/// which *Encrypt* answers with: the name leads to another key now.
///
/// The *Re-key* is sent once, on the connection on which the key was read. If it has no clear
/// answer, the error has `interrupted` in `kmip_error_get_values`, and its text says how to know
/// whether there is a new key. So it is too, with what was done, if an identifier of the answer
/// has a zero byte, which C text cannot hold. Rotate a key from one place: two programs that do it
/// at once may replace it twice. This looks at no policy. From 2.0.0 on.
///
/// # Safety
/// `client` is null or a client of the caller; `key` null or an identifier; `call` and
/// `rotated` null or structures of the caller that start with their size; `error` null or a
/// place for an error.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_rotate_key(
    client: *mut kmip_client,
    key: *const kmip_id,
    call: *const kmip_call,
    rotated: *mut kmip_rotated_key,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // SAFETY: the caller's promises (above), for each.
        let client = unsafe { kmip_client::of(client) }?;
        unsafe { check_response(rotated.cast()) }?;
        let version = client.version();
        let context = Context { version };
        let key = get::given_id(key, "key")?;
        let options = unsafe { kmip_call::read(call, context) }?;
        let done = held(client.rotate_key(key).options(options).send()?)?;
        // SAFETY: what it did (above).
        unsafe { give::<kmip_rotated_key>(rotated.cast(), &done, context) }
    })
}
