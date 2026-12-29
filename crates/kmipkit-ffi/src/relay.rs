//! What this library shares with another of KMIPKit in the same program,
//! `kmipkit_agility_c`: a client, so that a store reads its policies with any
//! client of the program, with its trace, its request hook and its transport;
//! and the profiles and the vendors loaded.

use std::ffi::{CString, c_char, c_void};
use std::sync::{Mutex, MutexGuard, PoisonError};

use kmipkit::client::{IdentifierCheck, UnreadableAttributes};
use kmipkit::{Client, Error};

use crate::client::{
    KMIP_IDENTIFIER_CHECK_MATCH, KMIP_IDENTIFIER_CHECK_OFF, KMIP_UNREADABLE_ATTRIBUTES_FAIL,
    KMIP_UNREADABLE_ATTRIBUTES_KEEP, kmip_client, kmip_client_free, kmip_client_version,
};
use crate::memory::{self, kmip_bytes};
use crate::status::{Failure, guard, guard_void, kmip_error, kmip_status};

/// What a `kmip_relay_give` is given is a message, in TTLV.
pub const KMIP_RELAY_MESSAGE: u32 = 1;
/// It is nothing: the server closed the connection.
pub const KMIP_RELAY_CLOSED: u32 = 2;
/// It is why there is no message, in UTF-8.
pub const KMIP_RELAY_FAILED: u32 = 3;

/// Receives what a function of a `kmip_relay` gives, with the `to` given to
/// that function: `what`, a `KMIP_RELAY_*`, and its bytes, lent for the call.
pub type kmip_relay_give = Option<unsafe extern "C" fn(*mut c_void, u32, *const u8, usize)>;

/// What another library of KMIPKit needs to use a client of this one: filled by
/// `kmip_client_relay` and given to `kmip_agility_connecting_relay`
/// (`kmipkit_agility.h`). A program calls none of its functions.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_relay {
    /// `sizeof` this structure, from its `_INIT` macro: the library reads
    /// no more of it than that, and takes the rest as not given.
    pub size: usize,
    /// The client: what `exchange`, `receive` and `reply` are called with.
    pub client: *mut c_void,
    /// The version of KMIP it speaks, `KMIP_VERSION_*`.
    pub version: u32,
    /// What it does with the attributes it cannot read,
    /// `KMIP_UNREADABLE_ATTRIBUTES_*`.
    pub unreadable_attributes: u32,
    /// Whether an answer must be about the object asked for,
    /// `KMIP_IDENTIFIER_CHECK_*`.
    pub identifier_check: u32,
    /// Sends a request of another client as one of this client, and gives the
    /// message of the server. A request answered with nothing gives nothing.
    pub exchange:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, kmip_relay_give, *mut c_void)>,
    /// Waits for the next request of the server and gives it.
    pub receive: Option<unsafe extern "C" fn(*mut c_void, kmip_relay_give, *mut c_void)>,
    /// Sends the answer to it; gives only why it could not.
    pub reply:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, usize, kmip_relay_give, *mut c_void)>,
    /// Called once, with `close_user`, when the client is not used any more:
    /// it frees the client. A program that has something to free after it, as
    /// what its trace is called with, puts here a function of its own that frees
    /// the client with `kmip_client_free` first. It may be called on any thread.
    pub close: Option<unsafe extern "C" fn(*mut c_void)>,
    /// What `close` is called with: the client.
    pub close_user: *mut c_void,
}

/// What a `kmip_loaded_function` is given is a server profile.
pub const KMIP_LOADED_PROFILE: u32 = 1;
/// It is the file of a vendor.
pub const KMIP_LOADED_VENDOR: u32 = 2;

/// Receives the text of a file that this library loaded: `kind`, a
/// `KMIP_LOADED_*`, and the text, lent for the call.
pub type kmip_loaded_function = Option<unsafe extern "C" fn(u32, *const c_char)>;

/// What was loaded, once each, and who is given it.
struct Loaded {
    /// The kind, the table that the text gave, and the text.
    texts: Vec<(u32, usize, CString)>,
    others: Vec<unsafe extern "C" fn(u32, *const c_char)>,
}

static LOADED: Mutex<Loaded> = Mutex::new(Loaded {
    texts: Vec::new(),
    others: Vec::new(),
});

fn all_loaded() -> MutexGuard<'static, Loaded> {
    LOADED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Gives the text of a `table` that was loaded, which lives as long as the
/// program, to the other libraries. One loaded before is not given again.
pub(crate) fn also_loaded<T>(kind: u32, table: &'static T, text: &str) {
    let table = std::ptr::from_ref(table) as usize;
    let Ok(text) = CString::new(text) else {
        return;
    };
    let others = {
        let mut loaded = all_loaded();
        if loaded
            .texts
            .iter()
            .any(|known| (known.0, known.1) == (kind, table))
        {
            return;
        }
        loaded.texts.push((kind, table, text.clone()));
        loaded.others.clone()
    };
    // Out of the lock: the other library may log, to a function of the program.
    for other in others {
        // SAFETY: a function of the caller of `kmip_loaded_also`, for the whole program.
        unsafe { other(kind, text.as_ptr()) };
    }
}

/// Gives `function` each server profile and each file of a vendor that the program
/// has loaded into this library, and from now on each that it loads
/// (`kmip_profile_load_file`, `kmip_vendor_load_file` and those from a text).
/// With `kmip_agility_loaded`, of the library of crypto-agility, a program loads
/// a file once for both: `kmip_loaded_also(kmip_agility_loaded)`. The function is
/// called on the thread that loads, and for as long as the program runs. To give it
/// again changes nothing: it is given all of them once more.
/// `KMIP_STATUS_INVALID_ARGUMENT` if it is null. From 1.6.0 on.
#[unsafe(no_mangle)]
pub extern "C" fn kmip_loaded_also(function: kmip_loaded_function) -> kmip_status {
    guard(std::ptr::null_mut(), || {
        let function = function.ok_or_else(|| Failure::argument("function is required"))?;
        let texts: Vec<(u32, CString)> = {
            let mut loaded = all_loaded();
            if !(loaded.others.iter()).any(|other| *other as usize == function as usize) {
                loaded.others.push(function);
            }
            let texts = loaded.texts.iter();
            texts.map(|(kind, _, text)| (*kind, text.clone())).collect()
        };
        for (kind, text) in texts {
            // SAFETY: as in `also_loaded`.
            unsafe { function(kind, text.as_ptr()) };
        }
        Ok(())
    })
}

/// The client behind the pointer of a relay, unless it is null.
///
/// # Safety
/// `client` is that of `kmip_client_relay`, not freed and not in use by another
/// thread.
unsafe fn client_of<'a>(client: *mut c_void) -> Option<&'a mut Client> {
    // SAFETY: the caller's promise.
    unsafe { kmip_client::of(client.cast()) }.ok()
}

/// Gives what a call of the client came to.
fn give(give: kmip_relay_give, to: *mut c_void, result: Result<Option<&[u8]>, &Error>) {
    let text;
    let (what, bytes) = match result {
        Ok(Some(message)) => (KMIP_RELAY_MESSAGE, message),
        Ok(None) => (KMIP_RELAY_CLOSED, &[][..]),
        Err(error) => {
            text = error.to_string();
            (KMIP_RELAY_FAILED, text.as_bytes())
        }
    };
    if let Some(give) = give {
        // SAFETY: the function of the other library, with its own pointer.
        unsafe { give(to, what, bytes.as_ptr(), bytes.len()) };
    }
}

unsafe extern "C" fn exchange(
    client: *mut c_void,
    request: *const u8,
    len: usize,
    to_give: kmip_relay_give,
    to: *mut c_void,
) {
    guard_void(|| {
        // SAFETY: the other library lends a message, and uses the client from one
        // thread at a time.
        let (Some(client), Ok(Some(request))) =
            (unsafe { (client_of(client), kmip_bytes { data: request, len }.lent()) })
        else {
            return;
        };
        let answer = client.relay(request);
        give(to_give, to, answer.as_ref().map(|answer| Some(&answer[..])));
    });
}

unsafe extern "C" fn receive(client: *mut c_void, to_give: kmip_relay_give, to: *mut c_void) {
    guard_void(|| {
        // SAFETY: as in `exchange`.
        let Some(client) = (unsafe { client_of(client) }) else {
            return;
        };
        let request = client.relay_receive();
        let request = request.as_ref();
        give(
            to_give,
            to,
            request.map(|request| request.as_ref().map(|request| &request[..])),
        );
    });
}

unsafe extern "C" fn reply(
    client: *mut c_void,
    response: *const u8,
    len: usize,
    to_give: kmip_relay_give,
    to: *mut c_void,
) {
    guard_void(|| {
        // SAFETY: as in `exchange`.
        let (Some(client), Ok(Some(response))) = (unsafe {
            (
                client_of(client),
                kmip_bytes {
                    data: response,
                    len,
                }
                .lent(),
            )
        }) else {
            return;
        };
        if let Err(error) = client.relay_reply(response) {
            give(to_give, to, Err(&error));
        }
    });
}

unsafe extern "C" fn close(client: *mut c_void) {
    // SAFETY: the client of the relay, which nobody else frees.
    unsafe { kmip_client_free(client.cast()) };
}

/// Fills `relay`, from `KMIP_RELAY_INIT`, with what another library of KMIPKit
/// needs to use `client`: any client, with its trace, its request hook and its
/// transport, or one of a pool. The client is that library's from the moment
/// the relay is given to it: the program neither uses nor frees it. From 1.6.0 on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_client_relay(
    client: *mut kmip_client,
    relay: *mut kmip_relay,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if relay.is_null() {
            return Err(Failure::argument("relay is required"));
        }
        // SAFETY: a client of this library that nobody else is using.
        let (unreadable, check) = unsafe { kmip_client::of(client) }?.relay_reads();
        let filled = kmip_relay {
            size: size_of::<kmip_relay>(),
            client: client.cast(),
            // SAFETY: the same client.
            version: unsafe { kmip_client_version(client) },
            unreadable_attributes: match unreadable {
                UnreadableAttributes::Keep => KMIP_UNREADABLE_ATTRIBUTES_KEEP,
                _ => KMIP_UNREADABLE_ATTRIBUTES_FAIL,
            },
            identifier_check: match check {
                IdentifierCheck::Off => KMIP_IDENTIFIER_CHECK_OFF,
                _ => KMIP_IDENTIFIER_CHECK_MATCH,
            },
            exchange: Some(exchange),
            receive: Some(receive),
            reply: Some(reply),
            close: Some(close),
            close_user: client.cast(),
        };
        // SAFETY: a `kmip_relay` of the caller, which starts with its size.
        unsafe { memory::write_sized(relay, &filled) }
    })
}
