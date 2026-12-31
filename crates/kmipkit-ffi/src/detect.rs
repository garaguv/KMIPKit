//! Which profile a server needs, from what it says about itself in its
//! answer to *Query*: `kmip_profile_detect` asks it, `kmip_profile_identify`
//! reads an answer the program has. Only a suggestion: nothing here applies
//! a profile (docs/profiles.md, decision 0031).

use std::ffi::{CString, c_char};
use std::ptr;

use kmipkit::Version;
use kmipkit::profiles::{self, Detected};
use kmipkit::protocol::Item as _;
use kmipkit::protocol::operations::{QueryResponse, ServerInformation};
use kmipkit::spec::Tag;

use crate::client::{kmip_client, kmip_profile, profile_of};
use crate::convert::{Context, get};
use crate::generated::query::kmip_query_response;
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};
use crate::{item, memory};

/// What a server says it is, and the profiles there are for it
/// (`kmip_profile_detect`, `kmip_profile_identify`). Freed with
/// `kmip_detected_free`; the profiles it gives live as long as the program.
pub struct kmip_detected {
    detected: Detected,
    vendor_identification: Option<CString>,
    server_name: Option<CString>,
    product_name: Option<CString>,
    server_version: Option<CString>,
    version: Option<CString>,
    text: CString,
    profiles: Vec<&'static kmip_profile>,
    nearest: Option<&'static kmip_profile>,
}

impl kmip_detected {
    pub(crate) fn new(detected: Detected) -> Result<kmip_detected, Failure> {
        let text = |text: &Option<String>| text.as_deref().map(memory::c_string);
        let profiles = detected
            .profiles
            .iter()
            .map(|profile| profile_of(*profile))
            .collect::<Result<_, _>>()?;
        let nearest = detected.nearest.map(profile_of).transpose()?;
        Ok(kmip_detected {
            vendor_identification: text(&detected.vendor_identification),
            server_name: text(&detected.server_name),
            product_name: text(&detected.product_name),
            server_version: text(&detected.server_version),
            version: detected
                .version
                .map(|version| memory::c_string(&version.to_string())),
            text: memory::c_string(&detected.to_string()),
            profiles,
            nearest,
            detected,
        })
    }
}

fn hand_over(out: *mut *mut kmip_detected, detected: Detected) -> Result<(), Failure> {
    if out.is_null() {
        return Err(Failure::argument("the place for the result is required"));
    }
    let detected = kmip_detected::new(detected)?;
    // SAFETY: the caller gave a place for one pointer (kmipkit.h).
    unsafe { out.write(Box::into_raw(Box::new(detected))) };
    Ok(())
}

/// Asks the server what it is (*Query* with *Query Server Information*) and
/// which profile there is for it, built in or loaded: `detected` receives
/// it, to free with `kmip_detected_free`. Only a suggestion: the connection
/// goes on as it was, and the program decides whether to connect again with
/// the profile (`kmip_options.profile_product`). A refusal of *Query*, or an
/// answer that cannot be read, is the error of that call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_detect(
    client: *mut kmip_client,
    detected: *mut *mut kmip_detected,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if detected.is_null() {
            return Err(Failure::argument("the place for the result is required"));
        }
        // SAFETY: the caller's promise (kmipkit.h).
        let client = unsafe { kmip_client::of(client) }?;
        let found = client.detect_profile()?;
        hand_over(detected, found)
    })
}

/// Which profile the server that gave `answer` (an answer to `kmip_query`)
/// needs, as `kmip_profile_detect` says it: `detected` receives it, to free
/// with `kmip_detected_free`. Only *Vendor Identification* and *Server
/// Information* are read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_profile_identify(
    answer: *const kmip_query_response,
    detected: *mut *mut kmip_detected,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        if answer.is_null() {
            return Err(Failure::argument("answer is required"));
        }
        // SAFETY: a response of the caller, which starts with its size.
        let answer: kmip_query_response = unsafe { memory::sized_known(answer) }?;
        let vendor_identification = get::optional_text(
            &answer.vendor_identification,
            Context {
                version: Version::V3_0,
            },
        )
        .map_err(|failure| failure.at("vendor_identification"))?;
        // *Server Information* has the same fields in every version that
        // defines them; the item has no version of its own, so the newest
        // that reads it is taken.
        let mut information = None;
        let mut failure = None;
        let item = item::given(answer.server_information)
            .map_err(|failure| failure.at("server_information"))?;
        for version in Version::ALL.iter().copied().rev() {
            let Some(item) = item else {
                break;
            };
            match ServerInformation::decode(item, Tag::ServerInformation, version) {
                Ok(read) => {
                    information = Some(read);
                    failure = None;
                    break;
                }
                Err(error) => failure = Some(error),
            }
        }
        if let Some(failure) = failure {
            return Err(Failure::detailed(&failure).at("server_information"));
        }
        let rust = QueryResponse::default().with(|made| {
            made.vendor_identification = vendor_identification;
            made.server_information = information;
        });
        hand_over(detected, profiles::identify(&rust))
    })
}

/// A detection of the caller: null, or one the library gave.
fn of<'a>(detected: *const kmip_detected) -> Option<&'a kmip_detected> {
    // SAFETY: null or a detection of this library, not freed (kmipkit.h).
    unsafe { detected.as_ref() }
}

fn text_of(text: Option<&CString>) -> *const c_char {
    text.map_or(ptr::null(), |text| text.as_ptr())
}

/// The *Vendor Identification* the server gave, without spaces around it;
/// null if it gave none, or if `detected` is null. Lives as long as
/// `detected`, as every text of it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_vendor_identification(
    detected: *const kmip_detected,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(detected).and_then(|d| d.vendor_identification.as_ref()))
    })
}

/// The *Server Name* of the server's *Server Information*; null if it gave
/// none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_server_name(
    detected: *const kmip_detected,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(detected).and_then(|d| d.server_name.as_ref()))
    })
}

/// The *Product Name* of the server's *Server Information*; null if it gave
/// none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_product_name(
    detected: *const kmip_detected,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(detected).and_then(|d| d.product_name.as_ref()))
    })
}

/// The *Server Version* of the server's *Server Information*, as it wrote
/// it but for the spaces around it; null if it gave none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_server_version(
    detected: *const kmip_detected,
) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(detected).and_then(|d| d.server_version.as_ref()))
    })
}

/// The version of the product (`"5.30.0"`), when its *Server Version* is
/// `major.minor.patch`; null otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_version(detected: *const kmip_detected) -> *const c_char {
    guard_value(ptr::null(), || {
        text_of(of(detected).and_then(|d| d.version.as_ref()))
    })
}

/// The product, as a profile names it (`"Cosmian KMS"`), when a profile
/// identifies the server; null when none does. It lives as long as the
/// program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_product(detected: *const kmip_detected) -> *const c_char {
    guard_value(ptr::null(), || {
        of(detected)
            .and_then(|d| d.detected.product)
            .map_or(ptr::null(), memory::static_text)
    })
}

/// How many profiles were prepared for this product at this version: those
/// loaded first, then the built-in one. Mostly one, or none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_profile_count(detected: *const kmip_detected) -> usize {
    guard_value(0, || of(detected).map_or(0, |d| d.profiles.len()))
}

/// The profile at `index` (from 0 to `kmip_detected_profile_count - 1`), or
/// null beyond. The first is the profile for the server. It lives as long
/// as the program.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_profile_at(
    detected: *const kmip_detected,
    index: usize,
) -> *const kmip_profile {
    guard_value(ptr::null(), || {
        of(detected)
            .and_then(|d| d.profiles.get(index))
            .map_or(ptr::null(), |profile| ptr::from_ref(*profile))
    })
}

/// When no profile was prepared for this version: the profile of the
/// nearest older version the library knows, or null. Never a profile for
/// this server: it may have fixed what that one works around, or broken
/// something else. Only the program can decide to try it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_nearest(
    detected: *const kmip_detected,
) -> *const kmip_profile {
    guard_value(ptr::null(), || {
        of(detected)
            .and_then(|d| d.nearest)
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// The detection in one sentence, for people: `"the server is Cosmian KMS
/// 5.30.0; its profile: Cosmian KMS 5.30.0"`. Null if `detected` is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_text(detected: *const kmip_detected) -> *const c_char {
    guard_value(ptr::null(), || {
        of(detected).map_or(ptr::null(), |d| d.text.as_ptr())
    })
}

/// Frees a detection. Null is accepted. The profiles it gave stay.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_detected_free(detected: *mut kmip_detected) {
    guard_void(|| {
        if !detected.is_null() {
            // SAFETY: a detection this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(detected) });
        }
    })
}
