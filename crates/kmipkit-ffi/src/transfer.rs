//! Moving the keys and other objects of a KMIP server to another
//! (`kmipkit::transfer`, docs/transfer.md): a rehearsal, a run that goes on
//! after a stop, and a report with the old and new identifier of each object.

use std::ffi::{CString, c_char};
use std::path::Path;
use std::ptr;

use kmipkit::transfer::{
    TransferMaterial, TransferOptions, TransferReport, TransferWay, TransferredObject, transfer,
};

use crate::client::{hand_over, kmip_client, place_for};
use crate::memory::{self, kmip_list, kmip_owner, required_text, text};
use crate::status::{Failure, guard, guard_value, guard_void, kmip_error, kmip_status};

/// This run put the object in the target, and both servers say the same of it.
pub const KMIP_TRANSFER_OUTCOME_MOVED: u32 = 1;
/// It was there already, by an earlier run, and both servers say the same of it.
pub const KMIP_TRANSFER_OUTCOME_ALREADY_THERE: u32 = 2;
/// Only in a rehearsal: it would be moved.
pub const KMIP_TRANSFER_OUTCOME_WOULD_MOVE: u32 = 3;
/// It is in the target, and the servers do not say the same of it or it could not
/// be compared: the reason says which.
pub const KMIP_TRANSFER_OUTCOME_DIFFERS: u32 = 4;
/// It is not in the target, or it is not known.
pub const KMIP_TRANSFER_OUTCOME_NOT_MOVED: u32 = 5;

/// Made with *Import*, which takes the state, the dates and the identifier.
pub const KMIP_TRANSFER_WAY_IMPORT: u32 = 1;
/// Made with *Register*, and its state rebuilt with other operations.
pub const KMIP_TRANSFER_WAY_REGISTER: u32 = 2;

/// Wrapped by the source with the key both servers have.
pub const KMIP_TRANSFER_MATERIAL_WRAPPED: u32 = 1;
/// Wrapped with another key, as the source keeps it.
pub const KMIP_TRANSFER_MATERIAL_AS_STORED: u32 = 2;
/// Not secret: a certificate, a public key.
pub const KMIP_TRANSFER_MATERIAL_PUBLIC: u32 = 3;
/// In clear through the memory of this process.
pub const KMIP_TRANSFER_MATERIAL_CLEAR: u32 = 4;

/// How a transfer is done (`kmip_transfer`). Give `everything` or `only`; what
/// else is zero or null is the default.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct kmip_transfer_options {
    /// `sizeof(kmip_transfer_options)`: set by `KMIP_TRANSFER_OPTIONS_INIT`.
    pub size: usize,
    /// A rehearsal: asks both servers and says what would happen to each
    /// object. Nothing is written in either, nor is the journal written.
    pub dry_run: bool,
    /// Let secret material pass in clear through the memory of this process,
    /// where it cannot go wrapped. Without it, such an object is not moved.
    pub allow_clear_material: bool,
    /// Use *Register* also if the target has *Import*.
    pub register_only: bool,
    /// Use each key: the target encrypts or signs, and the key of the source
    /// decrypts or verifies.
    pub check_use: bool,
    /// The AES key that wraps the others on the way, by its *Unique
    /// Identifier* in the source. Null: none. With `wrapping_key_in_target`.
    pub wrapping_key_in_source: *const c_char,
    /// The same key, by its *Unique Identifier* in the target.
    pub wrapping_key_in_target: *const c_char,
    /// Only these objects, by their *Unique Identifier* in the source; a list
    /// of none, with its `items`, moves none. Null `items`: say `everything`.
    pub only: kmip_list<*const c_char>,
    /// Every object that the client of the source can see. Either this or
    /// `only` has to be given, and not both. From 2.0.0 on.
    pub everything: bool,
}

/// What became of an object of the source. The library makes it and it lives
/// as long as its report; a later release may add fields at its end.
#[repr(C)]
#[derive(Debug)]
pub struct kmip_transferred_object {
    /// `sizeof(kmip_transferred_object)` of the library that made it.
    pub size: usize,
    /// Its *Unique Identifier* in the source; null if it has a zero byte, and
    /// `reason` says so.
    pub source_id: *const c_char,
    /// That in the target; null if it is not there, or if it has a zero byte,
    /// and `reason` says so.
    pub target_id: *const c_char,
    /// Its *Object Type*, by its name in KMIP; null if the source did not say.
    pub object_type: *const c_char,
    /// Its first *Name*; null if it has none.
    pub name: *const c_char,
    /// `KMIP_TRANSFER_OUTCOME_*`.
    pub outcome: u32,
    /// `KMIP_TRANSFER_WAY_*`; 0 if it was not reached.
    pub way: u32,
    /// `KMIP_TRANSFER_MATERIAL_*`; 0 if it was not reached.
    pub material: u32,
    /// Why it was not moved, or differs, or why one of its identifiers is null;
    /// null otherwise.
    pub reason: *const c_char,
    /// What the target does not have of it, each with its reason.
    pub lost: kmip_list<*const c_char>,
    /// What both servers say the same of. Only `Digest` and `Use` say that it is
    /// the same key.
    pub compared: kmip_list<*const c_char>,
    /// What could not be compared, and why.
    pub not_compared: kmip_list<*const c_char>,
}

/// What a transfer did. Freed with `kmip_transfer_report_free`; everything it
/// gives lives as long as it does.
pub struct kmip_transfer_report {
    complete: bool,
    dry_run: bool,
    source: CString,
    stopped: Option<CString>,
    notes: Vec<CString>,
    objects: Vec<kmip_transferred_object>,
    text: CString,
    json: CString,
    csv: CString,
    /// What the structures above point into.
    _owner: kmip_owner,
}

impl kmip_transfer_report {
    fn of(report: &TransferReport) -> kmip_transfer_report {
        let mut owner = kmip_owner::default();
        let objects = (report.objects.iter())
            .map(|object| of_object(object, &mut owner))
            .collect();
        kmip_transfer_report {
            complete: report.is_complete(),
            dry_run: report.dry_run,
            source: memory::c_string(&report.source),
            stopped: report.stopped.as_deref().map(memory::c_string),
            notes: (report.notes.iter())
                .map(|note| memory::c_string(note))
                .collect(),
            objects,
            text: memory::c_string(&report.to_text()),
            json: memory::c_string(&report.to_json()),
            csv: memory::c_string(&report.to_csv()),
            _owner: owner,
        }
    }
}

/// `id` for a C text. `None` if it has a zero byte, and that is added to `why`:
/// C would read the identifier of another object.
fn identifier<'a>(id: &'a str, place: &str, why: &mut Vec<String>) -> Option<&'a str> {
    if id.contains('\0') {
        why.push(format!(
            "its identifier in the {place} has a zero byte, and only the JSON of the report can \
             give it: {id:?}"
        ));
        return None;
    }
    Some(id)
}

fn of_object(object: &TransferredObject, owner: &mut kmip_owner) -> kmip_transferred_object {
    let mut list = |texts: &[String]| {
        let texts = texts.iter().map(|text| owner.text(text)).collect();
        owner.list(texts)
    };
    let (lost, compared, not_compared) = (
        list(&object.lost),
        list(&object.compared),
        list(&object.not_compared),
    );
    let mut why: Vec<String> = object.reason.iter().cloned().collect();
    let source_id = identifier(&object.source_id, "source", &mut why);
    let target_id = (object.target_id.as_deref()).and_then(|id| identifier(id, "target", &mut why));
    let reason = (!why.is_empty()).then(|| why.join("; "));
    let mut text = |text: Option<&str>| text.map_or(ptr::null(), |text| owner.text(text));
    kmip_transferred_object {
        size: size_of::<kmip_transferred_object>(),
        source_id: text(source_id),
        target_id: text(target_id),
        object_type: text(object.object_type.as_deref()),
        name: text(object.name.as_deref()),
        outcome: object.outcome.code(),
        way: object.way.map_or(0, TransferWay::code),
        material: object.material.map_or(0, TransferMaterial::code),
        reason: text(reason.as_deref()),
        lost,
        compared,
        not_compared,
    }
}

/// The options in the types of the library.
///
/// # Safety
/// `options` is null or points to a `kmip_transfer_options` that keeps the
/// rules of the header.
unsafe fn read(options: *const kmip_transfer_options) -> Result<TransferOptions, Failure> {
    let nothing_said =
        || Failure::argument("say what to move: everything, or only the objects of a list");
    if options.is_null() {
        return Err(nothing_said());
    }
    // SAFETY: the caller's promise, here and below.
    let options: kmip_transfer_options =
        unsafe { memory::sized(options) }.map_err(|failure| failure.at("options"))?;
    let in_source = unsafe { text(options.wrapping_key_in_source) }
        .map_err(|failure| failure.at("wrapping_key_in_source"))?;
    let in_target = unsafe { text(options.wrapping_key_in_target) }
        .map_err(|failure| failure.at("wrapping_key_in_target"))?;
    if options.only.is_none() && options.only.count != 0 {
        return Err(Failure::argument("only: the items are required"));
    }
    let read = match (options.everything, options.only.is_none()) {
        (true, true) => TransferOptions::everything(),
        (false, false) => {
            let only = unsafe { options.only.values() }?
                .iter()
                .map(|id| unsafe { required_text(*id) })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|failure| failure.at("only"))?;
            TransferOptions::only(only)
        }
        _ => return Err(nothing_said()),
    };
    let read = match (in_source, in_target) {
        (Some(in_source), Some(in_target)) => read.wrapping_key(in_source, in_target),
        (None, None) => read,
        _ => {
            return Err(Failure::argument(
                "wrapping_key_in_source and wrapping_key_in_target go together",
            ));
        }
    };
    Ok(read
        .dry_run(options.dry_run)
        .allow_clear_material(options.allow_clear_material)
        .register_only(options.register_only)
        .check_use(options.check_use))
}

/// Moves the objects of the server of `source` to that of `target`, which are
/// two clients, each with its own version of KMIP and profile. The source is
/// only read. `options` says what to move, and how.
///
/// `source_name` is a name for the source, that you choose and keep: 1 to 64
/// letters, digits, `-`, `_` or `.`. Every object that is made has it, in an
/// *Alternative Name*, `kmipkit-transfer:NAME:OLD-IDENTIFIER`, by which a
/// later run knows it. `journal` is a file with what was done, by identifiers
/// and with no key: give the same one to run it again after a stop. It is
/// made if it does not exist.
///
/// `report` receives what became of each object. An object that cannot be
/// moved is there with its reason, and the others go on; so is a connection
/// that is lost once it has begun (`kmip_transfer_report_stopped`). The call
/// fails if none can be moved: `KMIP_STATUS_CONFIGURATION` for a name, a
/// journal or a wrapping key that cannot be used, and for a target with
/// neither *Import* nor *Register*; or the error of listing the source.
///
/// # Safety
/// `source` and `target` are two clients of this library; `source_name` and
/// `journal` C text; `options` from `KMIP_TRANSFER_OPTIONS_INIT`;
/// `report` a place for a pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer(
    source: *mut kmip_client,
    target: *mut kmip_client,
    source_name: *const c_char,
    journal: *const c_char,
    options: *const kmip_transfer_options,
    report: *mut *mut kmip_transfer_report,
    error: *mut *mut kmip_error,
) -> kmip_status {
    guard(error, || {
        // Before anything is made: who has nowhere to receive the report would
        // not know what was.
        place_for(report)?;
        if ptr::eq(source, target) && !source.is_null() {
            return Err(Failure::argument("source and target are the same client"));
        }
        // SAFETY: the caller's promises, here and below; two clients, checked
        // above.
        let source = unsafe { kmip_client::of(source) }.map_err(|failure| failure.at("source"))?;
        let target = unsafe { kmip_client::of(target) }.map_err(|failure| failure.at("target"))?;
        let name =
            unsafe { required_text(source_name) }.map_err(|failure| failure.at("source_name"))?;
        let journal = unsafe { required_text(journal) }.map_err(|failure| failure.at("journal"))?;
        let options = unsafe { read(options) }?;
        let done = transfer(source, target, &name, Path::new(&journal), &options)?;
        hand_over(report, kmip_transfer_report::of(&done))
    })
}

/// A report of the caller: null, or one the library gave.
fn report_of<'a>(report: *const kmip_transfer_report) -> Option<&'a kmip_transfer_report> {
    // SAFETY: null or a report of this library, not freed (kmipkit.h).
    unsafe { report.as_ref() }
}

/// Whether the run got to its end, every object is in the target (or would be,
/// in a rehearsal) and the servers say nothing different of any. What was lost on
/// the way, and what could not be compared, is in each object. False for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_complete(
    report: *const kmip_transfer_report,
) -> bool {
    guard_value(false, || report_of(report).is_some_and(|r| r.complete))
}

/// Whether it was a rehearsal. False for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_dry_run(report: *const kmip_transfer_report) -> bool {
    guard_value(false, || report_of(report).is_some_and(|r| r.dry_run))
}

/// The name the source was given.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_source(
    report: *const kmip_transfer_report,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report).map_or(ptr::null(), |r| r.source.as_ptr())
    })
}

/// Why the run stopped before its end: a connection that was lost or a journal
/// that could not be written, and then run it again; a source that gave in clear a
/// key it was asked for wrapped, or that does not list all of its objects. Null if
/// it did not stop.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_stopped(
    report: *const kmip_transfer_report,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report)
            .and_then(|r| r.stopped.as_ref())
            .map_or(ptr::null(), |why| why.as_ptr())
    })
}

/// How many notes there are of the run as a whole; 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_note_count(
    report: *const kmip_transfer_report,
) -> usize {
    guard_value(0, || report_of(report).map_or(0, |r| r.notes.len()))
}

/// The note at `index` (from 0); null beyond the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_note(
    report: *const kmip_transfer_report,
    index: usize,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report)
            .and_then(|r| r.notes.get(index))
            .map_or(ptr::null(), |note| note.as_ptr())
    })
}

/// How many objects the report has; 0 for null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_object_count(
    report: *const kmip_transfer_report,
) -> usize {
    guard_value(0, || report_of(report).map_or(0, |r| r.objects.len()))
}

/// The object at `index` (from 0), in the order they were moved; null beyond
/// the last.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_object(
    report: *const kmip_transfer_report,
    index: usize,
) -> *const kmip_transferred_object {
    guard_value(ptr::null(), || {
        report_of(report)
            .and_then(|r| r.objects.get(index))
            .map_or(ptr::null(), ptr::from_ref)
    })
}

/// The report for people.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_text(
    report: *const kmip_transfer_report,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report).map_or(ptr::null(), |r| r.text.as_ptr())
    })
}

/// The report as one JSON document.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_json(
    report: *const kmip_transfer_report,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report).map_or(ptr::null(), |r| r.json.as_ptr())
    })
}

/// The table of identifiers as CSV, `source_id,target_id,object_type,name,outcome`,
/// with a line for each object that is in the target, but for one with a zero
/// byte in an identifier. What a spreadsheet would run as a formula has a `'`
/// before it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_csv(
    report: *const kmip_transfer_report,
) -> *const c_char {
    guard_value(ptr::null(), || {
        report_of(report).map_or(ptr::null(), |r| r.csv.as_ptr())
    })
}

/// Frees a report and everything it lent. Null is accepted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kmip_transfer_report_free(report: *mut kmip_transfer_report) {
    guard_void(|| {
        if !report.is_null() {
            // SAFETY: a report this library returned, freed once (kmipkit.h).
            drop(unsafe { Box::from_raw(report) });
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kmipkit::transfer::TransferOutcome;

    #[test]
    fn an_identifier_with_a_zero_byte_is_not_given_as_another() {
        let mut owner = kmip_owner::default();
        let text = |text: *const c_char| {
            // SAFETY: null or a text that `owner` keeps.
            unsafe { crate::memory::text(text) }.unwrap()
        };
        let mut why = vec!["it differs".to_string()];
        assert_eq!(identifier("a", "source", &mut why), Some("a"));
        assert_eq!(why.len(), 1);
        assert_eq!(identifier("a\0b", "source", &mut why), None);
        assert_eq!(identifier("\0", "target", &mut why), None);
        let given = owner.text(&why.join("; "));
        let given = text(given).unwrap();
        assert!(given.starts_with("it differs; its identifier in the source has a zero byte"));
        assert!(given.contains(r#""a\0b""#), "{given}");
        assert!(given.contains("in the target"), "{given}");
    }

    #[test]
    fn the_numbers_are_those_of_the_library() {
        for (number, outcome) in [
            (KMIP_TRANSFER_OUTCOME_MOVED, TransferOutcome::Moved),
            (
                KMIP_TRANSFER_OUTCOME_ALREADY_THERE,
                TransferOutcome::AlreadyThere,
            ),
            (KMIP_TRANSFER_OUTCOME_WOULD_MOVE, TransferOutcome::WouldMove),
            (KMIP_TRANSFER_OUTCOME_DIFFERS, TransferOutcome::Differs),
            (KMIP_TRANSFER_OUTCOME_NOT_MOVED, TransferOutcome::NotMoved),
        ] {
            assert_eq!(number, outcome.code());
        }
        assert_eq!(KMIP_TRANSFER_WAY_IMPORT, TransferWay::Import.code());
        assert_eq!(KMIP_TRANSFER_WAY_REGISTER, TransferWay::Register.code());
        for (number, material) in [
            (KMIP_TRANSFER_MATERIAL_WRAPPED, TransferMaterial::Wrapped),
            (KMIP_TRANSFER_MATERIAL_AS_STORED, TransferMaterial::AsStored),
            (KMIP_TRANSFER_MATERIAL_PUBLIC, TransferMaterial::Public),
            (KMIP_TRANSFER_MATERIAL_CLEAR, TransferMaterial::Clear),
        ] {
            assert_eq!(number, material.code());
        }
    }
}
