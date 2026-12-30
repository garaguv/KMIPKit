//! Profiles loaded at run time from files in the format of
//! `docs/profiles/format.md`.
//!
//! A loaded profile belongs to the library: it is kept, with every text in
//! it, for as long as the program runs, and never changes, so that a
//! [`Profile`] stays a small value that can be copied, and a pointer to it
//! in C stays valid, as for the built-in ones. That is why the number of
//! profiles loaded is bounded ([`MAX_LOADED`]) and why loading the same
//! profile twice gives the first one again instead of a copy.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use super::format::{self, File, Problem};
use super::{ALL, Entry, Error, Identifies, LoadError, Note, Profile, Setting, Table, VersionFrom};
use crate::vendors::{ProductVersion, Vendor};

/// The most profiles that can be loaded in one program, counting each
/// distinct one once: what is loaded is never freed, and a program that
/// loads in a loop must not grow without bound.
pub const MAX_LOADED: usize = 256;

/// The loaded profiles, and for each product the versions all its profiles
/// know, as [`Error::UnknownVersion`] lists them.
struct Registry {
    tables: Vec<&'static Table>,
    known: Vec<(&'static str, &'static [ProductVersion])>,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    tables: Vec::new(),
    known: Vec::new(),
});

/// The loaded profiles, for a moment: no function of the program (its
/// logger) is called while they are held.
fn registry() -> MutexGuard<'static, Registry> {
    // Nothing in it is left half-changed by a panic: a table is pushed
    // whole.
    REGISTRY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The loaded profiles, in the order they were loaded.
pub(super) fn loaded() -> Vec<&'static Table> {
    registry().tables.clone()
}

/// Every version known for the product of that name, when profiles of it
/// were loaded beside a built-in one or one another.
pub(super) fn known_versions(name: &str) -> Option<&'static [ProductVersion]> {
    registry()
        .known
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, versions)| *versions)
}

/// The names of the vendor tables a profile may name.
fn vendor_names() -> Vec<&'static str> {
    super::generated::VENDORS
        .iter()
        .map(|(name, _)| *name)
        .collect()
}

fn vendor(name: &str) -> Option<&'static Vendor> {
    super::generated::VENDORS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, vendor)| *vendor)
}

/// What the messages call the file.
const WHAT: &str = "the profile";

fn refused(file: Option<&Path>, problem: Problem) -> Error {
    Error::Load(refusal(WHAT, file, problem))
}

/// The error of a file that was refused; `what` is what it is.
pub(crate) fn refusal(what: &'static str, file: Option<&Path>, problem: Problem) -> LoadError {
    LoadError {
        what,
        file: file.map(|file| file.display().to_string()),
        line: problem.line,
        column: problem.column,
        key: problem.key,
        message: problem.message,
        others: Box::default(),
    }
}

/// Checks the profile in `text` as [`load_str`] does, without loading it:
/// for a tool that checks files, or a program that checks its
/// configuration before it starts.
///
/// ```
/// let text = "format: 1\nproduct: Example KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n";
/// kmipkit::profiles::validate(text)?;
/// assert!(kmipkit::profiles::validate("format: 2").is_err());
/// # Ok::<(), kmipkit::profiles::Error>(())
/// ```
pub fn validate(text: &str) -> Result<(), Error> {
    format::parse(text, &vendor_names())
        .map(drop)
        .map_err(|problem| refused(None, problem))
}

/// Loads the profile in `text`, in the format of `docs/profiles/format.md`,
/// and gives its table; [`Table::at`] gives the profile at one of its
/// versions. From then on [`find`](super::find), [`identify`](super::identify)
/// and [`tables`](super::tables) have it too, and it is never freed.
///
/// Loading what the library already has gives what it has: the same file
/// twice gives the table of the first load, and a file that says exactly
/// what a built-in profile says gives the built-in table. A profile of a
/// product and version the library already has, which says something
/// else, is refused ([`Error::Load`]): a loaded profile never replaces
/// another, nor a built-in one, unless the built-in one says nothing (no
/// setting, no vendor and no way to identify the server). [`find`](super::find)
/// then gives the loaded one. So is refused a file that is
/// not in the format (what is wrong, the line and the key), and one more
/// once [`MAX_LOADED`] are loaded.
///
/// ```
/// use kmipkit::client::MaskNames;
/// use kmipkit::profiles;
///
/// let table = profiles::load_str(
///     r#"
/// format: 1
/// product: Example KMS
/// identifies:
///   vendor_identification: example
///   version_from: server_version
/// versions: ["1.2.0"]
/// source: measured by hand on 2026-12-10
/// settings:
///   - setting: mask_names
///     value: number
///     since: "1.2.0"
///     note:
///       date: 2026-12-10
///       change: masks are written as numbers
///       reason: the server refuses a mask written with names over JSON
///       standard: KMIP Profiles 2.1 §5.5.1.6.4 allows both forms
///       evidence: tests/profiles.rs
/// "#,
/// )?;
/// let profile = table.at("1.2.0")?;
/// assert_eq!(profile.settings().mask_names, Some(MaskNames::Number));
/// assert_eq!(profiles::find("example_kms", "1.2.0")?, profile);
/// # Ok::<(), kmipkit::profiles::Error>(())
/// ```
pub fn load_str(text: &str) -> Result<&'static Table, Error> {
    load(text, None)
}

/// Loads the profile in the file at `path`, as [`load_str`] does.
pub fn load_file(path: impl AsRef<Path>) -> Result<&'static Table, Error> {
    load_file_and_text(path).map(|(table, _)| table)
}

/// The same, with the text of the file, which is read once: it may be a pipe.
#[doc(hidden)]
pub fn load_file_and_text(path: impl AsRef<Path>) -> Result<(&'static Table, String), Error> {
    let path = path.as_ref();
    let text = read(WHAT, path).map_err(Error::Load)?;
    Ok((load(&text, Some(path))?, text))
}

/// The text of the file at `path`, read up to one byte beyond the largest
/// a file may be; `what` is what it is.
pub(crate) fn read(what: &'static str, path: &Path) -> Result<String, LoadError> {
    use std::io::Read as _;
    let failed = |message: String| refusal(what, Some(path), Problem::whole("", message));
    let file = fs::File::open(path).map_err(|error| failed(format!("cannot open it: {error}")))?;
    let mut bytes = Vec::new();
    file.take(format::MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| failed(format!("cannot read it: {error}")))?;
    if bytes.len() > format::MAX_BYTES {
        return Err(failed(format!(
            "the file is larger than {} bytes, the most it may have",
            format::MAX_BYTES
        )));
    }
    String::from_utf8(bytes).map_err(|_| failed("the file is not UTF-8 text".to_string()))
}

impl Profile {
    /// Loads the profile in the file at `path` ([`load_file`]) and gives it
    /// at `version`. The whole file is loaded first: if it has no such
    /// version, this fails, and the profile stays loaded at the versions it
    /// has.
    pub fn from_file(path: impl AsRef<Path>, version: &str) -> Result<Profile, Error> {
        load_file(path)?.at(version)
    }

    /// Loads the profile in `text` ([`load_str`]) and gives it at
    /// `version`; as [`from_file`](Profile::from_file), a version the text
    /// does not have leaves the profile loaded.
    pub fn from_str(text: &str, version: &str) -> Result<Profile, Error> {
        load_str(text)?.at(version)
    }
}

fn load(text: &str, path: Option<&Path>) -> Result<&'static Table, Error> {
    let file = format::parse(text, &vendor_names()).map_err(|problem| refused(path, problem))?;
    let name = format::name_of(&file.product);
    let versions: Vec<ProductVersion> = file.versions.iter().map(|v| version(*v)).collect();
    let mut registry = registry();
    let existing: Vec<&'static Table> = ALL
        .iter()
        .copied()
        .chain(registry.tables.iter().copied())
        .collect();
    // The loaded ones first: they win over a built-in one that says nothing.
    for table in existing.iter().rev().filter(|table| table.name == name) {
        if same(&file, table) {
            return Ok(table);
        }
        let says_nothing =
            table.entries.is_empty() && table.vendor.is_none() && table.identifies.is_none();
        if table.built_in && says_nothing {
            continue;
        }
        if let Some(both) = versions.iter().find(|v| table.versions.contains(v)) {
            let origin = if table.built_in { "built in" } else { "loaded" };
            return Err(refused(
                path,
                Problem::whole(
                    "versions",
                    format!(
                        "the library already has a profile of {} {both} ({origin}) that says \
                         something else; a server has one profile, and a loaded one never \
                         replaces another",
                        table.product
                    ),
                ),
            ));
        }
    }
    if registry.tables.len() >= MAX_LOADED {
        return Err(refused(
            path,
            Problem::whole(
                "",
                format!(
                    "{MAX_LOADED} profiles are loaded already, the most a program may load: \
                     what is loaded is never freed"
                ),
            ),
        ));
    }
    let table: &'static Table = Box::leak(Box::new(table(file, name)));
    registry.tables.push(table);
    // Every version of the product, for the error of a version none knows.
    let mut known: Vec<ProductVersion> = existing
        .iter()
        .chain([&table])
        .filter(|other| other.name == table.name)
        .flat_map(|other| other.versions.iter().copied())
        .collect();
    known.sort_unstable();
    known.dedup();
    let known: &'static [ProductVersion] = Box::leak(known.into_boxed_slice());
    registry.known.retain(|(name, _)| *name != table.name);
    registry.known.push((table.name, known));
    drop(registry);
    crate::logging::log_line!(
        info,
        crate::logging::PROFILES,
        "profile of {} loaded{}, at versions {}",
        table.product,
        path.map(|path| format!(" from {}", path.display()))
            .unwrap_or_default(),
        table
            .versions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(table)
}

fn version([major, minor, patch]: format::Version) -> ProductVersion {
    ProductVersion::new(major, minor, patch)
}

pub(crate) fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// The table of a file that was checked, kept for ever.
fn table(file: File, name: String) -> Table {
    let entries: Vec<Entry> = file
        .settings
        .into_iter()
        .map(|row| Entry {
            setting: Setting::from_names(&row.setting, &row.value)
                .expect("the format checked the setting and its value"),
            since: version(row.since),
            until: row.until.map(version),
            note: Note {
                date: leak(row.note.date),
                change: leak(row.note.change),
                reason: leak(row.note.reason),
                standard: leak(row.note.standard),
                tested: leak(row.note.evidence),
            },
        })
        .collect();
    let versions: Vec<ProductVersion> = file.versions.into_iter().map(version).collect();
    Table {
        product: leak(file.product),
        name: leak(name),
        vendor: file.vendor.as_deref().and_then(vendor),
        versions: Box::leak(versions.into_boxed_slice()),
        entries: Box::leak(entries.into_boxed_slice()),
        identifies: file.identifies.map(|identifies| Identifies {
            vendor_identification: leak(identifies.vendor_identification),
            server_name: identifies.server_name.map(leak),
            product_name: identifies.product_name.map(leak),
            version_from: VersionFrom::ServerVersion,
        }),
        source: leak(file.source),
        built_in: false,
    }
}

/// Whether the file says exactly what `table` says.
fn same(file: &File, table: &Table) -> bool {
    let identifies = match (&file.identifies, &table.identifies) {
        (None, None) => true,
        (Some(file), Some(table)) => {
            file.vendor_identification == table.vendor_identification
                && file.server_name.as_deref() == table.server_name
                && file.product_name.as_deref() == table.product_name
                && table.version_from == VersionFrom::ServerVersion
        }
        _ => false,
    };
    let vendor = match (&file.vendor, table.vendor) {
        (None, None) => true,
        (Some(name), Some(known)) => vendor(name).is_some_and(|vendor| std::ptr::eq(vendor, known)),
        _ => false,
    };
    let entries = file.settings.len() == table.entries.len()
        && file.settings.iter().zip(table.entries).all(|(row, entry)| {
            Setting::from_names(&row.setting, &row.value) == Some(entry.setting)
                && version(row.since) == entry.since
                && row.until.map(version) == entry.until
                && row.note.date == entry.note.date
                && row.note.change == entry.note.change
                && row.note.reason == entry.note.reason
                && row.note.standard == entry.note.standard
                && row.note.evidence == entry.note.tested
        });
    file.product == table.product
        && file.source == table.source
        && file
            .versions
            .iter()
            .map(|v| version(*v))
            .eq(table.versions.iter().copied())
        && identifies
        && vendor
        && entries
}
