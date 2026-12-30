//! The tables of a vendor's product read at run time from a `vendor.yaml`,
//! the format of `vendors/README.md`.
//!
//! As a loaded profile (`profiles/loaded.rs`), what is loaded is kept, with
//! every text in it, for as long as the program runs, and never changes: a
//! [`Vendor`] is a static reference, and a pointer to its texts in C stays
//! valid, as for a built-in one. That is why the number of products loaded is
//! bounded ([`MAX_LOADED`]) and why loading the same one twice gives the first
//! again.

use std::path::Path;
use std::sync::Mutex;

use super::format::{self, File, Room, Standard};
use super::{ALL, Life, ProductVersion, Since, TagEntry, ValueEntry, Vendor};
use crate::profiles::LoadError;
use crate::profiles::format::Problem;
use crate::profiles::loaded::{leak, read, refusal};
use crate::spec::{
    EXTENSIBLE, Enumeration, ItemType, Tag, TagValues, enumeration_names, tag_values,
};

/// The most products whose tables can be loaded in one program: what is loaded
/// is never freed, and a program that loads in a loop must not grow without
/// bound.
pub const MAX_LOADED: usize = 256;

/// What the messages call the file.
const WHAT: &str = "the vendor table";

static LOADED: Mutex<Vec<&'static Vendor>> = Mutex::new(Vec::new());

/// The products loaded, in the order they were.
pub(super) fn loaded() -> Vec<&'static Vendor> {
    // Nothing in it is left half-changed by a panic: a vendor is pushed whole.
    LOADED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// Loads the tables of a vendor's product from `text`, a `vendor.yaml`
/// ([the format](https://github.com/garaguv/KMIPKit/blob/main/vendors/README.md)),
/// for the rest of the program: what a program does with a product this
/// library does not include. The result is used as `cosmian::VENDOR` is, and
/// from then on [`find`](super::find) and [`all`](super::all) have it too.
///
/// Loading what the library already has gives what it has. Tables of a product
/// it has that say something else are refused: the library never holds two for
/// one product, and never replaces one. So is a file that is not in the format
/// (all that is wrong, each with its line and its key), and one more once
/// [`MAX_LOADED`] are loaded. A file of KMIPKit 1.5.0, without `format`, is
/// read as it was then.
///
/// Its `attributes` are checked and not kept: a vendor attribute needs no
/// table, only its two texts.
///
/// ```
/// use kmipkit::spec::Tag;
/// use kmipkit::vendors;
///
/// let acme = vendors::load_str(
///     r#"
/// format: 1
/// product: Example KMS
/// tags:
///   rows:
///     - { value: "540010", name: Tenant, wire_name: Tenant, type: Text String }
/// enumerations:
///   Object Type:
///     rows:
///       - { value: "80000010", name: Token Vault, wire_name: TokenVault }
/// "#,
/// )?;
/// assert_eq!(acme.tag_named("Tenant").unwrap().value, 0x54_0010);
/// assert!(acme.value(Tag::ObjectType, 0x8000_0010).is_some());
/// assert_eq!(vendors::find("example kms"), Some(acme));
/// # Ok::<(), vendors::LoadError>(())
/// ```
pub fn load_str(text: &str) -> Result<&'static Vendor, LoadError> {
    load(text, None)
}

/// Loads the tables in the file at `path`, as [`load_str`] does.
pub fn load_file(path: impl AsRef<Path>) -> Result<&'static Vendor, LoadError> {
    load_file_and_text(path).map(|(vendor, _)| vendor)
}

/// The same, with the text of the file, which is read once: it may be a pipe.
#[doc(hidden)]
pub fn load_file_and_text(path: impl AsRef<Path>) -> Result<(&'static Vendor, String), LoadError> {
    let path = path.as_ref();
    let text = read(WHAT, path)?;
    Ok((load(&text, Some(path))?, text))
}

/// Checks the `vendor.yaml` in `text` without loading it, as
/// `kmipkit vendor check` does: the error has all that is wrong, the first
/// problem and its [`others`](LoadError::others).
///
/// It is stricter than [`load_str`] in one thing: the file has to be in the
/// format of now, and one of KMIPKit 1.5.0, without `format`, is refused. It is
/// not compared with the tables the library has of that product, which may be
/// older.
///
/// ```
/// use kmipkit::vendors;
///
/// vendors::check("format: 1\nproduct: Example KMS\n")?;
/// let refused = vendors::check("format: 1\nproduct: 5\ntag: []\n").unwrap_err();
/// assert_eq!(refused.others.len(), 1);
/// # Ok::<(), vendors::LoadError>(())
/// ```
pub fn check(text: &str) -> Result<(), LoadError> {
    let known: Vec<(String, String)> = (crate::profiles::VENDORS.iter())
        .map(|(name, vendor)| ((*name).to_string(), vendor.product.to_string()))
        .collect();
    (format::check(text, &Kmip, &known).map(drop)).map_err(|problems| refusals(None, problems))
}

/// One error with all the problems of a file.
fn refusals(path: Option<&Path>, problems: Vec<Problem>) -> LoadError {
    let mut errors = (problems.into_iter()).map(|problem| refusal(WHAT, path, problem));
    let mut first = errors.next().expect("a file is refused for something");
    first.others = errors.collect();
    first
}

fn load(text: &str, path: Option<&Path>) -> Result<&'static Vendor, LoadError> {
    let file = format::parse(text, &Kmip).map_err(|problems| refusals(path, problems))?;
    let mut loaded = LOADED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let known = (ALL.iter().chain(loaded.iter()).copied())
        .find(|known| known.product.eq_ignore_ascii_case(&file.product));
    if let Some(known) = known {
        if same(&file, known) {
            return Ok(known);
        }
        let why = format!(
            "the library already has the tables of {}, and they say something else: loaded ones \
             never replace others",
            known.product
        );
        return Err(refusal(WHAT, path, Problem::whole("product", why)));
    }
    if loaded.len() >= MAX_LOADED {
        let why = format!(
            "the tables of {MAX_LOADED} products are loaded already, the most a program may load: \
             what is loaded is never freed"
        );
        return Err(refusal(WHAT, path, Problem::whole("", why)));
    }
    let vendor: &'static Vendor = Box::leak(Box::new(vendor(file)));
    loaded.push(vendor);
    drop(loaded);
    crate::logging::log_line!(
        info,
        crate::logging::PROFILES,
        "vendor table of {} loaded{}",
        vendor.product,
        path.map(|path| format!(" from {}", path.display()))
            .unwrap_or_default()
    );
    Ok(vendor)
}

/// The table of a file that was checked, kept for ever.
fn vendor(file: File) -> Vendor {
    let tags = file.tags.into_iter().map(|tag| TagEntry {
        value: tag.value,
        name: leak(tag.name),
        wire_name: leak(tag.wire_name),
        item_type: item_type(&tag.item_type),
        life: life(&tag.life),
    });
    let mut values = Vec::new();
    for (table, rows) in file.tables {
        // An enumeration of the vendor's own has the name of its tag, and no tag of KMIP.
        let (enumeration, _, tags) = extensible(&table).unwrap_or_else(|| (leak(table), None, &[]));
        values.extend(rows.into_iter().map(|row| ValueEntry {
            enumeration,
            tags,
            value: row.value,
            name: leak(row.name),
            wire_name: leak(row.wire_name),
            life: life(&row.life),
        }));
    }
    Vendor {
        product: leak(file.product),
        tags: Vec::leak(tags.collect()),
        values: Vec::leak(values),
    }
}

fn life(life: &format::Life) -> Life {
    let version = |[major, minor, patch]: [u16; 3]| ProductVersion::new(major, minor, patch);
    Life {
        // In every version: from the first there can be.
        since: life.since.map_or(ProductVersion::new(0, 0, 0), version),
        since_is: if life.introduced {
            Since::Introduced
        } else {
            Since::Verified
        },
        until: life.until.map(version),
    }
}

fn item_type(name: &str) -> ItemType {
    ItemType::from_name(name).expect("the format checked the type")
}

/// Whether the file says what `known` says, of what the library keeps.
fn same(file: &File, known: &Vendor) -> bool {
    let tags = file.tags.iter().map(|tag| {
        let life = life(&tag.life);
        (
            tag.value,
            &*tag.name,
            &*tag.wire_name,
            item_type(&tag.item_type),
            life,
        )
    });
    let values = file.tables.iter().flat_map(|(table, rows)| {
        rows.iter().map(move |row| {
            let life = life(&row.life);
            (&**table, row.value, &*row.name, &*row.wire_name, life)
        })
    });
    let known_tags = known.tags.iter();
    let known_values = known.values.iter();
    file.product == known.product
        && tags.eq(known_tags.map(|t| (t.value, t.name, t.wire_name, t.item_type, t.life)))
        && values.eq(known_values.map(|v| (v.enumeration, v.value, v.name, v.wire_name, v.life)))
}

/// The row of [`EXTENSIBLE`] of an enumeration or a mask.
fn extensible(table: &str) -> Option<(&'static str, Option<u32>, &'static [Tag])> {
    (EXTENSIBLE.iter().copied()).find(|(name, _, _)| *name == table)
}

/// The specification as this library has it.
struct Kmip;

impl Standard for Kmip {
    fn has_tag(&self, name: &str) -> bool {
        Tag::from_name(name).is_some()
    }

    fn has_tag_named(&self, wire_name: &str) -> bool {
        has_named(enumeration_names::<Tag>(), wire_name)
    }

    fn room(&self, table: &str) -> Option<Room> {
        let (_, bits, _) = extensible(table)?;
        Some(bits.map_or(Room::Values, Room::Bits))
    }

    fn tables(&self) -> Vec<&str> {
        EXTENSIBLE.iter().map(|(name, _, _)| *name).collect()
    }

    fn has_value_named(&self, table: &str, wire_name: &str) -> bool {
        extensible(table)
            .and_then(|(_, _, tags)| tag_values(*tags.first()?))
            .is_some_and(|names| has_named(names, wire_name))
    }
}

fn has_named(names: TagValues, wire_name: &str) -> bool {
    let (TagValues::Enumeration(names) | TagValues::Mask(names)) = names;
    // As the generated tables: AaCompromise, of Cosmian KMS, is not AACompromise.
    let like = |value| (names.name_of)(value).is_some_and(|name| format::alike(name, wire_name));
    (names.value_of)(wire_name)
        .or_else(|| (names.value_like)(wire_name).filter(|&value| like(value)))
        .is_some()
}
