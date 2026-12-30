//! Server profiles: how a connection talks to one product at one version,
//! prepared and kept by this library.
//!
//! By default a client does what KMIP says and nothing else, which every
//! server that follows the standard understands. A real server may not
//! follow it everywhere: it may not read a form the KMIP Profiles allow, or
//! answer in one they do not. A profile is the list of settings
//! ([`client::Settings`](crate::client::Settings)) that make the client work
//! with one product at one version, each with the note that says why: what
//! the server does, what the standard says, and the test that shows it.
//!
//! A profile is chosen once, for a connection:
//!
//! ```no_run
//! use kmipkit::{Client, profiles};
//!
//! let mut client = Client::builder("kms.example.com")
//!     .profile(profiles::cosmian_kms("5.30.0")?)
//!     .connect()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The calls stay the same: a program that talks to two servers has one
//! client for each, each with its server's profile, and never asks which
//! server it is talking to. What the connection or a call says explicitly
//! comes before what the profile says ([`Settings`]).
//!
//! **Only the versions a profile was prepared for are known.** A version it
//! does not know is an error ([`Error::UnknownVersion`]), which names the
//! known ones: a newer server may have fixed what a profile works around,
//! or broken something else, and only the program can decide to use the
//! profile of another version.
//!
//! A profile is not about the items a vendor adds to KMIP: those are named
//! by their type where they are used ([`vendors`](crate::vendors)). A
//! profile may declare the product's tables on the connection
//! ([`Profile::product`]), so that their names are read in JSON and XML.
//!
//! The profiles built into the library are generated from the files in
//! `profiles/` (`docs/profiles.md`); [`ALL`] lists them.
//!
//! **Which profile a server needs** can be asked of the server:
//! [`Client::detect_profile`](crate::Client::detect_profile) sends *Query*
//! and says which product it is and which profile there is for it, if
//! any; [`identify`] does the same with an answer to *Query* already
//! received. Neither applies anything: the program decides.
//!
//! **A profile can also be loaded at run time** from a file in the format
//! of `docs/profiles/format.md` ([`load_file`], [`Profile::from_file`]),
//! with the feature `profile-files` (off by default; the C library and the
//! bindings have it). A loaded profile is checked as the built-in ones are,
//! belongs to the library from then on and is never freed, and [`find`],
//! [`identify`] and [`tables`] see it as they see the built-in ones.

use std::fmt;

#[cfg(feature = "profile-files")]
use self::format::name_of;
use crate::client::{
    EnumerationNames, ExtensionNames, JsonDateTimes, JsonNumbers, MaskNames, Negotiation, Settings,
    StructureTypes, TagNames, TextReading, UnreadableAttributes, XmlNamespace,
};
use crate::codec::OneLine;
use crate::vendors::{Product, ProductVersion, Vendor};

mod detect;
#[cfg(feature = "profile-files")]
pub(crate) mod format;
mod generated;
#[cfg(feature = "profile-files")]
pub(crate) mod loaded;

pub use detect::{Detected, identify};
pub use generated::*;
#[cfg(feature = "profile-files")]
pub use loaded::{MAX_LOADED, load_file, load_file_and_text, load_str, validate};

/// One choice a profile makes, with the value it chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Setting {
    /// [`Settings::tag_names`].
    TagNames(TagNames),
    /// [`Settings::enumeration_names`].
    EnumerationNames(EnumerationNames),
    /// [`Settings::mask_names`].
    MaskNames(MaskNames),
    /// [`Settings::extension_names`].
    ExtensionNames(ExtensionNames),
    /// [`Settings::json_numbers`].
    JsonNumbers(JsonNumbers),
    /// [`Settings::json_date_times`].
    JsonDateTimes(JsonDateTimes),
    /// [`Settings::structure_types`].
    StructureTypes(StructureTypes),
    /// [`Settings::xml_namespace`].
    XmlNamespace(XmlNamespace),
    /// [`Settings::text_reading`].
    TextReading(TextReading),
    /// [`Settings::unreadable_attributes`].
    UnreadableAttributes(UnreadableAttributes),
    /// [`ClientBuilder::negotiation`](crate::client::ClientBuilder::negotiation):
    /// a choice of the connection only.
    Negotiation(Negotiation),
}

impl Setting {
    /// The name of the setting, as the tables and the documentation write
    /// it (`mask_names`).
    pub fn name(self) -> &'static str {
        match self {
            Setting::TagNames(_) => "tag_names",
            Setting::EnumerationNames(_) => "enumeration_names",
            Setting::MaskNames(_) => "mask_names",
            Setting::ExtensionNames(_) => "extension_names",
            Setting::JsonNumbers(_) => "json_numbers",
            Setting::JsonDateTimes(_) => "json_date_times",
            Setting::StructureTypes(_) => "structure_types",
            Setting::XmlNamespace(_) => "xml_namespace",
            Setting::TextReading(_) => "text_reading",
            Setting::UnreadableAttributes(_) => "unreadable_attributes",
            Setting::Negotiation(_) => "negotiation",
        }
    }

    /// The value, as the profile files write it: `"number"` for
    /// `MaskNames::Number`.
    pub fn value(self) -> &'static str {
        match self {
            Setting::TagNames(TagNames::ByName)
            | Setting::EnumerationNames(EnumerationNames::ByName)
            | Setting::MaskNames(MaskNames::ByName)
            | Setting::ExtensionNames(ExtensionNames::ByName) => "by_name",
            Setting::TagNames(TagNames::Hexadecimal)
            | Setting::EnumerationNames(EnumerationNames::Hexadecimal)
            | Setting::ExtensionNames(ExtensionNames::Hexadecimal)
            | Setting::JsonNumbers(JsonNumbers::Hexadecimal)
            | Setting::JsonDateTimes(JsonDateTimes::Hexadecimal) => "hexadecimal",
            Setting::MaskNames(MaskNames::Number) | Setting::JsonNumbers(JsonNumbers::Number) => {
                "number"
            }
            Setting::JsonDateTimes(JsonDateTimes::Text) => "text",
            Setting::StructureTypes(StructureTypes::Omitted)
            | Setting::XmlNamespace(XmlNamespace::Omitted) => "omitted",
            Setting::StructureTypes(StructureTypes::Written)
            | Setting::XmlNamespace(XmlNamespace::Written) => "written",
            Setting::TextReading(TextReading::Lenient) => "lenient",
            Setting::TextReading(TextReading::Strict) => "strict",
            Setting::UnreadableAttributes(UnreadableAttributes::Fail) => "fail",
            Setting::UnreadableAttributes(UnreadableAttributes::Keep) => "keep",
            Setting::Negotiation(Negotiation::UnreadableIsRefusal) => "unreadable_is_refusal",
            Setting::Negotiation(Negotiation::OnlyRefusals) => "only_refusals",
        }
    }

    /// The setting named `name` with the value named `value`, as the
    /// profile files write them (`"mask_names"`, `"number"`); `None` if
    /// either is not one a profile can set.
    ///
    /// ```
    /// use kmipkit::client::MaskNames;
    /// use kmipkit::profiles::Setting;
    ///
    /// let setting = Setting::from_names("mask_names", "number").unwrap();
    /// assert_eq!(setting, Setting::MaskNames(MaskNames::Number));
    /// assert_eq!((setting.name(), setting.value()), ("mask_names", "number"));
    /// assert!(Setting::from_names("identifier_check", "off").is_none());
    /// ```
    pub fn from_names(name: &str, value: &str) -> Option<Setting> {
        Some(match (name, value) {
            ("tag_names", "by_name") => Setting::TagNames(TagNames::ByName),
            ("tag_names", "hexadecimal") => Setting::TagNames(TagNames::Hexadecimal),
            ("enumeration_names", "by_name") => Setting::EnumerationNames(EnumerationNames::ByName),
            ("enumeration_names", "hexadecimal") => {
                Setting::EnumerationNames(EnumerationNames::Hexadecimal)
            }
            ("mask_names", "by_name") => Setting::MaskNames(MaskNames::ByName),
            ("mask_names", "number") => Setting::MaskNames(MaskNames::Number),
            ("extension_names", "hexadecimal") => {
                Setting::ExtensionNames(ExtensionNames::Hexadecimal)
            }
            ("extension_names", "by_name") => Setting::ExtensionNames(ExtensionNames::ByName),
            ("json_numbers", "number") => Setting::JsonNumbers(JsonNumbers::Number),
            ("json_numbers", "hexadecimal") => Setting::JsonNumbers(JsonNumbers::Hexadecimal),
            ("json_date_times", "text") => Setting::JsonDateTimes(JsonDateTimes::Text),
            ("json_date_times", "hexadecimal") => {
                Setting::JsonDateTimes(JsonDateTimes::Hexadecimal)
            }
            ("structure_types", "omitted") => Setting::StructureTypes(StructureTypes::Omitted),
            ("structure_types", "written") => Setting::StructureTypes(StructureTypes::Written),
            ("xml_namespace", "omitted") => Setting::XmlNamespace(XmlNamespace::Omitted),
            ("xml_namespace", "written") => Setting::XmlNamespace(XmlNamespace::Written),
            ("text_reading", "lenient") => Setting::TextReading(TextReading::Lenient),
            ("text_reading", "strict") => Setting::TextReading(TextReading::Strict),
            ("unreadable_attributes", "fail") => {
                Setting::UnreadableAttributes(UnreadableAttributes::Fail)
            }
            ("unreadable_attributes", "keep") => {
                Setting::UnreadableAttributes(UnreadableAttributes::Keep)
            }
            ("negotiation", "unreadable_is_refusal") => {
                Setting::Negotiation(Negotiation::UnreadableIsRefusal)
            }
            ("negotiation", "only_refusals") => Setting::Negotiation(Negotiation::OnlyRefusals),
            _ => return None,
        })
    }

    /// Puts the setting in `settings`, or in `negotiation`.
    fn apply(self, settings: &mut Settings, negotiation: &mut Option<Negotiation>) {
        match self {
            Setting::TagNames(v) => settings.tag_names = Some(v),
            Setting::EnumerationNames(v) => settings.enumeration_names = Some(v),
            Setting::MaskNames(v) => settings.mask_names = Some(v),
            Setting::ExtensionNames(v) => settings.extension_names = Some(v),
            Setting::JsonNumbers(v) => settings.json_numbers = Some(v),
            Setting::JsonDateTimes(v) => settings.json_date_times = Some(v),
            Setting::StructureTypes(v) => settings.structure_types = Some(v),
            Setting::XmlNamespace(v) => settings.xml_namespace = Some(v),
            Setting::TextReading(v) => settings.text_reading = Some(v),
            Setting::UnreadableAttributes(v) => settings.unreadable_attributes = Some(v),
            Setting::Negotiation(v) => *negotiation = Some(v),
        }
    }
}

/// Why a profile makes a choice: the fields of an `INTEROP` note
/// (`docs/interop.md`), kept with the choice instead of in the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Note {
    /// When the behaviour of the server was observed, `YYYY-MM-DD`.
    pub date: &'static str,
    /// What the client does with the setting that it would not do without.
    pub change: &'static str,
    /// What the server does, as observed.
    pub reason: &'static str,
    /// What the specification or the Profiles say, with the section.
    pub standard: &'static str,
    /// What shows it: the test that shows what the setting does without
    /// the server, or the request that measured it. The `evidence` of a
    /// profile file.
    pub tested: &'static str,
}

/// One row of a profile's table: a setting, the versions of the product
/// that need it, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Entry {
    /// The choice.
    pub setting: Setting,
    /// The first version of the product that needs it.
    pub since: ProductVersion,
    /// The last version that needs it, if a later one does not.
    pub until: Option<ProductVersion>,
    /// Why.
    pub note: Note,
}

impl Entry {
    /// Whether the product at `version` needs the setting.
    pub fn applies_to(&self, version: ProductVersion) -> bool {
        self.since <= version && self.until.is_none_or(|until| version <= until)
    }
}

/// How the answer to *Query* names a product: what [`identify`] compares.
///
/// Texts are compared whole, without regard to ASCII case; what is `None`
/// is not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Identifies {
    /// *Vendor Identification*: `"cosmian"`.
    pub vendor_identification: &'static str,
    /// *Server Name* of *Server Information*, if it must be this too.
    pub server_name: Option<&'static str>,
    /// *Product Name* of *Server Information*, if it must be this too.
    pub product_name: Option<&'static str>,
    /// Where the product's version is.
    pub version_from: VersionFrom,
}

/// Where the answer to *Query* has the product's version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VersionFrom {
    /// *Server Version* of *Server Information* (`server_version`).
    ServerVersion,
}

/// The table of one product's profile: built into the library (generated
/// from `profiles/<product>/profile.yaml`) or loaded ([`load_file`]).
#[derive(Debug)]
#[non_exhaustive]
pub struct Table {
    /// The product, as people call it: `"Cosmian KMS"`.
    pub product: &'static str,
    /// The product's name in lower case, with `_` between its words:
    /// `"cosmian_kms"`. For a built-in profile it is also the name of its
    /// function in this module, and of its directory with `-` for `_`.
    pub name: &'static str,
    /// The vendor tables the product's own items are in, if the library has
    /// them.
    pub vendor: Option<&'static Vendor>,
    /// The versions the profile was prepared for: those it knows.
    pub versions: &'static [ProductVersion],
    /// Its settings.
    pub entries: &'static [Entry],
    /// How the answer to *Query* names the product, if the profile says.
    pub identifies: Option<Identifies>,
    /// Where what the profile says was measured.
    pub source: &'static str,
    /// Whether the library was built with it; `false` for a loaded one.
    pub built_in: bool,
}

impl Table {
    /// The profile of the product at `version` (`"5.30.0"`), if it is one
    /// the profile knows.
    pub fn at(&'static self, version: &str) -> Result<Profile, Error> {
        let parsed = parse_version(version).ok_or_else(|| Error::InvalidVersion {
            product: self.product,
            version: version.to_string(),
        })?;
        if !self.versions.contains(&parsed) {
            return Err(Error::UnknownVersion {
                product: self.product,
                version: parsed,
                known: self.versions,
            });
        }
        Ok(Profile {
            table: self,
            version: parsed,
        })
    }
}

/// A product at a version, and what a connection to it needs: made by the
/// function of the product in this module (`profiles::cosmian_kms("5.30.0")`)
/// or by [`find`], and given to
/// [`ClientBuilder::profile`](crate::client::ClientBuilder::profile).
#[derive(Debug, Clone, Copy)]
pub struct Profile {
    table: &'static Table,
    version: ProductVersion,
}

impl PartialEq for Profile {
    fn eq(&self, other: &Profile) -> bool {
        std::ptr::eq(self.table, other.table) && self.version == other.version
    }
}

impl Eq for Profile {}

impl Profile {
    /// The product: `"Cosmian KMS"`.
    pub fn product_name(&self) -> &'static str {
        self.table.product
    }

    /// The product's name in lower case with `_` between its words, which
    /// [`find`] also takes: `"cosmian_kms"`.
    pub fn name(&self) -> &'static str {
        self.table.name
    }

    /// The table the profile is of: every version it knows, how the server
    /// is identified, where it was measured, whether it is built in.
    pub fn table(&self) -> &'static Table {
        self.table
    }

    /// Its version.
    pub fn version(&self) -> ProductVersion {
        self.version
    }

    /// The rows of the table that apply to this version.
    pub fn entries(&self) -> impl Iterator<Item = &'static Entry> + use<> {
        let version = self.version;
        self.table
            .entries
            .iter()
            .filter(move |entry| entry.applies_to(version))
    }

    /// What the profile sets; `None` where it says nothing, so the
    /// standard applies unless the connection or a call says otherwise.
    pub fn settings(&self) -> Settings {
        self.resolved().0
    }

    /// What the profile says of the agreement on the KMIP version, if
    /// anything.
    pub fn negotiation(&self) -> Option<Negotiation> {
        self.resolved().1
    }

    /// The product as a client is told it
    /// ([`ClientBuilder::vendor`](crate::client::ClientBuilder::vendor)),
    /// if the library has its vendor tables.
    pub fn product(&self) -> Option<Product> {
        let vendor = self.table.vendor?;
        Some(Product::at(vendor, self.version))
    }

    fn resolved(&self) -> (Settings, Option<Negotiation>) {
        let mut settings = Settings::new();
        let mut negotiation = None;
        for entry in self.entries() {
            entry.setting.apply(&mut settings, &mut negotiation);
        }
        (settings, negotiation)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.table.product, self.version)
    }
}

/// Why there is no profile.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The library has no profile for the product.
    UnknownProduct {
        /// The product asked for.
        product: String,
    },
    /// The version is not `major.minor.patch`.
    InvalidVersion {
        /// The product.
        product: &'static str,
        /// What was given.
        version: String,
    },
    /// The profile was not prepared for that version of the product.
    UnknownVersion {
        /// The product.
        product: &'static str,
        /// The version asked for.
        version: ProductVersion,
        /// The versions the profile knows.
        known: &'static [ProductVersion],
    },
    /// A profile file was refused ([`load_file`], [`load_str`]): it is not
    /// in the format, or it contradicts a profile the library has.
    Load(LoadError),
}

/// Why a file read at run time was refused, a profile or the table of a
/// vendor ([`vendors`](crate::vendors)): where in it, and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadError {
    /// What the message calls it: `the profile`.
    pub(crate) what: &'static str,
    /// The file, if it was read from one.
    pub file: Option<String>,
    /// The line, from 1; 0 when it is about the whole file.
    pub line: usize,
    /// The column, from 1; 0 with no line.
    pub column: usize,
    /// The key the problem is in (`settings[2].value`), or empty.
    pub key: String,
    /// What is wrong.
    pub message: String,
    /// What else is wrong, in the order of the file, each with none here.
    /// Only the table of a vendor says all at once; the text of this error
    /// has them too, each in a line.
    pub others: Box<[LoadError]>,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ", self.what)?;
        if let Some(file) = &self.file {
            write!(f, "{} ", OneLine(file))?;
        }
        f.write_str("was refused: ")?;
        for (index, error) in std::iter::once(self).chain(&self.others).enumerate() {
            if index > 0 {
                f.write_str("\n  ")?;
            }
            if error.line > 0 {
                write!(f, "line {}, column {}: ", error.line, error.column)?;
            }
            if !error.key.is_empty() {
                write!(f, "{}: ", OneLine(&error.key))?;
            }
            write!(f, "{}", OneLine(&error.message))?;
        }
        Ok(())
    }
}

impl std::error::Error for LoadError {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownProduct { product } => {
                let mut known: Vec<&str> = Vec::new();
                for table in tables() {
                    if !known.contains(&table.product) {
                        known.push(table.product);
                    }
                }
                write!(
                    f,
                    "this library has no profile for {product:?}; it has: {}",
                    known.join(", ")
                )
            }
            Error::InvalidVersion { product, version } => write!(
                f,
                "{version:?} is not a version of {product}: it is written major.minor.patch"
            ),
            Error::UnknownVersion {
                product,
                version,
                known,
            } => {
                let list: Vec<String> = known.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "the profile of {product} was not prepared for {version}; it knows {}",
                    list.join(", ")
                )?;
                if let Some(below) = known.iter().filter(|known| *known < version).max() {
                    write!(
                        f,
                        ". If {product} {version} behaves as {below} did, ask for the profile \
                         of {below}"
                    )?;
                }
                Ok(())
            }
            Error::Load(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Every profile the library has: those built into it ([`ALL`]), then those
/// loaded, in the order they were loaded.
pub fn tables() -> Vec<&'static Table> {
    #[cfg(feature = "profile-files")]
    return ALL.iter().copied().chain(loaded::loaded()).collect();
    #[cfg(not(feature = "profile-files"))]
    ALL.to_vec()
}

/// The profile of `product` at `version`, by name: the product as people
/// call it (`"Cosmian KMS"`, in any case), or its [`Profile::name`]
/// (`"cosmian_kms"`). For a program that reads which server it talks to
/// from its configuration. It finds the profiles built into the library
/// and those loaded ([`tables`]), and first the loaded one.
///
/// ```
/// let profile = kmipkit::profiles::find("Cosmian KMS", "5.30.0")?;
/// assert_eq!(profile, kmipkit::profiles::cosmian_kms("5.30.0")?);
/// assert!(kmipkit::profiles::find("Cosmian KMS", "5.31.0").is_err());
/// # Ok::<(), kmipkit::profiles::Error>(())
/// ```
pub fn find(product: &str, version: &str) -> Result<Profile, Error> {
    // The name says which product it is, here and when a file is loaded.
    let wanted = name_of(product);
    let mut candidates = tables();
    candidates.retain(|table| table.name == wanted);
    candidates.sort_by_key(|table| table.built_in);
    let Some(first) = candidates.first() else {
        return Err(Error::UnknownProduct {
            product: product.to_string(),
        });
    };
    if let [only] = candidates.as_slice() {
        return only.at(version);
    }
    // A product loaded at other versions than those built in: the table
    // that knows the version, or every version known.
    let parsed = parse_version(version).ok_or_else(|| Error::InvalidVersion {
        product: first.product,
        version: version.to_string(),
    })?;
    if let Some(table) = candidates
        .iter()
        .find(|table| table.versions.contains(&parsed))
    {
        return table.at(version);
    }
    #[cfg(feature = "profile-files")]
    let known = loaded::known_versions(first.name).unwrap_or(first.versions);
    #[cfg(not(feature = "profile-files"))]
    let known = first.versions;
    Err(Error::UnknownVersion {
        product: first.product,
        version: parsed,
        known,
    })
}

/// The name of a product that is built in: with files there is one for any product.
#[cfg(not(feature = "profile-files"))]
fn name_of(product: &str) -> String {
    product.trim().to_lowercase().replace([' ', '-'], "_")
}

/// `major.minor.patch`, each part digits only, as a profile file writes
/// them: `parse` alone would take a sign (`+5`).
fn parse_version(text: &str) -> Option<ProductVersion> {
    let number = |part: &str| {
        let digits = !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| part.parse::<u16>().ok()).flatten()
    };
    let mut parts = text.trim().split('.').map(number);
    let version = ProductVersion::new(parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}
