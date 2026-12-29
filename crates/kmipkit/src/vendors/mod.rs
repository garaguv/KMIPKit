//! What vendors add to KMIP: tags and enumeration values of their own.
//!
//! KMIP reserves a range of tags and of enumeration values for vendors. Two
//! vendors may use the same number for different things, so nothing here is
//! merged with [`spec`](crate::spec): each vendor has a module of its own,
//! generated from its tables in `vendors/<vendor>/` (see
//! [`docs/vendors.md`](https://github.com/garaguv/KMIPKit/blob/main/docs/vendors.md)),
//! and the code that uses an extension says whose it is by the type it names.
//!
//! **Sending.** A vendor's value goes where the standard one would:
//!
//! ```
//! use kmipkit::protocol::attributes::{Attribute, WithAttributes};
//! use kmipkit::vendors::cosmian;
//!
//! let attributes = Vec::new()
//!     .cryptographic_algorithm(cosmian::CryptographicAlgorithm::Covercrypt)
//!     .attribute(cosmian::Tag::CertificateAttributes.structure(Vec::new()));
//! assert!(matches!(attributes[1], Attribute::Other(_)));
//! ```
//!
//! **Receiving.** A response keeps the vendor items of its payload as they
//! arrived, in its `extensions` field, and an attribute this library has no
//! variant for is an [`Attribute::Other`]. Nothing is interpreted until the
//! caller asks, with the trait of the vendor it is talking to:
//!
//! ```
//! use kmipkit::protocol::attributes::{Attribute, WithAttributes};
//! use kmipkit::vendors::cosmian::{self, Extensions};
//!
//! let attributes =
//!     Vec::new().attribute(cosmian::Tag::CertificateAttributes.structure(Vec::new()));
//! assert!(attributes.cosmian_certificate_attributes()?.is_some());
//!
//! let curve = kmipkit::protocol::Enumerated::Unknown(0x8000_0001);
//! assert_eq!(
//!     cosmian::RecommendedCurve::read(curve),
//!     Some(cosmian::RecommendedCurve::CurveEd25519)
//! );
//! # Ok::<(), kmipkit::protocol::Error>(())
//! ```
//!
//! **The product's version.** Every row of a vendor's tables says since which
//! version of the product it exists and, if it was removed, until which. A
//! client told which product it talks to
//! ([`ClientBuilder::vendor`](crate::client::ClientBuilder::vendor)) refuses
//! to send what that version does not have, and reads the vendor's names in
//! JSON and XML.
//!
//! An application can describe a vendor this library does not include: by
//! declaring a `static` [`Vendor`] of its own, or, with the feature
//! `profile-files`, by loading its `vendor.yaml` (`load_file`, `load_str`),
//! the file that would be in `vendors/`.

use std::fmt;

use crate::protocol::attributes::Attribute;
use crate::protocol::operations::Response;
use crate::protocol::{self, fields};
use crate::spec::{ItemType, Tag, holds_mask};
use crate::ttlv::{TagId, Ttlv, Value};

#[cfg(feature = "profile-files")]
mod format;
mod generated;
#[cfg(feature = "profile-files")]
mod loaded;

#[cfg(feature = "profile-files")]
pub use crate::profiles::LoadError;
pub use generated::*;
#[cfg(feature = "profile-files")]
pub use loaded::{MAX_LOADED, check, load_file, load_file_and_text, load_str};

#[cfg(test)]
mod tests;

/// The version of a vendor's product: `5.30.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProductVersion {
    /// The first number.
    pub major: u16,
    /// The second number.
    pub minor: u16,
    /// The third number.
    pub patch: u16,
}

impl ProductVersion {
    /// The version `major.minor.patch`.
    pub const fn new(major: u16, minor: u16, patch: u16) -> ProductVersion {
        ProductVersion {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for ProductVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// What is known about the first version of [`Life::since`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since {
    /// The item was introduced in that version: earlier ones do not have it.
    Introduced,
    /// The item was seen in that version, the oldest one checked. Whether
    /// earlier versions have it is not known.
    Verified,
}

/// The versions of the product in which a vendor item exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Life {
    /// The first version known to have the item; `0.0.0` if the file of the
    /// vendor says none.
    pub since: ProductVersion,
    /// Whether `since` is where the item was introduced or only the oldest
    /// version checked.
    pub since_is: Since,
    /// The last version that has the item; `None` while it is still there.
    pub until: Option<ProductVersion>,
}

impl Life {
    /// Whether `version` of the product has the item, as far as the tables
    /// know: false only for a version before the item was introduced or
    /// after it was removed.
    pub fn includes(&self, version: ProductVersion) -> bool {
        let too_old = self.since_is == Since::Introduced && version < self.since;
        let too_new = self.until.is_some_and(|until| version > until);
        !too_old && !too_new
    }
}

/// A tag of a vendor: one row of `tags` of its `vendor.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagEntry {
    /// The tag's number, in the range KMIP reserves for extensions.
    pub value: u32,
    /// A name for people.
    pub name: &'static str,
    /// The name the vendor's product uses in JSON and XML. Empty if the item
    /// is always written in hexadecimal: when the product's name is one KMIP
    /// gives to something else.
    pub wire_name: &'static str,
    /// The type of the item's value.
    pub item_type: ItemType,
    /// The versions of the product that have it.
    pub life: Life,
}

impl TagEntry {
    /// The tag.
    ///
    /// # Panics
    ///
    /// If `value` is not a tag: generated tables are checked, so this only
    /// happens with a table written by hand.
    pub fn id(&self) -> TagId {
        TagId::new(self.value).expect("a vendor tag is a valid tag")
    }
}

/// A value a vendor adds to an enumeration of KMIP, or a bit it adds to a
/// mask: one row of the `enumerations` or the `masks` of its `vendor.yaml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueEntry {
    /// The name of the enumeration or the mask in the specification:
    /// `"Recommended Curve"`. For an enumeration of the vendor's own, the name
    /// of its tag.
    pub enumeration: &'static str,
    /// The tags of KMIP whose values are of that enumeration or mask; none for
    /// an enumeration of the vendor's own.
    pub tags: &'static [Tag],
    /// The value's number.
    pub value: u32,
    /// A name for people.
    pub name: &'static str,
    /// The name the vendor's product uses in JSON and XML. Empty if the item
    /// is always written in hexadecimal: when the product's name is one KMIP
    /// gives to something else.
    pub wire_name: &'static str,
    /// The versions of the product that have it.
    pub life: Life,
}

/// Everything one vendor's product adds to KMIP.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Vendor {
    /// The product's name: `"Cosmian KMS"`.
    pub product: &'static str,
    /// Its tags.
    pub tags: &'static [TagEntry],
    /// Its enumeration values and its bits of masks.
    pub values: &'static [ValueEntry],
}

impl Vendor {
    /// The vendor's tag with this number.
    pub fn tag(&self, tag: TagId) -> Option<&'static TagEntry> {
        self.tags.iter().find(|entry| entry.value == tag.raw())
    }

    /// The vendor's tag with this JSON and XML name.
    pub fn tag_named(&self, wire_name: &str) -> Option<&'static TagEntry> {
        self.tags
            .iter()
            .find(|entry| !wire_name.is_empty() && entry.wire_name == wire_name)
    }

    /// The vendor's value `value` of the enumeration that `tag` holds.
    pub fn value(&self, tag: Tag, value: u32) -> Option<&'static ValueEntry> {
        self.value_of(tag.into(), value)
    }

    /// The vendor's value with this JSON and XML name, of the enumeration
    /// that `tag` holds.
    pub fn value_named(&self, tag: Tag, wire_name: &str) -> Option<&'static ValueEntry> {
        self.value_of_named(tag.into(), wire_name)
    }

    /// [`Vendor::value`] of a tag of KMIP or of the vendor. From 1.6.0 on.
    pub fn value_of(&self, tag: TagId, value: u32) -> Option<&'static ValueEntry> {
        self.values
            .iter()
            .find(|entry| entry.value == value && self.holds(tag, entry))
    }

    /// [`Vendor::value_named`] of a tag of KMIP or of the vendor. From 1.6.0
    /// on.
    pub fn value_of_named(&self, tag: TagId, wire_name: &str) -> Option<&'static ValueEntry> {
        self.values
            .iter()
            .filter(|entry| !wire_name.is_empty() && entry.wire_name == wire_name)
            .find(|entry| self.holds(tag, entry))
    }

    /// Whether `tag` holds the enumeration of `entry`.
    fn holds(&self, tag: TagId, entry: &ValueEntry) -> bool {
        match tag.known() {
            Some(tag) => entry.tags.contains(&tag),
            None => {
                let own = self.tag(tag).map(|tag| tag.name);
                entry.tags.is_empty() && own == Some(entry.enumeration)
            }
        }
    }
}

impl fmt::Debug for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The tables are long and say nothing a log needs.
        write!(f, "Vendor({:?})", self.product)
    }
}

/// Every product the library has the tables of: those built into it ([`ALL`]),
/// then those loaded, in the order they were.
pub fn all() -> Vec<&'static Vendor> {
    #[cfg(feature = "profile-files")]
    return ALL.iter().copied().chain(loaded::loaded()).collect();
    #[cfg(not(feature = "profile-files"))]
    ALL.to_vec()
}

/// The product called `name`, in any case: its whole name (`"Cosmian KMS"`)
/// or the first word of it. The whole name wins; a first word that two
/// products share is that of the first of [`all`].
///
/// ```
/// use kmipkit::vendors::{self, cosmian};
/// assert_eq!(vendors::find("cosmian"), Some(&cosmian::VENDOR));
/// assert_eq!(vendors::find("nobody"), None);
/// ```
pub fn find(name: &str) -> Option<&'static Vendor> {
    let all = all();
    let named = |vendor: &&&Vendor| vendor.product.eq_ignore_ascii_case(name);
    let first = |vendor: &&&Vendor| {
        let word = vendor.product.split(' ').next();
        word.is_some_and(|word| word.eq_ignore_ascii_case(name))
    };
    all.iter()
        .find(named)
        .or_else(|| all.iter().find(first))
        .copied()
}

/// A vendor's product, at a known version or not: what a client is told it
/// talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Product {
    /// The vendor.
    pub vendor: &'static Vendor,
    /// The version of the product, if the caller said it.
    pub version: Option<ProductVersion>,
}

impl Product {
    /// The product at `version`.
    pub const fn at(vendor: &'static Vendor, version: ProductVersion) -> Product {
        Product {
            vendor,
            version: Some(version),
        }
    }

    /// What in `message` is this vendor's and does not exist in this
    /// version of the product: the name of the first such tag or value.
    /// `None` if the version is not known.
    pub fn missing_in(&self, message: &Ttlv) -> Option<&'static str> {
        let version = self.version?;
        let absent = |life: &Life| !life.includes(version);
        if let Some(entry) = self.vendor.tag(message.tag)
            && absent(&entry.life)
        {
            return Some(entry.name);
        }
        match &message.value {
            Value::Structure(children) => children.iter().find_map(|child| self.missing_in(child)),
            Value::Enumeration(value) => {
                let entry = self.vendor.value_of(message.tag, *value)?;
                absent(&entry.life).then_some(entry.name)
            }
            Value::Integer(bits) => {
                let tag = message.tag.known().filter(|tag| holds_mask(*tag))?;
                (0..32)
                    .map(|place| *bits as u32 & (1 << place))
                    .filter_map(|bit| self.vendor.value(tag, bit))
                    .find(|entry| absent(&entry.life))
                    .map(|entry| entry.name)
            }
            _ => None,
        }
    }
}

/// The product at any version: its names are read, nothing is checked.
impl From<&'static Vendor> for Product {
    fn from(vendor: &'static Vendor) -> Product {
        Product {
            vendor,
            version: None,
        }
    }
}

/// Something that may hold vendor items: a response (those of its payload)
/// or a list of attributes (those this library has no variant for).
///
/// The traits of the vendors (`cosmian::Extensions`...) read from it.
pub trait ExtensionItems {
    /// The items whose tag is in the range KMIP reserves for extensions, in
    /// order.
    fn extension_items(&self) -> Vec<&Ttlv>;

    /// The first vendor item with this tag.
    fn extension_item(&self, tag: impl Into<TagId>) -> Option<&Ttlv> {
        let tag = tag.into();
        self.extension_items()
            .into_iter()
            .find(|item| item.tag == tag)
    }
}

impl<R: Response> ExtensionItems for R {
    fn extension_items(&self) -> Vec<&Ttlv> {
        self.extensions().iter().collect()
    }
}

impl ExtensionItems for [Attribute] {
    fn extension_items(&self) -> Vec<&Ttlv> {
        self.iter()
            .filter_map(|attribute| match attribute {
                Attribute::Other(item) if item.tag.is_extension() => Some(item),
                _ => None,
            })
            .collect()
    }
}

impl ExtensionItems for [Ttlv] {
    fn extension_items(&self) -> Vec<&Ttlv> {
        self.iter().filter(|item| item.tag.is_extension()).collect()
    }
}

/// Reads the values of vendor items; the generated traits call these.
#[doc(hidden)]
pub mod read {
    use super::{ExtensionItems, TagId, Ttlv, fields, protocol};

    type Result<T> = std::result::Result<Option<T>, protocol::Error>;

    fn with<'a, S, T>(
        from: &'a S,
        tag: TagId,
        value: impl FnOnce(&'a Ttlv) -> std::result::Result<T, protocol::Error>,
    ) -> Result<T>
    where
        S: ExtensionItems + ?Sized,
    {
        from.extension_item(tag).map(value).transpose()
    }

    pub fn structure<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<&[Ttlv]> {
        with(from, tag, fields::structure)
    }

    pub fn integer<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<i32> {
        with(from, tag, fields::integer)
    }

    pub fn long_integer<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<i64> {
        with(from, tag, fields::long_integer)
    }

    pub fn big_integer<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<Vec<u8>> {
        with(from, tag, fields::big_integer)
    }

    pub fn enumeration<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<u32> {
        with(from, tag, fields::extension_enumeration)
    }

    pub fn boolean<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<bool> {
        with(from, tag, fields::boolean)
    }

    pub fn text<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<String> {
        with(from, tag, fields::text)
    }

    pub fn bytes<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<Vec<u8>> {
        with(from, tag, fields::bytes)
    }

    pub fn date_time<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<i64> {
        with(from, tag, fields::date_time)
    }

    pub fn interval<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<u32> {
        with(from, tag, fields::interval)
    }

    pub fn date_time_extended<S: ExtensionItems + ?Sized>(from: &S, tag: TagId) -> Result<i64> {
        with(from, tag, fields::date_time_extended)
    }
}
