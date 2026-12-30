//! The typed model of KMIP: messages, attributes, objects, and a request and
//! a response type for every operation.
//!
//! This layer turns typed values into [`Ttlv`](crate::ttlv::Ttlv) trees and
//! back for a given [`Version`]. It does no I/O and knows nothing about TTLV
//! bytes, XML or JSON; those are the layers below.
//!
//! - [`message`]: request and response messages, their headers and batch
//!   items. Every message-level difference between KMIP 2.x and 3.0 is there.
//! - [`credential`]: the credentials a request header can carry.
//! - [`attributes`]: the typed attributes of managed objects.
//! - [`objects`]: managed objects (keys, certificates...) and their key
//!   blocks.
//! - [`operations`]: one request and one response type per operation.
//! - [`Identifier`]: how one object refers to another.
//!
//! # Conventions
//!
//! - **Decoding is tolerant of order, encoding is canonical.** Fields are
//!   found by tag wherever they are in a structure; they are always written in
//!   the order of the specification's tables.
//! - **Nothing is dropped.** A field this library does not expect is an error
//!   ([`Error::Unexpected`]), never silently ignored.
//! - **Versions are checked from the generated tables.** Writing or reading a
//!   field that does not exist in the message's version is
//!   [`Error::NotInVersion`]; no version numbers are compared by hand.
//! - **Unknown enumeration values are kept**, as [`Enumerated::Unknown`], so a
//!   value from a vendor extension or a newer KMIP version does not prevent
//!   reading the rest of the message.

#[macro_use]
mod layout;

pub mod attributes;
mod builders;
pub mod contract;
pub mod credential;
pub(crate) mod fields;
mod identifier;
pub mod message;
pub mod objects;
pub mod operations;

pub use fields::{Item, as_received};
pub use identifier::Identifier;

#[cfg(test)]
mod tests;

use std::fmt;

use crate::Version;
use crate::spec::{Enumeration, ItemType, Tag};
use crate::ttlv::TagId;

/// A tree that is not a valid KMIP message for its version, or a value that
/// cannot be written in the requested version.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An item has a different tag from the one expected at that place.
    WrongTag {
        /// The tag that was expected.
        expected: Tag,
        /// The tag that was found.
        found: TagId,
    },
    /// An item has a different type from the one the specification gives it.
    WrongType {
        /// The item.
        tag: TagId,
        /// The type the specification defines.
        expected: ItemType,
        /// The type that was found.
        found: ItemType,
    },
    /// A required field is absent.
    Missing {
        /// The structure that should contain it.
        parent: TagId,
        /// The absent field.
        tag: Tag,
    },
    /// A structure contains a field that does not belong in it, or more
    /// copies of a field than allowed.
    Unexpected {
        /// The structure.
        parent: TagId,
        /// The field.
        tag: TagId,
    },
    /// A field or value does not exist in this KMIP version.
    NotInVersion {
        /// The specification name of the field or value.
        what: String,
        /// The version of the message.
        version: Version,
    },
    /// The message is for a KMIP version this library does not support.
    UnsupportedVersion {
        /// *Protocol Version Major*.
        major: i32,
        /// *Protocol Version Minor*.
        minor: i32,
    },
    /// A field has the right type but a value that breaks a rule of the
    /// specification.
    Invalid {
        /// The field.
        tag: TagId,
        /// The rule.
        reason: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::WrongTag { expected, found } => {
                write!(f, "expected {}, found {found}", expected.name())
            }
            Error::WrongType {
                tag,
                expected,
                found,
            } => write!(
                f,
                "{tag} must be a {}, found a {}",
                expected.name(),
                found.name()
            ),
            Error::Missing { parent, tag } => write!(f, "{parent} has no {}", tag.name()),
            Error::Unexpected { parent, tag } => write!(f, "unexpected {tag} in {parent}"),
            Error::NotInVersion { what, version } => {
                write!(f, "{what} does not exist in KMIP {version}")
            }
            Error::UnsupportedVersion { major, minor } => {
                write!(f, "KMIP {major}.{minor} is not supported")
            }
            Error::Invalid { tag, reason } => write!(f, "invalid {tag}: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// A value of the enumeration `T` as it travels in a message: either one this
/// library knows, or the raw number of one it does not (a vendor extension, or
/// a value from a newer KMIP version).
///
/// ```
/// use kmipkit::protocol::Enumerated;
/// use kmipkit::spec::ResultStatus;
///
/// let status: Enumerated<ResultStatus> = ResultStatus::Success.into();
/// assert_eq!(status, ResultStatus::Success);
/// assert_eq!(Enumerated::<ResultStatus>::from_value(0), status);
/// assert_eq!(Enumerated::<ResultStatus>::from_value(0x8000_0001).known(), None);
/// ```
///
/// `Debug` shows a known value as the value itself, without `Known(...)`,
/// and an unknown one with its number in hexadecimal; `Display` gives the
/// name of the specification:
///
/// ```
/// use kmipkit::protocol::Enumerated;
/// use kmipkit::spec::State;
///
/// let state: Enumerated<State> = State::PreActive.into();
/// assert_eq!(format!("{state:?}"), "PreActive");
/// assert_eq!(state.to_string(), "Pre-Active");
/// let other = Enumerated::<State>::from_value(0x8000_0001);
/// assert_eq!(format!("{other:?}"), "Unknown(0x80000001)");
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enumerated<T> {
    /// A value the specification defines.
    Known(T),
    /// Any other value.
    Unknown(u32),
}

impl<T: Enumeration> Enumerated<T> {
    /// The value with this number.
    pub fn from_value(value: u32) -> Enumerated<T> {
        T::from_value(value).map_or(Enumerated::Unknown(value), Enumerated::Known)
    }

    /// The number written on the wire.
    pub fn value(self) -> u32 {
        match self {
            Enumerated::Known(known) => known.value(),
            Enumerated::Unknown(value) => value,
        }
    }

    /// The value, if this library knows it.
    pub fn known(self) -> Option<T> {
        match self {
            Enumerated::Known(known) => Some(known),
            Enumerated::Unknown(_) => None,
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Enumerated<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Enumerated::Known(known) => known.fmt(f),
            Enumerated::Unknown(value) => write!(f, "Unknown({value:#010x})"),
        }
    }
}

impl<T> From<T> for Enumerated<T> {
    fn from(known: T) -> Enumerated<T> {
        Enumerated::Known(known)
    }
}

impl<T: PartialEq> PartialEq<T> for Enumerated<T> {
    fn eq(&self, other: &T) -> bool {
        matches!(self, Enumerated::Known(known) if known == other)
    }
}

impl<T: Enumeration> fmt::Display for Enumerated<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Enumerated::Known(known) => f.write_str(known.name()),
            Enumerated::Unknown(value) => write!(f, "{value:#010X}"),
        }
    }
}
