//! How one managed object refers to another.

use std::fmt;

use super::description::{Described, Form, V2, V3};
use super::fields::{self, Result};
use super::{Enumerated, Error};
use crate::Version;
use crate::spec::{self, ItemType, Tag};
use crate::ttlv::{Ttlv, Value};

/// A reference to a managed object: the value of a *Unique Identifier* field,
/// of the *Linked Object Identifier* of a KMIP 2.x link, and of the link
/// attributes of KMIP 3.0.
///
/// | Variant | 2.0, 2.1 | 3.0 |
/// |---|---|---|
/// | [`Id`](Identifier::Id) | Text String | Identifier |
/// | [`Reference`](Identifier::Reference) | not available | Reference |
/// | [`Name`](Identifier::Name) | not available | Name Reference |
/// | [`Placeholder`](Identifier::Placeholder) | Enumeration | Enumeration |
/// | [`Index`](Identifier::Index) | Integer | Integer |
///
/// Specification: *Unique Identifier* attribute in KMIP 2.0, 2.1 and 3.0;
/// *Link* (2.0, 2.1) and *Links* (3.0).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Identifier {
    /// The unique identifier the server gave the object.
    Id(String),
    /// The unique identifier of another object, as a reference to it.
    /// KMIP 3.0.
    Reference(String),
    /// The *Name* of another object. KMIP 3.0.
    Name(String),
    /// An object produced earlier in the same batch, such as "the object the
    /// last Create made" (the *Unique Identifier* enumeration).
    Placeholder(Enumerated<spec::UniqueIdentifier>),
    /// The nth unique identifier of the response, counting from zero; negative
    /// values count backwards from the current batch item.
    Index(i32),
}

impl Identifier {
    /// The object of the request before this one in the same batch: the *ID
    /// Placeholder*. See [`Batch`](crate::client::Batch).
    pub fn placeholder() -> Identifier {
        Identifier::Placeholder(spec::UniqueIdentifier::IdPlaceholder.into())
    }

    /// Whether it is the unique identifier `id`: a server of KMIP 3.0 may write
    /// it as a reference.
    pub(crate) fn is(&self, id: &str) -> bool {
        matches!(self, Identifier::Id(own) | Identifier::Reference(own) if own == id)
    }

    /// `id` as this one is: a server of KMIP 3.0 that names its objects by
    /// references may take nothing else back.
    pub(crate) fn alike(&self, id: String) -> Identifier {
        match self {
            Identifier::Reference(_) => Identifier::Reference(id),
            _ => Identifier::Id(id),
        }
    }

    /// Refuses what names an object only among the requests of its batch: what
    /// a call sends in messages of its own has no other request to name it.
    pub(crate) fn outside_a_batch(&self) -> Result<()> {
        match self {
            Identifier::Placeholder(_) | Identifier::Index(_) => Err(Error::Invalid {
                tag: Tag::UniqueIdentifier.into(),
                reason: format!(
                    "`{self}` names an object of the same batch, and each request of this call goes in a message of its own: give the identifier of the object"
                ),
            }),
            _ => Ok(()),
        }
    }

    /// Writes the identifier as an item with tag `tag`.
    pub fn encode(&self, tag: Tag, version: Version) -> Result<Ttlv> {
        let only_3_0 = |what: &str| Error::NotInVersion {
            what: what.into(),
            version,
        };
        let value = match (self, version) {
            (Identifier::Id(id), Version::V2_0 | Version::V2_1) => Value::TextString(id.clone()),
            (Identifier::Id(id), Version::V3_0) => Value::Identifier(id.clone()),
            (Identifier::Reference(id), Version::V3_0) => Value::Reference(id.clone()),
            (Identifier::Name(name), Version::V3_0) => Value::NameReference(name.clone()),
            (Identifier::Reference(_), Version::V2_0 | Version::V2_1) => {
                return Err(only_3_0("a Reference"));
            }
            (Identifier::Name(_), Version::V2_0 | Version::V2_1) => {
                return Err(only_3_0("a Name Reference"));
            }
            (Identifier::Placeholder(placeholder), _) => {
                return fields::enumeration_item(tag, *placeholder, version);
            }
            (Identifier::Index(index), _) => Value::Integer(*index),
        };
        fields::item(tag, value, version)
    }

    /// Reads an identifier from an item.
    pub fn decode(item: &Ttlv, version: Version) -> Result<Identifier> {
        let text_type = match version {
            Version::V2_0 | Version::V2_1 => ItemType::TextString,
            Version::V3_0 => ItemType::Identifier,
        };
        match (&item.value, version) {
            (Value::TextString(id), Version::V2_0 | Version::V2_1) => {
                Ok(Identifier::Id(id.clone()))
            }
            (Value::Identifier(id), Version::V3_0) => Ok(Identifier::Id(id.clone())),
            (Value::Reference(id), Version::V3_0) => Ok(Identifier::Reference(id.clone())),
            (Value::NameReference(name), Version::V3_0) => Ok(Identifier::Name(name.clone())),
            (Value::Enumeration(value), _) => {
                Ok(Identifier::Placeholder(Enumerated::from_value(*value)))
            }
            (Value::Integer(index), _) => Ok(Identifier::Index(*index)),
            _ => Err(fields::wrong_type(item, text_type)),
        }
    }
}

impl Described for Identifier {
    const FORMS: &'static [Form] = &[
        Form::plain(ItemType::TextString).only(V2),
        Form::plain(ItemType::Identifier).only(V3),
        Form::plain(ItemType::Reference).only(V3),
        Form::plain(ItemType::NameReference).only(V3),
        Form::enumeration::<spec::UniqueIdentifier>(),
        Form::plain(ItemType::Integer),
    ];
}

impl From<&str> for Identifier {
    fn from(id: &str) -> Identifier {
        Identifier::Id(id.to_string())
    }
}

impl From<&String> for Identifier {
    fn from(id: &String) -> Identifier {
        Identifier::Id(id.clone())
    }
}

impl From<String> for Identifier {
    fn from(id: String) -> Identifier {
        Identifier::Id(id)
    }
}

impl From<&Identifier> for Identifier {
    fn from(id: &Identifier) -> Identifier {
        id.clone()
    }
}

impl fmt::Display for Identifier {
    /// The identifier as text: the id or name itself, the specification name
    /// of a placeholder, or the index.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Identifier::Id(text) | Identifier::Reference(text) | Identifier::Name(text) => {
                f.write_str(text)
            }
            Identifier::Placeholder(placeholder) => placeholder.fmt(f),
            Identifier::Index(index) => index.fmt(f),
        }
    }
}
