//! What the messages of KMIP are made of, for a program that runs.
//!
//! [`operation`] says, for an operation and a version, the fields of its
//! request and of its response, in their order: the tag of each, the forms
//! its value may have, whether it must be there and whether it repeats. A
//! program that shows messages, or that lets somebody write one, needs no
//! operation written by hand:
//!
//! ```
//! use kmipkit::Version;
//! use kmipkit::protocol::description::{self, MadeOf};
//! use kmipkit::spec::{ItemType, Operation, Tag};
//!
//! let create = description::operation(Operation::Create, Version::V3_0).expect("3.0 has it");
//! let [object_type, attributes, masks] = &create.request[..] else { panic!() };
//!
//! assert_eq!(object_type.tag, Some(Tag::ObjectType));
//! assert!(object_type.required && !object_type.repeated);
//! let MadeOf::Enumeration(values) = object_type.forms[0].made_of else { panic!() };
//! assert_eq!(values.entries(Version::V3_0)[1].wire_name, "SymmetricKey");
//!
//! // Any number of `description::attributes(Version::V3_0)`.
//! assert!(matches!(attributes.forms[0].made_of, MadeOf::Attributes));
//!
//! let MadeOf::Structure(masks) = masks.forms[0].made_of else { panic!() };
//! let mask = &masks.fields(Version::V3_0)[0];
//! assert_eq!((mask.forms[0].item_type, mask.repeated), (ItemType::Integer, true));
//! ```
//!
//! # What it is, and what it is not
//!
//! It is what this library writes and reads: the same tables that make the
//! types of [the operations](super::operations), [the objects](super::objects)
//! and [the attributes](super::attributes) give it. So it does not say:
//!
//! - a rule between two fields (the *Object Type* of a *Register* is that of
//!   its object, the layout of a key that of its *Key Format Type*), nor one
//!   about a value;
//! - what a server does with a field, which attributes may be repeated in an
//!   object, or who may set them: *Query* and the standard do;
//! - the fields with a vendor's tag, which a response keeps in its
//!   `extensions`, nor the structures around a payload (the message, its
//!   header, the batch item), which are types of [`message`](super::message).

use super::operations::{self, *};
use crate::spec::{Entry, Enumeration, ItemType, Mask, Operation as Name, Tag, operation_line};
use crate::version::{Version, VersionSet};

/// `$body`, with `$request` as the type of the request of an operation. The
/// compiler asks for the line of an operation that is added.
macro_rules! for_request {
    ($operation:expr, $request:ident => $body:expr) => {
        for_request! { @ $operation, $request, $body;
            Activate ActivateRequest,
            AddAttribute AddAttributeRequest,
            AdjustAttribute AdjustAttributeRequest,
            Archive ArchiveRequest,
            Cancel CancelRequest,
            Certify CertifyRequest,
            Check CheckRequest,
            Create CreateRequest,
            CreateCredential CreateCredentialRequest,
            CreateGroup CreateGroupRequest,
            CreateKeyPair CreateKeyPairRequest,
            CreateSplitKey CreateSplitKeyRequest,
            CreateUser CreateUserRequest,
            Deactivate DeactivateRequest,
            Decapsulate DecapsulateRequest,
            Decrypt DecryptRequest,
            DelegatedLogin DelegatedLoginRequest,
            DeleteAttribute DeleteAttributeRequest,
            DeriveKey DeriveKeyRequest,
            Destroy DestroyRequest,
            DiscoverVersions DiscoverVersionsRequest,
            Encapsulate EncapsulateRequest,
            Encrypt EncryptRequest,
            Export ExportRequest,
            Get GetRequest,
            GetAttributeList GetAttributeListRequest,
            GetAttributes GetAttributesRequest,
            GetConstraints GetConstraintsRequest,
            GetUsageAllocation GetUsageAllocationRequest,
            Hash HashRequest,
            Import ImportRequest,
            Interop InteropRequest,
            JoinSplitKey JoinSplitKeyRequest,
            Locate LocateRequest,
            Log LogRequest,
            Login LoginRequest,
            Logout LogoutRequest,
            Mac MacRequest,
            MacVerify MacVerifyRequest,
            ModifyAttribute ModifyAttributeRequest,
            Notify NotifyRequest,
            Obliterate ObliterateRequest,
            ObtainLease ObtainLeaseRequest,
            Ping PingRequest,
            Pkcs11 Pkcs11Request,
            Poll PollRequest,
            Process ProcessRequest,
            Put PutRequest,
            Query QueryRequest,
            QueryAsynchronousRequests QueryAsynchronousRequestsRequest,
            ReCertify ReCertifyRequest,
            ReKey ReKeyRequest,
            ReKeyKeyPair ReKeyKeyPairRequest,
            ReProvision ReProvisionRequest,
            Recover RecoverRequest,
            Register RegisterRequest,
            Revoke RevokeRequest,
            RngRetrieve RngRetrieveRequest,
            RngSeed RngSeedRequest,
            SetAttribute SetAttributeRequest,
            SetConstraints SetConstraintsRequest,
            SetDefaults SetDefaultsRequest,
            SetEndpointRole SetEndpointRoleRequest,
            Sign SignRequest,
            SignatureVerify SignatureVerifyRequest,
            Validate ValidateRequest,
        }
    };
    (@ $operation:expr, $request:ident, $body:expr; $( $name:ident $type:ident, )*) => {
        match $operation {
            $( Name::$name => {
                type $request = $type;
                $body
            } )*
        }
    };
}

/// An operation in one version of KMIP: what [`operation`] gives.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OperationDescription {
    /// The operation.
    pub operation: Name,
    /// What it is for, in a line, in Markdown.
    pub doc: &'static str,
    /// The fields of its *Request Payload*, in the order they are written.
    pub request: Vec<FieldDescription>,
    /// The fields of its *Response Payload*, in the order they are written.
    pub response: Vec<FieldDescription>,
}

/// A field of a payload or of a structure, or an attribute, in one version.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct FieldDescription {
    /// Its tag. `None` for what has not one tag alone:
    ///
    /// - a managed object: each of its [`forms`](Self::forms) is a structure
    ///   with the name of the tag it is written with
    ///   ([`ManagedObject::object_type_of`](super::objects::ManagedObject::object_type_of)
    ///   says its *Object Type*);
    /// - items the standard does not define (at the end of *Server
    ///   Information*) and the response of *Poll*, which is that of the
    ///   operation polled.
    pub tag: Option<Tag>,
    /// The forms its value may have, the usual one first. Never empty.
    pub forms: Vec<Form>,
    /// Whether it has to be there.
    pub required: bool,
    /// Whether there may be several, one after another.
    pub repeated: bool,
    /// What it is: its documentation in this library, in Markdown. Empty if
    /// it has none.
    pub doc: &'static str,
}

/// A form the value of a field may have.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Form {
    /// The type of the item.
    pub item_type: ItemType,
    /// What it is made of.
    pub made_of: MadeOf,
    /// Whether the library keeps it as a [`Secret`](crate::Secret). Of a
    /// structure, its fields say it.
    pub secret: bool,
    versions: VersionSet,
}

/// What a value is made of.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum MadeOf {
    /// Nothing else: a number, a text, bytes, a time... Also an Enumeration
    /// for which the standard defines no values (*Opaque Data Type*) and a
    /// Structure whose items it does not define.
    Plain,
    /// One value of an enumeration.
    Enumeration(Values),
    /// The bits of a mask, in an Integer.
    Mask(Values),
    /// The fields of a structure.
    Structure(Structure),
    /// A structure with any number of [`attributes`].
    Attributes,
    /// A structure with one of the [`attributes`] or, in an Enumeration, the
    /// tag of one.
    Attribute,
}

/// A structure: its name and its fields.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Structure {
    /// Its name, written as in the XML and JSON encodings (`KeyBlock`): the
    /// same name is always the same structure, whatever the tag of the field
    /// it is in. That of the numbers of a key is that of its *Key Format
    /// Type* (`TransparentRSAPublicKey`).
    pub name: &'static str,
    rows: &'static [Row],
}

impl Structure {
    /// Its fields in `version`, in the order they are written.
    pub fn fields(&self, version: Version) -> Vec<FieldDescription> {
        fields(self.rows, version)
    }
}

/// The values of an enumeration, or the bits of a mask.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Values {
    /// The name of the enumeration or mask in the specification (`"Object
    /// Type"`): its [`Enumeration::SPEC_NAME`] or [`Mask::SPEC_NAME`]. The
    /// same name is always the same values.
    pub name: &'static str,
    entries: fn() -> Vec<Entry<u32>>,
}

impl Values {
    /// Those of `version`, sorted by their number, which is the `item` of
    /// each too.
    pub fn entries(&self, version: Version) -> Vec<Entry<u32>> {
        let mut entries = (self.entries)();
        entries.retain(|entry| entry.versions.contains(version));
        entries
    }
}

/// The description of an operation in a version of KMIP, or `None` if the
/// version does not have it. See the [module documentation](self).
pub fn operation(operation: Name, version: Version) -> Option<OperationDescription> {
    operation.is_defined_in(version).then(|| {
        let (request, response) = for_request!(operation, Request => rows::<Request>());
        OperationDescription {
            operation,
            doc: operation_line(operation),
            request: fields(request, version),
            response: fields(response, version),
        }
    })
}

/// The description of every operation of a version of KMIP, those a server
/// sends to a client included.
///
/// ```
/// use kmipkit::Version;
/// use kmipkit::protocol::description;
///
/// assert_eq!(description::operations(Version::V3_0).len(), 66);
/// ```
pub fn operations(version: Version) -> Vec<OperationDescription> {
    let all = Name::ENTRIES.iter();
    all.filter_map(|entry| operation(entry.item, version))
        .collect()
}

/// Every attribute of a version of KMIP: what a [`MadeOf::Attributes`] has
/// any number of. None is `required` and all are `repeated`, because so may
/// they be in a message; how many of each an object has is a rule of the
/// standard that is not here.
///
/// ```
/// use kmipkit::Version;
/// use kmipkit::protocol::description;
/// use kmipkit::spec::{ItemType, Tag};
///
/// let attributes = description::attributes(Version::V2_1);
/// let of = |tag| attributes.iter().find(|attribute| attribute.tag == Some(tag));
/// let length = of(Tag::CryptographicLength).expect("2.1 has it");
/// assert_eq!(length.forms[0].item_type, ItemType::Integer);
/// assert_eq!(length.doc, "*Cryptographic Length*, in bits.");
/// assert!(of(Tag::PublicKeyLink).is_none(), "KMIP 3.0 has it");
/// ```
pub fn attributes(version: Version) -> Vec<FieldDescription> {
    fields(super::attributes::Attribute::ROWS, version)
}

// --- The tables -------------------------------------------------------------------

/// KMIP 2.0 and 2.1.
pub(crate) const V2: VersionSet = VersionSet::range(Version::V2_0, Version::V2_1);
/// KMIP 3.0.
pub(crate) const V3: VersionSet = VersionSet::only(Version::V3_0);

/// A type written from a table of fields: a payload or a structure.
pub(crate) trait Table {
    /// Its fields, in the order they are written.
    const ROWS: &'static [Row];
}

/// A type with its own way of being written as one item.
pub(crate) trait Described {
    /// The forms the item may have, the usual one first.
    const FORMS: &'static [Form];
}

/// A line of a table, for the three versions.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Row {
    /// `None` for what [`FieldDescription::tag`] says.
    pub(crate) tag: Option<Tag>,
    /// The tag it has in KMIP 3.0, if 3.0 gives it another.
    pub(crate) tag_in_3_0: Option<Tag>,
    pub(crate) forms: &'static [Form],
    /// The versions in which it must be there.
    pub(crate) required: VersionSet,
    pub(crate) repeated: bool,
    /// The lines of its documentation, joined.
    pub(crate) doc: &'static str,
}

impl Form {
    pub(crate) const fn new(item_type: ItemType, made_of: MadeOf) -> Form {
        Form {
            item_type,
            made_of,
            secret: false,
            versions: VersionSet::ALL,
        }
    }

    pub(crate) const fn plain(item_type: ItemType) -> Form {
        Form::new(item_type, MadeOf::Plain)
    }

    pub(crate) const fn enumeration<T: Enumeration>() -> Form {
        let values = Values {
            name: T::SPEC_NAME,
            entries: || T::ENTRIES.iter().map(numbered).collect(),
        };
        Form::new(ItemType::Enumeration, MadeOf::Enumeration(values))
    }

    pub(crate) const fn mask<T: Mask>() -> Form {
        let values = Values {
            name: T::SPEC_NAME,
            entries: || T::FLAGS.iter().map(numbered).collect(),
        };
        Form::new(ItemType::Integer, MadeOf::Mask(values))
    }

    pub(crate) const fn structure(name: &'static str, rows: &'static [Row]) -> Form {
        let structure = Structure { name, rows };
        Form::new(ItemType::Structure, MadeOf::Structure(structure))
    }

    pub(crate) const fn secret(self) -> Form {
        Form {
            secret: true,
            ..self
        }
    }

    /// The same form, that only these versions have.
    pub(crate) const fn only(self, versions: VersionSet) -> Form {
        Form { versions, ..self }
    }
}

/// The name the XML and JSON encodings give a tag or a value of an
/// enumeration, for a constant: `item as usize` is its line of the table.
pub(crate) const fn wire_name<T: Enumeration>(line: usize) -> &'static str {
    T::ENTRIES[line].wire_name
}

/// The versions of a tag or of a value of an enumeration, for a constant.
pub(crate) const fn versions<T: Enumeration>(line: usize) -> VersionSet {
    T::ENTRIES[line].versions
}

/// Every form there is, for a value of which the standard does not say more.
pub(crate) const ANY: &[Form] = &[
    Form::plain(ItemType::TextString),
    Form::plain(ItemType::Integer),
    Form::plain(ItemType::LongInteger),
    Form::plain(ItemType::BigInteger),
    Form::plain(ItemType::Enumeration),
    Form::plain(ItemType::Boolean),
    Form::plain(ItemType::ByteString),
    Form::plain(ItemType::DateTime),
    Form::plain(ItemType::Interval),
    Form::plain(ItemType::DateTimeExtended),
    Form::plain(ItemType::Structure),
    Form::plain(ItemType::Identifier).only(V3),
    Form::plain(ItemType::Reference).only(V3),
    Form::plain(ItemType::NameReference).only(V3),
];

fn numbered<T: 'static>(entry: &Entry<T>) -> Entry<u32> {
    Entry {
        item: entry.value,
        value: entry.value,
        name: entry.name,
        wire_name: entry.wire_name,
        versions: entry.versions,
    }
}

/// The rows of a request and of its response.
fn rows<Request>() -> (&'static [Row], &'static [Row])
where
    Request: operations::Operation<Response: Table> + Table,
{
    (Request::ROWS, Request::Response::ROWS)
}

/// The fields of a table in one version.
fn fields(rows: &'static [Row], version: Version) -> Vec<FieldDescription> {
    let of_version = |row: &Row| {
        let renamed = row.tag_in_3_0.filter(|_| version == Version::V3_0);
        let tag = renamed.or(row.tag);
        let forms = row.forms.iter().copied();
        let forms: Vec<Form> = forms
            .filter(|form| form.versions.contains(version))
            .collect();
        let defined = tag.is_none_or(|tag| tag.is_defined_in(version)) && !forms.is_empty();
        defined.then_some(FieldDescription {
            tag,
            forms,
            required: row.required.contains(version),
            repeated: row.repeated,
            doc: row.doc.trim_ascii(),
        })
    };
    rows.iter().filter_map(of_version).collect()
}

#[cfg(test)]
mod tests;
