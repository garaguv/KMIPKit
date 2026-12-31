//! The choices a client makes where KMIP servers differ: how a message is
//! written in JSON and XML, how strictly a response is read, and how the
//! KMIP version is agreed; and one that is for diagnosing a server, not
//! for talking to it: whether an answer that cannot be read is kept in the
//! error ([`Settings::keep_unread_answer`]).
//!
//! Each choice has a type that names both behaviours, and its default is
//! what KMIP says. Three levels say which one a message uses, the most
//! specific first:
//!
//! 1. the call: [`Call`](super::Call), [`Batch`](super::Batch),
//!    [`CallOptions`] for [`Client::send_with`](super::Client::send_with);
//! 2. the connection: the methods of [`ClientBuilder`](super::ClientBuilder)
//!    of the same names, or [`ClientBuilder::settings`](super::ClientBuilder::settings);
//! 3. the server's profile, if the connection has one
//!    ([`ClientBuilder::profile`](super::ClientBuilder::profile),
//!    [`profiles`](crate::profiles));
//!
//! and, when none of them says anything, the standard. The whole list, with
//! the server that needs each and why, is in `docs/profiles.md`.

use crate::client::HeaderFields;
use crate::codec::{Hidden, Naming};
use crate::protocol::message::MessageExtension;
use crate::spec::AsynchronousIndicator;
use crate::ttlv::Ttlv;
use crate::vendors::Product;
use std::fmt;
use std::time::{Duration, Instant};

#[cfg(doc)]
use super::Error;

/// How KMIP's tags are written in JSON and XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum TagNames {
    /// By name (`"ActivationDate"`), as the examples and test cases of KMIP
    /// do.
    #[default]
    ByName,
    /// As the number, in hexadecimal (`"0x420001"`; in XML,
    /// `<TTLV tag="0x420001" ...>`): the other form the KMIP Profiles
    /// define, for a server that does not know every name.
    Hexadecimal,
}

/// How the values of KMIP's enumerations are written in JSON and XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum EnumerationNames {
    /// By name (`"SymmetricKey"`, `"SHA_256"`), as the examples and test
    /// cases of KMIP do.
    #[default]
    ByName,
    /// As the number, in hexadecimal (`"0x00000002"`): the other form the
    /// KMIP Profiles define, for a server that does not read every name.
    Hexadecimal,
}

/// How a mask (*Cryptographic Usage Mask*, *Storage Status Mask*...) is
/// written in JSON and XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum MaskNames {
    /// By the names of its bits (`"Encrypt|Decrypt"` in JSON,
    /// `"Encrypt Decrypt"` in XML), as every mask of KMIP's test cases is.
    #[default]
    ByName,
    /// As the Integer it is (`12`): the other form the KMIP Profiles
    /// define, for a server that does not read the names.
    Number,
}

/// How the items of vendors are written in JSON and XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum ExtensionNames {
    /// In hexadecimal, as the KMIP Profiles say for what they give no name
    /// to. Every server must read it.
    #[default]
    Hexadecimal,
    /// By the name each product gives them, for a product that only reads
    /// its own items that way. Only the items of the vendors the client was
    /// told about ([`ClientBuilder::vendor`](super::ClientBuilder::vendor),
    /// or the server's profile) have a name.
    ByName,
}

/// How numbers are written in JSON: Integer, Long Integer, Interval,
/// Date-Time Extended and Boolean values. XML Schema gives each of those
/// one form, so XML does not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum JsonNumbers {
    /// As JSON numbers and booleans (`10`, `true`); a Long Integer beyond
    /// ±2^52, which a JSON number cannot hold exactly, is a hexadecimal
    /// string.
    #[default]
    Number,
    /// As hexadecimal strings (`"0x0000000A"`), the form of the JSON test
    /// case of the KMIP Profiles.
    Hexadecimal,
}

/// How Date-Time values are written in JSON. XML has one form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum JsonDateTimes {
    /// As ISO 8601 text in UTC (`"2001-01-01T10:00:00+00:00"`).
    #[default]
    Text,
    /// As the number of seconds, in hexadecimal (`"0x000000003A505520"`).
    Hexadecimal,
}

/// Whether a structure is written with its type in JSON and XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum StructureTypes {
    /// Without it: the KMIP Profiles make it optional, and the messages of
    /// their test cases leave it out.
    #[default]
    Omitted,
    /// With it (`"type":"Structure"`, `type="Structure"`), for a server
    /// that wants every item to say its type.
    Written,
}

/// Whether the root element of an XML message is in KMIP's namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum XmlNamespace {
    /// In no namespace, as the messages of KMIP's test cases are.
    #[default]
    Omitted,
    /// In `urn:oasis:tc:kmip:xmlns`
    /// ([`xml::NAMESPACE`](crate::codec::xml::NAMESPACE)), which the
    /// Profiles name "if namespaces are required".
    Written,
}

/// How strictly a response in JSON or XML is read. Whatever this says,
/// every form the KMIP Profiles define is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum TextReading {
    /// Two forms the Profiles do not define are read too: the name of a tag,
    /// an enumeration value or a mask bit that differs from KMIP's only in
    /// underscores or in upper and lower case (`SHA256` for `SHA_256`,
    /// `CertificateSubjectCn` for `CertificateSubjectCN`), and a hexadecimal
    /// number with fewer digits than its width (`0x0000008`, as in the
    /// Profiles' own example of a mask). Neither can be read as something
    /// else, so no server is harmed by it. Until 1.4.0, only the names of
    /// values, and only in underscores.
    #[default]
    Lenient,
    /// Only what the Profiles define: a response with those forms is an
    /// error.
    Strict,
}

/// What a client does with an attribute of a response that it cannot read:
/// one that does not exist in the KMIP version of the response, or is not
/// encoded as KMIP defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum UnreadableAttributes {
    /// The response fails ([`Error::InvalidResponse`], or
    /// [`Error::UnreadableAttributes`] when the rest could be read): it is
    /// not valid KMIP.
    #[default]
    Fail,
    /// The response is read without them, and they are kept as they
    /// arrived in its `unread_attributes` field, for a server whose
    /// attributes are not all as KMIP defines them.
    Keep,
}

/// Whether a response must be about the object its request named.
///
/// KMIP says that the response to a request that names an object by its
/// *Unique Identifier* (*Get*, *Get Attributes*, *Activate*, *Revoke*,
/// *Destroy*, *Encrypt*, *Decrypt*, *Sign* and the rest that act on one
/// object) carries that same identifier back. A message of one request has
/// nothing else that ties its response to it, so the client compares the
/// two: a response about another object is not the answer to this request
/// (a server that mixed up two requests, a late answer to another one).
///
/// Only those operations are compared; the ones whose response names a new
/// object (*Create*, *Register*, *Re-key*, *Certify*, *Derive Key*,
/// *Import*...) are not. In a [`Batch`](super::Batch), a request that names
/// its object by the *ID Placeholder* (no identifier, or a *Unique
/// Identifier* enumeration or index) must be answered with an identifier an
/// earlier request of the same batch was answered with. A request with no
/// identifier that goes on with a multi-part operation (it has a
/// *Correlation Value*) is not compared: its object is the one of the
/// operation it continues, maybe begun in another batch. Nothing changes on
/// the wire: the check only reads the response.
///
/// In KMIP 2.x it also covers the *Unique Batch Item ID* that tells which
/// of several requests of a message an answer is to: the server must return
/// it, and a batch with an answer without it, other than a failure, fails
/// with [`Error::UnexpectedResponse`].
///
/// Specification: the *Response Payload* of each operation, and the *ID
/// Placeholder* at the start of *Client-to-Server Operations* (KMIP 2.0,
/// 2.1 and 3.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum IdentifierCheck {
    /// A response that names another object fails with
    /// [`Error::IdentifierMismatch`], whose kind is
    /// [`ErrorKind::InvalidResponse`](super::ErrorKind::InvalidResponse):
    /// what KMIP says a response is.
    #[default]
    Match,
    /// The identifier of the response is not compared, for a server known
    /// to answer in a form of its own (another spelling of the same
    /// identifier, a name instead of it). Answers without a *Unique Batch
    /// Item ID* are taken in the order of the requests, except in a batch
    /// that let the server choose it ([`Batch::any_order`](super::Batch::any_order)).
    Off,
}

/// What the agreement on the KMIP version (*Discover Versions*, asked in
/// the newest version first) makes of an answer it cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum Negotiation {
    /// It counts as a refusal of the version the question was asked in,
    /// and the next version is tried. A server that speaks KMIP answers a
    /// version it does not have with a refusal, which is read the same; one
    /// that answers in a layout of its own is not stopped by it.
    #[default]
    UnreadableIsRefusal,
    /// Only a refusal does: an answer that cannot be read ends the agreement
    /// with its error.
    OnlyRefusals,
}

/// The choices a connection, a call or a profile makes, each `None` when it
/// says nothing about it: the next level decides
/// ([`profiles`](crate::profiles) says the order: a call, then the connection,
/// then the profile, then the standard).
///
/// ```
/// use kmipkit::client::{EnumerationNames, MaskNames, Settings};
///
/// let numbers = Settings::new()
///     .mask_names(MaskNames::Number)
///     .enumeration_names(EnumerationNames::Hexadecimal);
/// // What a call says comes first; what it does not say, the connection.
/// let connection = Settings::new().mask_names(MaskNames::ByName);
/// let used = numbers.or(connection);
/// assert_eq!(used.mask_names, Some(MaskNames::Number));
/// assert_eq!(used.tag_names, None); // nobody said: the standard
/// ```
///
/// It is `#[non_exhaustive]`: a field added later is not a breaking change.
/// Start from [`Settings::new`] and set what is wanted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Settings {
    /// How KMIP's tags are written in JSON and XML.
    pub tag_names: Option<TagNames>,
    /// How the values of KMIP's enumerations are written in JSON and XML.
    pub enumeration_names: Option<EnumerationNames>,
    /// How masks are written in JSON and XML.
    pub mask_names: Option<MaskNames>,
    /// How the items of vendors are written in JSON and XML.
    pub extension_names: Option<ExtensionNames>,
    /// How numbers are written in JSON.
    pub json_numbers: Option<JsonNumbers>,
    /// How Date-Time values are written in JSON.
    pub json_date_times: Option<JsonDateTimes>,
    /// Whether structures are written with their type in JSON and XML.
    pub structure_types: Option<StructureTypes>,
    /// Whether an XML message is in KMIP's namespace.
    pub xml_namespace: Option<XmlNamespace>,
    /// How strictly a response in JSON or XML is read.
    pub text_reading: Option<TextReading>,
    /// What to do with an attribute of a response that cannot be read.
    pub unreadable_attributes: Option<UnreadableAttributes>,
    /// How many bytes of an answer that cannot be read are kept in the
    /// error, for [`Error::unread_answer`]: `Some(0)` keeps nothing, as
    /// when no level says anything; a limit above
    /// [`UnreadAnswer::MAX`](super::UnreadAnswer::MAX) keeps that much.
    ///
    /// It is off unless a program turns it on, and no profile does: the
    /// answer can hold secrets (keys, passwords), so keeping it is a
    /// decision for whoever is diagnosing a server, never a property of
    /// the server.
    pub keep_unread_answer: Option<usize>,
    /// Whether a response must be about the object its request named.
    pub identifier_check: Option<IdentifierCheck>,
}

macro_rules! setters {
    ($($(#[$doc:meta])* $field:ident: $type:ty,)*) => {
        impl Settings {
            $(
                $(#[$doc])*
                pub fn $field(mut self, value: $type) -> Settings {
                    self.$field = Some(value);
                    self
                }
            )*

            /// What these settings say, for the logs: each one set, or
            /// that none is.
            pub(crate) fn described(&self) -> String {
                let mut set = Vec::new();
                $(
                    if let Some(value) = &self.$field {
                        set.push(format!(concat!(stringify!($field), " = {:?}"), value));
                    }
                )*
                if set.is_empty() {
                    "none: the standard".to_string()
                } else {
                    set.join(", ")
                }
            }

            /// These settings, and those of `fallback` for what these do
            /// not say.
            pub fn or(self, fallback: Settings) -> Settings {
                Settings {
                    $($field: self.$field.or(fallback.$field),)*
                }
            }
        }
    };
}

setters! {
    /// Sets [`tag_names`](Settings::tag_names).
    tag_names: TagNames,
    /// Sets [`enumeration_names`](Settings::enumeration_names).
    enumeration_names: EnumerationNames,
    /// Sets [`mask_names`](Settings::mask_names).
    mask_names: MaskNames,
    /// Sets [`extension_names`](Settings::extension_names).
    extension_names: ExtensionNames,
    /// Sets [`json_numbers`](Settings::json_numbers).
    json_numbers: JsonNumbers,
    /// Sets [`json_date_times`](Settings::json_date_times).
    json_date_times: JsonDateTimes,
    /// Sets [`structure_types`](Settings::structure_types).
    structure_types: StructureTypes,
    /// Sets [`xml_namespace`](Settings::xml_namespace).
    xml_namespace: XmlNamespace,
    /// Sets [`text_reading`](Settings::text_reading).
    text_reading: TextReading,
    /// Sets [`unreadable_attributes`](Settings::unreadable_attributes).
    unreadable_attributes: UnreadableAttributes,
    /// Sets [`keep_unread_answer`](Settings::keep_unread_answer): the most
    /// bytes kept, 0 for none.
    keep_unread_answer: usize,
    /// Sets [`identifier_check`](Settings::identifier_check).
    identifier_check: IdentifierCheck,
}

impl Settings {
    /// Settings that say nothing: every choice is left to the next level.
    pub fn new() -> Settings {
        Settings::default()
    }

    /// Whether anything that changes how a message is written or read in
    /// JSON and XML is said.
    pub(crate) fn changes_text(&self) -> bool {
        let text_only = Settings {
            unreadable_attributes: None,
            keep_unread_answer: None,
            identifier_check: None,
            ..*self
        };
        text_only != Settings::default()
    }

    /// What to do with the attributes of a response that cannot be read.
    pub(crate) fn unreadable(&self) -> UnreadableAttributes {
        self.unreadable_attributes.unwrap_or_default()
    }

    /// Whether a response must be about the object its request named: yes
    /// unless said otherwise.
    pub(crate) fn identifiers(&self) -> IdentifierCheck {
        self.identifier_check.unwrap_or_default()
    }

    /// How many bytes of an answer that cannot be read are kept: none
    /// unless said, never more than the maximum.
    pub(crate) fn unread_limit(&self) -> usize {
        self.keep_unread_answer
            .unwrap_or(0)
            .min(super::UnreadAnswer::MAX)
    }

    /// How JSON and XML are written and read with these settings, the
    /// standard for what they do not say, with the names of the vendors of
    /// `products`: for a codec ([`codec::json::encode_naming`](crate::codec::json::encode_naming)...)
    /// or a listener ([`ListenerConfig::naming`](crate::transport::listener::ListenerConfig::naming))
    /// that should do as a client does.
    ///
    /// ```
    /// use kmipkit::client::{MaskNames, Settings};
    ///
    /// let names = Settings::new().mask_names(MaskNames::Number).naming(&[]);
    /// assert!(names.mask_numbers);
    /// ```
    pub fn naming(&self, products: &[Product]) -> Naming {
        Naming {
            vendors: products.iter().map(|product| product.vendor).collect(),
            vendor_names: self.extension_names.unwrap_or_default() == ExtensionNames::ByName,
            hexadecimal_enumerations: self.enumeration_names.unwrap_or_default()
                == EnumerationNames::Hexadecimal,
            hexadecimal_tags: self.tag_names.unwrap_or_default() == TagNames::Hexadecimal,
            mask_numbers: self.mask_names.unwrap_or_default() == MaskNames::Number,
            hexadecimal_numbers: self.json_numbers.unwrap_or_default() == JsonNumbers::Hexadecimal,
            hexadecimal_date_times: self.json_date_times.unwrap_or_default()
                == JsonDateTimes::Hexadecimal,
            structure_types: self.structure_types.unwrap_or_default() == StructureTypes::Written,
            xml_namespace: self.xml_namespace.unwrap_or_default() == XmlNamespace::Written,
            strict_reading: self.text_reading.unwrap_or_default() == TextReading::Strict,
        }
    }
}

/// Declares, on a type with a `Settings` reachable as `$($path).+`, one
/// method per setting, for the builder, a call and a batch: they all say the
/// same in the same words.
macro_rules! setting_methods {
    ([$($generics:tt)*] $type:ty, $($path:ident).+) => {
        impl<$($generics)*> $type {
            /// How KMIP's tags are written in JSON and XML: by name unless
            /// told otherwise ([`TagNames`](crate::client::TagNames)).
            pub fn tag_names(mut self, names: $crate::client::TagNames) -> Self {
                self.$($path).+.tag_names = Some(names);
                self
            }

            /// How the values of KMIP's enumerations are written in JSON and
            /// XML: by name unless told otherwise
            /// ([`EnumerationNames`](crate::client::EnumerationNames)). Both
            /// forms are KMIP's; reading accepts both.
            pub fn enumeration_names(mut self, names: $crate::client::EnumerationNames) -> Self {
                self.$($path).+.enumeration_names = Some(names);
                self
            }

            /// How masks are written in JSON and XML: by the names of their
            /// bits unless told otherwise
            /// ([`MaskNames`](crate::client::MaskNames)). Both forms are
            /// KMIP's; reading accepts both.
            pub fn mask_names(mut self, names: $crate::client::MaskNames) -> Self {
                self.$($path).+.mask_names = Some(names);
                self
            }

            /// How the items of vendors are written in JSON and XML: in
            /// hexadecimal unless told otherwise
            /// ([`ExtensionNames`](crate::client::ExtensionNames)). Reading
            /// accepts both.
            pub fn extension_names(mut self, names: $crate::client::ExtensionNames) -> Self {
                self.$($path).+.extension_names = Some(names);
                self
            }

            /// How numbers are written in JSON: as JSON numbers unless told
            /// otherwise ([`JsonNumbers`](crate::client::JsonNumbers)).
            pub fn json_numbers(mut self, numbers: $crate::client::JsonNumbers) -> Self {
                self.$($path).+.json_numbers = Some(numbers);
                self
            }

            /// How Date-Time values are written in JSON: as text unless
            /// told otherwise ([`JsonDateTimes`](crate::client::JsonDateTimes)).
            pub fn json_date_times(mut self, date_times: $crate::client::JsonDateTimes) -> Self {
                self.$($path).+.json_date_times = Some(date_times);
                self
            }

            /// Whether structures are written with their type in JSON and
            /// XML: not unless told
            /// ([`StructureTypes`](crate::client::StructureTypes)).
            pub fn structure_types(mut self, types: $crate::client::StructureTypes) -> Self {
                self.$($path).+.structure_types = Some(types);
                self
            }

            /// Whether an XML message is in KMIP's namespace: not unless
            /// told ([`XmlNamespace`](crate::client::XmlNamespace)).
            pub fn xml_namespace(mut self, namespace: $crate::client::XmlNamespace) -> Self {
                self.$($path).+.xml_namespace = Some(namespace);
                self
            }

            /// How strictly a response in JSON or XML is read: leniently
            /// unless told otherwise ([`TextReading`](crate::client::TextReading)).
            pub fn text_reading(mut self, reading: $crate::client::TextReading) -> Self {
                self.$($path).+.text_reading = Some(reading);
                self
            }

            /// What to do with an attribute of a response that cannot be
            /// read: fail, unless told to keep it
            /// ([`UnreadableAttributes`](crate::client::UnreadableAttributes)).
            pub fn unreadable_attributes(
                mut self,
                unreadable: $crate::client::UnreadableAttributes,
            ) -> Self {
                self.$($path).+.unreadable_attributes = Some(unreadable);
                self
            }

            /// Keeps up to `bytes` bytes of an answer that arrived whole and
            /// cannot be read (TTLV that is not valid, JSON or XML that is
            /// not KMIP) in the error, where
            /// [`Error::unread_answer`](crate::Error::unread_answer) gives
            /// them; 0 keeps nothing. Off unless told, and capped at
            /// [`UnreadAnswer::MAX`](crate::client::UnreadAnswer::MAX)
            /// (1 MiB): an answer longer than the limit is kept truncated,
            /// and says so.
            ///
            /// **The answer can hold secrets** (keys, passwords,
            /// plaintext): turn this on only to diagnose a server whose
            /// answers are not read. Nothing else shows the answer: not
            /// the error's `Display` or `Debug`, its hint, or the trace.
            pub fn keep_unread_answer(mut self, bytes: usize) -> Self {
                self.$($path).+.keep_unread_answer = Some(bytes);
                self
            }

            /// Whether a response must be about the object its request
            /// named: it must, unless told otherwise
            /// ([`IdentifierCheck`](crate::client::IdentifierCheck)). A
            /// response to *Get*, *Activate*, *Encrypt*... that names
            /// another object fails with
            /// [`Error::IdentifierMismatch`](crate::Error::IdentifierMismatch).
            pub fn identifier_check(mut self, check: $crate::client::IdentifierCheck) -> Self {
                self.$($path).+.identifier_check = Some(check);
                self
            }

            /// Sets what `settings` says, over what was set before; what it
            /// does not say stays as it was.
            pub fn settings(mut self, settings: $crate::client::Settings) -> Self {
                self.$($path).+ = settings.or(self.$($path).+);
                self
            }
        }
    };
}

pub(crate) use setting_methods;

/// What a request built by hand is sent with besides its own fields, as a
/// [`Call`](super::Call) would send it: for
/// [`Client::send_with`](super::Client::send_with),
/// [`validate_request`](super::Client::validate_request) and
/// [`preview_request`](super::Client::preview_request).
///
/// ```
/// use kmipkit::client::{CallOptions, MaskNames};
/// use kmipkit::spec::AsynchronousIndicator;
///
/// let options = CallOptions::new()
///     .asynchronous(AsynchronousIndicator::Optional)
///     .mask_names(MaskNames::Number);
/// assert_eq!(options.settings.mask_names, Some(MaskNames::Number));
/// ```
///
/// It is `#[non_exhaustive]`: start from [`CallOptions::new`].
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallOptions {
    /// Whether the server may perform the request asynchronously
    /// ([`Call::asynchronous`](super::Call::asynchronous)).
    pub asynchronous: Option<AsynchronousIndicator>,
    /// Fields of a vendor sent after those of the request
    /// ([`Call::extension_field`](super::Call::extension_field)).
    pub extensions: Vec<Ttlv>,
    /// The *Message Extensions* of the request
    /// ([`Call::message_extension`](super::Call::message_extension)).
    pub message_extensions: Vec<MessageExtension>,
    /// The settings of this call, before those of the connection.
    pub settings: Settings,
    /// How long the exchange of this call may take, instead of the
    /// connection's ([`Call::timeout`](super::Call::timeout)). `None`: the
    /// connection's; `Some(None)`: no limit; `Some(Some(Duration::ZERO))` is
    /// refused.
    pub timeout: Option<Option<Duration>>,
    /// The *Client Correlation Value* of the request's header
    /// ([`Call::client_correlation_value`](super::Call::client_correlation_value)).
    pub client_correlation_value: Option<String>,
    /// Fields of the request's header, before those of the connection
    /// ([`Call::header_fields`](super::Call::header_fields)).
    pub header_fields: HeaderFields,
    /// Whether the values of enumerations are sent as the numbers given
    /// ([`Call::values_as_given`](super::Call::values_as_given)). From 1.5.0
    /// on.
    pub values_as_given: bool,
    /// Whether a text with a zero byte is sent, and not refused: for the C
    /// library, whose texts have none unless the program gave them as items.
    #[doc(hidden)]
    pub texts_as_given: bool,
    /// Whether the request is never sent again once it may have reached the
    /// server, whatever [`Retry`](super::Retry) says of its operation: for
    /// the requests of a call that sends several, whose first would be known to
    /// nobody.
    #[doc(hidden)]
    pub once: bool,
    /// When the call has to end, with the connection it opens and the pauses.
    #[doc(hidden)]
    pub until: Option<Instant>,
    /// Which connections the request may open.
    pub(crate) opens: Opens,
}

/// Which connections a request may open, if there is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Opens {
    /// As [`Retry`](super::Retry) says.
    #[default]
    Any,
    /// One, and it is not tried again.
    Once,
    /// None: it goes on the one there is, of which something was asked, or does not
    /// leave ([`core::is_connection_lost`](super::core::is_connection_lost)).
    Never,
}

// The vendor's fields are raw: of their bytes, only how many.
impl fmt::Debug for CallOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallOptions")
            .field("asynchronous", &self.asynchronous)
            .field("extensions", &Hidden(&self.extensions))
            .field("message_extensions", &self.message_extensions)
            .field("settings", &self.settings)
            .field("timeout", &self.timeout)
            .field("client_correlation_value", &self.client_correlation_value)
            .field("header_fields", &self.header_fields)
            .field("values_as_given", &self.values_as_given)
            .finish()
    }
}

impl CallOptions {
    /// Nothing besides the request: what [`Client::send`](super::Client::send) sends.
    pub fn new() -> CallOptions {
        CallOptions::default()
    }

    /// Sets [`asynchronous`](CallOptions::asynchronous).
    pub fn asynchronous(mut self, indicator: AsynchronousIndicator) -> CallOptions {
        self.asynchronous = Some(indicator);
        self
    }

    /// Adds a field to [`extensions`](CallOptions::extensions).
    pub fn extension_field(mut self, item: Ttlv) -> CallOptions {
        self.extensions.push(item);
        self
    }

    /// Adds one to [`message_extensions`](CallOptions::message_extensions).
    pub fn message_extension(mut self, extension: MessageExtension) -> CallOptions {
        self.message_extensions.push(extension);
        self
    }

    /// Sets [`timeout`](CallOptions::timeout): `None` is no limit.
    pub fn timeout(mut self, timeout: Option<Duration>) -> CallOptions {
        self.timeout = Some(timeout);
        self
    }

    /// Sets [`client_correlation_value`](CallOptions::client_correlation_value).
    pub fn client_correlation_value(mut self, value: impl Into<String>) -> CallOptions {
        self.client_correlation_value = Some(value.into());
        self
    }

    /// Sets [`header_fields`](CallOptions::header_fields).
    pub fn header_fields(mut self, fields: HeaderFields) -> CallOptions {
        self.header_fields = fields;
        self
    }

    /// Sets [`values_as_given`](CallOptions::values_as_given). From 1.5.0 on.
    pub fn values_as_given(mut self) -> CallOptions {
        self.values_as_given = true;
        self
    }
}

setting_methods!([] CallOptions, settings);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{self, Transport};
    use crate::{Client, Version};

    /// Nothing is sent through it.
    struct Nowhere;

    impl Transport for Nowhere {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, transport::Error> {
            unreachable!("nothing is sent")
        }
    }

    /// Every method, with a value that is not the default.
    macro_rules! each_set {
        ($on:expr) => {
            $on.tag_names(TagNames::Hexadecimal)
                .enumeration_names(EnumerationNames::Hexadecimal)
                .mask_names(MaskNames::Number)
                .extension_names(ExtensionNames::ByName)
                .json_numbers(JsonNumbers::Hexadecimal)
                .json_date_times(JsonDateTimes::Hexadecimal)
                .structure_types(StructureTypes::Written)
                .xml_namespace(XmlNamespace::Written)
                .text_reading(TextReading::Strict)
                .unreadable_attributes(UnreadableAttributes::Keep)
                .keep_unread_answer(7)
                .identifier_check(IdentifierCheck::Off)
        };
    }

    #[test]
    fn a_call_and_a_batch_have_every_setting() {
        // Every field by name: a setting that is new does not compile here.
        let all = Settings {
            tag_names: Some(TagNames::Hexadecimal),
            enumeration_names: Some(EnumerationNames::Hexadecimal),
            mask_names: Some(MaskNames::Number),
            extension_names: Some(ExtensionNames::ByName),
            json_numbers: Some(JsonNumbers::Hexadecimal),
            json_date_times: Some(JsonDateTimes::Hexadecimal),
            structure_types: Some(StructureTypes::Written),
            xml_namespace: Some(XmlNamespace::Written),
            text_reading: Some(TextReading::Strict),
            unreadable_attributes: Some(UnreadableAttributes::Keep),
            keep_unread_answer: Some(7),
            identifier_check: Some(IdentifierCheck::Off),
        };
        let mut client = Client::over(Nowhere, Version::V2_1);
        let names = Settings::new().tag_names(TagNames::ByName);
        assert_eq!(each_set!(client.batch()).requests.settings, all);
        let batch = each_set!(client.batch()).settings(names);
        assert_eq!(batch.requests.settings, names.or(all));
        assert_eq!(each_set!(client.destroy("1")).options.settings, all);
        let call = each_set!(client.destroy("1")).settings(names);
        assert_eq!(call.options.settings, names.or(all));
    }
}
