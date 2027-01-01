//! The fluent calls: one method of [`Client`] per operation, and the methods
//! that refine each request.
//!
//! Nothing here encodes or sends: the methods fill the request types of
//! [`protocol::operations`](crate::protocol::operations), and [`Call::send`]
//! hands the request to [`Client::send`].
//!
//! The methods of [`Client`] take what an operation always needs; the methods
//! of [`Call`] add what is asked most often; [`Call::with`] reaches every
//! other field of the request.
//!
//! The calls that create or look for objects take attributes in two ways,
//! which can be mixed: `attribute(Attribute::Extractable(false))`, or the
//! method of [`WithAttributes`] with the attribute's name,
//! `extractable(false)`, which needs that trait in scope:
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::client::WithAttributes;
//! use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, ObjectType};
//!
//! client
//!     .create(ObjectType::SymmetricKey)
//!     .cryptographic_algorithm(CryptographicAlgorithm::Aes)
//!     .cryptographic_length(256)
//!     .cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT)
//!     .extractable(false)
//!     .name("backups")
//!     .send()?;
//! # Ok(())
//! # }
//! ```
//!
//! The calls are grouped like the operations in
//! the user's mind, one file each:
//!
//! - `objects`: creating, storing, fetching and retiring managed objects;
//! - `attributes`: reading and changing their attributes;
//! - `cryptography`: using keys on the server;
//! - `server`: what the server supports, sessions and asynchronous requests;
//! - `retire`: [`Client::retire`], a convenience over *Get Attributes*,
//!   *Revoke* and *Destroy* rather than one operation;
//! - `purge`: [`Client::plan_purge`] and [`Client::purge`], another, which
//!   destroys an object and all trace of it;
//! - `wait`: [`Client::wait_for`], another over *Poll*;
//! - `parts`: [`Call::in_parts`], data that goes in several requests;
//! - `daily`: what programs ask for most, with the answer read for them;
//! - `post_quantum`: keys by their seed, and for how long one has to protect.

mod attributes;
mod cryptography;
mod daily;
mod kem;
mod objects;
mod parts;
mod post_quantum;
mod purge;
mod retire;
mod rotate;
mod server;
mod wait;

pub use daily::{CallFor, EncryptedData, Found, PostQuantumReadiness};
pub use kem::{AesKeyFromKem, SharedKey};
#[doc(hidden)]
pub use parts::Machine;
pub use parts::{InParts, Parts, Unverified};
pub use post_quantum::Protection;
#[doc(hidden)]
pub use purge::Purging;
pub use purge::{PurgePlan, Purged};
pub use retire::Retire;
#[doc(hidden)]
pub use rotate::Rotating;
pub use rotate::{RotateKey, RotatedKey};
pub use wait::{PoolWaitFor, WaitFor};

use std::time::Duration;

use super::{CallOptions, HeaderFields};
use super::{Client, Error, core};
use crate::protocol;
#[cfg(doc)]
use crate::protocol::attributes::WithAttributes;
use crate::protocol::message::MessageExtension;
use crate::protocol::operations::Operation;
use crate::spec::{AsynchronousIndicator, Tag};
use crate::ttlv::Ttlv;

/// Refuses, for a call of several requests, what is of one.
pub(crate) fn of_several(options: &CallOptions) -> Result<(), Error> {
    if options.asynchronous.is_none()
        && options.extensions.is_empty()
        && options.message_extensions.is_empty()
        && !options.values_as_given
    {
        return core::check_limit(options.timeout);
    }
    Err(Error::InvalidRequest(protocol::Error::Invalid {
        tag: Tag::RequestMessage.into(),
        reason: "a call of several requests takes settings, a time limit and fields of the \
                 header: an asynchronous indicator, extensions and values as given are of one \
                 request"
            .into(),
    }))
}

/// A request that is being prepared: refine it with the methods available
/// for its operation, then [`send`](Call::send) it.
///
/// A call is what the methods of [`Client`] return. It borrows the client
/// until it is sent or dropped, and does nothing by itself.
///
/// ```no_run
/// # use kmipkit::Client;
/// use kmipkit::protocol::operations::KeyPurpose;
/// use kmipkit::client::WithAttributes;
///
/// # fn example(client: &mut Client) -> Result<(), kmipkit::Error> {
/// let call = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups").extractable(false);
/// call.validate()?;                    // can it be sent on this connection?
/// println!("{}", call.preview()?);     // the message, without its secrets
/// let created = call.send()?;          // the exchange
/// println!("{}", created.unique_identifier);
/// # Ok(())
/// # }
/// ```
///
/// Besides `send`, a call can be turned into its request with
/// [`into_request`](Call::into_request), to put it in a
/// [`Batch`](crate::client::Batch) or send it later with [`Client::send`].
#[derive(Debug)]
#[must_use = "a call does nothing until it is sent"]
pub struct Call<'c, O: Operation, C = Client> {
    pub(crate) client: &'c mut C,
    pub(crate) request: O,
    /// What the call sends besides the request, and its settings.
    pub(crate) options: CallOptions,
}

impl<O: Operation, C> Call<'_, O, C> {
    /// It is never sent again once it may have reached the server
    /// ([`CallOptions::once`]).
    pub(crate) fn once(mut self) -> Self {
        self.options.once = true;
        self
    }
}

impl<O: Operation> Call<'_, O> {
    /// Sends the request and returns the server's response.
    pub fn send(self) -> Result<O::Response, Error> {
        self.client.send_one(&self.request, &self.options)
    }

    /// Checks, without sending anything, everything about the request that
    /// needs no server: that it can be written in the KMIP version of the
    /// connection (every field, attribute and enumeration value exists in
    /// it), that it uses nothing of a vendor that the declared product does
    /// not have, and that it fits in a message.
    ///
    /// [`send`](Call::send) makes the same checks, so calling this first is
    /// never necessary: it is for tests and for programs that want to know
    /// before they are connected to the server that matters. It does not
    /// know what a particular server supports or requires.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let call = client.create_aes_key(256, KeyPurpose::Encrypt)?.name("backups");
    /// call.validate()?;
    /// call.send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn validate(&self) -> Result<(), Error> {
        self.client
            .core
            .prepared(&self.request, &self.options)
            .map(drop)
    }

    /// The whole message [`send`](Call::send) would send, as readable text
    /// without the values that may be secret
    /// ([`codec::describe`](crate::codec::describe)), after the checks of
    /// [`validate`](Call::validate). Nothing is sent.
    pub fn preview(&self) -> Result<String, Error> {
        let tree = self.client.core.prepared(&self.request, &self.options)?;
        Ok(self.client.core.describe(&tree))
    }
}

impl<O: Operation, C> Call<'_, O, C> {
    /// The request as it would be sent.
    pub fn request(&self) -> &O {
        &self.request
    }

    /// The request, without sending it: to put it in a
    /// [`Batch`](crate::client::Batch).
    pub fn into_request(self) -> O {
        self.request
    }

    /// Says whether the server may perform the request asynchronously (the
    /// *Asynchronous Indicator* of the message): `Optional` lets it,
    /// `Mandatory` requires it, `Prohibited` forbids it, which is also what
    /// a server does when nothing is said.
    ///
    /// A server that takes the request without performing it yet answers
    /// *Operation Pending*: [`send`](Call::send) then returns
    /// [`Error::Pending`] with the value to give to [`Client::poll`] later,
    /// or to [`Client::cancel`].
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # use kmipkit::spec::AsynchronousIndicator;
    /// # use kmipkit::protocol::operations::CreateResponse;
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let asked = client
    ///     .create_aes_key(256, KeyPurpose::Encrypt)?
    ///     .asynchronous(AsynchronousIndicator::Optional)
    ///     .send();
    /// let created = match asked {
    ///     Err(kmipkit::Error::Pending(correlation_value)) => loop {
    ///         std::thread::sleep(Duration::from_secs(1));
    ///         match client.poll(correlation_value.clone()).send() {
    ///             Err(kmipkit::Error::Pending(_)) => continue,
    ///             polled => {
    ///                 break polled?
    ///                     .response::<CreateResponse>(client.version())
    ///                     .map_err(kmipkit::Error::InvalidResponse)?;
    ///             }
    ///         }
    ///     },
    ///     answered => answered?,
    /// };
    /// # let _ = created;
    /// # Ok(())
    /// # }
    /// ```
    pub fn asynchronous(mut self, indicator: AsynchronousIndicator) -> Self {
        self.options.asynchronous = Some(indicator);
        self
    }

    /// Adds a field of a vendor to the request payload, after the fields of
    /// KMIP: an item built from a tag of [`vendors`](crate::vendors), or by
    /// hand. A vendor's *attribute* goes with the attributes instead: the
    /// `attribute` method of the calls that take attributes takes the item
    /// too.
    ///
    /// The field belongs to this call: [`request`](Call::request) and
    /// [`into_request`](Call::into_request) do not have it. In a batch,
    /// [`Batch::extensions`](super::Batch::extensions) gives it to one
    /// request.
    pub fn extension_field(mut self, item: Ttlv) -> Self {
        self.options.extensions.push(item);
        self
    }

    /// Adds a *Message Extension*: what a vendor lets a client say beside
    /// the payload (KMIP 2.1 §9.13, KMIP 3.0 §9.11). A server that does not
    /// know one that is critical must refuse the request; one that is not
    /// critical it ignores. Those of the answer are in the
    /// `message_extensions` of the response.
    ///
    /// It belongs to this call, as
    /// [`extension_field`](Call::extension_field) says. In a batch,
    /// [`Batch::message_extensions`](super::Batch::message_extensions) gives
    /// it to one request.
    pub fn message_extension(mut self, extension: MessageExtension) -> Self {
        self.options.message_extensions.push(extension);
        self
    }

    /// How long the exchange of this call may take, sending the request
    /// and reading the whole response, instead of the time the connection
    /// was made with ([`ClientBuilder::exchange_timeout`](crate::client::ClientBuilder::exchange_timeout),
    /// 120 seconds by default); `None` is no limit. Opening the connection
    /// again, if it was lost, has its own limit, and each attempt
    /// ([`Retry`](crate::client::Retry)) has this one.
    ///
    /// When it runs out the call fails with [`ErrorKind::Timeout`](crate::ErrorKind::Timeout)
    /// and the connection is closed: the next call opens another. The
    /// server may still do what was asked. A transport of a program's own
    /// that cannot limit one exchange
    /// ([`Transport::limit_next_exchange`](crate::transport::Transport::limit_next_exchange))
    /// fails the call before anything is sent.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use std::time::Duration;
    ///
    /// // A health check: an answer in two seconds, or the server is not well.
    /// client.ping().timeout(Some(Duration::from_secs(2))).send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.options.timeout = Some(timeout);
        self
    }

    /// Sends `value` as the *Client Correlation Value* of the request's
    /// header: a text of the program's own, such as the number of the order
    /// or of the trace the request is made for, that a server may write in
    /// its logs and return, so that both sides find the same request. Not a
    /// place for a secret: it is meant for logs, and the trace shows it.
    /// Unless set, the header has none.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// client.get("key-1").client_correlation_value("order-1234").send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn client_correlation_value(mut self, value: impl Into<String>) -> Self {
        self.options.client_correlation_value = Some(value.into());
        self
    }

    /// Fields of the *Request Header* for this call, such as the *Maximum
    /// Response Size*: see [`HeaderFields`]. A field these do not say is the
    /// connection's ([`ClientBuilder::header_fields`](crate::client::ClientBuilder::header_fields)).
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::HeaderFields;
    ///
    /// let small = HeaderFields::new().maximum_response_size(4096);
    /// client.get_attributes("1").header_fields(small).send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn header_fields(mut self, fields: HeaderFields) -> Self {
        self.options.header_fields = fields;
        self
    }

    /// Sends the values of enumerations as the numbers given, without
    /// checking that the version of KMIP in use defines them: a value of KMIP
    /// 3.0 in a message of 2.1, wherever it is in the request. Everything else
    /// is checked as always. For what a server accepts and KMIP does not say,
    /// and for testing servers; never needed for a value of a vendor, which is
    /// always sent as given. From 1.5.0 on.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::operations::KeyPurpose;
    /// use kmipkit::spec::CryptographicAlgorithm;
    ///
    /// // ML-KEM is of KMIP 3.0, and some servers take it in 2.1.
    /// client
    ///     .create_key_pair(CryptographicAlgorithm::MlKem768, 0, KeyPurpose::KeyAgreement)?
    ///     .values_as_given()
    ///     .send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn values_as_given(mut self) -> Self {
        self.options.values_as_given = true;
        self
    }

    /// Changes any field of the request, for what no method of the call
    /// covers:
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// client
    ///     .locate()
    ///     .with(|request| request.offset_items = Some(20))
    ///     .send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with(mut self, change: impl FnOnce(&mut O)) -> Self {
        change(&mut self.request);
        self
    }
}

impl<'c, O: Operation, C> Call<'c, O, C> {
    /// A call of `client` that asks for `request` and nothing else.
    pub(crate) fn new(client: &'c mut C, request: O) -> Call<'c, O, C> {
        Call {
            client,
            request,
            options: CallOptions::new(),
        }
    }
}

// How this call is written and read where servers differ, before what the
// connection says: `.mask_names(MaskNames::Number)`... (`Settings`).
super::settings::setting_methods!([O: Operation, C] Call<'_, O, C>, options.settings);

/// Declares the methods that start a call once, for the synchronous client
/// and, with the feature `tokio`, for the asynchronous one
/// ([`aio::Client`](crate::aio::Client)): they only fill a request, so they
/// are the same.
macro_rules! for_both_clients {
    ($($methods:tt)*) => {
        impl Client {
            $($methods)*
        }

        #[cfg(feature = "tokio")]
        impl crate::aio::Client {
            $($methods)*
        }
    };
}

/// Declares, for each operation listed, the method of [`Client`] that names
/// the one object it acts on and nothing else.
macro_rules! calls_on_one_object {
    ($( $(#[$doc:meta])* $method:ident => $request:ident, )*) => {
        for_both_clients! {
            $(
                $(#[$doc])*
                pub fn $method(
                    &mut self,
                    unique_identifier: impl Into<Identifier>,
                ) -> Call<'_, $request, Self> {
                    Call::new(self, $request {
                        unique_identifier: Some(unique_identifier.into()),
                    })
                }
            )*
        }
    };
}

/// Declares `attribute`, `name` and the methods of [`WithAttributes`] (one
/// per attribute) for the calls whose request has a list of attributes for a
/// new object. `required` is for an `attributes` field that
/// is always sent, `optional` for one that is sent only if it has something.
macro_rules! calls_with_attributes {
    (required $add:ident: $($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Adds an attribute for the new object: one of KMIP
                /// ([`Attribute`]), or an item of a vendor, which is sent as
                /// it is ([`Attribute::Other`]).
                pub fn attribute(mut self, attribute: impl Into<Attribute>) -> Self {
                    $add(&mut self.request.attributes, attribute.into());
                    self
                }

                /// Gives the new object a name.
                pub fn name(self, name: impl Into<String>) -> Self {
                    self.attribute(Attribute::Name(Name::new(name)))
                }
            }

            // A method for each attribute (`.extractable(false)`...), on top
            // of the inherent `attribute`, which this calls.
            impl<C> WithAttributes for Call<'_, $request, C> {
                fn attribute(self, attribute: impl Into<Attribute>) -> Self {
                    Call::<'_, $request, C>::attribute(self, attribute)
                }
            }
        )*
    };
    (optional: $($request:ident),*) => {
        $(
            impl<C> Call<'_, $request, C> {
                /// Adds an attribute for the new object: one of KMIP
                /// ([`Attribute`]), or an item of a vendor, which is sent as
                /// it is ([`Attribute::Other`]).
                pub fn attribute(mut self, attribute: impl Into<Attribute>) -> Self {
                    say(self.request.attributes.get_or_insert_default(), attribute.into());
                    self
                }

                /// Gives the new object a name.
                pub fn name(self, name: impl Into<String>) -> Self {
                    self.attribute(Attribute::Name(Name::new(name)))
                }
            }

            // A method for each attribute (`.extractable(false)`...), on top
            // of the inherent `attribute`, which this calls.
            impl<C> WithAttributes for Call<'_, $request, C> {
                fn attribute(self, attribute: impl Into<Attribute>) -> Self {
                    Call::<'_, $request, C>::attribute(self, attribute)
                }
            }
        )*
    };
}

use {calls_on_one_object, calls_with_attributes, for_both_clients};
