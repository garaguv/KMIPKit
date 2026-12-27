//! Batches: several requests in one message.
//!
//! A KMIP message carries one or more requests (*batch items*), which the
//! server performs in order. Besides saving round trips, a request of a batch
//! can act on the object of the request before it without naming it (the *ID
//! Placeholder*, [`Identifier::placeholder`]), so a key can be created and
//! activated without the client handling its identifier in between.
//!
//! ```no_run
//! # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
//! use kmipkit::protocol::Identifier;
//!
//! // The fluent calls build the requests: `into_request` instead of `send`.
//! let create = client.create_aes_key(256).name("backups").into_request();
//! let activate = client.activate(Identifier::placeholder()).into_request();
//!
//! let mut batch = client.batch();
//! let created = batch.add(&create)?;
//! let activated = batch.add(&activate)?;
//! let results = batch.send()?;      // one message
//!
//! let key = results.get(&created)?.unique_identifier;
//! results.get(&activated)?;
//! # let _ = key;
//! # Ok(())
//! # }
//! ```
//!
//! [`Batch::add`] gives a [`Receipt`] that remembers the operation of the
//! request, so [`BatchResults::get`] returns that operation's response type,
//! or the error of that request alone: one request failing does not make
//! `send` fail.

use std::fmt;
use std::marker::PhantomData;
use std::time::{Duration, Instant};

use super::core::{as_structure, operation_numbered, written};
use super::header::HeaderFields;
use super::identifiers::{self, Named};
use super::{Client, Error, IdentifierCheck, Sent, Settings, UnreadableAttributes, result};
use crate::Version;
use crate::logging;
use crate::protocol::Enumerated;
#[cfg(doc)]
use crate::protocol::Identifier;
use crate::protocol::message::{
    EphemeralSetting, RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseMessage,
};
use crate::protocol::operations::{Operation, Raw, RawMessages};
use crate::spec::{
    self, AsynchronousIndicator, BatchErrorContinuationOption, Enumeration, ResultStatus, Tag,
};
use crate::ttlv::Ttlv;

/// Requests that will travel in one message: [`add`](Batch::add) them, then
/// [`send`](Batch::send). Made by [`Client::batch`].
#[must_use = "a batch does nothing until it is sent"]
pub struct Batch<'c, C = Client> {
    pub(crate) client: &'c mut C,
    /// What its receipts and results carry, to tell them from those of
    /// another batch.
    id: u64,
    /// The KMIP version of the client.
    version: Version,
    items: Vec<RequestBatchItem>,
    on_error: Option<BatchErrorContinuationOption>,
    asynchronous: Option<AsynchronousIndicator>,
    /// How the message is written and read, before the connection's.
    settings: Settings,
    /// [`Batch::timeout`].
    timeout: Option<Option<Duration>>,
    /// [`Batch::client_correlation_value`].
    client_correlation_value: Option<String>,
    /// [`Batch::header_fields`].
    header_fields: HeaderFields,
    /// [`Batch::any_order`].
    any_order: bool,
    /// [`Batch::values_as_given`].
    values_as_given: bool,
}

// How the message of the batch is written and read where servers differ,
// before what the connection says (`Settings`).
super::settings::setting_methods!([C] Batch<'_, C>, settings);

/// What [`Batch::add`] returns: the place of a request in its batch and the
/// operation it asks for, to read its response from [`BatchResults`].
#[derive(Debug)]
pub struct Receipt<O> {
    /// The batch it is of.
    batch: u64,
    index: usize,
    operation: PhantomData<fn() -> O>,
}

/// The server's answers to the requests of a [`Batch`].
pub struct BatchResults {
    /// The batch they are of.
    batch: u64,
    /// The version the response message is written in.
    version: Version,
    /// The answer to each request, in the order they were added; `None` for
    /// a request the server did not answer.
    items: Vec<Option<ResponseBatchItem>>,
    /// The response message, which every response of the batch shares.
    raw: RawMessages,
    /// What the client does with the attributes it cannot read.
    unreadable_attributes: UnreadableAttributes,
    /// The operation of each request, in order.
    operations: Vec<Enumerated<spec::Operation>>,
    /// How the requests were written, for the hint of a refusal.
    sent: Option<Sent>,
    /// What each request named, in order, if its response's identifier is
    /// to be compared with it ([`IdentifierCheck`]); empty if not.
    named: Vec<Named>,
}

/// Without the requests, whose payloads may hold secrets.
impl<C: fmt::Debug> fmt::Debug for Batch<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let operations: Vec<_> = self.items.iter().map(|item| item.operation).collect();
        f.debug_struct("Batch")
            .field("client", &self.client)
            .field("version", &self.version)
            .field("operations", &operations)
            .finish_non_exhaustive()
    }
}

/// What each request was answered, without the payloads: they may hold a
/// key.
impl fmt::Debug for BatchResults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let answers: Vec<_> = self
            .items
            .iter()
            .map(|item| {
                let item = item.as_ref()?;
                Some((item.operation, item.result_status, item.result_reason))
            })
            .collect();
        f.debug_struct("BatchResults")
            .field("version", &self.version)
            .field("answers", &answers)
            .finish_non_exhaustive()
    }
}

/// What a batch is read with, besides the server's message: the settings
/// of the batch, then the connection's.
pub(crate) struct Reading {
    pub(crate) unreadable_attributes: UnreadableAttributes,
    pub(crate) identifier_check: IdentifierCheck,
    pub(crate) sent: Option<Sent>,
}

impl Client {
    /// Starts a batch: several requests sent in one message and performed
    /// in order. See [`Batch`].
    pub fn batch(&mut self) -> Batch<'_> {
        let version = self.core.version;
        Batch::new(self, version)
    }
}

/// A batch as a message, and what is needed to read the answer to it.
pub(crate) struct Sealed {
    batch: u64,
    pub(crate) message: RequestMessage,
    /// The settings of the batch.
    pub(crate) settings: Settings,
    /// [`Batch::header_fields`].
    pub(crate) header_fields: HeaderFields,
    /// [`Batch::timeout`].
    pub(crate) timeout: Option<Option<Duration>>,
    requests: usize,
    /// Whether each request carries an identifier the answer returns.
    identified: bool,
}

impl<'c, C> Batch<'c, C> {
    /// An empty batch of `client`, which speaks KMIP `version`.
    pub(crate) fn new(client: &'c mut C, version: Version) -> Batch<'c, C> {
        Batch {
            client,
            id: logging::next_id(),
            version,
            items: Vec::new(),
            on_error: None,
            asynchronous: None,
            settings: Settings::new(),
            timeout: None,
            client_correlation_value: None,
            header_fields: HeaderFields::new(),
            any_order: false,
            values_as_given: false,
        }
    }

    /// Adds a request, to be performed after those already added. Fails if
    /// the request cannot be written for the connection's KMIP version.
    ///
    /// The fluent calls build requests too: finish them with
    /// [`Call::into_request`](super::Call::into_request) instead of `send`.
    pub fn add<O: Operation>(&mut self, request: &O) -> Result<Receipt<O>, Error> {
        let payload = written(request, self.version, self.values_as_given)?;
        Ok(self.push(O::OPERATION.into(), payload))
    }

    /// Adds a request of an operation by its number, with the fields of its
    /// payload as the program writes them: what [`Client::send_operation`] is
    /// for one request. Its answer is read with [`BatchResults::payload`].
    /// The number is one of a vendor, 0x80000000 to 0x8FFFFFFF, or, from
    /// 1.5.0 on, of KMIP: fails if it is of neither. One the KMIP version of
    /// the connection does not have fails when the batch is sent, before
    /// anything is.
    pub fn add_operation(
        &mut self,
        number: u32,
        payload: Vec<Ttlv>,
    ) -> Result<Receipt<Ttlv>, Error> {
        Ok(self.push(operation_numbered(number)?, payload))
    }

    fn push<O>(
        &mut self,
        operation: Enumerated<spec::Operation>,
        payload: Vec<Ttlv>,
    ) -> Receipt<O> {
        self.items.push(RequestBatchItem::new(operation, payload));
        Receipt {
            batch: self.id,
            index: self.items.len() - 1,
            operation: PhantomData,
        }
    }

    /// Asks the server not to return the *Data* output of the request
    /// `receipt` was given for (*Ephemeral*): what it makes stays on the
    /// server, for a later request of the batch to name
    /// ([`Data::OutputOf`]). So a key can be changed under encrypted data
    /// without the plaintext ever reaching the client: *Decrypt* with the
    /// old key, ephemeral, then *Encrypt* with the new one of the output of
    /// that *Decrypt*.
    ///
    /// The response of that request comes without its *Data*
    /// (`data: None`). KMIP 2.0 and 2.1 write it as the Boolean true; KMIP
    /// 3.0 as the *Ephemeral* enumeration *Data*: "only the Data tag is
    /// omitted from the Response Payload". Fails if `receipt` is of another
    /// batch.
    ///
    /// [`Data::OutputOf`]: crate::protocol::operations::Data::OutputOf
    pub fn ephemeral<O>(&mut self, receipt: &Receipt<O>) -> Result<(), Error> {
        let setting = if self.version == Version::V3_0 {
            EphemeralSetting::Mode(spec::Ephemeral::Data.into())
        } else {
            EphemeralSetting::Flag(true)
        };
        self.item_of(receipt, Tag::Ephemeral)?.ephemeral = Some(setting);
        Ok(())
    }

    /// Adds fields of a vendor to the payload of the request `receipt` was
    /// given for, after the fields it has: what
    /// [`Call::extension_field`](super::Call::extension_field) is for a
    /// request sent alone. No other request of the batch has them. Called
    /// again for the same request, it adds after those of before. Fails if
    /// `receipt` is of another batch.
    pub fn extensions<O>(&mut self, receipt: &Receipt<O>, fields: Vec<Ttlv>) -> Result<(), Error> {
        let item = self.item_of(receipt, Tag::RequestPayload)?;
        item.payload.extend(fields);
        Ok(())
    }

    /// The request `receipt` was given for; `tag` is what its error names.
    fn item_of<O>(
        &mut self,
        receipt: &Receipt<O>,
        tag: Tag,
    ) -> Result<&mut RequestBatchItem, Error> {
        if receipt.batch != self.id {
            return Err(Error::InvalidRequest(crate::protocol::Error::Invalid {
                tag: tag.into(),
                reason: "the receipt is not of a request of this batch".into(),
            }));
        }
        Ok(&mut self.items[receipt.index])
    }

    /// Says what the server does with the rest of the batch when a request
    /// fails (the *Batch Error Continuation Option*): `Stop` there, which is
    /// what happens when nothing is said; `Continue` with the next request;
    /// or `Undo` the ones already performed.
    pub fn on_error(mut self, option: BatchErrorContinuationOption) -> Self {
        self.on_error = Some(option);
        self
    }

    /// Says whether the server may perform the requests asynchronously; see
    /// [`Call::asynchronous`](super::Call::asynchronous). Each request the
    /// server defers answers [`Error::Pending`] in the results.
    pub fn asynchronous(mut self, indicator: AsynchronousIndicator) -> Self {
        self.asynchronous = Some(indicator);
        self
    }

    /// How long the exchange of the batch may take, instead of the
    /// connection's: what [`Call::timeout`](super::Call::timeout) is for one
    /// request. `None` is no limit; zero is refused when it is sent.
    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// The *Client Correlation Value* of the message's header, one for the
    /// whole batch: what
    /// [`Call::client_correlation_value`](super::Call::client_correlation_value)
    /// is for one request.
    pub fn client_correlation_value(mut self, value: impl Into<String>) -> Self {
        self.client_correlation_value = Some(value.into());
        self
    }

    /// Fields of the message's header, one for the whole batch: what
    /// [`Call::header_fields`](super::Call::header_fields) is for one
    /// request.
    pub fn header_fields(mut self, fields: HeaderFields) -> Self {
        self.header_fields = fields;
        self
    }

    /// Lets the server perform the requests in any order, and not in the
    /// one they were added in (the *Batch Order Option*, false): for
    /// requests that do not depend on one another. None of them may name
    /// the object of another by the *ID Placeholder*. KMIP 2.0 and 2.1
    /// only: in 3.0, where the field does not exist, sending the batch
    /// fails before anything is sent. The server has to say which request
    /// each of several answers is of (the *Unique Batch Item ID*), with
    /// [`IdentifierCheck::Off`] too.
    pub fn any_order(mut self) -> Self {
        self.any_order = true;
        self
    }

    /// Sends the values of enumerations as the numbers given, without
    /// checking that the version of KMIP in use defines them: a value of KMIP
    /// 3.0 in a message of 2.1, wherever it is in a request. Everything else
    /// is checked as always. For what a server accepts and KMIP does not say,
    /// and for testing servers; never needed for a value of a vendor, which is
    /// always sent as given. Said before the
    /// requests are added: [`add`](Batch::add) is what checks them. From 1.5.0
    /// on.
    pub fn values_as_given(mut self) -> Self {
        self.values_as_given = true;
        self
    }

    /// The message of the batch, to which the client adds its credentials,
    /// and the client that sends it.
    pub(crate) fn seal(self) -> (&'c mut C, Sealed) {
        // Where a message has them (KMIP 2.0 and 2.1), the server returns
        // the identifier of each request with its answer.
        let identified = Tag::UniqueBatchItemId.is_defined_in(self.version);
        let mut items = self.items;
        if identified {
            for (index, item) in items.iter_mut().enumerate() {
                item.unique_batch_item_id = Some(identifier(index));
            }
        }
        let requests = items.len();
        let mut message = RequestMessage::new(self.version, items);
        message.header.batch_error_continuation_option = self.on_error.map(Into::into);
        message.header.asynchronous_indicator = self.asynchronous.map(Into::into);
        message.header.client_correlation_value = self.client_correlation_value;
        message.header.batch_order_option = self.any_order.then_some(false);
        let sealed = Sealed {
            batch: self.id,
            message,
            settings: self.settings,
            header_fields: self.header_fields,
            timeout: self.timeout,
            requests,
            identified,
        };
        (self.client, sealed)
    }
}

impl Batch<'_> {
    /// Sends the batch, with the client's credentials, and returns the
    /// answer to each request.
    ///
    /// Fails if the batch is empty, cannot be sent, or the answer is not
    /// valid KMIP. A request the server refuses is not a failure here: its
    /// error is what [`BatchResults::get`] returns for it.
    pub fn send(self) -> Result<BatchResults, Error> {
        let started = Instant::now();
        let (client, mut sealed) = self.seal();
        let answer = client
            .core
            .write_header(&mut sealed.message, &sealed.header_fields)
            .and_then(|()| {
                client.round_trip(&mut sealed.message, &sealed.settings, sealed.timeout)
            });
        let reading = client.core.reading(&sealed.settings);
        let results = answer.and_then(|(response, raw)| sealed.results(response, raw, reading));
        client
            .core
            .traced(results, &sealed.settings, &"Batch", started)
    }
}

impl Sealed {
    /// The answers of the server's message, each with its request.
    pub(crate) fn results(
        &self,
        response: ResponseMessage,
        raw: RawMessages,
        reading: Reading,
    ) -> Result<BatchResults, Error> {
        let (requests, identified) = (self.requests, self.identified);
        if response.batch_items.len() > requests {
            return Err(Error::UnexpectedResponse(format!(
                "{} batch items for {requests} requests",
                response.batch_items.len()
            )));
        }
        // An answer goes with the request whose identifier it carries. KMIP
        // 3.0 has none: answers come in the order of the requests. In 2.x
        // the server must return it, so the answer without one to several
        // requests is nobody's; unless it is a failure, often the one answer
        // to a message the server could not read, or nothing is compared.
        // Where the server chose the order, a position says nothing.
        let any_order = self.message.header.batch_order_option == Some(false);
        let by_position = !identified
            || requests == 1
            || (reading.identifier_check == IdentifierCheck::Off && !any_order);
        let only_answer = response.batch_items.len() == 1;
        let mut items: Vec<Option<ResponseBatchItem>> = vec![None; requests];
        for (position, item) in response.batch_items.into_iter().enumerate() {
            let index = match &item.unique_batch_item_id {
                Some(id) if identified => index_of(id)
                    .filter(|index| *index < requests)
                    .ok_or_else(|| {
                        Error::UnexpectedResponse("an answer to no request of the batch".into())
                    })?,
                None if !by_position
                    && (item.result_status != ResultStatus::OperationFailed
                        || (any_order && !only_answer)) =>
                {
                    return Err(Error::UnexpectedResponse(
                        "an answer to one of several requests without the Unique Batch Item ID \
                         of its request"
                            .into(),
                    ));
                }
                _ => position,
            };
            if items[index].replace(item).is_some() {
                return Err(Error::UnexpectedResponse(
                    "two answers to one request of the batch".into(),
                ));
            }
        }
        let named = match reading.identifier_check {
            IdentifierCheck::Off => Vec::new(),
            _ => self
                .message
                .batch_items
                .iter()
                .map(|item| identifiers::named(item.operation.known(), &item.payload))
                .collect(),
        };
        Ok(BatchResults {
            batch: self.batch,
            version: response.header.version,
            items,
            raw,
            unreadable_attributes: reading.unreadable_attributes,
            operations: self
                .message
                .batch_items
                .iter()
                .map(|item| item.operation)
                .collect(),
            sent: reading.sent,
            named,
        })
    }
}

/// The *Unique Batch Item ID* of the request at `index`.
fn identifier(index: usize) -> Vec<u8> {
    (index as u64).to_be_bytes().to_vec()
}

/// The index of the request whose *Unique Batch Item ID* is `id`, if it is
/// one of [`identifier`]'s.
fn index_of(id: &[u8]) -> Option<usize> {
    usize::try_from(u64::from_be_bytes(id.try_into().ok()?)).ok()
}

impl BatchResults {
    /// The response to the request `receipt` was given for, or why there is
    /// none: the server's refusal ([`Error::Server`]), that it will perform
    /// it later ([`Error::Pending`]), or that it never got to it because an
    /// earlier request failed ([`Error::NotPerformed`]).
    ///
    /// A response about another object than the one its request named
    /// fails with [`Error::IdentifierMismatch`], unless the batch or the
    /// connection was told otherwise ([`IdentifierCheck`]). A request that
    /// named its object by the *ID Placeholder* must be answered with an
    /// object an earlier request of the batch was answered with.
    pub fn get<O: Operation>(&self, receipt: &Receipt<O>) -> Result<O::Response, Error> {
        self.read(receipt, |item| {
            result::<O>(item, self.version, &self.raw, self.unreadable_attributes)
        })
    }

    /// The payload of the response to the request `receipt` was given for,
    /// as the server sent it, or why there is none, as
    /// [`get`](BatchResults::get) says it: a *Response Payload* structure
    /// with every field it has. It is how the answer to a request of
    /// [`Batch::add_operation`] is read; for any other request, it
    /// is what [`Client::send_raw`] is for one alone.
    pub fn payload<O>(&self, receipt: &Receipt<O>) -> Result<Ttlv, Error> {
        self.read(receipt, |item| {
            super::payload(item, self.operations[receipt.index]).map(as_structure)
        })
    }

    /// What `read` makes of the answer to the request `receipt` was given
    /// for.
    fn read<O, T>(
        &self,
        receipt: &Receipt<O>,
        read: impl FnOnce(&ResponseBatchItem) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if receipt.batch != self.batch {
            return Err(Error::UnexpectedResponse(
                "the receipt is of another batch".into(),
            ));
        }
        let Some(item) = &self.items[receipt.index] else {
            return Err(Error::NotPerformed);
        };
        self.about_its_object(receipt.index, item)?;
        let operation = item.operation.unwrap_or(self.operations[receipt.index]);
        read(item)
            .map_err(|error| error.sent_as(self.sent.map(|sent| sent.with_operation(operation))))
    }

    /// Checks that the successful answer `item` to the request at `index`
    /// is about the object that request named.
    fn about_its_object(&self, index: usize, item: &ResponseBatchItem) -> Result<(), Error> {
        let (Some(named), Ok(fields)) = (
            self.named.get(index),
            super::payload(item, self.operations[index]),
        ) else {
            return Ok(());
        };
        let earlier = || {
            self.items[..index]
                .iter()
                .flatten()
                .filter(|item| item.is_success())
                .filter_map(|item| item.payload.as_deref())
                .flat_map(identifiers::given)
                .collect()
        };
        identifiers::same_object(named, fields, earlier)
    }

    /// The response message, as it arrived, if it was TTLV: the `raw_ttlv`
    /// every response of the batch has. Here it can be read even when no
    /// request succeeded.
    pub fn raw_ttlv(&self) -> &Raw {
        &self.raw.ttlv
    }

    /// The response message, as it arrived, if it was JSON.
    pub fn raw_json(&self) -> &Raw {
        &self.raw.json
    }

    /// The response message, as it arrived, if it was XML.
    pub fn raw_xml(&self) -> &Raw {
        &self.raw.xml
    }

    /// How many requests the batch had.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the batch had no requests; never true for a batch that was
    /// sent.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}
