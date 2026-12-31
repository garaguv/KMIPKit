//! A procedure of a [`Guard`] a request at a time, for a client that is not
//! this library's: that of C, and of the languages on top of it
//! (decision 0039). The procedure and its checks are those of
//! [`Guard::rotate`] and the others; only the sending is the caller's.

use std::fmt;
use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use kmipkit::client::Left;
use kmipkit::protocol::operations::{Operation, Payload, Response};
use kmipkit::protocol::{Enumerated, Identifier, attributes::Attribute};
use kmipkit::spec::{self, Enumeration, Mask, ResultReason, ResultStatus, State, Tag};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Error, Secret, Version};
use serde_json::{Value as Json, json};

use crate::certificates::{certificates_of, renewed};
use crate::inventory::keys_of;
use crate::rotation::{AnyClient, Failed, key};
use crate::{
    CertificateInventory, Created, Encrypted, Guard, Inventory, InventoryCertificate, InventoryKey,
    InventoryOptions, KeyError, KeySignature, MadeUnder, MigrateOptions, MigrationPlan, PlannedKey,
    ReencryptOptions, RenewOptions, Renewed, RotateOptions, Rotated, RotationProblem,
    RotationProblemKind, RulesToday, SignWith, SignatureCheck, VerifyOptions,
};

/// Which procedure [`Guard::steps`] runs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Asked {
    /// [`Guard::key`].
    Key {
        /// The name of the key.
        name: String,
    },
    /// [`Guard::rotate`], or [`Guard::rotate_if_due`].
    Rotate {
        /// The recipe of the key.
        recipe: String,
        /// The name of the key.
        name: String,
        /// How it is done.
        options: RotateOptions,
        /// Whether only a key that is due is rotated.
        if_due: bool,
    },
    /// [`Guard::key_or_create`]. From 2.0.0 on.
    KeyOrCreate {
        /// The recipe of the key.
        recipe: String,
        /// The name of the key.
        name: String,
    },
    /// [`Guard::inventory`].
    Inventory(InventoryOptions),
    /// [`Guard::migrate_with`].
    Migrate {
        /// The recipe of the key.
        recipe: String,
        /// The name of the key.
        name: String,
        /// How it is done (from 2.0.0 on).
        options: MigrateOptions,
    },
    /// [`Guard::plan_migration`]. From 2.0.0 on.
    PlanMigration {
        /// The recipe of the key.
        recipe: String,
        /// The name of the key.
        name: String,
    },
    /// [`Guard::reencrypt`].
    Reencrypt {
        /// The recipe of the key in use.
        recipe: String,
        /// Its name.
        name: String,
        /// The data.
        data: Encrypted,
        /// How it is done.
        options: ReencryptOptions,
    },
    /// [`Guard::sign_dual`].
    SignDual {
        /// The two keys.
        keys: [SignWith; 2],
        /// What is signed.
        data: Secret<Vec<u8>>,
    },
    /// [`Guard::verify_dual`].
    VerifyDual {
        /// What was signed.
        data: Secret<Vec<u8>>,
        /// The two signatures.
        signatures: [KeySignature; 2],
        /// What is asked for.
        options: VerifyOptions,
    },
}

/// A request to send, and all it has: the fields not named here are absent.
#[derive(Clone, PartialEq)]
#[non_exhaustive]
pub struct Step {
    /// The operation: *Locate*, *Get Attributes*, *Activate*, *Re-key*,
    /// *Re-key Key Pair*, *Add Attribute* or *Modify Attribute*; and, of the
    /// procedures of decision 0040, *Create*, *Create Key Pair*, *Delete
    /// Attribute*, *Encrypt*, *Decrypt*, *Sign* or *Signature Verify*; and,
    /// of those of certificates (decision 0059), *Get*, *Certify* or
    /// *Re-certify*.
    pub operation: spec::Operation,
    /// The object it is about (of a pair, the private key); `None` for a
    /// *Locate*, a *Create*, a *Create Key Pair* and a *Certify* of a
    /// certificate request.
    pub unique_identifier: Option<String>,
    /// Whether `unique_identifier` is a *Reference* of KMIP 3.0
    /// ([`Identifier::Reference`]), as the server wrote it, and not an
    /// *Identifier*.
    pub reference: bool,
    /// *Offset*, of a *Re-key* or a *Re-certify*.
    pub offset: Option<u32>,
    /// *Maximum Items*, of a *Locate*.
    pub maximum_items: Option<i32>,
    /// *Offset Items*, of a *Locate*.
    pub offset_items: Option<i32>,
    /// The attributes of a *Locate* or a *Create*; the *Attribute
    /// References* of a *Get Attributes*; the new attribute and, in a *Modify
    /// Attribute*, the current one after it; the current one of a *Delete
    /// Attribute*.
    pub items: Vec<Ttlv>,
    /// The other fields of the *Request Payload*, as KMIP writes them: the
    /// *Object Type* of a *Create*, the three lists of attributes of a
    /// *Create Key Pair*, the certificate request and the *Attributes* of a
    /// *Certify* and a *Re-certify*, the data, the parameters, the IV and the
    /// rest of the operations that encrypt or sign. **They may have a plaintext**:
    /// they are erased when dropped, and not to be logged.
    pub fields: Vec<Ttlv>,
    /// Whether the server is asked not to return the *Data* (*Ephemeral*, in
    /// its batch item).
    pub ephemeral: bool,
    /// Whether the request is not to be sent again once it may have reached the
    /// server, whatever the client says of its operation: every one that is not a
    /// read. The answer of the first could name an object that nobody else
    /// knows. From 2.0.0 on.
    pub send_once: bool,
}

/// Whether a request of a procedure goes only once: all but the reads.
pub(crate) fn only_once(operation: spec::Operation) -> bool {
    use spec::Operation as O;
    !matches!(operation, O::Locate | O::Get | O::GetAttributes | O::Query)
}

/// Without the values, which may be a plaintext.
impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields: Vec<_> = self.fields.iter().map(|field| field.tag).collect();
        f.debug_struct("Step")
            .field("operation", &self.operation)
            .field("unique_identifier", &self.unique_identifier)
            .field("reference", &self.reference)
            .field("items", &self.items)
            .field("fields", &fields)
            .field("ephemeral", &self.ephemeral)
            .field("send_once", &self.send_once)
            .finish_non_exhaustive()
    }
}

impl Step {
    /// The step of a request with the fields `payload`.
    fn of(operation: spec::Operation, payload: Vec<Ttlv>) -> Result<Step, Error> {
        let mut step = Step {
            operation,
            unique_identifier: None,
            reference: false,
            offset: None,
            maximum_items: None,
            offset_items: None,
            items: Vec::new(),
            fields: Vec::new(),
            ephemeral: false,
            send_once: only_once(operation),
        };
        // Of any other request, attributes go in `fields`: a program built
        // before the library sent them refuses what it finds there.
        let has_items = matches!(
            operation,
            spec::Operation::Locate
                | spec::Operation::Create
                | spec::Operation::AddAttribute
                | spec::Operation::ModifyAttribute
                | spec::Operation::DeleteAttribute
        );
        for field in payload {
            match (field.tag.known(), &field.value) {
                (
                    Some(Tag::UniqueIdentifier | Tag::PrivateKeyUniqueIdentifier),
                    Value::TextString(id) | Value::Identifier(id) | Value::Reference(id),
                    // A zero byte would be lost in C, and name another object.
                ) if !id.contains('\0') => {
                    step.unique_identifier = Some(id.clone());
                    step.reference = matches!(field.value, Value::Reference(_));
                }
                (Some(Tag::UniqueIdentifier | Tag::PrivateKeyUniqueIdentifier), _) => {
                    return Err(Error::UnexpectedResponse(
                        "the identifier it gave of an object is not a text that can be sent"
                            .to_string(),
                    ));
                }
                (Some(Tag::Offset), Value::Interval(seconds)) => step.offset = Some(*seconds),
                (Some(Tag::MaximumItems), Value::Integer(most)) => step.maximum_items = Some(*most),
                (Some(Tag::OffsetItems), Value::Integer(past)) => step.offset_items = Some(*past),
                (Some(Tag::Attributes | Tag::CurrentAttribute), Value::Structure(items))
                    if has_items =>
                {
                    step.items.extend_from_slice(items);
                }
                // First, also where the specification puts it after the
                // current one.
                (Some(Tag::NewAttribute), Value::Structure(new)) => {
                    step.items.splice(0..0, new.iter().cloned());
                }
                (Some(Tag::AttributeReference), _) => step.items.push(field),
                _ => step.fields.push(field),
            }
        }
        Ok(step)
    }
}

/// Why the request of a [`Step`] has no answer: what the error of the client that
/// sent it says. Whether the server may have done it is known only from here.
/// From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SendFailure {
    /// Why, in words.
    pub message: String,
    /// Which error it is: the number of its [`ErrorKind`](kmipkit::ErrorKind), as
    /// the C library numbers them, or another of that library; 0: not known.
    pub status: u32,
    /// Whether the connection failed: an inventory then asks no more.
    pub connection_lost: bool,
    /// Whether it is certain that the server received nothing
    /// ([`Error::nothing_was_sent`]). False: it may have done it, unless it is a
    /// refusal of the server.
    pub nothing_was_sent: bool,
    /// The *Result Status* of a refusal of the server.
    pub result_status: Option<Enumerated<ResultStatus>>,
    /// Its *Result Reason*.
    pub result_reason: Option<Enumerated<ResultReason>>,
    /// The *Asynchronous Correlation Value* of a request that the server has not
    /// answered yet.
    pub correlation_value: Option<Vec<u8>>,
}

impl SendFailure {
    /// A failure of which only the words are known: the server may have done the
    /// request.
    pub fn new(message: impl Into<String>) -> SendFailure {
        SendFailure {
            message: message.into(),
            status: 0,
            connection_lost: false,
            nothing_was_sent: false,
            result_status: None,
            result_reason: None,
            correlation_value: None,
        }
    }
}

/// What `error`, of a client of this library, says.
impl From<&Error> for SendFailure {
    fn from(error: &Error) -> SendFailure {
        let (result_status, result_reason) = match error {
            Error::Server { status, reason, .. } => (Some(*status), *reason),
            _ => (None, None),
        };
        SendFailure {
            status: error.kind().code(),
            connection_lost: error.is_connection_failure(),
            nothing_was_sent: error.nothing_was_sent(),
            result_status,
            result_reason,
            correlation_value: match error {
                Error::Pending(value) => Some(value.clone()),
                _ => None,
            },
            ..SendFailure::new(error.to_string())
        }
    }
}

/// What became of the request of a [`Step`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum SendAnswer<'a> {
    /// The server did it: the *Response Payload* as it sent it, in TTLV.
    Payload(&'a [u8]),
    /// There is no answer, and why.
    Failed(&'a SendFailure),
    /// To [`Next::SendTogether`]: the answer of each request, in order.
    Together(&'a [SendAnswer<'a>]),
}

/// Without what the server sent, which may be a plaintext.
impl fmt::Debug for SendAnswer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendAnswer::Payload(bytes) => write!(f, "Payload({} bytes)", bytes.len()),
            SendAnswer::Failed(why) => f.debug_tuple("Failed").field(why).finish(),
            SendAnswer::Together(all) => f.debug_tuple("Together").field(all).finish(),
        }
    }
}

/// What comes next in a procedure.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Next {
    /// Send this request, and give its answer to [`Steps::next`].
    Send(Step),
    /// Send these in one message (a batch), since one names the output of
    /// another, and give the answer of each ([`SendAnswer::Together`]), or
    /// one failure for all.
    SendTogether(Vec<Step>),
    /// It is done.
    Done(Box<Done>),
}

/// What a procedure gave.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Done {
    /// The key in use, the new key of a rotation or a migration, or the new
    /// certificate of a renewal with its public key; `None` if there was nothing to do, and for the other procedures.
    pub key: Option<Created>,
    /// The [`Rotated`] of a rotation or a migration, the
    /// [`MigrationPlan`], the [`Inventory`], the
    /// [`CertificateInventory`] or the [`Renewed`] of a renewal, as JSON: its format is in `kmipkit_agility.h`, where a key may be added,
    /// not changed.
    pub json: Option<String>,
    /// The kinds of the problems of a rotation, a migration or a renewal, as
    /// in [`Rotated::problems`].
    pub problems: Vec<RotationProblemKind>,
    /// What [`Guard::reencrypt`] gave; `None` if there was nothing to do.
    pub encrypted: Option<Encrypted>,
    /// What [`Guard::sign_dual`] gave.
    pub signatures: Option<[KeySignature; 2]>,
    /// What [`Guard::verify_dual`] gave: the signatures are what was asked
    /// for.
    pub checks: Option<[SignatureCheck; 2]>,
    /// Whether [`Guard::key_or_create`] made `key`. From 2.0.0 on.
    pub created: bool,
    /// What it may have made besides ([`KeyInUse::left`](crate::KeyInUse::left)).
    /// From 2.0.0 on.
    pub left: Vec<Left>,
}

impl Done {
    /// With the new key of a rotation, or nothing if none was done.
    fn rotated(rotated: Option<Rotated>) -> Done {
        let problems = rotated.iter().flat_map(|it| &it.problems);
        Done {
            problems: problems.map(|problem| problem.kind).collect(),
            json: rotated.as_ref().map(|it| rotated_json(it).to_string()),
            key: rotated.map(|rotated| rotated.created),
            ..Done::default()
        }
    }
}

/// Why a procedure gave nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum StepsError {
    /// A failure the caller told, the last one unless [`Steps::cause`] says
    /// another, and no key was made, unless it is the answer of the request that
    /// makes it that was lost.
    Sending,
    /// Any other, as the functions of [`Guard`] fail.
    Key(KeyError),
    /// [`Steps::next`] was called without the answer it waits for, or after
    /// the end. Nothing changed: it can be called again with the answer.
    Misused(&'static str),
}

impl fmt::Display for StepsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StepsError::Sending => f.write_str("a request of the procedure failed"),
            StepsError::Key(error) => error.fmt(f),
            StepsError::Misused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for StepsError {}

/// Where a procedure leaves its request and finds the answer.
#[derive(Default)]
pub(crate) struct Mail(Mutex<Letters>);

#[derive(Default)]
struct Letters {
    requests: Vec<Step>,
    answer: Option<Answers>,
    /// How many failures the caller told.
    failures: usize,
    /// Which of them, from 1, the procedure ended by; 0: it did not say.
    cause: usize,
}

/// The fields of the answer of each request, or why it has none; or why
/// there is none at all.
type Answers = Result<Vec<Result<Vec<Ttlv>, Failed>>, Failed>;

impl Mail {
    fn open(&self) -> MutexGuard<'_, Letters> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The procedure ends by the failure `number`.
    pub(crate) fn ends_by(&self, number: usize) {
        self.open().cause = number;
    }

    /// Leaves `request`, and waits for its answer.
    pub(crate) async fn exchange<O: Operation>(
        &self,
        request: &O,
        version: Version,
    ) -> Result<O::Response, Failed> {
        let mut answers = self.answers(vec![step(request, version)?]).await?;
        read::<O>(answers.next(), version)
    }

    /// The same with pairs of requests of one message, the first of each
    /// *Ephemeral*.
    pub(crate) async fn exchange_pairs<A: Operation, B: Operation>(
        &self,
        pairs: &[(A, B)],
        version: Version,
    ) -> Result<Vec<(A::Response, B::Response)>, Failed> {
        let mut steps = Vec::new();
        for (first, second) in pairs {
            let mut first = step(first, version)?;
            first.ephemeral = true;
            steps.extend([first, step(second, version)?]);
        }
        let mut answers = self.answers(steps).await?;
        let mut both = Vec::new();
        for _ in pairs {
            let first = read::<A>(answers.next(), version)?;
            both.push((first, read::<B>(answers.next(), version)?));
        }
        Ok(both)
    }

    async fn answers(
        &self,
        requests: Vec<Step>,
    ) -> Result<impl Iterator<Item = Result<Vec<Ttlv>, Failed>> + use<>, Failed> {
        self.open().requests = requests;
        let answers = poll_fn(|_| match self.open().answer.take() {
            Some(answer) => Poll::Ready(answer),
            None => Poll::Pending,
        })
        .await?;
        Ok(answers.into_iter())
    }
}

fn step<O: Operation>(request: &O, version: Version) -> Result<Step, Error> {
    let payload = request.encode(version).map_err(Error::InvalidRequest)?;
    Step::of(O::OPERATION, payload)
}

/// The answer of a request of `O`. An attribute that cannot be read is kept
/// apart, as the library's clients are told to.
fn read<O: Operation>(
    answer: Option<Result<Vec<Ttlv>, Failed>>,
    version: Version,
) -> Result<O::Response, Failed> {
    let mut fields = answer.unwrap_or(Err(Error::NotPerformed.into()))?;
    // shortcut: an answer is read in the version of the request, which is
    // what KMIP asks of a server, and not in the one its header says (the
    // clients do that); carry that version here if a real server answers in
    // another.
    let unread = Attribute::take_unreadable(&mut fields, version);
    let mut response = O::Response::decode(&fields, version).map_err(Error::InvalidResponse)?;
    response.set_unread_attributes(unread);
    Ok(response)
}

type Procedure = Pin<Box<dyn Future<Output = Result<Done, KeyError>> + Send>>;

/// A procedure under way ([`Guard::steps`]). It has the guard's policies
/// with it: the guard may be dropped before it ends.
pub struct Steps {
    /// `None` once it ended.
    procedure: Option<Procedure>,
    mail: Arc<Mail>,
    /// How many requests wait for an answer.
    waits: usize,
    /// Whether the server answered one.
    sent: bool,
}

impl fmt::Debug for Steps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Steps")
            .field("ended", &self.procedure.is_none())
            .finish_non_exhaustive()
    }
}

impl Steps {
    /// The procedure `make` gives, once it has where to leave its requests.
    fn new<F>(make: impl FnOnce(Arc<Mail>) -> F) -> Steps
    where
        F: Future<Output = Result<Done, KeyError>> + Send + 'static,
    {
        let mail = Arc::new(Mail::default());
        Steps {
            procedure: Some(Box::pin(make(Arc::clone(&mail)))),
            mail,
            waits: 0,
            sent: false,
        }
    }

    /// [`inventory`](crate::inventory) without policies a request at a time,
    /// for a client that speaks KMIP `version`, as [`Guard::steps`]. It needs
    /// no guard.
    pub fn inventory(options: InventoryOptions, version: Version) -> Steps {
        Steps::new(|mail| async move {
            let client = &mut AnyClient::of_steps(version, &mail);
            let inventory = keys_of(client, None, options).await?;
            Ok(Done {
                json: Some(inventory.to_json()),
                ..Done::default()
            })
        })
    }

    /// [`certificates`](crate::certificates) a request at a time, for a client
    /// that speaks KMIP `version`, as [`Guard::steps`]. It needs no guard.
    pub fn certificates(within: Duration, options: InventoryOptions, version: Version) -> Steps {
        Steps::new(|mail| async move {
            let client = &mut AnyClient::of_steps(version, &mail);
            let found = certificates_of(client, within, options).await?;
            Ok(Done {
                json: Some(found.to_json()),
                ..Done::default()
            })
        })
    }

    /// [`renew_certificate`](crate::renew_certificate), in the same way.
    pub fn renew_certificate(
        certificate: impl Into<Identifier>,
        options: RenewOptions,
        version: Version,
    ) -> Steps {
        let certificate = certificate.into();
        Steps::new(|mail| async move {
            let client = &mut AnyClient::of_steps(version, &mail);
            let renewed = renewed(client, &certificate, &options).await?;
            Ok(Done {
                json: Some(renewed_json(&renewed).to_string()),
                problems: renewed.problems.iter().map(|it| it.kind).collect(),
                key: Some(Created {
                    unique_identifier: renewed.created.unique_identifier,
                    public_key: renewed.created.public_key,
                }),
                ..Done::default()
            })
        })
    }

    /// Which of the failures told is why the procedure ended with an error, if it is
    /// a [`KeyError::Interrupted`] or a [`StepsError::Sending`]: 1 is the last
    /// one, 2 the one before it. The error of the caller says more of it than
    /// [`Interrupted::error`](kmipkit::client::Interrupted::error), which has its
    /// words. 0: none of them. From 2.0.0 on.
    pub fn cause(&self) -> usize {
        let letters = self.mail.open();
        match letters.cause {
            0 => 0,
            number => letters.failures - number + 1,
        }
    }

    /// Goes on to the next request, or to the end: with `None` the first
    /// time, and then with the answer of the request it gave. A failure is
    /// an answer too, and after a *Re-key* it must be given: it ends in
    /// [`Rotated::problems`], and the identifier of the new key is not lost.
    pub fn next(&mut self, answer: Option<SendAnswer<'_>>) -> Result<Next, StepsError> {
        let Some(procedure) = &mut self.procedure else {
            return Err(StepsError::Misused("the procedure ended already"));
        };
        let misused = match &answer {
            None if self.waits > 0 => Some("the procedure waits for the answer of its request"),
            Some(_) if self.waits == 0 => Some("an answer was given before any request"),
            Some(SendAnswer::Together(all))
                if self.waits == 1
                    || all.len() != self.waits
                    || all.iter().any(|one| matches!(one, SendAnswer::Together(_))) =>
            {
                Some("as many answers have to be given as requests were to be sent")
            }
            Some(SendAnswer::Payload(_)) if self.waits > 1 => {
                Some("one answer was given for several requests")
            }
            _ => None,
        };
        if let Some(why) = misused {
            return Err(StepsError::Misused(why));
        }
        // What the caller says failed: the procedure may end with it as it
        // came, or with what it makes of it, which the caller does not know.
        let failed = |answer: &SendAnswer<'_>| match answer {
            SendAnswer::Failed(why) => Some(why.message.clone()),
            _ => None,
        };
        let told: Vec<String> = match &answer {
            Some(SendAnswer::Together(all)) => all.iter().filter_map(failed).collect(),
            Some(answer) => failed(answer).into_iter().collect(),
            None => Vec::new(),
        };
        self.sent |= match &answer {
            Some(SendAnswer::Failed(why)) => !why.nothing_was_sent,
            answer => answer.is_some(),
        };
        let mut letters = self.mail.open();
        let failures = &mut letters.failures;
        let answer = answer.map(|answer| match answer {
            SendAnswer::Together(all) => Ok(all.iter().map(|it| one(it, failures)).collect()),
            SendAnswer::Payload(_) => Ok(vec![one(&answer, failures)]),
            SendAnswer::Failed(_) => Err(one(&answer, failures).expect_err("a failure")),
        });
        letters.answer = answer;
        drop(letters);
        let result = procedure
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        match result {
            Poll::Pending => {
                let mut steps = std::mem::take(&mut self.mail.open().requests);
                self.waits = steps.len();
                Ok(match steps.len() {
                    1 => Next::Send(steps.remove(0)),
                    _ => Next::SendTogether(steps),
                })
            }
            Poll::Ready(result) => {
                self.procedure = None;
                let earlier = self.mail.open().cause != 0;
                result
                    .map(|done| Next::Done(Box::new(done)))
                    .map_err(|error| match error {
                        KeyError::Client(_) if earlier => StepsError::Sending,
                        KeyError::Client(Error::Refused(message)) if told.contains(&message) => {
                            let last = self.mail.open().failures;
                            self.mail.ends_by(last);
                            StepsError::Sending
                        }
                        error => StepsError::Key(error.after(self.sent)),
                    })
            }
        }
    }
}

/// The answer of one request; a failure is one more of `failures`.
fn one(answer: &SendAnswer<'_>, failures: &mut usize) -> Result<Vec<Ttlv>, Failed> {
    match answer {
        SendAnswer::Payload(bytes) => Ok(fields(bytes)?),
        SendAnswer::Failed(why) => {
            *failures += 1;
            Err(Failed::There(*failures, Box::new((*why).clone())))
        }
        SendAnswer::Together(_) => unreachable!("Steps::next refused it"),
    }
}

/// The fields of the *Response Payload* in `bytes`.
fn fields(bytes: &[u8]) -> Result<Vec<Ttlv>, Error> {
    let mut limits = ttlv::Limits::default();
    limits.max_message_size = limits.max_message_size.max(bytes.len());
    let payload = ttlv::decode_with(bytes, &limits).map_err(|error| Error::Decode {
        error,
        answer: None,
    })?;
    match &payload.value {
        Value::Structure(fields) => Ok(fields.clone()),
        _ => Err(Error::UnexpectedResponse(
            "its payload is not a structure".to_string(),
        )),
    }
}

impl Guard {
    /// What `asked` says, a request at a time, for a client of another
    /// language that speaks KMIP `version`: how the C library runs
    /// [`key`](Guard::key), [`rotate`](Guard::rotate),
    /// [`rotate_if_due`](Guard::rotate_if_due),
    /// [`key_or_create`](Guard::key_or_create),
    /// [`inventory`](Guard::inventory),
    /// [`migrate`](Guard::migrate), [`plan_migration`](Guard::plan_migration),
    /// [`reencrypt`](Guard::reencrypt),
    /// [`sign_dual`](Guard::sign_dual) and
    /// [`verify_dual`](Guard::verify_dual). A program in Rust calls those, unless it
    /// sends each request its own way.
    pub fn steps(&self, asked: Asked, version: Version) -> Steps {
        let guard = self.clone();
        Steps::new(|mail| async move {
            let client = &mut AnyClient::of_steps(version, &mail);
            match asked {
                Asked::Key { name } => {
                    let found = key(client, &name).await?;
                    Ok(Done {
                        key: Some(Created {
                            unique_identifier: found,
                            public_key: None,
                        }),
                        ..Done::default()
                    })
                }
                Asked::KeyOrCreate { recipe, name } => {
                    let found = guard.found_or_created(client, &recipe, &name).await?;
                    Ok(Done {
                        key: Some(Created {
                            unique_identifier: found.key,
                            public_key: None,
                        }),
                        created: found.created,
                        left: found.left,
                        ..Done::default()
                    })
                }
                Asked::Rotate {
                    recipe,
                    name,
                    options,
                    if_due,
                } => {
                    let rotated = if if_due {
                        guard.rotated_if_due(client, &recipe, &name, options).await
                    } else {
                        let rotated = guard.rotated(client, &recipe, &name, options);
                        rotated.await.map(Some)
                    }?;
                    Ok(Done::rotated(rotated))
                }
                Asked::Migrate {
                    recipe,
                    name,
                    options,
                } => {
                    let migrated = guard.migrated(client, &recipe, &name, options).await?;
                    Ok(Done::rotated(migrated))
                }
                Asked::PlanMigration { recipe, name } => {
                    let plan = guard.planned(client, &recipe, &name).await?;
                    Ok(Done {
                        json: plan.map(|plan| plan_json(&plan).to_string()),
                        ..Done::default()
                    })
                }
                Asked::Reencrypt {
                    recipe,
                    name,
                    data,
                    options,
                } => Ok(Done {
                    encrypted: guard
                        .reencrypted(client, &recipe, &name, &data, &options)
                        .await?,
                    ..Done::default()
                }),
                Asked::SignDual { keys, data } => Ok(Done {
                    signatures: Some(guard.signed_dual(client, &keys, &data).await?),
                    ..Done::default()
                }),
                Asked::VerifyDual {
                    data,
                    signatures,
                    options,
                } => {
                    let checks = guard.verified_dual(client, &data, &signatures, options);
                    Ok(Done {
                        checks: Some(checks.await?),
                        ..Done::default()
                    })
                }
                Asked::Inventory(options) => {
                    let inventory = guard.inventory_of(client, options).await?;
                    Ok(Done {
                        json: Some(inventory.to_json()),
                        ..Done::default()
                    })
                }
            }
        })
    }
}

// ---- the results as JSON, whose format is in kmipkit_agility.h ----

fn number(value: Option<impl Enumeration>) -> Json {
    value.map(Enumeration::value).into()
}

/// What an identifier is, as the `KMIP_ID_*` of the C library: a text unless
/// a server of KMIP 3.0 wrote it as a reference to an object, or by its name.
#[doc(hidden)]
pub fn identifier_kind(id: &Identifier) -> u32 {
    match id {
        Identifier::Reference(_) => 1,
        Identifier::Name(_) => 2,
        _ => 0,
    }
}

fn both(key: &Created, state: Option<State>, public_state: Option<State>) -> Json {
    json!({
        "unique_identifier": key.unique_identifier.to_string(),
        "unique_identifier_kind": identifier_kind(&key.unique_identifier),
        "public_key": key.public_key.as_ref().map(Identifier::to_string),
        "public_key_kind": key.public_key.as_ref().map(identifier_kind),
        "state": number(state),
        "public_state": number(public_state),
    })
}

fn rotated_json(rotated: &Rotated) -> Json {
    json!({
        "created": both(&rotated.created, rotated.state, rotated.public_state),
        "replaced": both(
            &rotated.replaced,
            rotated.replaced_state,
            rotated.replaced_public_state,
        ),
        "problems": problems_json(&rotated.problems),
    })
}

fn plan_json(plan: &MigrationPlan) -> Json {
    let key = |key: &PlannedKey| {
        let id = key.unique_identifier.as_ref();
        json!({
            "unique_identifier": id.map(Identifier::to_string),
            "unique_identifier_kind": id.map(identifier_kind),
            "algorithm": key.algorithm.map(|algorithm| algorithm.value()),
            "length": key.length,
            "usage": key.usage.map(Mask::bits),
            "state": number(key.state),
        })
    };
    let certificate = |id: &Identifier| {
        json!({
            "unique_identifier": id.to_string(),
            "unique_identifier_kind": identifier_kind(id),
        })
    };
    json!({
        "recipe": plan.recipe,
        "name": plan.name,
        "replaced": key(&plan.replaced),
        "replaced_public": plan.replaced_public.as_ref().map(key),
        "replacement": key(&plan.replacement),
        "replacement_public": plan.replacement_public.as_ref().map(key),
        "goes_on": plan.goes_on,
        "certificates": plan.certificates.as_ref().map(|all| {
            all.iter().map(certificate).collect::<Vec<_>>()
        }),
        "other_operation": plan.other_operation.map(Mask::bits),
        "trial": plan.trial,
        "text": plan.to_string(),
    })
}

fn problems_json(problems: &[RotationProblem]) -> Vec<Json> {
    problems
        .iter()
        .map(|problem| json!({ "kind": kind_word(problem.kind), "message": problem.message }))
        .collect()
}

pub(crate) fn certificates_json(found: &CertificateInventory) -> Json {
    let certificates: Vec<Json> = found.certificates.iter().map(certificate_json).collect();
    json!({ "complete": found.complete, "certificates": certificates })
}

fn renewed_json(renewed: &Renewed) -> Json {
    json!({
        "created": certificate_json(&renewed.created),
        "replaced": certificate_json(&renewed.replaced),
        "problems": problems_json(&renewed.problems),
    })
}

fn certificate_json(one: &InventoryCertificate) -> Json {
    json!({
        "unique_identifier": one.unique_identifier.to_string(),
        "unique_identifier_kind": identifier_kind(&one.unique_identifier),
        "names": one.names,
        "state": number(one.state),
        "subject": one.subject,
        "alternative_names": one.alternative_names,
        "issuer": one.issuer,
        "serial_number": one.serial_number,
        "signature_algorithm": one.signature_algorithm,
        "key_algorithm": one.key_algorithm,
        "key_length": one.key_length,
        "not_before": one.not_before,
        "not_after": one.not_after,
        "public_key": one.public_key.as_ref().map(Identifier::to_string),
        "public_key_kind": one.public_key.as_ref().map(identifier_kind),
        "replaced_by": one.replaced_by.as_ref().map(Identifier::to_string),
        "replaced_by_kind": one.replaced_by.as_ref().map(identifier_kind),
        "expiring": one.expiring,
        "error": one.error,
    })
}

fn kind_word(kind: RotationProblemKind) -> &'static str {
    match kind {
        RotationProblemKind::NameNotMoved => "name not moved",
        RotationProblemKind::NotActive => "not active",
        RotationProblemKind::Dates => "dates",
        RotationProblemKind::ReplacedNotActive => "replaced not active",
        RotationProblemKind::NotMarked => "not marked",
        RotationProblemKind::Unread => "unread",
        RotationProblemKind::NotAsRecipe => "not as recipe",
        RotationProblemKind::NotLinked => "not linked",
        RotationProblemKind::OtherNames => "other names",
        RotationProblemKind::NotAsReplaced => "not as replaced",
        RotationProblemKind::NotTried => "not tried",
        RotationProblemKind::WrongAnswer => "wrong answer",
    }
}

pub(crate) fn inventory_json(inventory: &Inventory) -> Json {
    let keys: Vec<Json> = inventory.keys.iter().map(key_json).collect();
    json!({ "complete": inventory.complete, "keys": keys })
}

/// Without policies, what is said of them is not there.
fn key_json(key: &InventoryKey) -> Json {
    let policies: Vec<Json> = key
        .policies
        .iter()
        .map(|policy| {
            json!({ "name": policy.name, "version": policy.version, "serial": policy.serial })
        })
        .collect();
    let made_under = match key.made_under {
        MadeUnder::InForce => Some("in force"),
        MadeUnder::Other => Some("other"),
        MadeUnder::Unmarked => Some("unmarked"),
        MadeUnder::Unknown => Some("unknown"),
        MadeUnder::NotAsked => None,
    };
    let today = match &key.today {
        RulesToday::NotAsked => Json::Null,
        RulesToday::Allowed => json!({ "rules": "allowed" }),
        RulesToday::Refused {
            policy,
            rule,
            message,
        } => json!({ "rules": "refused", "policy": policy, "rule": rule, "why": message }),
        RulesToday::Unknown(why) => json!({ "rules": "unknown", "why": why }),
    };
    let mut json = json!({
        "unique_identifier": key.unique_identifier.to_string(),
        "unique_identifier_kind": identifier_kind(&key.unique_identifier),
        "object_type": key.object_type.value(),
        "names": key.names,
        "state": number(key.state),
        "algorithm": key.algorithm.map(|algorithm| algorithm.value()),
        "length": key.length,
        "quantum_safe": key.quantum_safe,
        "error": key.error,
    });
    if let Some(made_under) = made_under {
        json["made_under"] = json!(made_under);
        json["policies"] = json!(policies);
        json["recipe"] = json!(key.recipe);
        json["today"] = today;
        json["due"] = json!(key.due);
    }
    json
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Who sends a step refuses a field it does not know, and does not look
    /// at the items of a request that had none.
    #[test]
    fn attributes_are_items_only_of_the_requests_that_have_them() {
        let attribute = Ttlv::new(Tag::Comment, Value::TextString("new".into()));
        let attributes = Ttlv::structure(Tag::Attributes, vec![attribute.clone()]);
        let step = |operation| Step::of(operation, vec![attributes.clone()]).unwrap();
        for operation in [spec::Operation::Locate, spec::Operation::Create] {
            assert_eq!(step(operation).items, std::slice::from_ref(&attribute));
            assert!(step(operation).fields.is_empty());
        }
        for operation in [spec::Operation::ReKey, spec::Operation::Activate] {
            assert!(step(operation).items.is_empty());
            assert_eq!(step(operation).fields, std::slice::from_ref(&attributes));
        }
    }
}
