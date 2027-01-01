//! Data that goes to the server in several requests: a convenience of this library
//! over the indicators and the *Correlation Value* of KMIP (2.1, section 6.1).

use std::fmt;
use std::io::Read;
use std::path::Path;

use super::{Call, of_several};
use crate::client::flow::names_one;
use crate::client::interrupted::{Done, Interrupted, may_have_been_done};
use crate::client::{CallOptions, Client, Error};
use crate::files;
use crate::logging::{self, Ids, log_line_of};
use crate::protocol::attributes::CryptographicParameters;
use crate::protocol::operations::{
    Data, DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, HashRequest,
    HashResponse, MacRequest, MacResponse, MacVerifyRequest, MacVerifyResponse, Operation,
    SignRequest, SignResponse, SignatureVerifyRequest, SignatureVerifyResponse,
};
use crate::protocol::{self, Enumerated, Identifier};
use crate::spec::{
    BlockCipherMode as Mode, CryptographicAlgorithm, Enumeration as _, HashingAlgorithm,
    PaddingMethod as Padding, ResultReason, Tag,
};
use crate::{Secret, spec, transport};
use zeroize::Zeroizing;

/// How much of a file goes in each part, unless [`Parts::part_size`] says another.
const PART_SIZE: usize = 64 * 1024;
const PART_SIZES: std::ops::RangeInclusive<usize> = 16..=16 * 1024 * 1024;
/// The largest block of a cipher: a plaintext of nothing, padded, is not longer.
const BLOCK: usize = 16;

/// Plaintext that a server gave before the end of its ciphertext: what
/// [`Parts::add`] of a *Decrypt* gives. **Nothing says yet that it is right**: a
/// server may give it before it looks at the tag, and if the end is refused all of
/// it is false. Without a tag (CBC, CTR) nothing ever says it.
///
/// It does not become bytes by itself, nor is it written by `Debug`, and is wiped
/// when it is dropped. From 2.0.0 on.
///
/// ```compile_fail,E0308
/// fn bytes(piece: kmipkit::client::Unverified) -> Vec<u8> {
///     piece
/// }
/// ```
#[derive(Default)]
#[must_use = "it is part of the plaintext"]
pub struct Unverified(Secret<Vec<u8>>);

impl Unverified {
    /// The bytes, which nothing has verified: not to be acted on before
    /// [`Parts::finish`] ends well, and then only if there was a tag.
    pub fn unverified_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Unverified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<unverified>")
    }
}

/// An operation whose data may go in several requests ([`Call::in_parts`]):
/// *Encrypt*, *Decrypt*, *Sign*, *Signature Verify*, *MAC*, *MAC Verify* and *Hash*.
/// From 2.0.0 on.
pub trait InParts: Operation + Clone + sealed::Sealed {
    /// What [`Parts::add`] gives: ciphertext, [`Unverified`] or nothing.
    type Piece: Default;

    /// What is known of the answers before anything is sent, or why it cannot go in
    /// parts.
    #[doc(hidden)]
    fn expected(&self) -> Result<Expected, Error>;
    /// The fields that every part has.
    #[doc(hidden)]
    fn fields(&mut self) -> Fields<'_>;
    /// The request without its data, for a part after the first: of the object `id`.
    #[doc(hidden)]
    fn later(&self, id: Option<Identifier>) -> Self;
    /// What an answer has.
    #[doc(hidden)]
    fn look(answer: &Self::Response) -> Look<'_>;
    /// The output of a part.
    #[doc(hidden)]
    fn piece(answer: Self::Response) -> Self::Piece;
    /// The bytes of a piece, for the C library.
    #[doc(hidden)]
    fn bytes(piece: Self::Piece) -> Vec<u8>;
    /// Puts in the last answer the IV that opens the ciphertext.
    #[doc(hidden)]
    fn with_iv(_: &mut Self::Response, _: Option<Vec<u8>>) {}
}

mod sealed {
    pub trait Sealed {}
}

/// The fields of a request that change from a part to another.
#[doc(hidden)]
pub struct Fields<'r> {
    id: Option<&'r mut Option<Identifier>>,
    data: &'r mut Option<Data>,
    correlation_value: &'r mut Option<Vec<u8>>,
    init: &'r mut Option<bool>,
    last: &'r mut Option<bool>,
}

/// What an answer has, whatever the operation.
#[doc(hidden)]
#[derive(Default)]
pub struct Look<'r> {
    id: Option<&'r Identifier>,
    correlation_value: Option<&'r [u8]>,
    /// Ciphertext or plaintext.
    output: Option<&'r [u8]>,
    iv: Option<&'r [u8]>,
    /// What only the last answer may have: the name of the field and how long it is.
    result: Option<(Tag, usize)>,
}

/// What the answers have to be.
#[doc(hidden)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Expected {
    lengths: Lengths,
    /// The IV that was given.
    iv: Option<Vec<u8>>,
    /// The server has to say one.
    needs_iv: bool,
    /// What the last answer has to have, and how long, if that is known.
    result: Option<(Tag, Option<usize>)>,
}

/// How long the output is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Lengths {
    /// There is none.
    #[default]
    None,
    /// As the input.
    Same,
    /// At least as the input: a block cipher that may pad.
    AtLeast,
    /// As the input or less, for the padding is taken off: at most so many bytes, if it is
    /// known. If not, something comes out of more than a block.
    AtMost(Option<usize>),
}

/// What went and came until now.
#[derive(Debug, Default)]
struct Seen {
    sent: u64,
    given: u64,
    iv: Option<Vec<u8>>,
}

impl Seen {
    /// Looks at an answer, the last or not. What it refuses could not be opened, or
    /// is not of what was sent.
    fn check(&mut self, expected: &Expected, look: &Look<'_>, last: bool) -> Result<(), String> {
        self.given += look.output.map_or(0, <[u8]>::len) as u64;
        if let Some(iv) = look.iv {
            let before = expected.iv.as_deref().or(self.iv.as_deref());
            if before.is_some_and(|before| before != iv) {
                return Err("its IV is another than the one that there was".into());
            }
            self.iv = Some(iv.to_vec());
        }
        if !last {
            return match look.result {
                Some((tag, _)) => Err(format!(
                    "it has the {} before the end of the data",
                    tag.name()
                )),
                None => Ok(()),
            };
        }
        if expected.needs_iv && self.iv.as_ref().is_none_or(Vec::is_empty) {
            return Err("it has no IV, and without it nothing can be decrypted".into());
        }
        if let Some((tag, long)) = expected.result {
            match look.result {
                Some((_, found)) if long.is_none_or(|long| long == found) => {}
                Some((_, found)) => {
                    let long = long.unwrap_or_default();
                    return Err(format!("its {} has {found} bytes, not {long}", tag.name()));
                }
                None => return Err(format!("the last has no {}", tag.name())),
            }
        }
        let (sent, given) = (self.sent, self.given);
        match expected.lengths {
            Lengths::Same if sent != given => {
                Err(format!("{sent} bytes went in and {given} came out"))
            }
            Lengths::AtLeast if given < sent => {
                Err(format!("{sent} bytes went in and only {given} came out"))
            }
            Lengths::AtMost(padding) => {
                let off = sent.checked_sub(given);
                let most = padding.map_or(sent, |most| most as u64);
                if off.is_none_or(|off| off > most) || given == 0 && sent > BLOCK as u64 {
                    return Err(format!(
                        "{sent} bytes went in and {given} came out, which no padding explains"
                    ));
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

fn refused(tag: Tag, reason: impl Into<String>) -> Error {
    Error::InvalidRequest(protocol::Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    })
}

/// What the cipher of these parameters does with data in parts: what comes out, and
/// how long its tag is, if it has one.
fn cipher(
    parameters: Option<&CryptographicParameters>,
    iv: Option<&Vec<u8>>,
    asks_for_iv: bool,
) -> Result<(bool, Option<usize>), Error> {
    use CryptographicAlgorithm as Algorithm;

    let of = |reason: &str| Err(refused(Tag::CryptographicParameters, reason));
    let none = CryptographicParameters::default();
    let parameters = parameters.unwrap_or(&none);
    let algorithm = parameters.cryptographic_algorithm;
    let alone = match algorithm {
        Some(Enumerated::Known(Algorithm::ChaCha20)) => Some((true, false)),
        Some(Enumerated::Known(Algorithm::ChaCha20Poly1305)) => Some((true, true)),
        _ => None,
    };
    let is_block_cipher = match algorithm {
        None => true,
        Some(Enumerated::Known(algorithm)) => matches!(
            algorithm,
            Algorithm::Aes
                | Algorithm::Des
                | Algorithm::TripleDes
                | Algorithm::Blowfish
                | Algorithm::Camellia
                | Algorithm::Cast5
                | Algorithm::Idea
                | Algorithm::Mars
                | Algorithm::Rc2
                | Algorithm::Rc5
                | Algorithm::Skipjack
                | Algorithm::Twofish
                | Algorithm::Aria
                | Algorithm::Seed
                | Algorithm::Sm4
                | Algorithm::GostR34_13_2015
                | Algorithm::Gost28147_89
        ),
        Some(_) => false,
    };
    // Whether as much comes out as goes in, and whether there is a tag.
    let (same, tagged) = match (parameters.block_cipher_mode, alone) {
        (None, Some(alone)) => alone,
        (None, None) if is_block_cipher => {
            return of(
                "the Block Cipher Mode has to be said for data in parts: with that of the key, \
                 nobody here knows whether a tag has to come",
            );
        }
        _ if alone.is_none() && !is_block_cipher => {
            return of("this algorithm does not take data in parts: send it in one request");
        }
        (Some(Enumerated::Known(mode)), _) => match mode {
            Mode::Ecb | Mode::Cbc | Mode::Pcbc => (false, false),
            Mode::Cfb | Mode::Ofb | Mode::Ctr | Mode::Xts => (true, false),
            Mode::Gcm | Mode::Aead => (true, true),
            Mode::Ccm => {
                return of(
                    "CCM needs the length of all the data first, and no field of KMIP says it: \
                     send it in one request",
                );
            }
            _ => {
                return of(
                    "this Block Cipher Mode is not of a stream of data: send it in one request",
                );
            }
        },
        _ => return of("this Block Cipher Mode is not known here: send it in one request"),
    };
    let needs_iv = parameters.block_cipher_mode != Some(Mode::Ecb.into());
    if needs_iv && iv.is_none_or(Vec::is_empty) && !asks_for_iv {
        return of("it needs an IV: give it, or ask an Encrypt for it with Random IV");
    }
    let tag = match (tagged, parameters.tag_length) {
        (false, _) => None,
        (true, None) if parameters.block_cipher_mode == Some(Mode::Gcm.into()) => {
            return of("the Tag Length has to be said with GCM (KMIP 2.1, section 4.18)");
        }
        (true, length) => match usize::try_from(length.unwrap_or(16)) {
            Ok(length) if length > 0 => Some(length),
            _ => return of("the Tag Length is not above 0"),
        },
    };
    Ok((same, tag))
}

/// What a *Decrypt* takes off with the padding of these parameters.
fn taken_off(parameters: Option<&CryptographicParameters>) -> Lengths {
    let padding = parameters.and_then(|parameters| parameters.padding_method);
    match padding.and_then(|padding| padding.known()) {
        Some(Padding::None) => Lengths::Same,
        Some(Padding::Pkcs5 | Padding::Ssl3 | Padding::AnsiX9_23 | Padding::Iso10126) => {
            Lengths::AtMost(Some(BLOCK))
        }
        // *Zeros* does not say where the data ends; and one that is not said is the key's.
        _ => Lengths::AtMost(None),
    }
}

/// How long a digest is; `None` if it is not known here.
fn digest_length(parameters: &CryptographicParameters) -> Option<usize> {
    use HashingAlgorithm as Hash;
    Some(match parameters.hashing_algorithm?.known()? {
        Hash::Md2 | Hash::Md4 | Hash::Md5 => 16,
        Hash::Sha1 | Hash::Ripemd160 => 20,
        Hash::Tiger => 24,
        Hash::Sha224 | Hash::Sha512_224 | Hash::Sha3_224 => 28,
        Hash::Sha256 | Hash::Sha512_256 | Hash::Sha3_256 => 32,
        Hash::Sha384 | Hash::Sha3_384 => 48,
        Hash::Sha512 | Hash::Whirlpool | Hash::Sha3_512 => 64,
        #[allow(unreachable_patterns)]
        _ => return None,
    })
}

/// Refuses *Digested Data*, which has no parts.
fn without_digest(digest: &Option<Vec<u8>>) -> Result<(), Error> {
    match digest {
        Some(_) => Err(refused(
            Tag::DigestedData,
            "a digest has no parts: send it in one request",
        )),
        None => Ok(()),
    }
}

/// The fields and the later parts of an operation with a key.
macro_rules! of_a_key {
    () => {
        fn fields(&mut self) -> Fields<'_> {
            Fields {
                id: Some(&mut self.unique_identifier),
                data: &mut self.data,
                correlation_value: &mut self.correlation_value,
                init: &mut self.init_indicator,
                last: &mut self.final_indicator,
            }
        }

        fn later(&self, id: Option<Identifier>) -> Self {
            Self {
                unique_identifier: id.or_else(|| self.unique_identifier.clone()),
                ..Self::default()
            }
        }
    };
}

/// What only the last answer has, by the field that has it.
fn result(tag: Tag, field: Option<&[u8]>) -> Option<(Tag, usize)> {
    field
        .filter(|field| !field.is_empty())
        .map(|field| (tag, field.len()))
}

impl sealed::Sealed for EncryptRequest {}
impl InParts for EncryptRequest {
    type Piece = Vec<u8>;

    fn expected(&self) -> Result<Expected, Error> {
        let parameters = self.cryptographic_parameters.as_ref();
        let asks = parameters.is_some_and(|parameters| parameters.random_iv == Some(true));
        let given = self.iv_counter_nonce.clone();
        let (same, tag) = cipher(parameters, given.as_ref(), asks)?;
        Ok(Expected {
            lengths: if same {
                Lengths::Same
            } else {
                Lengths::AtLeast
            },
            needs_iv: asks && given.is_none(),
            iv: given,
            result: tag.map(|tag| (Tag::AuthenticatedEncryptionTag, Some(tag))),
        })
    }

    of_a_key!();

    fn look(answer: &EncryptResponse) -> Look<'_> {
        let tag = answer.authenticated_encryption_tag.as_deref();
        Look {
            id: answer.unique_identifier.as_ref(),
            correlation_value: answer.correlation_value.as_deref(),
            output: answer.data.as_ref().map(|data| &data[..]),
            iv: answer.iv_counter_nonce.as_deref(),
            result: result(Tag::AuthenticatedEncryptionTag, tag),
        }
    }

    fn piece(answer: EncryptResponse) -> Vec<u8> {
        answer.data.map_or_else(Vec::new, |data| data.to_vec())
    }

    fn bytes(piece: Vec<u8>) -> Vec<u8> {
        piece
    }

    fn with_iv(answer: &mut EncryptResponse, iv: Option<Vec<u8>>) {
        answer.iv_counter_nonce = answer.iv_counter_nonce.take().or(iv);
    }
}

impl sealed::Sealed for DecryptRequest {}
impl InParts for DecryptRequest {
    type Piece = Unverified;

    fn expected(&self) -> Result<Expected, Error> {
        let parameters = self.cryptographic_parameters.as_ref();
        let (same, long) = cipher(parameters, self.iv_counter_nonce.as_ref(), false)?;
        let given = self.authenticated_encryption_tag.as_ref().map(Vec::len);
        let wrong = match (long, given) {
            (Some(_), None) => "without it nothing says that the plaintext is right".to_string(),
            (None, Some(_)) => "this Block Cipher Mode has none".to_string(),
            (Some(long), Some(given)) if long != given => {
                format!("it has {given} bytes, and the Tag Length is {long}")
            }
            _ => String::new(),
        };
        if !wrong.is_empty() {
            return Err(refused(Tag::AuthenticatedEncryptionTag, wrong));
        }
        Ok(Expected {
            lengths: if same {
                Lengths::Same
            } else {
                taken_off(parameters)
            },
            ..Expected::default()
        })
    }

    of_a_key!();

    fn look(answer: &DecryptResponse) -> Look<'_> {
        Look {
            id: answer.unique_identifier.as_ref(),
            correlation_value: answer.correlation_value.as_deref(),
            output: answer.data.as_ref().map(|data| &data[..]),
            ..Look::default()
        }
    }

    fn piece(answer: DecryptResponse) -> Unverified {
        Unverified(answer.data.unwrap_or_default())
    }

    fn bytes(piece: Unverified) -> Vec<u8> {
        piece.0.to_vec()
    }
}

/// An operation whose answer has nothing until the end.
macro_rules! with_a_result {
    ($request:ty, $response:ty, $tag:ident, $length:expr, $check:expr, |$answer:ident| $field:expr) => {
        impl sealed::Sealed for $request {}
        impl InParts for $request {
            type Piece = ();

            fn expected(&self) -> Result<Expected, Error> {
                let check: fn(&$request) -> Result<(), Error> = $check;
                check(self)?;
                let length: fn(&$request) -> Option<usize> = $length;
                Ok(Expected {
                    result: Some((Tag::$tag, length(self))),
                    ..Expected::default()
                })
            }

            of_a_key!();

            fn look($answer: &$response) -> Look<'_> {
                Look {
                    id: $answer.unique_identifier.as_ref(),
                    correlation_value: $answer.correlation_value.as_deref(),
                    result: $field,
                    ..Look::default()
                }
            }

            fn piece(_: $response) {}

            fn bytes((): ()) -> Vec<u8> {
                Vec::new()
            }
        }
    };
}

with_a_result!(
    SignRequest,
    SignResponse,
    SignatureData,
    |_| None,
    |request| without_digest(&request.digested_data),
    |answer| result(Tag::SignatureData, answer.signature_data.as_deref())
);
with_a_result!(
    SignatureVerifyRequest,
    SignatureVerifyResponse,
    ValidityIndicator,
    |_| None,
    |request| without_digest(&request.digested_data),
    |answer| answer
        .validity_indicator
        .map(|_| (Tag::ValidityIndicator, 4))
);
with_a_result!(
    MacRequest,
    MacResponse,
    MacData,
    |_| None,
    |_| Ok(()),
    |answer| result(Tag::MacData, answer.mac_data.as_deref())
);
with_a_result!(
    MacVerifyRequest,
    MacVerifyResponse,
    ValidityIndicator,
    |_| None,
    |_| Ok(()),
    |answer| answer
        .validity_indicator
        .map(|_| (Tag::ValidityIndicator, 4))
);

impl sealed::Sealed for HashRequest {}
impl InParts for HashRequest {
    type Piece = ();

    fn expected(&self) -> Result<Expected, Error> {
        let long = digest_length(&self.cryptographic_parameters);
        Ok(Expected {
            result: Some((Tag::Data, long)),
            ..Expected::default()
        })
    }

    fn fields(&mut self) -> Fields<'_> {
        Fields {
            id: None,
            data: &mut self.data,
            correlation_value: &mut self.correlation_value,
            init: &mut self.init_indicator,
            last: &mut self.final_indicator,
        }
    }

    fn later(&self, _: Option<Identifier>) -> Self {
        // Its table requires them in every request.
        HashRequest {
            cryptographic_parameters: self.cryptographic_parameters.clone(),
            data: None,
            correlation_value: None,
            init_indicator: None,
            final_indicator: None,
        }
    }

    fn look(answer: &HashResponse) -> Look<'_> {
        Look {
            correlation_value: answer.correlation_value.as_deref(),
            result: result(Tag::Data, answer.data.as_ref().map(|data| &data[..])),
            ..Look::default()
        }
    }

    fn piece(_: HashResponse) {}

    fn bytes((): ()) -> Vec<u8> {
        Vec::new()
    }
}

/// Where a stream is.
enum State {
    Empty,
    /// What was added and did not leave: whether it is the last is not known.
    Held(Secret<Vec<u8>>),
    /// The first answer said this value and this object.
    Open(Open, Secret<Vec<u8>>),
    /// It failed, or a request is under way.
    Closed,
    Finished,
}

struct Open {
    value: Vec<u8>,
    id: Option<Identifier>,
}

/// What comes after the answer to a request.
#[doc(hidden)]
pub struct After {
    open: Option<Open>,
    /// What stays here meanwhile; `None` after the last.
    held: Option<Secret<Vec<u8>>>,
}

/// A stream of parts, with no client: what to send, and what its answer means. The
/// same for both clients and for the C library.
#[doc(hidden)]
pub struct Machine<O: InParts> {
    call: O,
    options: CallOptions,
    expected: Expected,
    seen: Seen,
    state: State,
}

impl<O: InParts> Machine<O> {
    /// The stream of `call`, whose data, if it has any, is the first part.
    pub fn new(mut call: O, options: CallOptions) -> Result<Self, Error> {
        of_several(&options)?;
        let fields = call.fields();
        if fields.init.is_some() || fields.last.is_some() || fields.correlation_value.is_some() {
            return Err(refused(
                Tag::CorrelationValue,
                "the parts have their own indicators and Correlation Value",
            ));
        }
        if let Some(id) = &fields.id {
            let given = id.as_ref().ok_or(protocol::Error::Missing {
                parent: Tag::RequestPayload.into(),
                tag: Tag::UniqueIdentifier,
            });
            given
                .and_then(|id| id.outside_a_batch())
                .map_err(Error::InvalidRequest)?;
        }
        let data = match fields.data.take() {
            None => Secret::default(),
            Some(Data::Bytes(data)) => data,
            Some(_) => return Err(refused(Tag::Data, "an output of a batch has no parts")),
        };
        let expected = call.expected()?;
        let mut machine = Machine {
            call,
            options: CallOptions {
                once: true,
                ..options
            },
            expected,
            seen: Seen::default(),
            state: State::Empty,
        };
        // The first only stays here.
        machine.add(&data)?;
        Ok(machine)
    }

    /// The request to send now, if there is one: what was held before `data`. The
    /// stream is closed until [`Machine::answered`].
    pub fn add(&mut self, data: &[u8]) -> Result<Option<(O, After)>, Error> {
        if matches!(self.state, State::Closed | State::Finished) {
            return Err(Error::Closed);
        }
        if data.is_empty() {
            return Ok(None);
        }
        let next = Secret::new(data.to_vec());
        let (open, held) = match std::mem::replace(&mut self.state, State::Closed) {
            State::Held(held) => (None, held),
            State::Open(open, held) => (Some(open), held),
            _ => {
                self.state = State::Held(next);
                return Ok(None);
            }
        };
        let request = self.request(open.as_ref(), held, false);
        let held = Some(next);
        Ok(Some((request, After { open, held })))
    }

    /// The last request.
    pub fn finish(&mut self) -> Result<(O, After), Error> {
        let (open, held) = match std::mem::replace(&mut self.state, State::Closed) {
            State::Empty => (None, Secret::default()),
            State::Held(held) => (None, held),
            State::Open(open, held) => (Some(open), held),
            ended => {
                self.state = ended;
                return Err(Error::Closed);
            }
        };
        let request = self.request(open.as_ref(), held, true);
        Ok((request, After { open, held: None }))
    }

    fn request(&mut self, open: Option<&Open>, data: Secret<Vec<u8>>, last: bool) -> O {
        self.seen.sent += data.len() as u64;
        let mut request = match open {
            None => self.call.clone(),
            Some(open) => self.call.later(open.id.clone()),
        };
        let fields = request.fields();
        *fields.data = Some(Data::Bytes(data));
        match open {
            // All in one: neither an indicator nor a value.
            None if last => {}
            None => *fields.init = Some(true),
            Some(open) => {
                *fields.correlation_value = Some(open.value.clone());
                *fields.last = last.then_some(true);
            }
        }
        request
    }

    /// What the answer to a request means: it opens the stream again, ends it, or
    /// leaves it closed.
    pub fn answered(
        &mut self,
        after: After,
        answer: Result<O::Response, Error>,
    ) -> Result<Option<O::Response>, Error> {
        let After { open, held } = after;
        let first = open.is_none();
        let mut answer = match answer {
            Ok(answer) => answer,
            // Nothing was done: the error as it is.
            Err(mut error) if first && !may_have_been_done(&error) => {
                if let Error::Server {
                    sent: Some(sent),
                    reason,
                    ..
                } = &mut error
                {
                    sent.first_of_several = held.is_some() && may_be_the_parts(reason.as_ref());
                }
                return Err(error);
            }
            Err(error) => return Err(self.stopped(!first, error)),
        };
        let look = O::look(&answer);
        let last = held.is_none();
        // The value first: a server that does not stream answers the first part as if it
        // were all the data, and that is what has to be said.
        let opened = match (open, last) {
            (_, true) => Ok(None),
            (Some(open), false) => Ok(Some(open)),
            (None, false) => self.opened(&look).map(Some),
        };
        let checked = opened
            .and_then(|open| (self.seen.check(&self.expected, &look, last)).map(|()| open))
            .map_err(Error::UnexpectedResponse);
        match (checked, held) {
            (Err(error), _) => return Err(self.stopped(true, error)),
            (Ok(Some(open)), Some(held)) => self.state = State::Open(open, held),
            (Ok(_), _) => {
                self.state = State::Finished;
                let iv = self.expected.iv.take().or(self.seen.iv.take());
                O::with_iv(&mut answer, iv);
            }
        }
        Ok(Some(answer))
    }

    /// What the first answer says that the others need.
    fn opened(&mut self, look: &Look<'_>) -> Result<Open, String> {
        let value = look.correlation_value.filter(|value| !value.is_empty());
        let value = value.ok_or(
            "it has no Correlation Value: the server does not take data in parts. Send it in one \
             request",
        )?;
        // A name may pass to another object.
        let named = self.call.fields().id.and_then(|id| id.clone());
        let id = match named.is_some_and(|id| !names_one(&id)) {
            false => None,
            true => match look.id {
                Some(id) if names_one(id) => Some(id.clone()),
                _ => return Err("it does not say the Unique Identifier of the key".into()),
            },
        };
        let value = value.to_vec();
        Ok(Open { value, id })
    }

    /// The end of a stream that a request stopped: `sure`, if the server did
    /// something for certain.
    fn stopped(&mut self, sure: bool, error: Error) -> Error {
        let object = self.call.fields().id.and_then(|id| id.clone());
        let mut done = Done::new(O::OPERATION);
        (done.object, done.sure) = (object, sure);
        let message = match O::OPERATION {
            spec::Operation::Decrypt => {
                "the data in parts stopped: all the plaintext that was given is not to be used. \
                 Begin again with the first part; what the key was used for counts in its Usage \
                 Limits"
            }
            spec::Operation::Hash => "the data in parts stopped: begin again with the first part",
            _ => {
                "the data in parts stopped: begin again with the first part; what the key was used \
                 for counts in its Usage Limits"
            }
        };
        let mut of = Interrupted::new(O::OPERATION, message, error);
        of.done.push(done);
        of.into()
    }

    /// A part did not go in, or nobody knows: nothing more is taken.
    pub fn close(&mut self) {
        if !matches!(self.state, State::Finished) {
            self.state = State::Closed;
        }
    }

    /// Whether a request left.
    fn began(&self) -> bool {
        self.seen.sent > 0
    }
}

impl<O: InParts> Drop for Machine<O> {
    fn drop(&mut self) {
        if matches!(self.state, State::Open(..)) {
            log_line_of!(
                warn,
                logging::CLIENT,
                Ids::NONE,
                "data in parts of {} was dropped before its end: what was given is not whole",
                O::OPERATION.name()
            );
        }
    }
}

/// Data that goes to the server in several requests ([`Call::in_parts`]). One part is
/// always held back here, so what [`add`](Parts::add) gave lacks the end until
/// [`finish`](Parts::finish).
///
/// It borrows the client until then. After an error it is closed: the data has to
/// begin again. From 2.0.0 on.
#[must_use = "the data is not whole until it is finished"]
pub struct Parts<'c, O: InParts, C = Client> {
    client: &'c mut C,
    machine: Machine<O>,
    part_size: usize,
}

impl<O: InParts, C> fmt::Debug for Parts<'_, O, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parts")
            .field("operation", &O::OPERATION)
            .finish_non_exhaustive()
    }
}

impl<'c, O: InParts, C> Call<'c, O, C> {
    /// Sends the data in several requests, for what is not whole in memory. The data
    /// that the call has, if any, is the first part. Nothing is sent yet.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, blocks: Vec<Vec<u8>>) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::attributes::CryptographicParameters;
    ///
    /// let mut parts = client
    ///     .encrypt("a-key", b"")
    ///     .parameters(CryptographicParameters::aes_gcm(true))
    ///     .in_parts()?;
    /// let mut ciphertext = Vec::new();
    /// for block in blocks {
    ///     ciphertext.extend(parts.add(&block)?);
    /// }
    /// let end = parts.finish()?; // the rest, the IV and the tag
    /// ciphertext.extend_from_slice(end.data.as_deref().map_or(&[], |data| data));
    /// # let _ = (end.iv_counter_nonce, end.authenticated_encryption_tag);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The parameters have to say the *Block Cipher Mode* of an *Encrypt* or a
    /// *Decrypt*, for what comes back is checked: that there is a tag where there has
    /// to be one, and how much came out. With GCM, CTR and the like it is as much as went
    /// in; an *Encrypt* with CBC, ECB or PCBC gives no less than that, and a *Decrypt* at
    /// most a block less, if its *Padding Method* is said and is not *Zeros*. For a file that has to be opened later,
    /// an [`Envelope`](crate::envelope::Envelope) keeps all that opens it with it.
    ///
    /// No part is sent again by [`Retry`](crate::client::Retry). A server that does not
    /// take data in parts still does what fits in one. From 2.0.0 on.
    ///
    /// Meanwhile the client sends nothing else:
    ///
    /// ```compile_fail,E0499
    /// # fn refused(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// let mut parts = client.mac("key", b"").in_parts()?;
    /// client.query([]).send()?;
    /// parts.add(b"more")?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// And the ciphertext of a file would be without its IV and its tag:
    ///
    /// ```compile_fail,E0599
    /// # fn refused(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// client.encrypt("key", b"").in_parts()?.file("data")?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn in_parts(self) -> Result<Parts<'c, O, C>, Error> {
        Ok(Parts {
            client: self.client,
            machine: Machine::new(self.request, self.options)?,
            part_size: PART_SIZE,
        })
    }
}

impl<O: InParts, C> Parts<'_, O, C> {
    /// How many bytes of a file go in each part: 64 KiB unless this says another,
    /// from 16 bytes to 16 MiB; 0 is 64 KiB too. More may be over what the server takes in a message.
    pub fn part_size(mut self, bytes: usize) -> Self {
        self.part_size = if bytes == 0 { PART_SIZE } else { bytes };
        self
    }
}

/// Reads a file in parts.
struct File {
    file: std::fs::File,
    part: Zeroizing<Vec<u8>>,
}

impl File {
    fn open(path: &Path, part_size: usize) -> Result<File, Error> {
        if !PART_SIZES.contains(&part_size) {
            let why = "the size of a part is from 16 bytes to 16 MiB";
            return Err(transport::Error::Configuration(why.into()).into());
        }
        let file = files::open_regular(std::fs::OpenOptions::new().read(true), path, true)
            .map_err(|error| Error::File(format!("{}: {error}", path.display())))?;
        let part = Zeroizing::new(vec![0; part_size]);
        Ok(File { file, part })
    }

    /// The next part; empty at the end.
    fn next(&mut self) -> Result<&[u8], Error> {
        loop {
            match self.file.read(&mut self.part) {
                Ok(length) => return Ok(&self.part[..length]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::File(error.to_string())),
            }
        }
    }
}

impl<O: InParts> Machine<O> {
    /// [`Parts::add`] with this client.
    pub fn add_with(&mut self, client: &mut Client, data: &[u8]) -> Result<O::Piece, Error> {
        let Some((request, after)) = self.add(data)? else {
            return Ok(O::Piece::default());
        };
        let answer = client.send_with(&request, &self.options);
        let answer = self.answered(after, answer)?;
        Ok(answer.map(O::piece).unwrap_or_default())
    }

    /// [`Parts::finish`] with this client.
    pub fn finish_with(&mut self, client: &mut Client) -> Result<O::Response, Error> {
        let (request, after) = self.finish()?;
        let answer = client.send_with(&request, &self.options);
        ended(self.answered(after, answer)?)
    }

    /// Adds a file with this client, from its beginning to its end.
    pub fn add_file_with(
        &mut self,
        client: &mut Client,
        source: &Path,
        part_size: usize,
    ) -> Result<(), Error> {
        let mut file = File::open(source, part_size).map_err(|error| self.unread(error))?;
        loop {
            match file.next() {
                Ok([]) => return Ok(()),
                Ok(part) => drop(self.add_with(client, part)?),
                Err(error) => return Err(self.unread(error)),
            }
        }
    }

    /// Whether it takes nothing more: it was finished, or it failed.
    pub fn ended(&self) -> bool {
        matches!(self.state, State::Closed | State::Finished)
    }

    /// The end of a stream whose file could not be read.
    fn unread(&mut self, error: Error) -> Error {
        self.state = State::Closed;
        match self.began() {
            true => self.stopped(true, error),
            false => error,
        }
    }
}

impl<O: InParts> Parts<'_, O> {
    /// Adds data, of any length. The part before leaves, and what the server gave for
    /// it comes back: often nothing, which is no sign of a failure.
    pub fn add(&mut self, data: &[u8]) -> Result<O::Piece, Error> {
        self.machine.add_with(self.client, data)
    }

    /// Sends the last part, and gives the answer of the operation: what was left of
    /// the output, and the tag and the IV, the signature, the MAC, the digest or
    /// whether it is valid. Those are never missing: if the server gives none, it is
    /// an error.
    pub fn finish(mut self) -> Result<O::Response, Error> {
        self.machine.finish_with(self.client)
    }
}

/// Whether a server that does not take data in parts may refuse the first one with this
/// reason: it does not know a field of it, or what it asks for.
fn may_be_the_parts(reason: Option<&Enumerated<ResultReason>>) -> bool {
    let Some(reason) = reason else {
        return true;
    };
    matches!(
        reason.known(),
        Some(
            ResultReason::InvalidMessage
                | ResultReason::InvalidField
                | ResultReason::OperationNotSupported
                | ResultReason::FeatureNotSupported
                | ResultReason::GeneralFailure
        )
    )
}

/// The last answer, which [`Machine::answered`] always gives.
fn ended<R>(answer: Option<R>) -> Result<R, Error> {
    answer.ok_or(Error::Closed)
}

impl<O: InParts<Piece = ()>> Parts<'_, O> {
    /// Adds a file, from its beginning to its end, and finishes. Not for an *Encrypt*
    /// or a *Decrypt*: an [`Envelope`](crate::envelope::Envelope) is for files.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use kmipkit::protocol::attributes::CryptographicParameters;
    /// use kmipkit::spec::HashingAlgorithm;
    ///
    /// let sha256 = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
    /// let digest = client.hash(sha256, b"").in_parts()?.file("backup.tar")?.data;
    /// # let _ = digest;
    /// # Ok(())
    /// # }
    /// ```
    pub fn file(mut self, source: impl AsRef<Path>) -> Result<O::Response, Error> {
        let (client, size) = (&mut *self.client, self.part_size);
        self.machine.add_file_with(client, source.as_ref(), size)?;
        self.finish()
    }
}

/// A part that is being added: it closes the parts unless it ends well, also if nobody ever
/// polls it. Whoever adds it is then told that it did not go in, and what comes after it
/// would be joined to what came before.
#[cfg(feature = "tokio")]
struct Adding<'a, O: InParts> {
    machine: &'a mut Machine<O>,
    well: bool,
}

#[cfg(feature = "tokio")]
impl<O: InParts> Adding<'_, O> {
    fn ends<T>(mut self, given: Result<T, Error>) -> Result<T, Error> {
        self.well = given.is_ok();
        given
    }
}

#[cfg(feature = "tokio")]
impl<O: InParts> Drop for Adding<'_, O> {
    fn drop(&mut self) {
        if !self.well {
            self.machine.close();
        }
    }
}

#[cfg(feature = "tokio")]
impl<O: InParts> Machine<O> {
    /// [`Parts::add`] with this client. A future that is dropped leaves it closed.
    pub async fn add_async(
        &mut self,
        client: &mut crate::aio::Client,
        data: &[u8],
    ) -> Result<O::Piece, Error> {
        let Some((request, after)) = self.add(data)? else {
            return Ok(O::Piece::default());
        };
        let answer = client.send_with(&request, &self.options).await;
        let answer = self.answered(after, answer)?;
        Ok(answer.map(O::piece).unwrap_or_default())
    }

    /// [`Parts::finish`] with this client.
    pub async fn finish_async(
        &mut self,
        client: &mut crate::aio::Client,
    ) -> Result<O::Response, Error> {
        let (request, after) = self.finish()?;
        let answer = client.send_with(&request, &self.options).await;
        ended(self.answered(after, answer)?)
    }

    /// Adds a file with this client, from its beginning to its end, read on another
    /// thread.
    pub async fn add_file_async(
        &mut self,
        client: &mut crate::aio::Client,
        source: &Path,
        part_size: usize,
    ) -> Result<(), Error> {
        let path = source.to_path_buf();
        let lost = |_| Error::File("the thread that read it ended".into());
        let opened = tokio::task::spawn_blocking(move || File::open(&path, part_size)).await;
        let mut file = opened
            .map_err(lost)
            .flatten()
            .map_err(|error| self.unread(error))?;
        loop {
            let read = tokio::task::spawn_blocking(move || {
                let length = file.next().map(<[u8]>::len);
                (file, length)
            });
            let length;
            (file, length) = read
                .await
                .map_err(lost)
                .map_err(|error| self.unread(error))?;
            match length {
                Ok(0) => return Ok(()),
                Ok(length) => drop(self.add_async(client, &file.part[..length]).await?),
                Err(error) => return Err(self.unread(error)),
            }
        }
    }
}

#[cfg(feature = "tokio")]
impl<O: InParts> Parts<'_, O, crate::aio::Client> {
    /// Adds data, of any length. The part before leaves, and what the server gave for
    /// it comes back: often nothing, which is no sign of a failure. If this future is
    /// dropped before it ends, also before it begins, the parts are closed.
    pub fn add(&mut self, data: &[u8]) -> impl Future<Output = Result<O::Piece, Error>> {
        let client = &mut *self.client;
        let adding = Adding {
            machine: &mut self.machine,
            well: false,
        };
        async move {
            let given = adding.machine.add_async(client, data).await;
            adding.ends(given)
        }
    }

    /// Sends the last part, and gives the answer of the operation: what was left of
    /// the output, and the tag and the IV, the signature, the MAC, the digest or
    /// whether it is valid. Those are never missing: if the server gives none, it is
    /// an error.
    pub async fn finish(mut self) -> Result<O::Response, Error> {
        self.machine.finish_async(self.client).await
    }
}

#[cfg(feature = "tokio")]
impl<O: InParts<Piece = ()>> Parts<'_, O, crate::aio::Client> {
    /// Adds a file, from its beginning to its end, and finishes. It is read on
    /// another thread. Not for an *Encrypt* or a *Decrypt*: an
    /// [`Envelope`](crate::envelope::Envelope) is for files.
    pub async fn file(mut self, source: impl AsRef<Path>) -> Result<O::Response, Error> {
        let (client, size) = (&mut *self.client, self.part_size);
        (self.machine)
            .add_file_async(client, source.as_ref(), size)
            .await?;
        self.finish().await
    }
}
