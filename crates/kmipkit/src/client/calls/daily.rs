//! What programs ask for most, in one call whose answer is read for them: data
//! encrypted and decrypted, an object by its name, a key wrapped with another,
//! and whether a server is ready for the computers that break RSA. The keys that
//! are derived, or that come wrapped, and the certificate of a request are here
//! too, as calls like the others.
//!
//! Each is a request of KMIP (`EncryptRequest::aes_gcm`...) and a function that
//! reads its answer (`EncryptedData::read`...): what every other language does
//! too, behind the C interface.

use super::{Call, for_both_clients};
use crate::client::{Client, Error};
use crate::protocol::attributes::{Attribute, CryptographicParameters, Name};
use crate::protocol::objects::{KeyInformation, KeyValue, ManagedObject};
use crate::protocol::operations::{
    CertifyRequest, DecryptRequest, DecryptResponse, DeriveKeyRequest, EncryptRequest,
    EncryptResponse, GetRequest, ImportRequest, KeyPurpose, KeyWrappingSpecification,
    LocateRequest, LocateResponse, Operation, QueryRequest, QueryResponse, RegisterRequest,
    WrapMode,
};
use crate::protocol::{self, Identifier};
use crate::spec::{
    self, CryptographicAlgorithm, CryptographicUsageMask, EncodingOption, HashingAlgorithm,
    ProfileName, QueryFunction, StorageStatusMask, Tag, WrappingMethod,
};
use crate::transport::tls::TlsDetails;
use crate::{Secret, Version};

/// The nonce and the tag of AES-GCM and of ChaCha20-Poly1305, in bytes.
const NONCE: usize = 12;
const TAG: usize = 16;

/// A [`Call`] whose answer is read: `T` is what [`send`](CallFor::send) returns.
#[must_use = "a call does nothing until it is sent"]
pub struct CallFor<'c, O: Operation, T, C = Client> {
    call: Call<'c, O, C>,
    #[allow(clippy::type_complexity)] // a function of the answer
    read: Box<dyn FnOnce(O::Response) -> Result<T, Error> + Send>,
    #[allow(clippy::type_complexity)] // a function of the request
    check: Option<Box<dyn Fn(&O) -> Result<(), Error> + Send>>,
}

impl<O: Operation, T, C> std::fmt::Debug for CallFor<'_, O, T, C>
where
    O: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("CallFor").field(&self.call.request).finish()
    }
}

impl<'c, O: Operation, T, C> CallFor<'c, O, T, C> {
    pub(super) fn new(
        client: &'c mut C,
        request: O,
        read: impl FnOnce(O::Response) -> Result<T, Error> + Send + 'static,
    ) -> Self {
        CallFor {
            call: Call::new(client, request),
            read: Box::new(read),
            check: None,
        }
    }

    /// Looks at what is sent, last: what [`call`](CallFor::call) changed too.
    fn checked(mut self, check: impl Fn(&O) -> Result<(), Error> + Send + 'static) -> Self {
        self.check = Some(Box::new(check));
        self
    }

    fn look(&self) -> Result<(), Error> {
        let check = self.check.as_ref();
        check.map_or(Ok(()), |check| check(&self.call.request))
    }

    /// Changes the call under this one: its time, its settings or a field of its
    /// request.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// use std::time::Duration;
    ///
    /// let two_seconds = Some(Duration::from_secs(2));
    /// client.find_by_name("backups").call(|call| call.timeout(two_seconds)).send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn call(mut self, change: impl FnOnce(Call<'c, O, C>) -> Call<'c, O, C>) -> Self {
        self.call = change(self.call);
        self
    }
}

impl<O: Operation, T> CallFor<'_, O, T> {
    /// Sends the request, and reads the answer.
    pub fn send(self) -> Result<T, Error> {
        self.look()?;
        (self.read)(self.call.send()?)
    }
}

#[cfg(feature = "tokio")]
impl<O: Operation, T> CallFor<'_, O, T, crate::aio::Client> {
    /// Sends the request, and reads the answer.
    pub async fn send(self) -> Result<T, Error> {
        self.look()?;
        (self.read)(self.call.send().await?)
    }
}

impl<T, C> CallFor<'_, EncryptRequest, T, C> {
    /// Data that goes with the encrypted data without being secret, such as the
    /// number of the customer it is of: it is authenticated and not encrypted. It
    /// is not kept in the [`EncryptedData`]: to decrypt, the program gives it again.
    pub fn additional_data(self, data: impl Into<Vec<u8>>) -> Self {
        self.call(|call| call.additional_data(data))
    }
}

impl<T, C> CallFor<'_, DecryptRequest, T, C> {
    /// The additional data that was given when it was encrypted. If it is not the
    /// same, nothing is decrypted.
    pub fn additional_data(self, data: impl Into<Vec<u8>>) -> Self {
        self.call(|call| call.additional_data(data))
    }
}

fn not_valid(tag: Tag, reason: impl Into<String>) -> protocol::Error {
    protocol::Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    }
}

/// What [`Client::encrypt_aes_gcm`] and [`Client::encrypt_chacha20_poly1305`]
/// give: the encrypted data and all that decrypting it needs, but the additional
/// data if there was any, and which of the two calls it was. None of it is a secret. To
/// keep it, a program stores the four fields as it likes, and makes it again from them
/// with [`new`](EncryptedData::new).
///
/// For files, for data of any size and for what another program has to open, there
/// is [`Envelope`](crate::envelope::Envelope), which has a format of its own.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedData {
    /// The key it was encrypted with.
    pub key: Identifier,
    /// The nonce that the server made, of 12 bytes.
    pub iv: Vec<u8>,
    /// The encrypted data, as long as the data was.
    pub data: Vec<u8>,
    /// The authentication tag, of 16 bytes.
    pub tag: Vec<u8>,
}

impl EncryptedData {
    /// What was stored, to decrypt it: the key, the nonce, the data and the tag.
    pub fn new(
        key: impl Into<Identifier>,
        iv: impl Into<Vec<u8>>,
        data: impl Into<Vec<u8>>,
        tag: impl Into<Vec<u8>>,
    ) -> EncryptedData {
        EncryptedData {
            key: key.into(),
            iv: iv.into(),
            data: data.into(),
            tag: tag.into(),
        }
    }

    /// Whether an answer to *Encrypt* has all that decrypting needs: a nonce of
    /// `iv` bytes, a tag of `tag` and as many bytes of data as were given.
    #[doc(hidden)] // for the C library
    pub fn check_answer(iv: usize, tag: usize, data: usize, given: usize) -> Result<(), Error> {
        let wrong = |tag, what, has, wanted| {
            let rest = match has {
                0 => "without it the encrypted data cannot be decrypted",
                _ => "this takes no other size, and the calls encrypt and decrypt do",
            };
            let why = format!("the server gave {what} of {has} bytes, and it has {wanted}: {rest}");
            Err(Error::InvalidResponse(not_valid(tag, why)))
        };
        match () {
            _ if iv != NONCE => wrong(Tag::IvCounterNonce, "a nonce", iv, NONCE),
            _ if tag != TAG => wrong(Tag::AuthenticatedEncryptionTag, "a tag", tag, TAG),
            _ if data != given => wrong(Tag::Data, "encrypted data", data, given),
            _ => Ok(()),
        }
    }

    /// Whether a nonce and a tag of these sizes are whole: a server might take a
    /// shorter tag, which is easier to guess.
    #[doc(hidden)] // for the C library
    pub fn check_given(iv: usize, tag: usize) -> Result<(), Error> {
        let wrong = |tag, what, has, wanted| {
            let why =
                format!("{what} has {wanted} bytes, and not {has}: give what encrypting gave");
            Err(Error::InvalidRequest(not_valid(tag, why)))
        };
        match () {
            _ if iv != NONCE => wrong(Tag::IvCounterNonce, "the nonce", iv, NONCE),
            _ if tag != TAG => wrong(Tag::AuthenticatedEncryptionTag, "the tag", tag, TAG),
            _ => Ok(()),
        }
    }

    /// Whether what is sent is still what the call with a name of its own says: its
    /// parameters, all in one part, and a nonce of `iv` bytes and a tag of `tag`, or the
    /// nonce of the server if there is no `tag`, which is to encrypt.
    #[doc(hidden)] // for the C library
    pub fn check_sent(
        its: &CryptographicParameters,
        sent: Option<&CryptographicParameters>,
        in_parts: bool,
        iv: usize,
        tag: Option<usize>,
    ) -> Result<(), Error> {
        let wrong = |tag, why: &str| Err(Error::InvalidRequest(not_valid(tag, why)));
        match tag {
            _ if sent != Some(its) => wrong(
                Tag::CryptographicParameters,
                "the Cryptographic Parameters are those of this call: for others, use encrypt or \
                 decrypt",
            ),
            _ if in_parts => wrong(
                Tag::InitIndicator,
                "the data of this call goes in one part: for more, use encrypt or decrypt",
            ),
            None if iv != 0 => wrong(
                Tag::IvCounterNonce,
                "the server makes the nonce of this call: to give one, use encrypt",
            ),
            None => Ok(()),
            Some(tag) => Self::check_given(iv, tag),
        }
    }

    /// Whether an answer to *Decrypt* has as many bytes as the encrypted data.
    #[doc(hidden)] // for the C library
    pub fn check_decrypted(data: usize, encrypted: usize) -> Result<(), Error> {
        if data == encrypted {
            return Ok(());
        }
        let why = format!("the server gave {data} bytes of the {encrypted} that were encrypted");
        Err(Error::InvalidResponse(not_valid(Tag::Data, why)))
    }

    fn read(asked: Identifier, given: usize, answer: EncryptResponse) -> Result<Self, Error> {
        let size = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(0, Vec::len);
        let data = answer.data.unwrap_or_default();
        Self::check_answer(
            size(&answer.iv_counter_nonce),
            size(&answer.authenticated_encryption_tag),
            data.len(),
            given,
        )?;
        Ok(EncryptedData {
            key: answer.unique_identifier.unwrap_or(asked),
            iv: answer.iv_counter_nonce.unwrap_or_default(),
            data: data.to_vec(),
            tag: answer.authenticated_encryption_tag.unwrap_or_default(),
        })
    }

    fn request(&self, parameters: CryptographicParameters) -> Result<DecryptRequest, Error> {
        Self::check_given(self.iv.len(), self.tag.len())?;
        Ok(DecryptRequest {
            unique_identifier: Some(self.key.clone()),
            cryptographic_parameters: Some(parameters),
            data: Some(self.data.clone().into()),
            iv_counter_nonce: Some(self.iv.clone()),
            authenticated_encryption_tag: Some(self.tag.clone()),
            ..DecryptRequest::default()
        })
    }
}

fn decrypted(encrypted: usize, answer: DecryptResponse) -> Result<Secret<Vec<u8>>, Error> {
    let data = answer.data.unwrap_or_default();
    EncryptedData::check_decrypted(data.len(), encrypted)?;
    Ok(data)
}

/// What [`Client::find_by_name`] found: nothing (`all` is empty), one object
/// (`one`), or several, among which the program chooses.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Found {
    /// The object, only if exactly one has the name. `None` is not that there is
    /// none: that is an empty `all`.
    pub one: Option<Identifier>,
    /// Every object that the server gave. A server may have more than it gives, and
    /// then `one` is `None` too.
    pub all: Vec<Identifier>,
}

impl Found {
    /// Whether `given` identifiers are the only object there is, from the *Located
    /// Items* of the answer.
    #[doc(hidden)] // for the C library
    pub fn is_one(given: usize, located: Option<i32>) -> Result<bool, Error> {
        match located {
            Some(located) if given == 0 && located > 0 => {
                let why = format!("the server says that it found {located} and gives none");
                let error = not_valid(Tag::LocatedItems, why);
                Err(Error::InvalidResponse(error))
            }
            located => Ok(given == 1 && located.is_none_or(|located| located <= 1)),
        }
    }

    fn read(answer: LocateResponse) -> Result<Found, Error> {
        let all = answer.unique_identifiers;
        let one = Self::is_one(all.len(), answer.located_items)?;
        Ok(Found {
            one: all.first().filter(|_| one).cloned(),
            all,
        })
    }
}

impl LocateRequest {
    /// Everything named `name`, of any type, on-line or archived.
    pub fn by_name(name: impl Into<String>) -> LocateRequest {
        LocateRequest {
            maximum_items: None,
            offset_items: None,
            storage_status_mask: Some(
                StorageStatusMask::ON_LINE_STORAGE | StorageStatusMask::ARCHIVAL_STORAGE,
            ),
            object_group_member: None,
            object_class_mask: None,
            attributes: vec![Attribute::Name(Name::new(name))],
        }
    }
}

impl GetRequest {
    /// The key `unique_identifier` wrapped with `wrapping_key`, alone (*No
    /// Encoding*), as `how` says.
    pub fn wrapped(
        unique_identifier: impl Into<Identifier>,
        wrapping_key: impl Into<Identifier>,
        how: WrapMode,
    ) -> GetRequest {
        GetRequest {
            unique_identifier: Some(unique_identifier.into()),
            key_wrapping_specification: Some(KeyWrappingSpecification {
                wrapping_method: WrappingMethod::Encrypt.into(),
                encryption_key_information: Some(KeyInformation {
                    unique_identifier: wrapping_key.into(),
                    cryptographic_parameters: how.parameters(),
                }),
                mac_signature_key_information: None,
                attribute_names: Vec::new(),
                encoding_option: Some(EncodingOption::NoEncoding.into()),
            }),
            ..GetRequest::default()
        }
    }
}

impl ManagedObject {
    /// The bytes of a key that came wrapped alone with the key `wrapping_key`, as
    /// [`GetRequest::wrapped`] asks for it. Fails with
    /// [`Error::InvalidResponse`] if it is in clear, or if the server says that it
    /// wrapped it another way or with another key.
    pub fn wrapped_key(&self, wrapping_key: &Identifier, how: WrapMode) -> Result<Vec<u8>, Error> {
        let wrong = |why: String| Error::InvalidResponse(not_valid(Tag::KeyWrappingData, why));
        let block = self.key_block();
        let (Some(KeyValue::Wrapped(bytes)), Some(done)) = (
            block.and_then(|block| block.key_value.as_ref()),
            block.and_then(|block| block.key_wrapping_data.as_ref()),
        ) else {
            let inside = block.is_some_and(|block| block.key_wrapping_data.is_some());
            return Err(wrong(if inside {
                "the server says that it wrapped the key, and gives it inside a structure and not \
                 alone: it is not given"
                    .into()
            } else {
                "the server gave the key without wrapping it, and it is not given".into()
            }));
        };
        if done.wrapping_method != WrappingMethod::Encrypt
            || done
                .encoding_option
                .is_none_or(|option| option != EncodingOption::NoEncoding)
        {
            return Err(wrong(
                "the server does not say that it wrapped the key alone (Wrapping Method Encrypt, \
                 Encoding Option No Encoding)"
                    .into(),
            ));
        }
        let used = done.encryption_key_information.as_ref();
        let mode = |its: &CryptographicParameters| its.block_cipher_mode;
        let said = used.and_then(|used| used.cryptographic_parameters.as_ref());
        // Who opens it as it was asked for would not find the key.
        if let (Some(said), Some(asked)) = (said, how.parameters().as_ref()) {
            let another = |said: String, asked: String| {
                Err(wrong(format!(
                    "the server says that it wrapped the key with {said}, and not with {asked}"
                )))
            };
            let of = |its: &CryptographicParameters| its.cryptographic_algorithm;
            if let (Some(said), Some(asked)) = (of(said), of(asked))
                && said != asked
            {
                return another(said.to_string(), asked.to_string());
            }
            if let (Some(said), Some(asked)) = (mode(said), mode(asked))
                && said != asked
            {
                return another(said.to_string(), asked.to_string());
            }
        }
        let used = used.map(|used| &used.unique_identifier);
        // A Name is of the program: what it answers with is not compared.
        let named = matches!(wrapping_key, Identifier::Name(_));
        match used {
            Some(used) if named || used.is(&wrapping_key.to_string()) => Ok(bytes.to_vec()),
            Some(used) => Err(wrong(format!(
                "the server says that it wrapped the key with {used}, and not with {wrapping_key}"
            ))),
            None => Err(wrong(
                "the server does not say with which key it wrapped it".into(),
            )),
        }
    }
}

/// Whether a server is ready for post-quantum cryptography, as far as it says so
/// ([`Client::post_quantum_readiness`]). `None` is that it is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PostQuantumReadiness {
    /// All of the three that follow: `Some(false)` if one is not, and `None` if one
    /// is not known and none is `Some(false)`.
    pub ready: Option<bool>,
    /// Whether this connection agreed on its keys with a post-quantum group: what
    /// goes through it now is safe from who records it to open it later.
    pub connection: Option<bool>,
    /// Whether the server says that it is quantum safe: its *Quantum Safe
    /// Capability*, or the profile *Quantum Safe Server*.
    pub server: Option<bool>,
    /// Whether it can agree on a secret with ML-KEM and the like: *Encapsulate* and
    /// *Decapsulate*. It is not known in KMIP 2.0 and 2.1, which do not have them: the
    /// server may, in 3.0.
    pub encapsulation: Option<bool>,
    /// The same in plain words, for people.
    pub explanation: String,
}

impl QueryRequest {
    /// What [`PostQuantumReadiness`] is read from.
    fn post_quantum() -> QueryRequest {
        let functions = [
            QueryFunction::QueryOperations,
            QueryFunction::QueryProfiles,
            QueryFunction::QueryCapabilities,
        ];
        QueryRequest {
            query_functions: functions.map(Into::into).into(),
            object_groups: None,
        }
    }
}

impl PostQuantumReadiness {
    fn read(answer: &QueryResponse, tls: Option<&TlsDetails>, version: Version) -> Self {
        let (connection, of_connection) = match tls {
            None => (
                None,
                "It is not known how this connection agreed on its keys".to_string(),
            ),
            Some(tls) => match tls.group.as_deref() {
                Some(group) if group.to_ascii_uppercase().contains("MLKEM") => (
                    Some(true),
                    format!(
                        "This connection agreed on its keys with {group}, which is post-quantum"
                    ),
                ),
                // A number: a group that this library does not know.
                Some(group) if group.starts_with("0x") => (
                    None,
                    format!(
                        "This connection agreed on its keys with the group {group}, which is not known here"
                    ),
                ),
                Some(group) => (
                    Some(false),
                    format!(
                        "This connection agreed on its keys with {group}, which is not post-quantum"
                    ),
                ),
                // TLS 1.2 without a group: RSA or finite fields. In 1.3 there is
                // always one, and it was not read.
                None if tls.version == "TLSv1.3" => (
                    None,
                    "It is not known with which group this connection agreed on its keys".into(),
                ),
                None => (
                    Some(false),
                    format!(
                        "This connection uses {}, without a post-quantum group",
                        tls.version
                    ),
                ),
            },
        };
        let capability = (answer.capability_information.iter())
            .find_map(|information| information.quantum_safe_capability);
        let profile = (answer.profile_information.iter())
            .any(|profile| profile.profile_name == ProfileName::QuantumSafeServer);
        let server = capability.or(profile.then_some(true));
        let of_server = match server {
            Some(true) => "The server says that it is quantum safe",
            Some(false) => "The server says that it is not quantum safe",
            None => "The server does not say whether it is quantum safe",
        };
        let has = |operation: spec::Operation| answer.operations.contains(&operation.into());
        let (encapsulation, of_encapsulation) = if version < Version::V3_0 {
            (
                None,
                format!(
                    "KMIP {version}, which this connection speaks, has no Encapsulate: it is of KMIP 3.0"
                ),
            )
        } else if answer.operations.is_empty() {
            (
                None,
                "The server does not say which operations it has".into(),
            )
        } else if has(spec::Operation::Encapsulate) && has(spec::Operation::Decapsulate) {
            (
                Some(true),
                "The server has Encapsulate and Decapsulate; with which algorithms, KMIP does not let it say".into(),
            )
        } else {
            (
                Some(false),
                "The server does not have Encapsulate and Decapsulate".into(),
            )
        };
        let all = [connection, server, encapsulation];
        let ready = if all.contains(&Some(false)) {
            Some(false)
        } else {
            all.iter().all(Option::is_some).then_some(true)
        };
        let said = match ready {
            Some(true) => "Ready for post-quantum",
            Some(false) => "Not ready for post-quantum",
            None => "Not known whether it is ready for post-quantum",
        };
        PostQuantumReadiness {
            ready,
            connection,
            server,
            encapsulation,
            explanation: format!("{said}. {of_connection}. {of_server}. {of_encapsulation}."),
        }
    }
}

impl std::fmt::Display for PostQuantumReadiness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.explanation)
    }
}

impl Client {
    /// Whether the server is ready for post-quantum cryptography: what it says in
    /// *Query*, and what TLS agreed on for this connection. What the server does not
    /// say is not known, and the answer says so. A refusal of *Query* is an error.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// let readiness = client.post_quantum_readiness()?;
    /// println!("{readiness}");
    /// if readiness.ready != Some(true) {
    ///     // Ask who runs the server, or connect with a post-quantum group.
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn post_quantum_readiness(&mut self) -> Result<PostQuantumReadiness, Error> {
        let answer = self.send(&QueryRequest::post_quantum())?;
        let tls = self.tls_details();
        Ok(PostQuantumReadiness::read(
            &answer,
            tls.as_ref(),
            self.version(),
        ))
    }
}

#[cfg(feature = "tokio")]
impl crate::aio::Client {
    /// Whether the server is ready for post-quantum cryptography, as
    /// [`Client::post_quantum_readiness`].
    pub async fn post_quantum_readiness(&mut self) -> Result<PostQuantumReadiness, Error> {
        let answer = self.send(&QueryRequest::post_quantum()).await?;
        let tls = self.tls_details();
        Ok(PostQuantumReadiness::read(
            &answer,
            tls.as_ref(),
            self.version(),
        ))
    }
}

for_both_clients! {
    /// Encrypts `data` with an AES key of the server, with AES-GCM. The server
    /// makes the nonce, and the answer has all that
    /// [`decrypt_aes_gcm`](Self::decrypt_aes_gcm) needs.
    ///
    /// The data goes to the server, so it is of what fits in a message; and a key is
    /// for less than 2^32 of them (NIST SP 800-38D). For more, for files and for what
    /// another program opens, use [`Envelope`](crate::envelope::Envelope).
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, key: &str) -> Result<(), kmipkit::Error> {
    /// let encrypted = client.encrypt_aes_gcm(key, b"4111 1111 1111 1111").send()?;
    /// let card = client.decrypt_aes_gcm(&encrypted)?.send()?;
    /// assert_eq!(*card, b"4111 1111 1111 1111");
    /// # Ok(())
    /// # }
    /// ```
    pub fn encrypt_aes_gcm(
        &mut self,
        key: impl Into<Identifier>,
        data: impl Into<Secret<Vec<u8>>>,
    ) -> CallFor<'_, EncryptRequest, EncryptedData, Self> {
        encrypt(self, key.into(), data.into(), CryptographicParameters::aes_gcm(true))
    }

    /// Decrypts what [`encrypt_aes_gcm`](Self::encrypt_aes_gcm) gave. If the key,
    /// the data, its nonce, its tag or the additional data are not the same, the
    /// server refuses, and nothing is given.
    ///
    /// Fails before it sends anything if the nonce is not of 12 bytes or the tag not
    /// of 16.
    pub fn decrypt_aes_gcm(
        &mut self,
        encrypted: &EncryptedData,
    ) -> Result<CallFor<'_, DecryptRequest, Secret<Vec<u8>>, Self>, Error> {
        decrypt(self, encrypted, CryptographicParameters::aes_gcm(false))
    }

    /// [`encrypt_aes_gcm`](Self::encrypt_aes_gcm) with a ChaCha20-Poly1305 key (RFC
    /// 8439). For a server that makes its nonces at random, 96 bits, a key is for
    /// less than 2^32 messages too.
    pub fn encrypt_chacha20_poly1305(
        &mut self,
        key: impl Into<Identifier>,
        data: impl Into<Secret<Vec<u8>>>,
    ) -> CallFor<'_, EncryptRequest, EncryptedData, Self> {
        let parameters = CryptographicParameters::chacha20_poly1305(true);
        encrypt(self, key.into(), data.into(), parameters)
    }

    /// Decrypts what [`encrypt_chacha20_poly1305`](Self::encrypt_chacha20_poly1305)
    /// gave, as [`decrypt_aes_gcm`](Self::decrypt_aes_gcm) does.
    pub fn decrypt_chacha20_poly1305(
        &mut self,
        encrypted: &EncryptedData,
    ) -> Result<CallFor<'_, DecryptRequest, Secret<Vec<u8>>, Self>, Error> {
        decrypt(self, encrypted, CryptographicParameters::chacha20_poly1305(false))
    }

    /// Finds the object with a name: none, one or several, told apart. It looks at
    /// every type of object, on-line and archived: a certificate or a key of a pair
    /// may have the same name as a key. A server may keep the first of several to
    /// itself only by saying how many there are, which is read too.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// let found = client.find_by_name("backups").send()?;
    /// match found.one {
    ///     Some(key) => println!("{key}"),
    ///     None if found.all.is_empty() => println!("nothing has that name"),
    ///     None => println!("several have it: {:?}", found.all),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn find_by_name(
        &mut self,
        name: impl Into<String>,
    ) -> CallFor<'_, LocateRequest, Found, Self> {
        CallFor::new(self, LocateRequest::by_name(name), Found::read)
    }

    /// Reads a key wrapped with another, `wrapping_key`, which the server has: the
    /// bytes of the key, wrapped alone. The key in clear never leaves the server, and
    /// is not given if it does.
    ///
    /// `how` is [`WrapMode::Padded`] if it is not said, which is what a key made to wrap
    /// has. A server refuses a way that the wrapping key does not say in its
    /// *Cryptographic Parameters*. If it says that it wrapped the key another way, the
    /// key is not given.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, key: &str) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::WithAttributes;
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let wrapping_key = client
    ///     .create_aes_key(256, KeyPurpose::Wrap)?
    ///     .active()
    ///     .send()?
    ///     .unique_identifier;
    /// let wrapped = client.get_wrapped_key(key, wrapping_key, None).send()?;
    /// # let _ = wrapped;
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_wrapped_key(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        wrapping_key: impl Into<Identifier>,
        how: Option<WrapMode>,
    ) -> CallFor<'_, GetRequest, Vec<u8>, Self> {
        let (with, how) = (wrapping_key.into(), how.unwrap_or_default());
        let request = GetRequest::wrapped(unique_identifier, with.clone(), how);
        CallFor::new(self, request, move |answer| answer.object.wrapped_key(&with, how))
    }

    /// *Register*: stores a symmetric key that came wrapped with another, which the
    /// server has as `wrapping_key`: what
    /// [`get_wrapped_key`](Self::get_wrapped_key) gives, or another program
    /// ([`RegisterRequest::wrapped_key`]). `how` is the same as there.
    ///
    /// The key is *Pre-Active*, and does nothing until it is activated: `.active()` makes
    /// it ready to use in this one request.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn register_wrapped_key(
        &mut self,
        algorithm: CryptographicAlgorithm,
        length: i32,
        wrapped: impl Into<Vec<u8>>,
        wrapping_key: impl Into<Identifier>,
        usage: CryptographicUsageMask,
        how: Option<WrapMode>,
    ) -> Result<Call<'_, RegisterRequest, Self>, Error> {
        let how = how.unwrap_or_default();
        let made =
            RegisterRequest::wrapped_key(algorithm, length, wrapped, wrapping_key, usage, how)?;
        Ok(Call::new(self, made))
    }

    /// *Import*: the same as [`register_wrapped_key`](Self::register_wrapped_key),
    /// with the identifier that the key has to have. The server unwraps it before it
    /// stores it ([`ImportRequest::wrapped_key`]). More servers take the *Register*.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    #[allow(clippy::too_many_arguments)] // those of the register, and the identifier
    pub fn import_wrapped_key(
        &mut self,
        unique_identifier: impl Into<Identifier>,
        algorithm: CryptographicAlgorithm,
        length: i32,
        wrapped: impl Into<Vec<u8>>,
        wrapping_key: impl Into<Identifier>,
        usage: CryptographicUsageMask,
        how: Option<WrapMode>,
    ) -> Result<Call<'_, ImportRequest, Self>, Error> {
        let made = ImportRequest::wrapped_key(
            unique_identifier, algorithm, length, wrapped, wrapping_key, usage,
            how.unwrap_or_default(),
        )?;
        Ok(Call::new(self, made))
    }

    /// *Derive Key*: an AES key for `purpose`, derived with HKDF from another key or
    /// secret of the server, which has to be for *Derive Key*
    /// ([`DeriveKeyRequest::aes_hkdf`]). The hash is SHA-256 if it is not said. Each use
    /// needs an `info` of its own: `purpose` is not part of what is derived.
    ///
    /// The key is *Pre-Active*, and does nothing until it is activated: `.active()` makes
    /// it ready to use in this one request.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, secret: &str) -> Result<(), kmipkit::Error> {
    /// use kmipkit::client::WithAttributes;
    /// use kmipkit::protocol::operations::KeyPurpose;
    ///
    /// let salt = b"kept with the data";
    /// let key = client
    ///     .derive_aes_key_hkdf(secret, 256, KeyPurpose::Encrypt, salt, b"invoices", None)?
    ///     .extractable(false)
    ///     .active()
    ///     .send()?;
    /// # let _ = key;
    /// # Ok(())
    /// # }
    /// ```
    pub fn derive_aes_key_hkdf(
        &mut self,
        from: impl Into<Identifier>,
        length: i32,
        purpose: KeyPurpose,
        salt: impl Into<Vec<u8>>,
        info: impl Into<Vec<u8>>,
        hash: Option<HashingAlgorithm>,
    ) -> Result<Call<'_, DeriveKeyRequest, Self>, Error> {
        let made = DeriveKeyRequest::aes_hkdf(from, length, purpose, salt, info, hash);
        Ok(Call::new(self, made.map_err(Error::InvalidRequest)?))
    }

    /// *Derive Key*: an AES key for `purpose`, derived with PBKDF2 from a password
    /// that the server has as a *Secret Data* for *Derive Key*, with a salt of 16
    /// bytes or more ([`DeriveKeyRequest::aes_pbkdf2`]). It is 600,000 iterations if
    /// they are not said, and SHA-256.
    ///
    /// The key is *Pre-Active*, and does nothing until it is activated: `.active()` makes
    /// it ready to use in this one request.
    ///
    /// > **Warning**: with fewer iterations a password is guessed sooner. Say another
    /// > number only for a key that was derived with it.
    ///
    /// The server decides whether the key may be taken out of it; `.sensitive(true)`
    /// lets it out only wrapped, and `.extractable(false)` never.
    pub fn derive_aes_key_pbkdf2(
        &mut self,
        password: impl Into<Identifier>,
        length: i32,
        purpose: KeyPurpose,
        salt: impl Into<Vec<u8>>,
        iterations: Option<i32>,
        hash: Option<HashingAlgorithm>,
    ) -> Result<Call<'_, DeriveKeyRequest, Self>, Error> {
        let made = DeriveKeyRequest::aes_pbkdf2(password, length, purpose, salt, iterations, hash);
        Ok(Call::new(self, made.map_err(Error::InvalidRequest)?))
    }

    /// *Certify*: a certificate for a certificate request (CSR) that a file has in
    /// PEM or DER ([`CertifyRequest::csr`]). The answer has the identifier of the
    /// certificate, which [`get`](Self::get) gives and
    /// [`ManagedObject::to_pem`] writes.
    ///
    /// The server signs with the authority that it has. Those that have several, or none
    /// of their own, take it from a link of the new certificate to that of the authority. If
    /// one asks for its private key too, that is a *Private Key Link*, which others refuse.
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client, csr: &[u8], authority: &str)
    /// #     -> Result<(), Box<dyn std::error::Error>> {
    /// use kmipkit::client::WithAttributes;
    /// use kmipkit::protocol::attributes::Link;
    /// use kmipkit::spec::LinkType;
    ///
    /// let version = client.version();
    /// let certificate = client
    ///     .certify_csr(csr)?
    ///     .attribute(Link::new(LinkType::CertificateLink, authority).to_attribute(version)?)
    ///     .send()?
    ///     .unique_identifier;
    /// # let _ = certificate;
    /// # Ok(())
    /// # }
    /// ```
    pub fn certify_csr(&mut self, csr: &[u8]) -> Result<Call<'_, CertifyRequest, Self>, Error> {
        Ok(Call::new(self, CertifyRequest::csr(csr)?))
    }
}

fn encrypt<C>(
    client: &mut C,
    key: Identifier,
    data: Secret<Vec<u8>>,
    parameters: CryptographicParameters,
) -> CallFor<'_, EncryptRequest, EncryptedData, C> {
    let given = data.len();
    let its = parameters.clone();
    let request = EncryptRequest {
        unique_identifier: Some(key.clone()),
        cryptographic_parameters: Some(parameters),
        data: Some(data.into()),
        ..EncryptRequest::default()
    };
    CallFor::new(client, request, move |answer| {
        EncryptedData::read(key, given, answer)
    })
    .checked(move |sent| {
        let in_parts = sent.init_indicator.is_some()
            || sent.final_indicator.is_some()
            || sent.correlation_value.is_some();
        let iv = sent.iv_counter_nonce.as_ref().map_or(0, Vec::len);
        let parameters = sent.cryptographic_parameters.as_ref();
        EncryptedData::check_sent(&its, parameters, in_parts, iv, None)
    })
}

fn decrypt<'c, C>(
    client: &'c mut C,
    encrypted: &EncryptedData,
    parameters: CryptographicParameters,
) -> Result<CallFor<'c, DecryptRequest, Secret<Vec<u8>>, C>, Error> {
    let size = encrypted.data.len();
    let its = parameters.clone();
    let request = encrypted.request(parameters)?;
    let call = CallFor::new(client, request, move |answer| decrypted(size, answer));
    Ok(call.checked(move |sent| {
        let in_parts = sent.init_indicator.is_some()
            || sent.final_indicator.is_some()
            || sent.correlation_value.is_some();
        let size = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(0, Vec::len);
        let (iv, tag) = (
            size(&sent.iv_counter_nonce),
            size(&sent.authenticated_encryption_tag),
        );
        let parameters = sent.cryptographic_parameters.as_ref();
        EncryptedData::check_sent(&its, parameters, in_parts, iv, Some(tag))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::operations::CapabilityInformation;

    /// The answer of a server that says of itself `safe`, and that it has `operations`.
    fn answer(safe: Option<bool>, operations: &[spec::Operation]) -> QueryResponse {
        QueryResponse {
            operations: operations.iter().map(|each| (*each).into()).collect(),
            capability_information: vec![CapabilityInformation {
                quantum_safe_capability: safe,
                ..CapabilityInformation::default()
            }],
            ..QueryResponse::default()
        }
    }

    #[test]
    fn a_key_wrapped_inside_a_structure_is_not_said_to_be_in_clear() {
        use crate::protocol::objects::{KeyBlock, KeyWrappingData};
        let mut block = KeyBlock::raw(vec![7; 24], CryptographicAlgorithm::Aes, 128);
        let said = |block: &KeyBlock| {
            let object = ManagedObject::SymmetricKey(block.clone());
            let made = object.wrapped_key(&"kek".into(), WrapMode::Padded);
            made.unwrap_err().to_string()
        };
        assert!(said(&block).contains("without wrapping it"));
        block.key_wrapping_data = Some(KeyWrappingData {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: None,
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        });
        assert!(said(&block).contains("inside a structure"));
    }

    #[test]
    fn a_server_is_ready_only_if_the_three_are_known_and_yes() {
        use spec::Operation::{Decapsulate, Encapsulate, Get};
        let tls = |group: &str| TlsDetails {
            version: "TLSv1.3".into(),
            cipher_suite: None,
            group: Some(group.into()),
        };
        let (hybrid, classic) = (tls("X25519MLKEM768"), tls("secp256r1"));
        let both = [Encapsulate, Decapsulate];
        let (new, old) = (Version::V3_0, Version::V2_1);
        for (group, safe, operations, version, ready) in [
            (Some(&hybrid), Some(true), &both[..], new, Some(true)),
            (Some(&hybrid), None, &both, new, None),
            (Some(&hybrid), Some(true), &[], new, None),
            (Some(&hybrid), Some(true), &[Get], old, None),
            (None, Some(true), &both, new, None),
            (
                Some(&hybrid),
                Some(true),
                &[Get, Encapsulate],
                new,
                Some(false),
            ),
            (Some(&hybrid), Some(false), &both, new, Some(false)),
            (Some(&classic), None, &both, new, Some(false)),
        ] {
            let said = PostQuantumReadiness::read(&answer(safe, operations), group, version);
            assert_eq!(said.ready, ready, "{}", said.explanation);
            let start = match ready {
                Some(true) => "Ready for",
                Some(false) => "Not ready for",
                None => "Not known whether",
            };
            assert!(said.explanation.starts_with(start), "{}", said.explanation);
        }
    }
}
