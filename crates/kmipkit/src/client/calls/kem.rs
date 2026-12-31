//! An AES key that two sides have from a KEM (ML-KEM): a convenience of this library over
//! *Encapsulate* or *Decapsulate* and *Derive Key*, not an operation of KMIP.
//!
//! The flow is written once, for both clients (`Sends`). What it makes, and how it is taken
//! away, is of `flow::Temporaries`.

use std::time::{SystemTime, UNIX_EPOCH};

use super::{for_both_clients, of_several};
use crate::client::flow::{Sends, Temporaries, names_one, now, once, reading, state_of};
use crate::client::{CallOptions, Client, Error, Interrupted, Left, may_have_been_done};
use crate::protocol::attributes::{Attribute, CryptographicParameters};
use crate::protocol::operations::{
    ActivateRequest, DecapsulateRequest, DerivationParameters, DeriveKeyRequest,
    EncapsulateRequest, GetAttributesRequest, GetAttributesResponse, Payload,
};
use crate::protocol::{self, Enumerated, Identifier};
use crate::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DerivationMethod, HashingAlgorithm,
    KemAlgorithm, Mask as _, ObjectType, Operation, ResultReason, State, Tag,
};
use crate::{Secret, Version};

/// How long the ciphertexts of ML-KEM-512, ML-KEM-768 and ML-KEM-1024 are (FIPS 203).
const CIPHERTEXTS: [usize; 3] = [768, 1088, 1568];
const HOUR: i64 = 60 * 60;

/// What is read of the secret and of the key, besides their name, type and state.
const READS: &[Tag] = &[
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::Sensitive,
    Tag::Extractable,
    Tag::DeactivationDate,
];

/// An AES key that the other side can make too, and how: what
/// [`Client::encapsulate_aes_key`] and [`Client::decapsulate_aes_key`] give.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SharedKey {
    /// The AES key, *Active* and in the server. It is not *Extractable*. Its name is
    /// random: give it another with *Modify Attribute*.
    pub key: Identifier,
    /// What the other side needs to make the same key: it is no secret. Empty for who
    /// received it.
    pub encapsulated: Vec<u8>,
    /// The key of the KEM that was used, by its identifier.
    pub kem_key: Identifier,
    /// The shared secret, if it could not be destroyed. Whoever may use it can derive
    /// this key again: destroy it. Empty: nothing was left.
    pub left: Vec<Left>,
}

/// An AES key to be made from a KEM: refine it, then [`send`](AesKeyFromKem::send) it.
#[derive(Debug)]
#[must_use = "it does nothing until it is sent"]
pub struct AesKeyFromKem<'c, C = Client> {
    client: &'c mut C,
    kem_key: Identifier,
    asked: Asked,
}

/// What the program said, but with which key.
#[derive(Debug)]
struct Asked {
    /// What came from the other side; `None`, it is made here.
    encapsulated: Option<Secret<Vec<u8>>>,
    bits: i32,
    information: Vec<u8>,
    usage: CryptographicUsageMask,
    options: CallOptions,
}

impl<'c, C> AesKeyFromKem<'c, C> {
    /// What the key may be used for: *Encrypt* and *Decrypt* if this is not called.
    pub fn usage(mut self, usage: CryptographicUsageMask) -> Self {
        self.asked.usage = usage;
        self
    }

    /// What each request is sent with: settings, a time limit and fields of the header.
    /// What is of one request alone is refused.
    pub fn options(mut self, options: CallOptions) -> Self {
        self.asked.options = options;
        self
    }
}

impl AesKeyFromKem<'_, Client> {
    /// Sends the requests, and gives the key.
    pub fn send(self) -> Result<SharedKey, Error> {
        let before = self.client.core.sent;
        let made = now(agreed(self.client, self.kem_key, &self.asked));
        made.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

#[cfg(feature = "tokio")]
impl AesKeyFromKem<'_, crate::aio::Client> {
    /// Sends the requests, and gives the key.
    ///
    /// **A future that is dropped before its end leaves in the server what it had made**:
    /// the secret, which whoever may use it can derive the key from, and the key. The log
    /// says their names, which begin with `kmipkit-kem-`: look for them with *Locate* and
    /// destroy them. The secret ends by itself in a day, if the server keeps its
    /// *Deactivation Date*. To put a limit to the call, give a time limit to each request
    /// ([`options`](Self::options)) and let it end.
    pub async fn send(self) -> Result<SharedKey, Error> {
        let before = self.client.core.sent;
        let made = agreed(self.client, self.kem_key, &self.asked).await;
        made.map_err(|error| error.having_sent(self.client.core.sent != before))
    }
}

for_both_clients! {
    /// Makes a secret for the holder of the private key of `public_key`, an ML-KEM key of
    /// the server, and derives from it an AES key of `bits` (128, 192 or 256) that stays in
    /// the server. The other side makes the same key from
    /// [`encapsulated`](SharedKey::encapsulated) with
    /// [`decapsulate_aes_key`](Client::decapsulate_aes_key) and the same `information`: a
    /// text that says what the key is for, not empty, and no secret. KMIP 3.0.
    ///
    /// **Nothing says who the other side is.** Anyone with the public key can do this, and
    /// bytes that were changed on the way give another key and no error (FIPS 203): it is
    /// seen when the first message does not open. The pair needs the usage *Key
    /// Agreement*, which
    /// [`create_key_pair_of`](Client::create_key_pair_of) gives. **It was only tried on
    /// test servers.**
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// let sent = client.encapsulate_aes_key("their-public-key", 256, b"orders, 2027").send()?;
    /// // Send them sent.encapsulated, and what sent.key encrypts.
    /// # let _ = sent;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// It sends, each in a message of its own: *Encapsulate*; *Get Attributes* of the
    /// secret; *Derive Key* with HKDF and SHA-256, the information as its *Derivation Data*
    /// and no *Salt*; *Get Attributes* of the key; and *Deactivate* and *Destroy* of the
    /// secret. Both are made *Sensitive* and not *Extractable*, and if the server does not
    /// say so of either, it is an error and both are destroyed.
    ///
    /// A failure after the first request is [`Error::Interrupted`], which says what was left
    /// in the server. A secret that could not be destroyed when the key is good is no
    /// error: it is in [`left`](SharedKey::left). From 2.0.0 on.
    pub fn encapsulate_aes_key(
        &mut self,
        public_key: impl Into<Identifier>,
        bits: i32,
        information: impl Into<Vec<u8>>,
    ) -> AesKeyFromKem<'_, Self> {
        AesKeyFromKem {
            client: self,
            kem_key: public_key.into(),
            asked: Asked {
                encapsulated: None,
                bits,
                information: information.into(),
                usage: CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT,
                options: CallOptions::new(),
            },
        }
    }

    /// Makes, with an ML-KEM private key of the server, the AES key of who sent
    /// `encapsulated`: [`encapsulate_aes_key`](Client::encapsulate_aes_key) says how, with
    /// *Decapsulate*. `bits` and `information` have to be the same. KMIP 3.0. From 2.0.0
    /// on.
    pub fn decapsulate_aes_key(
        &mut self,
        private_key: impl Into<Identifier>,
        encapsulated: impl Into<Vec<u8>>,
        bits: i32,
        information: impl Into<Vec<u8>>,
    ) -> AesKeyFromKem<'_, Self> {
        let mut call = self.encapsulate_aes_key(private_key, bits, information);
        call.asked.encapsulated = Some(encapsulated.into().into());
        call
    }
}

fn refused(tag: Tag, reason: &str) -> Error {
    Error::InvalidRequest(protocol::Error::Invalid {
        tag: tag.into(),
        reason: reason.into(),
    })
}

fn wrong(what: impl Into<String>) -> Error {
    Error::UnexpectedResponse(what.into())
}

fn mlkem() -> CryptographicParameters {
    CryptographicParameters::new().kem_algorithm(KemAlgorithm::Mlkem)
}

impl Asked {
    /// What is known before anything is sent.
    fn check(&self, kem_key: &Identifier, version: Version) -> Result<(), Error> {
        of_several(&self.options)?;
        kem_key.outside_a_batch().map_err(Error::InvalidRequest)?;
        // In KMIP 2.x, what it says of the operation.
        let request = encapsulate(kem_key, Vec::new());
        request.encode(version).map_err(Error::InvalidRequest)?;
        if !matches!(self.bits, 128 | 192 | 256) {
            let reason = "an AES key has 128, 192 or 256 bits";
            return Err(refused(Tag::CryptographicLength, reason));
        }
        if self.information.is_empty() {
            return Err(refused(
                Tag::DerivationData,
                "the information is empty: it says what the key is for, and keeps apart the keys \
                 of two uses",
            ));
        }
        if self.usage.is_empty() {
            let reason = "the usage says what the key may be used for";
            return Err(refused(Tag::CryptographicUsageMask, reason));
        }
        match &self.encapsulated {
            Some(given) if !CIPHERTEXTS.contains(&given.len()) => Err(refused(
                Tag::Data,
                "the encapsulated bytes are not of ML-KEM: they are 768, 1088 or 1568",
            )),
            _ => Ok(()),
        }
    }

    fn derive(&self, secret: &Identifier, name: &str, now: i64) -> DeriveKeyRequest {
        let mut asked = vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(self.bits),
        ];
        asked.extend(attributes(name, self.usage, now));
        let hash = CryptographicParameters::new().hashing_algorithm(HashingAlgorithm::Sha256);
        DeriveKeyRequest {
            object_type: ObjectType::SymmetricKey.into(),
            unique_identifiers: vec![secret.clone()],
            derivation_method: DerivationMethod::Hkdf.into(),
            derivation_parameters: DerivationParameters {
                cryptographic_parameters: Some(hash),
                derivation_data: vec![self.information.clone().into()],
                ..DerivationParameters::default()
            },
            attributes: asked,
        }
    }

    /// Whether the key is the one that was asked for: what is not said is not.
    fn is_the_key(&self, read: &GetAttributesResponse) -> Result<(), String> {
        let (mut algorithm, mut bits, mut usage) = (None, None, None);
        for attribute in &read.attributes {
            match attribute {
                Attribute::CryptographicAlgorithm(of) => algorithm = Some(*of),
                Attribute::CryptographicLength(of) => bits = Some(*of),
                Attribute::CryptographicUsageMask(of) => usage = Some(*of),
                _ => {}
            }
        }
        let aes = CryptographicAlgorithm::Aes.into();
        if (algorithm, bits, usage) == (Some(aes), Some(self.bits), Some(self.usage)) {
            return Ok(());
        }
        let not_said = || "not said".to_string();
        Err(format!(
            "it is not the key that was asked for: its algorithm is {}, its bits {} and its usage \
             {}, and AES, {} and {} were asked",
            algorithm.map_or_else(not_said, |of| of.to_string()),
            bits.map_or_else(not_said, |of| of.to_string()),
            usage.map_or_else(not_said, |of| format!("{:#x}", of.bits())),
            self.bits,
            format_args!("{:#x}", self.usage.bits()),
        ))
    }
}

fn encapsulate(kem_key: &Identifier, attributes: Vec<Attribute>) -> EncapsulateRequest {
    EncapsulateRequest {
        unique_identifier: kem_key.clone(),
        cryptographic_parameters: Some(mlkem()),
        attributes: Some(attributes),
    }
}

/// The attributes of both: the name, what it is for, from when, and that it stays in the
/// server.
fn attributes(name: &str, usage: CryptographicUsageMask, now: i64) -> Vec<Attribute> {
    vec![
        Attribute::Name(name.into()),
        Attribute::CryptographicUsageMask(usage),
        // An hour before, for a clock of the server that is behind.
        Attribute::ActivationDate(now - HOUR),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
    ]
}

/// Whether it cannot leave the server, as it was asked.
fn stays_inside(read: &GetAttributesResponse) -> Result<(), String> {
    let (mut sensitive, mut extractable) = (None, None);
    for attribute in &read.attributes {
        match attribute {
            Attribute::Sensitive(is) => sensitive = Some(*is),
            Attribute::Extractable(is) => extractable = Some(*is),
            _ => {}
        }
    }
    if (sensitive, extractable) == (Some(true), Some(false)) {
        return Ok(());
    }
    let said = |is: Option<bool>| is.map_or("not said".into(), |is| is.to_string());
    Err(format!(
        "it could leave the server: Sensitive is {} and Extractable {}, and they were asked to be \
         true and false",
        said(sensitive),
        said(extractable)
    ))
}

/// Why there is no key: at which request, for the text of [`Interrupted`], and the error.
struct Stop {
    during: Operation,
    doing: &'static str,
    error: Error,
}

impl Stop {
    /// Boxed: an error is large, and this goes through every step.
    fn new(during: Operation, doing: &'static str, error: Error) -> Box<Stop> {
        Box::new(Stop {
            during,
            doing: match during {
                Operation::GetAttributes => "reading what was made",
                _ => doing,
            },
            error,
        })
    }

    fn reading(error: Error) -> Box<Stop> {
        Stop::new(Operation::GetAttributes, "", error)
    }

    fn told(self, left: Vec<Left>) -> Error {
        let message = format!("while {}: there is no key", self.doing);
        let mut of = Interrupted::new(self.during, message, self.error);
        for left in &left {
            of.message += &match (left.sure, &left.object) {
                (true, Some(_)) => format!("; {left} is still in the server: destroy it"),
                (true, None) => {
                    format!(
                        "; {left} is still in the server and was not touched: {}. Look for it by its name",
                        left.why
                    )
                }
                (false, Some(_)) => format!("; {left} may still be in the server: {}", left.why),
                (false, None) => {
                    format!("; the server may have made {left}: look for it by its name")
                }
            };
        }
        // Again, it would make another of what is left.
        of.may_repeat = left.is_empty();
        of.left = left;
        of.into()
    }
}

/// The whole flow.
async fn agreed<C: Sends>(
    client: &mut C,
    mut kem_key: Identifier,
    asked: &Asked,
) -> Result<SharedKey, Error> {
    asked.check(&kem_key, client.version())?;
    if !names_one(&kem_key) {
        // A name may pass to another key meanwhile.
        let request = GetAttributesRequest {
            unique_identifier: Some(kem_key),
            attribute_references: vec![Tag::State.into()],
        };
        let read = client.ask(&request, &reading(&asked.options)).await?;
        kem_key = read.unique_identifier;
        if !names_one(&kem_key) {
            return Err(wrong("the key of the KEM has no identifier"));
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_secs() as i64);
    let own = Temporaries::new(client, "kem", &kem_key);
    let mut own = own.with(asked.options.clone(), READS);

    let name = own.name()?;
    let mut of_the_secret = attributes(&name, CryptographicUsageMask::DERIVE_KEY, now);
    // If nobody destroys it, it ends by itself.
    of_the_secret.push(Attribute::DeactivationDate(now + 24 * HOUR));
    let mut encapsulated = Vec::new();
    let options = once(&asked.options);
    let (during, made) = match &asked.encapsulated {
        None => {
            let request = encapsulate(&kem_key, of_the_secret);
            let made = own.client.ask(&request, &options).await;
            let made = made.and_then(|made| {
                encapsulated = made.data.to_vec();
                match CIPHERTEXTS.contains(&encapsulated.len()) {
                    true => Ok(made.unique_identifier),
                    false => Err(wrong(format!(
                        "{} bytes are not a ciphertext of ML-KEM",
                        encapsulated.len()
                    ))),
                }
            });
            (Operation::Encapsulate, made)
        }
        Some(data) => {
            let request = DecapsulateRequest {
                unique_identifier: kem_key.clone(),
                cryptographic_parameters: Some(mlkem()),
                data: data.clone(),
                attributes: Some(of_the_secret),
            };
            let made = own.client.ask(&request, &options).await;
            let made = made.map(|made| made.unique_identifier);
            (Operation::Decapsulate, made)
        }
    };
    if let Err(error) = made {
        if !may_have_been_done(&error) {
            // Nothing was made.
            own.nothing();
            return Err(error);
        }
        let doing = "making the shared secret";
        let kept = own.keep(during, Err(error), name, ObjectType::SecretData);
        let Err((during, error)) = kept.await else {
            return Err(wrong("the secret has no answer"));
        };
        let (left, _) = own.clean(None).await;
        return Err(Stop::new(during, doing, error).told(left));
    }
    let mut stays = false;
    let made = from_the_secret(&mut own, asked, (during, made, name), now, &mut stays).await;
    let (mut left, _) = own.clean(made.as_ref().ok()).await;
    if stays {
        let secrets = left.iter_mut();
        for left in secrets.filter(|left| left.object_type == ObjectType::SecretData) {
            left.why += "; the server kept no Deactivation Date, so it does not end by itself";
        }
    }
    match made {
        Ok(key) => Ok(SharedKey {
            key,
            encapsulated,
            kem_key,
            left,
        }),
        Err(stop) => Err(stop.told(left)),
    }
}

/// From the secret, just made, to the key.
async fn from_the_secret<C: Sends>(
    own: &mut Temporaries<'_, C>,
    asked: &Asked,
    (during, made, name): (Operation, Result<Identifier, Error>, String),
    now: i64,
    stays: &mut bool,
) -> Result<Identifier, Box<Stop>> {
    let kept = own.keep(during, made, name, ObjectType::SecretData).await;
    let doing = "making the shared secret";
    let (secret, read) = kept.map_err(|(during, error)| Stop::new(during, doing, error))?;
    let ends = |attribute: &Attribute| matches!(attribute, Attribute::DeactivationDate(_));
    *stays = !read.attributes.iter().any(ends);
    usable(own, &secret, read).await?;

    let name = own.name().map_err(Stop::reading)?;
    let request = asked.derive(&secret, &name, now);
    let made = own.client.ask(&request, &once(&asked.options)).await;
    let made = made.map(|made| made.unique_identifier);
    let doing = "deriving the AES key from the shared secret";
    let during = Operation::DeriveKey;
    let kept = own.keep(during, made, name, ObjectType::SymmetricKey).await;
    let (key, read) = kept.map_err(|(during, error)| Stop::new(during, doing, error))?;
    let read = usable(own, &key, read).await?;
    asked
        .is_the_key(&read)
        .map_err(|what| Stop::reading(wrong(what)))?;
    Ok(key)
}

/// Looks, in what was read of an object that was just made, at whether it stays in the server
/// and can be used, and activates it if the server's clock is far behind.
async fn usable<C: Sends>(
    own: &mut Temporaries<'_, C>,
    id: &Identifier,
    mut read: GetAttributesResponse,
) -> Result<GetAttributesResponse, Box<Stop>> {
    let mut activated = false;
    loop {
        stays_inside(&read).map_err(|what| Stop::reading(wrong(what)))?;
        let state = state_of(&read);
        match state.and_then(|state| state.known()) {
            Some(State::Active) => return Ok(read),
            Some(State::PreActive) if !activated => {
                activated = true;
                let request = ActivateRequest {
                    unique_identifier: Some(id.clone()),
                };
                let options = own.once();
                match own.client.ask(&request, &options).await {
                    // It became *Active* meanwhile, by its date.
                    Err(Error::Server {
                        reason: Some(Enumerated::Known(ResultReason::WrongKeyLifecycleState)),
                        ..
                    })
                    | Ok(_) => {}
                    Err(error) => {
                        let doing = "activating what was made";
                        return Err(Stop::new(Operation::Activate, doing, error));
                    }
                }
                read = own.read(id).await.map_err(Stop::reading)?;
            }
            _ => {
                let state = state.map_or("not said".into(), |state| state.to_string());
                return Err(Stop::reading(wrong(format!(
                    "its State is {state} just after it was made, and it has to be Active: look at \
                     the clock of this machine and at that of the server"
                ))));
            }
        }
    }
}
