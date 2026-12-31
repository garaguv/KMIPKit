//! Two signatures of the same data, with keys of two recipes (decision
//! 0040): a verifier that trusts only one of the two algorithms still has
//! one, and one that asks for both is safe while either holds.

use std::fmt;

use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Name};
use kmipkit::protocol::operations::{GetAttributesResponse, SignRequest, SignatureVerifyRequest};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, Enumeration, ObjectType, Operation, State, Tag, ValidityIndicator,
};
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, Error};

use crate::inventory::{Against, of_the_kind, with_own};
use crate::rotation::{
    AnyClient, as_recipe, find, is_pair, kind_of, names_in, now, private_key, public_key, state,
    unread,
};
use crate::{Guard, KeyError, Mode, RulesToday};

/// One of the two keys of a [`Guard::sign_dual`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignWith {
    /// The recipe of the key: one that makes a key pair.
    pub recipe: String,
    /// The name of the key.
    pub name: String,
    /// The *Cryptographic Parameters* to sign with; `None`: the key's own.
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl SignWith {
    /// The key in use named `name`, of the recipe `recipe`.
    pub fn new(recipe: impl Into<String>, name: impl Into<String>) -> SignWith {
        SignWith {
            recipe: recipe.into(),
            name: name.into(),
            cryptographic_parameters: None,
        }
    }

    /// Sets [`cryptographic_parameters`](SignWith::cryptographic_parameters).
    pub fn parameters(mut self, parameters: CryptographicParameters) -> SignWith {
        self.cryptographic_parameters = Some(parameters);
        self
    }
}

/// A signature, with what verifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeySignature {
    /// The public key of the one that signed: its identifier and not its
    /// name, which leads to another key after a rotation or a migration, and
    /// [`Guard::verify_dual`] refuses.
    pub public_key: Identifier,
    /// The signature.
    pub signature: Vec<u8>,
    /// The *Cryptographic Parameters* it was made with; `None`: the key's
    /// own, or what the server does without any. **They are to be trusted as
    /// little as the identifier** if they come with the data: somebody else
    /// may choose a weak hash. [`Guard::verify_dual`] refuses those a rule of
    /// the policies in force refuses, and knows of no other.
    pub cryptographic_parameters: Option<CryptographicParameters>,
}

impl KeySignature {
    /// A `signature` that `public_key` verifies.
    pub fn new(public_key: impl Into<Identifier>, signature: impl Into<Vec<u8>>) -> KeySignature {
        KeySignature {
            public_key: public_key.into(),
            signature: signature.into(),
            cryptographic_parameters: None,
        }
    }

    /// Sets [`cryptographic_parameters`](KeySignature::cryptographic_parameters).
    pub fn parameters(mut self, parameters: CryptographicParameters) -> KeySignature {
        self.cryptographic_parameters = Some(parameters);
        self
    }
}

/// What a [`Guard::verify_dual`] asks for: by default, both signatures valid
/// and of algorithms the policies allow now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VerifyOptions {
    /// Whether one valid signature is enough: for a verifier that does not
    /// know one of the two algorithms. Whoever can forge either of them can
    /// then forge the whole.
    pub one_is_enough: bool,
    /// Whether a signature counts although the policies in force would not
    /// let its key be made today, or its parameters be used, or that is not
    /// known, also because no policy is in force: for what was signed before
    /// they said so.
    pub accept_denied: bool,
    /// Whether a signature counts although the server does not say the
    /// private key of its public key, or its state: for public keys that were
    /// imported alone. Then nobody says that the private key is
    /// *Compromised*: the program has to know it otherwise.
    pub without_private_key: bool,
}

impl VerifyOptions {
    /// Sets [`one_is_enough`](VerifyOptions::one_is_enough).
    pub fn one_is_enough(mut self, enough: bool) -> VerifyOptions {
        self.one_is_enough = enough;
        self
    }

    /// Sets [`accept_denied`](VerifyOptions::accept_denied).
    pub fn accept_denied(mut self, accept: bool) -> VerifyOptions {
        self.accept_denied = accept;
        self
    }

    /// Sets [`without_private_key`](VerifyOptions::without_private_key).
    pub fn without_private_key(mut self, accept: bool) -> VerifyOptions {
        self.without_private_key = accept;
        self
    }
}

/// What [`Guard::verify_dual`] found of one signature.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureCheck {
    /// The server says it is valid.
    Valid,
    /// The server says it is not.
    Invalid,
    /// A rule of the policies refuses the algorithm, the length or the curve
    /// of its key now, or its parameters, and why: the server was not asked.
    Denied(String),
    /// Not known, and why: the server did not say, no policy is in force, or
    /// either key of the pair is *Compromised*, so anybody may have signed.
    Unknown(String),
}

impl fmt::Display for SignatureCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureCheck::Valid => f.write_str("valid"),
            SignatureCheck::Invalid => f.write_str("not valid"),
            SignatureCheck::Denied(why) => write!(f, "denied ({why})"),
            SignatureCheck::Unknown(why) => write!(f, "not known ({why})"),
        }
    }
}

/// The algorithm of a key, and its length if the server says it: that of
/// ML-DSA and SLH-DSA is in the algorithm's name.
type Kind = (Enumerated<CryptographicAlgorithm>, Option<i32>);

fn kind(read: &GetAttributesResponse) -> Option<Kind> {
    let algorithm = read.attributes.iter().find_map(|item| match item {
        Attribute::CryptographicAlgorithm(algorithm) => Some(*algorithm),
        _ => None,
    });
    let length = read.attributes.iter().find_map(|item| match item {
        Attribute::CryptographicLength(length) => Some(*length),
        _ => None,
    });
    algorithm.map(|algorithm| (algorithm, length))
}

/// Whether two keys of these kinds cannot be the same one, kept twice under
/// two identifiers: the server does not say whether it is.
fn differ(one: Kind, other: Kind) -> bool {
    use CryptographicAlgorithm::{Ec, Ecdh, Ecdsa, Ecmqv, Ed448, Ed25519};
    // Names that one elliptic curve key may have.
    let curve = |algorithm: Enumerated<_>| match algorithm.known() {
        Some(Ec | Ecdh | Ecmqv) => Some(None),
        Some(named @ (Ecdsa | Ed25519 | Ed448)) => Some(Some(named)),
        _ => None,
    };
    one.1.zip(other.1).is_some_and(|(one, other)| one != other)
        || match (curve(one.0), curve(other.0)) {
            (Some(one), Some(other)) => one.is_some() && other.is_some() && one != other,
            _ => one.0 != other.0,
        }
}

impl Guard {
    /// Signs `data` with the keys in use of two recipes: two *Sign*, and two
    /// signatures, in the order of `keys`. No format joins them: the program
    /// keeps both, each with the identifier of its public key. Both keys
    /// have to be what their recipes say, and of different kinds (algorithm
    /// or length): two signatures of one kind are as weak as one.
    ///
    /// Both are looked at by the policies in force when it is called: a
    /// refresh meanwhile changes nothing of it but what the hook of the
    /// client says of each *Sign*.
    ///
    /// If either fails, it fails: one signature alone is not given. If the
    /// guard [enforces](Mode::Enforce), nothing is signed when the rules would
    /// not take a signature made so, or cannot tell, nor with a key whose algorithm,
    /// length or curve they would refuse now: with a rule on the hash,
    /// write it in the parameters of a key that uses one (RSA, ECDSA).
    pub fn sign_dual(
        &self,
        client: &mut Client,
        keys: &[SignWith; 2],
        data: &[u8],
    ) -> Result<[KeySignature; 2], KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.signed_dual(client, keys, data));
        client.ended(ended)
    }

    /// [`sign_dual`](Guard::sign_dual), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn sign_dual_async(
        &self,
        client: &mut kmipkit::aio::Client,
        keys: &[SignWith; 2],
        data: &[u8],
    ) -> Result<[KeySignature; 2], KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.signed_dual(client, keys, data).await;
        client.ended(ended)
    }

    pub(crate) async fn signed_dual(
        &self,
        client: &mut AnyClient<'_>,
        keys: &[SignWith; 2],
        data: &[u8],
    ) -> Result<[KeySignature; 2], KeyError> {
        let policies = self.as_it_is();
        let one = policies.signer(client, &keys[0]).await?;
        let other = policies.signer(client, &keys[1]).await?;
        if !differ(one.2, other.2) {
            return Err(KeyError::Client(Error::Refused(format!(
                "{} and {} are keys of one kind, or the same key: two signatures of them are worth one",
                one.0, other.0
            ))));
        }
        let one = sign(client, one, &keys[0], data).await?;
        Ok([one, sign(client, other, &keys[1], data).await?])
    }

    /// The private key in use of `with`, its public key and its kind.
    async fn signer(
        &self,
        client: &mut AnyClient<'_>,
        with: &SignWith,
    ) -> Result<(Identifier, Identifier, Kind), KeyError> {
        let (recipe, _) = self.recipe(&with.recipe)?;
        let only = "and a signature is made with a key pair";
        if !is_pair(&recipe, only)? {
            return Err(KeyError::Client(Error::Refused(format!(
                "the recipe {:?} makes a Symmetric Key, {only}",
                recipe.name()
            ))));
        }
        let version = client.version();
        let against = Against::new(self, version);
        let (id, read) = find(client, &with.name, &against.to_compare_and_use()).await?;
        let who = format!("{id}, named {:?},", with.name);
        as_recipe(&read, &recipe, kind_of(&recipe), self.tag(), version, &who)?;
        // The hook sees what a Sign writes, which is not the key's type, its
        // name, its algorithm nor its own parameters. Nor does the recipe say all
        // of the key that a rule may refuse.
        let parameters = with.cryptographic_parameters.as_ref();
        let kind_of_key = kind_of(&recipe);
        let of_the_key = against.rules(kind_of_key, &read, of_the_kind);
        let of_its_use = against.rules_to_use(Operation::Sign, kind_of_key, &read, parameters);
        for (rules, advice) in [
            (of_the_key, ""),
            (
                of_its_use,
                ". Say how to sign in its Cryptographic Parameters",
            ),
        ] {
            if let Some(why) = check(rules).filter(|_| self.mode() == Mode::Enforce) {
                return Err(KeyError::Client(Error::Refused(format!(
                    "a signature of {who} would not count: {why}{advice}"
                ))));
            }
        }
        // One by a name that leads to no object is not the public key: nobody
        // could verify the signature by it.
        let public = public_key(&id, &read.attributes)
            .filter(|public| !matches!(public, Identifier::Name(_)));
        match public.zip(kind(&read)) {
            Some((public, kind)) => Ok((id, public, kind)),
            None => Err(KeyError::NotKnown(format!(
                "the server does not say the public key of {who} or its algorithm"
            ))),
        }
    }

    /// Verifies the two signatures of `data` a [`sign_dual`](Guard::sign_dual)
    /// gave. `Ok` means that they are what `options` asks for, by default
    /// both valid; [`KeyError::NotVerified`] that they are not, and says
    /// what each is. With
    /// [`one_is_enough`](VerifyOptions::one_is_enough) the answer says which.
    ///
    /// The same key or the same signature twice is refused, also if the key
    /// is on the server under two identifiers: the two have to be of
    /// different kinds. A signature whose key has an algorithm, a length or
    /// a curve the policies in force refuse does not count, unless
    /// [`accept_denied`](VerifyOptions::accept_denied) says so, whatever the
    /// [mode](Guard::mode) of the guard; nor, without a policy in force, does
    /// any. The same of its parameters, with the key's type, names and
    /// algorithm: if a rule looks at a field the algorithm uses and nobody
    /// says (the hash of RSA), it is [`Unknown`](SignatureCheck::Unknown).
    /// Ed25519, Ed448, ML-DSA and SLH-DSA have no hash apart, and a rule on it
    /// is not about them. The signature of a pair with a *Compromised* key
    /// never counts: the private key is found by the link of the public one,
    /// and if the server does not say it the signature does not count either,
    /// unless [`without_private_key`](VerifyOptions::without_private_key) says so.
    ///
    /// **Whose the keys are is the program's to know**: it says that these
    /// keys signed, so identifiers that came with the data from somebody
    /// else prove nothing.
    pub fn verify_dual(
        &self,
        client: &mut Client,
        data: &[u8],
        signatures: &[KeySignature; 2],
        options: VerifyOptions,
    ) -> Result<[SignatureCheck; 2], KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.verified_dual(client, data, signatures, options));
        client.ended(ended)
    }

    /// [`verify_dual`](Guard::verify_dual), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn verify_dual_async(
        &self,
        client: &mut kmipkit::aio::Client,
        data: &[u8],
        signatures: &[KeySignature; 2],
        options: VerifyOptions,
    ) -> Result<[SignatureCheck; 2], KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.verified_dual(client, data, signatures, options).await;
        client.ended(ended)
    }

    pub(crate) async fn verified_dual(
        &self,
        client: &mut AnyClient<'_>,
        data: &[u8],
        signatures: &[KeySignature; 2],
        options: VerifyOptions,
    ) -> Result<[SignatureCheck; 2], KeyError> {
        let [one, other] = signatures;
        let twice = || {
            let (one, other) = (&one.public_key, &other.public_key);
            KeyError::NotVerified {
                message: format!(
                    "{one} and {other} are keys of one kind, or the same key or signature twice: they are worth one"
                ),
                checks: None,
                nothing_was_sent: false, // `KeyError::after` says it.
            }
        };
        for signature in signatures {
            if !matches!(
                signature.public_key,
                Identifier::Id(_) | Identifier::Reference(_)
            ) {
                // The server would look each request up again, and a name may
                // lead to another key by then.
                return Err(KeyError::Client(Error::Refused(format!(
                    "{} is not the identifier of a public key: a signature is verified by that, and not by a name",
                    signature.public_key
                ))));
            }
        }
        if one.public_key.to_string() == other.public_key.to_string()
            || one.signature == other.signature
        {
            return Err(twice());
        }
        let against = Against::new(self, client.version());
        let mut wanted = against.wanted();
        for tag in against.to_use().into_iter().chain([
            Tag::CryptographicParameters,
            Tag::Link,
            Tag::PublicKeyLink,
            Tag::PrivateKeyLink,
        ]) {
            if !wanted.contains(&tag.into()) {
                wanted.push(tag.into());
            }
        }
        let mut read = Vec::new();
        for signature in signatures {
            let found = client
                .attributes(&signature.public_key, wanted.clone())
                .await;
            read.push(match found {
                Err(why) if why.lost() => return Err(why.into()),
                found => found.map_err(|why| why.to_string()),
            });
        }
        // What is not known is told of each below.
        if let [Ok(one), Ok(other)] = &read[..]
            && let (Some(one), Some(other)) = (kind(one), kind(other))
            && !differ(one, other)
        {
            return Err(twice());
        }
        let mut checks = Vec::new();
        for (signature, read) in signatures.iter().zip(read) {
            let before = match read {
                Ok(read) => {
                    let private = match private_key(&signature.public_key, &read.attributes) {
                        Some(id) => {
                            let found = client.attributes(&id, wanted.clone()).await;
                            found.and_then(|found| {
                                match is_pair_of(&signature.public_key, &read, &found) {
                                    true => Ok(found),
                                    false => Err(Error::Refused(format!(
                                        "{id}, which the server says it is, is not a private key whose public key is that"
                                    ))
                                    .into()),
                                }
                            })
                        }
                        None => {
                            Err(Error::Refused("the server does not say which is".into()).into())
                        }
                    };
                    match private {
                        Err(why) if why.lost() => return Err(why.into()),
                        private => {
                            let private = private.map_err(|why| why.to_string());
                            counts(&against, signature, &read, private, options)
                        }
                    }
                }
                Err(why) => Some(SignatureCheck::Unknown(why)),
            };
            checks.push(match before {
                Some(check) => check,
                None => verify(client, signature, data).await?,
            });
        }
        let valid = checks.iter().filter(|it| **it == SignatureCheck::Valid);
        let enough = if options.one_is_enough { 1 } else { 2 };
        if valid.count() < enough {
            let message = format!(
                "the signature of {} is {}, and that of {} is {}",
                one.public_key, checks[0], other.public_key, checks[1]
            );
            return Err(KeyError::NotVerified {
                message,
                checks: checks.try_into().ok(),
                nothing_was_sent: false,
            });
        }
        Ok(checks.try_into().expect("one of each of two"))
    }
}

/// Whether `private` says it is the private key of `id`, a public key that
/// says so of itself.
fn is_pair_of(
    id: &Identifier,
    public: &GetAttributesResponse,
    private: &GetAttributesResponse,
) -> bool {
    let is = |read: &GetAttributesResponse, kind: ObjectType| {
        read.attributes
            .iter()
            .any(|item| matches!(item, Attribute::ObjectType(found) if *found == kind))
    };
    is(public, ObjectType::PublicKey)
        && is(private, ObjectType::PrivateKey)
        && public_key(id, &private.attributes).is_some_and(|back| back == *id)
}

/// Why `signature`, of the public key with the attributes `public`, does not
/// count, whatever it is, if it does not.
fn counts(
    against: &Against,
    signature: &KeySignature,
    public: &GetAttributesResponse,
    private: Result<GetAttributesResponse, String>,
    options: VerifyOptions,
) -> Option<SignatureCheck> {
    let unknown = |why: String| Some(SignatureCheck::Unknown(why));
    if kind(public).is_none() {
        return unknown("the server does not say the algorithm of its key".into());
    }
    let compromised = |read: &GetAttributesResponse| {
        state(&read.attributes)
            .map(|state| matches!(state, State::Compromised | State::DestroyedCompromised))
    };
    match compromised(public) {
        None => return unknown("the server does not say the state of its key".into()),
        Some(true) => return unknown("its key is Compromised".into()),
        Some(false) => {}
    }
    // *Revoke* changes the state of one key of a pair, and it is with the
    // private one that somebody else signs.
    let private = match private {
        Ok(read) => match compromised(&read) {
            Some(true) => return unknown("its private key is Compromised".into()),
            Some(false) => Ok(read),
            None => Err("the server does not say its state".to_string()),
        },
        Err(why) => Err(why),
    };
    let private = match private {
        Ok(read) => read,
        Err(why) if !options.without_private_key => {
            return unknown(format!(
                "whether its private key is Compromised is not known: {why}"
            ));
        }
        // What both keys of a pair have alike; the rest of it is not known.
        Err(_) => {
            let mut alike = public.clone();
            alike.attributes.retain(|attribute| {
                matches!(
                    attribute,
                    Attribute::CryptographicAlgorithm(_)
                        | Attribute::CryptographicLength(_)
                        | Attribute::CryptographicDomainParameters(_)
                )
            });
            // But its names, which are looked at below.
            let missing = against.to_use().into_iter().filter(|tag| {
                ![Tag::Name, Tag::CryptographicDomainParameters].contains(tag)
                    && !alike.attributes.iter().any(|item| item.tag() == *tag)
            });
            let missing = missing.map(|tag| Ttlv::structure(tag, Vec::new()));
            alike.unread_attributes = missing.collect();
            alike
        }
    };
    if options.accept_denied {
        return None;
    }
    if !against.any() {
        return unknown("no policy is in force to say whether its key is allowed".into());
    }
    let own = |read: &GetAttributesResponse| {
        read.attributes.iter().find_map(|item| match item {
            Attribute::CryptographicParameters(parameters) => Some(parameters.clone()),
            _ => None,
        })
    };
    let (said, of_public, of_private) = (
        signature.cryptographic_parameters.clone(),
        own(public),
        own(&private),
    );
    let of_private_unread = unread(&private, &[Tag::CryptographicParameters]).is_some();
    let parameters = said.clone().or(of_public.clone());
    // A rule may be about either key of the pair, its kind or its use.
    let mut uses = vec![
        (
            ObjectType::PublicKey,
            Operation::SignatureVerify,
            public,
            parameters.clone(),
        ),
        (
            ObjectType::PrivateKey,
            Operation::Sign,
            &private,
            parameters,
        ),
    ];
    // If the signature says none, the private key signed with its own, which those
    // of the public key do not hide.
    if said.is_none() && (of_private.is_some() || of_private_unread) {
        let its = match (of_private, of_public) {
            (Some(its), Some(public)) => {
                Some(with_own(&its, &public, against.version()).unwrap_or(its))
            }
            (its, _) => its,
        };
        uses.push((ObjectType::PrivateKey, Operation::Sign, &private, its));
    }
    for (key, operation, read, parameters) in uses {
        let parameters = parameters.as_ref();
        let refused = |read: &GetAttributesResponse| {
            check(against.rules(key, read, of_the_kind))
                .or_else(|| check(against.rules_to_use(operation, key, read, parameters)))
        };
        if let Some(check) = refused(read) {
            return Some(check);
        }
        // A migration or a rotation took its name, and a rule may be about
        // the one it had.
        if names_in(&read.attributes).is_empty() {
            let mut named = read.clone();
            let names = against.names().map(|name| Attribute::Name(Name::new(name)));
            named.attributes.extend(names);
            if let Some(check) = refused(&named) {
                return unknown(format!(
                    "the {} has no name now, and with one it would be {check}",
                    key.name()
                ));
            }
        }
    }
    None
}

/// What the rules say of a key, if it is not that it is allowed.
fn check(rules: RulesToday) -> Option<SignatureCheck> {
    match rules {
        RulesToday::Allowed => None,
        RulesToday::Refused {
            policy,
            rule,
            message,
        } => Some(SignatureCheck::Denied(format!(
            "policy {policy:?}, rule {rule:?}: {message}"
        ))),
        RulesToday::Unknown(why) => Some(SignatureCheck::Unknown(why)),
        RulesToday::NotAsked => Some(SignatureCheck::Unknown("no rule was asked".to_string())),
    }
}

async fn sign(
    client: &mut AnyClient<'_>,
    (id, public_key, _): (Identifier, Identifier, Kind),
    with: &SignWith,
    data: &[u8],
) -> Result<KeySignature, KeyError> {
    let request = SignRequest::default().with(|made| {
        made.unique_identifier = Some(id.clone());
        made.cryptographic_parameters = with.cryptographic_parameters.clone();
        made.data = Some(data.into());
    });
    let signature = client.send(&request).await?.signature_data;
    match signature.filter(|signature| !signature.is_empty()) {
        Some(signature) => Ok(KeySignature {
            public_key,
            signature,
            cryptographic_parameters: with.cryptographic_parameters.clone(),
        }),
        None => Err(KeyError::NotKnown(format!(
            "the server did not give the signature of {id}"
        ))),
    }
}

/// Fails only if the connection is lost: any other failure is of this
/// signature, and the other may be enough.
async fn verify(
    client: &mut AnyClient<'_>,
    signature: &KeySignature,
    data: &[u8],
) -> Result<SignatureCheck, KeyError> {
    let request = SignatureVerifyRequest::default().with(|made| {
        made.unique_identifier = Some(signature.public_key.clone());
        made.cryptographic_parameters = signature.cryptographic_parameters.clone();
        made.data = Some(data.into());
        made.signature_data = Some(signature.signature.clone());
    });
    let says = match client.send(&request).await {
        Ok(answer) => answer.validity_indicator.and_then(|says| says.known()),
        Err(why) if why.lost() => return Err(why.into()),
        Err(why) => return Ok(SignatureCheck::Unknown(why.to_string())),
    };
    Ok(match says {
        Some(ValidityIndicator::Valid) => SignatureCheck::Valid,
        Some(ValidityIndicator::Invalid) => SignatureCheck::Invalid,
        _ => SignatureCheck::Unknown("the server does not say whether it is valid".to_string()),
    })
}
