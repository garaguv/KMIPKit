//! The keys of a server, against the policies in force (decision 0039) or
//! with none, and what is written of them, also with the certificates: read
//! only. What could not be read is said, never taken for right.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kmipkit::pages::{After, Pages};
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit::protocol::message::RequestBatchItem;
use kmipkit::protocol::operations::{AttributeReference, GetAttributesResponse, LocateRequest};
use kmipkit::protocol::{self, Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, DigitalSignatureAlgorithm, Enumeration, HashingAlgorithm,
    MaskGenerator, ObjectType, Operation, PaddingMethod, State, Tag,
};
use kmipkit::transfer::cell;
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, Version};

use crate::engine;
use crate::policy::{Effect, Rule, SET_BY_THE_SERVER, Values};
use crate::rotation::{AnyClient, Failed, TO_ROTATE, now, state, to_compare, would_rotate};
use crate::store::or_default;
use crate::{CertificateInventory, Guard, Makes, MarkedPolicy, Policy, PolicyTag, names, tag};

/// How a [`Guard::inventory`], an [`inventory`] without policies, or the
/// [`certificates`](crate::certificates) of a server, are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryOptions {
    /// How many objects each *Locate* asks for (*Maximum Items*): 500 by
    /// default, and with zero. The server may give fewer.
    pub page_size: u32,
    /// How long it may take in all: an hour by default, and with zero;
    /// `Duration::MAX` is as long as it takes. It is looked at before each
    /// request, and the one under way has the time limits of the client. If the
    /// server has not ended its list by then, it is an error; if it has, the
    /// objects that were not read yet are given with their `error`, and are not
    /// asked for. From 1.6.0 on.
    pub time_limit: Duration,
}

const PAGE_SIZE: u32 = 500;

/// An hour. A server on the same machine gives a million keys in it (Cosmian KMS
/// 5.31.0, some 300 each second); one that takes 50 ms to answer, 72,000.
const TIME_LIMIT: Duration = Duration::from_secs(3600);

impl Default for InventoryOptions {
    fn default() -> InventoryOptions {
        InventoryOptions {
            page_size: PAGE_SIZE,
            time_limit: TIME_LIMIT,
        }
    }
}

impl InventoryOptions {
    /// Sets [`page_size`](InventoryOptions::page_size).
    pub fn page_size(mut self, keys: u32) -> InventoryOptions {
        self.page_size = keys;
        self
    }

    /// Sets [`time_limit`](InventoryOptions::time_limit).
    pub fn time_limit(mut self, limit: Duration) -> InventoryOptions {
        self.time_limit = limit;
        self
    }
}

/// The types of the objects recipes make.
const KINDS: [ObjectType; 4] = [
    ObjectType::SymmetricKey,
    ObjectType::PrivateKey,
    ObjectType::PublicKey,
    ObjectType::SecretData,
];

/// Attributes KMIP says a key always has (2.1 §4, "SHALL always have a
/// value"): one that does not come was not said.
const ALWAYS: [Tag; 8] = [
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::KeyFormatType,
    Tag::Sensitive,
    Tag::AlwaysSensitive,
    Tag::Extractable,
    Tag::NeverExtractable,
];

/// The algorithms whose keys have *Cryptographic Domain Parameters* (2.1
/// §4.12): the curve of one that does not come was not said.
const WITH_DOMAIN: [CryptographicAlgorithm; 6] = [
    CryptographicAlgorithm::Dsa,
    CryptographicAlgorithm::Dh,
    CryptographicAlgorithm::Ec,
    CryptographicAlgorithm::Ecdsa,
    CryptographicAlgorithm::Ecdh,
    CryptographicAlgorithm::Ecmqv,
];

/// The attributes whose fields a rule may name (*Block Cipher Mode*) and a
/// *Create* may have.
const STRUCTURES: [Tag; 6] = [
    Tag::AlternativeName,
    Tag::ApplicationSpecificInformation,
    Tag::CryptographicDomainParameters,
    Tag::CryptographicParameters,
    Tag::RotateName,
    Tag::UsageLimits,
];

/// What each key is asked for when no policy looks at it.
const WITHOUT_POLICIES: [Tag; 5] = [
    Tag::ObjectType,
    Tag::Name,
    Tag::State,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
];

/// What an inventory cannot know: the attributes of vendors, which are asked
/// for by name; the links, which the server writes; and what a *Create* has
/// outside its attributes, which a key does not show.
const NOT_READ: [Tag; 11] = [
    Tag::Attribute,
    Tag::VendorIdentification,
    Tag::AttributeName,
    Tag::AttributeValue,
    Tag::LinkType,
    Tag::LinkedObjectIdentifier,
    Tag::ProtectionStorageMask,
    Tag::ProtectionStorageMasks,
    Tag::CommonProtectionStorageMasks,
    Tag::PrivateProtectionStorageMasks,
    Tag::PublicProtectionStorageMasks,
];

/// The keys of a server, as [`Guard::inventory`] or [`inventory`] read them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Inventory {
    /// Every key found, by type (symmetric keys, private keys, public keys,
    /// secret data), each type in the server's order.
    pub keys: Vec<InventoryKey>,
    /// Whether the server gave as many keys as it says it has (*Located
    /// Items*), or, if it does not say, a page past the last. `false` if it
    /// gave the same page again (it ignores *Offset Items*) or stopped
    /// before: it has keys that are not here. A key destroyed by others
    /// between two pages may hide another, and a server that does not say
    /// how many it has cannot tell. Archived keys are never here.
    pub complete: bool,
}

/// A key of a server, against the policies in force. In an [`inventory`]
/// without policies nothing is said of them: `made_under` and `today` are
/// `NotAsked`, `policies` is empty, and `recipe` and `due` are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryKey {
    /// Its identifier.
    pub unique_identifier: Identifier,
    /// Its type.
    pub object_type: ObjectType,
    /// Its names; a key replaced by a rotation has none.
    pub names: Vec<String>,
    /// Its state; `None` if the server does not say.
    pub state: Option<State>,
    /// Its algorithm; `None` if the server does not say.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// Its length in bits; `None` if the server does not say.
    pub length: Option<i32>,
    /// Whether it resists a quantum computer, from its algorithm and length
    /// (from 1.1.0 on): a key of a symmetric cipher of 128 bits or more
    /// does, DES does not; RSA, DSA, DH and elliptic curves never do;
    /// ML-KEM, ML-DSA, SLH-DSA and XMSS do. This is NIST's reading; for
    /// CNSA 2.0, which asks for 256 bits, write a policy. `None`: not
    /// known, never guessed (another algorithm, or one the server did not
    /// say).
    pub quantum_safe: Option<bool>,
    /// What its mark says of the policies in force.
    pub made_under: MadeUnder,
    /// The policies its mark names; empty without a mark that can be read.
    pub policies: Vec<MarkedPolicy>,
    /// The recipe its mark names.
    pub recipe: Option<String>,
    /// Whether the rules in force would let it be made today.
    pub today: RulesToday,
    /// Whether [`Guard::rotate_if_due`] would rotate it now. `None` if that
    /// cannot be known: its mark names no recipe in force, or its state or
    /// its dates could not be read. `false` also for a key it would refuse,
    /// however old: one that is not what its recipe says now, or whose
    /// dates would leave the new key unable to protect data; of a pair only
    /// the private key is looked at, and a rotation looks at both. Only an
    /// *Active* key with a name is due, and a public key never is: it
    /// rotates with its private key.
    pub due: Option<bool>,
    /// Why its attributes could not be read: then nothing above is known but
    /// its identifier and the type it was found by. In an [`inventory`]
    /// without policies, also which of them the server gave and cannot be
    /// read (`its State cannot be read`): the others are known.
    pub error: Option<String>,
}

/// Under which policies a key was made, by its
/// [mark](crate::Guard::set_tag).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MadeUnder {
    /// Exactly those in force, each in its version.
    InForce,
    /// Others: another version of one (an older one, as a rule), or not the
    /// same set.
    Other,
    /// None: it has no mark.
    Unmarked,
    /// Not known: its attributes, or its mark, could not be read.
    Unknown,
    /// Not looked at: an [`inventory`] without policies.
    NotAsked,
}

/// Whether the rules in force would let a key be made as it is, with a
/// *Create* or a *Create Key Pair* of its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RulesToday {
    /// They would.
    Allowed,
    /// A rule refuses it: the first that does.
    Refused {
        /// The policy of the rule.
        policy: String,
        /// The rule.
        rule: String,
        /// What it found: `Cryptographic Algorithm DES is denied`.
        message: String,
    },
    /// Not known, and why: no rule refuses what was read, and one looks at
    /// something that was not; or there is no policy in force.
    Unknown(String),
    /// Not looked at: an [`inventory`] without policies.
    NotAsked,
}

/// The most objects of one type taken from a server: one that gives others
/// with each page would never end.
const MOST: usize = 1 << 20;

/// The most text kept of the objects of a server, in bytes: their identifiers,
/// or what is told of them.
const MOST_TEXT: usize = 256 << 20;

/// Adds `texts` to the bytes `kept`; an error above [`MOST_TEXT`].
pub(crate) fn keep<'a>(
    kept: &mut usize,
    texts: impl IntoIterator<Item = &'a String>,
) -> Result<(), Failed> {
    *kept += texts.into_iter().map(String::len).sum::<usize>();
    if *kept <= MOST_TEXT {
        return Ok(());
    }
    let reason = format!("the server gives more than {MOST_TEXT} bytes of names and identifiers");
    let tag = Tag::Attributes.into();
    Err(Error::InvalidResponse(protocol::Error::Invalid { tag, reason }).into())
}

/// The time limit of a list, which begins when this is made: the client looks at
/// it before each request ([`AnyClient::send`]).
pub(crate) struct Within {
    limit: Duration,
    /// `None`: later than can be said.
    until: Option<Instant>,
}

impl Within {
    pub(crate) fn of(options: InventoryOptions) -> Within {
        let limit = or_default(options.time_limit, TIME_LIMIT);
        let until = Instant::now().checked_add(limit);
        Within { limit, until }
    }

    /// Why nothing more is asked for, once the time is over.
    pub(crate) fn over(&self) -> Option<String> {
        let over = self.until.is_some_and(|until| Instant::now() >= until);
        over.then(|| format!("the time limit of {:?} is over", self.limit))
    }
}

/// Every object of `kinds` the client can see, by type, and whether that is
/// all. An error if there are more than [`MOST`] of a type, more text than
/// [`keep`] takes, or more pages than the client has [time](Within) for.
pub(crate) async fn locate(
    client: &mut AnyClient<'_>,
    kinds: &[ObjectType],
    options: InventoryOptions,
) -> Result<(Vec<(ObjectType, Identifier)>, bool), Failed> {
    let page_size = i32::try_from(or_default(options.page_size, PAGE_SIZE)).unwrap_or(i32::MAX);
    let mut found = Vec::new();
    let mut known = HashSet::new();
    let mut kept = 0;
    let mut complete = true;
    for &kind in kinds {
        let (mut of_kind, mut offset) = (Pages::default(), None);
        loop {
            let page = client
                .send(&LocateRequest {
                    maximum_items: Some(page_size),
                    offset_items: offset,
                    storage_status_mask: None,
                    object_group_member: None,
                    object_class_mask: None,
                    attributes: vec![Attribute::ObjectType(kind.into())],
                })
                .await?;
            let before = of_kind.ids.len();
            let after = of_kind.add(page.unique_identifiers, page.located_items);
            for id in &of_kind.ids[before..] {
                let text = id.to_string();
                keep(&mut kept, [&text])?;
                if known.insert(text) {
                    found.push((kind, id.clone()));
                }
            }
            if of_kind.ids.len() > MOST {
                let reason = format!(
                    "the server lists more than {MOST} objects of the type {}, and does not end",
                    kind.name()
                );
                let tag = Tag::UniqueIdentifier.into();
                return Err(
                    Error::InvalidResponse(protocol::Error::Invalid { tag, reason }).into(),
                );
            }
            match after {
                After::Ask(next) => offset = Some(next),
                After::Whole => break,
                After::Part(_) => {
                    complete = false;
                    break;
                }
            }
        }
    }
    Ok((found, complete))
}

/// Whether `rule` refuses a kind of key, and not a way of making it.
pub(crate) fn of_the_kind(rule: &Rule) -> bool {
    let fields = [
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::RecommendedCurve,
        Tag::Qlength,
    ];
    fields.contains(&rule.field) && matches!(rule.effect, Effect::Allow(_) | Effect::Deny(_))
}

/// Whether `rule` refuses a kind of key, or a way of using one: a field of
/// the *Cryptographic Parameters*. What a rule requires of the rest of a request
/// is not looked for among them.
fn of_a_use(rule: &Rule) -> bool {
    let parameter =
        rule.field == Tag::DigitalSignatureAlgorithm || !names::is_attribute(rule.field);
    let refuses = match rule.effect {
        Effect::Allow(_) | Effect::Deny(_) => true,
        Effect::Require => names::is_parameter(rule.field),
        Effect::Warn(_) | Effect::Fill(_) => false,
    };
    of_the_kind(rule) || (parameter && refuses)
}

/// The hash and the algorithm each *Digital Signature Algorithm* has in its
/// name; RSA is with PKCS #1 v1.5. *RSASSA-PSS* names no hash.
const SIGNATURES: [(
    DigitalSignatureAlgorithm,
    HashingAlgorithm,
    CryptographicAlgorithm,
); 18] = {
    use CryptographicAlgorithm::{Dsa, Ecdsa, Rsa};
    use DigitalSignatureAlgorithm as D;
    use HashingAlgorithm as H;
    [
        (D::Md2WithRsaEncryption, H::Md2, Rsa),
        (D::Md5WithRsaEncryption, H::Md5, Rsa),
        (D::Sha1WithRsaEncryption, H::Sha1, Rsa),
        (D::Sha224WithRsaEncryption, H::Sha224, Rsa),
        (D::Sha256WithRsaEncryption, H::Sha256, Rsa),
        (D::Sha384WithRsaEncryption, H::Sha384, Rsa),
        (D::Sha512WithRsaEncryption, H::Sha512, Rsa),
        (D::Sha3_256WithRsaEncryption, H::Sha3_256, Rsa),
        (D::Sha3_384WithRsaEncryption, H::Sha3_384, Rsa),
        (D::Sha3_512WithRsaEncryption, H::Sha3_512, Rsa),
        (D::DsaWithSha1, H::Sha1, Dsa),
        (D::DsaWithSha224, H::Sha224, Dsa),
        (D::DsaWithSha256, H::Sha256, Dsa),
        (D::EcdsaWithSha1, H::Sha1, Ecdsa),
        (D::EcdsaWithSha224, H::Sha224, Ecdsa),
        (D::EcdsaWithSha256, H::Sha256, Ecdsa),
        (D::EcdsaWithSha384, H::Sha384, Ecdsa),
        (D::EcdsaWithSha512, H::Sha512, Ecdsa),
    ]
};

/// What `parameters` say without a field of its own: the hash and the
/// padding a *Digital Signature Algorithm* has in its name, that name if the
/// hash and the padding are said and it is not, the hash of the
/// `algorithm` of the key if it is one that hashes first, and what KMIP says
/// that is done if they do not say it (2.1 §4.16, 3.0 §4.16). They go beside
/// what is written, not over it: if the two contradict each other, the rules
/// see both.
fn meant(
    parameters: &CryptographicParameters,
    algorithm: Option<CryptographicAlgorithm>,
    version: Version,
) -> CryptographicParameters {
    use CryptographicAlgorithm as A;
    use DigitalSignatureAlgorithm as D;
    use HashingAlgorithm as H;
    let rsa = |of: A| (of == A::Rsa).then_some(PaddingMethod::Pkcs1V1_5);
    let named = parameters.digital_signature_algorithm;
    let written = parameters.padding_method.and_then(|found| found.known());
    let hashed = parameters.hashing_algorithm.and_then(|found| found.known());
    // The other way round: the name of what the fields say, all of them.
    let pads = written.filter(|padding| *padding != PaddingMethod::None);
    // Some servers call the algorithm of an ECDSA key EC.
    let signs = match algorithm {
        Some(A::Ec) => Some(A::Ecdsa),
        other => other,
    };
    let name = match (named, signs, pads) {
        (None, Some(A::Rsa), Some(PaddingMethod::Pss)) => Some(D::RsassaPss),
        (None, Some(of), padding) => SIGNATURES
            .iter()
            .find(|(_, hash, by)| *by == of && Some(*hash) == hashed && rsa(of) == padding)
            .map(|(name, ..)| *name),
        _ => None,
    };
    let says = named.and_then(|named| named.known());
    let (hash, padding) = match SIGNATURES.iter().find(|(name, ..)| Some(*name) == says) {
        Some((_, hash, of)) => (Some(*hash), rsa(*of)),
        None if says == Some(D::RsassaPss) => (None, Some(PaddingMethod::Pss)),
        None => {
            let name = algorithm.map_or("", |algorithm| algorithm.name());
            let hash = match name.rsplit_once("-with-") {
                Some((_, "SHA256")) => Some(H::Sha256),
                Some((_, "SHA512")) => Some(H::Sha512),
                _ => None,
            };
            (hash, None)
        }
    };
    let pss = |padding: PaddingMethod| padding == PaddingMethod::Pss;
    let masks = written.is_some_and(pss) || padding.is_some_and(pss);
    let generator = masks && parameters.mask_generator.is_none();
    let its_hash = masks && parameters.mask_generator_hashing_algorithm.is_none();
    let hedges = parameters.deterministic.is_none()
        && Tag::Deterministic.is_defined_in(version)
        && algorithm.is_some_and(|algorithm| algorithm.name().contains("-DSA-"));
    CryptographicParameters {
        digital_signature_algorithm: name.map(Into::into),
        hashing_algorithm: hash.map(Into::into),
        padding_method: padding.map(Into::into),
        mask_generator: generator.then(|| MaskGenerator::Mgf1.into()),
        mask_generator_hashing_algorithm: its_hash.then(|| H::Sha1.into()),
        deterministic: hedges.then_some(false),
        ..CryptographicParameters::default()
    }
}

/// `given`, with what it leaves out and `own` says. `None` if they are not of
/// this version of KMIP.
pub(crate) fn with_own(
    given: &CryptographicParameters,
    own: &CryptographicParameters,
    version: Version,
) -> Option<CryptographicParameters> {
    let item = |parameters: &CryptographicParameters| {
        let item = Attribute::CryptographicParameters(parameters.clone());
        item.encode(version).ok()
    };
    let (mut both, own) = (item(given)?, item(own)?);
    if let (Value::Structure(fields), Value::Structure(own)) = (&mut both.value, &own.value) {
        let left_out = |item: &&Ttlv| !fields.iter().any(|field| field.tag == item.tag);
        let left_out: Vec<Ttlv> = own.iter().filter(left_out).cloned().collect();
        fields.extend(left_out);
    }
    match Attribute::decode(&both, version) {
        Ok(Attribute::CryptographicParameters(both)) => Some(both),
        _ => None,
    }
}

/// Whether a signature of a key of `algorithm`, with `paddings`, is made
/// with something `field` says. Not so of the hash of Ed25519, Ed448, ML-DSA
/// and SLH-DSA: it is part of the algorithm. What is not known may be.
fn signs_with(
    field: Tag,
    algorithm: Option<CryptographicAlgorithm>,
    paddings: [Option<Enumerated<PaddingMethod>>; 2],
) -> bool {
    use CryptographicAlgorithm::{Dsa, Ec, Ecdh, Ecdsa, Ecmqv, Ed448, Ed25519};
    let name = algorithm.map_or("", |algorithm| algorithm.name());
    let whole = matches!(algorithm, Some(Ed25519 | Ed448))
        || name.starts_with("ML-DSA-")
        || name.starts_with("SLH-DSA-");
    let pads = !whole
        && !name.starts_with("Hash-")
        && !matches!(algorithm, Some(Dsa | Ecdsa | Ec | Ecdh | Ecmqv));
    match field {
        Tag::HashingAlgorithm => !whole,
        Tag::DigitalSignatureAlgorithm => !whole && !name.starts_with("Hash-"),
        Tag::PaddingMethod => pads,
        Tag::SaltLength
        | Tag::MaskGenerator
        | Tag::MaskGeneratorHashingAlgorithm
        | Tag::TrailerField => {
            let mut known = paddings.into_iter().flatten().peekable();
            pads && (known.peek().is_none() || known.any(|found| found == PaddingMethod::Pss))
        }
        _ => false,
    }
}

/// Whether a rule that requires `field` is about a signature of a key of
/// `algorithm`: what [`signs_with`] says, and the fields that nobody has to say, since
/// there is a value for who does not, but that the algorithm uses.
fn requires_of_a_signature(
    field: Tag,
    algorithm: Option<CryptographicAlgorithm>,
    paddings: [Option<Enumerated<PaddingMethod>>; 2],
) -> bool {
    use CryptographicAlgorithm::{Dsa, Ec, Ecdh, Ecdsa, Ecmqv, Ed448, Ed25519, Rsa};
    match field {
        Tag::CryptographicAlgorithm | Tag::KeyRoleType => true,
        Tag::ContextString | Tag::Internal => {
            !matches!(algorithm, Some(Rsa | Dsa | Ecdsa | Ec | Ecdh | Ecmqv))
        }
        Tag::Deterministic | Tag::Random => !matches!(algorithm, Some(Rsa | Ed25519 | Ed448)),
        Tag::ExternalMu => algorithm.is_none_or(|found| found.name().contains("ML-DSA-")),
        field => signs_with(field, algorithm, paddings),
    }
}

/// What the keys are compared with: one picture for all of them.
pub(crate) struct Against {
    policy: Arc<Policy>,
    members: Vec<Arc<Policy>>,
    tag: PolicyTag,
    version: Version,
    /// The attributes a *Create* would have, as far as the rules look.
    judged: Vec<Tag>,
}

impl Against {
    pub(crate) fn new(guard: &Guard, version: Version) -> Against {
        let state = guard.read();
        let mut judged = vec![
            Tag::Name,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicUsageMask,
        ];
        for rule in &state.policy.rules {
            let fields = KINDS
                .into_iter()
                .flat_map(|kind| engine::fields(rule, operation(kind), kind, version));
            for field in fields {
                if names::is_attribute(field) {
                    judged.push(field);
                } else {
                    judged.extend(STRUCTURES);
                }
            }
        }
        judged.retain(|tag| !SET_BY_THE_SERVER.iter().any(|(set, _)| set == tag));
        judged.sort_by_key(|tag| tag.value());
        judged.dedup();
        Against {
            policy: Arc::clone(&state.policy),
            members: state.members.clone(),
            tag: state.tag,
            version,
            judged,
        }
    }

    /// The version of KMIP of the connection.
    pub(crate) fn version(&self) -> Version {
        self.version
    }

    /// Whether a policy is in force: one of the members, or a store's floor,
    /// which is none of them.
    pub(crate) fn any(&self) -> bool {
        !self.members.is_empty() || !self.policy.rules.is_empty()
    }

    /// The names the rules are limited to: each matches itself.
    pub(crate) fn names(&self) -> impl Iterator<Item = &String> {
        self.policy.rules.iter().flat_map(|rule| {
            let when = rule.when.iter().filter_map(|(field, values)| match values {
                Values::Texts(names) if *field == Tag::Name => Some(names),
                _ => None,
            });
            when.flatten().chain(&rule.names)
        })
    }

    /// The attributes of a key [`rules_to_use`](Against::rules_to_use) looks
    /// at, but its *Cryptographic Parameters*.
    pub(crate) fn to_use(&self) -> Vec<Tag> {
        let mut tags = vec![
            Tag::Name,
            Tag::CryptographicAlgorithm,
            Tag::CryptographicLength,
            Tag::CryptographicDomainParameters,
        ];
        let when = self.policy.rules.iter().filter(|rule| of_a_use(rule));
        for (field, _) in when.flat_map(|rule| &rule.when) {
            match names::is_attribute(*field) {
                true => tags.push(*field),
                false => tags.extend(STRUCTURES),
            }
        }
        let others = [Tag::CryptographicParameters, Tag::DigitalSignatureAlgorithm];
        tags.retain(|tag| tag.is_defined_in(self.version) && !others.contains(tag));
        tags.sort_by_key(|tag| tag.value());
        tags.dedup();
        tags
    }

    /// What a key in use is asked for, to compare it with its recipe and to
    /// look at [its use](Against::rules_to_use).
    pub(crate) fn to_compare_and_use(&self) -> Vec<AttributeReference> {
        let mut wanted = to_compare();
        for tag in self
            .to_use()
            .into_iter()
            .chain([Tag::CryptographicParameters])
        {
            if !wanted.contains(&tag.into()) {
                wanted.push(tag.into());
            }
        }
        wanted
    }

    /// What the rules say of `operation` with the key of the attributes
    /// `read` and with `parameters` (`None`: the key's own). A request names
    /// the key and no more, so its type, its names and its algorithm are
    /// added, and what `parameters` mean without saying it ([`meant`]). A rule
    /// that looks at something nobody said, and would or might refuse it, is
    /// [`Unknown`](RulesToday::Unknown).
    pub(crate) fn rules_to_use(
        &self,
        operation: Operation,
        kind: ObjectType,
        read: &GetAttributesResponse,
        parameters: Option<&CryptographicParameters>,
    ) -> RulesToday {
        let own = read.attributes.iter().find_map(|item| match item {
            Attribute::CryptographicParameters(own) => Some(own),
            _ => None,
        });
        let algorithm = read.attributes.iter().find_map(|item| match item {
            Attribute::CryptographicAlgorithm(found) => found.known(),
            _ => None,
        });
        let unread = |tag: Tag| read.unread_attributes.iter().any(|item| item.tag == tag);
        let own_unread = unread(Tag::CryptographicParameters);
        // What `parameters` leave out the server may take from the key's own,
        // or not: the rules are asked about both.
        let mut inherits = RulesToday::Allowed;
        if let (Some(given), Some(own)) = (parameters, own)
            && let Some(both) = with_own(given, own, self.version)
            && both != *given
        {
            inherits = self.rules_to_use(operation, kind, read, Some(&both));
            if matches!(inherits, RulesToday::Refused { .. }) {
                return inherits;
            }
        }
        let parameters = parameters.or(own).cloned().unwrap_or_default();
        let meant = meant(&parameters, algorithm, self.version);
        let type_of_key = Value::Enumeration(kind.value());
        let mut items = vec![Ttlv::new(Tag::ObjectType, type_of_key)];
        for parameters in [&parameters, &meant] {
            let parameters = Attribute::CryptographicParameters(parameters.clone());
            let Ok(item) = parameters.encode(self.version) else {
                return RulesToday::Unknown(
                    "its Cryptographic Parameters are not of this version of KMIP".into(),
                );
            };
            items.push(item);
        }
        let looked_at = self.to_use();
        let mut not_read: Vec<Tag> = looked_at.iter().copied().filter(|t| unread(*t)).collect();
        for attribute in &read.attributes {
            let Some(tag) = attribute.tag().known().filter(|t| looked_at.contains(t)) else {
                continue;
            };
            match attribute.encode(self.version) {
                Ok(item) => items.push(item),
                Err(_) => not_read.push(tag),
            }
        }
        let with_domain = algorithm.is_none_or(|found| WITH_DOMAIN.contains(&found));
        let paddings = [parameters.padding_method, meant.padding_method];
        let not_said = |field: Tag| {
            !engine::has(&items, field)
                && (not_read.contains(&field)
                    || ALWAYS.contains(&field)
                    || (with_domain && [Tag::RecommendedCurve, Tag::Qlength].contains(&field))
                    || (own_unread && !names::is_attribute(field))
                    || signs_with(field, algorithm, paddings))
        };
        let structure_not_read = STRUCTURES.iter().any(|tag| not_read.contains(tag));
        let scope_not_said = |field: Tag| {
            not_said(field)
                || (!engine::has(&items, field)
                    && (NOT_READ.contains(&field)
                        || (structure_not_read && !names::is_attribute(field))))
        };
        let own_says = |field: Tag| {
            own.is_some_and(|own| {
                let own = Attribute::CryptographicParameters(own.clone());
                own.encode(self.version)
                    .is_ok_and(|item| engine::has(&[item], field))
            })
        };
        let signs = matches!(operation, Operation::Sign | Operation::SignatureVerify);
        let request = RequestBatchItem::new(operation, items.clone());
        let item = engine::Item::of(&request, Some(self.version));
        let mut unknown = None;
        for rule in self.policy.rules.iter().filter(|rule| of_a_use(rule)) {
            let mut rule = rule.clone();
            let mut missing = None;
            rule.when.retain(|(field, _)| {
                let gone = scope_not_said(*field);
                if gone {
                    missing = Some(*field);
                }
                !gone
            });
            if !engine::in_scope(&rule, &item) {
                continue;
            }
            let refused = engine::refusal(&rule, &item);
            if refused.is_some() && matches!(rule.effect, Effect::Require) {
                // The algorithm has no use for it, as a hash for Ed25519.
                if signs && !requires_of_a_signature(rule.field, algorithm, paddings) {
                    continue;
                }
                // The key may say it, or says it and the server may take it from
                // there.
                if own_unread || own_says(rule.field) {
                    missing = missing.or(Some(rule.field));
                }
            }
            match (refused, missing) {
                (Some(message), None) => {
                    return RulesToday::Refused {
                        message: engine::with_reason(message, &rule),
                        policy: rule.owner,
                        rule: rule.id,
                    };
                }
                (None, _) if !not_said(rule.field) => {}
                (_, missing) => {
                    let field = missing.unwrap_or(rule.field).name();
                    unknown.get_or_insert_with(|| {
                        format!(
                            "policy {:?}, rule {:?}: neither the key nor the Cryptographic Parameters say the {field}",
                            rule.owner, rule.id
                        )
                    });
                }
            }
        }
        unknown.map_or(inherits, RulesToday::Unknown)
    }

    /// What each key is asked for.
    pub(crate) fn wanted(&self) -> Vec<AttributeReference> {
        let mut wanted: Vec<AttributeReference> = Vec::new();
        let tags = TO_ROTATE.into_iter().chain(self.judged.iter().copied());
        for one in tags
            .map(Into::into)
            .chain(tag::PLACES.into_iter().filter_map(tag::reference))
        {
            if !wanted.contains(&one) {
                wanted.push(one);
            }
        }
        wanted
    }

    /// The policies and the recipe of the mark of a key.
    fn mark(&self, read: &GetAttributesResponse) -> (MadeUnder, Vec<MarkedPolicy>, Option<String>) {
        let unknown = (MadeUnder::Unknown, Vec::new(), None);
        let Some(mark) = tag::of(&read.attributes, self.tag) else {
            let unread = read.unread_attributes.iter().any(|item| {
                [
                    Tag::ApplicationSpecificInformation,
                    Tag::Attribute,
                    Tag::Description,
                ]
                .iter()
                .any(|tag| item.tag == *tag)
            });
            return if unread {
                unknown
            } else {
                (MadeUnder::Unmarked, Vec::new(), None)
            };
        };
        let Some((policies, recipe)) = tag::parse(mark) else {
            return unknown;
        };
        let in_force = policies.len() == self.members.len()
            && self.members.iter().all(|member| {
                policies.iter().any(|policy| {
                    policy.name == member.name() && policy.version == member.version()
                })
            });
        let made_under = if in_force {
            MadeUnder::InForce
        } else {
            MadeUnder::Other
        };
        (made_under, policies, recipe)
    }

    /// Puts the request that would make the key through the rules, as any
    /// request is. The rules that look at something the server did not say
    /// are left out, and then no answer but a refusal is certain. Only the
    /// rules `looked_at` are.
    pub(crate) fn rules(
        &self,
        kind: ObjectType,
        read: &GetAttributesResponse,
        looked_at: impl Fn(&Rule) -> bool,
    ) -> RulesToday {
        let mut unread: Vec<Tag> = read
            .unread_attributes
            .iter()
            .filter_map(|item| item.tag.known())
            .collect();
        let mut items = Vec::new();
        for attribute in &read.attributes {
            let Some(tag) = attribute.tag().known() else {
                continue;
            };
            if !self.judged.contains(&tag) {
                continue;
            }
            match attribute.encode(self.version) {
                Ok(item) => items.push(item),
                Err(_) => unread.push(tag),
            }
        }
        // Secret data has no Cryptographic Domain Parameters either (2.1 4.12).
        let with_domain = kind != ObjectType::SecretData
            && !read.attributes.iter().any(|attribute| {
                matches!(attribute, Attribute::CryptographicAlgorithm(found)
                if !found.known().is_some_and(|found| WITH_DOMAIN.contains(&found)))
            });
        let (makes, attributes, private, public) = match kind {
            ObjectType::PrivateKey => (Makes::KeyPair, Vec::new(), items.clone(), Vec::new()),
            ObjectType::PublicKey => (Makes::KeyPair, Vec::new(), Vec::new(), items.clone()),
            other => (Makes::Object(other), items.clone(), Vec::new(), Vec::new()),
        };
        let message = engine::creation(self.version, makes, attributes, private, public);
        let made = engine::Item::of(&message.batch_items[0], Some(self.version));
        // The field `rule` looks at that the server did not say, if any.
        let missing = |rule: &Rule| {
            let fields = engine::fields(rule, operation(kind), kind, self.version);
            let gone = |field: &Tag| {
                if unread.contains(field) || NOT_READ.contains(field) {
                    true
                } else if names::is_attribute(*field) {
                    let exempt =
                        kind == ObjectType::SecretData && *field == Tag::CryptographicAlgorithm;
                    ALWAYS.contains(field) && !exempt && !engine::has(&items, *field)
                } else if [Tag::RecommendedCurve, Tag::Qlength].contains(field)
                    && !engine::has(&items, *field)
                    && with_domain
                {
                    true
                } else {
                    // In a structure that could not be read; or a field
                    // of the request only, which a key does not show.
                    STRUCTURES.iter().any(|tag| unread.contains(tag))
                        || (matches!(rule.effect, Effect::Require)
                            && *field == rule.field
                            && !engine::has(&items, *field))
                }
            };
            // What the key does say may be enough to leave the rule out, and
            // so may what it does not have, an attribute or a field of one,
            // unless another rule fills it in.
            let absent = |field: Tag| {
                let fills = |rule: &Rule| matches!(rule.effect, Effect::Fill(_));
                let mut rules = self.policy.rules.iter();
                !rules.any(|rule| rule.field == field && fills(rule))
            };
            let mut known = rule.clone();
            known.when.retain(|(field, _)| {
                !gone(field) && (engine::has(&items, *field) || absent(*field))
            });
            if gone(&Tag::Name) {
                known.names.clear();
            }
            if !engine::in_scope(&known, &made) {
                return None;
            }
            fields.into_iter().find(gone)
        };
        // A rule on the other key of a pair says nothing of this one.
        let own = |rule: &Rule| rule.object_types.is_empty() || rule.object_types.contains(&kind);
        let outcome = engine::evaluate(&self.policy, &message, false, |rule| {
            looked_at(rule) && own(rule) && missing(rule).is_none()
        });
        if let Some(refused) = outcome.refused.into_iter().next() {
            return RulesToday::Refused {
                policy: refused.owner,
                rule: refused.rule,
                message: refused.message,
            };
        }
        let refuses = |rule: &&Rule| {
            looked_at(rule)
                && matches!(
                    rule.effect,
                    Effect::Allow(_) | Effect::Deny(_) | Effect::Require
                )
        };
        self.policy
            .rules
            .iter()
            .filter(refuses)
            .find_map(|rule| missing(rule).map(|field| (rule, field)))
            .map_or(RulesToday::Allowed, |(rule, field)| {
                RulesToday::Unknown(format!(
                    "policy {:?}, rule {:?}: the {} of the key was not read",
                    rule.owner,
                    rule.id,
                    field.name()
                ))
            })
    }

    /// Compares `key` with the policies; `read` is what the server says of it.
    fn judge(&self, key: &mut InventoryKey, read: &Result<GetAttributesResponse, String>) {
        let Ok(read) = read else {
            key.made_under = MadeUnder::Unknown;
            key.today = RulesToday::Unknown("its attributes could not be read".to_string());
            return;
        };
        (key.made_under, key.policies, key.recipe) = self.mark(read);
        key.today = if self.any() {
            self.rules(key.object_type, read, |_| true)
        } else {
            RulesToday::Unknown("no policy is in force".to_string())
        };
        // KMIP leaves a replaced key Active, without its name.
        let unnamed = key.names.is_empty();
        let name_unread = read
            .unread_attributes
            .iter()
            .any(|item| item.tag == Tag::Name);
        let recipe = key.recipe.as_deref();
        key.due = recipe
            .and_then(|recipe| self.policy.recipe(recipe))
            .and_then(|recipe| match recipe.rotate_every() {
                Some(every) if key.object_type != ObjectType::PublicKey => match key.state? {
                    State::Active if name_unread => None,
                    State::Active if !unnamed => {
                        would_rotate(read, recipe, every, self.tag, self.version)
                    }
                    _ => Some(false),
                },
                _ => Some(false),
            });
    }
}

/// What the server says of a key, and nothing of the policies. `None` for an
/// object that is not a key: the server did not look at the type it was asked
/// for.
fn key(
    kind: ObjectType,
    id: Identifier,
    read: &Result<GetAttributesResponse, String>,
) -> Option<InventoryKey> {
    let mut key = InventoryKey {
        unique_identifier: id,
        object_type: kind,
        names: Vec::new(),
        state: None,
        algorithm: None,
        length: None,
        quantum_safe: None,
        made_under: MadeUnder::NotAsked,
        policies: Vec::new(),
        recipe: None,
        today: RulesToday::NotAsked,
        due: None,
        error: None,
    };
    let read = match read {
        Ok(read) => read,
        Err(error) => {
            key.error = Some(error.clone());
            return Some(key);
        }
    };
    for attribute in &read.attributes {
        match attribute {
            Attribute::ObjectType(found) => {
                key.object_type = found.known().filter(|found| KINDS.contains(found))?;
            }
            Attribute::Name(name) => key.names.push(name.value.clone()),
            Attribute::CryptographicAlgorithm(found) => key.algorithm = Some(*found),
            Attribute::CryptographicLength(length) => key.length = Some(*length),
            _ => {}
        }
    }
    key.state = state(&read.attributes);
    key.quantum_safe = quantum_safe(key.algorithm, key.length);
    Some(key)
}

/// Which attributes of a key came and cannot be read, in words.
fn cannot_be_read(read: &GetAttributesResponse) -> Option<String> {
    let unread = |tag: &Tag| read.unread_attributes.iter().any(|item| item.tag == *tag);
    let unread: Vec<&str> = WITHOUT_POLICIES
        .into_iter()
        .filter(unread)
        .map(|tag| tag.name())
        .collect();
    (!unread.is_empty()).then(|| format!("its {} cannot be read", unread.join(", ")))
}

/// Whether a key of `algorithm` and `length` bits resists a quantum
/// computer, as NIST reads it: AES-128 defines its security category 1, so
/// a cipher of 128 bits does; Shor breaks the rest but the post-quantum
/// schemes, and a hybrid is as strong as its post-quantum half.
fn quantum_safe(
    algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    length: Option<i32>,
) -> Option<bool> {
    use CryptographicAlgorithm as A;
    let algorithm = algorithm?.known()?;
    match algorithm {
        A::Aes
        | A::Camellia
        | A::Aria
        | A::ChaCha20
        | A::ChaCha20Poly1305
        | A::Twofish
        | A::Seed
        | A::Sm4 => length.map(|length| length >= 128),
        A::Xmss | A::X25519mlkem768 | A::Secp256r1mlkem768 => Some(true),
        A::Des
        | A::TripleDes
        | A::Rsa
        | A::Dsa
        | A::Ecdsa
        | A::Dh
        | A::Ecdh
        | A::Ecmqv
        | A::Ec
        | A::Ed25519
        | A::Ed448
        | A::X25519
        | A::X448
        | A::GostR34_10_2012
        | A::Sm2 => Some(false),
        _ => {
            let name = algorithm.name();
            let name = name.strip_prefix("Hash-").unwrap_or(name);
            ["ML-KEM-", "ML-DSA-", "SLH-DSA-"]
                .iter()
                .any(|scheme| name.starts_with(scheme))
                .then_some(true)
        }
    }
}

fn yes_no(value: &serde_json::Value) -> &'static str {
    value
        .as_bool()
        .map_or("unknown", |yes| if yes { "yes" } else { "no" })
}

/// The name of the number `value` of an enumeration; empty for null.
fn name_of<T: Enumeration>(value: &serde_json::Value) -> String {
    value
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .map(|value| Enumerated::<T>::from_value(value).to_string())
        .unwrap_or_default()
}

/// Whether an inventory in its JSON says something of the policies of `key`.
fn was_judged(key: &serde_json::Value) -> bool {
    !key["made_under"].is_null()
}

/// The CSV of an inventory in its JSON (that of the C ABI). Without policies
/// their columns are empty.
fn csv_of(inventory: &serde_json::Value) -> String {
    let mut csv = String::from(
        "unique_identifier,object_type,names,state,algorithm,length,quantum_safe,\
         made_under,recipe,today,why,due,error\r\n",
    );
    for key in inventory["keys"].as_array().into_iter().flatten() {
        let text = |value: &serde_json::Value| match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Null => String::new(),
            other => other.to_string(),
        };
        let names: Vec<String> = key["names"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect();
        let row = [
            text(&key["unique_identifier"]),
            name_of::<ObjectType>(&key["object_type"]),
            names.join(";"),
            name_of::<State>(&key["state"]),
            name_of::<CryptographicAlgorithm>(&key["algorithm"]),
            text(&key["length"]),
            yes_no(&key["quantum_safe"]).to_string(),
            text(&key["made_under"]).replace(' ', "-"),
            text(&key["recipe"]),
            text(&key["today"]["rules"]),
            text(&key["today"]["why"]),
            if was_judged(key) {
                yes_no(&key["due"]).to_string()
            } else {
                String::new()
            },
            text(&key["error"]),
        ];
        let row: Vec<String> = row.iter().map(|value| cell(value)).collect();
        csv.push_str(&row.join(","));
        csv.push_str("\r\n");
    }
    csv
}

/// `seconds` since 1970 as RFC 3339 writes it; `None` out of its years, 0 to
/// 9999.
fn rfc3339(seconds: i64) -> Option<String> {
    // Howard Hinnant's days-to-civil.
    let z = seconds.div_euclid(86_400) + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let of_day = seconds.rem_euclid(86_400);
    let (hour, minute, second) = (of_day / 3_600, of_day / 60 % 60, of_day % 60);
    (0..=9999)
        .contains(&year)
        .then(|| format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"))
}

/// A property of a component: `kmipkit:` and `name`.
fn property(name: &str, value: &str) -> serde_json::Value {
    serde_json::json!({ "name": format!("kmipkit:{name}"), "value": value })
}

/// The algorithms seen, each with its place.
type Algorithms = HashMap<String, usize>;

/// The `bom-ref` of the algorithm `name`, whose component is written later.
fn algorithm_ref(algorithms: &mut Algorithms, name: &str) -> String {
    if !algorithms.contains_key(name) {
        algorithms.insert(name.to_string(), algorithms.len());
    }
    format!("algorithm:{name}")
}

/// The components of the certificate `one`, in its JSON: itself and, unless
/// its public key is one of the `keys` of the inventory, that key, as the
/// certificate has it.
fn certificate_components(
    one: &serde_json::Value,
    keys: &HashSet<&str>,
    algorithms: &mut Algorithms,
) -> Vec<serde_json::Value> {
    use serde_json::json;
    let text = |field: &str| one[field].as_str().filter(|text| !text.is_empty());
    let id = one["unique_identifier"].as_str().unwrap_or_default();
    let mut certificate = json!({});
    // It has a value that was read, and so what follows is from it.
    let was_read = one["subject"].is_string();
    if was_read {
        certificate["certificateFormat"] = json!("X.509");
    }
    for (field, name) in [("subject", "subjectName"), ("issuer", "issuerName")] {
        if let Some(value) = one[field].as_str() {
            certificate[name] = json!(value);
        }
    }
    for (field, name) in [
        ("not_before", "notValidBefore"),
        ("not_after", "notValidAfter"),
    ] {
        if let Some(date) = one[field].as_i64().and_then(rfc3339) {
            certificate[name] = json!(date);
        }
    }
    if let Some(name) = text("signature_algorithm") {
        certificate["signatureAlgorithmRef"] = json!(algorithm_ref(algorithms, name));
    }
    let mut properties = Vec::new();
    let mut public_key = None;
    match text("public_key") {
        Some(key) if keys.contains(key) => {
            certificate["subjectPublicKeyRef"] = json!(format!("key:{key}"));
        }
        linked => {
            // Not in the inventory: no component has it.
            properties.extend(linked.map(|key| property("public-key", key)));
            if was_read {
                let reference = format!("certificate-key:{id}");
                certificate["subjectPublicKeyRef"] = json!(reference);
                let mut material = json!({ "type": "public-key" });
                let algorithm = text("key_algorithm");
                let length = one["key_length"].as_u64();
                if let Some(name) = algorithm {
                    material["algorithmRef"] = json!(algorithm_ref(algorithms, name));
                }
                if let Some(length) = length {
                    material["size"] = json!(length);
                }
                let known = algorithm.and_then(CryptographicAlgorithm::from_name);
                let safe = quantum_safe(
                    known.map(Into::into),
                    length.and_then(|length| i32::try_from(length).ok()),
                );
                public_key = Some(json!({
                    "type": "cryptographic-asset",
                    "bom-ref": reference,
                    "name": format!("public key of {}", text("subject").unwrap_or(id)),
                    "cryptoProperties": {
                        "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": material,
                    },
                    "properties": [property("quantum-safe", yes_no(&json!(safe)))],
                }));
            }
        }
    }
    let state = name_of::<State>(&one["state"]);
    if !state.is_empty() {
        properties.push(property("state", &state));
    }
    for (field, name) in [
        ("serial_number", "serial-number"),
        ("replaced_by", "replaced-by"),
        ("error", "error"),
    ] {
        properties.extend(text(field).map(|value| property(name, value)));
    }
    let alternative = one["alternative_names"].as_array().into_iter().flatten();
    let alternative = alternative.filter_map(|name| name.as_str());
    properties.extend(alternative.map(|name| property("alternative-name", name)));
    let name = one["names"][0].as_str().filter(|name| !name.is_empty());
    let name = name.or(text("subject")).unwrap_or(id);
    let mut its = json!({ "assetType": "certificate" });
    if certificate != json!({}) {
        its["certificateProperties"] = certificate;
    }
    let itself = json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("certificate:{id}"),
        "name": name,
        "cryptoProperties": its,
        "properties": properties,
    });
    std::iter::once(itself).chain(public_key).collect()
}

/// The CycloneDX 1.6 CBOM of an inventory in its JSON, and of the
/// `certificates` in theirs: a `cryptographic-asset` for each key and each
/// certificate, and one for each algorithm.
fn cbom_of(inventory: &serde_json::Value, certificates: Option<&serde_json::Value>) -> String {
    use serde_json::{Value as Json, json};
    let mut components = Vec::new();
    let mut algorithms = Algorithms::new();
    for key in inventory["keys"].as_array().into_iter().flatten() {
        let id = key["unique_identifier"].as_str().unwrap_or_default();
        let kind = match name_of::<ObjectType>(&key["object_type"]).as_str() {
            "Symmetric Key" => "secret-key",
            "Private Key" => "private-key",
            "Public Key" => "public-key",
            _ => "other",
        };
        let mut material = json!({ "type": kind, "id": id });
        let state = name_of::<State>(&key["state"]);
        // The states CycloneDX has. What a key that was compromised protected
        // is exposed, destroyed or not; the property has KMIP's state.
        let in_cyclonedx = match state.as_str() {
            "Pre-Active" => Some("pre-activation"),
            "Active" => Some("active"),
            "Deactivated" => Some("deactivated"),
            "Compromised" | "Destroyed Compromised" => Some("compromised"),
            "Destroyed" => Some("destroyed"),
            _ => None,
        };
        if let Some(state) = in_cyclonedx {
            material["state"] = json!(state);
        }
        if let Some(length) = key["length"].as_u64() {
            material["size"] = json!(length);
        }
        let algorithm = name_of::<CryptographicAlgorithm>(&key["algorithm"]);
        if !algorithm.is_empty() {
            material["algorithmRef"] = json!(algorithm_ref(&mut algorithms, &algorithm));
        }
        let mut properties = vec![property("quantum-safe", yes_no(&key["quantum_safe"]))];
        if let Some(made_under) = key["made_under"].as_str() {
            properties.extend([
                property("made-under", &made_under.replace(' ', "-")),
                property(
                    "rules-today",
                    key["today"]["rules"].as_str().unwrap_or_default(),
                ),
                property("due", yes_no(&key["due"])),
            ]);
        }
        if !state.is_empty() {
            properties.push(property("state", &state));
        }
        for (name, value) in [("recipe", &key["recipe"]), ("error", &key["error"])] {
            if let Some(value) = value.as_str() {
                properties.push(property(name, value));
            }
        }
        let name = key["names"][0].as_str();
        let name = name.filter(|name| !name.is_empty()).unwrap_or(id);
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("key:{id}"),
            "name": name,
            "cryptoProperties": {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": material,
            },
            "properties": properties,
        }));
    }
    let is_complete = |of: &Json| of["complete"].as_bool().unwrap_or(false);
    let mut complete = is_complete(inventory);
    if let Some(certificates) = certificates {
        complete &= is_complete(certificates);
        let keys = inventory["keys"].as_array().into_iter().flatten();
        let keys = keys
            .filter_map(|key| key["unique_identifier"].as_str())
            .collect();
        for one in certificates["certificates"]
            .as_array()
            .into_iter()
            .flatten()
        {
            components.extend(certificate_components(one, &keys, &mut algorithms));
        }
    }
    let mut algorithms: Vec<(String, usize)> = algorithms.into_iter().collect();
    algorithms.sort_by_key(|(_, place)| *place);
    components.extend(algorithms.iter().map(|(algorithm, _)| {
        json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("algorithm:{algorithm}"),
            "name": algorithm,
            "cryptoProperties": { "assetType": "algorithm" },
        })
    }));
    let bom: Json = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": { "components": [{
                "type": "library",
                "name": "kmipkit-agility",
                "version": env!("CARGO_PKG_VERSION"),
            }]},
            "properties": [{
                "name": "kmipkit:complete",
                "value": complete.to_string(),
            }],
        },
        "components": components,
    });
    serde_json::to_string_pretty(&bom).expect("JSON of JSON values")
}

impl Inventory {
    /// As JSON (from 1.6.0 on): what the C library gives its callers. Its
    /// format is in `kmipkit_agility.h`: a key may be added, not changed.
    pub fn to_json(&self) -> String {
        crate::steps::inventory_json(self).to_string()
    }

    /// The inventory as CSV (RFC 4180, from 1.1.0 on): a header and one
    /// row for each key; names are joined by `;`, and a cell that a
    /// spreadsheet would take for a formula begins with `'`, as does a name
    /// after a `;`. The columns
    /// are always the same: those of the policies are empty if there were
    /// none.
    pub fn csv(&self) -> String {
        csv_of(&crate::steps::inventory_json(self))
    }

    /// The inventory as a CycloneDX 1.6 CBOM in JSON (from 1.1.0 on): a
    /// `cryptographic-asset` component for each key (its type, state, size
    /// and algorithm), one for each algorithm, and the rest of what the
    /// inventory says in `kmipkit:` properties (`quantum-safe`,
    /// `made-under`, `rules-today`, `due`, `state`, `recipe`, `error`).
    /// Without policies, `made-under`, `rules-today`, `due` and `recipe` are
    /// not there.
    pub fn cbom(&self) -> String {
        cbom_of(&crate::steps::inventory_json(self), None)
    }

    /// [`cbom`](Inventory::cbom), with the `certificates` that
    /// [`certificates`](crate::certificates) read from the same server (from
    /// 1.3.0 on): a component of the type `certificate` for each one, with
    /// its subject, its issuer, its dates, the algorithm of its signature and
    /// its public key: the key of this inventory it is linked to or, if there
    /// is none, a component of its own. In `kmipkit:` properties, its `state`,
    /// `serial-number`, `alternative-name` (one for each), `replaced-by`, the
    /// `public-key` it is linked to if this inventory has not got it, and
    /// `error`, why it could not be read. It is `complete` if both are.
    /// Whether one [expires](crate::InventoryCertificate::expiring) is left
    /// out: that is an answer about a day, and the date is there.
    pub fn cbom_with(&self, certificates: &CertificateInventory) -> String {
        let certificates = crate::steps::certificates_json(certificates);
        cbom_of(&crate::steps::inventory_json(self), Some(&certificates))
    }

    /// For the C ABI: the CSV (`cbom` false) or the CBOM of an inventory in
    /// its JSON; `None` if `json` is not one.
    #[doc(hidden)]
    pub fn export_json(json: &str, cbom: bool) -> Option<String> {
        let inventory = listed(json, "keys")?;
        Some(if cbom {
            cbom_of(&inventory, None)
        } else {
            csv_of(&inventory)
        })
    }

    /// For the C ABI: [`cbom_with`](Inventory::cbom_with) of an inventory and
    /// of certificates in their JSON. An error: which of them is not one.
    #[doc(hidden)]
    pub fn cbom_json(json: &str, certificates: &str) -> Result<String, &'static str> {
        let inventory = listed(json, "keys").ok_or("inventory is not the JSON of an inventory")?;
        let certificates = listed(certificates, "certificates")
            .ok_or("certificates is not the JSON of the certificates of a server")?;
        Ok(cbom_of(&inventory, Some(&certificates)))
    }
}

/// The JSON of an inventory whose list is `of`; `None` if it is not one.
fn listed(json: &str, of: &str) -> Option<serde_json::Value> {
    let read: serde_json::Value = serde_json::from_str(json).ok()?;
    (read[of].is_array() && read["complete"].is_boolean()).then_some(read)
}

/// The operation that makes an object of type `kind`.
fn operation(kind: ObjectType) -> Operation {
    match kind {
        ObjectType::PrivateKey | ObjectType::PublicKey => Operation::CreateKeyPair,
        _ => Operation::Create,
    }
}

impl Guard {
    /// Reads the keys the client can see (symmetric keys, private and public
    /// keys, secret data) and compares each with the policies in force:
    /// under which it was made, whether the rules would let it be made
    /// today, and whether it is due to rotate. It changes nothing: it sends
    /// *Locate*, in pages, and one *Get Attributes* for each key, so on a
    /// server with many keys it takes a while.
    ///
    /// It fails only if the keys cannot be listed: a *Locate* fails, or they do
    /// not end in the [time limit](InventoryOptions::time_limit). A key whose
    /// attributes cannot be read is listed with the
    /// [error](InventoryKey::error), and if the connection is lost or the time
    /// is over, so are the keys left to read. What the server
    /// does not say is said to be unknown. A key made or destroyed while it
    /// runs may be missing, or make another one be.
    ///
    /// The rules are those on making an object; the request they are asked
    /// about has the attributes the rules look at, as the server says them,
    /// and what a `fill` rule would add is added. So a key replaced by a
    /// rotation, which has no name left, is refused by a rule that requires
    /// one, and a rule limited by `names` does not apply to it; nor to a
    /// public key, unless one of the `names` is its own.
    pub fn inventory(
        &self,
        client: &mut Client,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        let client = &mut AnyClient::of(client);
        now(self.inventory_of(client, options)).map_err(|why| client.later(why))
    }

    /// [`inventory`](Guard::inventory), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn inventory_async(
        &self,
        client: &mut kmipkit::aio::Client,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        let client = &mut AnyClient::of_async(client);
        let found = self.inventory_of(client, options).await;
        found.map_err(|why| client.later(why))
    }

    pub(crate) async fn inventory_of(
        &self,
        client: &mut AnyClient<'_>,
        options: InventoryOptions,
    ) -> Result<Inventory, Error> {
        let against = Against::new(self, client.version());
        Ok(keys_of(client, Some(&against), options).await?)
    }
}

/// Reads the keys the client can see, as [`Guard::inventory`] does, and
/// compares them with nothing: for a program that has no policies and wants to
/// know what is in the server (from 1.3.0 on). Of each key it asks for its
/// type, its names, its state, its algorithm and its length, and says
/// [whether it resists a quantum computer](InventoryKey::quantum_safe).
/// [`Inventory::csv`], [`Inventory::cbom`] and [`Inventory::cbom_with`] write
/// it out.
///
/// It changes nothing, and it fails only if the keys cannot be listed: a
/// *Locate* fails, or they do not end in the
/// [time limit](InventoryOptions::time_limit). A key that cannot be read is
/// listed with the [error](InventoryKey::error), which also says if the server
/// gave one of those attributes and it cannot be read.
///
/// If the client has the hook of a [`Guard`], its requests pass it as any
/// other.
pub fn inventory(client: &mut Client, options: InventoryOptions) -> Result<Inventory, Error> {
    let client = &mut AnyClient::of(client);
    now(keys_of(client, None, options)).map_err(|why| client.later(why))
}

/// [`inventory`], with the asynchronous client.
#[cfg(feature = "tokio")]
pub async fn inventory_async(
    client: &mut kmipkit::aio::Client,
    options: InventoryOptions,
) -> Result<Inventory, Error> {
    let client = &mut AnyClient::of_async(client);
    let found = keys_of(client, None, options).await;
    found.map_err(|why| client.later(why))
}

/// The keys of the server; `against`: the policies they are compared with.
pub(crate) async fn keys_of(
    client: &mut AnyClient<'_>,
    against: Option<&Against>,
    options: InventoryOptions,
) -> Result<Inventory, Failed> {
    let wanted = against.map_or_else(
        || WITHOUT_POLICIES.into_iter().map(Into::into).collect(),
        Against::wanted,
    );
    client.within = Some(Within::of(options));
    let (found, complete) = locate(client, &KINDS, options).await?;
    let mut keys = Vec::new();
    let mut kept = 0;
    // Why nothing more is asked for: the time is over, or the connection was
    // lost. Of that, the client has tried again by itself: asking for each key
    // left would wait for the same failure each time.
    let mut lost: Option<String> = None;
    for (kind, id) in found {
        let read = match &lost {
            Some(error) => Err(error.clone()),
            None => client
                .attributes(&id, wanted.clone())
                .await
                .map_err(|error| {
                    let text = error.to_string();
                    if error.lost() {
                        lost = Some(text.clone());
                    }
                    text
                }),
        };
        let Some(mut key) = key(kind, id, &read) else {
            continue;
        };
        match (against, &read) {
            (Some(against), _) => against.judge(&mut key, &read),
            (None, Ok(read)) => key.error = cannot_be_read(read),
            (None, Err(_)) => {}
        }
        let made_under = key
            .policies
            .iter()
            .flat_map(|one| [&one.name, &one.version]);
        let today = match &key.today {
            RulesToday::Refused { message, .. } | RulesToday::Unknown(message) => Some(message),
            _ => None,
        };
        let said = [&key.recipe, &key.error].into_iter().flatten();
        let texts = key.names.iter().chain(made_under).chain(today).chain(said);
        keep(&mut kept, texts)?;
        keys.push(key);
    }
    Ok(Inventory { keys, complete })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantum_safety_is_said_only_when_known() {
        use CryptographicAlgorithm as A;
        let of = |algorithm: A, length| quantum_safe(Some(algorithm.into()), length);
        assert_eq!(of(A::Aes, Some(256)), Some(true));
        assert_eq!(of(A::Aes, Some(128)), Some(true));
        assert_eq!(of(A::ChaCha20Poly1305, Some(256)), Some(true));
        assert_eq!(of(A::Des, Some(56)), Some(false));
        assert_eq!(of(A::TripleDes, Some(168)), Some(false));
        assert_eq!(of(A::X25519, None), Some(false));
        assert_eq!(of(A::X448, None), Some(false));
        assert_eq!(of(A::GostR34_10_2012, None), Some(false));
        assert_eq!(of(A::Xmss, None), Some(true));
        assert_eq!(of(A::X25519mlkem768, None), Some(true));
        assert_eq!(of(A::Secp256r1mlkem768, None), Some(true));
        assert_eq!(of(A::Aes, None), None);
        assert_eq!(of(A::Rsa, Some(4096)), Some(false));
        assert_eq!(of(A::Ecdsa, None), Some(false));
        assert_eq!(of(A::MlKem768, None), Some(true));
        assert_eq!(of(A::MlDsa65, None), Some(true));
        assert_eq!(of(A::SlhDsaShake128s, None), Some(true));
        assert_eq!(of(A::HashSlhDsaSha2_128sWithSha256, None), Some(true));
        assert_eq!(of(A::HmacSha256, Some(256)), None);
        assert_eq!(
            quantum_safe(Some(Enumerated::Unknown(0x8000_0001)), Some(256)),
            None
        );
        assert_eq!(quantum_safe(None, Some(256)), None);
    }

    #[test]
    fn a_date_is_that_of_rfc_3339() {
        let of = |seconds| rfc3339(seconds).unwrap();
        assert_eq!(of(0), "1970-01-01T00:00:00Z");
        assert_eq!(of(951_782_399), "2000-02-28T23:59:59Z");
        assert_eq!(of(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(of(-1), "1969-12-31T23:59:59Z");
        // The last date of X.509, and no year of five digits.
        assert_eq!(of(253_402_300_799), "9999-12-31T23:59:59Z");
        assert_eq!(rfc3339(253_402_300_800), None);
        assert_eq!(rfc3339(i64::MIN), None);
        assert_eq!(rfc3339(i64::MAX), None);
    }

    #[test]
    fn so_much_text_is_kept_and_no_more() {
        let mut kept = MOST_TEXT - 4;
        let text = "1234".to_string();
        assert!(keep(&mut kept, [&text]).is_ok());
        let Err(Failed::Here(Error::InvalidResponse(why))) = keep(&mut kept, [&text]) else {
            panic!("kept");
        };
        assert!(why.to_string().contains("268435456 bytes"), "{why}");
    }

    #[test]
    fn each_algorithm_is_in_the_cbom_once_in_the_order_of_the_keys() {
        let keys = [8, 3, 8, 4, 3].map(
            |algorithm| serde_json::json!({ "unique_identifier": "k", "algorithm": algorithm }),
        );
        let inventory = serde_json::json!({ "complete": true, "keys": keys });
        let written = Inventory::export_json(&inventory.to_string(), true).unwrap();
        let bom: serde_json::Value = serde_json::from_str(&written).unwrap();
        let of = |component: &serde_json::Value| component["bom-ref"].as_str().unwrap().to_string();
        let components: Vec<String> = bom["components"].as_array().unwrap()[5..]
            .iter()
            .map(of)
            .collect();
        let names = [8, 3, 4].map(|number| {
            let name = Enumerated::<CryptographicAlgorithm>::from_value(number);
            format!("algorithm:{name}")
        });
        assert_eq!(components, names);
    }

    #[test]
    fn what_is_not_an_inventory_is_not_exported() {
        for other in ["nope", "{}", "[]", "42", r#"{"keys": []}"#] {
            assert_eq!(Inventory::export_json(other, true), None, "{other}");
        }
        let csv = Inventory::export_json(r#"{"complete": true, "keys": []}"#, false).unwrap();
        assert_eq!(csv.lines().count(), 1);
        let key = r#"{"complete": true, "keys": [{"made_under": "in force"}]}"#;
        for cbom in [true, false] {
            let written = Inventory::export_json(key, cbom).unwrap();
            assert!(written.contains("in-force"), "{written}");
        }
    }

    #[test]
    fn the_cbom_says_the_state_and_a_name_of_every_key() {
        for (state, name, expected) in [
            (1, "Pre-Active", "pre-activation"),
            (2, "Active", "active"),
            (3, "Deactivated", "deactivated"),
            (4, "Compromised", "compromised"),
            (5, "Destroyed", "destroyed"),
            (6, "Destroyed Compromised", "compromised"),
        ] {
            let json = format!(
                r#"{{"complete": true, "keys":
                    [{{"unique_identifier": "k1", "names": [""], "state": {state}}}]}}"#
            );
            let written = Inventory::export_json(&json, true).unwrap();
            let bom: serde_json::Value = serde_json::from_str(&written).unwrap();
            let key = &bom["components"][0];
            let material = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
            assert_eq!(material["state"], expected);
            let said = serde_json::json!({ "name": "kmipkit:state", "value": name });
            assert!(
                key["properties"].as_array().unwrap().contains(&said),
                "{key}"
            );
            assert_eq!(key["name"], "k1");
        }
    }
}
