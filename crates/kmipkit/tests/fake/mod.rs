//! A minimal KMIP server for tests, written with the same `protocol` types
//! as the client: it keeps objects in memory, each with its attributes and
//! its state, and answers Create (of symmetric keys), Register, Get, Get
//! Attributes, Locate, Activate, Revoke, Destroy, Add, Set, Modify and
//! Delete Attribute, Re-key, Re-key Key Pair, Encrypt, Decrypt, Discover
//! Versions and Query. Any other operation is refused with *Operation Not
//! Supported*, and so are Create Key Pair and Certify unless it is told to
//! answer them ([`FakeServer::certifies`]). One operation is of a vendor
//! ([`VENDOR_OPERATION`]): it is answered with the fields it was sent. A
//! response larger than the *Maximum Response Size* of its request is a
//! failure, *Response Too Large*.
//!
//! Its Re-key is KMIP's: the new key has the attributes of the old one, its
//! names moved to it, and the links both ways; the dates are copied, or
//! computed from the *Offset*. It is in the state of the old one, or
//! *Pre-Active* if it has an *Offset*, and the old one stays as it was.
//! [`FakeServer::deactivates_rekeyed`] and
//! [`FakeServer::rekeyed_state`] change that.
//!
//! Its answer to *Query* says who it is as its fields
//! [`FakeServer::vendor_identification`] and
//! [`FakeServer::server_information`] say (none of either by default),
//! with *Query Server Information*; and lists the operations it answers,
//! with *Query Operations*: what the tests of detecting a server's profile
//! set.
//!
//! It is a test server, not a key manager: it checks no permission. What it
//! does check is as strict as KMIP, so that a request that only a lenient
//! server takes fails here first:
//!
//! - of the states (2.1 §4.57): Encrypt and Decrypt need an *Active* key, only
//!   a *Pre-Active* one is activated, and an *Active* one is not destroyed
//!   (§6.1.15): *Wrong Key Lifecycle State* otherwise. A destroyed one leaves
//!   its record: its attributes, and nothing to get (*Object Destroyed*);
//! - two objects do not have the same *Name* (§4.32), nor do the two keys of a
//!   pair;
//! - GCM has a *Tag Length* (§4.16; its *IV Length* is asked for only by
//!   [`FakeServer::needs_iv_length`]), and a mode with an IV has one, or *Random
//!   IV* (§6.1.17), in the request or in the attributes of the key;
//! - a wrapped key is given in the format it has, if it is asked for (§4.26).
//!
//! What a product does otherwise is a field of the server, off by default, that
//! says whose it is ([`FakeServer::repeats_names`],
//! [`FakeServer::assumes_tag_length`], [`FakeServer::makes_ivs`],
//! [`FakeServer::refuses_wrapped_raw`]...): a test that is about it turns it on.
//!
//! Its Encrypt and Decrypt are the same reversible transformation, each
//! byte of the data XOR the byte of the key at the same position (the key
//! repeated): what decrypts what it encrypted, and nothing more. But for what
//! is said above, the cryptographic parameters, the IV, the additional data and
//! the tag are not looked at. Their *Data* may be the output of the last Encrypt or
//! Decrypt earlier in the batch (`Data::OutputOf`), and a request marked
//! *Ephemeral* is answered without what it asked to leave out: the *Data*,
//! everything (*Empty*) or all but the *Unique Identifier*.
//! [`FakeServer::authenticates`] makes it an authenticated encryption, with
//! an IV and a tag; and told to ([`FakeServer::signs`]), it answers Sign and
//! Signature Verify, with a signature that anybody could make.
//! [`FakeServer::post_quantum`] is the exception: with it, ML-DSA, ML-KEM and
//! AES-GCM are real (`post_quantum.rs`); and so is [`FakeServer::signs_tokens`],
//! with it RSA, ECDSA and EdDSA are (`jose.rs`). A Get that asks for the key
//! wrapped is always answered for real (`wrapping.rs`). [`FakeServer::issues`] makes
//! it a certificate authority, for Certify and Re-certify (`authority.rs`).
//!
//! [`FakeServer::computes`] makes its cryptography real (`real.rs`): random
//! keys, RSA and EC pairs, Create Key Pair, Sign, and Encrypt and Decrypt with
//! AES, which programs that check what they get can use.
//! [`FakeServer::password`] makes it ask for a user name and a password.
//!
//! Its answer to Get Attributes does not follow KMIP on purpose: beside the
//! *Cryptographic Length* of the key, it has a *Short Unique Identifier*
//! written as a Text String (KMIP says Byte String), as Cosmian KMS 5.30.0
//! sends it. That is what the tests of `UnreadableAttributes` and of the
//! raw sends of every language read. Those two are in every answer; the
//! other attributes of the object (*Object Type*, *State*, those it was
//! made with and those added since) only when asked for by their
//! *Attribute Reference*: by tag, or a *Vendor Attribute* by its vendor and
//! name.
//!
//! Two fields change that, for the server that departs from KMIP on
//! purpose (`deviant/mod.rs`): [`FakeServer::sends_unreadable_attribute`]
//! and [`FakeServer::active_keys`].
//!
//! Locate finds the objects that have every attribute of the request, equal
//! (a *Name*, an *Object Type*, a *State*...), in the order they were made.
//!
//! [`FakeServer::hashes`] and [`FakeServer::streams`] add MAC, MAC Verify, Hash,
//! RNG Retrieve and RNG Seed, and data in several parts (`streaming.rs`).
//!
//! [`daily::server`] is one with what the calls that programs use most need.
//!
//! [`FakeServer::moves`] makes it a server that objects are moved from and to,
//! with *Export* and *Import* (`moving.rs`).
//!
//! It is a [`Transport`] itself (requests are handled in place, without a
//! network), and `tls.rs` puts it behind a real TLS listener.
//!
//! [`about_another_object`] makes its answers name another object than the
//! request did: what the tests of `IdentifierCheck` (and the test server's
//! `--other-identifier`) need.
#![allow(dead_code)] // each test binary uses a different part

pub mod administration;
pub mod authority;
pub mod daily;
pub mod jose;
pub mod keeping;
pub mod line;
pub mod moving;
pub mod post_quantum;
mod real;
mod streaming;
pub mod using;
pub mod wrapping;

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use kmipkit::Secret;
use kmipkit::Version;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Link, RngParameters};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::message::{
    EphemeralSetting, RequestBatchItem, RequestMessage, ResponseBatchItem, ResponseHeader,
    ResponseMessage,
};
use kmipkit::protocol::objects::{Certificate, KeyBlock, ManagedObject, SecretData};
use kmipkit::protocol::operations::{
    ActivateRequest, ActivateResponse, AddAttributeRequest, AddAttributeResponse,
    AttributeReference, CertifyRequest, CertifyResponse, CreateKeyPairRequest,
    CreateKeyPairResponse, CreateRequest, CreateResponse, Data, DeactivateRequest,
    DeactivateResponse, DecryptRequest, DecryptResponse, DeleteAttributeRequest,
    DeleteAttributeResponse, DestroyRequest, DestroyResponse, DiscoverVersionsRequest,
    DiscoverVersionsResponse, EncryptRequest, EncryptResponse, GetAttributesRequest,
    GetAttributesResponse, GetRequest, GetResponse, HashRequest, LocateRequest, LocateResponse,
    ModifyAttributeRequest, ModifyAttributeResponse, Payload, ProtocolVersion, QueryRequest,
    QueryResponse, ReKeyKeyPairRequest, ReKeyKeyPairResponse, ReKeyRequest, ReKeyResponse,
    RegisterRequest, RegisterResponse, RevokeRequest, RevokeResponse, ServerInformation,
    SetAttributeRequest, SetAttributeResponse, SignRequest, SignResponse, SignatureVerifyRequest,
    SignatureVerifyResponse,
};
use kmipkit::protocol::{Enumerated, Error, Identifier};
use kmipkit::spec;
use kmipkit::spec::{
    BatchErrorContinuationOption, BlockCipherMode, CertificateType, CryptographicAlgorithm,
    KeyWrapType, LinkType, ObjectType, Operation, QueryFunction, ResultReason, ResultStatus,
    RevocationReasonCode, RngAlgorithm, SecretDataType, State, Tag,
};
use kmipkit::transport::{self, Transport};
use kmipkit::ttlv::{self, TagId, Ttlv, Value};

/// The operation of a vendor it answers, with the fields it was sent.
pub const VENDOR_OPERATION: u32 = 0x8000_0001;

/// The time stamp of every response: 2001-01-01T00:00:00Z.
pub const NOW: i64 = 978_307_200;

/// What it reads: more than the library by default, for the tests of data that
/// a client may send and is larger.
pub fn limits() -> ttlv::Limits {
    let mut limits = ttlv::Limits::default();
    limits.max_message_size *= 2;
    limits
}

/// The server's state.
pub struct FakeServer {
    /// The versions it accepts messages in, the preferred one first.
    pub versions: Vec<Version>,
    /// Whether it does what `daily.rs` says: Derive Key with HKDF and PBKDF2, and
    /// Register of a wrapped key, which it unwraps.
    pub derives: bool,
    /// What becomes of *Protection Period*, *Protection Level* and *Quantum Safe* in
    /// a *Create*: kept if it is `None`.
    pub protection: Option<daily::NoProtection>,
    /// What it leaves out of what it encrypts and decrypts.
    pub leaves_out: Option<daily::LeavesOut>,
    /// What it says that it is, in the *Quantum Safe Capability*.
    pub quantum_safe: Option<bool>,
    /// Whether it says so with the profile *Quantum Safe Server*.
    pub quantum_safe_profile: bool,
    /// What it answers to Discover Versions, if not `versions`.
    pub advertised: Option<Vec<ProtocolVersion>>,
    /// Every request message received, oldest first.
    pub received: Vec<RequestMessage>,
    /// Its *Vendor Identification*, in the answer to *Query*.
    pub vendor_identification: Option<String>,
    /// Its *Server Information*, in the answer to *Query*.
    pub server_information: Option<ServerInformation>,
    /// Whether Get Attributes sends the attribute that is not as KMIP
    /// defines it (see the module): true by default.
    pub sends_unreadable_attribute: bool,
    /// How many levels every answer has: with more than its own (zero is
    /// none), each successful payload ends with an item of a vendor
    /// ([`nested`]) that reaches them.
    pub levels: usize,
    /// Whether it makes its keys *Active*. False by default.
    pub active_keys: bool,
    /// What *Locate* does with the *Name* it is asked for.
    pub locates_names: NameSearch,
    /// Whether *Locate* does not look at the *Object Type* it is asked for.
    pub ignores_types: bool,
    /// Whether Locate gives each object twice.
    pub locates_twice: bool,
    /// Whether it refuses *Get Attributes* when the *Name* is asked for.
    /// False by default.
    pub refuses_names: bool,
    /// How long it takes to answer *Get Attributes*. Nothing by default.
    pub attributes_take: std::time::Duration,
    /// Whether *Locate* gives one identifier more each time, of nothing and for ever,
    /// and how long it takes to give each. No by default.
    pub lists_for_ever: Option<fn(usize) -> std::time::Duration>,
    /// How many it has given.
    listed: usize,
    /// Whether it answers Create Key Pair (with keys that are not real ones)
    /// and Certify (with a certificate nobody could verify, whose subject is
    /// that of Cosmian's *Certificate Attributes*). False by default.
    pub certifies: bool,
    /// Whether it is a certificate authority: Certify and Re-certify are as
    /// KMIP says, with real certificates (`authority.rs`). False by default.
    pub issues: bool,
    /// How many days those certificates last: 365 by default.
    pub issued_days: u32,
    /// The operation that makes objects whose answer names another object
    /// instead: the oldest the server has. None by default.
    pub misnames: Option<Operation>,
    /// Whether the *Name* of a certificate is kept. True by default; Cosmian
    /// KMS 5.30.0 keeps none.
    pub names_certificates: bool,
    /// Whether it answers Sign and Signature Verify. False by default.
    pub signs: bool,
    /// Whether it answers MAC, MAC Verify, Hash, RNG Retrieve and RNG Seed
    /// (`streaming.rs`). False by default.
    pub hashes: bool,
    /// Whether it takes the data of an operation in several parts
    /// (`streaming.rs`). False by default.
    pub streams: bool,
    /// Whether it makes ML-DSA-65 and ML-KEM-768 key pairs and does with
    /// them, for real, what `post_quantum.rs` says. False by default; it
    /// needs [`post_quantum::available`].
    pub post_quantum: bool,
    /// Whether its ML-KEM has no cryptography: the secret is the digest of the ciphertext,
    /// which is random. For who tests what is done with the secret. It needs
    /// `post_quantum`, and no program.
    pub pretends_kem: bool,
    /// Whether it makes RSA, EC, Ed25519 and Ed448 key pairs and signs with
    /// them, for real, as `jose.rs` says. False by default.
    pub signs_tokens: bool,
    /// Whether the public keys of those pairs are bytes that are no key.
    pub spoils_public_keys: bool,
    /// Whether those signatures of ECDSA are R and S, not DER.
    pub ecdsa_as_two_numbers: bool,
    /// Whether those signatures are of the SHA-256 of the *Data*, not of the
    /// *Data*: a server that hashes once more.
    pub hashes_again: bool,
    /// Whether those signatures of a *Digested Data* are of its SHA-256: a
    /// server that hashes what is a digest already.
    pub hashes_digests_again: bool,
    /// How many *Digested Data* it has signed.
    pub digests_signed: usize,
    /// Whether those signatures of RSA come without their leading zeros, as a
    /// number.
    pub strips_zeros: bool,
    /// How many of them were shorter for it.
    pub stripped: usize,
    /// Whether Create makes keys that are not *Extractable*: unless it is told
    /// otherwise, or always.
    pub keeps_keys: KeepsKeys,
    /// How it answers a Get that asks for the key wrapped (`wrapping.rs`).
    pub wraps: wrapping::Wraps,
    /// Whether Encrypt gives an IV and a tag, and Decrypt refuses what does
    /// not come with them, or with other additional data. False by default.
    pub authenticates: bool,
    /// Whether the output of an earlier request named as *Data* is encrypted
    /// as the byte of the name, as Cosmian KMS 5.30.0 does.
    pub encrypts_names: bool,
    /// Whether it returns the *Data* of an *Ephemeral* request.
    pub ignores_ephemeral: bool,
    /// Whether its tags are not of the additional data, which it takes.
    pub ignores_additional: bool,
    /// Whether what Encrypt answers is not the data, nor opens if it has a
    /// tag.
    pub spoils: bool,
    /// The operations it says it did, and does not do, of those on an
    /// attribute and Activate.
    pub ignores: Vec<Operation>,
    /// The length of the keys Create makes, whatever it is asked.
    pub makes_length: Option<i32>,
    /// Whether a new object is *Pre-Active* although its *Activation Date* came.
    pub leaves_pre_active: bool,
    /// Whether two objects may have the same name, against KMIP 2.1 §4.32, as
    /// in Cosmian KMS 5.30.0.
    pub repeats_names: bool,
    /// Whether the *Tag Length* that KMIP 2.1 §4.16 asks of GCM may be left
    /// out, and is 16, as in Cosmian KMS 5.30.0.
    pub assumes_tag_length: bool,
    /// Whether GCM needs its *IV Length* too, as KMIP 2.1 §4.16 says. Not by
    /// default: the cases of OASIS leave it out.
    pub needs_iv_length: bool,
    /// Whether *Encrypt* makes the IV of a request that neither gives one nor
    /// asks for *Random IV* (KMIP 2.1 §6.1.17), as Cosmian KMS 5.30.0 does.
    pub makes_ivs: bool,
    /// Whether a *Get* of a wrapped symmetric key refuses every *Key Format
    /// Type*, also *Raw*, its own (KMIP 2.1 §4.26), as Cosmian KMS 5.30.0
    /// does.
    pub refuses_wrapped_raw: bool,
    /// Whether an object without a name is said to have one with nothing in
    /// it, as Cosmian KMS 5.30.0 says of one whose name was deleted.
    pub empty_names: bool,
    /// The operations it refuses (*Permission Denied*), whatever the object.
    pub refuses: Vec<Operation>,
    /// Whether each of those refusals has a number of its own in its text.
    pub numbers_refusals: bool,
    /// The operations it refuses as well once it has done a Re-key.
    pub refuses_once_rekeyed: Vec<Operation>,
    /// Whether Re-key leaves the old key *Deactivated*, as Cosmian KMS
    /// 5.30.0 does. False by default.
    pub deactivates_rekeyed: bool,
    /// The state Re-key leaves the new key in, if not what KMIP says.
    pub rekeyed_state: Option<State>,
    /// Whether Re-key leaves the names on the old key, against KMIP.
    pub keeps_names: bool,
    /// Attributes it has and never says.
    pub hides: Vec<Tag>,
    /// Attributes it says with a value of a type they do not have.
    pub garbles: Vec<Tag>,
    /// Whether it names every object by a reference, as KMIP 3.0 lets it, and
    /// wants it back so. False by default.
    pub refers: bool,
    /// Whether it then says the object of a link by its *Name*, if it has one (a
    /// *Name Reference*, KMIP 3.0 section 4.35), and not by its identifier.
    /// False by default.
    pub links_by_name: bool,
    /// Whether Get Attributes sends the *Name* when it is not asked for, as a
    /// server that does not look at what is asked. False by default.
    pub sends_names: bool,
    /// What the identifiers it gives begin with. `fake-` by default.
    pub identifiers: &'static str,
    /// The most identifiers *Locate* answers with, whatever it is asked.
    pub longest_page: usize,
    /// Whether *Locate* does not look at *Offset Items*, nor says how many
    /// there are. False by default.
    pub ignores_offset_items: bool,
    /// Whether each page of *Locate* has one object that it had not given, and
    /// there is always another. False by default.
    pub never_ends: bool,
    /// Whether *Locate* says how many there are in all. True by default.
    pub says_located_items: bool,
    /// The most objects *Locate* lets a client reach, whatever *Offset
    /// Items* says.
    pub furthest: usize,
    /// Whether it gives a key that is *Sensitive* in clear, against KMIP. False
    /// by default.
    pub gives_sensitive: bool,
    /// Whether it says the *State* of an object. True by default.
    pub says_states: bool,
    /// Whether its cryptography is real (see the module). False by default.
    pub computes: bool,
    /// The IV that *Encrypt* says it used, whatever it was given, with
    /// [`FakeServer::computes`].
    pub own_iv: Option<Vec<u8>>,
    /// The user name and the password every request must bring, if any, but
    /// for *Discover Versions*.
    pub password: Option<(String, String)>,
    /// Whether objects are moved from it or to it (`moving.rs`). No by default.
    pub moves: moving::Moves,
    /// Whether it then makes the *Digest* of an object that was not given one.
    /// True by default.
    pub digests: bool,
    /// Whether *Import* takes the bytes of a wrapped key as the key, as PQCToday
    /// 0.17.0 does.
    pub imports_wrapped_bytes: bool,
    /// Whether *Import* keeps the identifier. True by default; ESKM 8.54.9
    /// gives its own.
    pub keeps_identifiers: bool,
    /// Whether *Import* keeps the *State*. True by default; PQCToday 0.17.0
    /// makes everything *Pre-Active*.
    pub keeps_states: bool,
    /// Whether it then keeps an *Alternative Name*. True by default.
    pub keeps_alternative_names: bool,
    /// Whether *Locate* finds an object by its *Alternative Name*; if not, it
    /// finds none for one.
    pub locates_alternative_names: bool,
    /// Whether *Locate* does not look at an *Alternative Name* and gives those
    /// that do not have it, as Cosmian KMS 5.30.0 does.
    pub ignores_alternative_names: bool,
    /// Whether it refuses a *Locate* with a *Storage Status Mask*.
    pub refuses_storage: bool,
    /// Whether it gives an *Alternative Name* to who asks only for that. True by
    /// default.
    pub gives_names_alone: bool,
    /// The objects whose answer to *Get Attributes* is not KMIP.
    pub unreadable: Vec<String>,
    /// The same, when all their attributes are asked for.
    pub unreadable_whole: Vec<String>,
    /// Whether *Register* refuses a date that is past, as KMIP lets it.
    pub refuses_past_dates: bool,
    /// The attributes it does not let a client add.
    pub refuses_attributes: Vec<Tag>,
    /// The objects it says are archived.
    pub archived: Vec<String>,
    /// Its constraints and defaults, if it has *Set Constraints*, *Get
    /// Constraints* and *Set Defaults*. Not by default. It enforces neither.
    pub settings: Option<Settings>,
    /// Whether it says yes to operations that it does not do and that others
    /// follow, with identifiers, a ticket or bytes that are of nothing: what a
    /// client sends after them is then seen (`verifications/rust/src/recorded.rs`).
    /// Not by default.
    pub agrees: bool,
    /// How many units of *Usage Limits* each key has left, if it answers the
    /// operations of `using.rs`: Check, Obtain Lease, Get Usage Allocation, Get
    /// Attribute List, Adjust Attribute and Obliterate. Not by default.
    pub units: Option<i64>,
    /// Whether it splits keys, joins their parts and validates certificates
    /// ([`keeping`]). Not by default.
    pub keeps: bool,
    /// The requests it answers later, if it answers the operations of
    /// `administration.rs`: Ping, Log, Delegated Login, Logout, and those of what
    /// is answered later. Not by default.
    pub later: Option<Vec<administration::Later>>,
    objects: HashMap<String, Stored>,
    /// The real key of each public key it certified.
    certified_keys: HashMap<String, openssl::pkey::PKey<openssl::pkey::Public>>,
    /// The one of [`FakeServer::stock_authority`].
    authority: Option<authority::Authority>,
    /// How many objects were made (created or registered): each one's
    /// identifier, and the byte the key of a created one repeats.
    created: u64,
    /// How many IVs it has given.
    ivs: u32,
    /// The ID Placeholder: the object of the last request of the batch that
    /// had one.
    placeholder: Option<String>,
    /// The output of the last Encrypt and of the last Decrypt of the batch,
    /// for a later request to name (`Data::OutputOf`).
    outputs: HashMap<spec::Data, Vec<u8>>,
    /// The operations in several parts that have not ended, by their
    /// *Correlation Value*.
    parts: HashMap<Vec<u8>, streaming::Stream>,
}

/// Leaves out of a response payload what the *Ephemeral* of its request
/// asked to: the *Data* (true in 2.x, *Data* in 3.0), everything (*Empty*),
/// or all but the *Unique Identifier*.
fn omit(ephemeral: EphemeralSetting, payload: &mut Vec<Ttlv>) {
    let keep = |tag: Tag| move |item: &Ttlv| item.tag != TagId::from(tag);
    match ephemeral {
        EphemeralSetting::Flag(false) => {}
        EphemeralSetting::Mode(mode) => match mode.known() {
            Some(spec::Ephemeral::Empty) => payload.clear(),
            Some(spec::Ephemeral::UniqueIdentifier) => {
                payload.retain(|item| item.tag == TagId::from(Tag::UniqueIdentifier));
            }
            _ => payload.retain(keep(Tag::Data)),
        },
        _ => payload.retain(keep(Tag::Data)),
    }
}

/// Whether Create makes keys that never leave the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepsKeys {
    No,
    /// Unless the request says *Extractable*.
    ByDefault,
    Always,
}

/// Which objects *Locate* finds for a *Name*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSearch {
    /// Those that have it, as KMIP says.
    Exact,
    /// Those with one that begins with it.
    Prefix,
    /// All: it does not look at the *Name*.
    Ignored,
}

impl NameSearch {
    /// Whether an object with the attributes `all` is found for `wanted`.
    fn finds(self, all: &[Attribute], wanted: &Attribute) -> bool {
        let Attribute::Name(wanted_name) = wanted else {
            return all.contains(wanted);
        };
        match self {
            NameSearch::Exact => all.contains(wanted),
            NameSearch::Ignored => true,
            NameSearch::Prefix => all.iter().any(|attribute| {
                matches!(attribute, Attribute::Name(name)
                    if name.value.starts_with(&wanted_name.value))
            }),
        }
    }
}

/// Whether an object in `state` has nothing but its record.
fn is_destroyed(state: State) -> bool {
    matches!(state, State::Destroyed | State::DestroyedCompromised)
}

fn mode(parameters: &CryptographicParameters) -> Option<BlockCipherMode> {
    parameters.block_cipher_mode.and_then(|mode| mode.known())
}

/// Whether the mode takes an IV.
fn needs_iv(parameters: &CryptographicParameters) -> bool {
    use BlockCipherMode as Mode;
    let without = [Mode::Ecb, Mode::NISTKeyWrap, Mode::AESKeyWrapPadding];
    mode(parameters).is_some_and(|mode| !without.contains(&mode))
}

/// Why *Encrypt* refuses a request with a mode that needs an IV.
fn no_iv() -> Failure {
    let why = "no IV/Counter/Nonce, and Random IV not asked for (KMIP 2.1, 6.1.17)";
    (ResultReason::InvalidField, why.into())
}

/// Why a batch item failed: reason and message.
type Failure = (ResultReason, String);

/// An object the server keeps.
struct Stored {
    /// When it was made: the number of its identifier.
    number: u64,
    object: ManagedObject,
    /// The attributes it was made with, and those added since.
    attributes: Vec<Attribute>,
    state: State,
}

impl Stored {
    /// Every attribute of the object: its *Object Type* and *State*, then
    /// those it keeps.
    fn all_attributes(&self) -> Vec<Attribute> {
        let mut all = vec![
            Attribute::ObjectType(self.object.object_type().into()),
            Attribute::State(self.state.into()),
        ];
        // A test may have it say that it is of another type.
        let is_type = |attribute: &Attribute| matches!(attribute, Attribute::ObjectType(_));
        if self.attributes.iter().any(is_type) {
            all.remove(0);
        }
        all.extend(self.attributes.iter().cloned());
        // As KMIP says, that of the Key Block when Register did not say it. Not
        // of a pair: the tests that sign with two say themselves what is known.
        if let ManagedObject::SymmetricKey(block) = &self.object
            && let Some(algorithm) = block.cryptographic_algorithm
            && !(self.attributes.iter())
                .any(|attribute| matches!(attribute, Attribute::CryptographicAlgorithm(_)))
        {
            all.push(Attribute::CryptographicAlgorithm(algorithm));
        }
        all
    }
}

impl FakeServer {
    /// A server that accepts `versions`, the preferred one first.
    pub fn new(versions: &[Version]) -> FakeServer {
        FakeServer {
            versions: versions.to_vec(),
            advertised: None,
            received: Vec::new(),
            vendor_identification: None,
            server_information: None,
            sends_unreadable_attribute: true,
            levels: 0,
            active_keys: false,
            locates_names: NameSearch::Exact,
            ignores_types: false,
            locates_twice: false,
            refuses_names: false,
            attributes_take: std::time::Duration::ZERO,
            lists_for_ever: None,
            listed: 0,
            derives: false,
            protection: None,
            leaves_out: None,
            quantum_safe: None,
            quantum_safe_profile: false,
            certifies: false,
            issues: false,
            issued_days: 365,
            certified_keys: HashMap::new(),
            authority: None,
            misnames: None,
            names_certificates: true,
            signs: false,
            hashes: false,
            streams: false,
            post_quantum: false,
            pretends_kem: false,
            signs_tokens: false,
            spoils_public_keys: false,
            ecdsa_as_two_numbers: false,
            hashes_again: false,
            hashes_digests_again: false,
            digests_signed: 0,
            strips_zeros: false,
            stripped: 0,
            keeps_keys: KeepsKeys::No,
            wraps: wrapping::Wraps::Well,
            authenticates: false,
            encrypts_names: false,
            ignores_ephemeral: false,
            ignores_additional: false,
            spoils: false,
            ignores: Vec::new(),
            makes_length: None,
            leaves_pre_active: false,
            repeats_names: false,
            assumes_tag_length: false,
            needs_iv_length: false,
            makes_ivs: false,
            refuses_wrapped_raw: false,
            empty_names: false,
            refuses: Vec::new(),
            numbers_refusals: false,
            refuses_once_rekeyed: Vec::new(),
            deactivates_rekeyed: false,
            rekeyed_state: None,
            keeps_names: false,
            hides: Vec::new(),
            garbles: Vec::new(),
            refers: false,
            links_by_name: false,
            sends_names: false,
            identifiers: "fake-",
            longest_page: usize::MAX,
            ignores_offset_items: false,
            never_ends: false,
            says_located_items: true,
            furthest: usize::MAX,
            gives_sensitive: false,
            says_states: true,
            computes: false,
            own_iv: None,
            password: None,
            moves: moving::Moves::No,
            digests: true,
            imports_wrapped_bytes: false,
            keeps_identifiers: true,
            keeps_states: true,
            keeps_alternative_names: true,
            locates_alternative_names: true,
            ignores_alternative_names: false,
            refuses_storage: false,
            gives_names_alone: true,
            unreadable: Vec::new(),
            unreadable_whole: Vec::new(),
            refuses_past_dates: false,
            refuses_attributes: Vec::new(),
            archived: Vec::new(),
            settings: None,
            agrees: false,
            units: None,
            keeps: false,
            later: None,
            objects: HashMap::new(),
            created: 0,
            ivs: 0,
            placeholder: None,
            outputs: HashMap::new(),
            parts: HashMap::new(),
        }
    }

    /// The server says it is `vendor` (*Vendor Identification*), named
    /// `name` at `version` (*Server Name* and *Server Version*): what it
    /// answers to *Query*.
    pub fn identity(&mut self, vendor: &str, name: &str, version: &str) {
        let text = |text: &str| (!text.is_empty()).then(|| text.to_string());
        self.vendor_identification = text(vendor);
        self.server_information = Some(ServerInformation {
            server_name: text(name),
            server_version: text(version),
            ..ServerInformation::default()
        });
    }

    /// The number of objects stored, without the records of destroyed ones.
    pub fn stored(&self) -> usize {
        self.live().len()
    }

    /// Every object that can be used, oldest first: its identifier, its
    /// state and its attributes, as text two of which can be compared.
    pub fn live(&self) -> Vec<String> {
        self.described(|state| !is_destroyed(state))
    }

    /// The record of every destroyed object, as [`FakeServer::live`] says
    /// those that are not.
    pub fn records(&self) -> Vec<String> {
        self.described(is_destroyed)
    }

    /// The bytes of an object, which no client is given.
    pub fn bytes_of(&self, id: &str) -> Vec<u8> {
        let object = &self.objects[id].object;
        object.key_bytes().unwrap_or_default().to_vec()
    }

    /// Gives the object `id` the identifier `to`, as a client of some servers
    /// may choose it.
    pub fn renumber(&mut self, id: &str, to: &str) {
        let object = self.objects.remove(id).expect("an object");
        self.objects.insert(to.into(), object);
    }

    fn described(&self, wanted: impl Fn(State) -> bool) -> Vec<String> {
        let mut found: Vec<_> = self
            .objects
            .iter()
            .filter(|(_, stored)| wanted(stored.state))
            .collect();
        found.sort_by_key(|(_, stored)| stored.number);
        found
            .into_iter()
            .map(|(id, stored)| format!("{id}: {:?}", stored.all_attributes()))
            .collect()
    }

    /// Answers one encoded request message.
    pub fn handle(&mut self, request: &[u8]) -> Vec<u8> {
        let response = match ttlv::decode_with(request, &limits())
            .map(|tree| RequestMessage::decode(&tree))
        {
            Ok(Ok(request)) if self.versions.contains(&request.header.version) => {
                let version = request.header.version;
                let stops = request.header.batch_error_continuation_option
                    != Some(BatchErrorContinuationOption::Continue.into());
                self.placeholder = None;
                self.outputs.clear();
                let mut results = Vec::new();
                let known = self.knows(&request.header.credentials);
                for item in &request.batch_items {
                    // KMIP lets anybody ask for the versions.
                    let anybody = item.operation == Operation::DiscoverVersions;
                    let mut result = match known || anybody {
                        // Whatever a request does to it, the server answers.
                        true => catch_unwind(AssertUnwindSafe(|| self.result(item, version)))
                            .unwrap_or_else(|_| {
                                let why = "the test server panicked: what it wrote says where";
                                let why = (ResultReason::GeneralFailure, why.into());
                                failure(item.operation.known(), why)
                            }),
                        false => failure(
                            item.operation.known(),
                            (
                                ResultReason::AuthenticationNotSuccessful,
                                "who are you?".into(),
                            ),
                        ),
                    };
                    if let (Some(ephemeral), Some(payload)) = (item.ephemeral, &mut result.payload)
                        && !self.ignores_ephemeral
                    {
                        omit(ephemeral, payload);
                    }
                    result.unique_batch_item_id = item.unique_batch_item_id.clone();
                    let failed = !result.is_success();
                    // A payload is the third level of a message.
                    if let (Some(payload), 4..) = (&mut result.payload, self.levels) {
                        payload.push(nested(self.levels - 3));
                    }
                    results.push(result);
                    if failed && stops {
                        break;
                    }
                }
                let longest = request.header.maximum_response_size;
                self.received.push(request);
                let response = ResponseMessage {
                    header: ResponseHeader::new(version, NOW),
                    batch_items: results,
                };
                match longest {
                    Some(longest) => within(response, longest),
                    None => response,
                }
            }
            // A version this server does not speak, or not a valid message:
            // answered in the server's preferred version.
            Ok(_) | Err(_) => ResponseMessage {
                header: ResponseHeader::new(self.versions[0], NOW),
                batch_items: vec![failure(
                    None,
                    (
                        ResultReason::InvalidMessage,
                        "cannot read the request".into(),
                    ),
                )],
            },
        };
        ttlv::encode(&response.encode().expect("valid response")).expect("encodable response")
    }

    /// Whether `credentials` are those it asks for, if it asks for any.
    fn knows(&self, credentials: &[Credential]) -> bool {
        self.password.as_ref().is_none_or(|(user, wanted)| {
            credentials.iter().any(|credential| {
                matches!(credential, Credential::UsernameAndPassword { username, password: Some(given) }
                    if username == user && given.as_str() == wanted)
            })
        })
    }

    fn result(&mut self, item: &RequestBatchItem, version: Version) -> ResponseBatchItem {
        if !self.refers {
            return self.answer_to(item, version);
        }
        let mut item = item.clone();
        let asked: Result<Vec<_>, _> = item.payload.into_iter().map(dereferred).collect();
        item.payload = match asked {
            Ok(asked) => asked,
            Err(why) => return failure(item.operation.known(), why),
        };
        let mut result = self.answer_to(&item, version);
        let payload = result.payload.take();
        result.payload = payload.map(|all| {
            let fields = all.into_iter();
            fields.map(|field| self.referred(field)).collect()
        });
        result
    }

    /// `field` with its identifier as a reference: what [`FakeServer::refers`]
    /// says. The identifiers among the *Attributes* are as KMIP writes them, but
    /// for what [`FakeServer::links_by_name`] says.
    fn referred(&self, field: Ttlv) -> Ttlv {
        let value = match &field.value {
            Value::Identifier(id) => Value::Reference(id.clone()),
            Value::Structure(fields) if field.tag == Tag::Attributes && self.links_by_name => {
                // Among the attributes, only a link has a reference.
                let by_name = |field: &Ttlv| match &field.value {
                    Value::Reference(id) => self
                        .name_of(id)
                        .map(|name| Ttlv::new(field.tag, Value::NameReference(name))),
                    _ => None,
                };
                let fields = fields.iter();
                let fields = fields.map(|field| by_name(field).unwrap_or_else(|| field.clone()));
                Value::Structure(fields.collect())
            }
            _ => return field,
        };
        Ttlv::new(field.tag, value)
    }

    /// The first *Name* of the object `id`, if it has one.
    fn name_of(&self, id: &str) -> Option<String> {
        let mut attributes = self.objects.get(id)?.attributes.iter();
        attributes.find_map(|attribute| match attribute {
            Attribute::Name(name) => Some(name.value.clone()),
            _ => None,
        })
    }

    fn answer_to(&mut self, item: &RequestBatchItem, version: Version) -> ResponseBatchItem {
        if self.streams
            && let Some(answer) = self.part(item, version)
        {
            return answer;
        }
        if let Some(answer) = self.administration(item) {
            return answer;
        }
        let fields = &item.payload;
        let payload = match item.operation.known() {
            Some(operation) if self.refuses.contains(&operation) => Err((
                ResultReason::PermissionDenied,
                if self.numbers_refusals {
                    format!("{operation:?} is not for you ({})", self.received.len())
                } else {
                    format!("{operation:?} is not for you")
                },
            )),
            Some(operation) if self.ignores.contains(&operation) => Ok(fields
                .iter()
                .filter(|field| field.tag == Tag::UniqueIdentifier)
                .cloned()
                .collect()),
            Some(Operation::CreateKeyPair) if self.signs_tokens => {
                self.jose_create_key_pair(fields, version)
            }
            Some(Operation::Sign) if self.signs_tokens => self.jose_sign(fields, version),
            Some(Operation::SignatureVerify) if self.signs_tokens && self.signs => {
                self.jose_signature_verify(fields, version)
            }
            Some(Operation::Decrypt) if self.signs_tokens => self.jose_decrypt(fields, version),
            Some(Operation::Encrypt) if self.signs_tokens => self.jose_encrypt(fields, version),
            Some(Operation::CreateKeyPair) if self.post_quantum => {
                self.pq_create_key_pair(fields, version)
            }
            Some(Operation::Sign) if self.post_quantum => self.pq_sign(fields, version),
            Some(Operation::SignatureVerify) if self.post_quantum => {
                self.pq_signature_verify(fields, version)
            }
            Some(Operation::Encapsulate) if self.post_quantum => {
                self.pq_encapsulate(fields, version)
            }
            Some(Operation::Decapsulate) if self.post_quantum => {
                self.pq_decapsulate(fields, version)
            }
            Some(Operation::DeriveKey) if self.post_quantum => self.pq_derive_key(fields, version),
            Some(Operation::DeriveKey) if self.derives => self.derive_key(fields, version),
            Some(Operation::Encrypt) if self.post_quantum => self.pq_encrypt(fields, version),
            Some(Operation::Decrypt) if self.post_quantum => self.pq_decrypt(fields, version),
            Some(Operation::Sign) if self.signs || self.computes => self.sign(fields, version),
            Some(Operation::SignatureVerify) if self.signs || self.computes => {
                self.signature_verify(fields, version)
            }
            Some(Operation::CreateSplitKey) if self.keeps => self.split(fields, version),
            Some(Operation::JoinSplitKey) if self.keeps => self.join(fields, version),
            Some(Operation::Validate) if self.keeps => self.validate(fields, version),
            Some(Operation::Create) => self.create(fields, version),
            Some(Operation::CreateKeyPair) if self.certifies || self.issues || self.computes => {
                self.create_key_pair(fields, version)
            }
            Some(Operation::Certify) if self.issues => self.issue(fields, version),
            Some(Operation::ReCertify) if self.issues => self.reissue(fields, version),
            Some(Operation::Certify) if self.certifies => self.certify(fields, version),
            Some(Operation::Register) => self.register(fields, version),
            Some(Operation::Export) if self.moves == moving::Moves::ExportAndImport => {
                self.export(fields, version)
            }
            Some(Operation::Import) if self.moves == moving::Moves::ExportAndImport => {
                self.import(fields, version)
            }
            Some(Operation::Get) => self.get(fields, version),
            Some(Operation::GetAttributes) => {
                std::thread::sleep(self.attributes_take);
                self.get_attributes(fields, version)
            }
            Some(Operation::Locate) => self.locate(fields, version),
            Some(Operation::Activate) => self.activate(fields, version),
            Some(Operation::Revoke) => self.revoke(fields, version),
            Some(Operation::Deactivate) => self.deactivate(fields, version),
            Some(Operation::Destroy) => self.destroy(fields, version),
            Some(Operation::AddAttribute) => self.add_attribute(fields, version),
            Some(Operation::SetAttribute) => self.set_attribute(fields, version),
            Some(Operation::ModifyAttribute) => self.modify_attribute(fields, version),
            Some(Operation::DeleteAttribute) => self.delete_attribute(fields, version),
            Some(Operation::ReKey) => self.re_key(fields, version),
            Some(Operation::ReKeyKeyPair) => self.re_key_key_pair(fields, version),
            Some(Operation::Encrypt) => self.encrypt(fields, version),
            Some(Operation::Decrypt) => self.decrypt(fields, version),
            Some(
                operation @ (Operation::Mac
                | Operation::MacVerify
                | Operation::Hash
                | Operation::RngRetrieve
                | Operation::RngSeed),
            ) if self.hashes => self.hash(operation, fields, version),
            Some(Operation::DiscoverVersions) => self.discover_versions(fields, version),
            Some(Operation::Query) => self.query(fields, version),
            Some(
                operation @ (Operation::GetConstraints
                | Operation::SetConstraints
                | Operation::SetDefaults),
            ) if self.settings.is_some() => self.settings(operation, fields),
            Some(
                operation @ (Operation::Archive
                | Operation::Recover
                | Operation::CreateSplitKey
                | Operation::Login
                | Operation::CreateCredential
                | Operation::CreateUser
                | Operation::CreateGroup
                | Operation::Encapsulate),
            ) if self.agrees => Ok(self.agree(operation, fields, version)),
            Some(
                operation @ (Operation::Check
                | Operation::ObtainLease
                | Operation::GetUsageAllocation
                | Operation::GetAttributeList
                | Operation::AdjustAttribute
                | Operation::Obliterate),
            ) if self.units.is_some() => self.using(operation, fields, version),
            None if item.operation.value() == VENDOR_OPERATION => Ok(fields.clone()),
            _ => Err((
                ResultReason::OperationNotSupported,
                format!("{} is not supported", item.operation),
            )),
        };
        match payload {
            Ok(payload) => ResponseBatchItem::success(item.operation, payload),
            Err(why) => failure(item.operation.known(), why),
        }
    }

    fn create(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let mut request = CreateRequest::decode(fields, version).map_err(invalid)?;
        self.protects(&mut request.attributes)?;
        let Some(length) =
            length_of(&request.attributes).filter(|length| length % 8 == 0 && *length > 0)
        else {
            return Err((
                ResultReason::InvalidField,
                "Create needs a Cryptographic Length".into(),
            ));
        };
        self.free(&request.attributes, "")?;
        let length = self.makes_length.unwrap_or(length);
        let algorithm = algorithm_of(&request.attributes).unwrap_or(CryptographicAlgorithm::Aes);
        // Of the 64 bits of each part of a 3DES key, 56 are counted.
        let length = match algorithm {
            CryptographicAlgorithm::TripleDes if length % 56 == 0 => length / 7 * 8,
            _ => length,
        };
        let key = match self.computes {
            true => real::random_key(length),
            false => vec![(self.created + 1).to_le_bytes()[0]; length as usize / 8],
        };
        let key = KeyBlock::raw(key, algorithm, length);
        let mut attributes = request.attributes;
        let says = |attribute: &Attribute| matches!(attribute, Attribute::Extractable(_));
        if self.keeps_keys == KeepsKeys::Always {
            attributes.retain(|attribute| !says(attribute));
        }
        if self.keeps_keys != KeepsKeys::No && !attributes.iter().any(says) {
            attributes.push(Attribute::Extractable(false));
        }
        let object = match request.object_type == ObjectType::SecretData {
            true => ManagedObject::SecretData(SecretData::new(SecretDataType::Seed, key)),
            false => ManagedObject::SymmetricKey(key),
        };
        let id = self.store(object, attributes);
        let id = self.named_for(Operation::Create, id);
        let response = CreateResponse {
            object_type: request.object_type,
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// The identifier the answer of `operation`, which made the object `id`,
    /// gives: that one, unless told otherwise ([`FakeServer::misnames`]).
    fn named_for(&self, operation: Operation, id: String) -> String {
        if self.misnames != Some(operation) {
            return id;
        }
        let oldest = self.objects.iter().min_by_key(|(_, stored)| stored.number);
        oldest.map_or(id, |(oldest, _)| oldest.clone())
    }

    /// Refuses the names among `attributes` that another object than `but`
    /// has. That of a destroyed one is free: a server may keep it or not.
    fn free(&self, attributes: &[Attribute], but: &str) -> Result<(), Failure> {
        let taken = |wanted: &&Attribute| {
            matches!(wanted, Attribute::Name(_))
                && self.objects.iter().any(|(id, stored)| {
                    id != but && !is_destroyed(stored.state) && stored.attributes.contains(wanted)
                })
        };
        match attributes.iter().find(taken) {
            Some(name) if !self.repeats_names => Err((
                ResultReason::NonUniqueNameAttribute,
                format!("{name:?} is of another object"),
            )),
            _ => Ok(()),
        }
    }

    /// Refuses the names of a pair that an object has, or that would be of both.
    fn free_for_two(&self, request: &CreateKeyPairRequest) -> Result<(), Failure> {
        let [common, private, public] = [
            &request.common_attributes,
            &request.private_key_attributes,
            &request.public_key_attributes,
        ]
        .map(|own| own.as_deref().unwrap_or_default());
        for own in [common, private, public] {
            self.free(own, "")?;
        }
        let twice = |name: &&Attribute| {
            matches!(name, Attribute::Name(_)) && (common.contains(name) || public.contains(name))
        };
        match common.iter().chain(private).find(twice) {
            Some(name) if !self.repeats_names => Err((
                ResultReason::NonUniqueNameAttribute,
                format!("{name:?} is of the two keys"),
            )),
            _ => Ok(()),
        }
    }

    /// Two keys that are not a pair nor of any algorithm: what a test looks
    /// at is their attributes.
    fn create_key_pair(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = CreateKeyPairRequest::decode(fields, version).map_err(invalid)?;
        self.free_for_two(&request)?;
        let pair = match self.computes {
            true => Some(real::key_pair(
                request.common_attributes.as_deref().unwrap_or_default(),
            )?),
            false => None,
        };
        let mut ids = Vec::new();
        for (own, private) in [
            (request.private_key_attributes, true),
            (request.public_key_attributes, false),
        ] {
            let mut attributes = request.common_attributes.clone().unwrap_or_default();
            attributes.extend(own.unwrap_or_default());
            let length = length_of(&attributes).unwrap_or(256);
            let key = vec![9; length as usize / 8];
            let key = KeyBlock::raw(key, CryptographicAlgorithm::Rsa, 2048);
            let object = match (&pair, private) {
                (Some((own, _)), true) => ManagedObject::PrivateKey(own.clone()),
                (Some((_, public)), false) => ManagedObject::PublicKey(public.clone()),
                (None, true) => ManagedObject::PrivateKey(key),
                (None, false) => ManagedObject::PublicKey(key),
            };
            ids.push(self.store(object, attributes));
        }
        let public = ids.pop().expect("two keys");
        let private = ids.pop().expect("two keys");
        self.link(&private, LinkType::PublicKeyLink, &public, version);
        self.link(&public, LinkType::PrivateKeyLink, &private, version);
        let response = CreateKeyPairResponse {
            private_key_unique_identifier: self.named_for(Operation::CreateKeyPair, private).into(),
            public_key_unique_identifier: public.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Adds to `from` the link `kind` to `to`, as `version` writes it.
    fn link(&mut self, from: &str, kind: LinkType, to: &str, version: Version) {
        let link = if version < Version::V3_0 {
            Attribute::Link(Link {
                link_type: kind.into(),
                linked_object: Identifier::Id(to.to_string()),
            })
        } else {
            let to = Identifier::Reference(to.to_string());
            match kind {
                LinkType::PublicKeyLink => Attribute::PublicKeyLink(to),
                LinkType::PrivateKeyLink => Attribute::PrivateKeyLink(to),
                LinkType::ReplacementObjectLink => Attribute::ReplacementObjectLink(to),
                LinkType::CertificateLink => Attribute::CertificateLink(to),
                _ => Attribute::ReplacedObjectLink(to),
            }
        };
        let from = self.objects.get_mut(from).expect("an object just made");
        from.attributes.push(link);
    }

    /// Replaces the object `old` by one with `object` inside: its identifier.
    fn replace(
        &mut self,
        old: &str,
        object: ManagedObject,
        offset: Option<u32>,
        version: Version,
    ) -> Result<String, Failure> {
        let now = today();
        let pair = !matches!(object, ManagedObject::SymmetricKey(_));
        let deactivates = self.deactivates_rekeyed;
        let keeps_names = self.keeps_names;
        let rekeyed = self.rekeyed_state;
        let replaced = self.object_mut(old)?;
        let state = match offset {
            Some(1..) => State::PreActive,
            _ => rekeyed.unwrap_or(replaced.state),
        };
        let mut attributes = replaced.attributes.clone();
        let active = attributes.iter().find_map(|attribute| match attribute {
            Attribute::ActivationDate(date) => Some(*date),
            _ => None,
        });
        // As far as the Activation Date moves (2.1 §6.1.46 and §6.1.47).
        if let (Some(offset), Some(active)) = (offset, active) {
            let moved = now + i64::from(offset) - active;
            for attribute in &mut attributes {
                match attribute {
                    Attribute::DeactivationDate(date) => *date += moved,
                    Attribute::ProcessStartDate(date) | Attribute::ProtectStopDate(date)
                        if !pair =>
                    {
                        *date += moved;
                    }
                    _ => {}
                }
            }
        }
        attributes.retain(|attribute| match attribute {
            Attribute::ActivationDate(_) => offset.is_none(),
            Attribute::InitialDate(_)
            | Attribute::Link(_)
            | Attribute::PublicKeyLink(_)
            | Attribute::PrivateKeyLink(_)
            | Attribute::ReplacementObjectLink(_)
            | Attribute::ReplacedObjectLink(_) => false,
            _ => true,
        });
        if let Some(offset) = offset {
            attributes.push(Attribute::ActivationDate(now + i64::from(offset)));
        }
        if keeps_names {
            attributes.retain(|attribute| !matches!(attribute, Attribute::Name(_)));
        } else {
            let is_name = |attribute: &Attribute| matches!(attribute, Attribute::Name(_));
            replaced.attributes.retain(|attribute| !is_name(attribute));
        }
        if deactivates {
            replaced.state = State::Deactivated;
        }
        let new = self.store(object, attributes);
        self.object_mut(&new)?.state = state;
        self.link(old, LinkType::ReplacementObjectLink, &new, version);
        self.link(&new, LinkType::ReplacedObjectLink, old, version);
        let refused = std::mem::take(&mut self.refuses_once_rekeyed);
        self.refuses.extend(refused);
        Ok(new)
    }

    fn re_key(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = ReKeyRequest::decode(fields, version).map_err(invalid)?;
        let old = self.target(request.unique_identifier)?;
        let length = match &self.object(&old)?.object {
            ManagedObject::SymmetricKey(_) => self.object(&old)?.object.key_bytes(),
            _ => None,
        }
        .map(|key| key.len());
        let Some(length) = length else {
            return Err((
                ResultReason::InvalidObjectType,
                format!("{old} is not a symmetric key"),
            ));
        };
        let key = vec![(self.created + 1).to_le_bytes()[0]; length];
        let key = KeyBlock::raw(key, CryptographicAlgorithm::Aes, length as i32 * 8);
        let new = self.replace(
            &old,
            ManagedObject::SymmetricKey(key),
            request.offset,
            version,
        )?;
        let response = ReKeyResponse {
            unique_identifier: new.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn re_key_key_pair(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = ReKeyKeyPairRequest::decode(fields, version).map_err(invalid)?;
        let private = self.target(request.private_key_unique_identifier)?;
        let stored = self.object(&private)?;
        let public = stored
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Link(link) if link.link_type == LinkType::PublicKeyLink => {
                    Some(link.linked_object.to_string())
                }
                Attribute::PublicKeyLink(id) => Some(id.to_string()),
                _ => None,
            });
        let Some(public) = public else {
            return Err((
                ResultReason::InvalidObjectType,
                format!("{private} is not the private key of a pair"),
            ));
        };
        let key = stored.object.clone();
        let other = self.object(&public)?.object.clone();
        let new_private = self.replace(&private, key, request.offset, version)?;
        let new_public = self.replace(&public, other, request.offset, version)?;
        self.link(&new_private, LinkType::PublicKeyLink, &new_public, version);
        self.link(&new_public, LinkType::PrivateKeyLink, &new_private, version);
        let response = ReKeyKeyPairResponse {
            private_key_unique_identifier: new_private.into(),
            public_key_unique_identifier: new_public.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn certify(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = CertifyRequest::decode(fields, version).map_err(invalid)?;
        let key = self.target(request.unique_identifier)?;
        self.object(&key)?;
        let mut attributes = request.attributes.unwrap_or_default();
        let subject = attributes
            .iter()
            .find_map(|attribute| match attribute {
                Attribute::Other(item) => Some(item.clone()),
                _ => None,
            })
            .map_or_else(Vec::new, |item| match &item.value {
                Value::Structure(fields) => fields.clone(),
                _ => Vec::new(),
            });
        // As Cosmian KMS 5.30.0 says it.
        if subject.is_empty() {
            return Err((
                ResultReason::InvalidField,
                "Certify from Subject: the subject name is not found in the attributes".into(),
            ));
        }
        let has_name = |attribute: &Attribute| matches!(attribute, Attribute::Name(_));
        if !self.names_certificates {
            attributes.retain(|attribute| !has_name(attribute));
        }
        attributes.retain(|attribute| !matches!(attribute, Attribute::Other(_)));
        let certificate = Certificate {
            certificate_type: CertificateType::X509.into(),
            certificate_value: certificate_of(&subject),
        };
        let id = self.store(ManagedObject::Certificate(certificate), attributes);
        let response = CertifyResponse {
            unique_identifier: self.named_for(Operation::Certify, id).into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn get(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = GetRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let is_public = matches!(self.object(&id)?.object, ManagedObject::PublicKey(_));
        let certified = (self.issues && is_public).then(|| self.certified(&id));
        let stored = self.object(&id)?;
        if is_destroyed(stored.state) {
            return Err(destroyed(&id));
        }
        if self.moves() {
            self.may_leave(&id, request.key_wrapping_specification.is_some())?;
        }
        let mut object = certified.unwrap_or_else(|| stored.object.clone());
        let wrapped = |block: &KeyBlock| block.key_wrapping_data.is_some();
        if request.key_wrap_type == Some(KeyWrapType::NotWrapped.into())
            && object.key_block().is_some_and(wrapped)
        {
            return Err((
                ResultReason::KeyWrapTypeNotSupported,
                format!("{id} is kept wrapped, and this server does not unwrap it"),
            ));
        }
        if let Some(wrapping) = request.key_wrapping_specification {
            let its = object.key_block().map(|block| block.key_format_type);
            let refuses =
                self.refuses_wrapped_raw && matches!(object, ManagedObject::SymmetricKey(_));
            if request.key_format_type.is_some() && (refuses || request.key_format_type != its) {
                return Err((
                    ResultReason::KeyFormatTypeNotSupported,
                    format!("{id} is not in that format"),
                ));
            }
            object = self.wrapped(&id, object, wrapping, version)?;
        } else if self.post_quantum {
            object = post_quantum::in_format(object, &stored.attributes, request.key_format_type)?;
        }
        let its = object.key_block().map(|block| block.key_format_type);
        if request.key_format_type.is_some() && its.is_some() && request.key_format_type != its {
            return Err((
                ResultReason::KeyFormatTypeNotSupported,
                format!("{id} is not in that format"),
            ));
        }
        let response = GetResponse {
            object_type: object.object_type().into(),
            unique_identifier: id.into(),
            object,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// The length of the key and one attribute that is not as KMIP defines
    /// it (see the module), whatever was asked; then those asked for.
    fn get_attributes(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = GetAttributesRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let stored = self.object(&id)?;
        let whole = request.attribute_references.is_empty();
        if self.unreadable.contains(&id) || whole && self.unreadable_whole.contains(&id) {
            return Ok(vec![Ttlv::new(
                Tag::UniqueIdentifier,
                Value::LongInteger(0),
            )]);
        }
        let name = AttributeReference::Standard(Tag::Name.into());
        if self.refuses_names && request.attribute_references.contains(&name) {
            return Err((
                ResultReason::PermissionDenied,
                "the names are not yours to read".into(),
            ));
        }
        let length = stored.object.key_bytes().map_or(0, |key| key.len() * 8);
        let length = i32::try_from(length).unwrap_or(i32::MAX);
        let algorithm = stored.object.key_block();
        let algorithm = algorithm.and_then(|block| block.cryptographic_algorithm);
        let length = match algorithm.and_then(|of| of.known()) {
            Some(CryptographicAlgorithm::TripleDes) => length / 8 * 7,
            _ => length,
        };
        // The bytes of a key of a pair are not only the key.
        let length = match &stored.object {
            ManagedObject::PrivateKey(_) | ManagedObject::PublicKey(_) => {
                length_of(&stored.attributes).unwrap_or(length)
            }
            _ => length,
        };
        let mut attributes = vec![Attribute::CryptographicLength(length)];
        if self.moves() && request.attribute_references.is_empty() {
            attributes = self.says(&id)?;
        }
        if self.sends_unreadable_attribute {
            attributes.push(Attribute::Other(unreadable_attribute(&id)));
        }
        let mut all = match self.moves() {
            true => self.says(&id)?,
            false => stored.all_attributes(),
        };
        if !self.says_states {
            all.retain(|attribute| !matches!(attribute, Attribute::State(_)));
        }
        let has_name = |attribute: &Attribute| matches!(attribute, Attribute::Name(_));
        if self.empty_names
            && request.attribute_references.contains(&name)
            && !all.iter().any(has_name)
        {
            attributes.push(Attribute::Other(Ttlv::structure(Tag::Name, Vec::new())));
        }
        for reference in &request.attribute_references {
            if let AttributeReference::Standard(tag) = reference
                && tag.known() == Some(Tag::CryptographicLength)
            {
                continue;
            }
            let asked = all
                .iter()
                .filter(|attribute| refers_to(reference, attribute));
            attributes.extend(asked.cloned());
        }
        if !whole && !self.gives_names_alone {
            attributes.retain(|attribute| !matches!(attribute, Attribute::AlternativeName(_)));
        }
        if self.sends_names && !request.attribute_references.contains(&name) {
            attributes.extend(all.iter().filter(|one| has_name(one)).cloned());
        }
        attributes.retain(|attribute| !self.hides.iter().any(|tag| attribute.tag() == *tag));
        for attribute in &mut attributes {
            let tag = attribute.tag();
            if self.garbles.iter().any(|garbled| tag == *garbled) {
                *attribute = Attribute::Other(Ttlv::new(tag, Value::LongInteger(0)));
            }
        }
        let response = GetAttributesResponse {
            unique_identifier: id.clone().into(),
            attributes,
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn destroy(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = DestroyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let state = match self.object(&id)?.state {
            State::Destroyed | State::DestroyedCompromised => return Err(destroyed(&id)),
            State::Active => {
                return Err((
                    ResultReason::WrongKeyLifecycleState,
                    format!("{id} is active"),
                ));
            }
            State::Compromised => State::DestroyedCompromised,
            _ => State::Destroyed,
        };
        self.object_mut(&id)?.state = state;
        let response = DestroyResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn register(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let mut request = RegisterRequest::decode(fields, version).map_err(invalid)?;
        // What the Key Block says is an attribute of the object too.
        let of_block = request.object.key_block();
        if self.post_quantum
            && algorithm_of(&request.attributes).is_none()
            && let Some(own) = of_block.and_then(|block| block.cryptographic_algorithm)
        {
            let own = Attribute::CryptographicAlgorithm(own);
            request.attributes.push(own);
        }
        let id = if self.moves() {
            self.register_moved(request.object, request.attributes, version)?
        } else {
            self.free(&request.attributes, "")?;
            self.store(request.object, request.attributes)
        };
        let response = RegisterResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// The objects that have every attribute of the request, oldest first,
    /// from *Offset Items* and at most *Maximum Items* of them.
    fn locate(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = LocateRequest::decode(fields, version).map_err(invalid)?;
        if self.refuses_storage && request.storage_status_mask.is_some() {
            let what = "Storage Status Mask is not supported".into();
            return Err((ResultReason::FeatureNotSupported, what));
        }
        if let Some(takes) = self.lists_for_ever {
            self.listed += 1;
            std::thread::sleep(takes(self.listed));
            let response = LocateResponse {
                unique_identifiers: vec![format!("listed-{}", self.listed).into()],
                ..Default::default()
            };
            return response.encode(version).map_err(invalid);
        }
        if self.never_ends {
            let next = format!("endless-{}", request.offset_items.unwrap_or(0));
            let response = LocateResponse {
                unique_identifiers: vec![next.into()],
                ..Default::default()
            };
            return response.encode(version).map_err(invalid);
        }
        let date = |attribute: &Attribute| match attribute {
            Attribute::InitialDate(date) => Some(*date),
            _ => None,
        };
        let dates: Vec<i64> = request.attributes.iter().filter_map(date).collect();
        let mut found: Vec<(u64, &String)> = self
            .objects
            .iter()
            .filter(|(id, stored)| {
                let archived = self.archived.contains(id);
                let destroyed = is_destroyed(stored.state);
                moving::is_asked(request.storage_status_mask, archived, destroyed)
            })
            .filter(|(_, stored)| {
                let all = stored.all_attributes();
                request.attributes.iter().all(|wanted| {
                    // Two of the same are a range (2.1 §6.1.28).
                    if let (Some(_), [from, to]) = (date(wanted), dates.as_slice()) {
                        return (all.iter().filter_map(date)).any(|is| (*from..=*to).contains(&is));
                    }
                    let by_mark = matches!(wanted, Attribute::AlternativeName(_));
                    let by_type = matches!(wanted, Attribute::ObjectType(_));
                    (by_mark && self.ignores_alternative_names)
                        || (by_type && self.ignores_types)
                        || (self.locates_alternative_names || !by_mark)
                            && self.locates_names.finds(&all, wanted)
                })
            })
            .map(|(id, stored)| (stored.number, id))
            .collect();
        if self.locates_twice {
            found.extend_from_within(..);
        }
        found.sort();
        let located = found.len();
        let offset = match request.offset_items {
            Some(offset) if !self.ignores_offset_items => usize::try_from(offset).unwrap_or(0),
            _ => 0,
        };
        let maximum = request
            .maximum_items
            .and_then(|maximum| usize::try_from(maximum).ok())
            .unwrap_or(usize::MAX)
            .min(self.longest_page);
        let response = LocateResponse {
            located_items: (self.says_located_items && !self.ignores_offset_items)
                .then(|| i32::try_from(located).unwrap_or(i32::MAX)),
            unique_identifiers: found
                .into_iter()
                .take(self.furthest)
                .skip(offset)
                .take(maximum)
                .map(|(_, id)| id.clone().into())
                .collect(),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    fn activate(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = ActivateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let stored = self.object_mut(&id)?;
        if stored.state != State::PreActive {
            let reason = ResultReason::WrongKeyLifecycleState;
            return Err((reason, format!("{id} is not Pre-Active")));
        }
        stored.state = State::Active;
        self.note(&id, vec![Attribute::ActivationDate(today())]);
        let response = ActivateResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// *Compromised* for a compromise, *Deactivated* for any other reason.
    fn revoke(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = RevokeRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let mut noted: Vec<Attribute> = request
            .revocation_reason
            .iter()
            .cloned()
            .map(Attribute::RevocationReason)
            .collect();
        let occurred = request.compromise_occurrence_date;
        noted.extend(occurred.map(Attribute::CompromiseOccurrenceDate));
        // In 3.0 whatever the reason is; before, by the reason.
        let compromised = version >= Version::V3_0
            || request.revocation_reason.is_some_and(|reason| {
                matches!(
                    reason.code.known(),
                    Some(RevocationReasonCode::KeyCompromise | RevocationReasonCode::CaCompromise)
                )
            });
        self.object_mut(&id)?.state = if compromised {
            State::Compromised
        } else {
            State::Deactivated
        };
        noted.push(match compromised {
            true => Attribute::CompromiseDate(today()),
            false => Attribute::DeactivationDate(today()),
        });
        self.note(&id, noted);
        let response = RevokeResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn deactivate(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = DeactivateRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(Some(request.unique_identifier))?;
        self.object_mut(&id)?.state = State::Deactivated;
        let mut noted = vec![Attribute::DeactivationDate(today())];
        let reason = request.deactivation_reason;
        noted.extend(reason.map(Attribute::DeactivationReason));
        self.note(&id, noted);
        let response = DeactivateResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn add_attribute(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = AddAttributeRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        self.free(std::slice::from_ref(&request.new_attribute), &id)?;
        let tag = request.new_attribute.tag();
        if self
            .refuses_attributes
            .iter()
            .any(|refused| tag == *refused)
        {
            let reason = ResultReason::AttributeReadOnly;
            return Err((reason, format!("{tag} is not kept here")));
        }
        self.object_mut(&id)?.attributes.push(request.new_attribute);
        let response = AddAttributeResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Every instance of the attribute is replaced by the one given.
    fn set_attribute(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = SetAttributeRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        self.free(std::slice::from_ref(&request.new_attribute), &id)?;
        let attributes = &mut self.object_mut(&id)?.attributes;
        let tag = request.new_attribute.tag();
        attributes.retain(|attribute| attribute.tag() != tag);
        attributes.push(request.new_attribute);
        let response = SetAttributeResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Replaces the instance equal to *Current Attribute*, or without it
    /// the first of the same tag.
    fn modify_attribute(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = ModifyAttributeRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        self.free(std::slice::from_ref(&request.new_attribute), &id)?;
        let attributes = &mut self.object_mut(&id)?.attributes;
        let tag = request.new_attribute.tag();
        let position = match &request.current_attribute {
            Some(current) => attributes.iter().position(|attribute| attribute == current),
            None => attributes
                .iter()
                .position(|attribute| attribute.tag() == tag),
        };
        let Some(position) = position else {
            return Err(no_instance(&id));
        };
        attributes[position] = request.new_attribute;
        let response = ModifyAttributeResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    /// Removes the instance equal to *Current Attribute*, or every instance
    /// of the attribute of *Attribute Reference*: a standard attribute (or
    /// one with a vendor's tag) by its tag, a *Vendor Attribute* by its
    /// vendor and name.
    fn delete_attribute(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = DeleteAttributeRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier)?;
        let attributes = &mut self.object_mut(&id)?.attributes;
        let before = attributes.len();
        match (&request.current_attribute, &request.attribute_reference) {
            (Some(current), _) => {
                if let Some(position) = attributes.iter().position(|a| a == current) {
                    attributes.remove(position);
                }
            }
            (None, Some(reference)) => {
                attributes.retain(|attribute| !refers_to(reference, attribute));
            }
            (None, None) => {
                return Err((
                    ResultReason::InvalidField,
                    "Delete Attribute needs a Current Attribute or an Attribute Reference".into(),
                ));
            }
        }
        if attributes.len() == before {
            return Err(no_instance(&id));
        }
        let response = DeleteAttributeResponse {
            unique_identifier: id.into(),
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }

    fn encrypt(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let mut request = EncryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let parameters = self.parameters(&id, request.cryptographic_parameters.take())?;
        let random = parameters.random_iv == Some(true) || self.makes_ivs;
        let needs = self.authenticates || self.computes || needs_iv(&parameters);
        if needs && request.iv_counter_nonce.is_none() && !random {
            return Err(no_iv());
        }
        request.cryptographic_parameters = Some(parameters);
        if self.computes {
            // The server says the IV that it makes.
            let made = request.iv_counter_nonce.is_none().then(real::random_iv);
            request.iv_counter_nonce = request.iv_counter_nonce.or_else(|| made.clone());
            request.data = Some(Data::Bytes(self.given(request.data)?.into()));
            let (data, tag) = real::encrypt(
                self.algorithm(&id, &request.cryptographic_parameters),
                self.active(&id)?,
                &request,
            )?;
            self.outputs.insert(spec::Data::Encrypt, data.clone());
            let response = EncryptResponse {
                unique_identifier: Some(id.into()),
                data: Some(Secret::new(data)),
                iv_counter_nonce: self.own_iv.clone().or(made),
                authenticated_encryption_tag: tag,
                ..Default::default()
            };
            return self.left_out(response).encode(version).map_err(invalid);
        }
        let data = match request.data {
            _ if self.spoils => Some(vec![1].into()),
            Some(Data::OutputOf(name)) if self.encrypts_names => {
                Some(vec![name.value().to_le_bytes()[0]].into())
            }
            data => data,
        };
        let data = self.transform(&id, data)?;
        self.outputs.insert(spec::Data::Encrypt, data.clone());
        let iv = self.authenticates.then(|| {
            self.ivs += 1;
            request
                .iv_counter_nonce
                .unwrap_or_else(|| self.ivs.to_be_bytes().to_vec())
        });
        let additional = request
            .authenticated_encryption_additional_data
            .filter(|_| !self.ignores_additional);
        let tag = iv.as_ref().map(|iv| match self.spoils {
            true => vec![0],
            false => tag_of(&self.known_as(&id), iv, additional.as_deref(), &data),
        });
        let response = EncryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            iv_counter_nonce: iv,
            authenticated_encryption_tag: tag,
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    fn decrypt(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let mut request = DecryptRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let parameters = self.parameters(&id, request.cryptographic_parameters.take())?;
        request.cryptographic_parameters = Some(parameters);
        if self.computes {
            request.data = Some(Data::Bytes(self.given(request.data)?.into()));
            let data = real::decrypt(
                self.algorithm(&id, &request.cryptographic_parameters),
                self.active(&id)?,
                &request,
            )?;
            self.outputs.insert(spec::Data::Decrypt, data.clone());
            let response = DecryptResponse {
                unique_identifier: Some(id.clone().into()),
                data: (self.leaves_out != Some(daily::LeavesOut::Decrypted))
                    .then(|| Secret::new(data)),
                ..Default::default()
            };
            return response.encode(version).map_err(invalid);
        }
        if let (true, Some(Data::Bytes(data))) = (self.authenticates, &request.data) {
            let additional = request
                .authenticated_encryption_additional_data
                .as_deref()
                .filter(|_| !self.ignores_additional);
            let iv = request.iv_counter_nonce.unwrap_or_default();
            let tag = tag_of(&self.known_as(&id), &iv, additional, data);
            if request.authenticated_encryption_tag != Some(tag) {
                return Err((
                    ResultReason::CryptographicFailure,
                    "the tag is not of this data".into(),
                ));
            }
        }
        let data = self.transform(&id, request.data)?;
        self.outputs.insert(spec::Data::Decrypt, data.clone());
        let response = DecryptResponse {
            unique_identifier: Some(id.into()),
            data: Some(Secret::new(data)),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    fn sign(&mut self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = SignRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        if !matches!(self.object(&id)?.object, ManagedObject::PrivateKey(_)) {
            return Err((
                ResultReason::InvalidObjectType,
                format!("{id} does not sign"),
            ));
        }
        let signature = match self.computes {
            true => real::sign(self.active(&id)?, &request, self.hashes_digests_again)?,
            false => signature_of(&self.known_as(&id), request.data),
        };
        let response = SignResponse {
            signature_data: Some(signature),
            unique_identifier: Some(id.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    fn signature_verify(
        &mut self,
        fields: &[Ttlv],
        version: Version,
    ) -> Result<Vec<Ttlv>, Failure> {
        let request = SignatureVerifyRequest::decode(fields, version).map_err(invalid)?;
        let id = self.target(request.unique_identifier.clone())?;
        let linked = |attribute: &Attribute| match attribute {
            Attribute::Link(link) if link.link_type == LinkType::PrivateKeyLink => {
                Some(link.linked_object.to_string())
            }
            Attribute::PrivateKeyLink(id) => Some(id.to_string()),
            _ => None,
        };
        let stored = self.object(&id)?;
        let valid = if self.computes {
            if !matches!(stored.object, ManagedObject::PublicKey(_)) {
                return Err((
                    ResultReason::InvalidObjectType,
                    format!("{id} does not verify"),
                ));
            }
            real::verify(stored.object.key_bytes().unwrap_or_default(), &request)?
        } else {
            let private = stored.attributes.iter().find_map(linked);
            let private = private.ok_or_else(|| not_found("that signed"))?;
            request.signature_data == Some(signature_of(&self.known_as(&private), request.data))
        };
        let validity = match valid {
            true => spec::ValidityIndicator::Valid,
            false => spec::ValidityIndicator::Invalid,
        };
        let response = SignatureVerifyResponse {
            unique_identifier: Some(id.into()),
            validity_indicator: Some(validity.into()),
            ..Default::default()
        };
        response.encode(version).map_err(invalid)
    }

    /// What a tag and a signature say the key is: its identifier or, for keys
    /// that move from a server to another, its bytes.
    fn known_as(&self, id: &str) -> String {
        match self.objects.get(id).and_then(|its| its.object.key_bytes()) {
            Some(bytes) if self.moves() => format!("{:?}", openssl::sha::sha256(bytes)),
            _ => id.to_string(),
        }
    }

    /// The bytes of the key `id`, if it is *Active*.
    fn active(&self, id: &str) -> Result<&[u8], Failure> {
        let stored = self.object(id)?;
        if stored.state != State::Active {
            return Err((
                ResultReason::WrongKeyLifecycleState,
                format!("{id} is not active"),
            ));
        }
        match stored.object.key_bytes() {
            Some(key) if !key.is_empty() => Ok(key),
            _ => Err((ResultReason::InvalidField, format!("{id} has no key"))),
        }
    }

    /// The *Cryptographic Algorithm* of the key `id`, or else that of the
    /// parameters: never what its length seems to say.
    fn algorithm(
        &self,
        id: &str,
        parameters: &Option<CryptographicParameters>,
    ) -> Option<CryptographicAlgorithm> {
        let stored = self.object(id).ok()?;
        let block = stored.object.key_block();
        algorithm_of(&stored.attributes)
            .or_else(|| block?.cryptographic_algorithm?.known())
            .or_else(|| parameters.as_ref()?.cryptographic_algorithm?.known())
    }

    /// The *Cryptographic Parameters* of a request, or else those of the key
    /// `id` (KMIP 2.1 §6.1.17), if they say what KMIP asks of their mode.
    fn parameters(
        &self,
        id: &str,
        asked: Option<CryptographicParameters>,
    ) -> Result<CryptographicParameters, Failure> {
        let its = || {
            let attributes = &self.object(id).ok()?.attributes;
            attributes.iter().find_map(|attribute| match attribute {
                Attribute::CryptographicParameters(its) => Some(its.clone()),
                _ => None,
            })
        };
        let mut parameters = asked.or_else(its).unwrap_or_default();
        let gcm = mode(&parameters) == Some(BlockCipherMode::Gcm);
        if gcm && self.needs_iv_length && parameters.iv_length.is_none() {
            let why = "GCM needs an IV Length (KMIP 2.1, 4.16)";
            return Err((ResultReason::InvalidField, why.into()));
        }
        if gcm && parameters.tag_length.is_none() {
            if !self.assumes_tag_length {
                let why = "GCM needs a Tag Length (KMIP 2.1, 4.16)";
                return Err((ResultReason::InvalidField, why.into()));
            }
            parameters.tag_length = Some(16);
        }
        Ok(parameters)
    }

    /// The data of a request, which may be the output of another of its batch.
    fn given(&self, data: Option<Data>) -> Result<Vec<u8>, Failure> {
        match data {
            Some(Data::Bytes(data)) => Ok(data.to_vec()),
            Some(Data::OutputOf(operation)) => operation
                .known()
                .and_then(|operation| self.outputs.get(&operation))
                .cloned()
                .ok_or_else(|| {
                    (
                        ResultReason::InvalidField,
                        format!("no output of {operation} earlier in the batch"),
                    )
                }),
            _ => Err((ResultReason::InvalidField, "the Data is missing".into())),
        }
    }

    /// What Encrypt and Decrypt both answer (see the module): each byte of
    /// `data` XOR the byte of the key of `id` at the same position.
    fn transform(&self, id: &str, data: Option<Data>) -> Result<Vec<u8>, Failure> {
        let key = self.active(id)?;
        let data = self.given(data)?;
        Ok(data
            .iter()
            .zip(key.iter().cycle())
            .map(|(byte, key)| byte ^ key)
            .collect())
    }

    /// Keeps a new object, as the one the ID Placeholder stands for: its
    /// identifier.
    fn store(&mut self, object: ManagedObject, mut attributes: Vec<Attribute>) -> String {
        self.created += 1;
        if !attributes
            .iter()
            .any(|attribute| matches!(attribute, Attribute::InitialDate(_)))
        {
            attributes.push(Attribute::InitialDate(today()));
        }
        // KMIP 2.1 §4.57: one whose Activation Date was reached is Active.
        let begun = attributes.iter().any(
            |attribute| matches!(attribute, Attribute::ActivationDate(date) if *date <= today()),
        );
        let id = format!("{}{}", self.identifiers, self.created);
        let stored = Stored {
            number: self.created,
            object,
            attributes,
            state: if self.active_keys || begun && !self.leaves_pre_active {
                State::Active
            } else {
                State::PreActive
            },
        };
        self.objects.insert(id.clone(), stored);
        self.placeholder = Some(id.clone());
        id
    }

    fn object(&self, id: &str) -> Result<&Stored, Failure> {
        self.objects.get(id).ok_or_else(|| not_found(id))
    }

    fn object_mut(&mut self, id: &str) -> Result<&mut Stored, Failure> {
        self.objects.get_mut(id).ok_or_else(|| not_found(id))
    }

    /// The identifier of the object a request acts on.
    fn target(&self, identifier: Option<Identifier>) -> Result<String, Failure> {
        let placeholder = Identifier::placeholder();
        match identifier {
            Some(Identifier::Id(id)) => Ok(id),
            None => self.placeholder.clone().ok_or_else(|| not_found("before")),
            Some(id) if id == placeholder => {
                self.placeholder.clone().ok_or_else(|| not_found("before"))
            }
            other => Err((
                ResultReason::InvalidField,
                format!("cannot find an object by {other:?}"),
            )),
        }
    }

    /// The answer to an operation that it does not do ([`FakeServer::agrees`]).
    fn agree(&mut self, operation: Operation, fields: &[Ttlv], version: Version) -> Vec<Ttlv> {
        let bytes = |tag| Ttlv::new(tag, Value::ByteString(vec![7; 32]));
        let asked = |tag| fields.iter().find(|field| field.tag == TagId::from(tag));
        let made = match (
            operation,
            asked(Tag::SplitKeyParts).map(|parts| &parts.value),
        ) {
            (Operation::Archive | Operation::Recover, _) => {
                return asked(Tag::UniqueIdentifier).cloned().into_iter().collect();
            }
            (Operation::Login, _) => {
                let login = spec::Enumeration::value(spec::TicketType::Login);
                let ticket = vec![
                    Ttlv::new(Tag::TicketType, Value::Enumeration(login)),
                    bytes(Tag::TicketValue),
                ];
                return vec![Ttlv::structure(Tag::Ticket, ticket)];
            }
            (_, Some(Value::Integer(parts))) => *parts,
            _ => 1,
        };
        let mut answer: Vec<Ttlv> = (0..made)
            .map(|_| {
                self.created += 1;
                let id = format!("fake-{}", self.created);
                let id = match version >= Version::V3_0 {
                    true => Value::Identifier(id),
                    false => Value::TextString(id),
                };
                Ttlv::new(Tag::UniqueIdentifier, id)
            })
            .collect();
        if operation == Operation::Encapsulate {
            answer.push(bytes(Tag::Data));
        }
        answer
    }

    /// The items of a request for its settings: kept as they came.
    fn settings(&mut self, operation: Operation, fields: &[Ttlv]) -> Result<Vec<Ttlv>, Failure> {
        let settings = self.settings.as_mut().expect("asked before");
        match operation {
            Operation::GetConstraints if settings.refuses => {
                let why = "the constraints are not for you";
                return Err((ResultReason::PermissionDenied, why.into()));
            }
            Operation::GetConstraints if settings.drifts => {
                return Ok(std::mem::take(&mut settings.constraints));
            }
            Operation::GetConstraints => return Ok(settings.constraints.clone()),
            Operation::SetConstraints => settings.constraints = fields.to_vec(),
            _ => settings.defaults = fields.to_vec(),
        }
        settings.changes += 1;
        if settings.fails && !settings.kept() {
            let why = "it was changed, and then something failed";
            return Err((ResultReason::GeneralFailure, why.into()));
        }
        Ok(Vec::new())
    }

    /// The operations it does as it is now, and what its *Query* lists: all
    /// that `perform` has an answer for but the vendor's.
    pub fn does(&self, version: Version) -> Vec<Operation> {
        let real = self.post_quantum;
        let export = self.moves == moving::Moves::ExportAndImport;
        let certifies = self.issues || self.certifies;
        let pairs = self.signs_tokens || real || certifies || self.computes;
        let settings = self.settings.is_some();
        [
            (Operation::Create, true),
            (Operation::CreateKeyPair, pairs),
            (Operation::Register, true),
            (Operation::ReKey, true),
            (Operation::ReKeyKeyPair, true),
            (Operation::DeriveKey, real || self.derives),
            (Operation::Certify, certifies),
            (Operation::ReCertify, self.issues),
            (Operation::Locate, true),
            (Operation::Get, true),
            (Operation::GetAttributes, true),
            (Operation::AddAttribute, true),
            (Operation::SetAttribute, true),
            (Operation::ModifyAttribute, true),
            (Operation::DeleteAttribute, true),
            (Operation::Activate, true),
            (Operation::Deactivate, true),
            (Operation::Revoke, true),
            (Operation::Destroy, true),
            (Operation::Query, true),
            (Operation::DiscoverVersions, true),
            (Operation::Encrypt, true),
            (Operation::Decrypt, true),
            (
                Operation::Sign,
                self.signs_tokens || real || self.signs || self.computes,
            ),
            (
                Operation::SignatureVerify,
                real || self.signs || self.computes,
            ),
            (Operation::Mac, self.hashes),
            (Operation::MacVerify, self.hashes),
            (Operation::Hash, self.hashes),
            (Operation::RngRetrieve, self.hashes),
            (Operation::RngSeed, self.hashes),
            (Operation::Export, export),
            (Operation::Import, export),
            (Operation::GetConstraints, settings),
            (Operation::SetConstraints, settings),
            (Operation::SetDefaults, settings),
            (Operation::Encapsulate, real),
            (Operation::Decapsulate, real),
            (Operation::CreateSplitKey, self.keeps),
            (Operation::JoinSplitKey, self.keeps),
            (Operation::Validate, self.keeps),
            (Operation::Obliterate, self.units.is_some()),
        ]
        .into_iter()
        .filter(|(operation, does)| {
            *does
                && spec::Enumeration::entry(*operation)
                    .versions
                    .contains(version)
        })
        .map(|(operation, _)| operation)
        .collect()
    }

    fn query(&self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = QueryRequest::decode(fields, version).map_err(invalid)?;
        let asked = |function: QueryFunction| request.query_functions.contains(&function.into());
        let mut response = QueryResponse::default();
        if asked(QueryFunction::QueryOperations) {
            let all = self.does(version).into_iter();
            response.operations = all.map(Enumerated::Known).collect();
        }
        if asked(QueryFunction::QueryObjects) {
            response.object_types = vec![
                ObjectType::SymmetricKey.into(),
                ObjectType::PublicKey.into(),
                ObjectType::PrivateKey.into(),
                ObjectType::Certificate.into(),
            ];
            if self.moves() {
                let more = [ObjectType::SecretData, ObjectType::OpaqueObject];
                response.object_types.extend(more.map(Enumerated::Known));
            }
        }
        let of_quantum = [
            QueryFunction::QueryCapabilities,
            QueryFunction::QueryProfiles,
        ];
        self.says_quantum_safe(&mut response, of_quantum.map(asked));
        if asked(QueryFunction::QueryRNGs) {
            response.rng_parameters = vec![RngParameters {
                rng_algorithm: RngAlgorithm::Unspecified.into(),
                cryptographic_algorithm: None,
                cryptographic_length: None,
                hashing_algorithm: None,
                drbg_algorithm: None,
                recommended_curve: None,
                fips186_variation: None,
                prediction_resistance: None,
            }];
        }
        if asked(QueryFunction::QueryServerInformation) {
            response.vendor_identification = self.vendor_identification.clone();
            response.server_information = self.server_information.clone();
        }
        let mut payload = response.encode(version).map_err(invalid)?;
        if let Some(settings) = &self.settings
            && asked(QueryFunction::QueryDefaultsInformation)
        {
            if settings.refuses {
                let why = "the defaults are not for you";
                return Err((ResultReason::PermissionDenied, why.into()));
            }
            payload.extend(settings.defaults.iter().cloned());
        }
        Ok(payload)
    }

    fn discover_versions(&self, fields: &[Ttlv], version: Version) -> Result<Vec<Ttlv>, Failure> {
        let request = DiscoverVersionsRequest::decode(fields, version).map_err(invalid)?;
        let own = self
            .versions
            .iter()
            .map(|version| ProtocolVersion::from(*version));
        let asked = request.protocol_versions;
        let response = DiscoverVersionsResponse {
            protocol_versions: match &self.advertised {
                Some(advertised) => advertised.clone(),
                None => own
                    .filter(|v| asked.is_empty() || asked.contains(v))
                    .collect(),
            },
            raw_ttlv: Default::default(),
            raw_json: Default::default(),
            raw_xml: Default::default(),
            extensions: Vec::new(),
            unread_attributes: Vec::new(),
            message_extensions: Vec::new(),
        };
        response.encode(version).map_err(invalid)
    }
}

/// What a server applies to every client: the payloads of the last *Set
/// Constraints* and *Set Defaults*.
#[derive(Debug, Clone, Default)]
pub struct Settings {
    constraints: Vec<Ttlv>,
    defaults: Vec<Ttlv>,
    /// Those it had at the start.
    first: [Vec<Ttlv>; 2],
    /// How many times they were changed.
    pub changes: usize,
    /// Whether it says that a change failed, and has made it, unless it is to
    /// what there was at the start: a client whose work ends halfway.
    pub fails: bool,
    /// Whether it does not let a client read them.
    pub refuses: bool,
    /// Whether they are taken away as soon as they are read: what somebody else
    /// does during a run.
    pub drifts: bool,
}

impl Settings {
    /// Some of each: symmetric keys only, and of 192 bits if nothing is said,
    /// with an attribute whose value nobody has to show.
    pub fn some() -> Settings {
        let symmetric = Ttlv::new(
            Tag::ObjectType,
            Value::Enumeration(spec::Enumeration::value(ObjectType::SymmetricKey)),
        );
        let types = Ttlv::structure(Tag::ObjectTypes, vec![symmetric.clone()]);
        let constraint = Ttlv::structure(Tag::Constraint, vec![types]);
        let length = Ttlv::new(Tag::CryptographicLength, Value::Integer(192));
        let contact = Value::TextString("hunter2".into());
        let contact = Ttlv::new(Tag::ContactInformation, contact);
        let attributes = Ttlv::structure(Tag::Attributes, vec![length, contact]);
        let defaults = Ttlv::structure(Tag::ObjectDefaults, vec![symmetric, attributes]);
        let constraints = vec![Ttlv::structure(Tag::Constraints, vec![constraint])];
        let defaults = vec![Ttlv::structure(Tag::DefaultsInformation, vec![defaults])];
        Settings {
            first: [constraints.clone(), defaults.clone()],
            constraints,
            defaults,
            ..Settings::default()
        }
    }

    /// With no constraints, or no defaults, from the start.
    pub fn without(mut self, operation: Operation) -> Settings {
        match operation {
            Operation::SetConstraints => self.constraints.clear(),
            _ => self.defaults.clear(),
        }
        self.first = [self.constraints.clone(), self.defaults.clone()];
        self
    }

    /// Whether they are those of the start.
    pub fn kept(&self) -> bool {
        self.first == [self.constraints.clone(), self.defaults.clone()]
    }
}

/// An item of a vendor with `levels` levels: structures one inside another
/// and, in the deepest, an Integer.
pub fn nested(levels: usize) -> Ttlv {
    let tag = TagId::new(0x54_0001).expect("a tag of the range of extensions");
    (1..levels).fold(Ttlv::new(tag, Value::Integer(7)), |inner, _| {
        Ttlv::structure(tag, vec![inner])
    })
}

/// The attribute of the answer to Get Attributes that is not as KMIP
/// defines it: the *Short Unique Identifier* of the object `id`, as a Text
/// String.
pub fn unreadable_attribute(id: &str) -> Ttlv {
    Ttlv::new(
        Tag::ShortUniqueIdentifier,
        Value::TextString(format!("short-{id}")),
    )
}

/// A certificate with the common name and the organization of `subject`, the
/// fields of Cosmian's *Certificate Attributes*, signed by a key of its own.
fn certificate_of(subject: &[Ttlv]) -> Vec<u8> {
    use openssl::{asn1::Asn1Time, ec, hash::MessageDigest, nid::Nid, pkey::PKey, x509};
    let mut name = x509::X509NameBuilder::new().unwrap();
    for (tag, entry) in [
        (Tag::CertificateSubjectCn, Nid::COMMONNAME),
        (Tag::CertificateSubjectO, Nid::ORGANIZATIONNAME),
    ] {
        for field in subject.iter().filter(|field| field.tag == tag) {
            if let Value::TextString(text) = &field.value {
                name.append_entry_by_nid(entry, text).unwrap();
            }
        }
    }
    let name = name.build();
    let group = ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut certificate = x509::X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    let day = |days| Asn1Time::days_from_now(days).unwrap();
    certificate.set_not_before(&day(0)).unwrap();
    certificate.set_not_after(&day(1)).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    certificate.build().to_der().unwrap()
}

/// The identifier `field` names by a reference; it refuses what is not one.
fn dereferred(field: Ttlv) -> Result<Ttlv, Failure> {
    match &field.value {
        Value::Reference(id) => Ok(Ttlv::new(field.tag, Value::Identifier(id.clone()))),
        Value::Structure(fields) if field.tag != Tag::Attributes => {
            let fields: Result<Vec<_>, _> = fields.iter().cloned().map(dereferred).collect();
            Ok(Ttlv::new(field.tag, Value::Structure(fields?)))
        }
        Value::Identifier(_) => Err((
            ResultReason::ItemNotFound,
            "it was given as a reference".into(),
        )),
        _ => Ok(field),
    }
}

/// Whether `reference` names `attribute`: a standard reference (or one with
/// a vendor's tag) by the attribute's tag, a vendor's reference a *Vendor
/// Attribute* of the same vendor and name.
fn refers_to(reference: &AttributeReference, attribute: &Attribute) -> bool {
    match (reference, attribute) {
        (AttributeReference::Standard(tag), _) => attribute.tag() == *tag,
        (
            AttributeReference::Vendor {
                vendor_identification,
                attribute_name,
            },
            Attribute::Vendor(vendor),
        ) => {
            vendor.vendor_identification == *vendor_identification
                && vendor.attribute_name == *attribute_name
        }
        (AttributeReference::Vendor { .. }, _) => false,
    }
}

fn algorithm_of(attributes: &[Attribute]) -> Option<CryptographicAlgorithm> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::CryptographicAlgorithm(algorithm) => algorithm.known(),
        _ => None,
    })
}

fn length_of(attributes: &[Attribute]) -> Option<i32> {
    attributes.iter().find_map(|attribute| match attribute {
        Attribute::CryptographicLength(length) => Some(*length),
        _ => None,
    })
}

/// What [`FakeServer::authenticates`] binds an encryption to.
fn tag_of(id: &str, iv: &[u8], additional: Option<&[u8]>, data: &[u8]) -> Vec<u8> {
    let bound = format!("{id}|{iv:?}|{additional:?}|{data:?}");
    openssl::sha::sha256(bound.as_bytes())[..16].to_vec()
}

/// The signature of `data` by the private key `id`.
fn signature_of(id: &str, data: Option<Data>) -> Vec<u8> {
    let data = match data {
        Some(Data::Bytes(data)) => data.to_vec(),
        _ => Vec::new(),
    };
    openssl::sha::sha256(format!("{id}|{data:?}").as_bytes()).to_vec()
}

/// The time of this machine: the *Initial Date* of an object just made.
fn today() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs() as i64)
}

fn not_found(id: &str) -> Failure {
    (ResultReason::ItemNotFound, format!("no object {id}"))
}

fn destroyed(id: &str) -> Failure {
    (ResultReason::ObjectDestroyed, format!("{id} is destroyed"))
}

fn no_instance(id: &str) -> Failure {
    (
        ResultReason::AttributeInstanceNotFound,
        format!("{id} has no such attribute"),
    )
}

/// `response`, or a failure (*Response Too Large*) in place of each of its
/// results if it has more bytes than the *Maximum Response Size* asked for.
fn within(mut response: ResponseMessage, longest: i32) -> ResponseMessage {
    let tree = response.encode().expect("valid response");
    let bytes = ttlv::encode(&tree).expect("encodable response").len();
    if bytes as i64 > longest.into() {
        for item in &mut response.batch_items {
            let id = item.unique_batch_item_id.take();
            *item = failure(
                item.operation.and_then(|operation| operation.known()),
                (
                    ResultReason::ResponseTooLarge,
                    format!("the response has {bytes} bytes"),
                ),
            );
            item.unique_batch_item_id = id;
        }
    }
    response
}

fn invalid(error: Error) -> Failure {
    (ResultReason::InvalidMessage, error.to_string())
}

pub fn failure(operation: Option<Operation>, (reason, message): Failure) -> ResponseBatchItem {
    ResponseBatchItem {
        operation: operation.map(Into::into),
        unique_batch_item_id: None,
        result_status: ResultStatus::OperationFailed.into(),
        result_reason: Some(reason.into()),
        result_message: Some(message),
        asynchronous_correlation_value: None,
        payload: None,
        message_extensions: Vec::new(),
    }
}

/// The answer of a server that only shows what it received: the request
/// `document`, in the Result Message of a failure (*General Failure*) to its
/// first request, in the KMIP version of the request. For the tests of how
/// a client writes JSON and XML, in any language: the error of the call
/// carries the document as the client wrote it.
pub fn echo(request: &[u8], document: &str) -> Vec<u8> {
    let message = ttlv::decode(request)
        .ok()
        .and_then(|tree| RequestMessage::decode(&tree).ok());
    let (version, operation) = match &message {
        Some(message) => (
            message.header.version,
            message
                .batch_items
                .first()
                .and_then(|item| item.operation.known()),
        ),
        None => (Version::V2_1, None),
    };
    let response = ResponseMessage {
        header: ResponseHeader::new(version, NOW),
        batch_items: vec![failure(
            operation,
            (ResultReason::GeneralFailure, document.to_string()),
        )],
    };
    ttlv::encode(&response.encode().expect("valid response")).expect("encodable response")
}

impl Transport for FakeServer {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.handle(request))
    }
}

/// A fake server that a test can still look at after giving it to a client.
#[derive(Clone)]
pub struct Shared(pub Arc<Mutex<FakeServer>>);

impl Shared {
    pub fn new(versions: &[Version]) -> Shared {
        Shared(Arc::new(Mutex::new(FakeServer::new(versions))))
    }
}

impl Transport for Shared {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        Ok(self.0.lock().unwrap().handle(request))
    }
}

/// The identifier [`about_another_object`] answers with for `id`.
pub fn another(id: &str) -> String {
    format!("{id}-other")
}

/// The answer `response` to `request`, made to name another object than the
/// request named: a *Unique Identifier* of a response payload that is the
/// one its request item named becomes [`another`] of it. An answer to a
/// request that named no object (Create, Register, a request by the ID
/// Placeholder) is left as it is, so a test can make a key and then see
/// every request about it answered about another one.
pub fn about_another_object(request: &[u8], response: Vec<u8>) -> Vec<u8> {
    let read = |bytes: &[u8]| ttlv::decode(bytes).ok();
    let (Some(request), Some(answer)) = (read(request), read(&response)) else {
        return response;
    };
    let (Ok(request), Ok(mut answer)) = (
        RequestMessage::decode(&request),
        ResponseMessage::decode(&answer),
    ) else {
        return response;
    };
    let named = |fields: &[Ttlv]| {
        fields
            .iter()
            .find_map(|field| match (&field.tag.known(), &field.value) {
                (Some(Tag::UniqueIdentifier), Value::TextString(id) | Value::Identifier(id)) => {
                    Some(id.clone())
                }
                _ => None,
            })
    };
    for (asked, item) in request.batch_items.iter().zip(&mut answer.batch_items) {
        let Some(id) = named(&asked.payload) else {
            continue;
        };
        for field in item.payload.iter_mut().flatten() {
            if field.tag.known() == Some(Tag::UniqueIdentifier) {
                match &mut field.value {
                    Value::TextString(answered) | Value::Identifier(answered)
                        if *answered == id =>
                    {
                        *answered = another(&id);
                    }
                    _ => {}
                }
            }
        }
    }
    ttlv::encode(&answer.encode().expect("valid response")).expect("encodable response")
}

/// A fake server whose answers name another object than their request did
/// ([`about_another_object`]).
#[derive(Clone)]
pub struct AboutAnotherObject(pub Shared);

impl Transport for AboutAnotherObject {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let response = self.0.exchange(request)?;
        Ok(about_another_object(request, response))
    }
}
