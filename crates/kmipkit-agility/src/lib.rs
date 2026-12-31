//! Crypto-agility for KMIPKit: a policy, kept outside the program, says
//! which cryptography is refused and how each kind of key is made, so that
//! a program can change algorithms without changing its code
//! ([decision 0036](https://github.com/garaguv/KMIPKit/blob/main/docs/decisions/0036-crypto-agility-a-package-of-its-own.md)).
//!
//! A [`Policy`] is a YAML file of KMIPKit's own format
//! (`docs/agility/policy-format.md`) with two sections:
//!
//! - **recipes** say how each kind of key is made: object type, algorithm,
//!   length, usage mask, any attribute. [`Guard::create_key`] makes the key
//!   a recipe says, and the program names no algorithm;
//! - **rules** say what is refused, warned of, required or filled in, on
//!   any field of any operation, by the names of the specification.
//!
//! A [`Guard`] applies a policy to every request a client sends, through
//! the client's request hook (`kmipkit::client::ClientBuilder::request_hook`):
//!
//! ```no_run
//! use kmipkit::Client;
//! use kmipkit::transport::tls::TlsConfig;
//! use kmipkit_agility::{Guard, Mode, Policy};
//!
//! let policy = Policy::from_file("policies/payments.yaml")?;
//! let guard = Guard::new(policy, Mode::Enforce);
//! let tls = TlsConfig::new()
//!     .ca_file("ca.pem")
//!     .identity_files("client.pem", "client.key");
//! let mut client = Client::builder("kms.example.com")
//!     .tls(tls)
//!     .request_hook(guard.hook())
//!     .connect()?;
//!
//! // Made as the recipe `payments-dek` of the policy says.
//! let key = guard.create_key(&mut client, "payments-dek", "payments-2026")?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A [`Store`] keeps the policy up to date instead, from a folder or a KMIP
//! server, and puts each valid new version in force in the guards it gives;
//! given a [`TrustedKey`], it takes only policies signed with its private
//! key ([`SigningKey::sign`]), each later than the one in force:
//!
//! ```no_run
//! use std::time::Duration;
//! use kmipkit_agility::{Mode, Source, Store};
//!
//! let store = Store::builder(Source::folder("policies"))
//!     .every(Duration::from_secs(60))
//!     .build();
//! let guard = store.guard(Mode::Enforce)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A [`CentralServer`] holds the policies of many programs and pushes each
//! new version to the stores that listen to it ([`Source::central`]).
//!
//! [`Guard::key`] finds the key in use by its name, [`Guard::rotate`] and
//! [`Guard::rotate_if_due`] give it new material, and [`Guard::inventory`]
//! compares the keys of the server with the policies in force.
//! [`Guard::migrate`] replaces a key that is not what its recipe says any
//! more, [`Guard::reencrypt`] moves its data, and [`Guard::sign_dual`] and
//! [`Guard::verify_dual`] work with two algorithms at once.
//!
//! [`Policy::check`] says whether a KMS can make the keys a policy asks for,
//! and [`CentralServer::check`] asks it of the KMSs each program registered
//! ([`Store::check_with`]), before the policy is published.
//!
//! [`certificates`] says which certificates of a server expire soon, and
//! [`renew_certificate`] renews one; they need no policy. Nor does
//! [`inventory`], for a program that only wants to know which keys there are;
//! [`Inventory::cbom_with`] writes keys and certificates in one CBOM.
//!
//! The layer is a guard rail for the program, not a security boundary: a
//! program can leave it out, and only the server can enforce anything.
//! Without this crate, KMIPKit sends exactly what it sends today.

mod admin;
mod central;
mod certificates;
mod channel;
mod check;
mod clients;
mod dual;
mod engine;
mod folder;
mod generated;
mod inventory;
mod key_or_create;
mod migration;
mod migration_plan;
mod names;
mod policy;
mod reencryption;
mod rotation;
#[cfg(test)]
mod schemas;
mod seen;
mod signature;
mod steps;
mod store;
mod tag;
mod yaml;

use std::panic::AssertUnwindSafe;
use std::sync::{Arc, RwLock};

use kmipkit::client::Verdict;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, Name};
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::operations::{
    CreateKeyPairRequest, CreateKeyPairResponse, CreateRequest, CreateResponse,
};
use kmipkit::spec::Operation;
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, Error, Version};

pub use admin::{deprecate, restore, validate};
// For the program `kmipkit-agility-server`.
#[doc(hidden)]
pub use central::shown;
pub use central::{
    Answer, CLIENTS_FILE, CentralBuilder, CentralServer, CheckAnswer, ClientReport, ClientStatus,
    DEFAULT_EVERY, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HANDSHAKES, DEFAULT_HANDSHAKES_PER_ADDRESS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_CLIENT, DEFAULT_MAX_MESSAGE_SIZE,
    DEFAULT_PING, Delivery, ENDED_KEPT, POLICY_DATA_TYPE, PolicyState, PolicyStatus, STATE_FOLDER,
    STATUS_FILE, Status, check_with_server,
};
pub use certificates::{
    CertificateInventory, InventoryCertificate, RENEWING_SUFFIX, RenewOptions, Renewed,
    certificates, renew_certificate,
};
#[cfg(feature = "tokio")]
pub use certificates::{certificates_async, renew_certificate_async};
pub use check::{Capability, CheckOutcome, KmsCheck, KmsReport, MeasuredOn, RecipeCheck};
pub use dual::{KeySignature, SignWith, SignatureCheck, VerifyOptions};
#[cfg(feature = "tokio")]
pub use inventory::inventory_async;
pub use inventory::{Inventory, InventoryKey, InventoryOptions, MadeUnder, RulesToday, inventory};
pub use key_or_create::KeyInUse;
pub use migration::{MIGRATING_SUFFIX, Unfinished};
pub use migration_plan::{MigrateOptions, MigrationPlan, PlannedKey};
pub use policy::{FORMAT, Makes, Policy, PolicyError, Recipe};
pub use reencryption::{Encrypted, OldKey, ReencryptOptions};
pub use rotation::{KeyError, RotateOptions, Rotated, RotationProblem, RotationProblemKind};
pub use signature::{SIGNATURE_PREFIX, SignatureError, SigningKey, TrustedKey};
#[doc(hidden)]
pub use steps::identifier_kind;
pub use steps::{Asked, Done, Next, SendAnswer, SendFailure, Step, Steps, StepsError};
pub use store::{
    Change, ChangeKind, RECONNECT_BETWEEN, SHORTEST_INTERVAL, Source, Store, StoreBuilder,
    StoreError, StoredPolicy, WhenUnavailable,
};
pub use tag::{MarkedPolicy, PolicyTag, TAG_NAMESPACE, TAG_VENDOR};
pub use yaml::Problem;
#[doc(hidden)]
pub use {admin::mark, folder::read_file};

/// The target of the layer's log lines (the `log` facade): refusals and
/// warnings at `warn`, fields filled in at `info`. It starts with
/// `kmipkit`, so a filter on the library's own lines takes it too.
pub const LOG_TARGET: &str = "kmipkit::agility";

/// What a [`Guard`] does with what its policy says.
/// The default is [`Mode::Off`] (decision 0036, point 3);
/// [`Guard::new`] asks for one all the same, so that a program says what
/// its guard is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Mode {
    /// Nothing: every request is sent as the program wrote it. For a
    /// program that turns the layer on and off by its own configuration.
    #[default]
    Off,
    /// Every request is sent as the program wrote it, and what the policy
    /// would have refused or filled in is reported (log and
    /// [`Guard::on_finding`]), every rule of it, past a refusal: to try a
    /// policy before enforcing it.
    Warn,
    /// What the policy refuses is not sent, and fields it fills in are
    /// added.
    Enforce,
}

/// What a rule of the policy did or found in a request, as
/// [`Guard::on_finding`] is told.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// The policy's `name`.
    pub policy: String,
    /// The rule's `rule`.
    pub rule: String,
    /// What it did.
    pub kind: FindingKind,
    /// The operation of the request, if the library knows it.
    pub operation: Option<Operation>,
    /// What it found, in words: `Cryptographic Algorithm DES is denied`.
    pub message: String,
    /// Whether it was applied: `false` in [`Mode::Warn`] for a refusal or a
    /// field filled in, which were only reported, and for a field filled in
    /// a request that was refused, which was not sent.
    pub enforced: bool,
}

/// What a [`Finding`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FindingKind {
    /// A rule (`allow`, `deny` or `require`) refuses the request.
    Refused,
    /// A `warn` rule found one of its values.
    Warned,
    /// A `fill` rule added a field the request did not have.
    Filled,
    /// The guard's [`Store`] could not have its policy, and was told to
    /// refuse every request until it can ([`WhenUnavailable::Refuse`]).
    /// The finding's `rule` is empty.
    Unavailable,
    /// The object was not marked with its policies ([`Guard::set_tag`]):
    /// the program wrote the attribute the mark goes in itself, and the
    /// hook may only add fields the program did not write. The request is
    /// sent all the same. Or the new key of a [`Guard::rotate`] or a
    /// [`Guard::migrate`] could not be
    /// marked with the policies in force; it is in use all the same. The
    /// finding's `rule` is empty.
    NotMarked,
}

/// What is added to the name a program gives [`Guard::create_key`] to name
/// the public key of a key pair; the private key has the name as given.
/// Names are unique on a server (KMIP 2.1 §4.32, *Name*), so the two keys
/// cannot share one.
pub const PUBLIC_SUFFIX: &str = "-public";

/// What a [`Guard::create_key`] made.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Created {
    /// The object made; for a key pair, the private key.
    pub unique_identifier: Identifier,
    /// For a key pair, the public key.
    pub public_key: Option<Identifier>,
}

type Listener = Arc<dyn Fn(&Finding) + Send + Sync>;
type NewKeyListener = Arc<dyn Fn(&str, &Created) + Send + Sync>;

#[derive(Clone)]
struct State {
    /// The policies in force, as one ([`policy::combine`]).
    policy: Arc<Policy>,
    /// Each of them.
    members: Vec<Arc<Policy>>,
    /// The policies of the store that are deprecated: no longer applied,
    /// named when one of their recipes is asked for.
    deprecated: Vec<Arc<Policy>>,
    mode: Mode,
    tag: PolicyTag,
    listener: Option<Listener>,
    new_key_listener: Option<NewKeyListener>,
    /// Why the policy cannot be had, while requests are refused for it.
    unavailable: Option<String>,
}

/// Policies applied to the requests of the clients it is given to: one,
/// or the set a [`Store`] has in force, every one of them at once.
///
/// Cloning a guard gives another handle to the same one: a policy set on
/// one is the policy of all, and of every client and pool made with its
/// [`hook`](Guard::hook). A request finishes under the policy it started
/// with.
#[derive(Clone)]
pub struct Guard {
    state: Arc<RwLock<State>>,
    /// Of a [`Store`], what keeps it up to date as long as it is in use.
    store: Option<Arc<store::Running>>,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.read();
        f.debug_struct("Guard")
            .field("policies", &state.policy.name())
            .field("mode", &state.mode)
            .finish_non_exhaustive()
    }
}

impl Guard {
    /// A guard that applies `policy` as `mode` says. The mode is not
    /// defaulted: a program that adds the layer says what it is for. A
    /// policy that says `deprecated: true` is not applied, as a [`Store`]
    /// does not apply one: the guard has no policy in force.
    pub fn new(policy: Policy, mode: Mode) -> Guard {
        let (members, combined, deprecated) = alone(policy);
        Guard::with_set(members, combined, deprecated, mode)
    }

    /// A guard of the set `members`, whose policies as one are `combined`.
    pub(crate) fn with_set(
        members: Vec<Arc<Policy>>,
        combined: Arc<Policy>,
        deprecated: Vec<Arc<Policy>>,
        mode: Mode,
    ) -> Guard {
        Guard {
            state: Arc::new(RwLock::new(State {
                policy: combined,
                members,
                deprecated,
                mode,
                tag: PolicyTag::default(),
                listener: None,
                new_key_listener: None,
                unavailable: None,
            })),
            store: None,
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        // A listener that panicked leaves nothing half done here.
        self.state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The function to give to `ClientBuilder::request_hook` (or
    /// `Client::set_request_hook`): it applies this guard's policy, as it
    /// is when each request is sent, to every request of the client.
    pub fn hook(&self) -> impl Fn(&RequestMessage) -> Verdict + Send + Sync + 'static {
        let guard = self.clone();
        move |message| guard.decide(message)
    }

    /// Calls `listener` with everything a rule does or finds, besides the
    /// log line ([`LOG_TARGET`]). It is called on the thread that sends the
    /// request, before it is sent: it must be quick. A call's `preview` and
    /// `validate` ask the hook too, so what they would send is reported
    /// although nothing is sent. A listener that panics is logged at `error`,
    /// and the request goes on.
    pub fn on_finding(&self, listener: impl Fn(&Finding) + Send + Sync + 'static) {
        self.write().listener = Some(Arc::new(listener));
    }

    /// Takes away the listener of [`on_finding`](Guard::on_finding), if there
    /// is one. The log line stays.
    pub fn clear_listener(&self) {
        self.write().listener = None;
    }

    /// Calls `listener` with the name and the new key of each
    /// [`rotate`](Guard::rotate), [`rotate_if_due`](Guard::rotate_if_due) and
    /// [`migrate`](Guard::migrate), as soon as the server says that it made
    /// it, before the rest of the task: for the future of the asynchronous
    /// client, which gives nothing if it is dropped
    /// (`tokio::time::timeout`, `select!`). The rest of the task may then be
    /// left to do.
    ///
    /// **Dropped before the answer of the server was read, nobody is told**,
    /// and the server may have made the key: look for it by its name, as
    /// [`rotate_async`](Guard::rotate_async) says.
    ///
    #[cfg_attr(feature = "tokio", doc = "```no_run")]
    #[cfg_attr(not(feature = "tokio"), doc = "```ignore")]
    /// # use std::{sync::{Arc, Mutex}, time::Duration};
    /// # use kmipkit_agility::{Guard, RotateOptions};
    /// # async fn example(guard: Guard, mut client: kmipkit::aio::Client) {
    /// let made = Arc::new(Mutex::new(None));
    /// let place = Arc::clone(&made);
    /// guard.on_new_key(move |_name, key| *place.lock().unwrap() = Some(key.clone()));
    ///
    /// let rotation = guard.rotate_async(&mut client, "payments-dek", "payments", RotateOptions::default());
    /// if tokio::time::timeout(Duration::from_secs(5), rotation).await.is_err() {
    ///     match made.lock().unwrap().take() {
    ///         Some(key) => println!("the server made {}; the rest is to be done", key.unique_identifier),
    ///         None => println!("no answer: look for the key by its name"),
    ///     }
    /// }
    /// # }
    /// ```
    ///
    /// It takes the place of the one given before, and is called for every
    /// handle of this guard, on the thread of the task: it must be quick. If
    /// it panics, that is logged at `error` and the task goes on. From 1.5.0
    /// on.
    pub fn on_new_key(&self, listener: impl Fn(&str, &Created) + Send + Sync + 'static) {
        self.write().new_key_listener = Some(Arc::new(listener));
    }

    /// Tells the listener of [`on_new_key`](Guard::on_new_key), if there is
    /// one.
    pub(crate) fn tell_new_key(&self, name: &str, key: &Created) {
        // Not called with the lock held: it may use the guard.
        let listener = self.read().new_key_listener.clone();
        if let Some(listener) = listener
            && std::panic::catch_unwind(AssertUnwindSafe(|| listener(name, key))).is_err()
        {
            log::error!(target: LOG_TARGET, "a listener of new keys failed; the task goes on");
        }
    }

    /// The policies in force, by name; a deprecated policy is not one.
    pub fn policies(&self) -> Vec<Arc<Policy>> {
        self.read().members.clone()
    }

    /// Puts `policy` in force, alone, for the requests sent from now on
    /// (none, if it is deprecated, as for [`Guard::new`]). A guard of a
    /// [`Store`] gets its policies from the store, which sets them again at
    /// its next change.
    pub fn set_policy(&self, policy: Policy) {
        let set = alone(policy);
        let mut state = self.write();
        (state.members, state.policy, state.deprecated) = set;
        state.unavailable = None;
    }

    /// Puts a set shared with other guards in force. A guard that refuses
    /// for want of a policy goes on refusing: the store says when it ends.
    pub(crate) fn set_set(
        &self,
        members: Vec<Arc<Policy>>,
        combined: Arc<Policy>,
        deprecated: Vec<Arc<Policy>>,
    ) {
        let mut state = self.write();
        (state.members, state.policy, state.deprecated) = (members, combined, deprecated);
    }

    /// Whether anything but the store holds this guard: a clone, or the
    /// hook of a client.
    pub(crate) fn in_use(&self) -> bool {
        Arc::strong_count(&self.state) > 1
    }

    /// Refuses every request, for `why`, until a policy is set.
    pub(crate) fn set_unavailable(&self, why: String) {
        self.write().unavailable = Some(why);
    }

    /// This guard as it is now, which a refresh does not change: what is
    /// decided in several requests is decided by the same policies.
    pub(crate) fn as_it_is(&self) -> Guard {
        Guard {
            state: Arc::new(RwLock::new(self.read().clone())),
            store: None,
        }
    }

    /// Stops refusing for want of a policy, with the one it has.
    pub(crate) fn set_available(&self) {
        self.write().unavailable = None;
    }

    /// Where the guard writes, in each object made under its policies,
    /// which policies (name, [version](Policy::version) and serial) and
    /// which recipe: the default, *Application Specific Information* with
    /// namespace [`TAG_NAMESPACE`]. The hook writes it in [`Mode::Enforce`]
    /// only (in warn mode the policies were not applied), in each request
    /// that makes an object and has attributes, unless the request has one
    /// already, or the program wrote the attribute it goes in itself (then
    /// the request is sent unmarked, and a [`FindingKind::NotMarked`] says
    /// so: the hook may not add a second of a field the program wrote);
    /// [`create_key`](Guard::create_key) writes it in any mode.
    /// Never in a *Locate*. `PolicyTag::Off`: no mark. For a server that
    /// refuses the attribute, the creation fails with its error: nothing
    /// is retried without the mark.
    pub fn set_tag(&self, tag: PolicyTag) {
        self.write().tag = tag;
    }

    /// Where the guard writes the policies of each object it makes
    /// ([`set_tag`](Guard::set_tag)).
    pub fn tag(&self) -> PolicyTag {
        self.read().tag
    }

    /// The mode.
    pub fn mode(&self) -> Mode {
        self.read().mode
    }

    /// Changes the mode, for the requests sent from now on.
    pub fn set_mode(&self, mode: Mode) {
        self.write().mode = mode;
    }

    /// What the policy says of `message`, as the hook answers.
    pub fn decide(&self, message: &RequestMessage) -> Verdict {
        // One read: the mark names the policies the rules were checked by.
        let (policy, mode, listener, unavailable, tag, members) = {
            let state = self.read();
            (
                Arc::clone(&state.policy),
                state.mode,
                state.listener.clone(),
                state.unavailable.clone(),
                state.tag,
                state.members.clone(),
            )
        };
        if mode == Mode::Off {
            return Verdict::Send;
        }
        let enforce = mode == Mode::Enforce;
        // A finding of the guard's own, not of a rule.
        let own = |kind, operation, text: String| {
            let finding = Finding {
                policy: policy.name().to_string(),
                rule: String::new(),
                kind,
                operation,
                message: text,
                enforced: enforce,
            };
            report(finding, listener.as_ref())
        };
        if let Some(why) = unavailable {
            let finding = own(
                FindingKind::Unavailable,
                message
                    .batch_items
                    .first()
                    .and_then(|item| item.operation.known()),
                format!("the policies cannot be had: {why}"),
            );
            return if enforce {
                Verdict::Refuse(format!("policies {:?}: {}", policy.name(), finding.message))
            } else {
                Verdict::Send
            };
        }
        // In warn mode every rule is looked at, so that all is reported.
        let outcome = engine::evaluate(&policy, message, !enforce, |_| true);
        let sent_filled = enforce && outcome.refused.is_empty();
        let tell = |found: &engine::Found, kind: FindingKind, enforced: bool| {
            let finding = Finding {
                policy: found.owner.clone(),
                rule: found.rule.clone(),
                kind,
                operation: found.operation,
                message: found.message.clone(),
                enforced,
            };
            report(finding, listener.as_ref());
        };
        for found in &outcome.found {
            match found.what {
                engine::What::Warned => tell(found, FindingKind::Warned, true),
                engine::What::Filled => tell(found, FindingKind::Filled, sent_filled),
                engine::What::Refused => {}
            }
        }
        for refused in &outcome.refused {
            tell(refused, FindingKind::Refused, enforce);
        }
        if let Some(refused) = outcome.refused.first()
            && enforce
        {
            return Verdict::Refuse(format!(
                "policy {:?}, rule {:?}: {}",
                refused.owner, refused.rule, refused.message
            ));
        }
        if !enforce {
            return Verdict::Send;
        }
        let mut sent = outcome.filled;
        let making = message
            .batch_items
            .iter()
            .any(|item| engine::makes_object(item.operation.known()));
        if making
            && tag != PolicyTag::Off
            && let Some(text) = tag::text(&members, None)
        {
            let mut marked = sent.clone().unwrap_or_else(|| message.clone());
            let (added, not_marked) = tag::mark(&mut marked, tag, &text);
            if added {
                log::debug!(target: LOG_TARGET, "marked {tag:?}: {text}");
                sent = Some(marked);
            }
            for (operation, attribute) in not_marked {
                own(
                    FindingKind::NotMarked,
                    operation,
                    format!(
                        "not marked with its policies: the program wrote its own {attribute}, which the hook may not add another of"
                    ),
                );
            }
        }
        match sent {
            Some(sent) => Verdict::Fill(sent),
            None => Verdict::Send,
        }
    }

    /// Makes the key the recipe `recipe` of the policies in force says, named
    /// `name`: a *Create* or, for a key pair, a *Create Key Pair*, with the
    /// recipe's attributes and the *Name*. For a key pair, the private key
    /// is named `name` and the public key `name` and [`PUBLIC_SUFFIX`]. The
    /// request goes through the client's hook like any other. The server
    /// leaves the key *Pre-Active*: the program activates it
    /// (`Client::activate`) before it uses it or asks for it by name
    /// ([`key`](Guard::key)).
    ///
    /// Fails with [`Error::Refused`] if no policy in force has such a
    /// recipe (a deprecated policy is not in force), and as the request
    /// fails otherwise.
    pub fn create_key(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
    ) -> Result<Created, Error> {
        match self.key_request(recipe, name, client.version())? {
            KeyRequest::Object(request) => Ok(Created::object(client.send(&request)?)),
            KeyRequest::Pair(request) => Ok(Created::pair(client.send(&request)?)),
        }
    }

    /// [`create_key`](Guard::create_key), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn create_key_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
    ) -> Result<Created, Error> {
        match self.key_request(recipe, name, client.version())? {
            KeyRequest::Object(request) => Ok(Created::object(client.send(&request).await?)),
            KeyRequest::Pair(request) => Ok(Created::pair(client.send(&request).await?)),
        }
    }

    /// The recipe `name` of the policies in force, and the mark of the keys
    /// made by it, with where it goes.
    fn recipe(&self, name: &str) -> Result<(Recipe, Option<(PolicyTag, Attribute)>), Error> {
        let (policy, deprecated, mark) = {
            let state = self.read();
            let mark = tag::text(&state.members, Some(name))
                .and_then(|text| tag::attribute(state.tag, text).map(|mark| (state.tag, mark)));
            (Arc::clone(&state.policy), state.deprecated.clone(), mark)
        };
        match policy.recipe(name) {
            Some(recipe) => Ok((recipe.clone(), mark)),
            None => Err(Error::Refused(
                match deprecated
                    .iter()
                    .find(|deprecated| deprecated.recipe(name).is_some())
                {
                    Some(owner) => format!(
                        "the recipe {name:?} is of the policy {:?}, which is deprecated: it is no longer applied",
                        owner.name()
                    ),
                    None => format!(
                        "no policy in force ({:?}) has a recipe {name:?}",
                        policy.name()
                    ),
                },
            )),
        }
    }

    /// The request [`create_key`](Guard::create_key) sends: the key the
    /// recipe `recipe` says, named `name`, in the KMIP version `version`,
    /// with the mark of the policies ([`set_tag`](Guard::set_tag)). To send
    /// it another way: through a pool, in a batch, or from another
    /// language. Fails as `create_key` fails before sending anything.
    pub fn key_request(
        &self,
        recipe: &str,
        name: &str,
        version: Version,
    ) -> Result<KeyRequest, Error> {
        let (recipe, mark) = self.recipe(recipe)?;
        // The mark, unless the recipe's own attributes take its place, in
        // any of its lists (one key of a pair would have two otherwise).
        let lists = [
            recipe.attributes(),
            recipe.private_key_attributes(),
            recipe.public_key_attributes(),
        ];
        let marked = |mut attributes: Vec<Attribute>| {
            if let Some((tag, mark)) = &mark
                && !lists.iter().any(|items| tag::taken(*tag, items))
            {
                attributes.push(mark.clone());
            }
            attributes
        };
        let attributes = |items: &[Ttlv]| -> Result<Vec<Attribute>, Error> {
            items.iter().map(|item| attribute(item, version)).collect()
        };
        let named = |items: &[Ttlv], name: String| -> Result<Vec<Attribute>, Error> {
            let mut attributes = attributes(items)?;
            attributes.push(Attribute::Name(Name::new(name)));
            Ok(attributes)
        };
        Ok(match recipe.makes() {
            Makes::Object(object_type) => KeyRequest::Object(CreateRequest {
                object_type: object_type.into(),
                attributes: marked(named(recipe.attributes(), name.to_string())?),
                protection_storage_masks: None,
            }),
            // Each key its own name, in its own attributes: names are
            // unique, and Create Key Pair keeps them out of the common ones.
            Makes::KeyPair => KeyRequest::Pair(CreateKeyPairRequest {
                common_attributes: Some(marked(attributes(recipe.attributes())?)),
                private_key_attributes: Some(named(
                    recipe.private_key_attributes(),
                    name.to_string(),
                )?),
                public_key_attributes: Some(named(
                    recipe.public_key_attributes(),
                    format!("{name}{PUBLIC_SUFFIX}"),
                )?),
                ..CreateKeyPairRequest::default()
            }),
        })
    }
}

/// `policy` as the set of a guard: in force, or, if deprecated, kept
/// only to say so when one of its recipes is asked for.
fn alone(policy: Policy) -> (Vec<Arc<Policy>>, Arc<Policy>, Vec<Arc<Policy>>) {
    let policy = Arc::new(policy);
    if policy.deprecated() {
        let none = policy::combine(&[], None).expect("no recipe to check");
        (Vec::new(), Arc::new(none), vec![policy])
    } else {
        (vec![Arc::clone(&policy)], policy, Vec::new())
    }
}

/// The request a recipe makes ([`Guard::key_request`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum KeyRequest {
    /// A *Create*.
    Object(CreateRequest),
    /// A *Create Key Pair*: the private key named as asked, the public key
    /// with [`PUBLIC_SUFFIX`].
    Pair(CreateKeyPairRequest),
}

impl Created {
    fn object(created: CreateResponse) -> Created {
        Created {
            unique_identifier: created.unique_identifier,
            public_key: None,
        }
    }

    fn pair(created: CreateKeyPairResponse) -> Created {
        Created {
            unique_identifier: created.private_key_unique_identifier,
            public_key: Some(created.public_key_unique_identifier),
        }
    }
}

/// An attribute of a recipe as the library's type, read in the
/// connection's version: an attribute that version does not have fails
/// here, before anything is sent.
fn attribute(item: &Ttlv, version: Version) -> Result<Attribute, Error> {
    names::attribute_for(item, version)
        .and_then(|item| Attribute::decode(&item, version))
        .map_err(Error::InvalidRequest)
}

/// Logs `finding`, and tells `listener`: a panic in it does not decide the
/// request. Its message, on one line: it may have a text of the request or of
/// the server.
fn report(mut finding: Finding, listener: Option<&Listener>) -> Finding {
    finding.message = names::one_line(&finding.message);
    log_finding(&finding);
    if let Some(listener) = listener
        && std::panic::catch_unwind(AssertUnwindSafe(|| listener(&finding))).is_err()
    {
        log::error!(target: LOG_TARGET, "a listener of findings failed; the request goes on");
    }
    finding
}

fn log_finding(finding: &Finding) {
    let applied = if finding.enforced {
        ""
    } else {
        " (not enforced)"
    };
    let line = if finding.rule.is_empty() {
        format!("policy {:?}: {}{applied}", finding.policy, finding.message)
    } else {
        format!(
            "policy {:?}, rule {:?}: {}{applied}",
            finding.policy, finding.rule, finding.message
        )
    };
    match finding.kind {
        FindingKind::Refused
        | FindingKind::Warned
        | FindingKind::Unavailable
        | FindingKind::NotMarked => {
            log::warn!(target: LOG_TARGET, "{line}")
        }
        FindingKind::Filled => log::info!(target: LOG_TARGET, "{line}"),
    }
}
