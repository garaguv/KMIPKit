//! Whether a KMS can make the keys of a policy's recipes (decision 0038):
//! the check itself, from what the server's *Query* says and what the
//! verification measured on its product; and the program's side of a check
//! a central server asks for. A check is only information: nothing is made
//! on the KMS, and the policy is not applied.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;

use kmipkit::protocol::message::MessageExtension;
use kmipkit::protocol::operations::QueryResponse;
use kmipkit::spec::{
    CryptographicAlgorithm, Enumeration, ObjectType, Operation, QueryFunction, RecommendedCurve,
    Tag,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit::{Client, Error, ErrorKind, Version, profiles};
use serde_json::{Value as Json, json};

use crate::channel;
use crate::generated::measured::{KEYS, MEASURED};
use crate::policy::{Makes, Policy, Recipe};
use crate::store::{Connect, Shared, lock};
use crate::yaml::{MAX_BYTES, MAX_ITEMS};
use crate::{LOG_TARGET, names};

/// A key the verification asked a server for: what is made, its algorithm,
/// its length and its curve.
pub(crate) type Key = (
    Makes,
    Option<CryptographicAlgorithm>,
    Option<i32>,
    Option<RecommendedCurve>,
);

pub(crate) const KEY: Makes = Makes::Object(ObjectType::SymmetricKey);
pub(crate) const SECRET: Makes = Makes::Object(ObjectType::SecretData);
pub(crate) const PAIR: Makes = Makes::KeyPair;

/// What the verification measured on a version of a product, over some
/// versions of KMIP.
pub(crate) struct Measured {
    pub(crate) product: &'static str,
    pub(crate) version: &'static str,
    pub(crate) kmip: &'static [Version],
    /// A letter for each of [`KEYS`]: `y` if it was made, `n` if it was refused, and `-`
    /// if it is not known.
    pub(crate) keys: &'static str,
}

/// Whether a KMS can make the key of a recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capability {
    /// The verification made such a key on this product, over this version
    /// of KMIP.
    Yes,
    /// The server does not say it can, that version of KMIP does not have
    /// what the recipe asks, or the verification was refused such a key.
    No,
    /// Nothing says. KMIP has no way to ask a server which algorithms it
    /// has.
    Unknown,
}

impl Capability {
    fn word(self) -> &'static str {
        match self {
            Capability::Yes => "yes",
            Capability::No => "no",
            Capability::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for Capability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.word())
    }
}

/// What a check found of one recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecipeCheck {
    /// The recipe's name.
    pub recipe: String,
    /// Whether the KMS can make its key.
    pub can: Capability,
    /// Why, in words.
    pub why: String,
}

/// The version of a product whose verification a report compares with: the
/// server's own may be another.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MeasuredOn {
    /// The product.
    pub product: String,
    /// The version verified.
    pub version: String,
}

/// What a KMS can do of what a policy asks ([`Policy::check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KmsReport {
    /// *Vendor Identification*, as the server says it.
    pub vendor_identification: Option<String>,
    /// *Server Name*, as the server says it.
    pub server_name: Option<String>,
    /// *Product Name*, as the server says it.
    pub product_name: Option<String>,
    /// *Server Version*, as the server says it.
    pub server_version: Option<String>,
    /// The version of KMIP of the connection.
    pub version: Version,
    /// What the recipes were compared with; `None` if the product is not
    /// recognised, or was not verified over this version of KMIP.
    pub measured: Option<MeasuredOn>,
    /// Each recipe of the policy, in its order.
    pub recipes: Vec<RecipeCheck>,
}

/// One connection registered with [`Store::check_with`](crate::Store::check_with),
/// checked.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KmsCheck {
    /// The name it was registered with.
    pub name: String,
    /// The report, or why there is none: the KMS cannot be reached, or
    /// refused the *Query*.
    pub result: Result<KmsReport, String>,
}

/// What a program answered to a check, or why there is no answer. The texts,
/// here and in what it holds, are the program's own words or its KMS's, as they
/// came. Escape them before a terminal, a page or a log.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckOutcome {
    /// Its KMSs, each apart.
    Checked(Vec<KmsCheck>),
    /// It registered no connection to check.
    NoConnections,
    /// It cannot read the policy, which is valid for the server (another
    /// version of the library), and why.
    Invalid(String),
    /// It does not know how to check: it answered the *Query* alone.
    Unsupported,
    /// The server knows the program, and it has no connection that listens
    /// now.
    NotConnected,
    /// It did not answer in time, or its connection ended.
    NoAnswer,
    /// It refused the question, its answer cannot be read, or it was not
    /// asked because no line of `clients.yaml` names it any more; and why.
    Failed(String),
}

impl Policy {
    /// Whether the server of `client` can make the key of each recipe, as
    /// far as can be known without making one: only a *Query* is sent
    /// (operations, objects and server information). A recipe is
    /// [`No`](Capability::No) if the server does not list what makes its
    /// key, if an attribute of it is not in the connection's version of
    /// KMIP, or if the verification of the product was refused such a key
    /// (its algorithm, length and kind); [`Yes`](Capability::Yes) if the
    /// verification made one; and [`Unknown`](Capability::Unknown)
    /// otherwise. Its other attributes, and the policy's rules, are not
    /// looked at.
    ///
    /// Fails as the *Query* fails.
    ///
    /// ```no_run
    /// use kmipkit::Client;
    /// use kmipkit_agility::Policy;
    ///
    /// let policy = Policy::from_file("policies/payments.yaml")?;
    /// let mut client = Client::builder("kms.example.com").connect()?;
    /// for recipe in policy.check(&mut client)?.recipes {
    ///     println!("{}: {} ({})", recipe.recipe, recipe.can, recipe.why);
    /// }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn check(&self, client: &mut Client) -> Result<KmsReport, Error> {
        let answer = client.query(Self::CHECK_ASKS.iter().copied()).send()?;
        Ok(self.check_answer(&answer, client.version()))
    }

    /// [`check`](Policy::check), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn check_async(&self, client: &mut kmipkit::aio::Client) -> Result<KmsReport, Error> {
        let answer = client
            .query(Self::CHECK_ASKS.iter().copied())
            .send()
            .await?;
        Ok(self.check_answer(&answer, client.version()))
    }

    /// What [`check_answer`](Policy::check_answer) reads of a *Query*.
    pub const CHECK_ASKS: &[QueryFunction] = &[
        QueryFunction::QueryOperations,
        QueryFunction::QueryObjects,
        QueryFunction::QueryServerInformation,
    ];

    /// The report of [`check`](Policy::check) from the answer of a server to
    /// a *Query* of [`CHECK_ASKS`](Policy::CHECK_ASKS) over KMIP `version`:
    /// for an asynchronous client, or one of another language.
    pub fn check_answer(&self, answer: &QueryResponse, version: Version) -> KmsReport {
        let detected = profiles::identify(answer);
        let of_product = || {
            MEASURED.iter().filter(|measured| {
                Some(measured.product) == detected.product && measured.kmip.contains(&version)
            })
        };
        // The server's own version if it was measured; if not, the last.
        let measured = of_product()
            .find(|measured| Some(measured.version) == detected.server_version.as_deref())
            .or_else(|| of_product().next_back());
        let unlisted = |recipe: &Recipe| -> Option<&'static str> {
            let operations = &answer.operations;
            let objects = &answer.object_types;
            let (operation, kinds) = match recipe.makes() {
                Makes::Object(kind) => (Operation::Create, vec![kind]),
                Makes::KeyPair => (
                    Operation::CreateKeyPair,
                    vec![ObjectType::PrivateKey, ObjectType::PublicKey],
                ),
            };
            // A server that lists nothing did not say.
            if !operations.is_empty() && !operations.contains(&operation.into()) {
                return Some(operation.name());
            }
            kinds
                .into_iter()
                .find(|kind| !objects.is_empty() && !objects.contains(&(*kind).into()))
                .map(ObjectType::name)
        };
        let recipes = self
            .recipes()
            .iter()
            .map(|recipe| {
                let (can, why) = if let Some(missing) = unlisted(recipe) {
                    (
                        Capability::No,
                        format!("the server does not list {missing} in its answer to Query"),
                    )
                } else if let Some(item) = outside(recipe, version) {
                    (
                        Capability::No,
                        format!(
                            "KMIP {version} does not have {item}: the library does not send it"
                        ),
                    )
                } else if let Some(measured) = measured {
                    let key = key_of(recipe);
                    let on = format!(
                        "{} {} over KMIP {version}",
                        measured.product, measured.version
                    );
                    let mut found = KEYS.iter().zip(measured.keys.chars());
                    match found.find(|(known, _)| **known == key) {
                        Some((_, 'y')) => (Capability::Yes, format!("verified on {on}")),
                        Some((_, 'n')) => {
                            (Capability::No, format!("{on} refused it when verified"))
                        }
                        _ => (
                            Capability::Unknown,
                            format!("the verification of {on} does not settle it"),
                        ),
                    }
                } else if let Some(product) = detected.product {
                    (
                        Capability::Unknown,
                        format!("{product} was not verified over KMIP {version}"),
                    )
                } else {
                    (
                        Capability::Unknown,
                        "the server does not say it is a product that was verified".into(),
                    )
                };
                RecipeCheck {
                    recipe: recipe.name().to_string(),
                    can,
                    why,
                }
            })
            .collect();
        KmsReport {
            vendor_identification: detected.vendor_identification,
            server_name: detected.server_name,
            product_name: detected.product_name,
            server_version: detected.server_version,
            version,
            measured: measured.map(|measured| MeasuredOn {
                product: measured.product.into(),
                version: measured.version.into(),
            }),
            recipes,
        }
    }
}

/// The first attribute of `recipe` the library does not write in `version`
/// (*ML-KEM-768* is of KMIP 3.0 only): its creation would fail before it is
/// sent.
fn outside(recipe: &Recipe, version: Version) -> Option<String> {
    [
        recipe.attributes(),
        recipe.private_key_attributes(),
        recipe.public_key_attributes(),
    ]
    .into_iter()
    .flatten()
    .find(|item| !names::attribute_in(item, version))
    .and_then(|item| {
        let tag = item.tag.known()?;
        Some(format!("{} {}", tag.name(), names::show(tag, &item.value)))
    })
}

/// The key `recipe` asks for, as the verification names one. A recipe cannot
/// say a curve: no attribute that holds one is a single value.
fn key_of(recipe: &Recipe) -> Key {
    let value = |tag: Tag| {
        [
            recipe.attributes(),
            recipe.private_key_attributes(),
            recipe.public_key_attributes(),
        ]
        .into_iter()
        .flatten()
        .find(|item| item.tag == tag)
        .map(|item| &item.value)
    };
    let algorithm = match value(Tag::CryptographicAlgorithm) {
        Some(Value::Enumeration(number)) => CryptographicAlgorithm::from_value(*number),
        _ => None,
    };
    let length = match value(Tag::CryptographicLength) {
        Some(Value::Integer(length)) => Some(*length),
        _ => None,
    };
    (recipe.makes(), algorithm, length, None)
}

// --- As JSON ----------------------------------------------------------------------

fn text_of(value: &Json) -> Option<String> {
    value.as_str().map(ToString::to_string)
}

/// Why a report of another version of the library is not shown.
const UNREADABLE: &str = "its report cannot be read: it may be of another version of the library";

impl KmsReport {
    /// As JSON: what the C library gives its callers, and, with the name of
    /// the connection, what a program answers to a central server. Its
    /// format is in `kmipkit_agility.h`: a key may be added, not changed.
    pub fn to_json(&self) -> String {
        self.to_value().to_string()
    }

    fn to_value(&self) -> Json {
        let recipes: Vec<Json> = self
            .recipes
            .iter()
            .map(|recipe| {
                json!({ "recipe": recipe.recipe, "can": recipe.can.word(), "why": recipe.why })
            })
            .collect();
        let measured = self
            .measured
            .as_ref()
            .map(|on| json!({ "product": on.product, "version": on.version }));
        json!({
            "vendor": self.vendor_identification,
            "server": self.server_name,
            "product": self.product_name,
            "server_version": self.server_version,
            "kmip": self.version.to_string(),
            "measured": measured,
            "recipes": recipes,
        })
    }
}

impl KmsCheck {
    fn to_json(&self) -> Json {
        let mut value = match &self.result {
            Ok(report) => report.to_value(),
            Err(why) => json!({ "error": why }),
        };
        value["name"] = self.name.as_str().into();
        value
    }

    /// One that cannot be read says so, and the others of the answer stand.
    fn from_json(value: &Json) -> KmsCheck {
        KmsCheck {
            name: text_of(&value["name"]).unwrap_or_default(),
            result: match text_of(&value["error"]) {
                Some(why) => Err(why),
                None => KmsReport::from_json(value).ok_or_else(|| UNREADABLE.into()),
            },
        }
    }
}

impl KmsReport {
    fn from_json(value: &Json) -> Option<KmsReport> {
        let recipes = value["recipes"].as_array()?;
        // No more than a policy may have.
        if recipes.len() > MAX_ITEMS {
            return None;
        }
        let recipes = recipes.iter().map(|recipe| {
            let can = [Capability::Yes, Capability::No, Capability::Unknown]
                .into_iter()
                .find(|can| recipe["can"] == can.word())
                .unwrap_or(Capability::Unknown);
            Some(RecipeCheck {
                recipe: text_of(&recipe["recipe"])?,
                can,
                why: text_of(&recipe["why"])?,
            })
        });
        let measured = &value["measured"];
        Some(KmsReport {
            vendor_identification: text_of(&value["vendor"]),
            server_name: text_of(&value["server"]),
            product_name: text_of(&value["product"]),
            server_version: text_of(&value["server_version"]),
            version: Version::ALL
                .iter()
                .copied()
                .find(|version| value["kmip"] == version.to_string())?,
            measured: text_of(&measured["product"])
                .zip(text_of(&measured["version"]))
                .map(|(product, version)| MeasuredOn { product, version }),
            recipes: recipes.collect::<Option<_>>()?,
        })
    }
}

impl CheckOutcome {
    /// In a word or two: `checked`, `no answer`.
    pub(crate) fn word(&self) -> &'static str {
        match self {
            CheckOutcome::Checked(_) => "checked",
            CheckOutcome::NoConnections => "no connections",
            CheckOutcome::Invalid(_) => "invalid",
            CheckOutcome::Unsupported => "unsupported",
            CheckOutcome::NotConnected => "not connected",
            CheckOutcome::NoAnswer => "no answer",
            CheckOutcome::Failed(_) => "failed",
        }
    }

    pub(crate) fn to_json(&self) -> Json {
        let mut value = json!({ "state": self.word() });
        match self {
            CheckOutcome::Checked(checks) => {
                value["connections"] = checks.iter().map(KmsCheck::to_json).collect();
            }
            CheckOutcome::Invalid(why) | CheckOutcome::Failed(why) => {
                value["why"] = why.as_str().into();
            }
            _ => {}
        }
        value
    }

    pub(crate) fn from_json(value: &Json) -> Option<CheckOutcome> {
        let why = || text_of(&value["why"]);
        Some(match value["state"].as_str()? {
            "checked" => {
                let connections = value["connections"].as_array()?;
                // Each takes far more than its text, however short this is.
                if connections.len() > MAX_ITEMS {
                    let why = format!("it reports over {MAX_ITEMS} connections");
                    return Some(CheckOutcome::Failed(why));
                }
                CheckOutcome::Checked(connections.iter().map(KmsCheck::from_json).collect())
            }
            "no connections" => CheckOutcome::NoConnections,
            "invalid" => CheckOutcome::Invalid(why()?),
            "unsupported" => CheckOutcome::Unsupported,
            "not connected" => CheckOutcome::NotConnected,
            "no answer" => CheckOutcome::NoAnswer,
            "failed" => CheckOutcome::Failed(why()?),
            later => CheckOutcome::Failed(format!(
                "it says {later:?}, which this version of the library does not know"
            )),
        })
    }
}

// --- In a Message Extension -------------------------------------------------------

/// The *Vendor Identification* of the *Message Extension* that carries a
/// question, and of the one that carries its answer: KMIP allows letters,
/// digits, `_` and `.` in it.
pub(crate) const VENDOR: &str = "kmipkit_agility";

/// The largest question read: a policy as JSON writes it, most of whose
/// escapes take two bytes, and what goes with it.
pub(crate) const MAX_QUESTION: usize = 2 * MAX_BYTES + 4096;

/// The largest answer sent and read.
pub(crate) const MAX_ANSWER: usize = 4 * MAX_BYTES;

/// The state of an answer that is not ready.
pub(crate) const PENDING: &str = "pending";

/// `value` as a *Message Extension*: JSON, in one Text String.
pub(crate) fn extension(value: &Json) -> MessageExtension {
    MessageExtension {
        vendor_identification: VENDOR.into(),
        criticality_indicator: false,
        vendor_extension: vec![Ttlv::new(
            Tag::AttributeValue,
            Value::TextString(value.to_string()),
        )],
    }
}

/// What [`extension`] wrote, of at most `largest` bytes.
pub(crate) fn carried(extension: &MessageExtension, largest: usize) -> Result<Json, String> {
    match &extension.vendor_extension[..] {
        [item] if item.tag == Tag::AttributeValue => match &item.value {
            Value::TextString(text) if text.len() > largest => Err(format!("over {largest} bytes")),
            Value::TextString(text) => {
                serde_json::from_str(text).map_err(|error| format!("not JSON: {error}"))
            }
            _ => Err("not a Text String".into()),
        },
        _ => Err("not one Attribute Value".into()),
    }
}

// --- The program's side -----------------------------------------------------------

/// The connections of a store that may be checked, and its last check.
#[derive(Default)]
pub(crate) struct Checks {
    connections: Vec<(String, Connect)>,
    /// A check is under way: one at a time.
    /// shortcut: a `connect` that never returns keeps it so for good; a
    /// deadline of the store's own if a client without a timeout is met.
    running: bool,
    /// The question answered last, and the answer.
    done: Option<(String, CheckOutcome)>,
}

impl Checks {
    pub(crate) fn register(&mut self, name: String, connect: Connect) {
        match self
            .connections
            .iter_mut()
            .find(|(known, _)| *known == name)
        {
            Some((_, known)) => *known = connect,
            None => self.connections.push((name, connect)),
        }
    }
}

/// What the central server is told of `error`: its text may have what is
/// the program's alone, such as the path of a file or the address of a KMS.
fn told(error: &Error) -> &'static str {
    match error.kind() {
        ErrorKind::Configuration => "the connection's settings are not valid",
        ErrorKind::Connection => "could not connect, or the connection was lost",
        ErrorKind::Timeout => "timed out",
        ErrorKind::Tls => "the TLS handshake failed",
        ErrorKind::NoCommonVersion => "no version of KMIP in common",
        ErrorKind::Server => "the KMS refused the request",
        ErrorKind::InvalidResponse | ErrorKind::Http => "the KMS's answer cannot be read",
        _ => "it could not be asked",
    }
}

/// The answer of the store to `question`: JSON, with its `check`, the
/// number of the question, and its `policy`, the text. The check runs on a
/// thread of its own; until it ends the answer is [`PENDING`]. `Err` says
/// what is wrong with the question.
pub(crate) fn answer(shared: &Arc<Shared>, question: &Json) -> Result<Json, String> {
    let (Some(id), Some(text)) = (question["check"].as_str(), question["policy"].as_str()) else {
        return Err("a question has a check and a policy".into());
    };
    let pending = json!({ "state": PENDING });
    let mut checks = lock(&shared.checks);
    if let Some((_, outcome)) = checks.done.as_ref().filter(|(done, _)| done == id) {
        return Ok(outcome.to_json());
    }
    if checks.running {
        return Ok(pending);
    }
    let policy = match Policy::from_yaml(text) {
        Ok(policy) => policy,
        Err(error) => return Ok(CheckOutcome::Invalid(error.to_string()).to_json()),
    };
    if checks.connections.is_empty() {
        return Ok(CheckOutcome::NoConnections.to_json());
    }
    log::info!(target: LOG_TARGET, "the central server asks whether the registered KMSs can make the keys of the policy {:?}", policy.name());
    let connections = checks.connections.clone();
    let (store, id) = (Arc::downgrade(shared), id.to_string());
    std::thread::Builder::new()
        .name("kmipkit-agility-check".into())
        .spawn(move || {
            let checked = connections
                .into_iter()
                // The store closed or dropped meanwhile asks nothing more of a KMS.
                .take_while(|_| channel::live(&store).is_some())
                .map(|(name, connect)| KmsCheck {
                    result: std::panic::catch_unwind(AssertUnwindSafe(|| {
                        policy.check(&mut connect()?)
                    }))
                    .map_or_else(
                        |_| Err("the check panicked".into()),
                        |checked| {
                            checked.map_err(|error| {
                                log::warn!(target: LOG_TARGET, "the KMS {name:?} cannot be checked: {error}");
                                told(&error).into()
                            })
                        },
                    ),
                    name,
                })
                .collect();
            if let Some(shared) = store.upgrade() {
                let mut checks = lock(&shared.checks);
                checks.running = false;
                checks.done = Some((id, CheckOutcome::Checked(checked)));
            }
        })
        .map_err(|error| format!("no thread for the check: {error}"))?;
    checks.running = true;
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_later_library_says_spoils_nothing_else() {
        let report = |name: &str, kmip: &str, can: &str| json!({ "name": name, "kmip": kmip, "recipes": [{"recipe": "dek", "can": can, "why": "because"}] });
        let answer = json!({ "state": "checked", "connections": [
            report("main", "2.1", "yes"),
            report("odd", "2.1", "perhaps"),
            report("later", "4.0", "yes"),
        ]});
        let Some(CheckOutcome::Checked(checks)) = CheckOutcome::from_json(&answer) else {
            panic!("not read")
        };
        let can = |check: &KmsCheck| check.result.as_ref().unwrap().recipes[0].can;
        assert_eq!(can(&checks[0]), Capability::Yes);
        assert_eq!(can(&checks[1]), Capability::Unknown);
        assert_eq!(checks[2].name, "later");
        assert_eq!(checks[2].result.as_ref().unwrap_err(), UNREADABLE);

        let Some(CheckOutcome::Failed(why)) = CheckOutcome::from_json(&json!({"state": "asleep"}))
        else {
            panic!("not read")
        };
        assert!(why.contains("\"asleep\""), "{why}");
        assert_eq!(CheckOutcome::from_json(&json!({})), None);
    }

    #[test]
    fn a_report_has_no_more_than_so_many_connections_and_recipes() {
        let read = |count: usize| {
            let connections = vec![json!(0); count];
            CheckOutcome::from_json(&json!({ "state": "checked", "connections": connections }))
        };
        let Some(CheckOutcome::Checked(checks)) = read(MAX_ITEMS) else {
            panic!("not read")
        };
        assert_eq!(checks.len(), MAX_ITEMS);
        let Some(CheckOutcome::Failed(why)) = read(MAX_ITEMS + 1) else {
            panic!("read")
        };
        assert!(why.contains("over 1024 connections"), "{why}");

        let recipe = json!({ "recipe": "dek", "can": "yes", "why": "because" });
        let report = |count: usize| {
            let recipes = vec![recipe.clone(); count];
            KmsReport::from_json(&json!({ "kmip": "2.1", "recipes": recipes }))
        };
        assert!(report(MAX_ITEMS).is_some());
        assert!(report(MAX_ITEMS + 1).is_none());
    }

    /// Closed while it connects to one, it connects to no other.
    #[test]
    fn a_store_closed_asks_no_more_of_a_kms() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let refused = || Error::Refused("nobody there".into());
        let store = crate::Store::builder(crate::Source::folder("nowhere")).build();
        let shared = Arc::clone(&store.shared);
        let asked = Arc::new(AtomicBool::new(false));
        let to_close = Arc::new(std::sync::Mutex::new(None));
        let closes = Arc::clone(&to_close);
        store.check_with("first", move || {
            let store: Option<crate::Store> = lock(&closes).take();
            store.unwrap().close();
            Err(refused())
        });
        let asks = Arc::clone(&asked);
        store.check_with("second", move || {
            asks.store(true, Ordering::SeqCst);
            Err(refused())
        });
        *lock(&to_close) = Some(store);
        let policy = "format: 1\nname: payments\n";
        answer(&shared, &json!({"check": "1", "policy": policy})).unwrap();
        while lock(&shared.checks).running {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!asked.load(Ordering::SeqCst));
    }
}
