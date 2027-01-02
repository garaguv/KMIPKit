//! What the server applies to every request without being asked: its
//! *Constraints* and its defaults. They change what a check gets, so they are
//! looked at before the first one, whatever the suites, and again at the end:
//! a run must not leave others, and whoever reads a failure must know that it
//! may be theirs. It only reads (docs/decisions/0082).

use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{
    Constraints, DefaultsInformation, ObjectGroups, ObjectTypes, Response,
};
use kmipkit::protocol::{self, Enumerated};
use kmipkit::spec::{ObjectType, QueryFunction, ResultReason};
use kmipkit::{Client, Error};

use crate::harness::{Config, Reach, Way};

/// The constraints of the server; `None` if it has none.
pub fn constraints(client: &mut Client) -> Result<Option<Constraints>, Error> {
    let answer = whole(client.get_constraints().send()?)?;
    let had = answer.constraints;
    Ok(had.filter(|had| !had.constraints.is_empty()))
}

/// The defaults of the server; `None` if it says none.
pub fn defaults(client: &mut Client) -> Result<Option<DefaultsInformation>, Error> {
    let functions = [QueryFunction::QueryDefaultsInformation];
    let answer = whole(client.query(functions).send()?)?;
    let had = answer.defaults_information;
    Ok(had.filter(|had| !had.object_defaults.is_empty()))
}

/// The answer, if nothing of it was left unread: the flexible way keeps apart
/// what it does not understand, and then this is not all there is.
fn whole<R: Response>(answer: R) -> Result<R, Error> {
    match answer.unread_attributes() {
        [] => Ok(answer),
        _ => Err(Error::UnexpectedResponse(
            "a part of the answer could not be read".into(),
        )),
    }
}

/// What was found of the constraints, or of the defaults.
#[derive(Debug, Clone, PartialEq)]
enum Found {
    /// The server says that it has none.
    None,
    /// In words, to be shown, and whole, to be compared and never shown.
    Some { words: String, whole: String },
    /// It has no such function, or no version of the run has it.
    NoFunction,
    /// Nobody knows, and why.
    Unreadable(String),
}

/// The constraints and the defaults, at one moment.
#[derive(Debug, Clone, PartialEq)]
pub struct Settings([(&'static str, Found); 2]);

/// What the screen and the report say of them.
#[derive(Debug, Clone, Default)]
pub struct Told {
    /// What may change the results, or did change during the run.
    pub warnings: Vec<String>,
    /// That they were looked at, and there is nothing to warn of.
    pub notes: Vec<String>,
}

impl Settings {
    /// Asks the server, in the newest version of the run that has each.
    pub fn look(configs: &[Config]) -> Settings {
        let of_constraints = |client: &mut Client| {
            let had = constraints(client)?;
            Ok(had.map_or(Found::None, |had| Found::Some {
                words: join(had.constraints.iter().map(|one| {
                    let attributes = one.attributes.as_deref().unwrap_or_default();
                    words(
                        None,
                        one.object_types.as_ref(),
                        one.object_groups.as_ref(),
                        attributes,
                    )
                })),
                whole: format!("{had:?}"),
            }))
        };
        let of_defaults = |client: &mut Client| {
            let had = defaults(client)?;
            Ok(had.map_or(Found::None, |had| Found::Some {
                words: join(had.object_defaults.iter().map(|one| {
                    let types = one.object_types.as_ref();
                    let groups = one.object_groups.as_ref();
                    words(one.object_type, types, groups, &one.attributes)
                })),
                whole: format!("{had:?}"),
            }))
        };
        Settings([
            ("constraints", look(configs, of_constraints)),
            ("defaults", look(configs, of_defaults)),
        ])
    }

    /// Before the checks.
    pub fn before(&self) -> Told {
        let mut told = Told::default();
        for (what, found) in &self.0 {
            match found {
                Found::None => told.notes.push(format!(
                    "The server says that it has no {what} of its own: it was asked before the checks."
                )),
                Found::NoFunction => told.notes.push(format!(
                    "The server has no way to say its {what}: it was asked before the checks. If it \
                     has any, a failure may be theirs."
                )),
                Found::Some { words, .. } => told.warnings.push(format!(
                    "The server has {what} of its own: {words}. They apply to what this program \
                     asks too: the server may refuse a request or fill it in, so a failure may be \
                     theirs."
                )),
                Found::Unreadable(why) => told.warnings.push(format!(
                    "Nobody knows whether the server has {what} of its own: they could not be read \
                     ({why}). If it has, a failure may be theirs."
                )),
            }
        }
        told
    }

    /// After the checks: one warning for each that is not what it was. What
    /// was not known before cannot be compared.
    pub fn changed(&self, now: &Settings) -> Vec<String> {
        let mut warnings = Vec::new();
        for ((what, before), (_, now)) in self.0.iter().zip(&now.0) {
            let known = |found: &Found| matches!(found, Found::None | Found::Some { .. });
            let words = |found: &Found| match found {
                Found::Some { words, .. } => words.clone(),
                Found::None => "none".into(),
                Found::NoFunction => "the server no longer says".into(),
                Found::Unreadable(why) => format!("they could not be read ({why})"),
            };
            if known(before) && before != now {
                warnings.push(format!(
                    "The {what} of the server are not those of before the run. Before: {}. Now: {}. \
                     If nobody else changed them, put them back by hand.",
                    words(before),
                    words(now)
                ));
            }
        }
        warnings
    }
}

fn look(configs: &[Config], read: impl Fn(&mut Client) -> Result<Found, Error>) -> Found {
    let mut newest = configs.to_vec();
    // The first transport of each version.
    newest.sort_by_key(|config| std::cmp::Reverse(config.version));
    newest.dedup_by_key(|config| config.version);
    'versions: for config in newest {
        let mut why = String::new();
        for way in [Way::Standard, Way::Flexible] {
            let mut client = match config.connect(way, &Reach::default()) {
                Ok(client) => client,
                Err(error) => {
                    why = error.to_string();
                    continue;
                }
            };
            match read(&mut client) {
                Ok(found) => return found,
                Err(Error::InvalidRequest(protocol::Error::NotInVersion { .. })) => {
                    continue 'versions;
                }
                Err(Error::Server {
                    reason: Some(reason),
                    ..
                }) if reason == ResultReason::OperationNotSupported
                    || reason == ResultReason::FeatureNotSupported =>
                {
                    return Found::NoFunction;
                }
                Err(error) => why = error.to_string(),
            }
        }
        return Found::Unreadable(why);
    }
    Found::NoFunction
}

fn join(each: impl Iterator<Item = String>) -> String {
    each.collect::<Vec<_>>().join("; ")
}

/// A constraint, or a default, in words: the types of object and the
/// attributes. The names of the groups, and the values that may say something of
/// somebody, are not in them.
fn words(
    one: Option<Enumerated<ObjectType>>,
    types: Option<&ObjectTypes>,
    groups: Option<&ObjectGroups>,
    attributes: &[Attribute],
) -> String {
    let more = types.iter().flat_map(|types| &types.object_types);
    let types: Vec<String> = one.iter().chain(more).map(ToString::to_string).collect();
    let mut words = match types.is_empty() {
        true => "every type of object".to_string(),
        false => types.join(", "),
    };
    if let Some(groups) = groups {
        words += &format!(" in {} object groups", groups.groups.len());
    }
    if !attributes.is_empty() {
        let attributes: Vec<String> = attributes.iter().map(attribute).collect();
        words += &format!(" ({})", attributes.join(", "));
    }
    words
}

/// An attribute, with its value only if it says nothing of anybody.
fn attribute(attribute: &Attribute) -> String {
    let name = attribute.tag().to_string();
    match attribute {
        Attribute::CryptographicAlgorithm(value) => format!("{name} {value}"),
        Attribute::CryptographicLength(value) => format!("{name} {value}"),
        Attribute::Sensitive(value) => format!("{name} {value}"),
        Attribute::Extractable(value) => format!("{name} {value}"),
        _ => format!("{name}, whose value is not shown"),
    }
}
