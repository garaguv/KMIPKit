//! A policy: its recipes and its rules, read from YAML and checked whole
//! (`docs/agility/policy-format.md`).

use std::path::Path;
use std::time::Duration;

use kmipkit::Version;
use kmipkit::spec::{Enumeration, ObjectType, Operation, Tag};
use kmipkit::ttlv::Ttlv;

use crate::engine;
use crate::names::{self, Kind, Scalar};
use crate::signature::{self, TrustedKey};
use crate::yaml::{self, Node, Position, Problem, problem};

/// The version of the format this crate reads: the value of `format:`.
pub const FORMAT: &str = "1";

/// A policy, read and checked: how each kind of key is made (its
/// [recipes](Recipe)) and what is refused (its rules).
///
/// A policy is checked whole when it is read: a name the specification does
/// not have, a value of the wrong type, a key the format does not have, or a
/// recipe its own rules would refuse, and it is not read at all.
#[derive(Debug, Clone)]
pub struct Policy {
    pub(crate) name: String,
    /// The first 16 hexadecimal digits of the SHA-256 of the text it was
    /// read from; empty for a policy made of others.
    pub(crate) version: String,
    pub(crate) serial: u64,
    pub(crate) deprecated: bool,
    /// The key that signed it ([`TrustedKey::id`]), if it was asked.
    pub(crate) signer: Option<String>,
    pub(crate) recipes: Vec<Recipe>,
    pub(crate) rules: Vec<Rule>,
}

/// The longest name of a policy, in bytes.
pub(crate) const MAX_NAME: usize = 1024;

/// How a kind of key is made: the object type and the attributes of a
/// *Create* or, for a key pair, of a *Create Key Pair*.
#[derive(Debug, Clone, PartialEq)]
pub struct Recipe {
    /// The name of the policy it is written in.
    pub(crate) owner: String,
    pub(crate) name: String,
    pub(crate) makes: Makes,
    pub(crate) attributes: Vec<Ttlv>,
    pub(crate) private_key_attributes: Vec<Ttlv>,
    pub(crate) public_key_attributes: Vec<Ttlv>,
    pub(crate) rotate_every: Option<Duration>,
}

/// What a recipe makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Makes {
    /// One object, with *Create*: a *Symmetric Key*, *Secret Data*...
    Object(ObjectType),
    /// A private key and its public key, with *Create Key Pair*.
    KeyPair,
}

impl Recipe {
    /// Its name in the policy: what a program asks for.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it makes.
    pub fn makes(&self) -> Makes {
        self.makes
    }

    /// The attributes it sets: of the object, or of both keys of a pair.
    pub fn attributes(&self) -> &[Ttlv] {
        &self.attributes
    }

    /// The attributes it sets on the private key of a pair only.
    pub fn private_key_attributes(&self) -> &[Ttlv] {
        &self.private_key_attributes
    }

    /// The attributes it sets on the public key of a pair only.
    pub fn public_key_attributes(&self) -> &[Ttlv] {
        &self.public_key_attributes
    }

    /// The attributes of the key of `object_type` that it makes, of a pair the private or
    /// the public one: for the programs of KMIPKit, which compare a key with them.
    #[doc(hidden)]
    pub fn attributes_of(&self, object_type: ObjectType) -> impl Iterator<Item = &Ttlv> {
        let own = match object_type {
            ObjectType::PrivateKey => &self.private_key_attributes[..],
            ObjectType::PublicKey => &self.public_key_attributes,
            _ => &[],
        };
        of_one_key(&self.attributes, own, |item| item.tag)
    }

    /// Its `rotate_every`: how old a key may be before
    /// [`Guard::rotate_if_due`](crate::Guard::rotate_if_due) rotates it;
    /// `None` if it is never due.
    pub fn rotate_every(&self) -> Option<Duration> {
        self.rotate_every
    }
}

/// Of a pair, what one key has: its `own` attributes, which take precedence over those of
/// `both` (*Create Key Pair*: KMIP 2.1, section 6.1), and the others of `both`.
pub(crate) fn of_one_key<'a, T, K: PartialEq>(
    both: &'a [T],
    own: &'a [T],
    tag: impl Fn(&T) -> K,
) -> impl Iterator<Item = &'a T> {
    let others = both
        .iter()
        .filter(move |item| !own.iter().any(|its| tag(its) == tag(item)));
    others.chain(own)
}

/// One rule: where it applies, the field it looks at, and what it does.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Rule {
    /// The name of the policy it is written in.
    pub(crate) owner: String,
    pub(crate) id: String,
    pub(crate) operations: Vec<Operation>,
    pub(crate) object_types: Vec<ObjectType>,
    pub(crate) names: Vec<String>,
    /// Other fields, and the values one of theirs must have.
    pub(crate) when: Vec<(Tag, Values)>,
    pub(crate) field: Tag,
    pub(crate) effect: Effect,
    pub(crate) reason: Option<String>,
}

/// What a rule does with the values of its field.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Effect {
    /// Every value must be one of these.
    Allow(Values),
    /// No value may be one of these.
    Deny(Values),
    /// A value that is one of these is reported, and sent.
    Warn(Values),
    /// The field must be there.
    Require,
    /// If the field is not there, this item is added.
    Fill(Ttlv),
}

/// The values a rule names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Values {
    /// Values of an enumeration, by number, with their names.
    Enumeration(Vec<(u32, String)>),
    /// Bits of a mask.
    Mask(u32, Vec<String>),
    /// Numbers.
    Numbers(Vec<i64>),
    /// Numbers from `at_least` to `at_most`, both included.
    Range {
        at_least: Option<i64>,
        at_most: Option<i64>,
    },
    /// Texts, where `*` stands for any text.
    Texts(Vec<String>),
    /// `true`, `false` or both.
    Booleans(Vec<bool>),
}

impl Values {
    /// The values as the policy wrote them.
    pub(crate) fn show(&self) -> String {
        match self {
            Values::Enumeration(values) => values
                .iter()
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            Values::Mask(_, names) => names.join(", "),
            Values::Numbers(numbers) => numbers
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            Values::Range { at_least, at_most } => match (at_least, at_most) {
                (Some(low), Some(high)) => format!("from {low} to {high}"),
                (Some(low), None) => format!("at least {low}"),
                (None, Some(high)) => format!("at most {high}"),
                (None, None) => "any".to_string(),
            },
            Values::Texts(texts) => texts.join(", "),
            Values::Booleans(flags) => flags
                .iter()
                .map(bool::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// Why a policy could not be had: its file could not be read, or it is not
/// a valid policy.
#[derive(Debug)]
#[non_exhaustive]
pub enum PolicyError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The text is not a valid policy: where, and why.
    Invalid(Problem),
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::Io(error) => write!(f, "the policy could not be read: {error}"),
            PolicyError::Invalid(problem) => write!(f, "not a valid policy: {problem}"),
        }
    }
}

impl std::error::Error for PolicyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PolicyError::Io(error) => Some(error),
            PolicyError::Invalid(problem) => Some(problem),
        }
    }
}

impl From<Problem> for PolicyError {
    fn from(problem: Problem) -> PolicyError {
        PolicyError::Invalid(problem)
    }
}

impl Policy {
    /// Reads and checks the policy in `text`.
    ///
    /// ```
    /// use kmipkit_agility::Policy;
    ///
    /// let policy = Policy::from_yaml(
    ///     "
    /// format: 1
    /// name: payments
    /// rules:
    ///   - rule: no-des
    ///     field: Cryptographic Algorithm
    ///     deny: [DES, 3DES]
    /// ",
    /// )?;
    /// assert_eq!(policy.name(), "payments");
    /// # Ok::<(), kmipkit_agility::PolicyError>(())
    /// ```
    pub fn from_yaml(text: &str) -> Result<Policy, PolicyError> {
        let mut policy = parse(text)?;
        policy.version = version_of(text)?;
        Ok(policy)
    }

    /// Reads and checks the policy in `text`, whose last line is a
    /// signature of one of `keys` ([`SigningKey::sign`]): what is checked is
    /// what was signed. Fails with [`PolicyError::Invalid`] if it is not
    /// signed, or not by one of `keys`.
    ///
    /// [`SigningKey::sign`]: crate::SigningKey::sign
    pub fn from_signed_yaml(text: &str, keys: &[TrustedKey]) -> Result<Policy, PolicyError> {
        yaml::check_size(text.len())?;
        let (signed, key) = signature::verified(text, keys).map_err(|message| {
            PolicyError::Invalid(Problem {
                line: 0,
                column: 0,
                key: String::new(),
                message,
            })
        })?;
        let mut policy = Policy::from_yaml(signed)?;
        // The whole file, signature included: as the central server names it.
        policy.version = version_of(text)?;
        policy.signer = Some(key.id().to_string());
        Ok(policy)
    }

    /// Reads and checks the policy in the file at `path`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Policy, PolicyError> {
        use std::io::Read;
        // No more than one byte past the limit is read: a path to a device
        // or a huge file costs nothing.
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(yaml::MAX_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(PolicyError::Io)?;
        // Before the text: the limit may have cut a character in two.
        yaml::check_size(bytes.len())?;
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            PolicyError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        })?;
        Policy::from_yaml(text)
    }

    /// Its `name`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its version: the first 16 hexadecimal digits of the SHA-256 of the
    /// text it was read from, signature included. The central server names
    /// a version `<name>-<these digits>` in its history, and a guard's mark
    /// on each object says them.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Its `serial`, 0 if it has none: a store that asks for signatures
    /// takes a new version only if its serial is higher than the one in
    /// force, so that an older signed version cannot come back.
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// Whether it says `deprecated: true`: a [`Store`](crate::Store) no
    /// longer applies it, and keeps only its name and serial.
    pub fn deprecated(&self) -> bool {
        self.deprecated
    }

    /// The recipe called `name`, if the policy has one.
    pub fn recipe(&self, name: &str) -> Option<&Recipe> {
        self.recipes.iter().find(|recipe| recipe.name == name)
    }

    /// Its recipes, in the order written.
    pub fn recipes(&self) -> &[Recipe] {
        &self.recipes
    }

    /// This policy under `floor`: the floor's rules come first and are
    /// always applied, so no rule of this policy can lower them; then this
    /// policy's own. The floor's recipes are not used. Its rules keep their
    /// names with `floor/` before them. A policy that says `deprecated: true`
    /// is not applied, but the floor is: it gives the floor alone, with its
    /// name, in force. Fails if a recipe of this policy
    /// breaks a rule of the floor, or if a rule of this policy has a name
    /// that starts with `floor/`.
    pub fn under(&self, floor: &Policy) -> Result<Policy, Problem> {
        if let Some(rule) = self.rules.iter().find(|rule| rule.id.starts_with("floor/")) {
            return Err(Problem {
                line: 0,
                column: 0,
                key: "rules".into(),
                message: format!(
                    "the rule {:?}: names that start with \"floor/\" are the floor's",
                    rule.id
                ),
            });
        }
        // Who the rules are of, once merged.
        let owner = if self.deprecated { floor } else { self };
        let mut rules: Vec<Rule> = floor
            .rules
            .iter()
            .map(|rule| Rule {
                id: format!("floor/{}", rule.id),
                owner: owner.name.clone(),
                ..rule.clone()
            })
            .collect();
        if self.deprecated {
            return Ok(Policy {
                deprecated: false,
                recipes: Vec::new(),
                rules,
                ..floor.clone()
            });
        }
        rules.extend(self.rules.iter().cloned());
        let policy = Policy {
            name: self.name.clone(),
            version: self.version.clone(),
            serial: self.serial,
            deprecated: false,
            signer: self.signer.clone(),
            recipes: self.recipes.clone(),
            rules,
        };
        let positions = vec![Position::default(); policy.recipes.len()];
        check_recipes(&policy, &positions).map_err(|problem| Problem {
            message: format!(
                "below the local floor {:?}: {}",
                floor.name, problem.message
            ),
            ..problem
        })?;
        Ok(policy)
    }
}

/// The version of a policy read from `text` ([`Policy::version`]).
fn version_of(text: &str) -> Result<String, PolicyError> {
    let digest = crate::store::sha256(text.as_bytes())
        .map_err(|why| PolicyError::Io(std::io::Error::other(why)))?;
    Ok(crate::store::hex(&digest[..8]))
}

/// The policies of a set in force at once (decision 0037), as one: the
/// floor's rules first, then each policy's, by name, so that whoever combines
/// them gets the same; a request
/// must pass them all, and the first `fill` of a field wins. The recipes
/// are those of every policy, each checked against every rule. Fails if
/// two policies have a recipe of the same name, if a recipe breaks a rule
/// of any policy or of the floor, or if a rule says it is the floor's.
pub(crate) fn combine(members: &[&Policy], floor: Option<&Policy>) -> Result<Policy, Problem> {
    let whole = |message: String| Problem {
        line: 0,
        column: 0,
        key: String::new(),
        message,
    };
    let mut members = members.to_vec();
    members.sort_by(|a, b| a.name.cmp(&b.name));
    let mut combined = Policy {
        name: members
            .iter()
            .map(|policy| policy.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        version: String::new(),
        serial: 0,
        deprecated: false,
        signer: None,
        recipes: Vec::new(),
        rules: Vec::new(),
    };
    if let Some(floor) = floor {
        combined.rules.extend(floor.rules.iter().map(|rule| Rule {
            id: format!("floor/{}", rule.id),
            owner: floor.name.clone(),
            ..rule.clone()
        }));
    }
    for policy in members {
        if let Some(rule) = policy
            .rules
            .iter()
            .find(|rule| rule.id.starts_with("floor/"))
        {
            return Err(whole(format!(
                "policy {:?}, rule {:?}: names that start with \"floor/\" are the floor's",
                policy.name, rule.id
            )));
        }
        for recipe in &policy.recipes {
            if let Some(other) = combined.recipe(&recipe.name) {
                return Err(whole(format!(
                    "the policies {:?} and {:?} both have a recipe {:?}",
                    other.owner, policy.name, recipe.name
                )));
            }
            combined.recipes.push(recipe.clone());
        }
        combined.rules.extend(policy.rules.iter().cloned());
    }
    let positions = vec![Position::default(); combined.recipes.len()];
    check_recipes(&combined, &positions).map_err(|problem| {
        if problem.key == "recipes" {
            return whole(problem.message);
        }
        let owner = combined
            .recipes
            .iter()
            .find(|recipe| problem.key == names::one_line(&format!("recipes.{}", recipe.name)))
            .map(|recipe| recipe.owner.clone())
            .unwrap_or_default();
        let below = match floor {
            Some(floor) if problem.message.contains("rule \"floor/") => {
                format!("below the local floor {:?}: ", floor.name)
            }
            _ => String::new(),
        };
        whole(format!(
            "{below}policy {owner:?}, {}: {}",
            problem.key, problem.message
        ))
    })?;
    Ok(combined)
}

/// A mapping being read: its entries, taken one by one, and a refusal of
/// any left.
pub(crate) struct Fields {
    entries: Vec<(String, Position, Node)>,
    at: Position,
    path: String,
}

impl Fields {
    pub(crate) fn new(node: Node, path: &str, what: &str) -> Result<Fields, Problem> {
        match node {
            Node::Map(entries, at) => Ok(Fields {
                entries,
                at,
                path: path.to_string(),
            }),
            other => Err(problem(
                other.position(),
                path,
                format!("{what} is a mapping of keys"),
            )),
        }
    }

    fn key(&self, key: &str) -> String {
        if self.path.is_empty() {
            key.to_string()
        } else {
            format!("{}.{key}", self.path)
        }
    }

    pub(crate) fn take(&mut self, key: &str) -> Option<(Position, Node)> {
        let index = self.entries.iter().position(|(name, ..)| name == key)?;
        let (_, at, node) = self.entries.remove(index);
        Some((at, node))
    }

    fn text(&mut self, key: &str) -> Result<Option<(String, Position)>, Problem> {
        match self.take(key) {
            None => Ok(None),
            Some((_, Node::Text(text, at))) => Ok(Some((text, at))),
            Some((_, other)) => Err(problem(other.position(), &self.key(key), "a text")),
        }
    }

    pub(crate) fn required_text(&mut self, key: &str) -> Result<(String, Position), Problem> {
        self.text(key)?
            .ok_or_else(|| problem(self.at, &self.key(key), "required"))
    }

    /// A text or a list of texts; an empty list is a mistake, since leaving
    /// the key out says "every".
    fn texts(&mut self, key: &str) -> Result<Vec<(String, Position)>, Problem> {
        match self.take(key) {
            None => Ok(Vec::new()),
            Some((at, node)) => {
                let texts = texts(node, &self.key(key))?;
                if texts.is_empty() {
                    return Err(problem(
                        at,
                        &self.key(key),
                        "an empty list: leave the key out to mean every one",
                    ));
                }
                Ok(texts)
            }
        }
    }

    fn done(self) -> Result<(), Problem> {
        self.done_of("docs/agility/policy-format.md")
    }

    /// No key is left: the format of the page `page` has no other.
    pub(crate) fn done_of(self, page: &str) -> Result<(), Problem> {
        match self.entries.into_iter().next() {
            None => Ok(()),
            Some((key, at, _)) => Err(problem(
                at,
                &if self.path.is_empty() {
                    key
                } else {
                    format!("{}.{key}", self.path)
                },
                format!("the format has no such key ({page})"),
            )),
        }
    }
}

/// A text, or a list of texts.
pub(crate) fn texts(node: Node, key: &str) -> Result<Vec<(String, Position)>, Problem> {
    match node {
        Node::Text(text, at) => Ok(vec![(text, at)]),
        Node::List(items, _) => items
            .into_iter()
            .map(|item| match item {
                Node::Text(text, at) => Ok((text, at)),
                other => Err(problem(other.position(), key, "a list of texts")),
            })
            .collect(),
        Node::Map(_, at) => Err(problem(at, key, "a text or a list of texts")),
    }
}

fn parse(text: &str) -> Result<Policy, Problem> {
    let mut document = Fields::new(yaml::document(text)?, "", "a policy")?;
    let (format, at) = document.required_text("format")?;
    if format != FORMAT {
        return Err(problem(
            at,
            "format",
            format!("this library reads format {FORMAT}, not {format:?}"),
        ));
    }
    let (name, name_at) = document.required_text("name")?;
    if name.is_empty() {
        return Err(problem(name_at, "name", "a policy has a name"));
    }
    whole(&name, name_at, "name")?;
    // Every rule, recipe and finding has a copy of it.
    if name.len() > MAX_NAME {
        let why = format!("the name of a policy has at most {MAX_NAME} bytes");
        return Err(problem(name_at, "name", why));
    }
    let serial = match document.text("serial")? {
        None => 0,
        Some((text, at)) => text
            .parse()
            .map_err(|_| problem(at, "serial", "a whole number, 0 or more"))?,
    };
    let deprecated = match document.text("deprecated")? {
        None => false,
        Some((text, at)) => match text.as_str() {
            "true" => true,
            "false" => false,
            _ => return Err(problem(at, "deprecated", "true or false")),
        },
    };
    let mut recipes = Vec::new();
    if let Some((_, node)) = document.take("recipes") {
        let Node::Map(entries, _) = node else {
            return Err(problem(
                node.position(),
                "recipes",
                "a mapping of recipes by name",
            ));
        };
        for (recipe, at, node) in entries {
            recipes.push((read_recipe(recipe, at, node)?, at));
        }
    }
    let mut rules: Vec<Rule> = Vec::new();
    if let Some((_, node)) = document.take("rules") {
        let Node::List(items, _) = node else {
            return Err(problem(node.position(), "rules", "a list of rules"));
        };
        for (index, item) in items.into_iter().enumerate() {
            let key = format!("rules[{index}]");
            let at = item.position();
            let rule = read_rule(item, &key)?;
            if rules.iter().any(|known| known.id == rule.id) {
                return Err(problem(at, &key, format!("a second rule {:?}", rule.id)));
            }
            rules.push(rule);
        }
    }
    document.done()?;
    for rule in &mut rules {
        rule.owner.clone_from(&name);
    }
    for (recipe, _) in &mut recipes {
        recipe.owner.clone_from(&name);
    }
    let (recipes, positions): (Vec<Recipe>, Vec<Position>) = recipes.into_iter().unzip();
    let policy = Policy {
        name,
        version: String::new(),
        serial,
        deprecated,
        signer: None,
        recipes,
        rules,
    };
    check_recipes(&policy, &positions)?;
    Ok(policy)
}

/// Refuses a name with a zero character, which the text of C cannot hold: a
/// program that is not in Rust would read another name, and it may be there.
fn whole(name: &str, at: Position, key: &str) -> Result<(), Problem> {
    if name.contains('\0') {
        return Err(problem(at, key, "a name has no zero character (\"\\0\")"));
    }
    Ok(())
}

fn read_recipe(name: String, at: Position, node: Node) -> Result<Recipe, Problem> {
    if name.is_empty() {
        return Err(problem(at, "recipes", "a recipe has a name"));
    }
    whole(&name, at, "recipes")?;
    let key = format!("recipes.{name}");
    let mut fields = Fields::new(node, &key, "a recipe")?;
    let (made, made_at) = fields.required_text("object_type")?;
    let makes = match made.as_str() {
        "Key Pair" => Makes::KeyPair,
        "Symmetric Key" => Makes::Object(ObjectType::SymmetricKey),
        "Secret Data" => Makes::Object(ObjectType::SecretData),
        _ => {
            return Err(problem(
                made_at,
                &fields.key("object_type"),
                format!(
                    "{made:?}: a recipe makes a \"Symmetric Key\" or \"Secret Data\" (with Create) or a \"Key Pair\" (with Create Key Pair)"
                ),
            ));
        }
    };
    let attributes = read_attributes(&mut fields, "attributes")?;
    let private_key_attributes = read_attributes(&mut fields, "private_key_attributes")?;
    let public_key_attributes = read_attributes(&mut fields, "public_key_attributes")?;
    if makes != Makes::KeyPair
        && !(private_key_attributes.is_empty() && public_key_attributes.is_empty())
    {
        return Err(problem(
            at,
            &key,
            "private_key_attributes and public_key_attributes are for a Key Pair",
        ));
    }
    for tag in [Tag::CryptographicAlgorithm, Tag::CryptographicLength] {
        let lists = [&attributes, &private_key_attributes, &public_key_attributes];
        let mut said = lists.into_iter().flatten().filter(|item| item.tag == tag);
        let first = said.next();
        if let Some(other) = said.find(|item| Some(&item.value) != first.map(|item| &item.value)) {
            let first = first.map_or(String::new(), |item| names::show(tag, &item.value));
            return Err(problem(
                at,
                &key,
                format!(
                    "the two keys of a pair have one {}, and it says {first} and {}",
                    tag.name(),
                    names::show(tag, &other.value)
                ),
            ));
        }
    }
    let rotate_every = match fields.text("rotate_every")? {
        None => None,
        Some((_, at)) if makes == Makes::Object(ObjectType::SecretData) => {
            return Err(problem(
                at,
                &fields.key("rotate_every"),
                "KMIP has no operation that rotates Secret Data: Re-key is for a Symmetric Key, Re-key Key Pair for a Key Pair",
            ));
        }
        Some((text, at)) => Some(interval(&text).ok_or_else(|| {
            problem(
                at,
                &fields.key("rotate_every"),
                format!(
                    "{text:?}: a whole number, 1 or more, then one space and days or hours (90 days), and at most {MOST_DAYS} days"
                ),
            )
        })?),
    };
    fields.done()?;
    Ok(Recipe {
        owner: String::new(),
        name,
        makes,
        attributes,
        private_key_attributes,
        public_key_attributes,
        rotate_every,
    })
}

/// The longest `rotate_every`, some 292 years: the most that the durations of every
/// language hold (Go counts nanoseconds in 64 bits).
const MOST_DAYS: u64 = 106_751;

/// The time `text` says: `90 days`, `12 hours`, `1 day`.
fn interval(text: &str) -> Option<Duration> {
    let (number, unit) = text.split_once(' ')?;
    let seconds = match unit {
        "day" | "days" => 86_400,
        "hour" | "hours" => 3_600,
        _ => return None,
    };
    // `parse` would take a sign.
    if !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number: u32 = number.parse().ok().filter(|number| *number > 0)?;
    let seconds = u64::from(number) * seconds;
    (seconds <= MOST_DAYS * 86_400).then(|| Duration::from_secs(seconds))
}

/// A mapping of attributes by the names of the specification.
fn read_attributes(fields: &mut Fields, key: &str) -> Result<Vec<Ttlv>, Problem> {
    let path = fields.key(key);
    let Some((_, node)) = fields.take(key) else {
        return Ok(Vec::new());
    };
    let Node::Map(entries, _) = node else {
        return Err(problem(
            node.position(),
            &path,
            "a mapping of attributes, by the names of the specification",
        ));
    };
    let mut items = Vec::new();
    for (name, at, value) in entries {
        let here = format!("{path}.{name}");
        let tag = field_tag(&name, at, &here)?;
        let values: Vec<String> = texts(value, &here)?.into_iter().map(|(t, _)| t).collect();
        if tag == Tag::Name {
            return Err(problem(
                at,
                &here,
                "a recipe does not name the key: the program does, when it makes one",
            ));
        }
        if let Some((_, why)) = SET_BY_THE_SERVER.iter().find(|(set, _)| *set == tag) {
            return Err(problem(at, &here, *why));
        }
        if values.is_empty() {
            return Err(problem(at, &here, "at least one value"));
        }
        items.push(names::attribute_item(tag, &values).map_err(|why| problem(at, &here, why))?);
    }
    Ok(items)
}

/// Attributes a recipe cannot set, with why.
pub(crate) const SET_BY_THE_SERVER: [(Tag, &str); 6] = [
    (
        Tag::ObjectType,
        "the object type is the recipe's object_type",
    ),
    (
        Tag::UniqueIdentifier,
        "the server gives each object its identifier",
    ),
    (
        Tag::State,
        "the server sets the state; the program activates a key",
    ),
    (Tag::Digest, "the server computes the digest"),
    (Tag::InitialDate, "the server sets the initial date"),
    (Tag::LastChangeDate, "the server sets the last change date"),
];

fn field_tag(name: &str, at: Position, key: &str) -> Result<Tag, Problem> {
    names::tag(name).ok_or_else(|| {
        problem(
            at,
            key,
            format!("{name:?} is not a field of the specification (its names are written as in its tables: \"Cryptographic Algorithm\")"),
        )
    })
}

/// The keys of a rule that say what it does: exactly one is given.
const EFFECTS: [&str; 5] = ["allow", "deny", "warn", "require", "fill"];

fn read_rule(node: Node, key: &str) -> Result<Rule, Problem> {
    let mut fields = Fields::new(node, key, "a rule")?;
    let (id, id_at) = fields.required_text("rule")?;
    if id.is_empty() {
        return Err(problem(id_at, &fields.key("rule"), "a rule has a name"));
    }
    whole(&id, id_at, &fields.key("rule"))?;
    let mut operations = Vec::new();
    for (name, at) in fields.texts("operations")? {
        operations.push(Operation::from_name(&name).ok_or_else(|| {
            problem(
                at,
                &fields.key("operations"),
                format!("{name:?} is not an Operation of the specification"),
            )
        })?);
    }
    let mut object_types = Vec::new();
    for (name, at) in fields.texts("object_types")? {
        object_types.push(ObjectType::from_name(&name).ok_or_else(|| {
            problem(
                at,
                &fields.key("object_types"),
                format!("{name:?} is not an Object Type of the specification"),
            )
        })?);
    }
    let names: Vec<String> = fields.texts("names")?.into_iter().map(|(n, _)| n).collect();
    let mut when = Vec::new();
    if let Some((_, node)) = fields.take("when") {
        let key = fields.key("when");
        let Node::Map(entries, _) = node else {
            return Err(problem(
                node.position(),
                &key,
                "a mapping of fields to their values",
            ));
        };
        for (name, at, values) in entries {
            let here = format!("{key}.{name}");
            let tag = field_tag(&name, at, &here)?;
            when.push((tag, read_values(tag, values, &here)?));
        }
    }
    let (field, field_at) = fields.required_text("field")?;
    let field = field_tag(&field, field_at, &fields.key("field"))?;
    let given: Vec<&str> = EFFECTS
        .iter()
        .copied()
        .filter(|effect| fields.entries.iter().any(|(name, ..)| name == effect))
        .collect();
    let [effect] = given[..] else {
        return Err(problem(
            fields.at,
            key,
            format!(
                "a rule says what it does with one of {}; this one has {}",
                EFFECTS.join(", "),
                if given.is_empty() {
                    "none".to_string()
                } else {
                    given.join(" and ")
                }
            ),
        ));
    };
    let effect_key = fields.key(effect);
    let (effect_at, node) = fields.take(effect).expect("found above");
    let effect = match effect {
        "require" => match node {
            Node::Text(text, _) if text == "true" => Effect::Require,
            other => return Err(problem(other.position(), &effect_key, "require: true")),
        },
        "fill" => {
            let values: Vec<String> = texts(node, &effect_key)?
                .into_iter()
                .map(|(t, _)| t)
                .collect();
            if field == Tag::Name {
                return Err(problem(
                    effect_at,
                    &effect_key,
                    "a Name is unique: it cannot be filled in",
                ));
            }
            if SET_BY_THE_SERVER.iter().any(|(set, _)| *set == field) {
                return Err(problem(
                    effect_at,
                    &effect_key,
                    format!(
                        "the {} cannot be filled in: the server sets it, or the operation",
                        field.name()
                    ),
                ));
            }
            if values.is_empty() {
                return Err(problem(effect_at, &effect_key, "at least one value"));
            }
            Effect::Fill(
                names::attribute_item(field, &values)
                    .map_err(|why| problem(effect_at, &effect_key, why))?,
            )
        }
        word => {
            let values = read_values(field, node, &effect_key)?;
            match word {
                "allow" => Effect::Allow(values),
                "deny" => Effect::Deny(values),
                _ => Effect::Warn(values),
            }
        }
    };
    let reason = fields.text("reason")?.map(|(text, _)| text);
    fields.done()?;
    Ok(Rule {
        owner: String::new(),
        id,
        operations,
        object_types,
        names,
        when,
        field,
        effect,
        reason,
    })
}

/// The values of `allow`, `deny` or `warn`, of the type of `field`.
fn read_values(field: Tag, node: Node, key: &str) -> Result<Values, Problem> {
    if let Node::Map(..) = node {
        let mut range = Fields::new(node, key, "a range")?;
        let mut bound = |name: &str| -> Result<Option<i64>, Problem> {
            match range.text(name)? {
                None => Ok(None),
                Some((text, at)) => text
                    .parse()
                    .map(Some)
                    .map_err(|_| problem(at, &format!("{key}.{name}"), "a whole number")),
            }
        };
        let at_least = bound("at_least")?;
        let at_most = bound("at_most")?;
        let at = range.at;
        range.done()?;
        if at_least.is_none() && at_most.is_none() {
            return Err(problem(at, key, "a range has at_least, at_most or both"));
        }
        if let (Some(low), Some(high)) = (at_least, at_most)
            && low > high
        {
            return Err(problem(
                at,
                key,
                "at_least is above at_most: nothing is in it",
            ));
        }
        let scalar = names::scalar(field);
        if names::kind(field) != Kind::Other || scalar != Some(Scalar::Number) {
            // Of a field of no known type, a range is refused: on a text
            // it would never match.
            let why = if names::kind(field) == Kind::Other && scalar.is_none() {
                "the library does not know the type of {}: a range is for numbers"
            } else {
                "{} is not a number"
            };
            return Err(problem(at, key, why.replace("{}", field.name())));
        }
        return Ok(Values::Range { at_least, at_most });
    }
    let list_at = node.position();
    let texts = texts(node, key)?;
    if texts.is_empty() {
        return Err(problem(list_at, key, "at least one value"));
    }
    match names::kind(field) {
        Kind::Enumeration => texts
            .into_iter()
            .map(|(text, at)| {
                names::enumeration_value(field, &text)
                    .map(|value| (value, text.clone()))
                    .ok_or_else(|| problem(at, key, names::unknown_name(field, &text)))
            })
            .collect::<Result<_, _>>()
            .map(Values::Enumeration),
        Kind::Mask => {
            let mut bits = 0;
            let mut shown = Vec::new();
            for (text, at) in texts {
                bits |= names::mask_bit(field, &text)
                    .ok_or_else(|| problem(at, key, names::unknown_name(field, &text)))?;
                shown.push(text);
            }
            Ok(Values::Mask(bits, shown))
        }
        Kind::Other => match scalar_of(field, &texts, key)? {
            Scalar::Number => texts
                .iter()
                .map(|(text, at)| {
                    text.parse().map_err(|_| {
                        problem(
                            *at,
                            key,
                            format!("{} is a number, not {text:?}", field.name()),
                        )
                    })
                })
                .collect::<Result<_, _>>()
                .map(Values::Numbers),
            Scalar::Boolean => texts
                .iter()
                .map(|(text, at)| match text.as_str() {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    _ => Err(problem(
                        *at,
                        key,
                        format!("{} is true or false, not {text:?}", field.name()),
                    )),
                })
                .collect::<Result<_, _>>()
                .map(Values::Booleans),
            Scalar::Text => Ok(Values::Texts(texts.into_iter().map(|(t, _)| t).collect())),
        },
    }
}

/// The type `field`'s values are compared as: the type `kmipkit` reads
/// it with ([`names::scalar`]); for a field it cannot tell the type of, a
/// text, which a number, a boolean or bytes are compared with by how they are
/// written (`engine::among`). A list of mixed types is refused even then: it is a
/// mistake whatever the type.
fn scalar_of(field: Tag, texts: &[(String, Position)], key: &str) -> Result<Scalar, Problem> {
    if let Some(scalar) = names::scalar(field) {
        return Ok(scalar);
    }
    // Bytes and Big Integers may be written with digits alone, or with letters
    // too: in hexadecimal, by whole bytes or after `0x`.
    let bytes = |text: &str| match text.strip_prefix("0x") {
        Some(hex) => !hex.is_empty() && hex.bytes().all(|digit| digit.is_ascii_hexdigit()),
        None => {
            let whole = text.len().is_multiple_of(2);
            let digit = |digit: u8| digit.is_ascii_digit() || (whole && digit.is_ascii_hexdigit());
            !text.is_empty() && text.bytes().all(digit)
        }
    };
    if texts.iter().all(|(text, _)| bytes(text)) {
        return Ok(Scalar::Text);
    }
    let written = |text: &str| {
        if text.parse::<i64>().is_ok() {
            Scalar::Number
        } else if text == "true" || text == "false" {
            Scalar::Boolean
        } else {
            Scalar::Text
        }
    };
    let first = written(&texts[0].0);
    match texts.iter().find(|(text, _)| written(text) != first) {
        Some((text, at)) => Err(problem(
            *at,
            key,
            format!(
                "{text:?} is not of the type of {:?}: the values of {}, a field whose type the library does not know, must all be numbers, all true or false, or all texts",
                texts[0].0,
                field.name()
            ),
        )),
        None => Ok(Scalar::Text),
    }
}

/// The most recipes, times rules, that a policy has, and that those in force
/// at once have together: each recipe is put through each rule.
const MOST_CHECKS: usize = 64 * 1024;

/// A recipe its own rules would refuse makes the policy invalid: the
/// request `Guard::create_key` sends for it, in each version of KMIP that
/// has all its attributes, is put through the policy as any request is.
/// Rules that depend on the key's name (scoped by `names`, on the field
/// *Name*, or with *Name* in `when`) are left to the request itself, since
/// the program names the key when it makes it.
fn check_recipes(policy: &Policy, positions: &[Position]) -> Result<(), Problem> {
    let of_the_name = |tag: Tag| [Tag::Name, Tag::NameValue].contains(&tag);
    let depends_on_the_name = |rule: &Rule| {
        !rule.names.is_empty()
            || of_the_name(rule.field)
            || rule.when.iter().any(|(field, _)| of_the_name(*field))
    };
    let (recipes, rules) = (policy.recipes.len(), policy.rules.len());
    if recipes * rules > MOST_CHECKS {
        return Err(problem(
            Position::default(),
            "recipes",
            format!(
                "{recipes} recipes and {rules} rules: each recipe is checked against each rule, and at most {MOST_CHECKS} are"
            ),
        ));
    }
    for (recipe, at) in policy.recipes.iter().zip(positions) {
        let key = format!("recipes.{}", recipe.name);
        let mut checked = false;
        for &version in Version::ALL {
            let all = recipe
                .attributes
                .iter()
                .chain(&recipe.private_key_attributes)
                .chain(&recipe.public_key_attributes)
                .all(|item| names::attribute_in(item, version));
            if !all {
                continue;
            }
            checked = true;
            let message = engine::recipe_message(recipe, version, "a-name-of-the-program");
            // Nor those that only warn, which refuse nothing.
            let outcome = engine::evaluate(policy, &message, false, |rule| {
                !depends_on_the_name(rule) && !matches!(rule.effect, Effect::Warn(_))
            });
            if let Some(refused) = outcome.refused.first() {
                return Err(problem(
                    *at,
                    &key,
                    format!(
                        "{} refuse it in KMIP {version}: rule {:?}: {}",
                        if refused.owner == recipe.owner {
                            "its own rules".to_string()
                        } else {
                            format!("the rules of the policy {:?}", refused.owner)
                        },
                        refused.rule,
                        refused.message
                    ),
                ));
            }
        }
        if !checked {
            return Err(problem(
                *at,
                &key,
                "no version of KMIP has all its attributes and their values",
            ));
        }
    }
    Ok(())
}
