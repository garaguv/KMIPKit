//! What a migration would do, told before it is done, and the trial of the new
//! pair (decision 0040, points 16 to 18).

use std::fmt;

use kmipkit::Client;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::operations::{SignRequest, SignatureVerifyRequest};
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, LinkType, Mask, State, Tag,
    ValidityIndicator,
};
use kmipkit::ttlv::Value;

use crate::migration::{ToMigrate, can_be_written, links};
use crate::names::{one_line, show};
use crate::policy::of_one_key;
use crate::rotation::{AnyClient, Failed, linked, names_in, now, state, unread};
use crate::{Created, Guard, KeyError, KeyRequest, PUBLIC_SUFFIX, RotationProblemKind};

/// How a [`Guard::migrate_with`] is done. From 2.0.0 on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrateOptions {
    /// Whether the new pair signs something of the library's own, and has it
    /// verified, before the name moves to it. On by default: turn it off if the
    /// program may not sign. Only pairs whose algorithm needs no parameters are
    /// tried: Ed25519, Ed448, ML-DSA and SLH-DSA.
    pub trial: bool,
}

impl Default for MigrateOptions {
    fn default() -> MigrateOptions {
        MigrateOptions { trial: true }
    }
}

impl MigrateOptions {
    /// Sets [`trial`](MigrateOptions::trial).
    pub fn trial(mut self, trial: bool) -> MigrateOptions {
        self.trial = trial;
        self
    }
}

/// A key of a [`MigrationPlan`]. What is `None`, the server or the recipe did not
/// say. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PlannedKey {
    /// The key; `None` if it is still to be made.
    pub unique_identifier: Option<Identifier>,
    /// Its *Cryptographic Algorithm*.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// Its *Cryptographic Length*, in bits.
    pub length: Option<i32>,
    /// Its *Cryptographic Usage Mask*.
    pub usage: Option<CryptographicUsageMask>,
    /// Its *State*; `None` too if it is still to be made.
    pub state: Option<State>,
}

/// What [`Guard::migrate`] would do, as the server was when it was asked. It is
/// advice: `migrate` looks at everything again. Its text ([`fmt::Display`]) says
/// it all, for a person. From 2.0.0 on.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrationPlan {
    /// The recipe of the new key.
    pub recipe: String,
    /// The name that moves.
    pub name: String,
    /// The key that loses the name, which stays in the server (of a pair, the
    /// private one).
    pub replaced: PlannedKey,
    /// Of a pair, its public key.
    pub replaced_public: Option<PlannedKey>,
    /// The key that gets the name.
    pub replacement: PlannedKey,
    /// Of a pair, its public key.
    pub replacement_public: Option<PlannedKey>,
    /// Whether an earlier migration made the new key and did not end: `migrate`
    /// goes on with it, and makes no other.
    pub goes_on: bool,
    /// The certificates of the replaced public key, as its *Certificate Link*
    /// says; `None` if the server did not let it be read. They are not of the new one,
    /// which needs its own.
    pub certificates: Option<Vec<Identifier>>,
    /// The usages of the replaced key, or of its public key, that neither new one has:
    /// a program that does it with this name stops. Empty if none; `None` if a usage is
    /// not known.
    pub other_operation: Option<CryptographicUsageMask>,
    /// Whether the new pair is tried before it gets the name
    /// ([`MigrateOptions::trial`]), unless that is turned off; `None` if the server did
    /// not say whether its uses are counted.
    pub trial: Option<bool>,
}

impl PlannedKey {
    fn of(unique_identifier: Option<Identifier>, attributes: &[Attribute]) -> PlannedKey {
        let mut key = PlannedKey {
            unique_identifier,
            state: state(attributes),
            ..PlannedKey::default()
        };
        for attribute in attributes {
            match attribute {
                Attribute::CryptographicAlgorithm(algorithm) => key.algorithm = Some(*algorithm),
                Attribute::CryptographicLength(length) => key.length = Some(*length),
                Attribute::CryptographicUsageMask(usage) => key.usage = Some(*usage),
                _ => {}
            }
        }
        key
    }

    fn describe(&self) -> String {
        let not_said = || "not said".to_string();
        let algorithm = self.algorithm.map_or_else(not_said, |algorithm| {
            let value = Value::Enumeration(algorithm.value());
            show(Tag::CryptographicAlgorithm, &value)
        });
        let length = self
            .length
            .map_or(String::new(), |bits| format!(", {bits} bits"));
        let state = match (&self.unique_identifier, self.state) {
            (None, _) => String::new(),
            (_, state) => format!(", state {}", state.map_or("not said", |state| state.name())),
        };
        format!(
            "{}: algorithm {algorithm}{length}, usage {}{state}",
            self.unique_identifier
                .as_ref()
                .map_or("to be made".to_string(), Identifier::to_string),
            self.usage.map_or_else(not_said, uses),
        )
    }
}

fn uses(mask: CryptographicUsageMask) -> String {
    let value = Value::Integer(mask.bits().cast_signed());
    show(Tag::CryptographicUsageMask, &value)
}

impl fmt::Display for MigrationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lines = vec![format!(
            "the key named {:?} would be replaced, by the recipe {:?}",
            self.name, self.recipe
        )];
        for (what, key) in [
            ("replaced", Some(&self.replaced)),
            ("its public key", self.replaced_public.as_ref()),
            ("replacement", Some(&self.replacement)),
            ("its public key", self.replacement_public.as_ref()),
        ] {
            lines.extend(key.map(|key| format!("{what}: {}", key.describe())));
        }
        if self.goes_on {
            lines.push(
                "an earlier migration made the replacement and did not end: this one goes on with it"
                    .to_string(),
            );
        }
        for id in self.certificates.iter().flatten() {
            lines.push(format!(
                "the certificate {id} is of the replaced public key: the new one needs its own"
            ));
        }
        if self.certificates.is_none() {
            lines
                .push("whether the replaced public key has a certificate is not known".to_string());
        }
        match self.other_operation {
            Some(lost) if !lost.is_empty() => lines.push(format!(
                "the replacement cannot do what the replaced key does: {}",
                uses(lost)
            )),
            Some(_) => {}
            None => lines.push(
                "whether the replacement does all that the replaced key does is not known"
                    .to_string(),
            ),
        }
        match self.trial {
            Some(true) => {
                lines.push("the new pair signs a trial before it gets the name".to_string());
            }
            Some(false) => {}
            None => lines.push("whether the new pair can be tried is not known".to_string()),
        }
        lines.push(
            "the replaced key stays as it is, without the name: what it protected needs it"
                .to_string(),
        );
        let lines: Vec<String> = lines.iter().map(|line| one_line(line)).collect();
        f.write_str(&lines.join("\n"))
    }
}

/// What `old` may be used for and `new` may not.
fn lost(
    old: [Option<&PlannedKey>; 2],
    new: [Option<&PlannedKey>; 2],
) -> Option<CryptographicUsageMask> {
    let all = |keys: [Option<&PlannedKey>; 2]| {
        let mut keys = keys.into_iter().flatten();
        keys.try_fold(0, |all, key| Some(all | key.usage?.bits()))
    };
    Some(CryptographicUsageMask::from_bits(all(old)? & !all(new)?))
}

/// Why a pair with these attributes is not tried, if it is not: only one that signs, and
/// with no parameters to choose, is.
pub(crate) fn why_not_tried(private: &[Attribute], public: &[Attribute]) -> Option<&'static str> {
    use CryptographicAlgorithm as A;
    let alone = private.iter().any(|attribute| {
        matches!(attribute, Attribute::CryptographicAlgorithm(algorithm)
        if matches!(algorithm.known(), Some(
            A::Ed25519
            | A::Ed448
            | A::MlDsa44
            | A::MlDsa65
            | A::MlDsa87
            | A::SlhDsaSha2_128s
            | A::SlhDsaSha2_128f
            | A::SlhDsaSha2_192s
            | A::SlhDsaSha2_192f
            | A::SlhDsaSha2_256s
            | A::SlhDsaSha2_256f
            | A::SlhDsaShake128s
            | A::SlhDsaShake128f
            | A::SlhDsaShake192s
            | A::SlhDsaShake192f
            | A::SlhDsaShake256s
            | A::SlhDsaShake256f
        )))
    });
    let may = |attributes: &[Attribute], what: CryptographicUsageMask| {
        !attributes.iter().any(|attribute| {
            matches!(attribute, Attribute::CryptographicUsageMask(mask) if !mask.contains(what))
        })
    };
    let counted = |attribute: &Attribute| attribute.tag() == Tag::UsageLimits;
    if !alone {
        Some("its algorithm does not sign, or has parameters to choose")
    } else if !may(private, CryptographicUsageMask::SIGN)
        || !may(public, CryptographicUsageMask::VERIFY)
    {
        Some("its usage is not to sign and to verify")
    } else if private.iter().any(counted) {
        Some(COUNTED)
    } else {
        None
    }
}

pub(crate) const COUNTED: &str = "its uses are counted (Usage Limits)";

/// What was read, or `None` if the server refused it: a plan is not less for it. Without a
/// connection there is no plan.
fn said<T>(read: Result<T, Failed>) -> Result<Option<T>, KeyError> {
    match read {
        Err(why) if why.lost() => Err(why.into()),
        read => Ok(read.ok()),
    }
}

/// Whether the uses of `private` are counted: a trial would spend one.
pub(crate) async fn is_counted(
    client: &mut AnyClient<'_>,
    private: &Identifier,
) -> Result<bool, Failed> {
    let read = client
        .attributes(private, [Tag::UsageLimits.into()])
        .await?;
    let has = read
        .attributes
        .iter()
        .any(|attribute| attribute.tag() == Tag::UsageLimits);
    Ok(has || unread(&read, &[Tag::UsageLimits]).is_some())
}

/// The problem of a trial whose request failed with `why`.
pub(crate) fn not_tried(private: &Identifier, why: &Failed) -> (RotationProblemKind, String) {
    let text = why.to_string();
    let mut said = format!(
        "whether the new key {private} signs is not known: {}",
        text.trim_end_matches('.')
    );
    if !why.lost() && !why.may_have_been_done() {
        said.push_str(". A program that may not sign turns the trial off");
    }
    (RotationProblemKind::NotTried, said)
}

/// Has the new pair sign something of the library's own: the server has to
/// say that it is valid, and that another text with that signature is not.
pub(crate) async fn tried(
    client: &mut AnyClient<'_>,
    private: &Identifier,
    public: &Identifier,
) -> Result<(), (RotationProblemKind, String)> {
    use RotationProblemKind::WrongAnswer;
    let mut data = b"kmipkit: the trial of a new key ".to_vec();
    let mut random = [0; 32];
    openssl::rand::rand_bytes(&mut random).map_err(|why| {
        let why = format!("the new key {private} was not tried: no random bytes ({why})");
        (RotationProblemKind::NotTried, why)
    })?;
    data.extend(random);
    let request = SignRequest::default().with(|made| {
        made.unique_identifier = Some(private.clone());
        made.data = Some(data.clone().into());
    });
    let signed = client.send(&request).await;
    let signed = signed.map_err(|why| not_tried(private, &why))?;
    let signature = signed.signature_data.filter(|it| !it.is_empty());
    let signature = signature.ok_or_else(|| {
        let why = format!("the server did not give a signature of the new key {private}");
        (WrongAnswer, why)
    })?;
    for expected in [ValidityIndicator::Valid, ValidityIndicator::Invalid] {
        let request = SignatureVerifyRequest::default().with(|made| {
            made.unique_identifier = Some(public.clone());
            made.data = Some(data.clone().into());
            made.signature_data = Some(signature.clone());
        });
        let answer = client.send(&request).await;
        let answer = answer.map_err(|why| not_tried(private, &why))?;
        let says = answer.validity_indicator;
        if says.is_none_or(|says| says != expected) {
            let what = match expected {
                ValidityIndicator::Valid => "a signature that the new key just made",
                _ => "that signature with another text",
            };
            let says = says.map_or("nothing".to_string(), |says| {
                show(Tag::ValidityIndicator, &Value::Enumeration(says.value()))
            });
            return Err((
                WrongAnswer,
                format!(
                    "the server says {says} of {what}, and it has to say {}: private key {private}, public key {public}",
                    expected.name()
                ),
            ));
        }
        let last = data.len() - 1;
        data[last] ^= 1;
    }
    Ok(())
}

impl Guard {
    /// What [`migrate`](Guard::migrate) would do to the key named `name`, or
    /// `None` if there is nothing to do. **It changes nothing**: it only looks for
    /// the keys and reads their attributes. It fails where `migrate` would before it
    /// makes a key, also if the policies refuse the new one.
    ///
    /// The plan has both keys, or both pairs; whether an earlier migration is
    /// gone on with; the certificate of the old public key, which is not of the new
    /// one; and what the old key does and the new one cannot. What the server
    /// did not say is not known. It is advice, and not an order to give back:
    /// `migrate` looks at everything again.
    ///
    /// The rules are asked about the new key, so one that warns is reported.
    /// From 2.0.0 on.
    pub fn plan_migration(
        &self,
        client: &mut Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<MigrationPlan>, KeyError> {
        let client = &mut AnyClient::of(client);
        let ended = now(self.planned(client, recipe, name));
        client.ended(ended)
    }

    /// [`plan_migration`](Guard::plan_migration), with the asynchronous client.
    #[cfg(feature = "tokio")]
    pub async fn plan_migration_async(
        &self,
        client: &mut kmipkit::aio::Client,
        recipe: &str,
        name: &str,
    ) -> Result<Option<MigrationPlan>, KeyError> {
        let client = &mut AnyClient::of_async(client);
        let ended = self.planned(client, recipe, name).await;
        client.ended(ended)
    }

    pub(crate) async fn planned(
        &self,
        client: &mut AnyClient<'_>,
        recipe_name: &str,
        name: &str,
    ) -> Result<Option<MigrationPlan>, KeyError> {
        let version = client.version();
        let (recipe, _) = self.recipe(recipe_name)?;
        can_be_written(&recipe, version)?;
        let Some(ToMigrate { old, new }) = self.to_migrate(client, &recipe, name).await? else {
            return Ok(None);
        };
        let goes_on = new.is_some();
        // The attributes of the new keys, and which they are if they are there.
        let (ids, private, public) = match new {
            Some(new) => (
                Some(new.keys),
                new.read.attributes,
                new.public_read.map(|read| read.attributes),
            ),
            None => match self.next_key(&recipe, name, version)? {
                KeyRequest::Object(request) => (None, request.attributes, None),
                KeyRequest::Pair(request) => {
                    let common = request.common_attributes.unwrap_or_default();
                    let with = |own: Option<Vec<Attribute>>| {
                        let own = own.unwrap_or_default();
                        let all = of_one_key(&common, &own, Attribute::tag);
                        all.cloned().collect::<Vec<_>>()
                    };
                    (
                        None,
                        with(request.private_key_attributes),
                        Some(with(request.public_key_attributes)),
                    )
                }
            },
        };
        let mut trial = Some(
            public
                .as_ref()
                .is_some_and(|public| why_not_tried(&private, public).is_none()),
        );
        if let Some(Created {
            unique_identifier, ..
        }) = &ids
        {
            let has = |attributes: &[Attribute], name: &str| {
                names_in(attributes).iter().any(|its| its == name)
            };
            let of_public = format!("{name}{PUBLIC_SUFFIX}");
            let olds = [Some(&old.read), old.public_read.as_ref()];
            let news = [Some(&private), public.as_ref()];
            let moved =
                (olds.iter().zip(news).zip([name, &of_public])).any(|((old, new), name)| {
                    old.is_some_and(|old| !has(&old.attributes, name))
                        || new.is_some_and(|new| has(new, name))
                });
            if trial == Some(true) {
                trial = match moved {
                    true => Some(false),
                    false => said(is_counted(client, unique_identifier).await)?.map(|it| !it),
                };
            }
        }
        let mut certificates = Some(Vec::new());
        if let Some(id) = &old.keys.public_key {
            let wanted = [Tag::Link.into(), Tag::CertificateLink.into()];
            certificates = said(client.attributes(id, wanted).await)?
                .filter(|read| unread(read, &[Tag::Link, Tag::CertificateLink]).is_none())
                .map(|read| {
                    let found = links(&read, LinkType::CertificateLink).into_iter();
                    found.map(|to| linked(to, id)).collect()
                });
        }
        let (new_id, new_public_id) = match ids {
            Some(keys) => (Some(keys.unique_identifier), keys.public_key),
            None => (None, None),
        };
        let replaced = PlannedKey::of(Some(old.keys.unique_identifier), &old.read.attributes);
        let replaced_public = old
            .public_read
            .map(|read| PlannedKey::of(old.keys.public_key, &read.attributes));
        let replacement = PlannedKey::of(new_id, &private);
        let replacement_public = public.map(|public| PlannedKey::of(new_public_id, &public));
        Ok(Some(MigrationPlan {
            recipe: recipe_name.to_string(),
            name: name.to_string(),
            other_operation: lost(
                [Some(&replaced), replaced_public.as_ref()],
                [Some(&replacement), replacement_public.as_ref()],
            ),
            replaced,
            replaced_public,
            replacement,
            replacement_public,
            goes_on,
            certificates,
            trial,
        }))
    }
}
