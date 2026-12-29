//! The life of the objects of the server: they are found, shown, activated,
//! checked, leased, archived, revoked, rotated and destroyed.

use kmipkit::codec::Naming;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute, DeactivationReason, Name, RevocationReason};
use kmipkit::protocol::operations::{
    ArchiveRequest, DeactivateRequest, ObtainLeaseRequest, RecoverRequest,
};
use kmipkit::spec::{
    CryptographicAlgorithm, DeactivationReasonCode, Mask, ObjectType, RevocationReasonCode, State,
    StorageStatusMask, Tag,
};
use kmipkit::ttlv::{self, Ttlv};
use kmipkit::{Client, Version};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::{ALGORITHM, DRY_RUN, GROUP, NAME, YES, describe, line, named, number, usage};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag, many};
use crate::connection::Settings;
use crate::server::every_page;
use crate::{Done, FINDINGS, Failure, OK, items, one_line};

const STATE: Flag = flag(
    "state",
    "NAME",
    "Only keys in this state: pre-active, active, deactivated, compromised, destroyed.",
);
const LIMIT: Flag = flag("limit", "N", "At most this many keys. Default: 100.");
const TYPE: Flag = flag(
    "type",
    "NAME",
    "Only objects of this type: symmetric-key, private-key, public-key, certificate, secret-data, opaque-object...",
);
const SINCE: Flag = flag(
    "since",
    "DATE",
    "Only those made at that moment or later (Initial Date): 2027-01-31, 2027-01-31T12:00:00Z or now.",
);
const UNTIL: Flag = flag(
    "until",
    "DATE",
    "Only those made at that moment or before. A day alone is its first moment, in UTC.",
);
const ARCHIVED: Flag = flag(
    "archived",
    "",
    "The archived ones, which are not listed without it, and only them.",
);
const ATTRIBUTE: Flag = many(
    "attribute",
    "NAME=VALUE",
    "Only those with this attribute, of KMIP or VENDOR:NAME=VALUE.",
);
const OFFSET: Flag = flag("offset", "N", "Without the first N.");
const IDS: Flag = flag(
    "ids",
    "",
    "Only their identifiers, one in each line, for a command that takes -.",
);
const REASON: Flag = flag("reason", "CODE", "Why it is revoked. Required.");
const MESSAGE: Flag = flag("message", "TEXT", "A revocation message.");
const COMPROMISED_AT: Flag = flag(
    "compromised-at",
    "DATE",
    "With a compromise: when it happened, if it is known (Compromise Occurrence Date).",
);
const USAGE: Flag = flag(
    "usage",
    "LIST",
    "What it is wanted for, separated by commas: encrypt, decrypt, sign, verify, wrap, unwrap.",
);
const COUNT: Flag = flag(
    "count",
    "N",
    "How much of its Usage Limits, in their unit: bytes, blocks, objects or operations.",
);
const LEASE: Flag = flag("lease", "SECONDS", "For how long it is wanted.");

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "key list",
        "",
        &[
            NAME, STATE, ALGORITHM, GROUP, TYPE, SINCE, UNTIL, ARCHIVED, ATTRIBUTE, LIMIT, OFFSET,
            IDS,
        ],
        "The keys of the server (Locate), with their type, algorithm, length, state and names.",
        "kmipkit key list --state active --algorithm aes --limit 20",
        Run::Client(list),
    ),
    command(
        "key show",
        "ID|-",
        &[],
        "The attributes of one key. Never its material.",
        "kmipkit key show 1f0c2a",
        Run::Client(show),
    ),
    command(
        "key activate",
        "ID|-",
        &[DRY_RUN],
        "Makes a key Active: from then on it can be used.",
        "kmipkit key activate 1f0c2a",
        Run::Client(activate),
    ),
    command(
        "key revoke",
        "ID|-",
        &[REASON, MESSAGE, COMPROMISED_AT, YES, DRY_RUN],
        "Revokes a key, saying why: compromise, superseded, cessation, affiliation-changed, privilege-withdrawn or unspecified. In KMIP 3.0, any but a compromise deactivates it. Asks first.",
        "kmipkit key revoke 1f0c2a --reason superseded --yes",
        Run::Client(revoke),
    ),
    command(
        "key destroy",
        "ID|-",
        &[YES, DRY_RUN],
        "Destroys a key that is not Active (revoke it first). Asks first.",
        "kmipkit key destroy 1f0c2a --yes",
        Run::Client(destroy),
    ),
    command(
        "key rotate",
        "ID|-",
        &[DRY_RUN],
        "Replaces a key with a new one of the same kind: Re-key, or Re-key Key Pair for the private key of a pair. The old one is kept.",
        "kmipkit key rotate 1f0c2a",
        Run::Client(rotate),
    ),
    command(
        "key retire",
        "ID|-",
        &[REASON, MESSAGE, YES, DRY_RUN],
        "Takes a key out of use whatever its state is: revokes it if it is Active, as key revoke does, and destroys it. Asks first.",
        "kmipkit key retire 1f0c2a --reason cessation --yes",
        Run::Client(retire),
    ),
    command(
        "key obliterate",
        "ID|-",
        &[YES, DRY_RUN],
        "Removes an object and all the server knows of it, its attributes too (KMIP 3.0). Asks first.",
        "kmipkit key obliterate 1f0c2a --kmip-version 3.0 --yes",
        Run::Client(obliterate),
    ),
    command(
        "key archive",
        "ID|-",
        &[DRY_RUN],
        "Tells the server that it may archive an object: when, and where, is for the server to say.",
        "kmipkit key archive 1f0c2a",
        Run::Client(archive),
    ),
    command(
        "key recover",
        "ID|-",
        &[DRY_RUN],
        "Brings an archived object back, so that it can be used again.",
        "kmipkit key recover 1f0c2a",
        Run::Client(recover),
    ),
    command(
        "key check",
        "ID|-",
        &[USAGE, COUNT, LEASE],
        "Asks the server whether you may use a key so, without using it. Exit status 3 if not.",
        "kmipkit key check 1f0c2a --usage encrypt --count 1000",
        Run::Client(check),
    ),
    command(
        "key lease",
        "ID|-",
        &[DRY_RUN],
        "Obtains a lease: for how long you may use your copy of a key before you ask again.",
        "kmipkit key lease 1f0c2a",
        Run::Client(lease),
    ),
    command(
        "key allocate",
        "ID|-",
        &[COUNT, YES, DRY_RUN],
        "Takes --count units of the Usage Limits of a key for you. They are not given back. Asks first.",
        "kmipkit key allocate 1f0c2a --count 1000 --yes",
        Run::Client(allocate),
    ),
];

/// The most bytes that the identifiers of a list take: the server chooses how
/// long each is.
const MOST_BYTES: usize = 64 << 20;

/// [`every_page`], or an error if the identifiers take more than [`MOST_BYTES`].
fn every_id(
    limit: usize,
    mut page: impl FnMut(usize) -> Result<(Vec<String>, Option<i32>), Failure>,
) -> Result<(Vec<String>, Option<bool>), Failure> {
    let mut bytes = 0;
    every_page(limit, |received| {
        let (ids, located) = page(received)?;
        bytes += ids.iter().map(String::len).sum::<usize>();
        if bytes > MOST_BYTES {
            return Err(Failure::Other(
                format!("the server lists identifiers of more than {MOST_BYTES} bytes in all"),
                Some("--limit N asks for fewer keys".into()),
            ));
        }
        Ok((ids, located))
    })
}

/// 9999-12-31T23:59:59Z. The last date there is means none (KMIP 2.1 6.1.28).
const FAR: i64 = 253_402_300_799;

/// The date of an option, if it is given.
fn moment(args: &Args, name: &str) -> Result<Option<i64>, Failure> {
    args.value(name)
        .map(|text| items::date(&format!("--{name}"), text))
        .transpose()
}

fn list(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let limit: usize = match args.value("limit") {
        Some(text) => text
            .parse()
            .ok()
            .filter(|limit| *limit > 0)
            .ok_or_else(|| Failure::Usage(format!("--limit {text}: a number, at least 1")))?,
        None => 100,
    };
    let mut filters = Vec::new();
    if let Some(name) = args.value("name") {
        filters.push(Attribute::Name(Name::new(name)));
    }
    if let Some(state) = args.value("state") {
        filters.push(Attribute::State(named::<State>("state", state)?.into()));
    }
    if let Some(algorithm) = args.value("algorithm") {
        filters.push(Attribute::CryptographicAlgorithm(
            named::<CryptographicAlgorithm>("algorithm", algorithm)?.into(),
        ));
    }
    if let Some(group) = args.value("group") {
        filters.push(Attribute::ObjectGroup(group.into()));
    }
    if let Some(kind) = args.value("type") {
        filters.push(Attribute::ObjectType(
            named::<ObjectType>("type", kind)?.into(),
        ));
    }
    let (since, until) = (moment(args, "since")?, moment(args, "until")?);
    if since.is_some() || until.is_some() {
        // For Locate two dates are a range, and one is that very moment.
        let (since, until) = (since.unwrap_or(0), until.unwrap_or(FAR));
        if since > until {
            return Err(Failure::Usage("--since is after --until".into()));
        }
        filters.extend([since, until].map(Attribute::InitialDate));
    }
    let names = Settings::read(args)?.names()?;
    filters.extend(items::attributes(
        args,
        "attribute",
        client.version(),
        &names,
    )?);
    let skipped = number(args, "offset", "a number")?.unwrap_or(0);
    let integer = |of: usize| i32::try_from(of).unwrap_or(i32::MAX);
    let skipped_items = i32::try_from(skipped).unwrap_or(i32::MAX);
    let (found, more) = every_id(limit, |received| {
        // One more than the limit, to know whether there are more.
        let mut call = client
            .locate()
            .maximum_items(integer(limit).saturating_add(1));
        let offset = skipped_items.saturating_add(integer(received));
        if offset > 0 {
            call = call.offset_items(offset);
        }
        if args.on("archived") {
            let archived = StorageStatusMask::ARCHIVAL_STORAGE;
            call = call.with(|request| request.storage_status_mask = Some(archived));
        }
        for filter in &filters {
            call = call.attribute(filter.clone());
        }
        let page = call.send()?;
        let uids = page.unique_identifiers.iter().map(ToString::to_string);
        // The server counts those skipped too.
        let located = page
            .located_items
            .map(|all| all.saturating_sub(skipped_items));
        Ok((uids.collect(), located))
    })?;
    match more {
        Some(true) => eprintln!(
            "kmipkit: only {} are shown, and the server has more: --limit N shows up to N",
            found.len()
        ),
        None => eprintln!(
            "kmipkit: {} are shown, and the server may have more: asked for the next ones, it gave the same again",
            found.len()
        ),
        Some(false) => {}
    }
    if args.on("ids") {
        let text: String = found.iter().map(|id| one_line(id) + "\n").collect();
        return Ok(Done::ok(
            json!({"ids": found, "more": more != Some(false)}),
            text,
        ));
    }
    let mut keys = Vec::new();
    let mut text = String::new();
    for id in &found {
        let key = describe(client, &id.as_str().into()).unwrap_or_else(|failure| {
            let error = match failure {
                Failure::Kmip(error) => error.to_string(),
                Failure::Usage(message) | Failure::Other(message, _) => message,
            };
            json!({"id": id, "error": error})
        });
        text.push_str(&match key["error"].as_str() {
            Some(error) => {
                one_line(&format!(
                    "{id}  (its attributes could not be read: {error})"
                )) + "\n"
            }
            None => line(&key),
        });
        keys.push(key);
    }
    if keys.is_empty() {
        text.push_str("no key\n");
    }
    Ok(Done::ok(
        json!({"keys": keys, "more": more != Some(false)}),
        text,
    ))
}

fn show(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let key = describe(client, &id)?;
    let text = line(&key);
    Ok(Done::ok(key, text))
}

fn activate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    client.activate(id).send()?;
    Ok(Done::ok(
        json!({"id": id, "state": "Active"}),
        format!("{id}: Active\n"),
    ))
}

/// Asks before `what` is done to the key, which it shows.
fn sure(args: &Args, client: &mut Client, id: &Identifier, what: &str) -> Result<(), Failure> {
    let key = line(&describe(client, id)?);
    confirm(args, &format!("This {what} the key {}", key.trim_end()))
}

/// Why it is revoked: `--reason` and `--message`.
fn why(args: &Args) -> Result<RevocationReason, Failure> {
    let full = match args.needed("reason")? {
        "compromise" => "Key Compromise",
        "cessation" => "Cessation of Operation",
        other => other,
    };
    let why = RevocationReason::new(named::<RevocationReasonCode>("reason", full)?);
    Ok(match args.value("message") {
        Some(message) => why.message(message),
        None => why,
    })
}

/// The state it is left in. It is done: that it cannot be read is not a failure.
fn state_left(client: &mut Client, id: &Identifier) -> Value {
    describe(client, id).map_or(Value::Null, |mut key| key["state"].take())
}

fn revoke(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let reason = args.needed("reason")?;
    let why = why(args)?;
    // The rule of `Client::retire`: in KMIP 3.0 Revoke makes a key Compromised
    // whatever the reason is, and that cannot be undone (3.0 6.1.51).
    let compromise = matches!(
        why.code.known(),
        Some(
            RevocationReasonCode::KeyCompromise
                | RevocationReasonCode::CaCompromise
                | RevocationReasonCode::AaCompromise
        )
    );
    let occurred = moment(args, "compromised-at")?;
    if occurred.is_some() && !compromise {
        return Err(Failure::Usage(format!(
            "--compromised-at is of a compromise, and the reason is {reason}"
        )));
    }
    sure(args, client, &id, "revokes")?;
    if client.version() < Version::V3_0 || compromise {
        client
            .revoke(&id, why)
            .with(|request| request.compromise_occurrence_date = occurred)
            .send()?;
    } else {
        // KMIP has fewer reasons to deactivate: this one goes in the message.
        let why = DeactivationReason {
            code: DeactivationReasonCode::Unspecified.into(),
            message: Some(why.message.unwrap_or_else(|| why.code.to_string())),
        };
        client.send(&DeactivateRequest {
            unique_identifier: id.clone(),
            deactivation_reason: Some(why),
            deactivation_date: None,
        })?;
    }
    let state = state_left(client, &id);
    let left = state.as_str().map(|state| format!(", now {state}"));
    Ok(Done::ok(
        json!({"id": id.to_string(), "revoked": true, "state": state}),
        format!("{id}: revoked ({reason}){}\n", left.unwrap_or_default()),
    ))
}

fn destroy(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    sure(args, client, &id, "destroys")?;
    client.destroy(&id).send()?;
    Ok(Done::ok(
        json!({"id": id.to_string(), "state": "Destroyed"}),
        format!("{id}: Destroyed\n"),
    ))
}

fn retire(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let why = why(args)?;
    sure(args, client, &id, "revokes and destroys")?;
    client.retire(&id, why).send()?;
    let state = state_left(client, &id);
    let left = state.as_str().map(|state| format!(", now {state}"));
    Ok(Done::ok(
        json!({"id": id.to_string(), "retired": true, "state": state}),
        format!("{id}: retired{}\n", left.unwrap_or_default()),
    ))
}

fn obliterate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    sure(args, client, &id, "leaves no trace of")?;
    client.obliterate(&id).send()?;
    Ok(Done::ok(
        json!({"id": id.to_string(), "obliterated": true}),
        format!("{id}: obliterated\n"),
    ))
}

fn archive(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    client.send(&ArchiveRequest {
        unique_identifier: Some(id.into()),
    })?;
    Ok(Done::ok(
        json!({"id": id, "may_archive": true}),
        format!("{id}: the server may archive it\n"),
    ))
}

fn recover(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    client.send(&RecoverRequest {
        unique_identifier: Some(id.into()),
    })?;
    Ok(Done::ok(
        json!({"id": id, "recovered": true}),
        format!("{id}: recovered\n"),
    ))
}

/// `--count`, which is of 64 bits in KMIP.
fn count(args: &Args) -> Result<Option<i64>, Failure> {
    let read = |text: &str| {
        let count = text.parse().ok().filter(|count| *count > 0);
        count.ok_or_else(|| Failure::Usage(format!("--count {text}: a number, at least 1")))
    };
    args.value("count").map(read).transpose()
}

fn check(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let mask = match args.value("usage") {
        Some(_) => Some(usage(args, "")?.0),
        None => None,
    };
    let (count, lease) = (count(args)?, number(args, "lease", "a number of seconds")?);
    if mask.is_none() && count.is_none() && lease.is_none() {
        return Err(Failure::Usage(
            "key check needs what the key is wanted for: --usage, --count or --lease".into(),
        ));
    }
    let answer = client
        .check(id)
        .with(|request| {
            request.cryptographic_usage_mask = mask;
            request.usage_limits_count = count;
            request.lease_time = lease;
        })
        .send()?;
    let denied = answer.cryptographic_usage_mask;
    let denied: Vec<&str> = denied
        .iter()
        .flat_map(|mask| mask.flags().map(|entry| entry.name))
        .collect();
    let (count, lease) = (answer.usage_limits_count, answer.lease_time);
    let mut not = Vec::new();
    if !denied.is_empty() {
        not.push(denied.join(", "));
    }
    not.extend(count.map(|count| format!("a count of {count}")));
    not.extend(lease.map(|lease| format!("a lease of {lease} seconds")));
    // The text of KMIP says that the identifier is not there if it is denied,
    // and its table that it always is.
    let allowed = answer.unique_identifier.is_some() && not.is_empty();
    let text = match (allowed, not.is_empty()) {
        (true, _) => "allowed".into(),
        (false, true) => "not allowed".into(),
        (false, false) => format!("not allowed: {}", not.join("; ")),
    };
    Ok(Done {
        code: if allowed { OK } else { FINDINGS },
        ..Done::ok(
            json!({"id": id, "allowed": allowed, "denied_usage": denied,
                "denied_count": count, "denied_lease_seconds": lease}),
            format!("{id}: {text}\n"),
        )
    })
}

fn lease(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    let given = client.send(&ObtainLeaseRequest {
        unique_identifier: Some(id.into()),
    })?;
    let changed = ttlv::Value::DateTime(given.last_change_date);
    let changed = Ttlv::new(Tag::LastChangeDate, changed);
    let changed = items::shown_value(&changed, &Naming::default());
    let long = match given.lease_time {
        0 => "without a limit of time".into(),
        seconds => format!("for {seconds} seconds"),
    };
    let text = format!(
        "{id}: yours {long}; last changed {}\n",
        items::in_a_line(&changed)
    );
    Ok(Done::ok(
        json!({"id": id, "lease_seconds": given.lease_time, "last_change": changed}),
        text,
    ))
}

fn allocate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = args.operand()?;
    args.needed("count")?;
    let count = count(args)?.unwrap_or_default();
    let key = line(&describe(client, &id.into())?);
    confirm(
        args,
        &format!(
            "This takes {count} units of the Usage Limits of the key {}\nThey do not come back, used or not.",
            key.trim_end()
        ),
    )?;
    client.get_usage_allocation(id, count).send()?;
    Ok(Done::ok(
        json!({"id": id, "allocated": count}),
        format!("{id}: {count} allocated\n"),
    ))
}

fn rotate(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let kind = describe(client, &id)?["type"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    if kind == "Private Key" {
        let made = client.re_key_key_pair(&id).send()?;
        let (private, public) = (
            made.private_key_unique_identifier,
            made.public_key_unique_identifier,
        );
        Ok(Done::ok(
            json!({"replaced": id.to_string(), "private_key": private.to_string(), "public_key": public.to_string()}),
            one_line(&format!(
                "{id} is replaced by the private key {private} and the public key {public}"
            )) + "\n",
        ))
    } else if kind == "Public Key" {
        Err(Failure::Usage(format!(
            "{id} is a public key: rotate the private key of its pair"
        )))
    } else {
        let new = client.re_key(&id).send()?.unique_identifier;
        Ok(Done::ok(
            json!({"replaced": id.to_string(), "id": new.to_string()}),
            one_line(&format!("{id} is replaced by {new}")) + "\n",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_long_identifiers_has_an_end() {
        let mut pages = 0;
        let listed = every_id(usize::MAX, |received| {
            pages += 1;
            let long = "x".repeat(MOST_BYTES / 4);
            Ok((vec![format!("{long}{received}")], None))
        });
        assert!(matches!(listed, Err(Failure::Other(..))));
        assert_eq!(pages, 4);
    }
}
