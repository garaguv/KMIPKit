//! The life of the objects of the server: they are found, shown, activated,
//! revoked, rotated and destroyed.

use kmipkit::protocol::attributes::{Attribute, DeactivationReason, Name, RevocationReason};
use kmipkit::protocol::operations::DeactivateRequest;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{CryptographicAlgorithm, DeactivationReasonCode, RevocationReasonCode, State};
use kmipkit::{Client, Version};
use kmipkit_agility::Guard;
use serde_json::{Value, json};

use super::{ALGORITHM, DRY_RUN, GROUP, NAME, YES, describe, line, named};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag};
use crate::server::every_page;
use crate::{Done, Failure, one_line};

const STATE: Flag = flag(
    "state",
    "NAME",
    "Only keys in this state: pre-active, active, deactivated, compromised, destroyed.",
);
const LIMIT: Flag = flag("limit", "N", "At most this many keys. Default: 100.");
const REASON: Flag = flag("reason", "CODE", "Why it is revoked. Required.");
const MESSAGE: Flag = flag("message", "TEXT", "A revocation message.");

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "key list",
        "",
        &[NAME, STATE, ALGORITHM, GROUP, LIMIT],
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
        &[REASON, MESSAGE, YES, DRY_RUN],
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
    let number = |of: usize| i32::try_from(of).unwrap_or(i32::MAX);
    let (found, more) = every_id(limit, |received| {
        // One more than the limit, to know whether there are more.
        let mut call = client
            .locate()
            .maximum_items(number(limit).saturating_add(1));
        if received > 0 {
            call = call.offset_items(number(received));
        }
        for filter in &filters {
            call = call.attribute(filter.clone());
        }
        let page = call.send()?;
        let uids = page.unique_identifiers.iter().map(ToString::to_string);
        Ok((uids.collect(), page.located_items))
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

fn revoke(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let reason = args.needed("reason")?;
    let full = match reason {
        "compromise" => "Key Compromise",
        "cessation" => "Cessation of Operation",
        other => other,
    };
    let code = named::<RevocationReasonCode>("reason", full)?;
    let message = args.value("message");
    confirm(
        args,
        &format!(
            "This revokes the key {}",
            line(&describe(client, &id)?).trim_end()
        ),
    )?;
    // The rule of `Client::retire`: in KMIP 3.0 Revoke makes a key Compromised
    // whatever the reason is, and that cannot be undone (3.0 6.1.51).
    let compromise = matches!(
        code,
        RevocationReasonCode::KeyCompromise
            | RevocationReasonCode::CaCompromise
            | RevocationReasonCode::AaCompromise
    );
    if client.version() < Version::V3_0 || compromise {
        let mut why = RevocationReason::new(code);
        if let Some(message) = message {
            why = why.message(message);
        }
        client.revoke(&id, why).send()?;
    } else {
        // KMIP has fewer reasons to deactivate: this one goes in the message.
        let why = DeactivationReason {
            code: DeactivationReasonCode::Unspecified.into(),
            message: Some(message.map_or_else(|| Enumerated::from(code).to_string(), Into::into)),
        };
        client.send(&DeactivateRequest {
            unique_identifier: id.clone(),
            deactivation_reason: Some(why),
            deactivation_date: None,
        })?;
    }
    // It is done: that the state cannot be read is not a failure.
    let state = match describe(client, &id) {
        Ok(key) => key["state"].clone(),
        Err(_) => Value::Null,
    };
    let left = state.as_str().map(|state| format!(", now {state}"));
    Ok(Done::ok(
        json!({"id": id.to_string(), "revoked": true, "state": state}),
        format!("{id}: revoked ({reason}){}\n", left.unwrap_or_default()),
    ))
}

fn destroy(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    confirm(
        args,
        &format!(
            "This destroys the key {}",
            line(&describe(client, &id)?).trim_end()
        ),
    )?;
    client.destroy(&id).send()?;
    Ok(Done::ok(
        json!({"id": id.to_string(), "state": "Destroyed"}),
        format!("{id}: Destroyed\n"),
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
