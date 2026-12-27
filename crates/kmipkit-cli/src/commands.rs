//! What each command does. The shapes of `--json` are in docs/cli.md: a key
//! may be added to them, none changed.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::path::{Path, PathBuf};

use kmipkit::byok::{self, Cloud};
use kmipkit::client::UnreadableAttributes;
use kmipkit::envelope::{self, Envelope};
use kmipkit::protocol::attributes::{
    Attribute, CryptographicDomainParameters, DeactivationReason, Name, RevocationReason,
};
use kmipkit::protocol::objects::{KeyBlock, ManagedObject};
use kmipkit::protocol::operations::DeactivateRequest;
use kmipkit::protocol::{Enumerated, Identifier};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, DeactivationReasonCode, Enumeration, Mask,
    ObjectType, QueryFunction, RecommendedCurve, ResultReason, RevocationReasonCode, State, Tag,
};
use kmipkit::transfer::{TransferOptions, transfer};
use kmipkit::{Client, Secret, Version, profiles};
use kmipkit_agility::{
    Capability, Guard, Inventory, InventoryCertificate, InventoryOptions, KeyError, MadeUnder,
    PUBLIC_SUFFIX, Policy, RenewOptions, RotateOptions, RulesToday, certificates,
    renew_certificate,
};
use serde_json::{Value, json};

use crate::connection::{Settings, guard};
use crate::server::every_page;
use crate::{Args, Done, FINDINGS, Failure, confirm, plain};

/// Runs the command of `args`.
pub fn run(args: &Args) -> Result<Done, Failure> {
    let offline = ["fips-state", "inspect", "policy validate"];
    if offline.contains(&args.command.path) {
        return match args.command.path {
            "fips-state" => Ok(fips_state()),
            "inspect" => inspect(args.operand()?),
            _ => validate(args.operand()?),
        };
    }
    let settings = Settings::read(args)?;
    if args.command.path == "config check" {
        return config_check(args, &settings);
    }
    if args.command.path == "run" {
        return run_program(args, &settings);
    }
    if args.command.path == "transfer" {
        return move_objects(args, &settings);
    }
    let (mut client, guard) = settings.connect(args)?;
    let client = &mut client;
    match args.command.path {
        "info" => info(client).map(|(json, text)| Done::ok(json, text)),
        "key create" => create(args, client, guard.as_ref()),
        "key list" => list(args, client),
        "key show" => {
            let id = Identifier::from(args.operand()?);
            let key = describe(client, &id)?;
            let text = line(&key);
            Ok(Done::ok(key, text))
        }
        "key activate" => {
            let id = args.operand()?;
            client.activate(id).send()?;
            Ok(Done::ok(
                json!({"id": id, "state": "Active"}),
                format!("{id}: Active\n"),
            ))
        }
        "key revoke" => revoke(args, client),
        "key destroy" => {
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
        "key rotate" => rotate(args, client),
        "key export" => export(args, client),
        "key byok" => byok(args, client),
        "key import" => import(args, client),
        "certificate expiring" => expiring(args, client),
        "certificate renew" => renew(args, client),
        "encrypt" | "decrypt" | "rewrap" => seal(args, client),
        "rewrap-all" => rewrap_all(args, client),
        "policy check" => check(args, client),
        "inventory" => match args.operands.first() {
            None => inventory(args, client, None),
            Some(path) => Err(Failure::Usage(format!(
                "inventory looks at no policies: kmipkit policy inventory {path}"
            ))),
        },
        "policy inventory" => inventory(args, client, Some(&policies(args)?)),
        "policy rotate" => rotate_due(args, client),
        other => unreachable!("{other} has no function"),
    }
}

/// What a variable of `kmipkit run` begins with when it names a secret.
const SECRET: &str = "kmip@";

/// Becomes the program of the command line, with the values of the secrets
/// its environment names in their place (docs/decisions/0057).
fn run_program(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let [program, arguments @ ..] = args.operands.as_slice() else {
        return Err(Failure::Usage(
            "run needs a program: kmipkit run -- PROGRAM [ARGUMENT...]".into(),
        ));
    };
    let mut command = std::process::Command::new(program);
    command.args(arguments);
    let named: Vec<(OsString, String)> = std::env::vars_os()
        .filter_map(|(variable, value)| {
            let reference = value.to_str()?.strip_prefix(SECRET)?.to_string();
            Some((variable, reference))
        })
        .collect();
    if let Some((variable, _)) = named.iter().find(|(name, _)| is_setting(name)) {
        return Err(Failure::Usage(format!(
            "{} says how to reach the KMS, so it cannot come from it",
            variable.display()
        )));
    }
    if !named.is_empty() {
        let (mut client, _) = settings.connect(args)?;
        for (variable, reference) in named {
            let at = |why: String, hint| {
                let variable = variable.display();
                Failure::Other(format!("{variable}: {SECRET}{reference}: {why}"), hint)
            };
            let value = secret(&mut client, &reference).map_err(|failure| match failure {
                Failure::Kmip(error) => {
                    at(error.to_string(), error.hint().map(|hint| hint.to_string()))
                }
                Failure::Usage(why) | Failure::Other(why, _) => at(why, None),
            })?;
            if value.contains('\0') {
                return Err(at("a variable cannot have a zero byte".into(), None));
            }
            command.env(&variable, value.as_str());
        }
    }
    let failed = |error: std::io::Error| Failure::Other(format!("{program}: {error}"), None);
    // In place of this program, so that signals and the exit status are its own.
    #[cfg(unix)]
    return Err(failed(std::os::unix::process::CommandExt::exec(
        &mut command,
    )));
    #[cfg(not(unix))]
    std::process::exit(command.status().map_err(failed)?.code().unwrap_or(1));
}

/// Whether a variable is of the connection. Windows does not look at the case
/// of their names.
fn is_setting(variable: &OsStr) -> bool {
    let name = variable.to_string_lossy();
    match cfg!(windows) {
        true => name.to_ascii_uppercase().starts_with("KMIP_"),
        false => name.starts_with("KMIP_"),
    }
}

/// The text of the one object `reference` leads to: `name=NAME`, or its
/// Unique Identifier.
fn secret(client: &mut Client, reference: &str) -> Result<Secret<String>, Failure> {
    let refused = |why: String| Failure::Other(why, None);
    let name = reference.strip_prefix("name=");
    if name.unwrap_or(reference).is_empty() {
        return Err(refused("it names no object: name=NAME or an ID".into()));
    }
    let mut candidates = match name {
        Some(name) => client.locate().name(name).send()?.unique_identifiers,
        None => vec![Identifier::from(reference)],
    };
    candidates.sort_by_key(ToString::to_string);
    candidates.dedup();
    let mut needed = vec![Tag::ObjectType, Tag::State];
    // Of one given by its identifier the Name is not looked at: it may be one
    // that cannot be read.
    needed.extend(name.map(|_| Tag::Name));
    let mut found = Vec::new();
    for id in candidates {
        let mut asked = client
            .get_attributes(&id)
            .unreadable_attributes(UnreadableAttributes::Keep);
        for tag in &needed {
            asked = asked.attribute(*tag);
        }
        let answer = match asked.send() {
            Err(kmipkit::Error::Server {
                reason:
                    Some(Enumerated::Known(
                        ResultReason::ItemNotFound
                        | ResultReason::ObjectNotFound
                        | ResultReason::ObjectDestroyed,
                    )),
                ..
            }) => continue,
            answer => answer?,
        };
        if (answer.unread_attributes.iter())
            .any(|unread| needed.iter().any(|tag| unread.tag == *tag))
        {
            return Err(refused(format!(
                "the KMS does not write the Object Type, the State or the Name of {id} as KMIP says"
            )));
        }
        let attributes = answer.attributes;
        let state = attributes.iter().find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        });
        let is = |of: State| state.is_some_and(|state| state == of);
        // A server may find more than was asked for.
        let has_name = name.is_none_or(|name| {
            attributes
                .iter()
                .any(|attribute| matches!(attribute, Attribute::Name(of) if of.value == name))
        });
        if has_name && !is(State::Destroyed) && !is(State::DestroyedCompromised) {
            let revoked = is(State::Deactivated) || is(State::Compromised);
            let kind = attributes.iter().find_map(|attribute| match attribute {
                Attribute::ObjectType(kind) => Some(*kind),
                _ => None,
            });
            found.push((id, state.filter(|_| revoked), kind));
        }
    }
    let wrong_type = |id: &Identifier, kind: &str| {
        refused(format!(
            "{id} is a {kind}: a variable takes a Secret Data, an Opaque Object or a certificate"
        ))
    };
    let id = match found.as_slice() {
        [] => {
            return Err(refused(
                "the KMS has no such object, or shows none to this client".into(),
            ));
        }
        [(id, Some(state), _)] => {
            return Err(refused(format!(
                "{id} is {state}: it is not to be used any more"
            )));
        }
        // A key is not even asked for.
        [(id, None, Some(kind))]
            if ![
                ObjectType::SecretData,
                ObjectType::OpaqueObject,
                ObjectType::Certificate,
            ]
            .iter()
            .any(|takes| kind == takes) =>
        {
            return Err(wrong_type(id, &kind.to_string()));
        }
        [(id, None, _)] => id,
        several => {
            let ids: Vec<String> = several.iter().map(|(id, ..)| id.to_string()).collect();
            return Err(refused(format!(
                "{} objects of the KMS have that name: {}",
                ids.len(),
                ids.join(", ")
            )));
        }
    };
    let object = client.get(id).send()?.object;
    let pem;
    let bytes: &[u8] = match &object {
        ManagedObject::SecretData(_) => object
            .key_bytes()
            .ok_or_else(|| refused(format!("{id}: the server gave no value in the clear")))?,
        ManagedObject::OpaqueObject(opaque) => &opaque.opaque_data_value,
        ManagedObject::Certificate(certificate) => {
            pem = openssl::x509::X509::from_der(&certificate.certificate_value)
                .and_then(|certificate| certificate.to_pem())
                .map_err(|_| refused(format!("{id} is a certificate that is not X.509")))?;
            &pem
        }
        other => return Err(wrong_type(id, other.object_type().name())),
    };
    match std::str::from_utf8(bytes) {
        Ok("") => Err(refused(format!("{id} is empty"))),
        Ok(text) => Ok(Secret::new(text.to_string())),
        Err(_) => Err(refused(format!("{id} is not text in UTF-8"))),
    }
}

/// An enumeration's value by its name, without minding case, spaces or
/// hyphens: `pre-active` is *Pre-Active*.
fn named<T: Enumeration>(what: &str, text: &str) -> Result<T, Failure> {
    let plain = |text: &str| {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    T::ENTRIES
        .iter()
        .find(|entry| plain(entry.name) == plain(text))
        .map(|entry| entry.item)
        .ok_or_else(|| Failure::Usage(format!("--{what} {text}: not a value KMIP has")))
}

/// The words of `--usage`, and their halves for the public key of a pair.
const USAGES: &[(&str, CryptographicUsageMask, CryptographicUsageMask)] = &[
    (
        "encrypt",
        CryptographicUsageMask::ENCRYPT,
        CryptographicUsageMask::DECRYPT,
    ),
    (
        "decrypt",
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    ),
    (
        "sign",
        CryptographicUsageMask::SIGN,
        CryptographicUsageMask::VERIFY,
    ),
    (
        "verify",
        CryptographicUsageMask::VERIFY,
        CryptographicUsageMask::SIGN,
    ),
    (
        "wrap",
        CryptographicUsageMask::WRAP_KEY,
        CryptographicUsageMask::UNWRAP_KEY,
    ),
    (
        "unwrap",
        CryptographicUsageMask::UNWRAP_KEY,
        CryptographicUsageMask::WRAP_KEY,
    ),
];

/// The mask of `--usage`, and for a pair that of its public key.
fn usage(
    args: &Args,
    default: &str,
) -> Result<(CryptographicUsageMask, CryptographicUsageMask), Failure> {
    let (mut own, mut other) = (
        CryptographicUsageMask::empty(),
        CryptographicUsageMask::empty(),
    );
    for word in args
        .value("usage")
        .unwrap_or(default)
        .split(',')
        .map(str::trim)
    {
        let (_, mask, half) = USAGES
            .iter()
            .find(|(name, ..)| *name == word)
            .ok_or_else(|| {
                Failure::Usage(format!(
                    "--usage {word}: encrypt, decrypt, sign, verify, wrap or unwrap"
                ))
            })?;
        own = CryptographicUsageMask::from_bits(own.bits() | mask.bits());
        other = CryptographicUsageMask::from_bits(other.bits() | half.bits());
    }
    Ok((own, other))
}

/// The algorithms that make a key pair.
fn is_pair(algorithm: CryptographicAlgorithm) -> bool {
    use CryptographicAlgorithm as A;
    matches!(algorithm, A::Rsa | A::Ec | A::Ecdsa | A::Ecdh | A::Dsa)
}

/// Refuses the other algorithms of key pairs: neither a symmetric key is made
/// of them, nor a pair, whose length or curve this command does not know.
fn not_other_pair(algorithm: CryptographicAlgorithm) -> Result<(), Failure> {
    use CryptographicAlgorithm as A;
    let name = algorithm.name();
    if matches!(
        algorithm,
        A::Dh
            | A::Ecmqv
            | A::Ed25519
            | A::Ed448
            | A::X25519
            | A::X448
            | A::Sm2
            | A::GostR34_10_2012
            | A::Xmss
            | A::Sphincs256
            | A::McEliece
            | A::McEliece6960119
            | A::McEliece8192128
            | A::X25519mlkem768
            | A::Secp256r1mlkem768
    ) || name.contains("-DSA-")
        || name.starts_with("ML-KEM-")
    {
        return Err(Failure::Usage(format!(
            "--algorithm {name}: it is of key pairs, and those made here are RSA, EC, ECDSA, ECDH and DSA; a recipe of a policy (--recipe) says the others"
        )));
    }
    Ok(())
}

/// The curve of NIST a length is of. A server that is given only the length
/// chooses: Cosmian KMS 5.30.0 makes 256 bits a Curve25519 pair, which does not
/// sign.
fn curve(algorithm: CryptographicAlgorithm, length: i32) -> Option<RecommendedCurve> {
    use CryptographicAlgorithm as A;
    match (algorithm, length) {
        (A::Ec | A::Ecdsa | A::Ecdh, 256) => Some(RecommendedCurve::P256),
        (A::Ec | A::Ecdsa | A::Ecdh, 384) => Some(RecommendedCurve::P384),
        (A::Ec | A::Ecdsa | A::Ecdh, 521) => Some(RecommendedCurve::P521),
        _ => None,
    }
}

fn create(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let (ids, pair) = if let Some(recipe) = args.value("recipe") {
        let guard = guard
            .ok_or_else(|| Failure::Usage("--recipe is of the policies of --policy".into()))?;
        let name = args
            .value("name")
            .ok_or_else(|| Failure::Usage("--recipe needs --name".into()))?;
        let created = guard.create_key(client, recipe, name)?;
        let pair = created.public_key.is_some();
        (
            [Some(created.unique_identifier), created.public_key]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
            pair,
        )
    } else {
        let algorithm: CryptographicAlgorithm =
            named("algorithm", args.value("algorithm").unwrap_or("AES"))?;
        let length = match args.value("length") {
            Some(text) => text
                .parse()
                .ok()
                .filter(|bits| *bits > 0)
                .ok_or_else(|| Failure::Usage(format!("--length {text}: a number of bits")))?,
            None if algorithm == CryptographicAlgorithm::Rsa => 3072,
            None => 256,
        };
        let pair = is_pair(algorithm);
        not_other_pair(algorithm)?;
        let (own, public) = usage(args, if pair { "sign" } else { "encrypt,decrypt" })?;
        let mut common = Vec::new();
        let name = |name: String| Attribute::Name(kmipkit::protocol::attributes::Name::new(name));
        if let Some(group) = args.value("group") {
            common.push(Attribute::ObjectGroup(group.into()));
        }
        if let Some(curve) = curve(algorithm, length) {
            let domain = CryptographicDomainParameters::curve(curve);
            common.push(Attribute::CryptographicDomainParameters(domain));
        }
        if pair {
            let mut call = client.create_key_pair(algorithm, length).usage(own, public);
            for attribute in common {
                call = call.attribute(attribute);
            }
            // Names are unique in a server (KMIP 2.1 §4.32), so each key has its
            // own: those that a recipe gives.
            if let Some(own) = args.value("name") {
                call = call
                    .private_key_attribute(name(own.into()))
                    .public_key_attribute(name(format!("{own}{PUBLIC_SUFFIX}")));
            }
            let made = call.send()?;
            (
                vec![
                    made.private_key_unique_identifier,
                    made.public_key_unique_identifier,
                ],
                true,
            )
        } else {
            let mut call = client.create_symmetric_key(algorithm, length).usage(own);
            if let Some(own) = args.value("name") {
                call = call.attribute(name(own.into()));
            }
            for attribute in common {
                call = call.attribute(attribute);
            }
            (vec![call.send()?.unique_identifier], false)
        }
    };
    if args.on("activate") {
        for id in &ids {
            client.activate(id).send().map_err(|error| {
                Failure::Other(
                    format!("{id} was created and is not active: {error}"),
                    Some(format!(
                        "kmipkit key activate {id}, or kmipkit key destroy {id}"
                    )),
                )
            })?;
        }
    }
    let activated = args.on("activate");
    let state = if activated { "Active" } else { "Pre-Active" };
    Ok(if pair {
        Done::ok(
            json!({"private_key": ids[0].to_string(), "public_key": ids[1].to_string(), "activated": activated}),
            format!(
                "private key {} and public key {} ({state})\n",
                ids[0], ids[1]
            ),
        )
    } else {
        Done::ok(
            json!({"id": ids[0].to_string(), "activated": activated}),
            format!("{} ({state})\n", ids[0]),
        )
    })
}

/// The attributes a key is listed with.
const SHOWN: [Tag; 7] = [
    Tag::ObjectType,
    Tag::Name,
    Tag::State,
    Tag::CryptographicAlgorithm,
    Tag::CryptographicLength,
    Tag::CryptographicUsageMask,
    Tag::ObjectGroup,
];

/// What a key is listed with in `version`: KMIP 3.0 has no Object Group.
fn shown(version: Version) -> impl Iterator<Item = Tag> {
    SHOWN
        .into_iter()
        .filter(move |tag| *tag != Tag::ObjectGroup || version < Version::V3_0)
}

/// A key as `--json` gives it: never its material.
fn describe(client: &mut Client, id: &Identifier) -> Result<Value, Failure> {
    let version = client.version();
    let mut call = client.get_attributes(id);
    for tag in shown(version) {
        call = call.attribute(tag);
    }
    let read = call.send()?;
    let mut key = json!({"id": id.to_string(), "type": null, "names": [], "state": null,
        "algorithm": null, "length": null, "usage": [], "group": null});
    for attribute in read.attributes {
        match attribute {
            Attribute::ObjectType(kind) => key["type"] = json!(kind.to_string()),
            Attribute::Name(name) => key["names"]
                .as_array_mut()
                .expect("names")
                .push(json!(name.value)),
            Attribute::State(state) => key["state"] = json!(state.to_string()),
            Attribute::CryptographicAlgorithm(algorithm) => {
                key["algorithm"] = json!(algorithm.to_string())
            }
            Attribute::CryptographicLength(length) => key["length"] = json!(length),
            Attribute::CryptographicUsageMask(mask) => {
                key["usage"] = mask.flags().map(|entry| json!(entry.name)).collect();
            }
            Attribute::ObjectGroup(group) => key["group"] = json!(group),
            _ => {}
        }
    }
    Ok(key)
}

/// One line for people of a key from [`describe`].
fn line(key: &Value) -> String {
    let text = |name: &str| key[name].as_str().unwrap_or("-").to_string();
    let names: Vec<&str> = key["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    crate::plain(&format!(
        "{}  {}  {} {}  {}  {}",
        text("id"),
        text("type"),
        text("algorithm"),
        key["length"]
            .as_i64()
            .map_or("-".into(), |length| length.to_string()),
        text("state"),
        if names.is_empty() {
            "-".into()
        } else {
            names.join(",")
        }
    ))
    .replace('\n', "\\n")
        + "\n"
}

/// The number a flag gives, which is not negative.
fn number(args: &Args, flag: &str, what: &str) -> Result<Option<u32>, Failure> {
    args.value(flag)
        .map(|text| {
            text.parse()
                .map_err(|_| Failure::Usage(format!("--{flag} {text}: {what}")))
        })
        .transpose()
}

fn list(args: &Args, client: &mut Client) -> Result<Done, Failure> {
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
    let (found, more) = every_page(limit, |received| {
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
        Ok::<_, Failure>((uids.collect(), page.located_items))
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
            Some(error) => format!("{id}  (its attributes could not be read: {error})\n"),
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

fn revoke(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let id = Identifier::from(args.operand()?);
    let reason = args.value("reason").ok_or_else(|| {
        Failure::Usage("key revoke needs --reason (kmipkit key revoke --help)".into())
    })?;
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

fn rotate(args: &Args, client: &mut Client) -> Result<Done, Failure> {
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
            format!("{id} is replaced by the private key {private} and the public key {public}\n"),
        ))
    } else if kind == "Public Key" {
        Err(Failure::Usage(format!(
            "{id} is a public key: rotate the private key of its pair"
        )))
    } else {
        let new = client.re_key(&id).send()?.unique_identifier;
        Ok(Done::ok(
            json!({"replaced": id.to_string(), "id": new.to_string()}),
            format!("{id} is replaced by {new}\n"),
        ))
    }
}

/// A new file only its owner can read (on Unix); an existing one is not
/// overwritten.
/// Said of a file written for its owner alone: on Windows it gets the
/// permissions of its folder (docs/cli.md).
const OWNER_ONLY: &str = if cfg!(unix) {
    " (only you can read it)"
} else {
    ""
};

fn owner_file(path: &str) -> Result<std::fs::File, Failure> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).map_err(|error| {
        Failure::Other(
            format!("{path}: {error}"),
            Some("--out names a file that does not exist yet".into()),
        )
    })
}

/// Writes the new `file`, of `path`, whole; or removes it.
fn fill(mut file: std::fs::File, path: &str, bytes: &[u8]) -> Result<(), Failure> {
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            let _ = std::fs::remove_file(path);
            Failure::Other(format!("{path}: {error}"), None)
        })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn export(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let id = args.operand()?;
    let (out, show) = (args.value("out"), args.on("show"));
    if out.is_none() && !show {
        return Err(Failure::Usage(
            "key export writes to --out FILE; to the terminal only with --show".into(),
        ));
    }
    let got = client.get(id).send()?;
    let bytes = got.object.key_bytes().ok_or_else(|| {
        Failure::Other(
            format!("{id}: the server gave no key material in the clear"),
            None,
        )
    })?;
    // After the server answered: a refusal leaves no empty file behind.
    let file = out.map(owner_file).transpose()?;
    let mut json = json!({"id": id, "file": out, "bytes": bytes.len()});
    let mut text = String::new();
    if let (Some(file), Some(path)) = (file, out) {
        fill(file, path, bytes)?;
        text.push_str(&format!(
            "{id}: {} bytes written to {path}{OWNER_ONLY}\n",
            bytes.len()
        ));
    }
    if show {
        json["key_hex"] = json!(hex(bytes));
        text.push_str(&format!("{}\n", hex(bytes)));
    }
    Ok(Done::ok(json, text))
}

fn byok(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let id = args.operand()?;
    let needed = |name: &str| {
        args.value(name)
            .ok_or_else(|| Failure::Usage(format!("key byok needs --{name}")))
    };
    let (name, wrapping_key, out) = (needed("cloud")?, needed("wrapping-key")?, needed("out")?);
    let cloud = match name {
        "aws" => Cloud::Aws,
        "azure" => Cloud::Azure {
            kek_id: needed("kek-id")?,
        },
        "google" => Cloud::Google,
        other => {
            return Err(Failure::Usage(format!(
                "--cloud is aws, azure or google, not {other}"
            )));
        }
    };
    if name != "azure" && args.value("kek-id").is_some() {
        return Err(Failure::Usage("--kek-id is only for azure".into()));
    }
    let public = std::fs::read(wrapping_key)
        .map_err(|error| Failure::Other(format!("{wrapping_key}: {error}"), None))?;
    // Before the server does anything.
    let file = owner_file(out)?;
    let wrapped = byok::wrap(client, id, cloud, &public).inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })?;
    fill(file, out, &wrapped)?;
    Ok(Done::ok(
        json!({"id": id, "cloud": name, "file": out, "bytes": wrapped.len()}),
        format!("{id}: wrapped for {name} in {out}\n"),
    ))
}

fn import(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let path = args.operand()?;
    let algorithm: CryptographicAlgorithm =
        named("algorithm", args.value("algorithm").unwrap_or("AES"))?;
    if is_pair(algorithm) {
        return Err(Failure::Usage(
            "key import takes symmetric keys, as raw bytes".into(),
        ));
    }
    not_other_pair(algorithm)?;
    let bytes =
        std::fs::read(path).map_err(|error| Failure::Other(format!("{path}: {error}"), None))?;
    let length =
        i32::try_from(bytes.len() * 8).map_err(|_| Failure::Usage(format!("{path}: too long")))?;
    let (mask, _) = usage(args, "encrypt,decrypt")?;
    let mut call = client
        .register(ManagedObject::SymmetricKey(KeyBlock::raw(
            bytes, algorithm, length,
        )))
        .attribute(Attribute::CryptographicUsageMask(mask));
    if let Some(name) = args.value("name") {
        call = call.name(name);
    }
    let id = call.send()?.unique_identifier;
    if args.on("activate") {
        client.activate(&id).send()?;
    }
    Ok(Done::ok(
        json!({"id": id.to_string(), "activated": args.on("activate")}),
        format!("{id}: registered from {path}\n"),
    ))
}

fn seal(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let source = args.operand()?;
    let context = args.value("context").unwrap_or_default().as_bytes();
    let required = |name: &str| {
        args.value(name).ok_or_else(|| {
            Failure::Usage(format!(
                "{} needs --{name} (kmipkit {} --help)",
                args.command.path, args.command.path
            ))
        })
    };
    match args.command.path {
        "encrypt" => {
            let (key, out) = (required("key-id")?, required("out")?);
            let suite = match args.value("suite") {
                None | Some("1") => 1,
                Some("2") => 2,
                Some(other) => {
                    return Err(Failure::Usage(format!("--suite {other}: it is 1 or 2")));
                }
            };
            Envelope::new(key)
                .suite(suite)
                .seal_file(client, source, out, context)?;
            Ok(Done::ok(
                json!({"file": source, "out": out, "key": key}),
                format!("{source} sealed with {key} into {out}\n"),
            ))
        }
        "decrypt" => {
            let (out, show) = (args.value("out"), args.on("show"));
            if show && out.is_none() && args.on("json") {
                return Err(Failure::Usage(
                    "decrypt --show prints the plaintext as it is, not JSON: leave out --json, or write to --out FILE"
                        .into(),
                ));
            }
            let info = envelope::info_file(source)?;
            let envelope = match args.value("key-id") {
                Some(key) => Envelope::new(key),
                None => Envelope::new(info.key.clone()).accept_any_key(),
            };
            match (out, show) {
                (Some(out), _) => {
                    envelope.open_file(client, source, out, context)?;
                    if show {
                        eprintln!(
                            "kmipkit: --show does nothing with --out: the plaintext is only in {out}"
                        );
                    }
                    Ok(Done::ok(
                        json!({"file": source, "out": out, "key": info.key}),
                        format!("{source} opened with {} into {out}{OWNER_ONLY}\n", info.key),
                    ))
                }
                (None, true) => {
                    let sealed = std::fs::read(source)
                        .map_err(|error| Failure::Other(format!("{source}: {error}"), None))?;
                    let opened = envelope.open(client, &sealed, context)?;
                    let mut out = std::io::stdout().lock();
                    out.write_all(&opened)
                        .map_err(|error| Failure::Other(error.to_string(), None))?;
                    Ok(Done::ok(Value::Null, ""))
                }
                (None, false) => Err(Failure::Usage(
                    "decrypt writes to --out FILE; to the terminal only with --show".into(),
                )),
            }
        }
        _ => {
            let to = required("to")?;
            let out = args.value("out").unwrap_or(source);
            let info = envelope::info_file(source)?;
            Envelope::new(info.key.clone())
                .accept_any_key()
                .rewrap_file(client, source, out, to)?;
            Ok(Done::ok(
                json!({"file": source, "out": out, "from": info.key, "to": to}),
                format!(
                    "{out}: its data key is now encrypted with {to} (was {})\n",
                    info.key
                ),
            ))
        }
    }
}

fn rewrap_all(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let required = |name: &str| {
        args.value(name).ok_or_else(|| {
            Failure::Usage(format!(
                "rewrap-all needs --{name} (kmipkit rewrap-all --help)"
            ))
        })
    };
    let (to, from) = (required("to")?, required("from")?);
    if args.operands.is_empty() {
        return Err(Failure::Usage(
            "rewrap-all takes PATH...: the sealed files, or folders of them".into(),
        ));
    }
    let (mut files, mut links) = (Vec::new(), Vec::new());
    for operand in &args.operands {
        walk(Path::new(operand), &mut files, &mut links)?;
    }
    // A link to what another PATH covers leaves nothing behind.
    let covered: Vec<_> = args
        .operands
        .iter()
        .filter_map(|operand| Path::new(operand).canonicalize().ok())
        .collect();
    links.retain(|link| {
        !link
            .canonicalize()
            .is_ok_and(|file| covered.iter().any(|path| file.starts_with(path)))
    });
    let report = Envelope::new(to).accept(from).rewrap_files(client, &files);
    let mut text = format!(
        "{} rewrapped, {} already under {to}, {} failed, {} links left out\n",
        report.rewrapped,
        report.already,
        report.failed.len(),
        links.len()
    );
    let mut failed = Vec::new();
    for (file, error) in &report.failed {
        let kind = error.kind().to_string();
        text.push_str(&format!("{}: ({kind}) {error}\n", file.display()));
        failed.push(
            json!({"file": file.display().to_string(), "kind": kind, "message": error.to_string()}),
        );
    }
    let links: Vec<_> = links
        .iter()
        .map(|link| link.display().to_string())
        .collect();
    for link in &links {
        text.push_str(&format!(
            "{link}: a link, left out: give what it points to as a PATH too\n"
        ));
    }
    Ok(Done {
        json: json!({"to": to, "from": from, "rewrapped": report.rewrapped,
            "already": report.already, "failed": failed, "links_left_out": links}),
        text,
        code: if failed.is_empty() && links.is_empty() {
            crate::OK
        } else {
            crate::FAILED
        },
    })
}

fn move_objects(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let name = args.operand()?;
    let journal = args
        .value("journal")
        .ok_or_else(|| Failure::Usage("transfer needs --journal FILE".into()))?;
    let mut options = TransferOptions::new()
        .dry_run(args.on("dry-run"))
        .allow_clear_material(args.on("allow-clear-material"))
        .register_only(args.on("register-only"))
        .check_use(args.on("check-use"));
    match (
        args.value("wrapping-key-from"),
        args.value("wrapping-key-to"),
    ) {
        (Some(from), Some(to)) => options = options.wrapping_key(from, to),
        (None, None) => {}
        _ => {
            return Err(Failure::Usage(
                "--wrapping-key-from and --wrapping-key-to go together".into(),
            ));
        }
    }
    if let Some(list) = args.value("only") {
        let ids: Vec<&str> = list.split(',').map(str::trim).collect();
        if ids.contains(&"") {
            return Err(Failure::Usage(format!("--only {list}: ID,ID...")));
        }
        options = options.only(ids);
    }
    let target = Settings::target(args)?;
    if settings.is_same_server(&target) {
        return Err(Failure::Usage(
            "both servers are the same one: --server and --to-server".into(),
        ));
    }
    // It is written over in each run, but not over a file that is another thing.
    let header = "source_id,target_id,";
    if let Some(table) = args.value("table")
        && Path::new(table).exists()
        // Also of one that a full disk left short.
        && !std::fs::read(table).is_ok_and(|old| {
            old.starts_with(header.as_bytes()) || header.as_bytes().starts_with(&old)
        })
    {
        return Err(Failure::Other(
            format!("{table}: it exists and is not a table of identifiers"),
            Some("--table names a new file, or that of an earlier run".into()),
        ));
    }
    let (mut source, _) = settings.connect(args)?;
    let (mut target, _) = target.connect(args)?;
    let report = transfer(&mut source, &mut target, name, Path::new(journal), &options)?;
    let mut text = report.to_text();
    let mut json: Value = serde_json::from_str(&report.to_json()).expect("the report is JSON");
    let mut complete = report.is_complete();
    // A rehearsal has no new identifiers, and the table may have those of a run.
    if let Some(table) = args.value("table").filter(|_| !args.on("dry-run")) {
        // What was done is told, also if this fails.
        match std::fs::write(table, report.to_csv()) {
            Ok(()) => text.push_str(&format!("\nidentifiers written to {table}\n")),
            Err(error) => {
                complete = false;
                let why = format!("{table}: {error}: run it again, nothing is moved twice");
                eprintln!("kmipkit: {}", plain(&why));
                json["complete"] = false.into();
                if let Some(notes) = json["notes"].as_array_mut() {
                    notes.push(why.into());
                }
            }
        }
    }
    Ok(Done {
        json,
        text,
        code: if complete { crate::OK } else { crate::FAILED },
    })
}

/// The files of `path`: itself, or those of the folder, walked, sorted,
/// without what a stopped run left half written. The links inside a folder
/// are not followed (they may lead anywhere, even back): they go to `links`.
fn walk(path: &Path, files: &mut Vec<PathBuf>, links: &mut Vec<PathBuf>) -> Result<(), Failure> {
    if !path.is_dir() {
        files.push(path.to_path_buf());
        return Ok(());
    }
    let failed =
        |error: std::io::Error| Failure::Other(format!("{}: {error}", path.display()), None);
    let mut entries: Vec<_> = std::fs::read_dir(path)
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let kind = entry.file_type().map_err(failed)?;
        let file = entry.path();
        if kind.is_dir() {
            walk(&file, files, links)?;
        } else if kind.is_symlink() {
            links.push(file);
        } else if kind.is_file() && !unfinished(&file) {
            files.push(file);
        }
    }
    Ok(())
}

/// Whether it is the hidden file the envelope writes beside its target and
/// renames at the end (`.NAME.kmipkit-<16 hexadecimal digits>.tmp`): there is
/// one if the program was stopped before.
fn unfinished(file: &Path) -> bool {
    file.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| name.strip_prefix('.')?.strip_suffix(".tmp"))
        .and_then(|name| name.rsplit_once(".kmipkit-"))
        .is_some_and(|(_, random)| {
            random.len() == 16 && random.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

/// `fips-state`: what OpenSSL says of its FIPS module.
fn fips_state() -> Done {
    let state = kmipkit::fips_state();
    let yes = |answer| if answer { "yes" } else { "no" };
    let module = match (&state.provider_name, &state.provider_version) {
        (Some(name), Some(version)) => format!("yes, {name} {version}"),
        _ => yes(state.provider_loaded).into(),
    };
    Done::ok(
        json!({"in_use": state.in_use, "openssl_version": state.openssl_version,
            "fips_by_default": state.fips_by_default, "provider_loaded": state.provider_loaded,
            "provider_name": state.provider_name, "provider_version": state.provider_version}),
        format!(
            "FIPS module in use: {}\nOpenSSL: {}\nfips=yes in the default properties: {}\n\
             provider \"fips\" loaded: {module}\n",
            yes(state.in_use),
            state.openssl_version,
            yes(state.fips_by_default),
        ),
    )
}

fn inspect(path: &str) -> Result<Done, Failure> {
    let info = envelope::info_file(path)?;
    Ok(Done::ok(
        json!({"file": path, "key": info.key, "segment_size": info.segment_size, "header_size": info.header_size,
            "sealed_size": info.sealed_size, "plaintext_size": info.plaintext_size}),
        format!(
            "{path}: sealed with the KMS key {} (as the file says, not yet verified)\n\
             segments of {} bytes; {} bytes sealed, {} bytes of plaintext\n",
            info.key, info.segment_size, info.sealed_size, info.plaintext_size
        ),
    ))
}

fn validate(path: &str) -> Result<Done, Failure> {
    let folder = Path::new(path);
    let problems: Vec<Value> = if folder.join(kmipkit_agility::CLIENTS_FILE).exists() {
        // The folder of a central server: the crate checks it whole.
        kmipkit_agility::validate(path, None, &[], None)
            .into_iter()
            .map(|text| json!({"file": null, "line": null, "column": null, "message": text}))
            .collect()
    } else if folder.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(folder)
            .map_err(|error| Failure::Other(format!("{path}: {error}"), None))?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|file| {
                file.extension()
                    .is_some_and(|extension| extension == "yaml" || extension == "yml")
            })
            .collect();
        files.sort();
        let mut problems = Vec::new();
        for file in files {
            problems.extend(problem_of(&file.display().to_string())?);
        }
        problems
    } else {
        problem_of(path)?.into_iter().collect()
    };
    let mut text = String::new();
    for problem in &problems {
        text.push_str(&format!(
            "{}\n",
            problem["message"].as_str().unwrap_or_default()
        ));
    }
    let valid = problems.is_empty();
    if valid {
        text.push_str(&format!("{path}: valid\n"));
    }
    Ok(Done {
        json: json!({"path": path, "valid": valid, "problems": problems}),
        text,
        code: if valid { crate::OK } else { FINDINGS },
    })
}

/// The problem of one policy file, if it has one.
fn problem_of(path: &str) -> Result<Option<Value>, Failure> {
    match Policy::from_file(path) {
        Ok(_) => Ok(None),
        Err(kmipkit_agility::PolicyError::Invalid(problem)) => Ok(Some(json!({
            "file": path,
            "line": (problem.line > 0).then_some(problem.line),
            "column": (problem.column > 0).then_some(problem.column),
            "message": format!("{path}:{}:{}: {problem}", problem.line, problem.column)
        }))),
        Err(error) => Err(Failure::Other(format!("{path}: {error}"), None)),
    }
}

/// The policies of the operand.
fn policies(args: &Args) -> Result<Guard, Failure> {
    guard(args.operand()?)
}

fn check(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let guard = policies(args)?;
    let mut reports = Vec::new();
    let mut text = String::new();
    let mut cannot = false;
    for policy in guard.policies() {
        let report = policy.check(client)?;
        text.push_str(&format!("policy {} {}:\n", policy.name(), policy.version()));
        for recipe in &report.recipes {
            cannot |= recipe.can != Capability::Yes;
            text.push_str(&format!(
                "  {}: {} ({})\n",
                recipe.recipe, recipe.can, recipe.why
            ));
        }
        let mut value: Value = serde_json::from_str(&report.to_json()).expect("the crate's JSON");
        value["policy"] = json!(policy.name());
        reports.push(value);
    }
    Ok(Done {
        json: json!({"policies": reports}),
        text,
        code: if cannot { FINDINGS } else { crate::OK },
    })
}

/// The keys of an inventory as `--json` writes them, and whether any breaks
/// the policies, of which nothing is said if there were none.
fn listed(inventory: &Inventory) -> (Vec<Value>, bool) {
    let mut broken = false;
    let keys = inventory
        .keys
        .iter()
        .map(|key| {
            let mut json = json!({"id": key.unique_identifier.to_string(), "type": key.object_type.name(), "names": key.names,
                "state": key.state.map(Enumeration::name), "algorithm": key.algorithm.map(|a| a.to_string()),
                "length": key.length, "quantum_safe": key.quantum_safe, "error": key.error});
            if key.made_under == MadeUnder::NotAsked {
                return json;
            }
            let (today, why) = match &key.today {
                RulesToday::Allowed => ("allowed", None),
                RulesToday::Refused { message, .. } => {
                    broken = true;
                    ("refused", Some(message.clone()))
                }
                RulesToday::Unknown(why) => ("unknown", Some(why.clone())),
                _ => ("unknown", None),
            };
            let made_under = match key.made_under {
                MadeUnder::InForce => "in-force",
                MadeUnder::Other => "other",
                MadeUnder::Unmarked => "unmarked",
                _ => "unknown",
            };
            json["made_under"] = json!(made_under);
            json["recipe"] = json!(key.recipe);
            json["today"] = json!(today);
            json["why"] = json!(why);
            json["due"] = json!(key.due);
            json
        })
        .collect();
    (keys, broken)
}

const NOT_COMPLETE: &str = "the server has keys that are not listed: the inventory is not complete";

/// `inventory`, or, with the policies of `guard`, `policy inventory`.
fn inventory(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let format = args.value("format").unwrap_or("text");
    if !["text", "json", "csv", "cbom"].contains(&format) {
        return Err(Failure::Usage(format!(
            "--format {format}: text, json, csv or cbom"
        )));
    }
    if args.on("certificates") && format != "cbom" {
        return Err(Failure::Usage(
            "--certificates is for --format cbom; kmipkit certificate expiring --json lists them"
                .into(),
        ));
    }
    let options = InventoryOptions::default();
    let inventory = match guard {
        Some(guard) => guard.inventory(client, options)?,
        None => kmipkit_agility::inventory(client, options)?,
    };
    let (keys, broken) = listed(&inventory);
    let code = if broken { FINDINGS } else { crate::OK };
    if format == "cbom" {
        let cbom = if args.on("certificates") {
            // A CBOM has their dates, and not which end within a time.
            let found = certificates(client, std::time::Duration::ZERO, options)?;
            inventory.cbom_with(&found)
        } else {
            inventory.cbom()
        };
        let json =
            serde_json::from_str(&cbom).map_err(|error| Failure::Other(error.to_string(), None))?;
        return Ok(Done {
            json,
            text: String::new(),
            code,
        });
    }
    if format == "csv" {
        if !inventory.complete {
            eprintln!("kmipkit: warning: {NOT_COMPLETE}");
        }
        return Ok(Done {
            json: Value::Null,
            // The terminal gets LF: `plain` would show a CR as `\r`.
            text: inventory.csv().replace("\r\n", "\n"),
            code,
        });
    }
    let yes_no = |value: &Value| {
        value
            .as_bool()
            .map_or("unknown", |yes| if yes { "yes" } else { "no" })
    };
    let mut text = String::new();
    for key in &keys {
        if guard.is_none() {
            let why = key["error"].as_str();
            let why = why.map(|why| format!("  not read: {}", why.replace('\n', "\\n")));
            text.push_str(&format!(
                "{}  quantum-safe: {}{}\n",
                line(key).trim_end(),
                yes_no(&key["quantum_safe"]),
                why.unwrap_or_default()
            ));
            continue;
        }
        let names: Vec<&str> = key["names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        // What the server says (an identifier, a name) does not end the line.
        let one = format!(
            "{}  {}  made under: {}  today: {}{}  due: {}",
            key["id"].as_str().unwrap_or_default(),
            if names.is_empty() {
                "-".into()
            } else {
                names.join(",")
            },
            key["made_under"].as_str().unwrap_or_default(),
            key["today"].as_str().unwrap_or_default(),
            key["why"]
                .as_str()
                .map(|why| format!(" ({why})"))
                .unwrap_or_default(),
            yes_no(&key["due"]),
        );
        text.push_str(&(one.replace('\n', "\\n") + "\n"));
    }
    if !inventory.complete {
        text.push_str(&format!("{NOT_COMPLETE}\n"));
    }
    let mut json = json!({"keys": keys, "complete": inventory.complete});
    if guard.is_some() {
        json["broken"] = json!(broken);
    }
    Ok(Done { json, text, code })
}

fn rotate_due(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let guard = policies(args)?;
    let (keys, _) = listed(&guard.inventory(client, InventoryOptions::default())?);
    let due: Vec<(String, String, String)> = keys
        .iter()
        .filter(|key| key["due"] == json!(true))
        .filter_map(|key| {
            Some((
                key["id"].as_str()?.to_string(),
                key["names"][0].as_str()?.to_string(),
                key["recipe"].as_str()?.to_string(),
            ))
        })
        .collect();
    // A recipe rotates a key by its Name: one without it is said, not skipped.
    let unnamed: Vec<&str> = keys
        .iter()
        .filter(|key| key["due"] == json!(true) && !key["names"][0].is_string())
        .filter_map(|key| key["id"].as_str())
        .collect();
    let mut text: String = due
        .iter()
        .map(|(id, name, recipe)| format!("due: {name} ({id}), recipe {recipe}\n"))
        .collect();
    for id in &unnamed {
        text.push_str(&format!("due, not rotated: {id} has no Name\n"));
    }
    let code = |failed: bool| {
        if failed || !unnamed.is_empty() {
            crate::FAILED
        } else {
            crate::OK
        }
    };
    let listed: Vec<Value> = due
        .iter()
        .map(|(id, name, recipe)| json!({"id": id, "name": name, "recipe": recipe}))
        .collect();
    if due.is_empty() || args.on("dry-run") {
        if due.is_empty() && unnamed.is_empty() {
            text.push_str("no key is due\n");
        }
        return Ok(Done {
            json: json!({"due": listed, "unnamed": unnamed, "rotated": []}),
            text,
            code: code(false),
        });
    }
    confirm(
        args,
        &format!("{text}This rotates the {} keys above.", due.len()),
    )?;
    let mut rotated = Vec::new();
    let mut failed = false;
    for (id, name, recipe) in &due {
        match guard.rotate(client, recipe, name, RotateOptions::default()) {
            Ok(done) => {
                let problems: Vec<String> = done.problems.iter().map(ToString::to_string).collect();
                text.push_str(&format!(
                    "rotated {name}: {id} -> {}\n",
                    done.created.unique_identifier
                ));
                for problem in &problems {
                    text.push_str(&format!("  problem: {problem}\n"));
                }
                rotated.push(json!({"name": name, "replaced": id, "id": done.created.unique_identifier.to_string(), "problems": problems}));
            }
            Err(error) => {
                failed = true;
                text.push_str(&format!("not rotated {name}: {error}\n"));
                rotated.push(json!({"name": name, "replaced": id, "error": error.to_string()}));
            }
        }
    }
    Ok(Done {
        json: json!({"due": listed, "unnamed": unnamed, "rotated": rotated}),
        text,
        code: code(failed),
    })
}

fn certificate_json(one: &InventoryCertificate) -> Value {
    json!({"id": one.unique_identifier.to_string(), "names": one.names,
        "state": one.state.map(Enumeration::name), "subject": one.subject,
        "alternative_names": one.alternative_names, "issuer": one.issuer,
        "serial_number": one.serial_number, "signature_algorithm": one.signature_algorithm,
        "key_algorithm": one.key_algorithm, "key_length": one.key_length, "not_before": one.not_before,
        "not_after": one.not_after,
        "public_key": one.public_key.as_ref().map(Identifier::to_string),
        "replaced_by": one.replaced_by.as_ref().map(Identifier::to_string),
        "expiring": one.expiring, "error": one.error})
}

/// `1f0c2a  web  CN=web.example.com  until Jan 31 12:00:00 2027 GMT`.
fn certificate_line(one: &InventoryCertificate) -> String {
    let until = one.not_after.map_or("not known".into(), |at| {
        openssl::asn1::Asn1Time::from_unix(at)
            .map_or_else(|_| at.to_string(), |date| date.to_string())
    });
    // A line for each: a name cannot begin another.
    format!(
        "{}  {}  {}  until {until}",
        one.unique_identifier,
        if one.names.is_empty() {
            "-".into()
        } else {
            one.names.join(",")
        },
        one.subject.as_deref().unwrap_or("-"),
    )
    .replace('\n', "\\n")
}

fn expiring(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let days: u32 = number(args, "within", "a number of days")?.unwrap_or(30);
    let within = std::time::Duration::from_secs(u64::from(days) * 86_400);
    let found = certificates(client, within, InventoryOptions::default())?;
    let (mut soon, mut unknown, mut text) = (0, 0, String::new());
    for one in &found.certificates {
        match one.expiring {
            Some(true) => {
                soon += 1;
                text.push_str(&format!("ends soon: {}\n", certificate_line(one)));
            }
            Some(false) => {}
            None => {
                unknown += 1;
                let why = one.error.as_deref().unwrap_or("the server does not say");
                let line = format!("not known: {}: {why}", certificate_line(one));
                text.push_str(&(line.replace('\n', "\\n") + "\n"));
            }
        }
    }
    text.push_str(&format!(
        "certificates: {}; that end within {days} days or have ended: {soon}; not known: {unknown}\n",
        found.certificates.len()
    ));
    if !found.complete {
        text.push_str("the server has certificates that are not listed\n");
    }
    let listed: Vec<Value> = found.certificates.iter().map(certificate_json).collect();
    Ok(Done {
        json: json!({"certificates": listed, "complete": found.complete, "within_days": days,
            "expiring": soon, "unknown": unknown}),
        text,
        // What is not known is not a yes: a monitor has to say it.
        code: if soon > 0 {
            FINDINGS
        } else if unknown > 0 || !found.complete {
            crate::FAILED
        } else {
            crate::OK
        },
    })
}

fn renew(args: &Args, client: &mut Client) -> Result<Done, Failure> {
    let id = args.operand()?;
    let mut options = RenewOptions::default();
    options.offset = number(args, "offset", "a number of seconds")?;
    options.public_key = args.value("public-key").map(Identifier::from);
    options.certificate_request = args
        .value("request")
        .map(|path| {
            std::fs::read(path).map_err(|error| Failure::Other(format!("{path}: {error}"), None))
        })
        .transpose()?;
    let renewed = renew_certificate(client, id, &options).map_err(|error| match error {
        KeyError::Client(error) => Failure::Kmip(error),
        other => Failure::Other(other.to_string(), None),
    })?;
    let mut text = format!(
        "{id} is replaced by {}\n",
        certificate_line(&renewed.created)
    );
    let problems: Vec<String> = renewed.problems.iter().map(ToString::to_string).collect();
    for problem in &problems {
        text.push_str(&format!("  problem: {problem}\n"));
    }
    Ok(Done {
        json: json!({"replaced": id, "id": renewed.created.unique_identifier.to_string(),
            "certificate": certificate_json(&renewed.created), "problems": problems}),
        text,
        // A script that installs it next has to stop.
        code: if problems.is_empty() {
            crate::OK
        } else {
            FINDINGS
        },
    })
}

/// `info`: the answers to Discover Versions and Query.
fn info(client: &mut Client) -> Result<(Value, String), Failure> {
    let versions: Vec<String> = client
        .discover_versions()
        .send()?
        .protocol_versions
        .iter()
        .map(|version| format!("{}.{}", version.major, version.minor))
        .collect();
    let answer = client
        .query([
            QueryFunction::QueryOperations,
            QueryFunction::QueryObjects,
            QueryFunction::QueryServerInformation,
        ])
        .send()?;
    let detected = profiles::identify(&answer);
    let profile = detected
        .profile()
        .or(detected.nearest)
        .map(|profile| profile.to_string());
    let operations: Vec<String> = answer.operations.iter().map(ToString::to_string).collect();
    let objects: Vec<String> = answer
        .object_types
        .iter()
        .map(ToString::to_string)
        .collect();
    let json = json!({"versions": versions, "version": client.version().to_string(),
        "vendor": detected.vendor_identification, "server_name": detected.server_name,
        "product_name": detected.product_name, "server_version": detected.server_version,
        "operations": operations, "object_types": objects, "profile": profile,
        "profile_exact": detected.profile().is_some()});
    let text = format!(
        "server: {detected}\nKMIP versions: {} (this connection: {})\noperations: {}\nobject types: {}\nprofile: {}\n",
        versions.join(", "),
        client.version(),
        operations.join(", "),
        objects.join(", "),
        match (detected.profile(), &profile) {
            (Some(_), Some(profile)) => format!("{profile} (--profile \"{profile}\")"),
            (None, Some(profile)) =>
                format!("none for this version; the nearest is {profile}, to try with care"),
            _ => "none: standard KMIP".into(),
        }
    );
    Ok((json, text))
}

fn config_check(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (described, mut text) = settings.describe();
    let found = settings.connect(args).and_then(|(mut client, _)| {
        let tls = client.tls_details();
        info(&mut client).map(|found| (tls, found))
    });
    match found {
        Ok((tls, (server, about))) => {
            text.push_str("connected.\n");
            let tls = tls.map(|tls| {
                let agreed = [&tls.cipher_suite, &tls.group].into_iter().flatten();
                let agreed = agreed.fold(tls.version.clone(), |all, one| format!("{all}, {one}"));
                text.push_str(&format!("TLS: {agreed}\n"));
                json!({"version": tls.version, "cipher_suite": tls.cipher_suite, "group": tls.group})
            });
            text.push_str(&about);
            Ok(Done::ok(
                json!({"ok": true, "settings": described, "tls": tls, "server": server}),
                text,
            ))
        }
        Err(failure) => {
            let (kind, message, hint) = match failure {
                Failure::Usage(message) => ("usage".to_string(), message, None),
                Failure::Other(message, hint) => ("failed".to_string(), message, hint),
                Failure::Kmip(error) => {
                    let ours = error.is_connection_failure().then_some(
                        "check --host and --port, that the server runs, and the TLS files: --ca for its \
                         certificate, --cert and --key if it asks for a client certificate, --server-name \
                         if its certificate has another name",
                    );
                    let hint = match (error.hint(), ours) {
                        (Some(hint), Some(ours)) => Some(format!("{hint}; {ours}")),
                        (Some(hint), None) => Some(hint.to_string()),
                        (None, ours) => ours.map(str::to_string),
                    };
                    (error.kind().to_string(), error.to_string(), hint)
                }
            };
            text.push_str(&format!("not connected: ({kind}) {message}\n"));
            if let Some(hint) = &hint {
                text.push_str(&format!("hint: {hint}\n"));
            }
            Ok(Done {
                json: json!({"ok": false, "settings": described, "error": {"kind": kind, "message": message, "hint": hint}}),
                text,
                code: crate::FAILED,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_the_server_cannot_draw_on_the_terminal() {
        let key =
            json!({"id": "1", "type": "Symmetric Key", "names": ["x\r\u{1b}[2Kanother\nline"]});
        let shown = line(&key);
        assert!(
            !shown.contains('\u{1b}') && !shown.contains('\r'),
            "{shown:?}"
        );
        assert_eq!(shown.matches('\n').count(), 1, "{shown:?}");
    }

    #[test]
    fn a_key_is_listed_without_what_its_version_lacks() {
        assert!(shown(Version::V2_1).any(|tag| tag == Tag::ObjectGroup));
        assert!(shown(Version::V3_0).all(|tag| tag != Tag::ObjectGroup));
    }
}
