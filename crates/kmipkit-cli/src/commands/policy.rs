//! The keys of the server and the policies of crypto-agility: checked, signed,
//! fetched, and followed by the keys. The central server is in `central.rs`.

use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use kmipkit::codec::Naming;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::objects::ManagedObject;
use kmipkit::spec::{Enumeration, LinkType, ObjectType, State, Tag};
use kmipkit::{Client, Version};
use kmipkit_agility::{
    Capability, Guard, Inventory, InventoryKey, KeyError, KeySignature, MIGRATING_SUFFIX,
    MadeUnder, MigrateOptions, Mode, POLICY_DATA_TYPE, PUBLIC_SUFFIX, Policy, PolicyError, Recipe,
    RotateOptions, RotationProblemKind, RulesToday, SignWith, SignatureCheck, SigningKey,
    TrustedKey, VerifyOptions, certificates,
};
use serde_json::{Value, json};

use super::{
    DRY_RUN, TIME_LIMIT, Until, YES, all_located, fill, from_hex, hex, in_time, line, listing,
    new_folder, no_folder, until,
};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag, many};
use crate::connection::{policy, trusted};
use crate::{Done, FAILED, FINDINGS, Failure, OK, findings, items, one_line};

const FORMAT: Flag = flag(
    "format",
    "FORMAT",
    "text (default), json, csv, or cbom (a CycloneDX 1.6 CBOM).",
);
const CERTIFICATES: Flag = flag(
    "certificates",
    "",
    "With --format cbom: the certificates of the server too.",
);
const DIGEST: Flag = flag(
    "digest",
    "NAME",
    "The digest that is signed: sha256 (default), sha384, sha512, sha3-256, sha3-384, sha3-512 or sm3. Not for a key that signs the text itself, as Ed25519.",
);
/// `--sign-with`, also of the central server.
pub const SIGN_WITH: Flag = flag(
    "sign-with",
    "FILE",
    "The private key that signs, in PEM and not encrypted; - is the standard input.",
);
const SIGNED: Flag = flag(
    "out",
    "FILE",
    "The new file for the signed policy. Required.",
);
const FETCHED: Flag = flag(
    "out",
    "FOLDER",
    "The new folder to write them in, each in a file of its name, for --policy.",
);
const SIGNATURES: Flag = flag(
    "out",
    "FILE",
    "The new file for both signatures, which policy verify-dual reads. Required.",
);
const KEY_NAME: Flag = flag(
    "name",
    "NAME",
    "Only the key in use with this name, with --recipe: also one that no policy marked.",
);
const RECIPE: Flag = flag(
    "recipe",
    "NAME",
    "The recipe the key of --name has to follow.",
);
const WITH: Flag = many(
    "with",
    "RECIPE=NAME",
    "The key in use with that name, of that recipe. Given twice, for two kinds of keys.",
);
const SIGNED_BY: Flag = many(
    "signed-by",
    "ID",
    "A public key that may have signed, given once for each: policy sign-dual says both. A signature of any other does not count.",
);
const ANY_KEY: Flag = flag(
    "any-key",
    "",
    "In place of --signed-by: the keys that SIGNATURES names, whoever wrote it. It says that they signed, and not whose they are.",
);
const ONE_IS_ENOUGH: Flag = flag(
    "one-is-enough",
    "",
    "One good signature is enough, for a verifier that knows one of the two algorithms: whoever forges one forges both.",
);
const NO_TRIAL: Flag = flag(
    "no-trial",
    "",
    "Do not try a new pair that signs before it gets the name: for who may not sign.",
);
const WITHOUT_PRIVATE_KEY: Flag = flag(
    "without-private-key",
    "",
    "Accept a public key whose private key the server does not have: you have to know that it is not Compromised.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "inventory",
        "",
        &[FORMAT, CERTIFICATES, TIME_LIMIT],
        "Every key of the server, without any policy: its type, algorithm, length, state and names, and whether it resists a quantum computer. As a CBOM, with its certificates too.",
        "kmipkit inventory --format cbom --certificates > cbom.json",
        Run::Client(without_policies),
    ),
    command(
        "policy validate",
        "PATH",
        &[],
        "Checks a policy file, or a folder of them, without the server: each problem with its line.",
        "kmipkit policy validate policies/",
        Run::Offline(validate),
    ),
    command(
        "policy sign",
        "FILE|-",
        &[SIGN_WITH, DIGEST, SIGNED],
        "Signs a policy, once it is checked. The signature is its last line, in the place of the one it had.",
        "kmipkit policy sign payments.yaml --sign-with signing.key --out signed/payments.yaml",
        Run::Offline(sign),
    ),
    command(
        "policy verify",
        "PATH",
        &[],
        "Whether a policy, or each one of a folder, is signed by a key you trust, and has not changed since.",
        "kmipkit policy verify policies/ --trusted signing.pub",
        Run::Offline(verify),
    ),
    command(
        "policy fetch",
        "[NAME...]",
        &[FETCHED, TIME_LIMIT],
        "Reads the policies with these names from the server, and checks them. Without names, those that a central server gives you.",
        "kmipkit policy fetch payments --trusted signing.pub --out policies",
        Run::Client(fetch),
    ),
    command(
        "policy check",
        "PATH",
        &[],
        "Whether the KMS can make what each recipe of the policies asks.",
        "kmipkit policy check policies/payments.yaml",
        Run::Client(check),
    ),
    command(
        "policy inventory",
        "PATH",
        &[FORMAT, CERTIFICATES, TIME_LIMIT],
        "Every key of the server against the policies: under which it was made, whether they allow it today, whether it is due to rotate.",
        "kmipkit policy inventory policies/ --json",
        Run::Client(with_policies),
    ),
    command(
        "policy rotate",
        "PATH",
        &[DRY_RUN, YES, TIME_LIMIT],
        "Rotates every key whose recipe says it is due. Says which first, and asks.",
        "kmipkit policy rotate policies/ --dry-run",
        Run::Client(rotate_due),
    ),
    command(
        "policy migrate",
        "PATH",
        &[KEY_NAME, RECIPE, YES, DRY_RUN, NO_TRIAL, TIME_LIMIT],
        "Replaces with a new key every key that is not what its recipe says now: another algorithm, length or usage. It asks first. The old keys stay, for their data.",
        "kmipkit policy migrate policies/ --dry-run",
        Run::Client(migrate),
    ),
    command(
        "policy sign-dual",
        "PATH FILE|-",
        &[WITH, SIGNATURES],
        "Signs the data with the keys of two recipes of the policies, for verifiers that do not all know the new algorithm.",
        "kmipkit policy sign-dual policies/ contract.pdf --with rsa=contracts --with ed=contracts-ed --out contract.sig",
        Run::Client(sign_dual),
    ),
    command(
        "policy verify-dual",
        "PATH FILE|- SIGNATURES",
        &[SIGNED_BY, ANY_KEY, ONE_IS_ENOUGH, WITHOUT_PRIVATE_KEY],
        "Whether both signatures of a policy sign-dual are good, of keys that the policies allow today.",
        "kmipkit policy verify-dual policies/ contract.pdf contract.sig --signed-by 51e2 --signed-by a7d0",
        Run::Client(verify_dual),
    ),
];

fn validate(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let folder = Path::new(path);
    let trusted = trusted(args)?;
    let problems: Vec<Value> = if folder.join(kmipkit_agility::CLIENTS_FILE).exists() {
        // The folder of a central server: the crate checks it whole.
        kmipkit_agility::validate(path, None, &trusted, None)
            .into_iter()
            .map(|text| json!({"file": null, "line": null, "column": null, "message": text}))
            .collect()
    } else {
        let mut problems = Vec::new();
        for file in files(path)? {
            problems.extend(problem_of(&file, &trusted)?);
        }
        problems
    };
    let mut text = String::new();
    for problem in &problems {
        text.push_str(&(one_line(problem["message"].as_str().unwrap_or_default()) + "\n"));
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

/// The file `path`, or, of a folder, its policies.
pub fn files(path: &str) -> Result<Vec<String>, Failure> {
    if !Path::new(path).is_dir() {
        return Ok(vec![path.into()]);
    }
    let mut files: Vec<_> = std::fs::read_dir(path)
        .map_err(|error| Failure::Other(format!("{path}: {error}"), None))?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|file| {
            file.extension()
                .is_some_and(|extension| extension == "yaml" || extension == "yml")
        })
        .collect();
    files.sort();
    Ok(files
        .iter()
        .map(|file| file.display().to_string())
        .collect())
}

/// The problem of one policy file, if it has one.
fn problem_of(path: &str, trusted: &[TrustedKey]) -> Result<Option<Value>, Failure> {
    match policy(path, trusted) {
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

/// The policies of the operand, which the requests of the client follow
/// ([`Settings::connect`](crate::connection::Settings::connect)).
fn policies<'a>(args: &Args, guard: Option<&'a Guard>) -> Result<&'a Guard, Failure> {
    args.operand()?;
    guard.ok_or_else(|| args.wrong_operands())
}

fn check(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let guard = policies(args, guard)?;
    let mut reports = Vec::new();
    let mut text = String::new();
    let mut cannot = false;
    for policy in guard.policies() {
        let report = policy.check(client)?;
        let who = format!("policy {} {}:", policy.name(), policy.version());
        text.push_str(&(one_line(&who) + "\n"));
        for recipe in &report.recipes {
            cannot |= recipe.can != Capability::Yes;
            let line = format!("{}: {} ({})", recipe.recipe, recipe.can, recipe.why);
            text.push_str(&format!("  {}\n", one_line(&line)));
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

fn without_policies(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    match args.operands.first() {
        None => inventory(args, client, None),
        Some(path) => Err(Failure::Usage(format!(
            "inventory looks at no policies: kmipkit policy inventory {path}"
        ))),
    }
}

fn with_policies(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    inventory(args, client, Some(policies(args, guard)?))
}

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
    let options = listing(args)?;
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
            let why = why.map(|why| format!("  not read: {}", one_line(why)));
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
        text.push_str(&(one_line(&one) + "\n"));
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

fn rotate_due(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let guard = policies(args, guard)?;
    let inventory = guard.inventory(client, listing(args)?)?;
    let complete = inventory.complete;
    let (keys, _) = listed(&inventory);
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
        .map(|(id, name, recipe)| one_line(&format!("due: {name} ({id}), recipe {recipe}")) + "\n")
        .collect();
    for id in &unnamed {
        text.push_str(&format!("due, not rotated: {} has no Name\n", one_line(id)));
    }
    if !complete {
        text.push_str(&format!("{NOT_COMPLETE}\n"));
    }
    let code = |failed: bool| {
        if failed || !complete || !unnamed.is_empty() {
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
        if due.is_empty() && unnamed.is_empty() && complete {
            text.push_str("no key is due\n");
        }
        return Ok(Done {
            json: json!({"due": listed, "unnamed": unnamed, "complete": complete, "rotated": []}),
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
                let new = &done.created.unique_identifier;
                text.push_str(&one_line(&format!("rotated {name}: {id} -> {new}")));
                text.push('\n');
                for problem in &problems {
                    text.push_str(&format!("  problem: {}\n", one_line(problem)));
                }
                rotated.push(json!({"name": name, "replaced": id, "id": done.created.unique_identifier.to_string(), "problems": problems}));
            }
            Err(error) => {
                failed = true;
                text.push_str(&(one_line(&format!("not rotated {name}: {error}")) + "\n"));
                rotated.push(json!({"name": name, "replaced": id, "error": error.to_string()}));
            }
        }
    }
    Ok(Done {
        json: json!({"due": listed, "unnamed": unnamed, "complete": complete, "rotated": rotated}),
        text,
        code: code(failed),
    })
}

// --- Signed policies --------------------------------------------------------

fn failed(what: &str, why: impl ToString) -> Failure {
    Failure::Other(format!("{what}: {}", why.to_string()), None)
}

/// The text of the policy of a file, or of the standard input if it is `-`.
pub fn text_of(path: &str) -> Result<String, Failure> {
    // More than a policy may have, so that a longer one is said to be so.
    const MOST: u64 = 1 << 20;
    let mut bytes = Vec::new();
    let read = match path {
        "-" => std::io::stdin().lock().take(MOST).read_to_end(&mut bytes),
        path => File::open(path).and_then(|file| file.take(MOST).read_to_end(&mut bytes)),
    };
    read.map_err(|error| failed(path, error))?;
    // A character may be cut where the reading ends.
    if bytes.len() as u64 == MOST {
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    String::from_utf8(bytes).map_err(|error| failed(path, error))
}

/// The key of `--sign-with`, if it is given.
pub fn signing_key(args: &Args) -> Result<Option<SigningKey>, Failure> {
    let path = args.value(SIGN_WITH.name);
    path.map(|path| SigningKey::from_pem(&items::bytes(path)?).map_err(|why| failed(path, why)))
        .transpose()
}

/// A new file, for what is not a secret: whoever may read its folder reads it.
fn new_file(path: &str) -> Result<File, Failure> {
    File::create_new(path).map_err(|error| {
        let hint = "--out names a file that does not exist yet";
        Failure::Other(format!("{path}: {error}"), Some(hint.into()))
    })
}

fn sign(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let (with, out) = (args.needed(SIGN_WITH.name)?, args.needed(SIGNED.name)?);
    if path == "-" && with == "-" {
        return Err(Failure::Usage(
            "the policy and the key cannot both be the standard input".into(),
        ));
    }
    let key = signing_key(args)?.expect("it is needed");
    let text = text_of(path)?;
    Policy::from_yaml(&text).map_err(|why| failed(path, format!("not signed: {why}")))?;
    let signed = match args.value(DIGEST.name) {
        Some(digest) => key.sign_with(&text, Some(digest)),
        None => key.sign(&text),
    };
    let signed = signed.map_err(|why| failed(path, why))?;
    let policy = Policy::from_yaml(&signed).map_err(|why| failed(path, why))?;
    fill(new_file(out)?, out, signed.as_bytes())?;
    Ok(Done::ok(
        json!({"policy": policy.name(), "version": policy.version(), "serial": policy.serial(), "file": out}),
        one_line(&format!(
            "{out}: policy {} {}, serial {}, signed",
            policy.name(),
            policy.version(),
            policy.serial()
        )) + "\n",
    ))
}

/// Reads a policy, signed by one of `keys` if there are any.
pub fn read(text: &str, keys: &[TrustedKey]) -> Result<Policy, PolicyError> {
    if keys.is_empty() {
        Policy::from_yaml(text)
    } else {
        Policy::from_signed_yaml(text, keys)
    }
}

fn verify(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    args.needed("trusted")?;
    let keys = trusted(args)?;
    let mut files = files(path)?;
    // Who has which policy, which a central server does not ask to be signed.
    files.retain(|file| {
        file == path || Path::new(file).file_name() != Some(kmipkit_agility::CLIENTS_FILE.as_ref())
    });
    if files.is_empty() {
        return Err(failed(path, "it holds no policy"));
    }
    let (mut policies, mut text, mut all) = (Vec::new(), String::new(), true);
    for file in files {
        let read = read(&text_of(&file)?, &keys);
        all &= read.is_ok();
        let line = match &read {
            Ok(policy) => format!(
                "{file}: signed: policy {} {}, serial {}",
                policy.name(),
                policy.version(),
                policy.serial()
            ),
            Err(why) => format!("{file}: {why}"),
        };
        text.push_str(&(one_line(&line) + "\n"));
        let policy = read.as_ref().ok();
        policies.push(json!({"file": file, "policy": policy.map(Policy::name),
            "version": policy.map(Policy::version), "serial": policy.map(Policy::serial),
            "verified": read.is_ok(), "problem": read.as_ref().err().map(ToString::to_string)}));
    }
    Ok(Done {
        json: json!({"path": path, "verified": all, "policies": policies}),
        text,
        code: if all { OK } else { FINDINGS },
    })
}

// --- The policies that a server keeps ---------------------------------------

/// The *Opaque Objects* of the server, those with this name if it is given.
fn opaque(
    client: &mut Client,
    name: Option<&str>,
    until: Until,
) -> Result<Vec<Identifier>, Failure> {
    let hint = "nothing is fetched: one that is missing may be the one that refuses";
    all_located(client, hint, Some(until), |call| {
        let call = call.attribute(Attribute::ObjectType(ObjectType::OpaqueObject.into()));
        match name {
            Some(name) => call.name(name),
            None => call,
        }
    })
}

/// Why the text of an object of a server is no policy, without a word of it: it
/// may be anything, a secret too, and also when its type is that of the policies,
/// which others use for theirs.
fn no_policy(why: PolicyError) -> String {
    match why {
        // Of the signature, or of its size.
        PolicyError::Invalid(whole) if whole.line == 0 && whole.key.is_empty() => whole.to_string(),
        PolicyError::Invalid(problem) => format!(
            "it is not a valid policy: line {}, column {} (kmipkit policy validate says what is wrong in a file)",
            problem.line, problem.column
        ),
        why => why.to_string(),
    }
}

/// The name of a policy as that of a file, whatever is in it: `a/b` is `a%2Fb`.
fn file_name(name: &str) -> String {
    let kept = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
    let each = name.bytes().map(|byte| match kept(byte) {
        true => char::from(byte).to_string(),
        false => format!("%{byte:02X}"),
    });
    each.collect::<String>() + ".yaml"
}

/// The most objects that `policy fetch` reads, and the most bytes of all the
/// policies together: those of a source of policies in the library.
const MOST_POLICIES: usize = 1024;
const MOST_BYTES: usize = 16 << 20;

fn fetch(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    let (keys, until) = (trusted(args)?, until(args)?);
    args.value(FETCHED.name).map(no_folder).transpose()?;
    let mut ids = Vec::new();
    for name in &args.operands {
        match &opaque(client, Some(name), until)?[..] {
            [id] => ids.push((Some(name), id.clone())),
            found => {
                let many = found.len();
                return Err(failed(
                    name,
                    format!("{many} opaque objects have this name"),
                ));
            }
        }
    }
    if args.operands.is_empty() {
        ids.extend(
            opaque(client, None, until)?
                .into_iter()
                .map(|id| (None, id)),
        );
    }
    // As many as a program takes of a central server.
    if ids.len() > MOST_POLICIES {
        return Err(Failure::Other(
            format!(
                "{} objects to read, and at most {MOST_POLICIES} are",
                ids.len()
            ),
            Some("name the policies: kmipkit policy fetch NAME...".into()),
        ));
    }
    let (mut texts, mut policies, mut text) = (Vec::new(), Vec::new(), String::new());
    let (mut all, mut others, mut bytes) = (true, 0, 0);
    for (name, id) in ids {
        let call = client.get(&id).timeout(Some(in_time(until)?));
        let ManagedObject::OpaqueObject(object) = call.send()?.object else {
            return Err(failed(
                &one_line(&id.to_string()),
                "it is not an Opaque Object",
            ));
        };
        // Without a name to ask for it, one that does not say it is a policy may
        // be anything.
        if name.is_none() && object.opaque_data_type != POLICY_DATA_TYPE {
            others += 1;
            continue;
        }
        bytes += object.opaque_data_value.len();
        if bytes > MOST_BYTES {
            let why = format!("the policies have over {MOST_BYTES} bytes together");
            return Err(Failure::Other(why, None));
        }
        let given = String::from_utf8(object.opaque_data_value.to_vec());
        let checked = given.map_err(|why| why.to_string()).and_then(|given| {
            let policy = read(&given, &keys).map_err(no_policy)?;
            match name {
                Some(name) if name != policy.name() => Err(format!(
                    "the object {name} has the policy {}",
                    policy.name()
                )),
                _ => Ok((policy, given)),
            }
        });
        let who = name.map_or_else(|| id.to_string(), Clone::clone);
        let (policy, problem) = match checked {
            Ok((policy, given)) => {
                let line = format!(
                    "{} {}  serial {}{}",
                    policy.name(),
                    policy.version(),
                    policy.serial(),
                    if policy.deprecated() {
                        "  deprecated"
                    } else {
                        ""
                    }
                );
                text.push_str(&(one_line(&line) + "\n"));
                texts.push((file_name(policy.name()), given));
                (Some(policy), None)
            }
            Err(why) => {
                all = false;
                text.push_str(&(one_line(&format!("{who}: {why}")) + "\n"));
                (None, Some(why))
            }
        };
        let policy = policy.as_ref();
        policies.push(
            json!({"id": id.to_string(), "policy": policy.map(Policy::name),
            "version": policy.map(Policy::version), "serial": policy.map(Policy::serial),
            "deprecated": policy.map(Policy::deprecated), "problem": problem}),
        );
    }
    if others > 0 {
        text.push_str(&format!(
            "{others} opaque objects do not say that they are policies: give the names of those that are\n"
        ));
    }
    // All or none: a part of them would let through what the others refuse.
    let out = args
        .value(FETCHED.name)
        .filter(|_| all && !texts.is_empty());
    if let Some(out) = out {
        let mut names = HashSet::new();
        if let Some((name, _)) = texts.iter().find(|(name, _)| !names.insert(name)) {
            return Err(failed(out, format!("two of the policies are {name}")));
        }
        new_folder(out, &texts)?;
        text.push_str(&format!("{out}: {} written\n", texts.len()));
    } else if policies.is_empty() {
        text.push_str("the server gives no policy\n");
    } else if !all {
        text.push_str("nothing is written: they are not all good\n");
    }
    Ok(Done {
        json: json!({"policies": policies, "others": others, "folder": out}),
        text,
        code: if all { OK } else { FINDINGS },
    })
}

// --- Keys that are not what their recipe says -------------------------------

/// Why a key is not what `recipe` says now, if it is not. It is what the
/// question says: the library looks at both again before it does anything.
fn differs(
    client: &mut Client,
    key: &InventoryKey,
    recipe: &Recipe,
    until: Until,
) -> Result<Option<String>, Failure> {
    let version = client.version();
    let links = match version < Version::V3_0 {
        true => Tag::Link,
        false => Tag::ReplacementObjectLink,
    };
    let compared = [
        Tag::CryptographicAlgorithm,
        Tag::CryptographicLength,
        Tag::CryptographicUsageMask,
    ];
    let mut call = client
        .get_attributes(&key.unique_identifier)
        .attribute(links)
        .timeout(Some(in_time(until)?));
    for tag in compared {
        call = call.attribute(tag);
    }
    let has = call.send()?.attributes;
    let replaced = has.iter().any(|attribute| match attribute {
        Attribute::Link(link) => link.link_type == LinkType::ReplacementObjectLink,
        Attribute::ReplacementObjectLink(_) => true,
        _ => false,
    });
    // Another key has its name already: this one kept another of its own.
    if replaced {
        return Ok(None);
    }
    let own = match key.object_type {
        ObjectType::PublicKey => recipe.public_key_attributes(),
        ObjectType::PrivateKey => recipe.private_key_attributes(),
        _ => &[],
    };
    for says in recipe.attributes().iter().chain(own) {
        let Some(tag) = compared.into_iter().find(|tag| says.tag == *tag) else {
            continue;
        };
        let is = has.iter().find(|attribute| attribute.tag() == tag);
        let is = is.and_then(|attribute| attribute.encode(version).ok());
        if is.as_ref().map(|is| &is.value) != Some(&says.value) {
            let shown = |item| items::in_a_line(&items::shown_value(item, &Naming::default()));
            return Ok(Some(format!(
                "its {} is {}, and the recipe says {}",
                tag.name(),
                is.as_ref().map_or("not known".into(), shown),
                shown(says)
            )));
        }
    }
    Ok(None)
}

/// A key to replace: its identifier, its name, its recipe and why.
type ToMigrate = (String, String, String, String);

/// The keys to migrate, each with its reason: those whose recipe says another
/// thing now, and those of a migration that stopped. With `only`, that name with
/// that recipe.
fn to_migrate(
    client: &mut Client,
    guard: &Guard,
    keys: &[InventoryKey],
    only: Option<(&str, &str)>,
    until: Until,
) -> Result<Vec<ToMigrate>, Failure> {
    let policies = guard.policies();
    let of = |name: &str| policies.iter().find_map(|policy| policy.recipe(name));
    if let Some((_, recipe)) = only
        && of(recipe).is_none()
    {
        return Err(failed(recipe, "no policy has this recipe"));
    }
    let mut found: Vec<ToMigrate> = Vec::new();
    let mut there = false;
    for key in keys {
        let marked = key.recipe.as_deref();
        let Some(recipe) = only.map(|(_, recipe)| recipe).or(marked).and_then(of) else {
            continue;
        };
        let aside = format!("-replaced-{}", key.unique_identifier);
        for name in key.names.iter().filter(|name| !name.ends_with(&aside)) {
            // A pair has the name of its private key.
            let name = match key.object_type {
                ObjectType::PublicKey => name.strip_suffix(PUBLIC_SUFFIX),
                _ => Some(name.as_str()),
            };
            let Some(name) = name else { continue };
            let waits = name.strip_suffix(MIGRATING_SUFFIX);
            let name = waits.unwrap_or(name);
            if only.is_some_and(|(only, _)| only != name) {
                continue;
            }
            let why = match (key.state, waits) {
                (Some(State::Active | State::PreActive), Some(_)) => {
                    Some("a migration of it stopped".to_string())
                }
                (Some(State::Active), None) => {
                    there = true;
                    differs(client, key, recipe, until)?
                }
                _ => None,
            };
            let Some(why) = why else { continue };
            there = true;
            if !found.iter().any(|(_, known, ..)| known == name) {
                let id = key.unique_identifier.to_string();
                found.push((id, name.into(), recipe.name().into(), why));
            }
        }
    }
    match only {
        Some((name, _)) if !there => Err(failed(name, "no Active key has this name")),
        _ => Ok(found),
    }
}

fn migrate(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let guard = policies(args, guard)?;
    let only = match (args.value(KEY_NAME.name), args.value(RECIPE.name)) {
        (Some(name), Some(recipe)) => Some((name, recipe)),
        (None, None) => None,
        _ => return Err(Failure::Usage("--name and --recipe go together".into())),
    };
    let until = until(args)?;
    let inventory = guard.inventory(client, listing(args)?)?;
    let found = to_migrate(client, guard, &inventory.keys, only, until)?;
    let one_line = |text: String| one_line(&text) + "\n";
    let dry = args.on("dry-run");
    let options = MigrateOptions::default().trial(!args.on(NO_TRIAL.name));
    let (mut text, mut listed) = (String::new(), Vec::new());
    let mut code = if inventory.complete { OK } else { FAILED };
    for (id, name, recipe, why) in &found {
        text.push_str(&one_line(format!(
            "to migrate: {name} ({id}), recipe {recipe}: {why}"
        )));
        let mut key = json!({"id": id, "name": name, "recipe": recipe, "why": why});
        if dry {
            let (plan, error) = match guard.plan_migration(client, recipe, name) {
                Ok(mut plan) => {
                    if let Some(plan) = plan.as_mut().filter(|_| !options.trial) {
                        plan.trial = Some(false);
                    }
                    (plan.map(|plan| plan.to_string()), None)
                }
                Err(why) => {
                    code = FAILED;
                    text.push_str(&one_line(format!("  it would not be migrated: {why}")));
                    (None, Some(why.to_string()))
                }
            };
            for line in plan.iter().flat_map(|plan| plan.lines()) {
                text.push_str(&format!("  {}", one_line(line.to_string())));
            }
            (key["plan"], key["error"]) = (json!(plan), json!(error));
        }
        listed.push(key);
    }
    if !inventory.complete {
        text.push_str(&format!("{NOT_COMPLETE}\n"));
    }
    let mut migrated = Vec::new();
    if found.is_empty() && inventory.complete {
        text.push_str("every key is what its recipe says\n");
    } else if !found.is_empty() && !dry {
        confirm(
            args,
            &format!(
                "{text}This makes a new key for each of the {} above, and gives it the name. The data stay under the old ones.",
                found.len()
            ),
        )?;
        for (_, name, recipe, _) in &found {
            let (mut replaced, mut id, mut problems, mut error) = (None, None, Vec::new(), None);
            match guard.migrate_with(client, recipe, name, options) {
                Ok(Some(done)) => {
                    let (old, new) = (done.replaced, done.created);
                    let (old, new) = (old.unique_identifier, new.unique_identifier);
                    let stopped = done
                        .problems
                        .iter()
                        .any(|problem| problem.kind == RotationProblemKind::NameNotMoved);
                    let how = if stopped { "not migrated" } else { "migrated" };
                    text.push_str(&one_line(format!("{how} {name}: {old} -> {new}")));
                    for problem in &done.problems {
                        text.push_str(&one_line(format!("  problem: {problem}")));
                    }
                    if stopped {
                        code = FAILED;
                    }
                    problems = done.problems.iter().map(ToString::to_string).collect();
                    (replaced, id) = (Some(old.to_string()), Some(new.to_string()));
                }
                // Somebody else did it meanwhile.
                Ok(None) => text.push_str(&one_line(format!("{name}: it is as its recipe says"))),
                Err(why) => {
                    code = FAILED;
                    text.push_str(&one_line(format!("not migrated {name}: {why}")));
                    error = Some(why.to_string());
                }
            }
            migrated.push(json!({"name": name, "replaced": replaced, "id": id, "problems": problems, "error": error}));
        }
    }
    Ok(Done {
        json: json!({"to_migrate": listed, "complete": inventory.complete, "migrated": migrated}),
        text,
        code,
    })
}

// --- Two signatures ---------------------------------------------------------

fn sign_dual(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let ([_, file], Some(guard)) = (args.operands.as_slice(), guard) else {
        return Err(args.wrong_operands());
    };
    let out = args.needed(SIGNATURES.name)?;
    let with: Vec<(&str, &str)> = args
        .every(WITH.name)
        .filter_map(|with| with.split_once('='))
        .collect();
    let (&[one, other], 2) = (&with[..], args.every(WITH.name).count()) else {
        return Err(Failure::Usage(
            "two keys sign: give --with RECIPE=NAME twice".into(),
        ));
    };
    let data = items::bytes(file)?;
    let new = new_file(out)?;
    let keys = [SignWith::new(one.0, one.1), SignWith::new(other.0, other.1)];
    let signed = sign_as_told(guard, client, keys.clone(), &data).inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })?;
    let signatures: Vec<Value> = signed
        .iter()
        .zip(&keys)
        .map(|(signed, key)| {
            json!({"recipe": key.recipe, "name": key.name, "public_key": signed.public_key.to_string(),
                "signature": hex(&signed.signature)})
        })
        .collect();
    let mut json = json!({"signatures": signatures});
    fill(new, out, format!("{json:#}\n").as_bytes())?;
    json["file"] = json!(out);
    let mut text: String = signed
        .iter()
        .zip(&keys)
        .map(|(signed, key)| {
            let line = format!("signed with {}, public key {}", key.name, signed.public_key);
            one_line(&line) + "\n"
        })
        .collect();
    text.push_str(&format!("{out}: both signatures\n"));
    Ok(Done::ok(json, text))
}

/// Signs with both keys. The library says why a signature would not count only
/// when it refuses to make it: where it is to be made all the same
/// (`--policy-mode warn`) it is asked first with the policies enforced, and
/// nothing is signed then unless both are allowed.
fn sign_as_told(
    guard: &Guard,
    client: &mut Client,
    keys: [SignWith; 2],
    data: &[u8],
) -> Result<[KeySignature; 2], Failure> {
    let failed = |error: KeyError| Failure::Kmip(error.into());
    let mode = guard.mode();
    if mode == Mode::Enforce {
        return guard.sign_dual(client, &keys, data).map_err(failed);
    }
    guard.set_mode(Mode::Enforce);
    let mut refusals = Vec::new();
    // It stops at the first key it refuses: the other way round, at the other.
    let [one, other] = keys.clone();
    for (turn, order) in [keys.clone(), [other, one]].iter().enumerate() {
        match guard.sign_dual(client, order, data) {
            // Allowed, also if the key was refused a moment ago.
            Ok(mut signed) => {
                if turn == 1 {
                    signed.reverse();
                }
                return Ok(signed);
            }
            Err(error) => match findings::refusal(&error) {
                Some(why) if refusals.iter().any(|told| told == why) => {}
                Some(why) => refusals.push(why.to_string()),
                None => return Err(failed(error)),
            },
        }
    }
    guard.set_mode(mode);
    let signed = guard.sign_dual(client, &keys, data).map_err(failed)?;
    for why in refusals {
        findings::refused("Sign", &why);
    }
    Ok(signed)
}

/// The two signatures of a file of `policy sign-dual`.
fn signatures(path: &str) -> Result<[KeySignature; 2], Failure> {
    let wrong = || failed(path, "it is not the file of a kmipkit policy sign-dual");
    let read: Value = serde_json::from_slice(&items::bytes(path)?).map_err(|_| wrong())?;
    let one = |signature: &Value| {
        let bytes = from_hex(signature["signature"].as_str()?)?;
        let public = signature["public_key"].as_str()?;
        Some(KeySignature::new(public, bytes))
    };
    let all = read["signatures"].as_array().ok_or_else(wrong)?;
    let all: Option<Vec<_>> = all.iter().map(one).collect();
    all.and_then(|all| all.try_into().ok()).ok_or_else(wrong)
}

fn verify_dual(args: &Args, client: &mut Client, guard: Option<&Guard>) -> Result<Done, Failure> {
    let ([_, file, signed], Some(guard)) = (args.operands.as_slice(), guard) else {
        return Err(args.wrong_operands());
    };
    if file == "-" && signed == "-" {
        return Err(Failure::Usage(
            "the data and the signatures cannot both be the standard input".into(),
        ));
    }
    // The file is not asked whose signatures are to be trusted.
    let by: Vec<&str> = args.every(SIGNED_BY.name).collect();
    if by.is_empty() != args.on(ANY_KEY.name) {
        return Err(Failure::Usage(
            "policy verify-dual needs --signed-by ID, the public key of each signature, or --any-key, to take those that the file names"
                .into(),
        ));
    }
    let signatures = signatures(signed)?;
    let stranger = signatures
        .iter()
        .map(|one| one.public_key.to_string())
        .find(|id| !by.is_empty() && !by.contains(&id.as_str()));
    let options = VerifyOptions::default()
        .one_is_enough(args.on(ONE_IS_ENOUGH.name))
        .without_private_key(args.on(WITHOUT_PRIVATE_KEY.name));
    let (checks, message) = match stranger {
        Some(id) => (
            None,
            Some(format!("{id} is none of the keys of --signed-by")),
        ),
        None => match guard.verify_dual(client, &items::bytes(file)?, &signatures, options) {
            Ok(checks) => (Some(checks), None),
            Err(KeyError::NotVerified {
                message, checks, ..
            }) => (checks, Some(message)),
            Err(error) => return Err(Failure::Kmip(error.into())),
        },
    };
    let verified = message.is_none();
    let mut text = String::new();
    let mut listed = Vec::new();
    for (at, signature) in signatures.iter().enumerate() {
        let check = checks.as_ref().map(|checks| &checks[at]);
        let word = check.map(|check| match check {
            SignatureCheck::Valid => "valid",
            SignatureCheck::Invalid => "invalid",
            SignatureCheck::Denied(_) => "denied",
            _ => "unknown",
        });
        let why = check.and_then(|check| match check {
            SignatureCheck::Denied(why) | SignatureCheck::Unknown(why) => Some(why),
            _ => None,
        });
        if let Some(check) = check {
            let said = format!("{}: {check}", signature.public_key);
            text.push_str(&(one_line(&said) + "\n"));
        }
        listed.push(
            json!({"public_key": signature.public_key.to_string(), "check": word, "why": why}),
        );
    }
    text.push_str(&match (&message, &checks) {
        (None, _) => "verified\n".to_string(),
        (Some(_), Some(_)) => "not verified\n".to_string(),
        (Some(why), None) => format!("not verified: {}\n", one_line(why)),
    });
    Ok(Done {
        json: json!({"verified": verified, "message": message, "signatures": listed}),
        text,
        code: if verified { OK } else { FINDINGS },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name of a policy is that of whoever wrote it.
    #[test]
    fn the_name_of_a_policy_is_not_a_path() {
        assert_eq!(file_name("payments-1"), "payments-1.yaml");
        assert_eq!(file_name("../../etc/x"), "%2E%2E%2F%2E%2E%2Fetc%2Fx.yaml");
        assert_eq!(file_name("C:\\ñ"), "C%3A%5C%C3%B1.yaml");
    }
}
