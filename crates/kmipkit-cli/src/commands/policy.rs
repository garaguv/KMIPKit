//! The keys of the server and the policies of crypto-agility.

use std::path::Path;

use kmipkit::Client;
use kmipkit::spec::Enumeration;
use kmipkit_agility::{
    Capability, Guard, Inventory, InventoryOptions, MadeUnder, RotateOptions, RulesToday,
    TrustedKey, certificates,
};
use serde_json::{Value, json};

use super::{DRY_RUN, YES, line};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag};
use crate::connection::{guard, policy, trusted};
use crate::{Done, FINDINGS, Failure, one_line};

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

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "inventory",
        "",
        &[FORMAT, CERTIFICATES],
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
        &[FORMAT, CERTIFICATES],
        "Every key of the server against the policies: under which it was made, whether they allow it today, whether it is due to rotate.",
        "kmipkit policy inventory policies/ --json",
        Run::Client(with_policies),
    ),
    command(
        "policy rotate",
        "PATH",
        &[DRY_RUN, YES],
        "Rotates every key whose recipe says it is due. Says which first, and asks.",
        "kmipkit policy rotate policies/ --dry-run",
        Run::Client(rotate_due),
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
            problems.extend(problem_of(&file.display().to_string(), &trusted)?);
        }
        problems
    } else {
        problem_of(path, &trusted)?.into_iter().collect()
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

/// The policies of the operand.
fn policies(args: &Args) -> Result<Guard, Failure> {
    guard(args, args.operand()?)
}

fn check(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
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

fn without_policies(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    match args.operands.first() {
        None => inventory(args, client, None),
        Some(path) => Err(Failure::Usage(format!(
            "inventory looks at no policies: kmipkit policy inventory {path}"
        ))),
    }
}

fn with_policies(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
    inventory(args, client, Some(&policies(args)?))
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

fn rotate_due(args: &Args, client: &mut Client, _: Option<&Guard>) -> Result<Done, Failure> {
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
        .map(|(id, name, recipe)| one_line(&format!("due: {name} ({id}), recipe {recipe}")) + "\n")
        .collect();
    for id in &unnamed {
        text.push_str(&format!("due, not rotated: {} has no Name\n", one_line(id)));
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
        json: json!({"due": listed, "unnamed": unnamed, "rotated": rotated}),
        text,
        code: code(failed),
    })
}
