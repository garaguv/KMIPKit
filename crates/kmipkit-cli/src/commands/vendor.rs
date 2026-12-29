//! What the products of vendors add to KMIP (docs/vendors.md): those the library
//! knows, and `kmipkit vendor check FILE`, all that is wrong in the file of one,
//! as the library would say it, for whoever makes that product.

use kmipkit::spec::{Enumeration, holds_mask};
use kmipkit::vendors::{self, Life, LoadError, Since, Vendor};
use serde_json::{Value, json};

use crate::args::{Args, Command, Run, command};
use crate::connection::Settings;
use crate::{Done, FINDINGS, Failure, OK, one_line};

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "vendor list",
        "",
        &[],
        "The vendors whose tags and values the library knows by their names, and that of --vendor-file. Needs no server.",
        "kmipkit vendor list",
        Run::Settings(list),
    ),
    command(
        "vendor show",
        "NAME",
        &[],
        "What the product of a vendor adds to KMIP: its tags, its values of enumerations and its bits of masks, with their numbers. Needs no server.",
        "kmipkit vendor show cosmian",
        Run::Settings(show),
    ),
    command(
        "vendor check",
        "FILE",
        &[],
        "Checks the file with what a vendor's product adds to KMIP (vendor.yaml), without the server: all that is wrong, each with its line and an example of the right thing.",
        "kmipkit vendor check vendor.yaml",
        Run::Offline(check),
    ),
];

/// The name that `--vendor` takes: the first word of that of the product.
fn name(vendor: &Vendor) -> String {
    let first = vendor.product.split(' ').next().unwrap_or_default();
    first.to_ascii_lowercase()
}

fn list(_: &Args, settings: &Settings) -> Result<Done, Failure> {
    // It reads the file of --vendor-file.
    settings.names()?;
    let (mut all, mut text) = (Vec::new(), String::new());
    for vendor in vendors::all() {
        let (name, tags, values) = (name(vendor), vendor.tags.len(), vendor.values.len());
        let line = format!("{name}  {}  {tags} tags, {values} values", vendor.product);
        text.push_str(&(one_line(&line) + "\n"));
        all.push(json!({"name": name, "product": vendor.product, "tags": tags, "values": values}));
    }
    Ok(Done::ok(json!({"vendors": all}), text))
}

/// From which version of the product and until which one there is something, and
/// for people the same.
fn life(life: &Life) -> (Value, Value, String) {
    // A file that does not say it has zeros.
    let since = (life.since > vendors::ProductVersion::new(0, 0, 0)).then_some(life.since);
    let seen = match life.since_is {
        Since::Introduced => "from",
        Since::Verified => "seen in",
    };
    let mut text = String::new();
    if let Some(since) = since {
        text.push_str(&format!("  {seen} {since}"));
    }
    if let Some(until) = life.until {
        text.push_str(&format!("  until {until}"));
    }
    let said = |version: Option<vendors::ProductVersion>| json!(version.map(|v| v.to_string()));
    (said(since), said(life.until), text)
}

fn show(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let wanted = args.operand()?;
    settings.names()?;
    let vendor = vendors::find(wanted).ok_or_else(|| {
        let known: Vec<String> = vendors::all().into_iter().map(name).collect();
        Failure::Other(
            format!("{wanted}: no such vendor"),
            Some(format!("those there are: {}", known.join(", "))),
        )
    })?;
    // Empty when the product has no name of its own for it.
    let wire = |name: &'static str| (!name.is_empty()).then_some(name);
    let mut text = one_line(vendor.product) + "\ntags:\n";
    let mut tags = Vec::new();
    for tag in vendor.tags {
        let (since, until, lived) = life(&tag.life);
        let (number, kind) = (format!("{:#08x}", tag.value), tag.item_type.entry().name);
        let line = format!("  {number}  {}  {kind}{lived}", tag.name);
        text.push_str(&(one_line(&line) + "\n"));
        tags.push(
            json!({"number": number, "name": tag.name, "wire_name": wire(tag.wire_name),
            "type": kind, "since": since, "until": until}),
        );
    }
    text.push_str("values:\n");
    let mut values = Vec::new();
    for value in vendor.values {
        let (since, until, lived) = life(&value.life);
        let (of, number) = (value.enumeration, format!("{:#010x}", value.value));
        let line = format!("  {number}  {of}: {}{lived}", value.name);
        text.push_str(&(one_line(&line) + "\n"));
        let mask = value.tags.iter().any(|tag| holds_mask(*tag));
        values.push(
            json!({"of": of, "mask": mask, "number": number, "name": value.name,
            "wire_name": wire(value.wire_name), "since": since, "until": until}),
        );
    }
    Ok(Done::ok(
        json!({"name": name(vendor), "product": vendor.product, "tags": tags, "values": values}),
        text,
    ))
}

fn check(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let text = std::fs::read_to_string(path)
        .map_err(|error| Failure::Other(format!("{path}: {error}"), None))?;
    Ok(checked(path, vendors::check(&text).err().as_ref()))
}

/// What is wrong in a file, if something is, each with its place.
pub fn checked(path: &str, refused: Option<&LoadError>) -> Done {
    let problems: Vec<Value> = (refused.into_iter())
        .flat_map(|first| std::iter::once(first).chain(&first.others))
        .map(|problem| {
            let place = match problem.line {
                0 => path.to_string(),
                line => format!("{path}:{line}:{}", problem.column),
            };
            let key = match problem.key.as_str() {
                "" => String::new(),
                key => format!("{key}: "),
            };
            json!({
                "file": path,
                "line": (problem.line > 0).then_some(problem.line),
                "column": (problem.column > 0).then_some(problem.column),
                "message": format!("{place}: {key}{}", problem.message)
            })
        })
        .collect();
    let valid = problems.is_empty();
    let mut text: String = (problems.iter())
        .map(|problem| one_line(problem["message"].as_str().unwrap_or_default()) + "\n")
        .collect();
    if valid {
        text = format!("{path}: valid\n");
    }
    Done {
        json: json!({"path": path, "valid": valid, "problems": problems}),
        text,
        code: if valid { OK } else { FINDINGS },
    }
}
