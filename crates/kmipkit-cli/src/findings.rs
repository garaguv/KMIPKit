//! `--policy-mode`: whether what the policies do not allow is refused, or sent
//! and told. What was told is kept here until the command ends.

use std::sync::Mutex;

use kmipkit::spec::Enumeration;
use kmipkit_agility::{FindingKind, Guard, Mode};
use serde_json::{Value, json};

use crate::args::Args;
use crate::{Failure, plain};

/// What the policies did not allow and was sent all the same.
static FOUND: Mutex<Vec<Value>> = Mutex::new(Vec::new());

/// What the policies do: they refuse, unless `--policy-mode warn`.
pub fn mode(args: &Args) -> Result<Mode, Failure> {
    match args.value("policy-mode") {
        None | Some("enforce") => Ok(Mode::Enforce),
        Some("warn") => Ok(Mode::Warn),
        Some(other) => Err(Failure::Usage(format!(
            "--policy-mode {other}: enforce or warn"
        ))),
    }
}

/// Has `guard` tell what it would have refused or filled in, if it only warns.
/// What a `warn` rule finds is allowed, and is not one of them.
pub fn listen(guard: &Guard) {
    if guard.mode() != Mode::Warn {
        return;
    }
    guard.on_finding(|finding| {
        if finding.enforced {
            return;
        }
        let operation = finding.operation.map(Enumeration::name);
        let kind = match finding.kind {
            FindingKind::Filled => "not-filled",
            _ => "not-allowed",
        };
        let asked = operation.unwrap_or("a request");
        tell(
            format!(
                "policy {:?}, rule {:?}: {asked}: {}",
                finding.policy, finding.rule, finding.message
            ),
            json!({"kind": kind, "policy": finding.policy, "rule": finding.rule,
                "operation": operation, "message": finding.message}),
        );
    });
}

/// Says what the library refuses by itself with the policies enforced, and does
/// without a word when they only warn: it is asked first. What the request
/// itself showed was told already.
pub fn refused(operation: &str, why: &str) {
    let told = |finding: &Value| {
        let (policy, rule) = (finding["policy"].as_str(), finding["rule"].as_str());
        let message = finding["message"].as_str().unwrap_or_default();
        let both = policy.zip(rule);
        both.is_some_and(|(policy, rule)| {
            why.contains(&format!("policy {policy:?}, rule {rule:?}: {message}"))
        })
    };
    if FOUND
        .lock()
        .expect("nothing fails with it")
        .iter()
        .any(told)
    {
        return;
    }
    tell(
        format!("{operation}: {why}"),
        json!({"kind": "not-allowed", "policy": null, "rule": null,
            "operation": operation, "message": why}),
    );
}

/// Says one on standard error, in a line, and keeps it.
fn tell(line: String, finding: Value) {
    let line = plain(&line).replace('\n', "\\n");
    eprintln!("kmipkit: warning: against the policies: {line}");
    let mut found = FOUND.lock().expect("nothing fails with it");
    found.push(finding);
}

/// Those that were told.
pub fn take() -> Vec<Value> {
    std::mem::take(&mut *FOUND.lock().expect("nothing fails with it"))
}
