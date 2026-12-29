//! A command done for each identifier of the standard input: `key list --ids |
//! kmipkit key activate -`.

use std::io::BufRead;

use serde_json::{Value, json};

use crate::args::Args;
use crate::{Done, FAILED, Failure, OK, dry_run, one_line};

/// Does it for each line. One that fails does not stop the others, unless the
/// server does not answer any more; and the exit status says it.
pub fn id(
    args: &Args,
    mut function: impl FnMut(&Args) -> Result<Done, Failure>,
) -> Result<Done, Failure> {
    let asks = args.command.flags.iter().any(|flag| flag.name == "yes");
    if asks && !args.on("yes") && !args.on("dry-run") {
        return Err(Failure::Usage(
            "the identifiers come from the standard input, so --yes is required".into(),
        ));
    }
    let lines: Vec<String> = std::io::stdin()
        .lock()
        .lines()
        .collect::<Result<_, _>>()
        .map_err(|error| Failure::Other(format!("standard input: {error}"), None))?;
    let (mut results, mut text, mut code) = (Vec::new(), String::new(), OK);
    let (mut lost, mut usage, mut only_usage) = (false, None, true);
    // As they are: a space may be of the identifier.
    for id in lines.iter().filter(|id| !id.is_empty()) {
        let failure = if lost {
            Failure::Other("not tried: the connection was lost".into(), None)
        } else {
            match dry_run::ended(function(&args.with_id(id))) {
                Ok(done) => {
                    results.push(done.json);
                    text.push_str(&done.text);
                    // To have failed says more than to have found something.
                    code = match (code, done.code) {
                        (FAILED, _) | (_, FAILED) => FAILED,
                        (before, now) => before.max(now),
                    };
                    only_usage = false;
                    continue;
                }
                Err(failure) => failure,
            }
        };
        lost |= matches!(&failure, Failure::Kmip(error) if error.is_connection_failure());
        let (kind, message, hint) = failure.said();
        results.push(json!({"id": id, "error": {"kind": kind, "message": message, "hint": hint}}));
        text.push_str(&(one_line(&format!("{id}: ({kind}) {message}")) + "\n"));
        code = FAILED;
        match failure {
            Failure::Usage(_) => usage = usage.or(Some(failure)),
            _ => only_usage = false,
        }
    }
    // It is wrong for every one, and nothing was done.
    if let Some(failure) = usage.filter(|_| only_usage) {
        return Err(failure);
    }
    Ok(Done {
        json: json!({"results": Value::Array(results)}),
        text,
        code,
    })
}
