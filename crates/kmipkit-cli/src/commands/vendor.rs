//! `kmipkit vendor check FILE`: all that is wrong in the file with what a
//! vendor's product adds to KMIP, as the library would say it, for whoever
//! makes that product (docs/vendors.md).

use serde_json::{Value, json};

use crate::args::{Args, Command, Run, command};
use crate::{Done, FINDINGS, Failure, OK, one_line};

/// Its commands.
pub const COMMANDS: &[Command] = &[command(
    "vendor check",
    "FILE",
    &[],
    "Checks the file with what a vendor's product adds to KMIP (vendor.yaml), without the server: all that is wrong, each with its line and an example of the right thing.",
    "kmipkit vendor check vendor.yaml",
    Run::Offline(check),
)];

fn check(args: &Args) -> Result<Done, Failure> {
    let path = args.operand()?;
    let text = std::fs::read_to_string(path)
        .map_err(|error| Failure::Other(format!("{path}: {error}"), None))?;
    let refused = kmipkit::vendors::check(&text).err();
    let problems: Vec<Value> = (refused.iter())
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
    Ok(Done {
        json: json!({"path": path, "valid": valid, "problems": problems}),
        text,
        code: if valid { OK } else { FINDINGS },
    })
}
