//! A structure of `kmipkit::protocol` with public fields is `#[non_exhaustive]`:
//! a later KMIP adds a field to it, and that must break nobody. The tables
//! (`payload!`, `structure!`) say it by themselves.

use std::fs;
use std::path::Path;

const DIRECTORY: &str = "crates/kmipkit/src/protocol";

/// Those declared by hand that do not say it.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let mut found = Vec::new();
    let mut directories = vec![root.join(DIRECTORY)];
    while let Some(directory) = directories.pop() {
        let entries = fs::read_dir(&directory);
        let entries = entries.map_err(|e| format!("{}: {e}", directory.display()))?;
        for path in entries.filter_map(|entry| Some(entry.ok()?.path())) {
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let source = fs::read_to_string(&path);
                let source = source.map_err(|e| format!("{}: {e}", path.display()))?;
                for name in closed(&source) {
                    let path = path.strip_prefix(root).unwrap_or(&path).display();
                    found.push(format!("{path}: {name} is not #[non_exhaustive]"));
                }
            }
        }
    }
    Ok(found)
}

fn closed(source: &str) -> Vec<&str> {
    let mut found = Vec::new();
    // A structure of its own begins at the first column: one of a table does not.
    for (at, _) in source.match_indices("\npub struct ") {
        let after = &source[at + "\npub struct ".len()..];
        // One without fields of its own is `Name;` or `Name(..);`.
        let declared = after.split_once(" {\n");
        let Some((name, body)) = declared.filter(|(name, _)| !name.contains('\n')) else {
            continue;
        };
        let body = body.split_once("\n}").map_or("", |(body, _)| body);
        let mut before = source[..at].lines().rev();
        let mut attributes = before.by_ref().take_while(|line| !line.starts_with("///"));
        if (body.starts_with("    pub ") || body.contains("\n    pub "))
            && !attributes.any(|line| line.starts_with("#[non_exhaustive]"))
        {
            found.push(name);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::closed;

    #[test]
    fn a_structure_that_a_field_more_would_break_is_found() {
        let source = "\n/// One.\n#[derive(Debug)]\npub struct One {\n    pub a: i32,\n}\n\
                      \n/// Two.\n#[non_exhaustive]\n#[derive(Debug)]\npub struct Two {\n    pub a: i32,\n}\n\
                      \n/// Three.\npub struct Three {\n    a: i32,\n}\n\
                      \n/// Four.\npub struct Four;\n\nimpl Four {\n    pub fn new() {}\n}\n";
        assert_eq!(closed(source), ["One"]);
    }
}
