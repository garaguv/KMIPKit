//! The library has `unsafe` in one file, `crates/kmipkit/src/module.rs`
//! (docs/decisions/0071-envelope-suite-2.md). The compiler refuses it in any
//! other (`unsafe_code = "deny"`), unless that file allows it to itself, which
//! is what this looks for.

use std::fs;
use std::path::Path;

/// The one file.
const ALLOWED: &str = "module.rs";

/// What breaks the rule, each as `path:line: ...`.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let source = root.join("crates/kmipkit/src");
    let mut problems = Vec::new();
    let files = crate::rust_files(&source).map_err(|e| format!("{}: {e}", source.display()))?;
    for path in files {
        if path == source.join(ALLOWED) {
            continue;
        }
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let name = path.strip_prefix(root).unwrap_or(&path).display();
        problems.extend(lines(&text).map(|line| {
            format!(
                "{name}:{line}: `unsafe` in the library is in crates/kmipkit/src/{ALLOWED} only"
            )
        }));
    }
    Ok(problems)
}

/// The numbers of the lines of `text` that have `unsafe`, or allow it, and are
/// not a comment.
fn lines(text: &str) -> impl Iterator<Item = usize> {
    text.lines().enumerate().filter_map(|(number, line)| {
        let code = line.split("//").next().unwrap_or_default();
        code.contains("unsafe").then_some(number + 1)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn finds_the_blocks_and_who_allows_them_and_not_the_comments() {
        let text =
            "// unsafe\n#![allow(unsafe_code)]\nlet a = unsafe { b() }; // SAFETY\n//! unsafe";
        assert_eq!(super::lines(text).collect::<Vec<_>>(), [2, 3]);
    }
}
