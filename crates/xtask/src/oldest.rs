//! The oldest version of each language (decision 0094): what a package says is
//! what its workflow tests first.

use std::fs;
use std::path::Path;

/// The project files of a language, the text its version is after, its workflow,
/// and the text that the versions of the matrix are after.
type Language = (
    &'static [&'static str],
    &'static str,
    &'static str,
    &'static str,
);

const LANGUAGES: [Language; 4] = [
    (
        &[
            "bindings/java/pom.xml",
            "bindings/java-agility/pom.xml",
            "bindings/java-spring-boot/pom.xml",
        ],
        "<maven.compiler.release>",
        ".github/workflows/java.yml",
        "java: ['",
    ),
    (
        &[
            "bindings/csharp/src/KmipKit/KmipKit.csproj",
            "bindings/csharp-agility/src/KmipKit.Agility/KmipKit.Agility.csproj",
            "bindings/csharp-aspnetcore/src/KmipKit.AspNetCore/KmipKit.AspNetCore.csproj",
        ],
        "<TargetFramework>net",
        ".github/workflows/csharp.yml",
        "dotnet: ['",
    ),
    (
        &[
            "bindings/python/pyproject.toml",
            "bindings/python-agility/pyproject.toml",
        ],
        "requires-python = \">=",
        ".github/workflows/python.yml",
        "python: ['",
    ),
    (
        &["bindings/go/go.mod", "bindings/go-agility/go.mod"],
        "\ngo ",
        ".github/workflows/go.yml",
        "go: ['",
    ),
];

/// Where a package says another version than the oldest that is tested.
pub fn problems(root: &Path) -> Result<Vec<String>, String> {
    let version = |file: &str, before: &str| -> Result<String, String> {
        let text = fs::read_to_string(root.join(file)).map_err(|e| format!("{file}: {e}"))?;
        first(&text, before).ok_or_else(|| format!("{file}: no version after `{before}`"))
    };
    let mut found = Vec::new();
    for (files, before, workflow, matrix) in LANGUAGES {
        let tested = version(workflow, matrix)?;
        for file in files {
            let said = version(file, before)?;
            if said != tested {
                found.push(format!(
                    "{file} says {said}, and the oldest that {workflow} tests is {tested}"
                ));
            }
        }
    }
    Ok(found)
}

/// The version after `before`, as MAJOR or MAJOR.MINOR: `8.0` of `8.0.x`.
fn first(text: &str, before: &str) -> Option<String> {
    let (_, after) = text.split_once(before)?;
    let end = after.find(|c: char| !c.is_ascii_digit() && c != '.');
    let numbers = after[..end.unwrap_or(after.len())].split('.');
    let numbers: Vec<&str> = numbers.filter(|part| !part.is_empty()).take(2).collect();
    (!numbers.is_empty()).then(|| numbers.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_version_is_read_as_far_as_it_says_the_language() {
        assert_eq!(first("dotnet: ['8.0.x']", "['").as_deref(), Some("8.0"));
        assert_eq!(first("\ngo 1.26.0\n", "\ngo ").as_deref(), Some("1.26"));
        assert_eq!(first("java: ['25']", "['").as_deref(), Some("25"));
        assert_eq!(first("go: [stable]", "['"), None);
    }
}
