//! That every language has the names of every product: as many tags, values
//! and vendor attributes as `vendors/<product>/vendor.yaml` has, with the same
//! numbers and *Attribute Names*, whatever each language calls them.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::codegen::Spec;
use crate::ident;
use crate::vendors::Constants;

/// Where a language has the constants of a product: a file, and the line that
/// starts them and the one that ends them; all of it if there is none.
fn places(module: &str) -> Result<[(&'static str, String, String, String); 8], String> {
    let class = ident::camel(module, module)?;
    let all = || (String::new(), String::new());
    let place = |language, file: String, (from, to)| (language, file, from, to);
    Ok([
        place(
            "Rust",
            format!("crates/kmipkit/src/vendors/generated/{module}.rs"),
            all(),
        ),
        place(
            "C",
            "crates/kmipkit-ffi/include/kmipkit_constants.h".into(),
            (
                format!("(vendors/{module} in the repository)"),
                String::new(),
            ),
        ),
        place(
            "Java",
            format!("bindings/java/src/main/java/io/github/kmipkit/vendors/{class}.java"),
            all(),
        ),
        place(
            "C#",
            format!("bindings/csharp/src/KmipKit/Generated/Vendors/{class}.g.cs"),
            all(),
        ),
        place(
            "C++",
            "bindings/cpp/include/kmipkit/generated/constants.hpp".into(),
            (
                format!("namespace kmipkit::vendors::{module} {{"),
                format!("}} // namespace kmipkit::vendors::{module}"),
            ),
        ),
        place(
            "Python",
            "bindings/python/src/kmipkit/vendors.py".into(),
            (format!("class {class}:"), "class ".into()),
        ),
        place(
            "Go",
            format!("bindings/go/{module}/constants_gen.go"),
            all(),
        ),
        place(
            "Node.js",
            "bindings/node/src/vendors.ts".into(),
            (format!("export const {class} = {{"), "} as const;".into()),
        ),
    ])
}

/// The numbers in hexadecimal that `text` defines, and what it has between
/// quotes, each with how many times. Comments are left out.
fn defined(text: &str) -> (BTreeMap<u32, usize>, BTreeMap<String, usize>) {
    let mut numbers = BTreeMap::new();
    let mut quoted = BTreeMap::new();
    // A documentation string of Python may have several lines.
    let mut inside = false;
    for line in text.lines().map(str::trim) {
        let was_inside = inside;
        if line.matches("\"\"\"").count() == 1 {
            inside = !inside;
        }
        if was_inside
            || ["//", "/*", "*", "\"\"\""]
                .iter()
                .any(|c| line.starts_with(c))
        {
            continue;
        }
        for (at, _) in line.match_indices("0x") {
            let digits: String = line[at + 2..]
                .chars()
                .filter(|c| *c != '_')
                .take_while(char::is_ascii_hexdigit)
                .collect();
            if let Ok(number) = u32::from_str_radix(&digits, 16) {
                *numbers.entry(number).or_default() += 1;
            }
        }
        for quote in ['"', '\''] {
            for part in line.split(quote).skip(1).step_by(2) {
                *quoted.entry(part.to_owned()).or_default() += 1;
            }
        }
    }
    (numbers, quoted)
}

/// What `text`, of a language, does not have of the product, or has twice.
fn problems_of(language: &str, vendor: &Constants, text: &str) -> Vec<String> {
    let mut expected = BTreeMap::new();
    let tags = vendor.tags.iter().map(|tag| tag.value);
    for value in tags.chain(vendor.values.iter().map(|(_, value)| value.value)) {
        *expected.entry(value).or_insert(0_usize) += 1;
    }
    let (numbers, quoted) = defined(text);
    let product = &vendor.product;
    let mut problems = Vec::new();
    let of_a_vendor = |number: &&u32| matches!(number, 0x54_0000..=0x54_FFFF | 0x8000_0000..);
    for number in expected.keys().chain(numbers.keys().filter(of_a_vendor)) {
        let (wanted, found) = (expected.get(number), numbers.get(number));
        if wanted != found {
            problems.push(format!(
                "{language} has {} names of {product} for 0x{number:X}, not {}: run its generator",
                found.unwrap_or(&0),
                wanted.unwrap_or(&0),
            ));
        }
    }
    for one in &vendor.attributes {
        let found = quoted.get(&one.attribute_name).unwrap_or(&0);
        if *found != 1 {
            problems.push(format!(
                "{language} has {found} names of {product} for the vendor attribute {}, not 1: \
                 run its generator",
                one.attribute_name
            ));
        }
    }
    problems.sort();
    problems.dedup();
    problems
}

/// Every language that does not have the names of a product.
pub(crate) fn problems(root: &Path) -> Result<Vec<String>, String> {
    let spec = Spec::load(&root.join("spec"))?;
    let mut problems = Vec::new();
    for vendor in crate::vendors::constants(root, &spec)? {
        for (language, file, from, to) in places(&vendor.module)? {
            let text = fs::read_to_string(root.join(&file)).map_err(|e| format!("{file}: {e}"))?;
            problems.extend(problems_of(language, &vendor, part(&text, &from, &to)));
        }
    }
    Ok(problems)
}

/// From the line that has `from` to the next that starts with `to`. With no
/// `to`, to the next empty line that no line of a product follows: the end of
/// the constants of that product in C.
fn part<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    let Some(at) = text.find(from) else {
        return "";
    };
    let rest = &text[at + from.len()..];
    let end = if from.is_empty() {
        None
    } else if to.is_empty() {
        rest.find("in the repository)").or(rest.find("#endif"))
    } else {
        rest.find(&format!("\n{to}"))
    };
    &rest[..end.unwrap_or(rest.len())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_language_without_a_name_is_told() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(problems(&root).unwrap(), Vec::<String>::new());
        let spec = Spec::load(&root.join("spec")).unwrap();
        let vendor = crate::vendors::constants(&root, &spec)
            .unwrap()
            .into_iter()
            .find(|vendor| vendor.module == "cosmian")
            .unwrap();
        for (language, file, from, to) in places("cosmian").unwrap() {
            let text = fs::read_to_string(root.join(&file)).unwrap();
            let text = part(&text, &from, &to);
            // Without its first name of each kind.
            for name in ["540001", "0054_0001", "hsm-label"] {
                let changed = text.replacen(name, "0", 100);
                if changed != text {
                    let told = problems_of(language, &vendor, &changed);
                    assert_eq!(told.len(), 1, "{language}, without {name}: {told:?}");
                }
            }
        }
    }
}
