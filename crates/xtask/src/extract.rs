//! `cargo xtask extract-spec <docs-dir>`: copies the specification tables into
//! `spec/` as CSV.
//!
//! For each version, the specification `<docs-dir>/<version>/kmip-spec-v<version>.docx`
//! is read and every two-column `Name | Value` table is taken from:
//!
//! - the *Enumerations* chapter: the *Tag Enumeration* table goes to
//!   `spec/<version>/tags.csv`, every other table to `enumerations.csv`;
//! - the *Bit Masks* chapter: every table goes to `masks.csv`.
//!
//! The number and the title of every section go to `sections.csv`: the document
//! numbers its headings by their levels, and so does this.
//!
//! Rows are copied as written, including `(Reserved)`, `(Unused)` and
//! `Extensions` rows. Only cosmetic normalisation is applied to values: the
//! `0x` prefix and spaces are removed, en dashes become `-`, and letters are
//! upper-cased. The SHA-256 of each source document is recorded in
//! `spec/sources.csv`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::docx::{self, Block};
use crate::{VERSIONS, csv};

const ENUMERATIONS_CHAPTER: &str = "Enumerations";
const MASKS_CHAPTER: &str = "Bit Masks";
const TAG_TABLE: &str = "Tag";

pub fn run(docs_dir: &Path, spec_dir: &Path) -> Result<(), String> {
    let mut sources = Vec::new();
    for version in VERSIONS {
        let file = format!("kmip-spec-v{version}.docx");
        let path = docs_dir.join(version).join(&file);
        let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let digest = Sha256::digest(&bytes);
        sources.push(vec![
            version.to_string(),
            file,
            digest.iter().map(|b| format!("{b:02x}")).collect(),
        ]);

        let blocks = docx::read_blocks(&path, &bytes)?;
        let tables = extract_tables(&blocks).map_err(|e| format!("{}: {e}", path.display()))?;
        let out = spec_dir.join(version);
        fs::create_dir_all(&out).map_err(|e| e.to_string())?;
        let sections = sections(&blocks);
        write(&out.join("sections.csv"), &SECTIONS, &sections)?;
        write(&out.join("tags.csv"), &["name", "value"], &tables.tags)?;
        write(
            &out.join("enumerations.csv"),
            &["enumeration", "name", "value"],
            &tables.enumerations,
        )?;
        write(
            &out.join("masks.csv"),
            &["mask", "name", "value"],
            &tables.masks,
        )?;
        println!(
            "{version}: {} tags, {} enumeration rows, {} mask rows",
            tables.tags.len(),
            tables.enumerations.len(),
            tables.masks.len()
        );
    }
    write(
        &spec_dir.join("sources.csv"),
        &["version", "file", "sha256"],
        &sources,
    )
}

/// The columns of `sections.csv`.
pub(crate) const SECTIONS: [&str; 2] = ["number", "title"];

/// The number and the title of every section, in order.
fn sections(blocks: &[Block]) -> Vec<Vec<String>> {
    let mut numbers: Vec<u32> = Vec::new();
    let mut found = Vec::new();
    for block in blocks {
        let Block::Heading { level, text } = block else {
            continue;
        };
        // An empty heading has no number.
        if text.is_empty() {
            continue;
        }
        numbers.resize(usize::from(*level), 0);
        *numbers.last_mut().expect("a level is 1 or more") += 1;
        let number: Vec<String> = numbers.iter().map(ToString::to_string).collect();
        found.push(vec![number.join("."), text.clone()]);
    }
    found
}

fn write(path: &Path, header: &[&str], rows: &[Vec<String>]) -> Result<(), String> {
    fs::write(path, csv::write(header, rows)).map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Default)]
struct Tables {
    tags: Vec<Vec<String>>,
    enumerations: Vec<Vec<String>>,
    masks: Vec<Vec<String>>,
}

fn extract_tables(blocks: &[Block]) -> Result<Tables, String> {
    let mut tables = Tables::default();
    let mut chapter = "";
    let mut section = "";
    let mut seen = BTreeSet::new();

    for block in blocks {
        match block {
            Block::Heading { level: 1, text } => {
                chapter = text;
                section = "";
            }
            Block::Heading { level: 2, text } => section = text,
            Block::Heading { .. } => {}
            Block::Table(rows) => {
                let is_name_value = rows.len() >= 2 && rows[1] == ["Name", "Value"];
                if !is_name_value {
                    continue;
                }
                let in_scope = chapter == ENUMERATIONS_CHAPTER || chapter == MASKS_CHAPTER;
                if !in_scope {
                    return Err(format!(
                        "unexpected Name/Value table under chapter {chapter:?}, section {section:?}"
                    ));
                }
                if !seen.insert((chapter, section)) {
                    return Err(format!("two Name/Value tables in section {section:?}"));
                }
                let data = rows[2..].iter().map(|row| {
                    if row.len() != 2 {
                        return Err(format!("section {section:?}: row with {} cells", row.len()));
                    }
                    Ok((row[0].clone(), normalize_value(&row[1])))
                });

                if chapter == MASKS_CHAPTER {
                    for row in data {
                        let (name, value) = row?;
                        tables.masks.push(vec![section.to_string(), name, value]);
                    }
                    continue;
                }
                let enumeration = section.strip_suffix(" Enumeration").ok_or_else(|| {
                    format!("enumeration section {section:?} does not end with \"Enumeration\"")
                })?;
                for row in data {
                    let (name, value) = row?;
                    if enumeration == TAG_TABLE {
                        tables.tags.push(vec![name, value]);
                    } else {
                        tables
                            .enumerations
                            .push(vec![enumeration.to_string(), name, value]);
                    }
                }
            }
        }
    }
    if tables.tags.is_empty() {
        return Err("no Tag Enumeration table found".into());
    }
    Ok(tables)
}

/// `"0x42016A"` → `"42016A"`, `"000000 - 420000"` → `"000000-420000"`.
fn normalize_value(value: &str) -> String {
    let v = value.trim();
    let v = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    v.replace(['–', '—'], "-")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_values() {
        assert_eq!(normalize_value("0x42016a"), "42016A");
        assert_eq!(normalize_value("540000 – 54FFFF"), "540000-54FFFF");
        assert_eq!(normalize_value("8XXXXXXX"), "8XXXXXXX");
    }

    fn table(rows: &[&[&str]]) -> Block {
        Block::Table(
            rows.iter()
                .map(|r| r.iter().map(ToString::to_string).collect())
                .collect(),
        )
    }

    fn heading(level: u8, text: &str) -> Block {
        Block::Heading {
            level,
            text: text.into(),
        }
    }

    #[test]
    fn sorts_tables_into_tags_enumerations_and_masks() {
        let blocks = [
            heading(1, "Enumerations"),
            heading(2, "State Enumeration"),
            table(&[&["State"], &["Name", "Value"], &["Active", "00000002"]]),
            heading(2, "Tag Enumeration"),
            table(&[&["Tag"], &["Name", "Value"], &["Activation Date", "420001"]]),
            heading(1, "Bit Masks"),
            heading(2, "Storage Status Mask"),
            table(&[&["x"], &["Name", "Value"], &["Archived", "00000002"]]),
        ];
        let t = extract_tables(&blocks).unwrap();
        assert_eq!(t.tags, [["Activation Date", "420001"]]);
        assert_eq!(t.enumerations, [["State", "Active", "00000002"]]);
        assert_eq!(t.masks, [["Storage Status Mask", "Archived", "00000002"]]);
    }

    #[test]
    fn numbers_the_sections() {
        let blocks = [
            heading(1, "Objects"),
            heading(2, "Certificate"),
            heading(2, ""),
            heading(1, "Operations"),
            heading(2, "Client-to-Server Operations"),
            heading(3, "Activate"),
            heading(3, "Archive"),
            heading(2, "Server-to-Client Operations"),
        ];
        let numbers: Vec<String> = sections(&blocks).iter().map(|row| row[0].clone()).collect();
        assert_eq!(numbers, ["1", "1.1", "2", "2.1", "2.1.1", "2.1.2", "2.2"]);
    }

    #[test]
    fn rejects_name_value_tables_elsewhere() {
        let blocks = [
            heading(1, "Objects"),
            table(&[&["x"], &["Name", "Value"], &["a", "00000001"]]),
            heading(1, "Enumerations"),
            heading(2, "Tag Enumeration"),
            table(&[&["Tag"], &["Name", "Value"], &["Activation Date", "420001"]]),
        ];
        assert!(extract_tables(&blocks).is_err());
    }
}
