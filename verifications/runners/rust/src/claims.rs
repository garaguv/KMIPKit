//! What a server's documentation says it supports, read from a file, so that
//! the report can compare it with what the checks measure. The format is
//! described at the top of `verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims`.

use std::collections::{BTreeMap, BTreeSet};

use kmipkit::Version;

use crate::catalogue::TABLES;
use crate::harness::Area;

/// What the documentation says about one row, for one KMIP version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// Supported.
    Yes,
    /// Not implemented.
    No,
    /// Not defined in that KMIP version.
    NotApplicable,
    /// Not mentioned.
    Unlisted,
    /// Not covered: the file says nothing of that KMIP version, or has no
    /// section for the table. Nothing is compared.
    NotCovered,
}

/// The claims about one row.
#[derive(Debug, Clone, Default)]
struct Row {
    /// By version, in the order of [`Claims::versions`].
    claims: Vec<Claim>,
    remark: String,
}

/// The claims of one product.
#[derive(Debug, Clone, Default)]
pub struct Claims {
    /// The product and version the claims are about.
    pub product: String,
    /// Where they were read.
    pub source: String,
    /// The KMIP versions they tell apart.
    pub versions: Vec<Version>,
    sources: BTreeMap<Area, String>,
    /// The tables the file has a section for.
    tables: BTreeSet<Area>,
    rows: BTreeMap<(Area, String), Row>,
}

fn version(text: &str) -> Option<Version> {
    Version::ALL
        .iter()
        .copied()
        .find(|version| version.to_string() == text)
}

impl Claims {
    /// Reads a claims file. The error says the line that is wrong.
    pub fn parse(text: &str) -> Result<Claims, String> {
        let mut claims = Claims::default();
        let mut table = None;
        for (number, line) in text.lines().enumerate() {
            let wrong = |what: String| format!("line {}: {what}", number + 1);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(key) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                let found = TABLES.iter().find(|t| t.key == key);
                let found = found.ok_or_else(|| wrong(format!("no table is called {key}")))?;
                claims.tables.insert(found.area);
                table = Some(found);
                continue;
            }
            if let Some((name, rest)) = line.split_once(" = ") {
                let table = table.ok_or_else(|| wrong("a row before any [table]".into()))?;
                if !table.rows.contains(&name) {
                    return Err(wrong(format!("the table {} has no row {name}", table.key)));
                }
                let (values, remark) = rest.split_once(" | ").unwrap_or((rest, ""));
                let mut row = Row {
                    claims: Vec::new(),
                    remark: remark.trim().into(),
                };
                for value in values.split_whitespace() {
                    row.claims.push(match value {
                        "yes" => Claim::Yes,
                        "no" => Claim::No,
                        "n/a" => Claim::NotApplicable,
                        "-" => Claim::Unlisted,
                        other => return Err(wrong(format!("{other} is not yes, no, n/a or -"))),
                    });
                }
                if row.claims.len() == 1 {
                    row.claims = vec![row.claims[0]; claims.versions.len()];
                }
                if row.claims.len() != claims.versions.len() {
                    return Err(wrong(format!(
                        "{} claims for {} versions",
                        row.claims.len(),
                        claims.versions.len()
                    )));
                }
                claims.rows.insert((table.area, name.into()), row);
                continue;
            }
            match (line.split_once(':'), table) {
                (Some(("source", value)), Some(table)) => {
                    claims.sources.insert(table.area, value.trim().into());
                }
                (Some(("source", value)), None) => claims.source = value.trim().into(),
                (Some(("product", value)), None) => claims.product = value.trim().into(),
                (Some(("versions", value)), None) => {
                    for text in value.split_whitespace() {
                        let version = version(text)
                            .ok_or_else(|| wrong(format!("{text} is not a KMIP version")))?;
                        claims.versions.push(version);
                    }
                }
                _ => return Err(wrong(format!("cannot read \"{line}\""))),
            }
        }
        if claims.versions.is_empty() {
            return Err("no \"versions:\" line".into());
        }
        Ok(claims)
    }

    /// What is claimed about a row in a KMIP version: [`Claim::NotCovered`]
    /// if the file does not have the version or a section for the table,
    /// [`Claim::Unlisted`] if it has both and not the row.
    pub fn claim(&self, area: Area, row: &str, version: Version) -> Claim {
        let Some(column) = self.versions.iter().position(|v| *v == version) else {
            return Claim::NotCovered;
        };
        if !self.tables.contains(&area) {
            return Claim::NotCovered;
        }
        match self.rows.get(&(area, row.to_string())) {
            Some(row) => row.claims[column],
            None => Claim::Unlisted,
        }
    }

    /// The remark about a row; empty if there is none.
    pub fn remark(&self, area: Area, row: &str) -> &str {
        self.rows
            .get(&(area, row.to_string()))
            .map_or("", |row| row.remark.as_str())
    }

    /// Where the claims of a table were read.
    pub fn source_of(&self, area: Area) -> Option<&str> {
        self.sources.get(&area).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cosmian_claims_are_read() {
        let text = include_str!("../../../vendors/cosmian/claims/cosmian-kms-5.30.0.claims");
        let claims = Claims::parse(text).expect("the file is well formed");
        assert_eq!(claims.product, "Cosmian KMS 5.30.0");
        assert_eq!(claims.versions, [Version::V2_0, Version::V2_1]);
        let claim = |row, version| claims.claim(Area::Operation, row, version);
        assert_eq!(claim("Activate", Version::V2_0), Claim::Yes);
        assert_eq!(claim("Archive", Version::V2_1), Claim::No);
        assert_eq!(
            claim("Get Constraints", Version::V2_0),
            Claim::NotApplicable
        );
        assert_eq!(claim("Get Constraints", Version::V2_1), Claim::Yes);
        // A row the file does not have, and a version it does not cover.
        assert_eq!(claim("Adjust Attribute", Version::V2_1), Claim::Unlisted);
        assert_eq!(claim("Activate", Version::V3_0), Claim::NotCovered);
        // A table the file has no section for.
        assert_eq!(
            claims.claim(Area::Connection, "TLS 1.2", Version::V2_1),
            Claim::NotCovered
        );
        assert!(claims.source_of(Area::Operation).is_some());
        assert!(!claims.remark(Area::ObjectType, "Opaque Object").is_empty());
    }

    #[test]
    fn the_eskm_claims_are_read() {
        let text = include_str!("../../../vendors/utimaco/claims/utimaco-eskm-8.54.9.claims");
        let claims = Claims::parse(text).expect("the file is well formed");
        assert_eq!(claims.product, "Utimaco ESKM 8.54.9");
        let claim = |row, version| claims.claim(Area::Operation, row, version);
        assert_eq!(claim("Certify", Version::V2_1), Claim::Yes);
        assert_eq!(claim("Ping", Version::V2_0), Claim::NotApplicable);
        // The guide does not mention it.
        assert_eq!(claim("Login", Version::V2_1), Claim::Unlisted);
        // It says nothing of KMIP 3.0, and has no table of key formats.
        assert_eq!(claim("Certify", Version::V3_0), Claim::NotCovered);
        assert_eq!(
            claims.claim(Area::KeyFormat, "Symmetric Key: Raw", Version::V2_1),
            Claim::NotCovered
        );
        assert_eq!(
            claims.claim(Area::Attribute, "Rotate Name", Version::V2_1),
            Claim::Unlisted
        );
        assert_eq!(
            claims.claim(Area::Connection, "TLS 1.2", Version::V2_1),
            Claim::Yes
        );
    }

    #[test]
    fn one_claim_counts_for_every_version() {
        let claims = Claims::parse("versions: 2.0 2.1 3.0\n[operations]\nGet = yes | always\n")
            .expect("well formed");
        for &version in Version::ALL {
            assert_eq!(claims.claim(Area::Operation, "Get", version), Claim::Yes);
        }
        assert_eq!(claims.remark(Area::Operation, "Get"), "always");
    }

    #[test]
    fn what_is_wrong_is_said_with_its_line() {
        let wrong = |text: &str| Claims::parse(text).expect_err("not well formed");
        assert!(wrong("versions: 2.0\n[operations]\nFly = yes\n").starts_with("line 3"));
        assert!(wrong("versions: 2.0\n[flying]\n").starts_with("line 2"));
        assert!(wrong("versions: 2.0 2.1\n[operations]\nGet = yes no no\n").contains("3 claims"));
        assert!(wrong("versions: 4.0\n").contains("not a KMIP version"));
        assert!(wrong("[operations]\nGet = perhaps\n").contains("perhaps"));
    }
}
