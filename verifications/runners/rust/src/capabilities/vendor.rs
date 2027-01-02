//! Developer-owned lists of supplemental XML cases for capability rows.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kmipkit::Version;
use kmipkit_oasis_player::Case;
use saphyr_parser::{Event, Parser};

use crate::catalogue::TABLES;
use crate::options;

#[derive(Default)]
pub(super) struct Extensions {
    table: &'static str,
    cases: BTreeMap<String, Vec<(PathBuf, String)>>,
}

impl Extensions {
    pub fn load() -> Result<Self, String> {
        let Some(table) = TABLES.iter().find(|table| {
            table.suite == "vendor" && table.part != "cases" && options::vendor_is(table.part)
        }) else {
            return Ok(Self::default());
        };
        let product = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendors")
            .join(table.part);
        let file = product.join("extensions.yaml");
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(format!("{}: {error}", file.display())),
        };
        let wrong = |error: String| format!("{}: {error}", file.display());
        let mut cases = BTreeMap::new();
        for (row, names) in mapping(&text).map_err(wrong)? {
            if !table.rows.contains(&row.as_str()) {
                return Err(wrong(format!("unknown capability {row:?}")));
            }
            let mut files = Vec::new();
            for name in names {
                let relative = Path::new(&name);
                if relative.file_name() != Some(relative.as_os_str())
                    || relative.extension().is_none_or(|ext| ext != "xml")
                {
                    return Err(wrong(format!(
                        "expected the name of an XML case, got {name:?}"
                    )));
                }
                let path = product.join("cases").join(relative);
                let case = Case::load(&path).map_err(wrong)?;
                let version = case
                    .version()
                    .ok_or_else(|| wrong(format!("{name}: missing KMIP version")))?;
                files.push((path, version));
            }
            cases.insert(row, files);
        }
        Ok(Self {
            table: table.key,
            cases,
        })
    }

    pub fn files(&self, version: Version, selected: impl Fn(&str, &str) -> bool) -> Vec<&Path> {
        let version = version.to_string();
        let mut files = Vec::new();
        for (row, cases) in &self.cases {
            if selected(self.table, row) {
                for (file, of) in cases {
                    if *of == version && !files.contains(&file.as_path()) {
                        files.push(file.as_path());
                    }
                }
            }
        }
        files
    }

    pub fn rows_for<'a>(
        &'a self,
        variant: &'a str,
        version: Version,
    ) -> impl Iterator<Item = (&'a str, &'a str)> {
        let version = version.to_string();
        self.cases
            .iter()
            .filter(move |(_, cases)| {
                cases.iter().any(|(path, of)| {
                    *of == version
                        && path.file_stem().is_some_and(|stem| {
                            crate::checks::oasis::without_version(&stem.to_string_lossy())
                                == variant
                        })
                })
            })
            .map(|(row, _)| (self.table, row.as_str()))
    }
}

/// One YAML mapping from capability name to a list of XML file names.
fn mapping(text: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut parser = Parser::new_from_str(text);
    let mut next = || match parser.next_event() {
        Some(Ok((event, _))) => Ok(event),
        Some(Err(error)) => Err(error.to_string()),
        None => Err("unexpected end of YAML".into()),
    };
    if !matches!(next()?, Event::StreamStart)
        || !matches!(next()?, Event::DocumentStart(_))
        || !matches!(next()?, Event::MappingStart(..))
    {
        return Err("expected a mapping from capability names to lists of XML files".into());
    }
    let mut rows = BTreeMap::new();
    loop {
        let row = match next()? {
            Event::MappingEnd => break,
            Event::Scalar(row, ..) => row.into_owned(),
            _ => return Err("expected a capability name".into()),
        };
        if !matches!(next()?, Event::SequenceStart(..)) {
            return Err(format!("{row}: expected a list of XML files"));
        }
        let mut files = Vec::new();
        loop {
            match next()? {
                Event::SequenceEnd => break,
                Event::Scalar(file, ..) => files.push(file.into_owned()),
                _ => return Err(format!("{row}: expected an XML file name")),
            }
        }
        if rows.insert(row.clone(), files).is_some() {
            return Err(format!("duplicate capability {row:?}"));
        }
    }
    if !matches!(next()?, Event::DocumentEnd) || !matches!(next()?, Event::StreamEnd) {
        return Err("expected a single YAML document".into());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_the_repository_mapping() {
        let rows = mapping(include_str!("../../../../vendors/cosmian/extensions.yaml")).unwrap();
        assert_eq!(rows["AES-GCM-SIV"], ["AES-GCM-SIV-1-21.xml"]);
        assert!(mapping("a: [one.xml]\na: [two.xml]\n").is_err());
    }
}
