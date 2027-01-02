//! The Markdown declaration, and the per-configuration selection it gives the harness.

mod report;
mod vendor;

pub use report::render;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use crate::checks_file::{self, Entry};

use kmipkit::Version;

use crate::catalogue::{TABLES, Table, table};
use crate::harness::{Area, Config, Transport};
use crate::options::{self, option};

const COLUMNS: [&str; 4] = ["Capability", "2.0", "2.1", "3.0"];
const TRANSPORTS: &str = "Transports";
const OPERATIONS: [&str; 3] = [
    include_str!("../../../../spec/2.0/enumerations.csv"),
    include_str!("../../../../spec/2.1/enumerations.csv"),
    include_str!("../../../../spec/3.0/enumerations.csv"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Declared,
    Unsupported,
    Unknown,
    Inapplicable,
}

impl Mark {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "X" => Self::Declared,
            "-" => Self::Unsupported,
            "?" => Self::Unknown,
            "N/A" => Self::Inapplicable,
            _ => return None,
        })
    }

    fn selected(self) -> bool {
        matches!(self, Self::Declared | Self::Unknown)
    }
}

type Marks = [Mark; 3];
type Rows = BTreeMap<String, Marks>;

pub struct Plan {
    source: Option<String>,
    tables: BTreeMap<&'static str, Rows>,
    transports: Option<Rows>,
    test: Option<String>,
    extensions: vendor::Extensions,
}

fn version_index(version: Version) -> usize {
    match version {
        Version::V2_0 => 0,
        Version::V2_1 => 1,
        Version::V3_0 => 2,
        _ => unreachable!("extend the capability matrix for each supported version"),
    }
}

fn tables() -> impl Iterator<Item = &'static Table> {
    TABLES
        .iter()
        .filter(|table| table.suite == "kmip" || table.suite == "vendor")
}

fn application(table: &str, row: &str, index: usize) -> bool {
    if table != "operations" {
        return true;
    }
    OPERATIONS[index]
        .lines()
        .filter_map(|line| line.strip_prefix("Operation,"))
        .any(|value| value.rsplit_once(',').is_some_and(|(name, _)| name == row))
}

fn table_named(title: &str) -> Option<&'static Table> {
    tables().find(|table| table.title == title)
}

fn row_cells(line: &str) -> Option<Vec<&str>> {
    let line = line.strip_prefix('|')?.strip_suffix('|')?;
    // The catalog uses no literal vertical bars in row names.
    Some(line.split('|').map(str::trim).collect())
}

/// Writes a blank declaration from the same tables the runner selects from.
pub fn template(vendor: Option<&str>) -> String {
    let mut out = String::from(
        "# KMIP server capabilities\n\n\
         Mark each cell with `X` (declared support), `-` (unsupported), or `?` (try and report).\n\
         `N/A` marks a capability outside the protocol version. Set unused transports to `-`.\n\
         Edit cell values or remove rows outside the scope of the verification.\n",
    );
    fn heading(out: &mut String, title: &str) {
        writeln!(
            out,
            "\n## {title}\n\n| Capability | 2.0 | 2.1 | 3.0 |\n|---|---|---|---|"
        )
        .unwrap();
    }
    heading(&mut out, TRANSPORTS);
    for transport in Transport::ALL {
        let mark = if transport == Transport::TtlvTls {
            "?"
        } else {
            "-"
        };
        writeln!(out, "| {} | {mark} | {mark} | {mark} |", transport.key()).unwrap();
    }
    for table in tables().filter(|table| table.suite == "kmip" || vendor == Some(table.part)) {
        heading(&mut out, table.title);
        for row in table.rows {
            let marks = [0, 1, 2].map(|index| {
                if application(table.key, row, index) {
                    "?"
                } else {
                    "N/A"
                }
            });
            writeln!(
                out,
                "| {row} | {} | {} | {} |",
                marks[0], marks[1], marks[2]
            )
            .unwrap();
        }
    }
    out
}

impl Plan {
    fn parse(source: &str, text: &str) -> Result<Self, String> {
        let mut plan = Self {
            source: Some(source.into()),
            tables: BTreeMap::new(),
            transports: None,
            test: None,
            extensions: vendor::Extensions::default(),
        };
        let mut section = "";
        let mut seen = BTreeSet::new();
        let mut in_table = false;
        let mut fenced = None;
        for (index, line) in text.lines().enumerate() {
            let bad = |error: &str| format!("{source}:{}: {error}", index + 1);
            let line = line.trim();
            if line.starts_with("```") || line.starts_with("~~~") {
                let delimiter = &line[..3];
                if fenced == Some(delimiter) {
                    fenced = None;
                } else if fenced.is_none() {
                    fenced = Some(delimiter);
                }
                continue;
            }
            if fenced.is_some() {
                continue;
            }
            if let Some(title) = line.strip_prefix("## ") {
                section = title.trim();
                in_table = false;
            }
            let Some(cells) = row_cells(line) else {
                if !line.is_empty() {
                    in_table = false;
                }
                continue;
            };
            let table = table_named(section);
            if cells == COLUMNS {
                if table.is_none() && section != TRANSPORTS {
                    return Err(bad(&format!("unknown capability table {section:?}")));
                }
                if !seen.insert(section) {
                    return Err(bad(&format!("duplicate table {section:?}")));
                }
                in_table = true;
                continue;
            }
            if table.is_none() && section != TRANSPORTS {
                continue;
            }
            if !in_table {
                return Err(bad("expected | Capability | 2.0 | 2.1 | 3.0 |"));
            }
            if cells.len() != COLUMNS.len() {
                return Err(bad("expected a capability and three version cells"));
            }
            if cells.iter().all(|cell| {
                let cell = cell.trim_matches(':');
                cell.len() >= 3 && cell.bytes().all(|ch| ch == b'-')
            }) {
                continue;
            }
            let row = cells[0];
            let marks = [1, 2, 3].map(|column| Mark::parse(cells[column]));
            let [Some(a), Some(b), Some(c)] = marks else {
                return Err(bad("expected X, -, ? or N/A in every version cell"));
            };
            let marks = [a, b, c];
            let rows = if let Some(table) = table {
                if !table.rows.contains(&row) {
                    return Err(bad(&format!("unknown capability {row:?} in {section}")));
                }
                for (column, mark) in marks.iter().enumerate() {
                    if !application(table.key, row, column) && mark.selected() {
                        return Err(bad(&format!(
                            "{row} is outside KMIP {}",
                            COLUMNS[column + 1]
                        )));
                    }
                }
                plan.tables.entry(table.key).or_default()
            } else {
                if !Transport::ALL
                    .iter()
                    .any(|transport| transport.key() == row)
                {
                    return Err(bad(&format!("unknown transport {row:?}")));
                }
                plan.transports.get_or_insert_with(Rows::new)
            };
            if rows.insert(row.into(), marks).is_some() {
                return Err(bad(&format!("duplicate capability {row:?}")));
            }
        }
        if plan.tables.is_empty() {
            return Err(format!(
                "{source}: expected at least one capability table with rows"
            ));
        }
        Ok(plan)
    }

    pub fn from_options() -> Result<Option<Arc<Self>>, String> {
        let file = option("capabilities");
        let validate = option("validate");
        let all = option("all").is_some();
        let test = option("test");
        if usize::from(file.is_some()) + usize::from(validate.is_some()) + usize::from(all) > 1 {
            return Err("choose one of --capabilities, --validate or --all".into());
        }
        let Some(mut plan) = file.or(validate).map_or_else(
            || {
                Ok((all || test.is_some()).then(|| Self {
                    source: None,
                    tables: BTreeMap::new(),
                    transports: None,
                    test: None,
                    extensions: vendor::Extensions::default(),
                }))
            },
            |path| {
                let text =
                    std::fs::read_to_string(&path).map_err(|error| format!("{path}: {error}"))?;
                Self::parse(&path, &text).map(Some)
            },
        )?
        else {
            return Ok(None);
        };
        for flag in ["claims", "only"] {
            if option(flag).is_some() {
                return Err(format!("--{flag} cannot be used with a capability run"));
            }
        }
        plan.extensions = vendor::Extensions::load()?;
        for entry in tables().filter(|entry| entry.suite == "vendor" && entry.part != "cases") {
            if let Some(rows) = plan.tables.get(entry.key)
                && rows.values().flatten().any(|mark| mark.selected())
                && !options::vendor_is(entry.part)
            {
                return Err(format!("{} needs --vendor {}", entry.title, entry.part));
            }
        }
        plan.test = test;
        Ok(Some(Arc::new(plan)))
    }

    pub fn validation_summary(&self) -> String {
        let mut declared = 0;
        let mut explore = 0;
        for mark in self.tables.values().flat_map(Rows::values).flatten() {
            declared += usize::from(*mark == Mark::Declared);
            explore += usize::from(*mark == Mark::Unknown);
        }
        format!("Valid capabilities document: {declared} declared, {explore} to discover.")
    }

    pub fn configurations(&self, configs: Vec<Config>) -> Vec<Config> {
        configs
            .into_iter()
            .filter(|config| {
                self.transports.as_ref().is_none_or(|rows| {
                    rows.get(config.transport.key())
                        .is_some_and(|marks| marks[version_index(config.version)].selected())
                })
            })
            .collect()
    }

    pub fn active_transports(&self) -> Option<Vec<Transport>> {
        self.transports.as_ref().map(|rows| {
            Transport::ALL
                .into_iter()
                .filter(|transport| {
                    rows.get(transport.key())
                        .is_some_and(|marks| marks.iter().any(|mark| mark.selected()))
                })
                .collect()
        })
    }

    pub fn active_versions(&self) -> Option<Vec<Version>> {
        self.source.as_ref()?;
        Some(
            Version::ALL
                .iter()
                .copied()
                .filter(|version| {
                    let index = version_index(*version);
                    self.tables
                        .values()
                        .flat_map(Rows::values)
                        .any(|marks| marks[index].selected())
                        || self
                            .transports
                            .as_ref()
                            .is_some_and(|rows| rows.values().any(|marks| marks[index].selected()))
                })
                .collect(),
        )
    }

    fn mark(&self, table: &str, row: &str, version: Version) -> Option<Mark> {
        let index = version_index(version);
        if self.source.is_none() {
            return application(table, row, index).then_some(Mark::Unknown);
        }
        self.tables.get(table)?.get(row).map(|marks| marks[index])
    }

    pub fn selects_row(&self, area: Area, row: &str, config: Config) -> bool {
        let table = table(area);
        self.mark(table.key, row, config.version)
            .is_some_and(Mark::selected)
            || (area == Area::VendorCases && !self.vendor_cases(config).is_empty())
    }

    pub fn selects(&self, area: Area, row: &str, variant: &str, config: Config) -> bool {
        let table = table(area);
        let source = self.selects_row(area, row, config);
        if source
            && self
                .test
                .as_ref()
                .is_none_or(|name| *name == selector(area, row, variant))
        {
            return true;
        }
        let Some(entry) = documentation(table.key, row, variant) else {
            return false;
        };
        let Some(primary) = entry
            .rows
            .iter()
            .find(|check| check.table == table.key && check.row == row && check.check == variant)
        else {
            return false;
        };
        entry.rows.iter().any(|check| {
            check.check == variant
                && check.sent == primary.sent
                && self
                    .mark(&check.table, &check.row, config.version)
                    .is_some_and(Mark::selected)
                && self.test.as_ref().is_none_or(|name| {
                    *name == format!("{} / {} / {variant}", check.table, check.row)
                })
        })
    }

    pub fn vendor_cases(&self, config: Config) -> Vec<&Path> {
        self.extensions.files(config.version, |key, row| {
            self.mark(key, row, config.version)
                .is_some_and(Mark::selected)
        })
    }
}

/// The exact check selector reused by the reproduction command.
fn selector(area: Area, row: &str, variant: &str) -> String {
    format!("{} / {row} / {variant}", table(area).key)
}

fn documentation(table: &str, row: &str, variant: &str) -> Option<&'static Entry> {
    static ENTRIES: OnceLock<Vec<Entry>> = OnceLock::new();
    ENTRIES
        .get_or_init(|| {
            checks_file::parse(include_str!("../../../catalog/checks.txt"))
                .expect("valid verification catalog")
                .1
        })
        .iter()
        .find(|entry| {
            entry
                .rows
                .iter()
                .any(|check| check.table == table && check.row == row && check.check == variant)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DECLARATION: &str = "
## Operations by KMIP version

| Capability | 2.0 | 2.1 | 3.0 |
|---|---|---|---|
| Activate | X | - | - |
| Create | - | ? | - |
| Ping | N/A | X | ? |
";

    #[test]
    fn the_reference_is_a_valid_document() {
        let generated = template(None);
        assert_eq!(generated, include_str!("../../../catalog/capabilities.md"));
        let plan = Plan::parse("template.md", &generated).unwrap();
        assert_eq!(
            plan.tables.len(),
            tables().filter(|table| table.suite == "kmip").count()
        );
    }

    #[test]
    fn declarations_are_selected_by_version_and_test() {
        let mut plan = Plan::parse("test.md", DECLARATION).unwrap();
        let config = |version| Config {
            version,
            transport: Transport::TtlvTls,
        };
        let v20 = config(Version::V2_0);
        let v21 = config(Version::V2_1);
        assert!(plan.selects(Area::Operation, "Activate", "a Pre-Active key", v20));
        assert!(!plan.selects(Area::Operation, "Activate", "a Pre-Active key", v21));
        assert!(plan.selects(Area::Operation, "Create", "AES-256 symmetric key", v21));
        assert!(!plan.selects(Area::Operation, "Create", "AES-256 symmetric key", v20));
        assert!(!plan.selects(Area::Operation, "Ping", "plain", v20));
        plan.test = Some(selector(Area::Operation, "Ping", "plain"));
        assert!(!plan.selects(Area::Operation, "Create", "AES-256 symmetric key", v21));
        assert!(plan.selects(Area::Operation, "Ping", "plain", v21));
    }

    #[test]
    fn a_secondary_capability_selects_the_shared_check() {
        let base = table(Area::BaseObject).title;
        let document = format!(
            "## {base}\n\n| Capability | 2.0 | 2.1 | 3.0 |\n|---|---|---|---|\n| Server Information | - | X | - |\n"
        );
        let plan = Plan::parse("test.md", &document).unwrap();
        let config = Config {
            version: Version::V2_1,
            transport: Transport::TtlvTls,
        };
        assert!(plan.selects(
            Area::Operation,
            "Query",
            "operations, objects, server information",
            config
        ));
        assert!(!plan.selects(
            Area::Operation,
            "Query",
            "Query Application Namespaces",
            config
        ));
    }

    #[test]
    fn invalid_or_duplicate_cells_are_rejected() {
        let parse = |text: &str| Plan::parse("test.md", text).err().unwrap();
        assert!(parse(&DECLARATION.replace("N/A", "X")).contains("Ping is outside KMIP 2.0"));
        assert!(parse(&DECLARATION.replace("N/A", "Y")).contains("expected X, -, ? or N/A"));
        assert!(
            parse(&format!("{DECLARATION}| Ping | N/A | X | X |")).contains("duplicate capability")
        );
    }
}
