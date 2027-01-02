//! A single Markdown report with links from each capability to its evidence.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use kmipkit::Version;

use super::{Mark, Plan, documentation, selector, version_index};
use crate::catalogue::{TABLES, Table, table};
use crate::harness::{Area, Config, Outcome, Phase, Record};
use crate::options::{self, option};
use crate::report::{Run, library_version, now};

const SECTIONS: [&str; 3] = [
    include_str!("../../../../../spec/2.0/sections.csv"),
    include_str!("../../../../../spec/2.1/sections.csv"),
    include_str!("../../../../../spec/3.0/sections.csv"),
];

type Evidence<'a> = BTreeMap<(&'a str, &'a str, Version), Vec<usize>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Finding {
    Pass,
    Flexible,
    Failed,
    Incomplete,
}

impl Finding {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Flexible => "Pass with compatibility settings",
            Self::Failed => "Failed",
            Self::Incomplete => "Inconclusive",
        }
    }

    fn from(outcomes: impl Iterator<Item = Self>) -> Self {
        let mut result = None;
        for outcome in outcomes {
            result = Some(match (result, outcome) {
                (_, Self::Failed) => return Self::Failed,
                (None, value) => value,
                (Some(Self::Incomplete), _) | (_, Self::Incomplete) => Self::Incomplete,
                (Some(Self::Flexible), _) | (_, Self::Flexible) => Self::Flexible,
                _ => Self::Pass,
            });
        }
        result.unwrap_or(Self::Incomplete)
    }
}

fn finding(record: &Record) -> Finding {
    match &record.outcome {
        Outcome::Pass => Finding::Pass,
        Outcome::Flexible(_) => Finding::Flexible,
        Outcome::Refused { .. } if failed_preparation(record) => Finding::Incomplete,
        Outcome::Refused { .. } | Outcome::Wrong(_) => Finding::Failed,
        Outcome::NotRun(_)
        | Outcome::NotInVersion(_)
        | Outcome::Library { .. }
        | Outcome::Transport { .. } => Finding::Incomplete,
    }
}

/// A refusal of a setup operation cannot establish whether the tested operation works.
fn failed_preparation(record: &Record) -> bool {
    if record.area != Area::Operation {
        return false;
    }
    let normalize = |name: &str| {
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let expected = normalize(&record.row);
    let mut requests = record
        .exchanges
        .iter()
        .filter(|exchange| {
            !exchange.response && matches!(exchange.phase, Phase::Standard | Phase::Flexible)
        })
        .flat_map(|exchange| exchange.message.lines())
        .filter_map(|line| line.trim().strip_prefix("Operation: ").map(normalize))
        .peekable();
    requests.peek().is_some() && requests.all(|operation| operation != expected)
}

fn diagnosis(record: &Record) -> String {
    let result = outcome(&record.outcome);
    if matches!(record.outcome, Outcome::Refused { .. }) && failed_preparation(record) {
        format!("Blocked before {} was sent. {result}", record.row)
    } else {
        result
    }
}

fn outcome(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Refused { step, reason, .. } => format!("Server refused {step}: {reason}"),
        Outcome::Flexible(standard) => format!(
            "Passed with compatibility settings. Standard attempt: {}",
            self::outcome(standard)
        ),
        other => other.to_string(),
    }
}

fn anchor(record: &Record) -> String {
    let identity = format!(
        "{} / {}",
        selector(record.area, &record.row, &record.variant),
        record.config.label()
    );
    let digest = openssl::sha::sha256(identity.as_bytes());
    let hex: String = digest[..10]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("check-{hex}")
}

pub fn render(
    plan: &Plan,
    run: &Run<'_>,
    discovery: &[String],
    connections: &BTreeMap<Config, bool>,
) -> String {
    let mut out = String::new();
    writeln!(out, "# KMIP server verification\n").unwrap();
    writeln!(
        out,
        "- Server: {} {}\n- KMIPKit: {} (Rust)\n- Date: {}\n- Declaration: {}\n- Advertised KMIP versions: {}",
        cell(&run.server.name),
        cell(&run.server.version),
        library_version(),
        now(),
        plan.source.as_deref().map(file_name).unwrap_or_else(|| "Full catalog".into()),
        cell(&run.server.versions),
    ).unwrap();
    writeln!(
        out,
        "\n[Summary](#summary) · [Capability matrix](#capability-matrix) · \
         [Checks to review](#checks-to-review) · [Cleanup](#cleanup)\n"
    )
    .unwrap();
    for config in run.configs {
        writeln!(
            out,
            "- {} ({})",
            config.label(),
            cell(&config.transport.address())
        )
        .unwrap();
    }
    for warning in discovery.iter().chain(&run.settings.warnings) {
        writeln!(out, "- {}", cell(warning)).unwrap();
    }
    for note in &run.settings.notes {
        writeln!(out, "- {}", cell(note)).unwrap();
    }

    let mut evidence = Evidence::new();
    for (index, record) in run.records.iter().enumerate() {
        let version = record.config.version;
        evidence
            .entry((table(record.area).key, &record.row, version))
            .or_default()
            .push(index);
        if record.area == Area::VendorCases {
            for (key, row) in plan.extensions.rows_for(&record.variant, version) {
                evidence.entry((key, row, version)).or_default().push(index);
            }
        }
    }

    let mut matrix = String::from("## Capability matrix\n\n");
    let mut links = String::new();
    let mut totals = [[0; 4]; 2];
    if let Some(transports) = &plan.transports {
        matrix.push_str("### Transports\n\n| Capability | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |\n|---|---|---|---|\n");
        for (row, marks) in transports {
            let transport = crate::harness::Transport::ALL
                .into_iter()
                .find(|transport| transport.key() == row)
                .expect("validated transport");
            write!(matrix, "| {row} |").unwrap();
            for &version in Version::ALL {
                let mark = marks[version_index(version)];
                write!(
                    matrix,
                    " {} |",
                    match mark {
                        Mark::Inapplicable => "N/A",
                        Mark::Unsupported => "Not supported (declared)",
                        Mark::Declared | Mark::Unknown => {
                            let found = match connections.get(&Config { version, transport }) {
                                Some(true) => Finding::Pass,
                                _ => Finding::Incomplete,
                            };
                            if mark == Mark::Unknown
                                && !connections.contains_key(&Config { version, transport })
                            {
                                "Not selected"
                            } else {
                                totals[usize::from(mark != Mark::Declared)][found as usize] += 1;
                                found.label()
                            }
                        }
                    }
                )
                .unwrap();
            }
            matrix.push('\n');
        }
        matrix.push('\n');
    }
    let mut evidence_number = 0;
    for table in TABLES.iter().filter(|table| {
        plan.tables.contains_key(table.key)
            || (plan.source.is_none()
                && table.rows.iter().any(|row| options::asks(table.area, row)))
            || evidence.keys().any(|(key, _, _)| *key == table.key)
    }) {
        writeln!(
            matrix,
            "### {}\n\n| Capability | KMIP 2.0 | KMIP 2.1 | KMIP 3.0 |\n|---|---|---|---|",
            table.title
        )
        .unwrap();
        for row in table.rows {
            let selected = match &plan.source {
                Some(_) => plan
                    .tables
                    .get(table.key)
                    .is_some_and(|rows| rows.contains_key(*row)),
                None => options::asks(table.area, row),
            };
            let measured = evidence
                .keys()
                .any(|(key, name, _)| *key == table.key && name == row);
            if !(measured || selected && plan.test.is_none()) {
                continue;
            }
            write!(matrix, "| {} |", cell(row)).unwrap();
            for &version in Version::ALL {
                let checks = evidence
                    .get(&(table.key, *row, version))
                    .map_or(&[][..], Vec::as_slice);
                let mark = plan.mark(table.key, row, version).or_else(|| {
                    (!checks.is_empty() && table.area == Area::VendorCases).then_some(Mark::Unknown)
                });
                let label = match mark {
                    None if super::application(table.key, row, version_index(version)) => {
                        "Not selected".into()
                    }
                    None | Some(Mark::Inapplicable) => "N/A".into(),
                    Some(Mark::Unsupported) => "Not supported (declared)".into(),
                    Some(_) if plan.test.is_some() && checks.is_empty() => "Not selected".into(),
                    Some(mark) => {
                        let configurations: Vec<_> = run
                            .configs
                            .iter()
                            .filter(|config| config.version == version)
                            .collect();
                        if configurations.is_empty() && mark == Mark::Unknown {
                            matrix.push_str(" Not selected |");
                            continue;
                        }
                        let result = Finding::from(configurations.into_iter().map(|config| {
                            Finding::from(
                                checks
                                    .iter()
                                    .map(|&index| &run.records[index])
                                    .filter(|record| record.config == *config)
                                    .filter(|record| {
                                        !matches!(record.outcome, Outcome::NotInVersion(_))
                                    })
                                    .map(finding),
                            )
                        }));
                        let declared = mark == Mark::Declared;
                        totals[usize::from(!declared)][result as usize] += 1;
                        let origin = if declared { "Declared" } else { "Discovered" };
                        if checks.is_empty() {
                            format!("{origin}: {} (no check ran)", result.label())
                        } else {
                            evidence_number += 1;
                            evidence_links(
                                &mut links,
                                table,
                                row,
                                version,
                                evidence_number,
                                checks,
                                run.records,
                            );
                            format!(
                                "[{origin}: {}](#evidence-{evidence_number})",
                                result.label()
                            )
                        }
                    }
                };
                write!(matrix, " {label} |").unwrap();
            }
            matrix.push('\n');
        }
        matrix.push('\n');
    }

    writeln!(
        out,
        "\n## Summary\n\n| Capabilities | Pass | Flexible | Failed | Inconclusive |\n|---|---:|---:|---:|---:|"
    ).unwrap();
    for (label, counts) in ["Declared", "Discovered"].into_iter().zip(totals) {
        if label == "Declared" && plan.source.is_none() {
            continue;
        }
        writeln!(
            out,
            "| {label} | {} | {} | {} | {} |",
            counts[0], counts[1], counts[2], counts[3]
        )
        .unwrap();
    }
    let review: Vec<_> = run
        .records
        .iter()
        .filter(|record| !record.outcome.is_standard_pass())
        .collect();
    writeln!(
        out,
        "\n## Checks to review\n\n| Check | Configuration | Result |\n|---|---|---|"
    )
    .unwrap();
    for record in &review {
        writeln!(
            out,
            "| [{} — {}](#{}) | {} | {} |",
            cell(&record.row),
            cell(&record.variant),
            anchor(record),
            record.config.label(),
            cell(&diagnosis(record)),
        )
        .unwrap();
    }
    out.push('\n');
    out.push_str(&matrix);
    out.push_str("## Evidence by capability\n\n");
    out.push_str(&links);
    out.push_str("## Check details\n\n");
    let review_links: BTreeMap<_, _> = review
        .iter()
        .enumerate()
        .map(|(index, record)| (anchor(record), index))
        .collect();
    let mut identities = BTreeMap::new();
    for record in run.records {
        let current = anchor(record);
        writeln!(
            out,
            "<a id=\"{current}\"></a>\n\n### {} — {} ({})\n",
            cell(&record.row),
            cell(&record.variant),
            record.config.label()
        )
        .unwrap();
        write!(out, "[Summary](#summary) · [Capability matrix](#capability-matrix) · [Checks to review](#checks-to-review)").unwrap();
        if let Some(&index) = review_links.get(&current) {
            if index > 0 {
                write!(out, " · [Previous](#{})", anchor(review[index - 1])).unwrap();
            }
            if let Some(next) = review.get(index + 1) {
                write!(out, " · [Next](#{})", anchor(next)).unwrap();
            }
        }
        writeln!(
            out,
            "\n\n**Result** {}\n\n**Steps** {}\n",
            cell(&diagnosis(record)),
            cell(&record.sent)
        )
        .unwrap();
        if let Some(entry) = documentation(table(record.area).key, &record.row, &record.variant) {
            writeln!(
                out,
                "**Check ID** {}\n\n**What is checked** {}\n",
                cell(&entry.id),
                cell(&entry.tests)
            )
            .unwrap();
            let sections = SECTIONS[version_index(record.config.version)];
            for title in &entry.standard {
                let number = sections.lines().find_map(|line| {
                    let (number, name) = line.split_once(',')?;
                    (name.trim_matches('"') == title).then_some(number)
                });
                match number {
                    Some(number) => writeln!(
                        out,
                        "- KMIP {} §{} {}",
                        record.config.version,
                        number,
                        cell(title)
                    )
                    .unwrap(),
                    None => writeln!(out, "- {}", cell(title)).unwrap(),
                }
            }
        }
        if !record.outcome.is_standard_pass() {
            writeln!(out, "\n**Reproduction**\n").unwrap();
            indented(&mut out, &reproduce(plan, record));
        }
        for note in &record.notes {
            writeln!(out, "- {}", cell(note)).unwrap();
        }
        if !record.exchanges.is_empty() {
            messages(&mut out, record, &mut identities);
        }
    }
    writeln!(out, "## Cleanup\n").unwrap();
    if run.left_behind.is_empty() {
        writeln!(out, "The runner reported no leftover objects.").unwrap();
    } else {
        writeln!(out, "The runner could not confirm cleanup of {} object(s). See local runner output for identifiers.", run.left_behind.len()).unwrap();
    }
    out
}

fn evidence_links(
    out: &mut String,
    table: &Table,
    row: &str,
    version: Version,
    number: usize,
    checks: &[usize],
    records: &[Record],
) {
    writeln!(
        out,
        "<a id=\"evidence-{number}\"></a>\n\n### {} · {} · KMIP {version}\n",
        table.title,
        cell(row)
    )
    .unwrap();
    for &index in checks {
        let record = &records[index];
        writeln!(
            out,
            "- [{} · {}](#{}) · {}",
            cell(&record.variant),
            record.config.transport.label(),
            anchor(record),
            finding(record).label()
        )
        .unwrap();
    }
    writeln!(out, "\n[Capability matrix](#capability-matrix)\n").unwrap();
}

fn messages(out: &mut String, record: &Record, identities: &mut BTreeMap<String, usize>) {
    writeln!(
        out,
        "\n<details{}>\n<summary>Observed KMIP messages (redacted, decoded view)</summary>\n",
        if record.outcome.is_standard_pass() {
            ""
        } else {
            " open"
        }
    )
    .unwrap();
    for (index, exchange) in record.exchanges.iter().enumerate() {
        let phase = match exchange.phase {
            Phase::Standard => "Standard",
            Phase::StandardCleanup => "Standard cleanup",
            Phase::Flexible => "Flexible",
            Phase::FlexibleCleanup => "Flexible cleanup",
        };
        let direction = if exchange.response {
            "Response received"
        } else {
            "Request prepared for transport"
        };
        writeln!(out, "\n**{} · {phase} · {direction}**\n", index + 1).unwrap();
        for line in exchange.message.lines() {
            let redacted = match line.split_once(": ") {
                Some((tag, value)) if tag.trim().ends_with("UniqueIdentifier") => {
                    let next = identities.len() + 1;
                    let id = identities.entry(value.to_owned()).or_insert(next);
                    format!("{tag}: OBJECT_{id:03}")
                }
                Some((tag, _))
                    if [
                        "ResultMessage",
                        "NameValue",
                        "Username",
                        "UserIdentifier",
                        "GroupIdentifier",
                        "CredentialIdentifier",
                        "ClientCorrelationValue",
                        "ServerCorrelationValue",
                    ]
                    .contains(&tag.trim()) =>
                {
                    format!("{tag}: (hidden)")
                }
                _ => line.to_string(),
            };
            writeln!(out, "    {redacted}").unwrap();
        }
    }
    writeln!(out, "\n</details>\n").unwrap();
}

fn indented(out: &mut String, text: &str) {
    for line in text.lines() {
        writeln!(out, "    {line}").unwrap();
    }
    out.push('\n');
}

fn cell(text: &str) -> String {
    crate::report::cell(text)
        .replace('[', "\\[")
        .replace(']', "\\]")
}

fn file_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map_or_else(|| "document".into(), |name| cell(&name.to_string_lossy()))
}

fn shell(value: &str) -> String {
    format!(
        "'{}'",
        value.replace('\'', "'\\''").replace(['\n', '\r'], " ")
    )
}

fn reproduce(plan: &Plan, record: &Record) -> String {
    let Config { version, transport } = record.config;
    let select = shell(&selector(record.area, &record.row, &record.variant));
    let mut command = format!(
        "kmipkit-verify --test {select} --versions {version} --transports {}",
        transport.key(),
    );
    if let Some(path) = &plan.source {
        let name = Path::new(path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        write!(command, " --capabilities {}", shell(&name)).unwrap();
    }
    for name in [
        "host",
        "tls-port",
        "https-port",
        "https-path",
        "connection",
        "vendor",
        "suite",
        "server-name",
        "timeout",
        "cipher-list",
    ] {
        if let Some(value) = option(name) {
            write!(command, " --{name} {}", shell(&value)).unwrap();
        }
    }
    for name in [
        "ca",
        "cert",
        "key",
        "pkcs12",
        "pkcs12-password",
        "username",
        "password",
        "profile",
        "vendor-cases",
    ] {
        if option(name).is_some() {
            let env = name.to_ascii_uppercase().replace('-', "_");
            write!(command, " --{name} \"${env}\"").unwrap();
        }
    }
    for flag in ["server-settings", "allow-common-name", "insecure"] {
        if option(flag).is_some() {
            write!(command, " --{flag}").unwrap();
        }
    }
    command
}
