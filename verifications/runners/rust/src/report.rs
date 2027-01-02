//! Writes the results file: the claims next to what was measured, table by
//! table, and the detail of every check that did not pass.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Version;
use kmipkit::profiles::Profile;

use crate::catalogue::{self, SUITES, Suite, TABLES};
use crate::claims::{Claim, Claims};
use crate::harness::{Area, Config, Outcome, Record, Transport};
use crate::options;
use crate::settings::Told;

/// What the server said about itself, for the header.
#[derive(Debug, Default)]
pub struct Server {
    pub name: String,
    pub version: String,
    pub vendor: String,
    pub versions: String,
}

/// A run, as the report tells it.
pub struct Run<'a> {
    pub records: &'a [Record],
    /// The configurations the checks ran in.
    pub configs: &'a [Config],
    pub server: &'a Server,
    /// Objects the suite could not destroy.
    pub left_behind: &'a [String],
    /// What was found of the constraints and the defaults of the server.
    pub settings: &'a Told,
    /// Whether a failure may be of them.
    pub doubt: bool,
    /// What the server's documentation says, if `--claims` gave it.
    pub claims: Option<&'a Claims>,
    /// The product `--vendor` named.
    pub vendor: Option<&'a str>,
    /// The profile `--profile` gave: what the flexible way was.
    pub profile: Option<Profile>,
    /// The options of the run that are neither files nor secrets, to run it
    /// again.
    pub command: &'a str,
}

/// The versions of the configurations, in their order, each once.
fn versions(configs: &[Config]) -> Vec<Version> {
    let mut versions = Vec::new();
    for config in configs {
        if !versions.contains(&config.version) {
            versions.push(config.version);
        }
    }
    versions
}

/// The mark of a table cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Yes,
    /// Every check passed, some of them only the flexible way.
    Flexible,
    No,
    Partial,
    NotApplicable,
    /// No check ran, or none could: the report says why.
    Nothing,
}

impl Mark {
    fn symbol(self) -> &'static str {
        match self {
            Mark::Yes => "✅",
            Mark::Flexible => "🔧",
            Mark::No => "❌",
            Mark::Partial => "⚠️",
            Mark::NotApplicable => "N/A",
            Mark::Nothing => "·",
        }
    }

    fn of(outcomes: &[&Outcome]) -> Mark {
        if outcomes.is_empty() {
            return Mark::Nothing;
        }
        let applicable: Vec<_> = outcomes.iter().filter(|o| o.counts()).collect();
        if applicable.is_empty() {
            let not_run = outcomes.iter().any(|o| matches!(o, Outcome::NotRun(_)));
            return if not_run {
                Mark::Nothing
            } else {
                Mark::NotApplicable
            };
        }
        let passed = applicable.iter().filter(|o| o.is_pass()).count();
        let standard = applicable.iter().filter(|o| o.is_standard_pass()).count();
        if standard == applicable.len() {
            Mark::Yes
        } else if passed == applicable.len() {
            Mark::Flexible
        } else if passed == 0 {
            Mark::No
        } else {
            Mark::Partial
        }
    }
}

fn claim_symbol(claim: Claim) -> &'static str {
    match claim {
        Claim::Yes => "✅",
        Claim::No => "❌",
        Claim::NotApplicable => "N/A",
        Claim::Unlisted => "—",
        Claim::NotCovered => "",
    }
}

/// Whether what was measured is what the documentation says. `None` when
/// the documentation says nothing.
fn agrees(claim: Claim, mark: Mark) -> Option<bool> {
    match (claim, mark) {
        (_, Mark::Nothing) | (Claim::NotCovered, _) => None,
        (Claim::Yes, mark) => Some(mark == Mark::Yes),
        (Claim::No, mark) => Some(mark == Mark::No),
        (Claim::NotApplicable, mark) => Some(mark == Mark::NotApplicable),
        // Something that works and is not documented is worth a marker.
        (Claim::Unlisted, mark) => Some(matches!(mark, Mark::No | Mark::NotApplicable)),
    }
}

/// Replaces what changes from run to run (identifiers, the names of this
/// run's objects) so that equal outcomes compare equal and the file is
/// stable.
fn stable(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    let is_uuid = |at: usize| {
        at + 36 <= bytes.len()
            && bytes[at..at + 36].iter().enumerate().all(|(n, b)| match n {
                8 | 13 | 18 | 23 => *b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
    };
    let name = "kmipkit-interop-";
    while i < bytes.len() {
        if is_uuid(i) {
            out.push_str("<id>");
            i += 36;
            // Cosmian KMS names the public key of a pair after the private
            // one.
            if text[i..].starts_with("_pk") {
                i += 3;
            }
        } else if text[i..].starts_with(name)
            && text[i + name.len()..].starts_with(|c: char| c.is_ascii_digit())
        {
            out.push_str("<name>");
            i += name.len();
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
                i += 1;
            }
        } else {
            let ch = text[i..].chars().next().expect("a character");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// A text the server or the library wrote, as a table cell or a list line:
/// on one line, and shown as written. Markdown would take `<id>` for an
/// HTML tag and hide it, `*` for emphasis, `&lt;` for a character: each
/// such character is escaped with a backslash.
pub(crate) fn cell(text: &str) -> String {
    let mut out = String::new();
    for ch in stable(text).chars() {
        match ch {
            '\r' | '\n' => out.push(' '),
            '|' | '\\' | '`' | '*' | '<' | '>' | '&' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Markdown that the claims file wrote (its source has links): on one
/// line, and only `|` escaped.
fn markdown_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// A text the server wrote, as a code span in a table cell: on one line,
/// `|` escaped, and between fences of one backtick more than the longest
/// run of backticks in it, with a space inside each when it starts or
/// ends with a backtick or a space (CommonMark §6.1): no text ends the
/// span early.
fn code_span(text: &str) -> String {
    let text = markdown_cell(text);
    let mut longest = 0;
    let mut run = 0;
    for ch in text.chars() {
        run = if ch == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let edge = |ch: Option<char>| matches!(ch, Some('`' | ' '));
    let pad = if edge(text.chars().next()) || edge(text.chars().last()) {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// Days since the epoch to a civil date (proleptic Gregorian).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

pub(crate) fn now() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (year, month, day) = civil(seconds.div_euclid(86_400));
    let time = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        time / 3600,
        time % 3600 / 60
    )
}

/// The records of one row, by variant in the order they ran.
struct RowRecords<'a> {
    variants: Vec<(&'a str, Vec<&'a Record>)>,
}

impl<'a> RowRecords<'a> {
    fn collect(records: &'a [Record], area: Area, row: &str) -> RowRecords<'a> {
        let mut variants: Vec<(&str, Vec<&Record>)> = Vec::new();
        for record in records.iter().filter(|r| r.area == area && r.row == row) {
            match variants.iter_mut().find(|(v, _)| *v == record.variant) {
                Some((_, list)) => list.push(record),
                None => variants.push((&record.variant, vec![record])),
            }
        }
        RowRecords { variants }
    }

    fn outcomes(&self, version: Version, transport: Option<Transport>) -> Vec<&'a Outcome> {
        self.variants
            .iter()
            .flat_map(|(_, list)| list.iter())
            .filter(|r| r.config.version == version)
            .filter(|r| transport.is_none_or(|t| r.config.transport == t))
            .map(|r| &r.outcome)
            .collect()
    }

    /// The mark for a version, and the marks by transport when they differ.
    fn measured(&self, version: Version, transports: &[Transport]) -> (Mark, Option<String>) {
        let overall = Mark::of(&self.outcomes(version, None));
        let each: Vec<(Transport, Mark)> = transports
            .iter()
            .map(|t| (*t, Mark::of(&self.outcomes(version, Some(*t)))))
            .collect();
        if each.windows(2).all(|pair| pair[0].1 == pair[1].1) {
            return (overall, None);
        }
        let breakdown = each
            .iter()
            .map(|(t, mark)| format!("{} {}", t.label(), mark.symbol()))
            .collect::<Vec<_>>()
            .join(", ");
        (overall, Some(breakdown))
    }

    fn passed(&self, version: Version) -> String {
        let outcomes: Vec<_> = self
            .outcomes(version, None)
            .into_iter()
            .filter(|o| o.counts())
            .collect();
        if outcomes.is_empty() {
            return "–".into();
        }
        let passed = outcomes.iter().filter(|o| o.is_pass()).count();
        let flexible = passed - outcomes.iter().filter(|o| o.is_standard_pass()).count();
        if flexible == 0 {
            format!("{passed}/{}", outcomes.len())
        } else {
            format!("{passed}/{} ({flexible} 🔧)", outcomes.len())
        }
    }
}

/// Groups the configurations that had the same outcome: "2.0 and 2.1, all
/// transports".
fn configurations(configs: &[Config], all: &[Config]) -> String {
    if configs.len() == all.len() {
        return "every configuration".into();
    }
    let mut parts = Vec::new();
    for version in versions(all) {
        let of_version: Vec<_> = configs.iter().filter(|c| c.version == version).collect();
        let total = all.iter().filter(|c| c.version == version).count();
        if of_version.is_empty() {
            continue;
        }
        if of_version.len() == total {
            parts.push(format!("KMIP {version}, every transport"));
        } else {
            let transports: Vec<_> = of_version.iter().map(|c| c.transport.label()).collect();
            parts.push(format!("KMIP {version} over {}", transports.join(" and ")));
        }
    }
    parts.join("; ")
}

/// The outcomes of one variant, grouped by equal outcome.
fn grouped(list: &[&Record], all: &[Config]) -> Vec<(String, String)> {
    let mut groups: Vec<(String, Vec<Config>)> = Vec::new();
    for record in list {
        let text = stable(&record.outcome.to_string());
        match groups.iter_mut().find(|(t, _)| *t == text) {
            // Two checks of a row may have the same variant.
            Some((_, configs)) if configs.contains(&record.config) => {}
            Some((_, configs)) => configs.push(record.config),
            None => groups.push((text, vec![record.config])),
        }
    }
    groups
        .into_iter()
        .map(|(text, configs)| (configurations(&configs, all), text))
        .collect()
}

/// What goes next to the result of a suite with failures, if the server has
/// constraints or defaults of its own, or nobody knows.
pub const MAY_BE_THEIRS: &str = " (see the WARNING: a failure may be of the server's settings)";

/// What a suite came to: never added to that of another.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// With those that pass only the flexible way.
    pub pass: usize,
    pub flexible: usize,
    pub fail: usize,
    pub not_run: usize,
}

impl Tally {
    /// Of the records of a suite, in one configuration or in all.
    pub fn of(records: &[Record], suite: &Suite, config: Option<Config>) -> Tally {
        let mut tally = Tally::default();
        for record in of_suite(records, suite, config) {
            if !record.outcome.counts() {
                tally.not_run += 1;
            } else if record.outcome.is_pass() {
                tally.pass += 1;
                tally.flexible += usize::from(!record.outcome.is_standard_pass());
            } else {
                tally.fail += 1;
            }
        }
        tally
    }

    /// How many were tried.
    pub fn tried(&self) -> usize {
        self.pass + self.fail
    }
}

/// The records that count in a suite: `post-quantum` has those of others.
fn of_suite<'a>(
    records: &'a [Record],
    suite: &Suite,
    config: Option<Config>,
) -> impl Iterator<Item = &'a Record> {
    let suite = suite.key;
    records
        .iter()
        .filter(move |r| config.is_none_or(|c| r.config == c))
        .filter(move |r| options::asks_in(suite, catalogue::table(r.area), &r.row))
}

/// The suites the run was asked for, in their order.
pub fn asked_suites() -> impl Iterator<Item = &'static Suite> {
    SUITES.iter().filter(|suite| options::asks_suite(suite.key))
}

/// The rows of a table that count in a suite the run was asked for.
fn asked_rows(table: &'static catalogue::Table) -> Vec<&'static str> {
    let asked = |row: &&str| asked_suites().any(|suite| options::asks_in(suite.key, table, row));
    table.rows.iter().copied().filter(asked).collect()
}

/// Builds the whole results document.
pub fn render(run: &Run<'_>) -> String {
    let Run {
        records,
        configs,
        server,
        left_behind,
        claims,
        ..
    } = *run;
    let mut out = String::new();
    let w = &mut out;
    let versions = versions(configs);
    let transports: Vec<Transport> = Transport::ALL
        .into_iter()
        .filter(|t| configs.iter().any(|c| c.transport == *t))
        .collect();

    let title = match (server.name.is_empty(), server.version.is_empty()) {
        (true, _) => "KMIP server".to_string(),
        (false, true) => server.name.clone(),
        (false, false) => format!("{} {}", server.name, server.version),
    };
    writeln!(w, "# {}: KMIP interoperability results\n", cell(&title)).unwrap();
    writeln!(
        w,
        "> **Generated file.** Written by `kmipkit-verify` (`verifications/runners/rust`), with KMIPKit {}, \
         on {}. Do not edit it: run the verification again.\n",
        library_version(),
        now()
    )
    .unwrap();
    if !run.settings.warnings.is_empty() {
        let warnings = run.settings.warnings.iter().map(|text| cell(text));
        let warnings: Vec<String> = warnings.collect();
        writeln!(w, "> [!WARNING]\n> {}\n", warnings.join("\n>\n> ")).unwrap();
    }
    for note in &run.settings.notes {
        writeln!(w, "{}\n", cell(note)).unwrap();
    }
    writeln!(w, "| | |\n|---|---|").unwrap();
    writeln!(
        w,
        "| Server (from *Query*) | {} {}, vendor identification {} |",
        cell(&server.name),
        cell(&server.version),
        code_span(&server.vendor)
    )
    .unwrap();
    writeln!(
        w,
        "| KMIP versions the server offers (*Discover Versions*) | {} |",
        cell(&server.versions)
    )
    .unwrap();
    let labels: Vec<String> = configs.iter().map(|c| c.label()).collect();
    writeln!(w, "| Configurations run | {} |", labels.join("; ")).unwrap();
    let addresses: Vec<String> = transports
        .iter()
        .map(|t| format!("{} ({})", t.label(), t.address()))
        .collect();
    writeln!(w, "| Transports | {} |", addresses.join("; ")).unwrap();
    match claims {
        Some(claims) => writeln!(
            w,
            "| Claims compared against | {}: {} |",
            markdown_cell(&claims.product),
            markdown_cell(&claims.source)
        ),
        None => writeln!(
            w,
            "| Claims compared against | None: the tables show only what was measured |"
        ),
    }
    .unwrap();
    writeln!(
        w,
        "\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, \
         `--key`...):\n\n\
         ```bash\n\
         cargo run -p kmipkit-verify -- {}\n\
         ```\n",
        run.command
    )
    .unwrap();

    if options::asks_suite("security") {
        writeln!(
            w,
            "> **Before this is shown to anybody**: what fails in the suite `security` may be a \
             fault that others can use. It goes to the maker of the server first, in private.\n"
        )
        .unwrap();
    }

    // --- Summary -------------------------------------------------------------
    writeln!(w, "## Summary\n").unwrap();
    writeln!(
        w,
        "A *check* is one thing tried in one configuration (KMIP version, transport and encoding). \
         Its outcome is one of: **pass** (the server did it and the result was verified, with \
         KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not \
         pass that way, and passed with KMIPKit's options to adapt to a server turned on); \
         **server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit \
         could not write the request or read the response); **wrong result** (everything was \
         exchanged, and the result is not what it must be); **not in this version** (KMIPKit says \
         the request does not exist in that KMIP version, so nothing was sent); **transport error**; \
         **not run** (it needs an option of the run or an operation of the server that is not \
         there, and the report says which).\n\n\
         Each suite has its own result, of the checks that were tried: what was not run, or is \
         not in a version of KMIP, is no failure and is in no total. The results of the suites \
         are not added: each says something else.\n"
    )
    .unwrap();
    let vendor = match run.vendor {
        Some(product) => {
            format!(", and the tags and values {product} adds to KMIP declared and written by name")
        }
        None => String::new(),
    };
    let flexible = match &run.profile {
        Some(profile) => {
            let settings: Vec<String> = profile
                .entries()
                .map(|entry| format!("`{}: {}`", entry.setting.name(), entry.setting.value()))
                .collect();
            format!(
                "the settings of the profile of {} {} ({})",
                profile.product_name(),
                profile.version(),
                if settings.is_empty() {
                    "none".to_string()
                } else {
                    settings.join(", ")
                }
            )
        }
        None => format!(
            "`EnumerationNames::Hexadecimal` (enumeration values \
             written as numbers in JSON and XML, the other form the KMIP Profiles define), \
             `MaskNames::Number` (masks written as their numbers instead of the names of their bits, \
             the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read without the attributes that are not as \
             KMIP defines them, which are kept apart){vendor}"
        ),
    };
    writeln!(
        w,
        "Every check is tried **the standard way** first. If it does not pass, it is tried again, \
         from the start, **the flexible way**: {flexible}. Passing either way counts as \
         compatible, and the outcome says which; a check fails only if both ways fail, and then \
         the outcome shown is that of the flexible way, the furthest the check got, with the \
         standard way's failure as a note (\"the standard way: ...\") when it was another.\n"
    )
    .unwrap();
    writeln!(
        w,
        "| Suite | Result | Pass | Flexible only | Fail | Not run |\n|---|---:|---:|---:|---:|---:|"
    )
    .unwrap();
    for suite in asked_suites() {
        let tally = Tally::of(records, suite, None);
        writeln!(
            w,
            "| `{}` | {} of {}{} | {} | {} | {} | {} |",
            suite.key,
            tally.pass,
            tally.tried(),
            if run.doubt && tally.fail > 0 {
                MAY_BE_THEIRS
            } else {
                ""
            },
            tally.pass - tally.flexible,
            tally.flexible,
            tally.fail,
            tally.not_run
        )
        .unwrap();
    }
    let kinds = [
        "pass",
        "pass, flexible only",
        "server refuses",
        "library error",
        "wrong result",
        "transport error",
        "not in this version",
        "not run",
    ];
    for suite in asked_suites() {
        writeln!(
            w,
            "\n### `{}` in each configuration\n\n{}\n\n\
             | Configuration | Pass | Pass, flexible only | Server refuses | Library error | Wrong result | Transport error | Not in this version | Not run |\n\
             |---|---:|---:|---:|---:|---:|---:|---:|---:|",
            suite.key, suite.tries
        )
        .unwrap();
        for config in configs {
            let cells: Vec<String> = kinds
                .iter()
                .map(|kind| {
                    of_suite(records, suite, Some(*config))
                        .filter(|r| r.outcome.kind() == *kind)
                        .count()
                        .to_string()
                })
                .collect();
            writeln!(w, "| {} | {} |", config.label(), cells.join(" | ")).unwrap();
        }
    }
    writeln!(
        w,
        "\nA check that is the evidence for two tables (for example, *Query Server Information* \
         for the operation *Query* and for the base object *Server Information*) is counted in \
         both, and one of `post-quantum` also in the suite it is of.\n"
    )
    .unwrap();
    if !left_behind.is_empty() {
        writeln!(
            w,
            "**Objects the verification could not destroy:** {}\n",
            left_behind.join(", ")
        )
        .unwrap();
    }

    writeln!(w, "### How to read the tables\n").unwrap();
    if claims.is_some() {
        writeln!(
            w,
            "- **Claimed**: what the server's documentation says. ✅ supported, ❌ not implemented, \
             N/A not defined in that KMIP version, — not mentioned. An empty cell: the \
             documentation that was transcribed does not cover that KMIP version or that table, \
             and nothing is compared."
        )
        .unwrap();
    }
    writeln!(
        w,
        "- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, \
         some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some did \
         not; N/A KMIPKit does not send it in that version because the standard does not define it \
         there; · nothing was tried, or it was not run and the list at the end says why. When the transports disagree the cell lists them.\n\
         - **Passed**: checks passed / checks run for that version, over every transport; in \
         brackets, how many of them only the flexible way."
    )
    .unwrap();
    if claims.is_some() {
        writeln!(
            w,
            "- **≠**: what was measured is not what is claimed (or works without being \
             documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end."
        )
        .unwrap();
    } else {
        writeln!(
            w,
            "- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the detail \
             list at the end."
        )
        .unwrap();
    }
    writeln!(w).unwrap();

    // --- Tables --------------------------------------------------------------
    let mut number = 0;
    let mut mismatches: Vec<(Area, &str)> = Vec::new();
    let columns = |name: &str| -> String {
        versions
            .iter()
            .map(|version| format!(" {name} {version} |"))
            .collect()
    };
    for table in TABLES {
        let rows = asked_rows(table);
        if rows.is_empty() {
            continue;
        }
        number += 1;
        writeln!(w, "## {number}. {}\n", table.title).unwrap();
        if let Some(source) = claims.and_then(|claims| claims.source_of(table.area)) {
            writeln!(w, "Claims from: {source}.\n").unwrap();
        }
        let claimed = if claims.is_some() {
            columns("Claimed")
        } else {
            String::new()
        };
        let count = versions.len() * if claims.is_some() { 3 } else { 2 } + 1;
        writeln!(
            w,
            "| {} |{claimed}{}{} |\n|---|{}",
            table.heading,
            columns("Measured"),
            columns("Passed"),
            ":---:|".repeat(count)
        )
        .unwrap();
        let mut remarks = Vec::new();
        for row in rows {
            let found = RowRecords::collect(records, table.area, row);
            let mut cells = Vec::new();
            let mut differs = false;
            for version in &versions {
                let (mark, breakdown) = found.measured(*version, &transports);
                let claim = claims.map(|claims| claims.claim(table.area, row, *version));
                differs |= match claim {
                    Some(claim) => agrees(claim, mark) == Some(false),
                    None => breakdown.is_some(),
                };
                if let Some(claim) = claim {
                    cells.push(claim_symbol(claim).to_string());
                }
            }
            for version in &versions {
                let (mark, breakdown) = found.measured(*version, &transports);
                cells.push(match breakdown {
                    Some(breakdown) => format!("{} ({breakdown})", mark.symbol()),
                    None => mark.symbol().to_string(),
                });
            }
            for version in &versions {
                cells.push(found.passed(*version));
            }
            if differs {
                mismatches.push((table.area, row));
            }
            writeln!(
                w,
                "| {row} | {} | {} |",
                cells.join(" | "),
                if differs { "≠" } else { "" }
            )
            .unwrap();
            let remark = claims.map_or("", |claims| claims.remark(table.area, row));
            if !remark.is_empty() {
                remarks.push((row, remark));
            }
        }
        if !remarks.is_empty() {
            writeln!(w).unwrap();
            for (row, remark) in remarks {
                writeln!(w, "- **{row}**: {remark}").unwrap();
            }
        }
        writeln!(w).unwrap();
    }

    // --- Detail --------------------------------------------------------------
    number += 1;
    if claims.is_some() {
        writeln!(w, "## {number}. Rows where measured and claimed differ\n").unwrap();
    } else {
        writeln!(w, "## {number}. Rows where the transports disagree\n").unwrap();
    }
    if mismatches.is_empty() {
        writeln!(w, "None.\n").unwrap();
    }
    let fails = |area: Area, row: &str| {
        records
            .iter()
            .filter(|r| !matches!(r.outcome, Outcome::NotRun(_)))
            .any(|r| r.area == area && r.row == row && !r.outcome.is_standard_pass())
    };
    for table in TABLES {
        let of_area: Vec<&str> = table
            .rows
            .iter()
            .copied()
            .filter(|row| mismatches.contains(&(table.area, row)))
            .collect();
        if of_area.is_empty() {
            continue;
        }
        writeln!(w, "### {}\n", table.title).unwrap();
        for row in of_area {
            // A row that works against the documentation has no failure to
            // show: its passing checks are the evidence.
            detail(
                w,
                records,
                configs,
                table.area,
                row,
                !fails(table.area, row),
            );
        }
    }

    number += 1;
    writeln!(
        w,
        "## {number}. Other checks that did not pass the standard way\n"
    )
    .unwrap();
    if claims.is_some() {
        writeln!(
            w,
            "Rows where the outcome is what the documentation says (not implemented, or not \
             mentioned and refused) or the documentation does not cover, for the record of what \
             was sent and what came back.\n"
        )
        .unwrap();
    } else {
        writeln!(w, "What was sent and what came back.\n").unwrap();
    }
    for table in TABLES {
        let of_area: Vec<&str> = table
            .rows
            .iter()
            .copied()
            .filter(|row| !mismatches.contains(&(table.area, row)))
            .filter(|row| fails(table.area, row))
            .collect();
        if of_area.is_empty() {
            continue;
        }
        writeln!(w, "### {}\n", table.title).unwrap();
        for row in of_area {
            detail(w, records, configs, table.area, row, false);
        }
    }

    number += 1;
    writeln!(w, "## {number}. Other checks: those not run, and why\n").unwrap();
    let mut reasons: Vec<(String, Vec<&str>)> = Vec::new();
    for record in records {
        let Outcome::NotRun(why) = &record.outcome else {
            continue;
        };
        match reasons.iter_mut().find(|(reason, _)| reason == why) {
            Some((_, rows)) if rows.contains(&record.row.as_str()) => {}
            Some((_, rows)) => rows.push(&record.row),
            None => reasons.push((why.clone(), vec![&record.row])),
        }
    }
    for (why, rows) in &reasons {
        writeln!(w, "- {}: {}.", cell(why), rows.join("; ")).unwrap();
    }
    writeln!(w, "{}", if reasons.is_empty() { "None.\n" } else { "" }).unwrap();

    number += 1;
    writeln!(
        w,
        "## {number}. Every check\n\n\
         One line per check: what was sent and, when the check noted something, what the server \
         answered. \"pass\" without more means every configuration passed the standard way.\n"
    )
    .unwrap();
    for table in TABLES {
        let rows = asked_rows(table);
        if rows.is_empty() {
            continue;
        }
        writeln!(w, "### {}\n", table.title).unwrap();
        for row in rows {
            detail(w, records, configs, table.area, row, true);
        }
    }

    // Rows the checks name that no table has are a mistake in the suite.
    let mut orphans: BTreeMap<String, usize> = BTreeMap::new();
    for record in records {
        let known = TABLES
            .iter()
            .any(|table| table.area == record.area && table.rows.contains(&record.row.as_str()));
        if !known {
            *orphans
                .entry(format!("{:?}: {}", record.area, record.row))
                .or_default() += 1;
        }
    }
    assert!(
        orphans.is_empty(),
        "checks for rows no table has: {orphans:?}"
    );
    out
}

/// The variants of one row. With `everything`, the ones that passed too.
fn detail(
    w: &mut String,
    records: &[Record],
    configs: &[Config],
    area: Area,
    row: &str,
    everything: bool,
) {
    let found = RowRecords::collect(records, area, row);
    if found.variants.is_empty() {
        if everything {
            writeln!(w, "- **{row}**: nothing tried.").unwrap();
        }
        return;
    }
    writeln!(w, "- **{row}**").unwrap();
    for (variant, list) in &found.variants {
        let all_pass = list.iter().all(|r| r.outcome.is_standard_pass());
        if all_pass && !everything {
            continue;
        }
        let sent = cell(&list[0].sent);
        if all_pass {
            writeln!(w, "    - *{variant}*: pass. Sent: {sent}.").unwrap();
        } else {
            writeln!(w, "    - *{variant}*. Sent: {sent}.").unwrap();
            for (where_, what) in grouped(list, configs) {
                writeln!(w, "        - {where_}: {}", cell(&what)).unwrap();
            }
        }
        if everything {
            let mut notes: Vec<String> = Vec::new();
            for record in list {
                for note in &record.notes {
                    let note = stable(note);
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                }
            }
            for note in notes {
                writeln!(w, "        - noted: {}", cell(&note)).unwrap();
            }
        }
    }
}

/// The version of the library this program is built with: the one of its
/// manifest, not this program's own, which is never published.
pub(crate) fn library_version() -> &'static str {
    include_str!("../../../../crates/kmipkit/Cargo.toml")
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.split('"').next())
        .unwrap_or("of this repository")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(row: &str, version: Version, transport: Transport, outcome: Outcome) -> Record {
        Record {
            area: Area::Operation,
            row: row.into(),
            variant: "a variant".into(),
            sent: "what was sent".into(),
            config: Config { version, transport },
            outcome,
            notes: Vec::new(),
            exchanges: Vec::new(),
            seen: crate::recorded::Seen::nothing(),
        }
    }

    fn refused() -> Outcome {
        Outcome::Refused {
            step: "Archive".into(),
            reason: "Operation Not Supported".into(),
            message: String::new(),
        }
    }

    fn rendered(versions: &[Version], claims: Option<&Claims>) -> String {
        let transports = [Transport::TtlvTls, Transport::XmlHttps];
        let configs = Config::all(versions, &transports);
        let mut records = Vec::new();
        for config in &configs {
            let (version, transport) = (config.version, config.transport);
            records.push(record("Get", version, transport, Outcome::Pass));
            records.push(record("Archive", version, transport, refused()));
            let why = Outcome::NotRun("needs --server-settings".into());
            records.push(record("Set Defaults", version, transport, why));
            // Only the flexible way over XML.
            let locate = match transport {
                Transport::XmlHttps => Outcome::Flexible(Box::new(refused())),
                _ => Outcome::Pass,
            };
            records.push(record("Locate", version, transport, locate));
        }
        let server = Server {
            name: "Some KMS".into(),
            version: "1.2".into(),
            vendor: "someone".into(),
            versions: "3.0, 2.1".into(),
        };
        render(&Run {
            records: &records,
            configs: &configs,
            server: &server,
            left_behind: &[],
            settings: &Told::default(),
            doubt: false,
            claims,
            vendor: None,
            profile: None,
            command: "--host kms.example.com",
        })
    }

    #[test]
    fn a_text_is_shown_as_written_on_one_line() {
        let text = "key 0b3c3c2e-2a0b-4f7e-9d43-58a2a7a3f9a1 is <bad> *now*\nsee `x` & y | z";
        assert_eq!(
            cell(text),
            "key \\<id\\> is \\<bad\\> \\*now\\* see \\`x\\` \\& y \\| z"
        );
        assert_eq!(
            markdown_cell("of <https://example.com> | x"),
            "of <https://example.com> \\| x"
        );
        assert_eq!(cell("a\r\nb\rc"), "a  b c");
    }

    /// A code span holds the server's text whatever it has: a fence longer
    /// than any run of backticks in it (CommonMark §6.1), on one line.
    #[test]
    fn a_code_span_holds_any_text() {
        assert_eq!(code_span("cosmian"), "`cosmian`");
        assert_eq!(
            code_span("foo` <script>x</script>"),
            "``foo` <script>x</script>``"
        );
        assert_eq!(code_span("a``b"), "```a``b```");
        assert_eq!(code_span("`a"), "`` `a ``");
        assert_eq!(code_span(" a "), "`  a  `");
        assert_eq!(code_span("a|b\r\nc"), "`a\\|b  c`");
        assert_eq!(code_span(""), "``");
    }

    #[test]
    fn a_server_without_claims_gets_what_was_measured() {
        let report = rendered(&[Version::V2_1, Version::V3_0], None);
        assert!(report.starts_with("# Some KMS 1.2: KMIP interoperability results"));
        assert!(
            report.contains(
                "| Operation | Measured 2.1 | Measured 3.0 | Passed 2.1 | Passed 3.0 | |"
            )
        );
        assert!(report.contains("| Get | ✅ | ✅ | 2/2 | 2/2 |  |"));
        assert!(report.contains("| Archive | ❌ | ❌ | 0/2 | 0/2 |  |"));
        assert!(report.contains(
            "| Locate | 🔧 (TTLV/TLS ✅, XML/HTTPS 🔧) | 🔧 (TTLV/TLS ✅, XML/HTTPS 🔧) | 2/2 (1 🔧) | 2/2 (1 🔧) | ≠ |"
        ));
        // What was not run is in no total, and says why.
        assert!(report.contains("| `kmip` | 8 of 12 | 6 | 2 | 4 | 4 |"));
        assert!(report.contains("- needs --server-settings: Set Defaults."));
        assert!(report.contains("| Set Defaults | · | · | – | – |  |"));
        // Of the suites that were not asked for, nothing.
        assert!(!report.contains("Crypto-agility"));
        assert!(!report.contains("Claimed"));
        assert!(report.contains("Rows where the transports disagree"));
        assert!(report.contains("cargo run -p kmipkit-verify -- --host kms.example.com"));
    }

    #[test]
    fn a_configuration_is_counted_once_for_the_checks_of_one_variant() {
        let all = Config::all(&[Version::V2_1], &[Transport::TtlvTls, Transport::XmlHttps]);
        let one = record("Locate", Version::V2_1, Transport::TtlvTls, refused());
        assert_eq!(grouped(&[&one, &one], &all)[0].0, "KMIP 2.1 over TTLV/TLS");
    }

    #[test]
    fn claims_are_compared_with_what_was_measured() {
        let claims = Claims::parse(
            "product: Some KMS 1.2\nsource: its manual\nversions: 2.1\n\
             [operations]\nsource: chapter 3\nGet = yes\nArchive = yes | Since 1.1.\n",
        )
        .expect("well formed");
        let report = rendered(&[Version::V2_1], Some(&claims));
        assert!(report.contains("| Claims compared against | Some KMS 1.2: its manual |"));
        assert!(report.contains("Claims from: chapter 3."));
        assert!(report.contains("| Operation | Claimed 2.1 | Measured 2.1 | Passed 2.1 | |"));
        assert!(report.contains("| Get | ✅ | ✅ | 2/2 |  |"));
        // Claimed and refused.
        assert!(report.contains("| Archive | ✅ | ❌ | 0/2 | ≠ |"));
        assert!(report.contains("- **Archive**: Since 1.1."));
        assert!(report.contains("Rows where measured and claimed differ"));
    }

    #[test]
    fn what_the_claims_do_not_cover_is_not_compared() {
        // The file has no section for the operations, and nothing of 2.0.
        let claims = Claims::parse(
            "product: Some KMS 1.2\nsource: its manual\nversions: 2.1\n\
             [messages]\nBatch: ID Placeholder = yes\n",
        )
        .expect("well formed");
        let report = rendered(&[Version::V2_1], Some(&claims));
        assert!(report.contains("| Get |  | ✅ | 2/2 |  |"));
        assert!(report.contains("| Archive |  | ❌ | 0/2 |  |"));
        // The transports disagree, and not with a claim.
        assert!(report.contains("| Locate |  | 🔧 (TTLV/TLS ✅, XML/HTTPS 🔧) | 2/2 (1 🔧) |  |"));
        assert!(report.contains("An empty cell: the documentation"));
    }
}
