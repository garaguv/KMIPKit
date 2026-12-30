//! What a run writes: the profile (in the format of
//! `docs/profiles/format.md`, checked by the library's reader before it is
//! given) and the report.
//!
//! Neither has a credential, a path given on the command line nor key
//! material (the probe never asks for any). What the server wrote (its
//! name, its messages) is written in the report escaped, and in the
//! profile quoted, without control characters.

use std::fmt::Write as _;

use kmipkit::profiles;

use crate::knobs::Knob;
use crate::method::{Outcome, numbers_text};
use crate::objects::{Checked, Lost, Remains};
use crate::observe::{Observation, Verdict};
use crate::session::{Logged, Session};
use crate::{Exit, Finding, Identity, Options, State};

/// The version of the probe, in what it writes.
const PROBE: &str = concat!("kmipkit-probe ", env!("CARGO_PKG_VERSION"));

/// The most characters of a text of the server in a profile: a name, and a
/// line of what was found.
const MAX_NAME: usize = 100;
const MAX_LINE: usize = 300;

/// The most request numbers a note lists.
const MAX_NUMBERS: usize = 12;

/// The rows of the profile: each setting the server needs, with its value.
pub(crate) fn rows(findings: &[Finding]) -> Vec<(&'static str, &'static str)> {
    findings
        .iter()
        .filter_map(|finding| match finding.outcome {
            Outcome::Needs(value) => Some((finding.setting, value)),
            _ => None,
        })
        .collect()
}

fn product_of(options: &Options, identity: &Identity) -> String {
    let given = options.product.as_deref().or(identity.name());
    given.unwrap_or_default().to_string()
}

fn version_of(options: &Options, identity: &Identity) -> String {
    let said = identity.server_version.as_deref();
    let given = options.product_version.as_deref().or(said);
    given.unwrap_or_default().trim().to_string()
}

/// What neither the server nor the options say of the product, each with
/// the option that says it: its name, its version, its vendor. Empty when
/// a profile can be written.
pub(crate) fn unidentified(options: &Options, identity: &Identity) -> Vec<String> {
    let mut missing = Vec::new();
    let product = cut(&one_line(&product_of(options, identity)), MAX_NAME);
    if product.trim().is_empty() {
        missing.push(
            "the server does not say its name (Server Name, Product Name) in any answer to \
             Query: give it with --product"
                .to_string(),
        );
    } else if !product.chars().any(|c| c.is_ascii_alphanumeric()) {
        missing.push(format!(
            "the product's name {product:?} has no ASCII letter or digit: give one with --product"
        ));
    }
    let version = version_of(options, identity);
    if version.is_empty() {
        missing.push(
            "the server does not say its version (Server Version) in any answer to Query: give \
             it with --product-version"
                .to_string(),
        );
    } else if !is_version(&version) {
        missing.push(format!(
            "the product's version {:?} is not major.minor.patch: give it with --product-version",
            cut(&one_line(&version), MAX_NAME)
        ));
    }
    let vendor = options.product_vendor.as_deref();
    if vendor
        .or(identity.vendor_identification.as_deref())
        .is_none_or(|vendor| vendor.trim().is_empty())
    {
        missing.push(
            "the server does not say who makes it (Vendor Identification) in any answer to \
             Query: give it with --product-vendor"
                .to_string(),
        );
    }
    missing
}

/// What the options say of the product instead of the server, for the
/// source of the profile.
fn by_hand(options: &Options) -> String {
    let given: Vec<String> = [
        ("the product", &options.product),
        ("its version", &options.product_version),
        ("its vendor", &options.product_vendor),
    ]
    .into_iter()
    .filter_map(|(what, given)| Some((what, given.as_deref()?)))
    .map(|(what, given)| format!("{what} ({})", cut(&one_line(given), MAX_NAME)))
    .collect();
    if given.is_empty() {
        String::new()
    } else {
        format!("; given by hand: {}", given.join(", "))
    }
}

/// The profile, or why it cannot be written.
pub(crate) fn profile(
    options: &Options,
    run: &str,
    date: &str,
    identity: &Identity,
    findings: &[Finding],
    session: &Session,
    state: &State,
) -> Result<String, String> {
    let reached = state.reached.as_ref().ok_or("nothing was measured")?;
    if reached.usable().is_empty() {
        return Err("no channel answered".into());
    }
    if let Some(missing) = unidentified(options, identity).into_iter().next() {
        return Err(missing);
    }
    let product = cut(&one_line(&product_of(options, identity)), MAX_NAME);
    let version = version_of(options, identity);

    let mut yaml = String::new();
    let _ = writeln!(
        yaml,
        "# The profile of {}, measured by {PROBE} (run {run}, {date}):\n\
         # what a connection to it needs beyond KMIP, setting by setting, with why.\n\
         # The report of the run lists every request it names.\n\
         # The format is docs/profiles/format.md.",
        one_line(&product).replace('#', " ")
    );
    yaml.push_str("format: 1\n");
    let _ = writeln!(yaml, "product: {}", quoted(&product));
    if let Some(vendor) = &options.vendor {
        let _ = writeln!(yaml, "vendor: {}", vendor.to_lowercase());
    }
    // What it identifies is compared with what the server says, its version
    // included: a name that is not written as it is identifies nothing, and
    // neither does a product whose name or version were given by hand, or
    // that no answer of the server says whole.
    let exact = |text: &str| one_line(text) == text && text.chars().count() <= MAX_NAME;
    if let Some(vendor_identification) = &identity.vendor_identification
        && state.identified
        && options.product.is_none()
        && options.product_version.is_none()
        && options.product_vendor.is_none()
        && exact(vendor_identification)
        && identity.name().is_some_and(exact)
    {
        yaml.push_str("identifies:\n");
        let _ = writeln!(
            yaml,
            "  vendor_identification: {}",
            quoted(vendor_identification)
        );
        if let Some(name) = &identity.server_name {
            let _ = writeln!(yaml, "  server_name: {}", quoted(name));
        } else if let Some(name) = &identity.product_name {
            let _ = writeln!(yaml, "  product_name: {}", quoted(name));
        }
        yaml.push_str("  version_from: server_version\n");
    }
    let _ = writeln!(yaml, "versions: [\"{version}\"]");
    let channels: Vec<String> = reached
        .usable()
        .iter()
        .map(|channel| {
            let versions: Vec<String> = reached
                .versions(*channel)
                .iter()
                .map(ToString::to_string)
                .collect();
            format!("{} (KMIP {})", channel.label(), versions.join(", "))
        })
        .collect();
    let _ = writeln!(
        yaml,
        "source: >-\n  {PROBE}, run {run} of {date}: {}; its report lists every request{}",
        channels.join(", "),
        prose(&by_hand(options))
    );
    let rows = rows(findings);
    if rows.is_empty() {
        yaml.push_str("settings: []\n");
    } else {
        yaml.push_str("settings:\n");
    }
    for finding in findings {
        let Outcome::Needs(value) = finding.outcome else {
            continue;
        };
        let knob = Knob::ALL
            .into_iter()
            .find(|knob| knob.name() == finding.setting)
            .expect("a finding is of a knob");
        let setting = knob
            .values()
            .into_iter()
            .find(|setting| setting.value() == value)
            .expect("a value of the knob");
        let _ = writeln!(yaml, "  - setting: {}", finding.setting);
        let _ = writeln!(yaml, "    value: {value}");
        let _ = writeln!(yaml, "    since: \"{version}\"");
        yaml.push_str("    note:\n");
        let _ = writeln!(yaml, "      date: {date}");
        let _ = writeln!(
            yaml,
            "      change: >-\n        {}",
            prose(knob.change(setting))
        );
        let _ = writeln!(
            yaml,
            "      reason: >-\n        {}",
            prose(&reason(knob, finding, session, state.control.is_some()))
        );
        let _ = writeln!(
            yaml,
            "      standard: >-\n        {}",
            prose(knob.standard_clause())
        );
        let _ = writeln!(
            yaml,
            "      evidence: >-\n        {}",
            prose(&evidence(run, date, &finding.evidence))
        );
    }
    profiles::validate(&yaml).map_err(|error| {
        format!("the profile the probe wrote is not valid (a bug of the probe): {error}")
    })?;
    Ok(yaml)
}

/// What the server does, as observed, for a profile's note. `control` is
/// whether there was a channel in TTLV to compare with.
fn reason(knob: Knob, finding: &Finding, session: &Session, control: bool) -> String {
    let logged = |number: usize| session.log.get(number.wrapping_sub(1));
    match knob {
        Knob::TextReading
        | Knob::UnreadableAttributes
        | Knob::Negotiation
        | Knob::ExtensionNames => {
            let mut text = match knob {
                Knob::TextReading => "In JSON or XML the server writes names that are not the normalized ones: ".to_string(),
                Knob::UnreadableAttributes => "The server answers Get Attributes with attributes that are not as KMIP defines them: ".to_string(),
                Knob::Negotiation => "The server answers Discover Versions in a version it does not have with a message that cannot be read, not a refusal: ".to_string(),
                _ => "The server reads its own items only by name: ".to_string(),
            };
            let shown: Vec<String> = finding
                .details
                .iter()
                .filter(|line| match knob {
                    Knob::Negotiation => line.contains("unreadable"),
                    Knob::UnreadableAttributes => line.contains("not read"),
                    _ => true,
                })
                .take(4)
                .map(|line| cut(line, MAX_LINE))
                .collect();
            text.push_str(&shown.join("; "));
            text.push('.');
            text
        }
        _ => {
            // The first request in the standard form the server did not
            // answer as TTLV, and the same in the form it needs.
            let mut text = format!(
                "The server does not answer a request written in the standard form as it answers {}, and does in this one: ",
                if control {
                    "the same request in TTLV"
                } else {
                    "one that it reads"
                }
            );
            let examples: Vec<String> = finding
                .details
                .iter()
                .filter(|line| line.contains(": needs "))
                .take(3)
                .map(|line| cut(line, MAX_LINE))
                .collect();
            text.push_str(&examples.join("; "));
            // An example: the same request in both forms, answered
            // differently.
            let Outcome::Needs(value) = finding.outcome else {
                text.push('.');
                return text;
            };
            let other = format!("{}: {value}", knob.name());
            let requests: Vec<&Logged> = finding
                .evidence
                .iter()
                .filter_map(|n| logged(*n))
                .filter(|l| l.channel.is_text())
                .collect();
            let example = requests.iter().find_map(|standard| {
                if standard.forms.contains(&other) {
                    return None;
                }
                requests
                    .iter()
                    .find(|needed| {
                        needed.forms.contains(&other)
                            && needed.channel == standard.channel
                            && needed.version == standard.version
                            && needed.what == standard.what
                            && needed.answer.signature() != standard.answer.signature()
                    })
                    .map(|needed| (*standard, *needed))
            });
            if let Some((standard, needed)) = example {
                let _ = write!(
                    text,
                    ". For example, over {} in KMIP {}, {}: {} in the standard form (#{}), {} with {} (#{})",
                    standard.channel.label(),
                    standard.version,
                    standard.what,
                    standard.answer.signature(),
                    standard.number,
                    needed.answer.signature(),
                    other,
                    needed.number
                );
            }
            text.push('.');
            text
        }
    }
}

fn evidence(run: &str, date: &str, numbers: &[usize]) -> String {
    let mut numbers = numbers.to_vec();
    numbers.sort_unstable();
    numbers.dedup();
    let more = numbers.len().saturating_sub(MAX_NUMBERS);
    numbers.truncate(MAX_NUMBERS);
    let mut text = format!(
        "{PROBE}, run {run} of {date}: requests {} of its report",
        numbers_text(&numbers)
    );
    if more > 0 {
        let _ = write!(text, " and {more} more");
    }
    text
}

/// Whether `text` is `major.minor.patch`, as a profile takes it.
fn is_version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| part.chars().all(|c| c.is_ascii_digit()) && part.parse::<u16>().is_ok())
}

/// Whether `c` breaks a line, or changes how the rest of a text is shown:
/// a control character, a line or paragraph separator, or one that changes
/// the direction of the text (what is read would not be what is there).
fn acts(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{061C}' | '\u{200E}' | '\u{200F}'
                | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// `text` for a terminal: on one line, and nothing in it acts on the
/// terminal; what would is written as Rust escapes it (`\u{1b}`).
pub(crate) fn for_terminal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if acts(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// `text` on one line, without control characters.
pub(crate) fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if acts(c) { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// `text`, at most `most` characters of it.
pub(crate) fn cut(text: &str, most: usize) -> String {
    if text.chars().count() <= most {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(most).collect();
    cut.push('…');
    cut
}

/// `text` as a double-quoted YAML scalar.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in one_line(text).chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `text` for a folded block scalar: one line, nothing that ends it.
fn prose(text: &str) -> String {
    one_line(text)
}

/// `text` written in Markdown as text: nothing in it is markup, and it
/// stays on one line, at most `max` characters.
pub(crate) fn escape(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count == max {
            out.push('…');
            break;
        }
        match c {
            c if acts(c) => out.push(' '),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '|' | '`' | '*' | '_' | '[' | ']' | '\\' | '#' | '~' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// What the report is made of.
pub(crate) struct Run<'a> {
    pub options: &'a Options,
    pub run: &'a str,
    pub date: &'a str,
    pub exit: Exit,
    pub problems: &'a [String],
    pub identity: &'a Identity,
    pub findings: &'a [Finding],
    pub observations: &'a [Observation],
    pub objects: &'a [Checked],
    pub lost: &'a [Lost],
    pub by_name: &'a str,
    pub session: &'a Session,
    pub state: &'a State,
    pub profile: Option<&'a str>,
}

/// The report of a run.
pub(crate) fn report(run: &Run<'_>) -> String {
    let mut md = String::new();
    let identity = run.identity;
    let name = match product_of(run.options, identity) {
        name if name.is_empty() => "a KMIP server".to_string(),
        name => name,
    };
    let version = version_of(run.options, identity);
    let _ = writeln!(
        md,
        "# What {} {} needs beyond KMIP\n",
        escape(&name, 80),
        escape(&version, 40)
    );
    let _ = writeln!(
        md,
        "Measured by {PROBE} on {}, run `{}`{}. {}.\n",
        run.date,
        run.run,
        if run.options.read_only {
            ", read only (`--read-only`): nothing was created or changed"
        } else {
            ""
        },
        if run.options.command.is_empty() {
            "By a program, through the library".to_string()
        } else {
            let command = one_line(&run.options.command).replace('`', "'");
            format!("Command: `{command}`")
        }
    );
    let _ = writeln!(
        md,
        "The server says it is: Vendor Identification {}, Server Name {}, Product Name {}, Server Version {}.\n",
        shown(identity.vendor_identification.as_deref()),
        shown(identity.server_name.as_deref()),
        shown(identity.product_name.as_deref()),
        shown(identity.server_version.as_deref())
    );

    md.push_str("## Result\n\n");
    let _ = writeln!(
        md,
        "Exit code {}: {}.\n",
        run.exit.code(),
        match run.exit {
            Exit::Done =>
                "every setting was decided, and nothing of the probe's own can still be used",
            Exit::NeedsPerson => "something needs a person (below)",
            Exit::Failed => "the run could not be done, or left something (below)",
        }
    );
    for problem in run.problems {
        let _ = writeln!(md, "- {}", escape(problem, 400));
    }
    if !run.problems.is_empty() {
        md.push('\n');
    }
    match run.profile {
        Some(_) => md.push_str(
            "The profile is written beside this report; the library's reader checked it.\n\n",
        ),
        None => md.push_str("No profile was written.\n\n"),
    }
    compare(&mut md, run);

    if !run.findings.is_empty() {
        settings(&mut md, run.findings);
    }
    for finding in run.findings {
        if finding.details.is_empty() {
            continue;
        }
        let _ = writeln!(md, "### `{}`\n", finding.setting);
        for line in &finding.details {
            let _ = writeln!(md, "- {}", escape(line, 600));
        }
        md.push('\n');
    }
    if let Some(cells) = (!run.state.cells.is_empty()).then_some(&run.state.cells) {
        md.push_str("### How the settings of JSON and XML were found\n\n");
        md.push_str(
            "Each channel in JSON or XML, at each version, started from the standard values \
             (or, where the server answered no message in them, from the first it answered to); \
             each setting was tried with each value, the others as found so far, until a round \
             changed nothing.\n\n",
        );
        for cell in cells {
            let _ = writeln!(
                md,
                "- {} {}: {} round(s); what works there: {}{}",
                cell.channel.label(),
                cell.version,
                cell.rounds,
                escape(&cell.baseline.forms(cell.channel), 300),
                if cell.pairs.is_empty() {
                    String::new()
                } else {
                    format!("; pairs: {}", escape(&cell.pairs.join("; "), 300))
                }
            );
        }
        md.push('\n');
    }
    if let Some(control) = run.state.control {
        let _ = writeln!(
            md,
            "Requests in JSON and XML were compared with the same requests over {}.\n",
            control.label()
        );
    } else if !run.state.cells.is_empty() {
        md.push_str(
            "There was no channel in TTLV to compare with: a request that measures a setting \
             was compared with the same request without what the setting changes, or, if \
             nothing is left of it, with the success that KMIP gives it.\n\n",
        );
    }

    observed(&mut md, run.observations);

    objects_section(
        &mut md,
        run.objects,
        run.lost,
        run.by_name,
        run.state.no_object.as_deref(),
        run.options.read_only,
    );

    md.push_str("## Every request\n\n");
    requests(&mut md, &run.session.log);
    md
}

/// The table of the settings, and what its words mean.
fn settings(md: &mut String, findings: &[Finding]) {
    md.push_str("## The settings\n\n");
    md.push_str("| Setting | Outcome | In the profile | Requests |\n|---|---|---|---|\n");
    for finding in findings {
        let value = match finding.outcome {
            Outcome::Needs(value) => format!("`{value}`"),
            _ => "—".into(),
        };
        let _ = writeln!(
            md,
            "| `{}` | {} | {} | {} |",
            finding.setting,
            escape(&finding.outcome.describe(), 300),
            value,
            short_numbers(&finding.evidence)
        );
    }
    md.push('\n');
    md.push_str(
        "Standard works: the form of KMIP's own examples was read everywhere it was tried. \
         Needs: the server needs the other value, which worked everywhere it was tried. \
         No value works: a deviation no setting covers. Conflict: channels or versions need \
         different values. Not observed: no answer needed anything but the standard (a setting \
         of reading). Not probed: not measured, and why.\n\n",
    );
}

/// The comparison with the profile the library has for the server, if it
/// has one.
fn compare(md: &mut String, run: &Run<'_>) {
    // What the options say comes first, as in the profile.
    let version = run.options.product_version.as_deref();
    let Some(version) = version.or(run.identity.server_version.as_deref()) else {
        return;
    };
    let product = run.options.product.as_deref();
    let name = product.or(run.identity.name()).unwrap_or_default();
    let mut tables = profiles::tables();
    // The loaded one first, as `profiles::find` gives it.
    tables.sort_by_key(|table| table.built_in);
    let mut tables = tables
        .iter()
        .filter(|table| table.product.eq_ignore_ascii_case(name));
    let Some(mut table) = tables.clone().next() else {
        return;
    };
    // The product may have a table for some versions and another for others.
    let found = tables.find_map(|table| Some((table, table.at(version).ok()?)));
    let Some(profile) = found.map(|(of_version, profile)| {
        table = of_version;
        profile
    }) else {
        let _ = writeln!(
            md,
            "The library has a profile for {} at other versions; none for this one.\n",
            table.product
        );
        return;
    };
    let theirs: Vec<(&str, &str)> = profile
        .entries()
        .map(|entry| (entry.setting.name(), entry.setting.value()))
        .collect();
    let ours = rows(run.findings);
    let _ = writeln!(
        md,
        "The library has a profile for this server ({} {}{}). Compared with it:\n",
        table.product,
        version,
        if table.built_in {
            ", built in"
        } else {
            ", loaded"
        }
    );
    let mut same = true;
    for knob in Knob::ALL {
        let theirs = theirs
            .iter()
            .find(|(name, _)| *name == knob.name())
            .map(|(_, v)| *v);
        let ours = ours
            .iter()
            .find(|(name, _)| *name == knob.name())
            .map(|(_, v)| *v);
        let finding = run.findings.iter().find(|f| f.setting == knob.name());
        if theirs == ours {
            continue;
        }
        same = false;
        let _ = writeln!(
            md,
            "- `{}`: the library's profile says {}, the probe {}{}",
            knob.name(),
            theirs.map_or("nothing".to_string(), |v| format!("`{v}`")),
            ours.map_or("nothing".to_string(), |v| format!("`{v}`")),
            finding.map_or(String::new(), |f| format!(
                " ({})",
                escape(&f.outcome.describe(), 200)
            ))
        );
    }
    if same {
        md.push_str("- the same settings.\n");
    }
    md.push('\n');
}

/// What was seen that no setting changes: first what departs from KMIP.
fn observed(md: &mut String, observations: &[Observation]) {
    if observations.is_empty() {
        return;
    }
    md.push_str(
        "## What else was seen\n\n\
         No setting changes any of this, so it does not change the exit code: what departs from \
         KMIP is for the program to avoid, or for the server's maker. The batteries of \
         `verifications/` measure what each operation does; this only says which there are.\n\n",
    );
    let deviating = observations
        .iter()
        .filter(|o| o.verdict == Verdict::Deviates);
    if deviating.clone().next().is_none() {
        md.push_str("Nothing of it departs from KMIP.\n\n");
    } else {
        md.push_str("**It departs from KMIP in:**\n\n");
        for o in deviating {
            let _ = writeln!(
                md,
                "- {} ({}, KMIP {}): {}",
                escape(&o.subject, 100),
                o.channel.label(),
                o.version,
                escape(&o.text, 600)
            );
        }
        md.push('\n');
    }
    md.push_str(
        "| What | Channel | KMIP | Verdict | Seen | Requests |\n|---|---|---|---|---|---|\n",
    );
    for o in observations {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} |",
            escape(&o.subject, 100),
            o.channel.label(),
            o.version,
            o.verdict.describe(),
            escape(&o.text, 2000),
            short_numbers(&o.evidence)
        );
    }
    md.push('\n');
}

fn objects_section(
    md: &mut String,
    objects: &[Checked],
    lost: &[Lost],
    by_name: &str,
    no_object: Option<&str>,
    read_only: bool,
) {
    md.push_str("## The probe's own objects, and what remains of them\n\n");
    if objects.is_empty() && lost.is_empty() {
        let why = if read_only {
            "With `--read-only` the probe sent no request that creates or changes anything."
                .to_string()
        } else {
            match no_object {
                Some(why) => format!("The probe made no object: {}.", escape(why, 300)),
                None => "The probe made no object.".to_string(),
            }
        };
        let _ = writeln!(md, "{why}\n");
    }
    if !objects.is_empty() {
        md.push_str(
            "Each was made only to measure a setting that needs one, named \
             `kmipkit-probe-<run>-<n>`, and destroyed by the cleanup, newest first.\n\n",
        );
        md.push_str("| Object | Name | What | Destroy | What remains |\n|---|---|---|---|---|\n");
        for checked in objects {
            let remains = match &checked.remains {
                Remains::Nothing => "nothing: the server knows nothing of it".to_string(),
                Remains::DestroyedRecord(how) => format!("a record of the destroyed object: {how}"),
                Remains::Unusable(how) => format!("nothing usable: {how}"),
                Remains::Left(how) => format!("**may still be usable**: {how}"),
            };
            let _ = writeln!(
                md,
                "| {} | {} | {} | {} | {} |",
                escape(&checked.made.id, 80),
                escape(&checked.made.name, 80),
                escape(&checked.made.what, 80),
                escape(&checked.destroy, 300),
                escape(&remains, 300).replace("\\*\\*", "**")
            );
        }
        let _ = writeln!(md, "\n{}\n", escape(by_name, 2000));
    }
    if !lost.is_empty() {
        md.push_str(
            "**Objects that may be left.** The probe asked for an object with each of these \
             names, or may have, and cannot tell whether the server has it. Look for them on the \
             server by its own means:\n\n",
        );
        for lost in lost {
            let _ = writeln!(md, "- {}: {}.", names(&lost.names), escape(&lost.why, 600));
        }
        md.push('\n');
    }
    md.push_str(
        "**What the probe cannot erase.** *Destroy* is the strongest operation of KMIP 2.x, \
         and the one the probe uses (KMIP 3.0 adds *Obliterate*, which a server may have): it \
         destroys the object's key material, and KMIP allows a server to keep a record of the \
         object afterwards, in the state *Destroyed*, with its attributes (its name, its \
         dates); a server that does says so above. Every server may also keep its own logs of \
         every request, which no KMIP operation reaches. The probe acts only on its own \
         objects, so what may remain is a record of objects named `kmipkit-probe-<run>-<n>` \
         that hold nothing usable, and the server's log of the requests below.\n\n",
    );
}

/// Names in a list: the first and the last if there are many.
fn names(names: &[String]) -> String {
    match names {
        [first, _, _, .., last] => format!(
            "{} to {} ({} names)",
            escape(first, 80),
            escape(last, 80),
            names.len()
        ),
        _ => escape(&names.join(", "), 300),
    }
}

impl Lost {
    /// The names and the reason, in one line.
    pub fn describe(&self) -> String {
        format!(
            "an object may be left on the server: {}: {}",
            names(&self.names),
            self.why
        )
    }
}

fn requests(md: &mut String, log: &[Logged]) {
    md.push_str(
        "| # | Channel | KMIP | Request | Settings | Answer |\n|---|---|---|---|---|---|\n",
    );
    for logged in log {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} | {} |",
            logged.number,
            logged.channel.label(),
            logged.version,
            escape(&logged.what, 200),
            escape(&logged.forms, 200),
            escape(&logged.answer.describe(), 300)
        );
    }
    md.push('\n');
}

fn shown(text: Option<&str>) -> String {
    match text {
        Some(text) => format!("“{}”", escape(text, 120)),
        None => "(none)".into(),
    }
}

fn short_numbers(numbers: &[usize]) -> String {
    if numbers.is_empty() {
        return "—".into();
    }
    let mut shown: Vec<usize> = numbers.to_vec();
    shown.sort_unstable();
    shown.dedup();
    let more = shown.len().saturating_sub(MAX_NUMBERS);
    shown.truncate(MAX_NUMBERS);
    let mut text = numbers_text(&shown);
    if more > 0 {
        let _ = write!(text, " and {more} more");
    }
    text
}

/// The report of `--cleanup`.
pub(crate) fn cleanup_report(
    run: &str,
    reached: bool,
    tried: &[String],
    objects: &[Checked],
    lost: &[Lost],
    by_name: &str,
    session: &Session,
) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# Cleanup of the run `{}` of kmipkit-probe\n",
        escape(run, 40)
    );
    if !reached {
        md.push_str("No channel answered, so nothing was destroyed:\n\n");
        for line in tried {
            let _ = writeln!(md, "- {}", escape(line, 300));
        }
        md.push('\n');
    }
    if reached {
        let none = Some("nothing of the run was found");
        objects_section(&mut md, objects, lost, by_name, none, false);
    }
    md.push_str("## Every request\n\n");
    requests(&mut md, &session.log);
    md
}

/// The report of a `--cleanup` that asked the server nothing.
pub(crate) fn refused_cleanup_report(run: &str, why: &str) -> String {
    format!(
        "# Cleanup of the run `{}` of kmipkit-probe\n\nNothing was done: {}.\n",
        escape(run, 40),
        escape(why, 600)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A version the reader of profiles would refuse is said at the start.
    #[test]
    fn a_version_is_what_a_profile_takes() {
        assert!(is_version("5.30.0") && is_version("1.0.65535"));
        for bad in ["1.0.100000", "1.0", "1.0.0.0", "1..0", "1.+2.0"] {
            assert!(!is_version(bad), "{bad}");
        }
    }

    /// A text of the server acts neither on a terminal nor on a line of the
    /// profile or the report.
    #[test]
    fn a_text_of_the_server_is_only_text() {
        let text = "a\u{1b}[2Jb\u{2028}c\u{202e}d\ne";
        let shown = for_terminal(text);
        assert_eq!(shown, "a\\u{1b}[2Jb\\u{2028}c\\u{202e}d\\u{a}e");
        assert_eq!(for_terminal("what it is: “x”"), "what it is: “x”");
        assert_eq!(one_line(text), "a [2Jb c d e");
        assert!(!escape(text, 100).chars().any(acts));
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("abcd", 3), "abc…");
    }
}
