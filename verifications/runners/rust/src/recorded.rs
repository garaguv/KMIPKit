//! That `verifications/catalog/checks.txt` says what the checks send. Every check runs
//! here against the test server of the repository, in this process; what the
//! server received is written as the file has it, and compared.
//!
//! With `KMIPKIT_RECORD=1` the checks run twice and the file is written: what
//! is not the same in both runs changes each time, and is shown as what it is.
//!
//! The entry of a check is that of the line `[id]` above its call.

use std::collections::BTreeSet;
use std::panic::Location;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use kmipkit::Version;
use kmipkit::codec::xml;
use kmipkit::protocol::message::RequestMessage;
use kmipkit::spec::Tag;
use kmipkit::ttlv::{Ttlv, Value};

use crate::certificates::Certificates;
use crate::checks_file::{self, Entry, Request, Row, Shown};
use crate::fake::{FakeServer, Settings};
use crate::harness::{Config, Outcome, Record, Session, Transport};
use crate::{catalogue, checks, options, servers};

/// The servers whose requests are recorded.
static SERVERS: Mutex<Vec<Arc<Mutex<FakeServer>>>> = Mutex::new(Vec::new());

/// What the servers had received when a check began, and when that was.
pub struct Begun(Vec<usize>, i64);

/// Where a check was called, and what it sent.
#[derive(Debug, Clone)]
pub struct Seen {
    at: &'static Location<'static>,
    begun: i64,
    requests: Vec<Ttlv>,
}

fn now() -> i64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs() as i64
}

impl Seen {
    /// Of a record that a test writes.
    #[track_caller]
    pub fn nothing() -> Seen {
        end(&begin(), Location::caller())
    }
}

pub fn begin() -> Begun {
    let servers = SERVERS.lock().unwrap();
    let received = servers.iter().map(|s| s.lock().unwrap().received.len());
    Begun(received.collect(), now())
}

pub fn end(begun: &Begun, at: &'static Location<'static>) -> Seen {
    let servers = SERVERS.lock().unwrap();
    let mut requests = Vec::new();
    for (server, from) in servers.iter().zip(&begun.0) {
        let state = server.lock().unwrap();
        let encoded = state.received[*from..].iter().map(RequestMessage::encode);
        requests.extend(encoded.map(|request| request.expect("it was read")));
    }
    Seen {
        at,
        begun: begun.1,
        requests,
    }
}

/// The request `shown` asks for: the message, or the batch item without what
/// numbers it.
fn find(seen: &Seen, shown: &Shown) -> Option<Ttlv> {
    // `Re-key`, and `ReKey` in XML.
    let plain = |name: &str| {
        let letters = name.chars().filter(char::is_ascii_alphanumeric);
        letters.collect::<String>().to_lowercase()
    };
    let wanted = plain(&shown.operation);
    let mut left = shown.which;
    for message in &seen.requests {
        for item in message.children() {
            let operation = item.child(Tag::Operation).map(lines);
            let named = operation.is_some_and(|lines| plain(&lines[0].value) == wanted);
            if !named {
                continue;
            }
            left -= 1;
            if left == 0 {
                let mut item = item.clone();
                if let Value::Structure(children) = &mut item.value {
                    children.retain(|child| child.tag != Tag::UniqueBatchItemId);
                }
                return Some(if shown.whole { message.clone() } else { item });
            }
        }
    }
    None
}

/// A line of the XML of an item: what is before its value, the value as XML
/// writes it, what is after, and the value itself.
#[derive(Debug, Clone)]
struct Line {
    before: String,
    value: String,
    after: &'static str,
    is: Option<Value>,
}

impl Line {
    fn text(&self) -> String {
        format!("{}{}{}", self.before, self.value, self.after)
    }

    /// The name of its tag.
    fn tag(&self) -> &str {
        let name = self.before.trim_start().trim_start_matches(['<', '/']);
        name.split([' ', '>', '/']).next().unwrap_or(name)
    }
}

/// The XML of an item, one element in each line.
fn lines(item: &Ttlv) -> Vec<Line> {
    fn leaves<'a>(item: &'a Ttlv, found: &mut Vec<&'a Value>) {
        match &item.value {
            Value::Structure(children) => children.iter().for_each(|c| leaves(c, found)),
            value => found.push(value),
        }
    }
    let mut values = Vec::new();
    leaves(item, &mut values);
    let mut values = values.into_iter();
    let text = xml::encode(item).expect("it can be written in XML");
    let split = text.lines().map(|line| {
        let Some((before, rest)) = line.split_once(" value=\"") else {
            return Line {
                before: line.to_owned(),
                value: String::new(),
                after: "",
                is: None,
            };
        };
        Line {
            before: format!("{before} value=\""),
            value: rest.trim_end_matches("\"/>").to_owned(),
            after: "\"/>",
            is: values.next().cloned(),
        }
    });
    split.collect()
}

/// The lines of a request, with `$UNIQUE_IDENTIFIER_0` and `$NAME_0` where the
/// server and this program made a name.
fn named(item: &Ttlv) -> Vec<Line> {
    let mut found: [Vec<String>; 2] = Default::default();
    let mut lines = lines(item);
    // The batch item is not a message: its element says nothing.
    if item.tag == Tag::BatchItem {
        lines.remove(0);
        lines.pop();
        for line in &mut lines {
            line.before = line.before.replacen("  ", "", 1);
        }
    }
    for line in &mut lines {
        if !matches!(
            line.is,
            Some(Value::ByteString(_) | Value::BigInteger(_)) | None
        ) {
            line.value = placed(&line.value, &mut found);
            let long = line.value.chars().count();
            if long > LONG {
                let start: String = line.value.chars().take(LONG / 2).collect();
                line.value = format!("{start}... ({long} characters)");
            }
        }
    }
    lines
}

/// `text` with the names it has in it changed for their places in `found`:
/// `fake-12`, of the server, and `kmipkit-interop-PID-LABEL-12`, of this run.
fn placed(text: &str, found: &mut [Vec<String>; 2]) -> String {
    const MADE: [(&str, &str, usize); 2] = [
        ("fake-", "UNIQUE_IDENTIFIER", 1),
        ("kmipkit-interop-", "NAME", 3),
    ];
    let mut text = text.to_owned();
    for ((start, called, fields), found) in MADE.into_iter().zip(found) {
        let mut out = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(start) {
            let after = &rest[at + start.len()..];
            out += &rest[..at];
            // A text of a check may start so too: the number is what makes it a name.
            if !after.starts_with(|c: char| c.is_ascii_digit()) {
                out += start;
                rest = after;
                continue;
            }
            let end = after
                .match_indices(|c: char| !c.is_ascii_alphanumeric())
                .nth(fields - 1)
                .map_or(after.len(), |(end, _)| end);
            let name = &after[..end];
            let number = found.iter().position(|known| known == name);
            let number = number.unwrap_or_else(|| {
                found.push(name.to_owned());
                found.len() - 1
            });
            out += &format!("${called}_{number}");
            rest = &after[end..];
        }
        out += rest;
        text = out;
    }
    text
}

/// More bytes than these are shown as how many they are.
const SHORT: usize = 16;
/// Of a text with more characters than these, only the start is shown.
const LONG: usize = 100;
/// What a clock may differ, and a check that waits.
const SECONDS: i64 = 15;

/// How a line is written in the file: as it is, or what it is if `other`, the
/// same line of another run, is not the same.
fn written(line: &Line, begun: i64, other: &Line, other_begun: i64) -> String {
    let same = line.value == other.value;
    let what = match (&line.is, &other.is) {
        (Some(Value::ByteString(one) | Value::BigInteger(one)), Some(two)) => {
            let (Value::ByteString(two) | Value::BigInteger(two)) = two else {
                panic!("{} and {}", line.text(), other.text());
            };
            match one.len() {
                length if same && length <= SHORT => line.value.clone(),
                // The length of some signatures and certificates changes too.
                length if one.len() == two.len() && (same || length <= 64) => {
                    format!("({length} bytes)")
                }
                _ => "(bytes)".into(),
            }
        }
        _ if same => line.value.clone(),
        (Some(Value::DateTime(one)), Some(Value::DateTime(_))) => {
            // To the ten seconds: the checks say minutes and hours.
            let _ = other_begun;
            match (one - begun + 5).div_euclid(10) * 10 {
                0 => "$NOW".into(),
                later => format!("$NOW{later:+}"),
            }
        }
        (Some(Value::TextString(_)), _) => "$TEXT".into(),
        _ => "$NUMBER".into(),
    };
    format!("{}{what}{}", line.before, line.after)
}

/// Whether the file may have `text` for this line.
fn says(line: &Line, begun: i64, text: &str) -> bool {
    if line.text() == text {
        return true;
    }
    let Some(value) = text
        .strip_prefix(&line.before)
        .and_then(|rest| rest.strip_suffix(line.after))
    else {
        return false;
    };
    match &line.is {
        Some(Value::ByteString(bytes) | Value::BigInteger(bytes)) => {
            let shown = value
                .strip_prefix('(')
                .and_then(|v| v.strip_suffix(" bytes)"));
            // The keys that a run makes are not all of one length: a number in
            // them may need a byte more, and TTLV writes a Big Integer in eights.
            let near = |shown: usize| match shown > SHORT {
                true => shown.abs_diff(bytes.len()) <= 8,
                false => shown == bytes.len(),
            };
            value == "(bytes)" || shown.is_some_and(|shown| shown.parse().is_ok_and(near))
        }
        Some(Value::DateTime(date)) => value.strip_prefix("$NOW").is_some_and(|offset| {
            let offset = match offset {
                "" => Ok(0),
                offset => offset.parse::<i64>(),
            };
            offset.is_ok_and(|offset| (date - begun - offset).abs() <= SECONDS)
        }),
        Some(Value::TextString(_)) => value == "$TEXT",
        Some(_) => value == "$NUMBER",
        None => false,
    }
}

/// The tags of what one request has and the other has not.
fn differences(one: &[Line], other: &[Line]) -> BTreeSet<String> {
    let leaves = |lines: &[Line]| -> BTreeSet<(String, String)> {
        let shown = |line: &Line| match &line.is {
            Some(Value::ByteString(bytes) | Value::BigInteger(bytes)) => bytes.len().to_string(),
            Some(Value::DateTime(_)) | None => String::new(),
            Some(_) => line.value.clone(),
        };
        let leaves = lines
            .iter()
            .map(|line| (line.tag().to_owned(), shown(line)));
        leaves.collect()
    };
    let (one, other) = (leaves(one), leaves(other));
    let tags = one.symmetric_difference(&other).map(|(tag, _)| tag.clone());
    tags.collect()
}

/// The folder of the verifications.
fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The `[id]` above the call at `at`.
fn id_at(at: &Location<'_>) -> Option<String> {
    let file = Path::new(at.file());
    let file = file.file_name().expect("a file");
    let file = folder().join("runners/rust/src/checks").join(file);
    let source = std::fs::read_to_string(&file).ok()?;
    let above: Vec<&str> = source.lines().take(at.line() as usize - 1).collect();
    let comment = above.iter().rev().map(|line| line.trim_start());
    let mut comment = comment.take_while(|line| line.starts_with("//"));
    let id = comment.find_map(|line| line.strip_prefix("// [")?.strip_suffix(']'));
    id.map(str::to_owned)
}

/// Every check, in the versions that have some of their own.
fn run() -> Vec<Record> {
    let mut records = Vec::new();
    for version in [Version::V2_1, Version::V3_0] {
        let mut session = Session::new(Config {
            version,
            transport: Transport::TtlvTls,
        });
        let s = &mut session;
        checks::operations::run(s);
        checks::messages::run(s);
        checks::connection::run(s);
        checks::objects::run(s);
        checks::algorithms::run(s);
        checks::attributes::run(s);
        checks::versions::run(s);
        checks::agility::run(s);
        checks::policies::run(s);
        checks::policy_places::run(s);
        checks::envelope::run(s);
        checks::data::run(s);
        checks::signing::run(s);
        checks::transfer::run(s);
        checks::client::run(s);
        checks::vendor::run(s);
        checks::tools::run(s);
        if version == Version::V2_1 {
            checks::load::run(s);
        }
        checks::security::run(s);
        records.append(&mut session.records);
    }
    records
}

/// Starts the servers, and reads the options of a run against them.
fn start() -> [servers::Server; 2] {
    let certificates = Certificates::new();
    let work = std::env::temp_dir().join(format!("kmipkit-recorded-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let write = |name: &str, contents: Vec<u8>| {
        std::fs::write(work.join(name), contents).unwrap();
    };
    let authority = &certificates.authority;
    let other = crate::certificates::identity(servers::OTHER_CLIENT, Some(authority), None);
    let ended = crate::certificates::ended("kmipkit ended client", authority);
    write("ca.pem", authority.certificate_pem());
    for (name, identity) in [
        ("client", &certificates.client),
        ("other", &other),
        ("ended", &ended),
    ] {
        write(&format!("{name}.pem"), identity.certificate_pem());
        write(&format!("{name}.key"), identity.key_pem());
    }
    let servers = servers::serve_suites(&certificates);
    for server in &servers {
        let mut state = server.state.lock().unwrap();
        (state.settings, state.agrees) = (Some(Settings::default()), true);
        SERVERS.lock().unwrap().push(server.state.clone());
    }
    let port = |server: usize| servers[server].port.to_string();
    let file = |name: &str| work.join(name).display().to_string();
    let cases = folder().join("vendors/kmipkit-test-server/cases");
    let arguments = [
        // By its address: on Windows `localhost` is `::1` first, and where nobody listens
        // there each connection takes two seconds. The run makes hundreds.
        ("--host", "127.0.0.1".to_owned()),
        ("--server-name", "localhost".to_owned()),
        ("--tls-port", port(0)),
        ("--ca", file("ca.pem")),
        ("--cert", file("client.pem")),
        ("--key", file("client.key")),
        ("--suite", "all,load".to_owned()),
        ("--vendor", "cosmian".to_owned()),
        ("--vendor-cases", cases.display().to_string()),
        ("--issuer", "authority".to_owned()),
        ("--to-host", "localhost".to_owned()),
        ("--to-port", port(1)),
        ("--to-ca", file("ca.pem")),
        ("--to-cert", file("client.pem")),
        ("--to-key", file("client.key")),
        ("--other-cert", file("other.pem")),
        ("--other-key", file("other.key")),
        ("--ended-cert", file("ended.pem")),
        ("--ended-key", file("ended.key")),
        ("--duration", "1".to_owned()),
        // Nobody listens there: the check has a name all the same.
        ("--ipv6-host", "::1".to_owned()),
    ];
    let arguments = arguments
        .into_iter()
        .flat_map(|(name, value)| [name.to_owned(), value]);
    options::parse(arguments.chain(["--server-settings".to_owned()])).unwrap();
    servers
}

/// The rows of each entry: those of the checks called under its `[id]`, in the
/// order of the catalogue. The cases of OASIS are listed, not played.
fn rows(records: &[Record], entries: &[Entry], problems: &mut Vec<String>) -> Vec<(String, Row)> {
    let mut found: Vec<(String, Row)> = Vec::new();
    let mut unmarked = Vec::new();
    for record in records {
        let row = Row {
            table: catalogue::table(record.area).key.to_owned(),
            row: record.row.clone(),
            check: record.variant.clone(),
            sent: record.sent.clone(),
        };
        match id_at(record.seen.at) {
            Some(id) if !found.iter().any(|(_, known)| same(known, &row)) => found.push((id, row)),
            Some(_) => {}
            None => unmarked.push((record.seen.at, row)),
        }
    }
    // The same check, when it is not run, is called in another place.
    for (at, row) in unmarked {
        if found.iter().any(|(_, known)| same(known, &row)) {
            continue;
        }
        let mut known = entries.iter();
        match known.find(|entry| entry.rows.iter().any(|known| same(known, &row))) {
            Some(entry) => found.push((entry.id.clone(), row)),
            None => problems.push(format!(
                "{at}: no `// [id]` above the check of {} / {}",
                row.row, row.check
            )),
        }
    }
    for (area, row, check) in checks::oasis::every_case() {
        let row = Row {
            table: catalogue::table(area).key.to_owned(),
            row: row.to_owned(),
            check,
            sent: "the requests of the case".to_owned(),
        };
        if !found.iter().any(|(_, known)| same(known, &row)) {
            found.push(("oasis/case".to_owned(), row));
        }
    }
    found
}

fn same(one: &Row, other: &Row) -> bool {
    (&one.table, &one.row, &one.check) == (&other.table, &other.row, &other.check)
}

/// The records of an entry that have the request it shows.
fn sending<'a>(
    records: &'a [Record],
    entry: &Entry,
    shown: &Shown,
) -> Vec<(&'a Record, Vec<Line>)> {
    let mut found: Vec<(&Record, Vec<Line>)> = Vec::new();
    for record in records {
        let known = |(other, _): &(&Record, Vec<Line>)| {
            (other.area, &other.row, &other.variant) == (record.area, &record.row, &record.variant)
        };
        let mut rows = entry.rows.iter();
        let is_of_it = rows.any(|row| {
            row.table == catalogue::table(record.area).key
                && (&row.row, &row.check) == (&record.row, &record.variant)
        });
        if is_of_it
            && !found.iter().any(known)
            && !matches!(
                record.outcome,
                Outcome::NotRun(_) | Outcome::NotInVersion(_)
            )
            && let Some(item) = find(&record.seen, shown)
        {
            found.push((record, named(&item)));
        }
    }
    found
}

/// In a process of its own: the options of a run are of the whole process, and
/// the other tests have none.
#[test]
fn what_a_check_sends_is_what_its_comment_says() {
    const APART: &str = "KMIPKIT_RECORDED_APART";
    if std::env::var_os(APART).is_some() {
        return record_or_compare();
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("recorded::what_a_check_sends_is_what_its_comment_says")
        .env(APART, "yes")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn record_or_compare() {
    let file = folder().join("catalog/checks.txt");
    let (head, mut entries) = checks_file::parse(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let recording = std::env::var_os("KMIPKIT_RECORD").is_some();
    let _servers = start();
    let first = run();
    let second = if recording { run() } else { Vec::new() };
    let mut problems = Vec::new();
    // An older OpenSSL cannot make those keys, and what follows them is not sent.
    let without_post_quantum = openssl::version::number() < 0x3050_0000;

    let rows = rows(&first, &entries, &mut problems);
    for (id, row) in &rows {
        if !entries.iter().any(|entry| entry.id == *id) {
            problems.push(format!(
                "checks.txt has no `check {id}`, of {} / {}",
                row.row, row.check
            ));
        }
    }
    for entry in &mut entries {
        let own = rows.iter().filter(|(id, _)| *id == entry.id);
        let own: Vec<Row> = own.map(|(_, row)| row.clone()).collect();
        if recording {
            entry.rows = own;
            entry.requests.clear();
        } else if entry.rows != own {
            problems.push(format!(
                "{}: its rows are not those of the program",
                entry.id
            ));
        }
        if entry.rows.is_empty() && entry.none.is_none() {
            problems.push(format!("{}: no check, and it says no `none`", entry.id));
        }
        if entry.shows.is_empty() == entry.none.is_none() {
            problems.push(format!("{}: `shows` or `none`, one of the two", entry.id));
        }
        // Whether some of its checks, or all, need those keys.
        let post_quantum = |row: &Row| {
            let table = catalogue::TABLES
                .iter()
                .find(|table| table.key == row.table);
            let places = table.map(|table| catalogue::places(table, &row.row));
            places.is_some_and(|places| places.iter().any(|(suite, _)| *suite == "post-quantum"))
        };
        let some_missing = without_post_quantum && entry.rows.iter().any(post_quantum);
        let all_missing = without_post_quantum && entry.rows.iter().all(post_quantum);
        for (number, shown) in entry.shows.clone().iter().enumerate() {
            let found = sending(&first, entry, shown);
            let Some((record, sent)) = found.first() else {
                if !recording && all_missing {
                    continue;
                }
                problems.push(format!("{}: no check of it sent {shown}", entry.id));
                continue;
            };
            let changes: BTreeSet<String> = found[1..]
                .iter()
                .flat_map(|(_, other)| differences(sent, other))
                .collect();
            let changes: Vec<String> = changes.into_iter().collect();
            let version = record.config.version.to_string();
            let begun = record.seen.begun;
            let at = entry
                .rows
                .iter()
                .position(|row| (&row.row, &row.check) == (&record.row, &record.variant));
            let of = match checks_file::names(&entry.rows) {
                names if names.len() > 1 => names[at.expect("it is of a row")].clone(),
                _ => String::new(),
            };
            if recording {
                let again = sending(&second, entry, shown);
                let (other, resent) = again.first().expect("sent the first time");
                assert_eq!(sent.len(), resent.len(), "{}: {shown}", entry.id);
                let lines = sent.iter().zip(resent);
                let lines = lines.map(|(a, b)| written(a, begun, b, other.seen.begun));
                entry.requests.push(Request {
                    version,
                    of,
                    changes,
                    lines: lines.collect(),
                });
                continue;
            }
            let Some(request) = entry.requests.get(number) else {
                problems.push(format!("{}: {shown} is not recorded", entry.id));
                continue;
            };
            let as_written = request.lines.len() == sent.len()
                && sent
                    .iter()
                    .zip(&request.lines)
                    .all(|(line, text)| says(line, begun, text));
            let same_for = (&request.version, &request.of) == (&version, &of)
                && (request.changes == changes || some_missing);
            if !as_written || !same_for {
                let sent: Vec<String> = sent.iter().map(Line::text).collect();
                problems.push(format!(
                    "{}: {shown} in KMIP {version} {of} is now (and in the others change {changes:?})\n{}",
                    entry.id,
                    sent.join("\n")
                ));
            }
        }
    }
    if recording {
        std::fs::write(&file, checks_file::write(&head, &entries)).unwrap();
    }
    assert!(
        problems.is_empty(),
        "{}\n\nIf the checks are right, write the file again: KMIPKIT_RECORD=1 cargo test -p \
         kmipkit-verify recorded, and then cargo xtask check-comments",
        problems.join("\n")
    );
}
