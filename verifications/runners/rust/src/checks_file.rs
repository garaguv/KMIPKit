//! Reads and writes `verifications/catalog/checks.txt`, which says of every check what
//! it tries and the message it sends. `recorded.rs` writes what is recorded in
//! it, and `cargo xtask check-comments` puts it above each check in the eight
//! languages (`crates/xtask/src/check_comments.rs`, which has this file by
//! `#[path]`). The file itself says what each of its lines is.

/// What a comment says: one call of a program, which makes one check or more.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Entry {
    /// The first line of its comment, between brackets.
    pub id: String,
    /// What is tried, and what has to come back.
    pub tests: String,
    /// The sections of the standard that say so, by their titles.
    pub standard: Vec<String>,
    /// The requests that are shown, or why none is.
    pub shows: Vec<Shown>,
    pub none: Option<String>,
    /// The checks it makes.
    pub rows: Vec<Row>,
    /// The requests, in XML, of the first check that sends them.
    pub requests: Vec<Request>,
}

/// A request to show: the first of an operation, or a later one.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    pub operation: String,
    /// 1 for the first.
    pub which: usize,
    /// With its header: the whole message.
    pub whole: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Row {
    /// The key of the table of the catalogue.
    pub table: String,
    pub row: String,
    /// What is tried for that row.
    pub check: String,
    /// The requests, in short, as the report says them.
    pub sent: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Request {
    /// The version of KMIP it is of.
    pub version: String,
    /// Which check of the entry sends it, if there are more.
    pub of: String,
    /// What is not the same in the other checks of the entry.
    pub changes: Vec<String>,
    pub lines: Vec<String>,
}

/// What separates the fields of a `row`. The last one may have it inside.
const BETWEEN: &str = " | ";

/// The lines at the top of the file, and its entries.
pub fn parse(text: &str) -> Result<(String, Vec<Entry>), String> {
    let mut head = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let wrong = |what: &str| format!("line {}: {what}: {line}", number + 1);
        if line.starts_with('#') || line.is_empty() {
            if entries.is_empty() {
                head += &format!("{line}\n");
            }
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if word == "check" {
            entries.push(Entry {
                id: rest.to_owned(),
                ..Entry::default()
            });
            continue;
        }
        let entry = entries.last_mut().ok_or_else(|| wrong("before a check"))?;
        let list = |separator| rest.split(separator).map(str::to_owned).collect();
        match word {
            // An empty word: the line starts with a space, as those of a message.
            "" => {
                let request = entry.requests.last_mut();
                let request = request.ok_or_else(|| wrong("of no request"))?;
                let line = line
                    .strip_prefix("  ")
                    .ok_or_else(|| wrong("not indented"))?;
                request.lines.push(line.to_owned());
            }
            "tests" => entry.tests = rest.to_owned(),
            "standard" => entry.standard = list("; "),
            "shows" => entry.shows.push(Shown::parse(rest)),
            "none" => entry.none = Some(rest.to_owned()),
            "row" => {
                let fields: Vec<&str> = rest.splitn(4, BETWEEN).collect();
                let [table, row, check, sent] = fields[..] else {
                    return Err(wrong("not four fields"));
                };
                entry.rows.push(Row {
                    table: table.to_owned(),
                    row: row.to_owned(),
                    check: check.to_owned(),
                    sent: sent.to_owned(),
                });
            }
            "request" => {
                let (version, of) = rest.split_once(' ').unwrap_or((rest, ""));
                entry.requests.push(Request {
                    version: version.to_owned(),
                    of: of.to_owned(),
                    ..Request::default()
                });
            }
            "changes" => {
                let request = entry.requests.last_mut();
                request.ok_or_else(|| wrong("of no request"))?.changes = list(", ");
            }
            _ => return Err(wrong("not a word of this file")),
        }
    }
    Ok((head, entries))
}

impl Shown {
    fn parse(text: &str) -> Shown {
        let (whole, text) = match text.strip_prefix("message ") {
            Some(text) => (true, text),
            None => (false, text),
        };
        let numbered = text.rsplit_once(' ').and_then(|(operation, which)| {
            Some((operation, which.parse().ok().filter(|which| *which > 0)?))
        });
        let (operation, which) = numbered.unwrap_or((text, 1));
        Shown {
            operation: operation.to_owned(),
            which,
            whole,
        }
    }
}

impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.whole {
            f.write_str("message ")?;
        }
        f.write_str(&self.operation)?;
        if self.which > 1 {
            write!(f, " {}", self.which)?;
        }
        Ok(())
    }
}

/// What tells the checks of an entry apart: what is tried if they are all of
/// one row, the row if the same is tried for all, or both.
pub fn names(rows: &[Row]) -> Vec<String> {
    let one =
        |field: fn(&Row) -> &String| rows.windows(2).all(|two| field(&two[0]) == field(&two[1]));
    let (one_row, one_check) = (one(|row| &row.row), one(|row| &row.check));
    let name = |row: &Row| match (one_row, one_check) {
        (true, _) => row.check.clone(),
        (_, true) => row.row.clone(),
        _ => format!("{}: {}", row.row, row.check),
    };
    rows.iter().map(name).collect()
}

/// The file with these entries.
pub fn write(head: &str, entries: &[Entry]) -> String {
    let mut lines = vec![head.trim_end().to_owned()];
    for entry in entries {
        lines.push(format!("\ncheck {}", entry.id));
        lines.push(format!("tests {}", entry.tests));
        if !entry.standard.is_empty() {
            lines.push(format!("standard {}", entry.standard.join("; ")));
        }
        lines.extend(entry.shows.iter().map(|shown| format!("shows {shown}")));
        lines.extend(entry.none.iter().map(|why| format!("none {why}")));
        for row in &entry.rows {
            let fields = [&row.table, &row.row, &row.check, &row.sent].map(String::as_str);
            lines.push(format!("row {}", fields.join(BETWEEN)));
        }
        for request in &entry.requests {
            let request_line = format!("request {} {}", request.version, request.of);
            lines.push(request_line.trim_end().to_owned());
            if !request.changes.is_empty() {
                lines.push(format!("changes {}", request.changes.join(", ")));
            }
            lines.extend(request.lines.iter().map(|line| format!("  {line}")));
        }
    }
    lines.join("\n") + "\n"
}
