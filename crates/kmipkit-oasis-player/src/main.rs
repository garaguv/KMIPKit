//! `kmipkit-oasis-player`: plays the OASIS KMIP test cases against a server
//! and says which pass (docs/oasis-player.md).

use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

use kmipkit::codec::Naming;
use kmipkit::transport::https::{DEFAULT_PATH, HttpsTransport};
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{Encoding, Transport};
use kmipkit_oasis_player::{Case, case_files, play};

const USAGE: &str = "\
usage: kmipkit-oasis-player --host HOST --cases FOLDER [options]

Plays the OASIS KMIP test cases of a folder against a server, in TTLV over
TLS or over HTTPS, on a connection for each case, and says which pass.

  --host HOST         the server (required)
  --port PORT         its port (default 5696)
  --https             over HTTPS
  --https-path PATH   over HTTPS, on this path (default /kmip)
  --encoding ENCODING ttlv, json or xml; the last two are over HTTPS
  --ca FILE           the authority of the server's certificate (PEM)
  --cert FILE         the client certificate (PEM), with --key
  --key FILE          its key (PEM)
  --cases FOLDER      the cases (*.txt), in it and in the folders in it (required)
  --only PATTERN      only the cases of this name, where * is any text;
                      given several times, the cases of any of them
  --expect-fail FILE  the cases known to fail: on each line a name and the reason
  --report FILE       write the report there too

The status is 0 when every case chosen passes or is in --expect-fail, 1 when
one fails or a case of --expect-fail passes, and 2 when nothing was played.
";

const OPTIONS: [&str; 12] = [
    "host",
    "port",
    "https",
    "https-path",
    "encoding",
    "ca",
    "cert",
    "key",
    "cases",
    "only",
    "expect-fail",
    "report",
];

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match run(&arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("kmipkit-oasis-player: {error}");
            ExitCode::from(2)
        }
    }
}

/// A connection in TTLV over TLS or, with a path and an encoding, over HTTPS.
/// There an answer is read only in the forms the Profiles define.
fn connect(
    host: &str,
    port: u16,
    https: Option<(&str, Encoding)>,
    tls: &TlsConfig,
) -> Result<Box<dyn Transport>, kmipkit::transport::Error> {
    let Some((path, encoding)) = https else {
        return Ok(Box::new(TlsTransport::connect(host, port, tls)?));
    };
    let mut naming = Naming::default();
    naming.strict_reading = true;
    let server = HttpsTransport::connect(host, port, tls)?.with_path(path);
    Ok(Box::new(server.with_encoding(encoding).with_naming(naming)))
}

/// Plays the cases the options choose. `Ok(true)` when the status is 0.
fn run(arguments: &[String]) -> Result<bool, String> {
    let mut options: Vec<(&str, &str)> = Vec::new();
    let mut arguments = arguments.iter();
    while let Some(argument) = arguments.next() {
        let name = argument
            .strip_prefix("--")
            .filter(|name| OPTIONS.contains(name))
            .ok_or_else(|| format!("unknown option {argument}\n\n{USAGE}"))?;
        let value = match name {
            "https" => "",
            _ => arguments
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?,
        };
        options.push((name, value));
    }
    let all = |name: &'static str| options.iter().filter(move |o| o.0 == name).map(|o| o.1);
    let get = |name| all(name).next_back();
    let required = |name| get(name).ok_or_else(|| format!("--{name} is required\n\n{USAGE}"));

    let host = required("host")?;
    let port: u16 = match get("port") {
        Some(port) => port.parse().map_err(|_| format!("not a port: {port}"))?,
        None => 5696,
    };
    let encoding = match get("encoding") {
        None | Some("ttlv") => Encoding::Ttlv,
        Some("json") => Encoding::Json,
        Some("xml") => Encoding::Xml,
        Some(other) => return Err(format!("--encoding is ttlv, json or xml, and not {other}")),
    };
    let https = match (get("https-path"), get("https")) {
        (Some(path), _) => Some((path, encoding)),
        (None, Some(_)) => Some((DEFAULT_PATH, encoding)),
        (None, None) if encoding != Encoding::Ttlv => {
            return Err("--encoding json and xml go with --https".to_string());
        }
        (None, None) => None,
    };
    let mut tls = TlsConfig::new();
    if let Some(ca) = get("ca") {
        tls = tls.ca_file(ca);
    }
    match (get("cert"), get("key")) {
        (Some(certificate), Some(key)) => tls = tls.identity_files(certificate, key),
        (None, None) => {}
        _ => return Err("--cert and --key go together".to_string()),
    }
    let expected = match get("expect-fail") {
        Some(file) => fs::read_to_string(file).map_err(|error| format!("{file}: {error}"))?,
        None => String::new(),
    };
    let expected =
        expected_failures(&expected).map_err(|error| format!("--expect-fail: {error}"))?;
    let folder = required("cases")?;
    let files = case_files(Path::new(folder)).map_err(|error| format!("{folder}: {error}"))?;
    let patterns: Vec<&str> = all("only").collect();

    let mut report = String::new();
    // Passed, failed, failed as expected, passed against --expect-fail.
    let mut counts = [0; 4];
    for file in &files {
        let name = file.file_stem().unwrap_or_default().to_string_lossy();
        if !patterns.is_empty() && !patterns.iter().any(|pattern| matches(pattern, &name)) {
            continue;
        }
        let mut reason = expected.iter().find(|(case, _)| *case == name);
        let result = Case::load(file)
            .map_err(|error| format!("the case cannot be read: {error}"))
            .and_then(|case| {
                let mut server = connect(host, port, https, &tls).map_err(|error| {
                    // Not the failure the file knows: the case was not played.
                    reason = None;
                    format!("no connection: {error}")
                })?;
                play(&case, &mut *server)
            });
        let (count, line) = match (result, reason) {
            (Ok(()), None) => (0, format!("PASS {name}")),
            (Err(error), None) => (1, format!("FAIL {name}: {error}")),
            (Err(error), Some((_, reason))) => {
                (2, format!("XFAIL {name}: {error} (expected: {reason})"))
            }
            (Ok(()), Some((_, reason))) => (
                3,
                format!("XPASS {name}: it passes, and --expect-fail has it ({reason})"),
            ),
        };
        counts[count] += 1;
        println!("{line}");
        report += &format!("{line}\n");
    }
    let [passed, failed, as_expected, against] = counts;
    let played = passed + failed + as_expected + against;
    if played == 0 {
        return Err(format!("no case of {folder} was chosen"));
    }
    let summary = format!(
        "{played} cases: {passed} passed, {failed} failed, {as_expected} failed as expected, \
         {against} passed against --expect-fail"
    );
    println!("{summary}");
    if let Some(file) = get("report") {
        fs::write(file, format!("{report}{summary}\n")).map_err(|e| format!("{file}: {e}"))?;
    }
    Ok(failed == 0 && against == 0)
}

/// The lines of an `--expect-fail` file: the name of a case, then why it
/// fails. Empty lines and those that start with `#` say nothing.
fn expected_failures(text: &str) -> Result<Vec<(&str, &str)>, String> {
    let lines = text.lines().map(str::trim);
    lines
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| match line.split_once(char::is_whitespace) {
            Some((name, reason)) => Ok((name, reason.trim_start())),
            None => Err(format!("{line} has no reason after its name")),
        })
        .collect()
}

/// Whether `name` is `pattern`, in which `*` is any text.
fn matches(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((before, after)) => name.strip_prefix(before).is_some_and(|rest| {
            let mut ends = rest.char_indices().map(|(at, _)| at).chain([rest.len()]);
            ends.any(|at| matches(after, &rest[at..]))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{expected_failures, matches};

    #[test]
    fn a_pattern_is_a_name_with_stars() {
        assert!(matches("BL-M-1-21", "BL-M-1-21"));
        assert!(!matches("BL-M-1-21", "BL-M-11-21"));
        assert!(matches("BL-M-*-21", "BL-M-11-21"));
        assert!(matches("*-M-*", "CS-BC-M-GCM-1-21"));
        assert!(matches("CS-BC-M-*", "CS-BC-M-1-21"));
        assert!(!matches("BL-M-*-21", "BL-M-1-20"));
        assert!(!matches("BL-*", "SKLC-M-1-21"));
    }

    #[test]
    fn an_expected_failure_needs_its_reason() {
        let text = "# what the server lacks\n\nBL-M-1-21  no Interop\n";
        assert_eq!(
            expected_failures(text),
            Ok(vec![("BL-M-1-21", "no Interop")])
        );
        assert!(expected_failures("BL-M-1-21\n").is_err());
    }
}
