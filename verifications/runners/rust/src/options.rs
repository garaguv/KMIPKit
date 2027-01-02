//! The options of a run: flags on the command line, or the same names in the
//! environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins.

use std::collections::BTreeMap;
use std::env;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use kmipkit::profiles::{self, Profile};
use kmipkit::vendors::{self, Vendor};

use crate::catalogue::{self, SUITES, Table};
use crate::harness::Area;

/// One option: its flag, the placeholder of its value (empty for a switch)
/// and what it is for.
pub struct Flag {
    pub name: &'static str,
    pub value: &'static str,
    pub help: &'static str,
}

/// What a run may ask of a machine or of a server: past it, an option is
/// refused before anything is done.
const MAX_FILE_SIZE: u64 = 1 << 30;
const MAX_CONCURRENCY: u64 = 256;
const MAX_DURATION: u64 = 60;
const MAX_CONNECTIONS: u64 = 64;

const fn flag(name: &'static str, value: &'static str, help: &'static str) -> Flag {
    Flag { name, value, help }
}

/// Every option, in the order `--help` lists them.
pub const FLAGS: &[Flag] = &[
    flag(
        "host",
        "HOST",
        "The server. The only option that is required.",
    ),
    flag(
        "capabilities",
        "FILE",
        "Verify and report the cells of a Markdown capability declaration.",
    ),
    flag(
        "template",
        "",
        "Print a blank Markdown capability declaration.",
    ),
    flag(
        "validate",
        "FILE",
        "Validate a capability declaration without connecting.",
    ),
    flag(
        "all",
        "",
        "Verify the whole KMIP catalog without a capability declaration.",
    ),
    flag(
        "test",
        "SELECTOR",
        "Run one exact check, using the selector from a capability report.",
    ),
    flag(
        "suite",
        "LIST",
        "What is tried, separated by commas: kmip (the default), post-quantum, agility, data, \
         signing, transfer, client, or a part of one (kmip:algorithms). all is every suite but \
         load. --list-suites says what each one tries and needs.",
    ),
    flag(
        "list-suites",
        "",
        "Print the suites, their parts, what each needs of the server and its options.",
    ),
    flag(
        "transports",
        "LIST",
        "How to talk to it, separated by commas: ttlv-tls, ttlv-https, json-https, xml-https. \
         Every check runs once over each. Default: ttlv-tls.",
    ),
    flag(
        "versions",
        "LIST",
        "The KMIP versions to verify, separated by commas: 2.0, 2.1, 3.0. Default: those of \
         them the server lists in Discover Versions.",
    ),
    flag(
        "tls-port",
        "PORT",
        "The port of KMIP over TLS. Default: 5696.",
    ),
    flag(
        "https-port",
        "PORT",
        "The port of KMIP over HTTPS. Default: 5696.",
    ),
    flag(
        "https-path",
        "PATH",
        "The path of KMIP over HTTPS. Default: /kmip.",
    ),
    flag(
        "ca",
        "FILE",
        "The CA certificates the server is verified with (PEM).",
    ),
    flag("cert", "FILE", "The client certificate (PEM), with --key."),
    flag("key", "FILE", "The client private key (PEM), with --cert."),
    flag(
        "pkcs12",
        "FILE",
        "The client certificate and key as a PKCS#12 archive.",
    ),
    flag(
        "pkcs12-password",
        "TEXT",
        "The password of the PKCS#12 archive.",
    ),
    flag(
        "server-name",
        "NAME",
        "The name the server certificate is checked against.",
    ),
    flag(
        "cipher-list",
        "LIST",
        "The TLS 1.2 cipher suites, as OpenSSL names them.",
    ),
    flag(
        "allow-common-name",
        "",
        "Take the server certificate by its Common Name, if it has no other name.",
    ),
    flag("insecure", "", "Do not verify the server certificate."),
    flag(
        "ipv6-host",
        "ADDRESS",
        "An IPv6 address of the server, for the IPv6 check. Default: one --host has.",
    ),
    flag(
        "connection",
        "MODE",
        "The connection: persistent (one kept open, the default) or per-request (one for each request, for a server that closes it after each answer).",
    ),
    flag(
        "timeout",
        "SECONDS",
        "How long to wait for the server in each read and write. Default: 30.",
    ),
    flag(
        "username",
        "TEXT",
        "A Username and Password credential for every request.",
    ),
    flag(
        "password",
        "TEXT",
        "Its password. Better in the environment than as a flag.",
    ),
    flag(
        "vendor",
        "NAME",
        "The product, if KMIPKit knows what it adds to KMIP (cosmian). Its own items are \
         written by name in the flexible way, and the suite vendor runs too.",
    ),
    flag(
        "profile",
        "FILE",
        "A server profile (docs/profiles/format.md), as kmipkit-probe writes it: the flexible \
         way is then its settings, at the newest version it lists, instead of every option \
         that adapts to a server.",
    ),
    flag(
        "claims",
        "FILE",
        "What the server's documentation says it supports, to compare with what is measured \
         (see verifications/vendors for the format).",
    ),
    flag(
        "name",
        "NAME",
        "The name of the report file. Default: the server's name and version from Query.",
    ),
    flag(
        "output",
        "DIR",
        "Where the report is written. Default: the current directory.",
    ),
    flag(
        "only",
        "TEXT",
        "Run only the rows whose name contains this. No report is written.",
    ),
    flag(
        "server-settings",
        "",
        "Also try what changes the whole server for a moment, for every client: Set Constraints \
         and Set Defaults. What the server says it had is put back after each check, also if the \
         check fails; not if the run is stopped (Ctrl-C). Not on a server that others use.",
    ),
    flag(
        "policy",
        "PATH",
        "agility: policies of your own, a file or a folder, in place of the program's. Keys are \
         made by their recipes.",
    ),
    flag(
        "policy-signers",
        "FILE",
        "agility: the public keys (PEM) that sign the policies of --policy.",
    ),
    flag(
        "issuer",
        "ID",
        "agility: the certificate of the authority in the server that issues certificates. The private \
         key of that authority has to be Active.",
    ),
    flag(
        "file-size",
        "BYTES",
        "data: the size of the large file. Default: 5242881, up to 1073741824.",
    ),
    flag(
        "pkcs11-module",
        "FILE",
        "signing, tools: the PKCS#11 module of KMIPKit, for the TLS servers that need it.",
    ),
    flag(
        "cloud-key",
        "FILE",
        "transfer: the public key of a real cloud (PEM or DER), to wrap with. Default: one made \
         here, with which the result is opened and compared.",
    ),
    flag(
        "to-host",
        "HOST",
        "transfer: the second server, which gets copies of keys that this program makes, and \
         destroys them. KMIP in TTLV over TLS.",
    ),
    flag("to-port", "PORT", "transfer: its port. Default: 5696."),
    flag(
        "to-ca",
        "FILE",
        "transfer: the CA certificates it is verified with (PEM).",
    ),
    flag(
        "to-cert",
        "FILE",
        "transfer: the client certificate for it (PEM), with --to-key.",
    ),
    flag(
        "to-key",
        "FILE",
        "transfer: the client private key for it (PEM), with --to-cert.",
    ),
    flag(
        "to-profile",
        "FILE",
        "transfer: its server profile, as --profile.",
    ),
    flag(
        "concurrency",
        "NUMBER",
        "client: how many threads, or calls at once. Default: 8, up to 256.",
    ),
    flag(
        "listen",
        "ADDRESS:PORT",
        "client: where to wait for the requests of the server, an address it can reach. The \
         certificate shown there is that of --cert.",
    ),
    // Those of the suites that only this program has.
    flag(
        "oasis-profiles",
        "LIST",
        "oasis: only the cases of these profiles, by the start of their names, separated by \
         commas: BL,SKLC. Default: all.",
    ),
    flag(
        "vendor-cases",
        "DIR",
        "vendor: a folder with cases of your own, requests and right answers in the format of \
         OASIS (docs/vendor-cases.md).",
    ),
    flag(
        "other-cert",
        "FILE",
        "security: the client certificate (PEM) of another user of the server, with --other-key.",
    ),
    flag("other-key", "FILE", "security: its private key (PEM)."),
    flag(
        "ended-cert",
        "FILE",
        "security: a client certificate (PEM) that the server took and that has ended, with \
         --ended-key.",
    ),
    flag("ended-key", "FILE", "security: its private key (PEM)."),
    flag(
        "connections",
        "LIST",
        "load: how many connections at once, separated by commas, up to 64. Default: 1,4,16.",
    ),
    flag(
        "duration",
        "SECONDS",
        "load: how long each thing is measured. Default: 3, up to 60.",
    ),
    flag("cli", "FILE", "tools: the program kmipkit."),
    flag("probe", "FILE", "tools: the program kmipkit-probe."),
    flag(
        "terraform",
        "FILE",
        "tools: the program terraform, or tofu.",
    ),
    flag(
        "terraform-provider",
        "FOLDER",
        "tools: where the program of the Terraform provider is.",
    ),
    flag(
        "operator",
        "FILE",
        "tools: the program of the operator of Kubernetes, which runs here.",
    ),
    flag(
        "kube-context",
        "NAME",
        "tools: the cluster, by its context in the configuration of kubectl. The one that is \
         active is never taken.",
    ),
    flag("verbose", "", "Print the checks that pass too."),
    flag("help", "", "Print this."),
];

static GIVEN: OnceLock<BTreeMap<&'static str, String>> = OnceLock::new();

/// Reads the command line. Fails with what is wrong in it.
pub fn parse(arguments: impl IntoIterator<Item = String>) -> Result<(), String> {
    let mut given = BTreeMap::new();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let Some(body) = argument.strip_prefix("--") else {
            return Err(format!("{argument}: options start with --"));
        };
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (body, None),
        };
        let Some(flag) = FLAGS.iter().find(|flag| flag.name == name) else {
            return Err(format!("--{name}: no such option"));
        };
        let value = if flag.value.is_empty() {
            if inline.is_some() {
                return Err(format!("--{name} takes no value"));
            }
            "yes".to_string()
        } else {
            inline
                .or_else(|| arguments.next())
                .ok_or_else(|| format!("--{name} needs a value"))?
        };
        given.insert(flag.name, value);
    }
    GIVEN
        .set(given)
        .map_err(|_| "the command line was read twice".to_string())?;
    for flag in FLAGS.iter().filter(|flag| flag.value == "PORT") {
        if let Some(port) = value_of(flag.name)
            && !port.parse::<u16>().is_ok_and(|port| port != 0)
        {
            return Err(format!(
                "--{} {port}: a port is a number from 1 to 65535",
                flag.name
            ));
        }
    }
    for name in [
        "suite",
        "transports",
        "versions",
        "connections",
        "oasis-profiles",
    ] {
        if let Some(value) = value_of(name)
            && list(name).is_none_or(|items| items.is_empty())
        {
            return Err(format!("--{name} {value}: the list is empty"));
        }
    }
    for start in list("oasis-profiles").unwrap_or_default() {
        if !crate::checks::oasis::is_a_start(&start) {
            return Err(format!(
                "--oasis-profiles {start}: no case has a name that starts so"
            ));
        }
    }
    if let Some(address) = value_of("ipv6-host") {
        // Without the zone of a link-local address, which is the system's.
        let (bare, _) = address.split_once('%').unwrap_or((&address, ""));
        if !bare
            .parse::<Ipv6Addr>()
            .is_ok_and(|bare| bare.to_ipv4_mapped().is_none())
        {
            return Err(format!("--ipv6-host {address}: not an IPv6 address"));
        }
    }
    if let Some(mode) = value_of("connection")
        && !["persistent", "per-request"].contains(&mode.as_str())
    {
        return Err(format!("--connection {mode}: persistent or per-request"));
    }
    // Whatever is wrong with a switch is said before anything is done.
    for flag in FLAGS.iter().filter(|flag| flag.value.is_empty()) {
        if let Some(value) = value_of(flag.name) {
            switch(&value).ok_or_else(|| {
                format!(
                    "{} is {value:?}: a switch is 1, true, yes or on, or 0, false, no or off",
                    variable(flag.name)
                )
            })?;
        }
    }
    suites()?;
    if let Some(folder) = option("vendor-cases") {
        if !asks_suite("vendor") {
            return Err("--vendor-cases is only for --suite vendor".into());
        }
        crate::checks::vendor::can_be_read(&folder)?;
    }
    for suite_option in options_of_suites() {
        let of: Vec<&str> = SUITES
            .iter()
            .filter(|suite| suite.options.contains(&suite_option))
            .map(|suite| suite.key)
            .collect();
        if option(suite_option).is_some() && !of.iter().any(|suite| asks_suite(suite)) {
            return Err(format!(
                "--{suite_option} is only for --suite {}",
                of.join(",")
            ));
        }
    }
    for (name, most) in [
        ("file-size", MAX_FILE_SIZE),
        ("concurrency", MAX_CONCURRENCY),
        ("duration", MAX_DURATION),
    ] {
        if let Some(value) = option(name)
            && !value
                .parse::<u64>()
                .is_ok_and(|value| (1..=most).contains(&value))
        {
            return Err(format!("--{name} {value}: a number from 1 to {most}"));
        }
    }
    for value in list("connections").unwrap_or_default() {
        let number = value.parse::<u64>();
        if !number.is_ok_and(|number| (1..=MAX_CONNECTIONS).contains(&number)) {
            return Err(format!(
                "--connections {value}: numbers from 1 to {MAX_CONNECTIONS}"
            ));
        }
    }
    if let Some(listen) = option("listen")
        && !listen
            .parse::<SocketAddr>()
            .is_ok_and(|address| address.port() != 0)
    {
        return Err(format!("--listen {listen}: an IP address and a port"));
    }
    if let Some(port) = option("to-port")
        && port.parse::<u16>().is_err()
    {
        return Err(format!("--to-port {port}: a port is a number"));
    }
    for (name, with) in [
        ("policy-signers", "policy"),
        ("to-port", "to-host"),
        ("to-ca", "to-host"),
        ("to-cert", "to-host"),
        ("to-key", "to-host"),
        ("to-profile", "to-host"),
        ("to-cert", "to-key"),
        ("other-cert", "other-key"),
        ("other-key", "other-cert"),
        ("ended-cert", "ended-key"),
        ("ended-key", "ended-cert"),
        ("to-key", "to-cert"),
    ] {
        if option(name).is_some() && option(with).is_none() {
            return Err(format!("--{name} needs --{with}"));
        }
    }
    let read = |name| option(name).and_then(|file| std::fs::read(file).ok());
    if let (Some(first), Some(other)) = (read("cert"), read("other-cert"))
        && first == other
    {
        return Err(
            "--other-cert is the certificate of --cert: it has to be another client".into(),
        );
    }
    Ok(())
}

/// The options that are only for some suites, each once.
fn options_of_suites() -> Vec<&'static str> {
    let mut options: Vec<&str> = Vec::new();
    for option in SUITES.iter().flat_map(|suite| suite.options) {
        if !options.contains(option) {
            options.push(option);
        }
    }
    options
}

/// The suites `--suite` asks for, each with its part if it names one.
fn suites() -> Result<Vec<(&'static str, Option<&'static str>)>, String> {
    let mut asked = Vec::new();
    let default = || {
        let vendor = has_vendor().then_some("vendor");
        ["kmip"]
            .into_iter()
            .chain(vendor)
            .map(String::from)
            .collect()
    };
    for name in list("suite").unwrap_or_else(default) {
        if name == "all" {
            let all = SUITES.iter().filter(|suite| match suite.key {
                "load" => false,
                "vendor" => has_vendor(),
                _ => true,
            });
            asked.extend(all.map(|suite| (suite.key, None)));
            continue;
        }
        let (key, part) = match name.split_once(':') {
            Some((key, part)) => (key, Some(part)),
            None => (name.as_str(), None),
        };
        let suite = SUITES.iter().find(|suite| suite.key == key);
        let suite = suite.ok_or_else(|| {
            let known: Vec<&str> = SUITES.iter().map(|suite| suite.key).collect();
            format!("--suite {name}: it is one of {}, or all", known.join(", "))
        })?;
        if key == "vendor" && !has_vendor() {
            let products = suite.parts.iter().map(|(part, _)| *part);
            let products: Vec<&str> = products.filter(|part| *part != "cases").collect();
            return Err(format!(
                "--suite {name} needs --vendor NAME: {} (or --vendor-cases DIR)",
                products.join(", ")
            ));
        }
        let Some(part) = part else {
            asked.push((suite.key, None));
            continue;
        };
        let found = suite.parts.iter().find(|(key, _)| *key == part);
        let (part, _) = found.ok_or_else(|| {
            let known: Vec<&str> = suite.parts.iter().map(|(key, _)| *key).collect();
            format!(
                "--suite {name}: the parts of {key} are {}",
                known.join(", ")
            )
        })?;
        if key == "vendor" && *part != "cases" && !vendor_is(part) {
            return Err(format!("--suite {name} needs --vendor {part}"));
        }
        asked.push((suite.key, Some(*part)));
    }
    Ok(asked)
}

/// Whether `--vendor` names this product, which is a part of `vendor`.
pub fn vendor_is(product: &str) -> bool {
    let vendor = vendor().ok().flatten();
    vendor.is_some_and(|vendor| vendor.product.to_lowercase().starts_with(product))
}

/// Whether there is something for the suite `vendor`.
fn has_vendor() -> bool {
    option("vendor").is_some() || option("vendor-cases").is_some()
}

/// Whether the run is asked for something of this suite.
pub fn asks_suite(suite: &str) -> bool {
    suites().is_ok_and(|asked| asked.iter().any(|(key, _)| *key == suite))
}

/// Whether the run is asked for this part of a suite.
fn asks_part(suite: &str, part: &str) -> bool {
    suites().is_ok_and(|asked| {
        asked
            .iter()
            .any(|(key, only)| *key == suite && only.is_none_or(|only| only == part))
    })
}

/// Whether a row counts in this suite, in a part that the run asks for.
pub fn asks_in(suite: &str, table: &Table, row: &str) -> bool {
    // Of the products, only the one the server is.
    if table.suite == "vendor" && table.part != "cases" && !vendor_is(table.part) {
        return false;
    }
    let places = catalogue::places(table, row);
    let mut places = places.into_iter();
    places.any(|(key, part)| key == suite && asks_part(suite, part))
}

/// Whether the run is asked for a row: some suite of it is, and `--only`
/// does not leave it out.
pub fn asks(area: Area, row: &str) -> bool {
    let table = catalogue::table(area);
    option("only").is_none_or(|only| row.contains(&only))
        && SUITES.iter().any(|suite| asks_in(suite.key, table, row))
}

/// A number given in an option, which was checked when they were read.
pub fn number(name: &str, default: u64) -> u64 {
    option(name).map_or(default, |value| value.parse().expect("checked"))
}

/// The text of `--list-suites`: the one of `verifications/catalog/suites.txt`, and
/// after it that of the suites only this program has
/// (`verifications/catalog/suites-rust.txt`).
pub fn suites_text() -> String {
    let mut text = String::from(
        "The suites of --suite LIST, separated by commas. SUITE:PART runs one part.\n\
         The default is kmip, and vendor too with --vendor. all is every suite but load, and has\n\
         vendor only with --vendor.\n",
    );
    for suite in SUITES {
        text.push_str(&format!(
            "\n{}\n  {}\n  Needs of the server: {}.\n",
            suite.key, suite.tries, suite.needs
        ));
        if !suite.options.is_empty() {
            let options: Vec<String> = suite.options.iter().map(|o| format!("--{o}")).collect();
            text.push_str(&format!("  Options of its own: {}\n", options.join(" ")));
        }
        for (part, tries) in suite.parts {
            text.push_str(&format!("    {part}: {tries}\n"));
        }
    }
    text
}

/// What the value of a switch says, or `None` if it says nothing.
fn switch(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// The variable of the environment of an option.
fn variable(name: &str) -> String {
    format!("KMIPKIT_INTEROP_{}", name.replace('-', "_").to_uppercase())
}

/// What an option was given, on the command line or in the environment.
fn value_of(name: &str) -> Option<String> {
    GIVEN
        .get()
        .and_then(|given| given.get(name).cloned())
        .or_else(|| env::var(variable(name)).ok())
        .filter(|value| !value.is_empty())
}

/// The value of an option, from its flag or from the environment; `None` if
/// it is not set, is empty, or is a switch that says no.
pub fn option(name: &str) -> Option<String> {
    let is_switch = |flag: &Flag| flag.name == name && flag.value.is_empty();
    let value = value_of(name)?;
    (!FLAGS.iter().any(is_switch) || switch(&value) == Some(true)).then_some(value)
}

/// The items of an option that is a list separated by commas.
pub fn list(name: &str) -> Option<Vec<String>> {
    option(name).map(|value| {
        value
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect()
    })
}

/// The product `--vendor` names, among those KMIPKit has tables for.
pub fn vendor() -> Result<Option<&'static Vendor>, String> {
    let Some(name) = option("vendor") else {
        return Ok(None);
    };
    let wanted = name.to_lowercase();
    vendors::ALL
        .iter()
        .find(|vendor| vendor.product.to_lowercase().starts_with(&wanted))
        .map(|vendor| Some(*vendor))
        .ok_or_else(|| {
            let known: Vec<_> = vendors::ALL.iter().map(|v| v.product).collect();
            format!(
                "--vendor {name}: KMIPKit has tables for {}",
                known.join(", ")
            )
        })
}

/// The profile in the file `--profile` names, at the newest version it
/// lists. Read once.
pub fn profile() -> Result<Option<Profile>, String> {
    static PROFILE: OnceLock<Result<Option<Profile>, String>> = OnceLock::new();
    PROFILE.get_or_init(|| read_profile("profile")).clone()
}

/// The profile of the second server, of `--to-profile`, as [`profile`].
pub fn to_profile() -> Result<Option<Profile>, String> {
    read_profile("to-profile")
}

fn read_profile(name: &str) -> Result<Option<Profile>, String> {
    let Some(path) = option(name) else {
        return Ok(None);
    };
    let failed = |error: profiles::Error| format!("--{name} {path}: {error}");
    let table = profiles::load_file(&path).map_err(failed)?;
    let newest = table.versions.iter().max();
    let newest = newest.ok_or_else(|| format!("--{name} {path}: it lists no version"))?;
    table.at(&newest.to_string()).map(Some).map_err(failed)
}

/// The text of `--help`.
pub fn usage() -> String {
    let mut text = String::from(
        "kmipkit-verify: tries everything KMIP defines against a server and writes what it \
         found as a report.\n\n\
         Usage: kmipkit-verify --host HOST [options]\n\n\
         Every option can also be given in the environment: --tls-port is \
         KMIPKIT_INTEROP_TLS_PORT. A switch is then 1, true, yes or on, or 0, false, no or \
         off.\n\n",
    );
    for flag in FLAGS {
        let left = if flag.value.is_empty() {
            format!("--{}", flag.name)
        } else {
            format!("--{} {}", flag.name, flag.value)
        };
        text.push_str(&format!("  {left}\n      {}\n", flag.help));
    }
    text
}

#[cfg(test)]
mod tests {
    /// The texts the other languages print too (`check-options.sh`).
    #[test]
    fn the_suites_are_those_of_the_files() {
        let files = concat!(
            include_str!("../../../catalog/suites.txt"),
            include_str!("../../../catalog/suites-rust.txt")
        );
        assert_eq!(super::suites_text(), files);
    }
}
