//! `kmipkit`: the command line of KMIPKit, for administrators and scripts.
//! Keys, envelope encryption of files and crypto-agility policies against a
//! KMIP server. `kmipkit --help` lists the commands; `docs/cli.md` is the
//! guide, and says what each exit status and each `--json` shape is.

mod commands;
mod connection;
mod server;
mod vendor;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

use serde_json::{Value, json};

/// It went well.
pub const OK: u8 = 0;
/// It failed: the server, the connection, a file.
pub const FAILED: u8 = 1;
/// The command line is wrong, or a confirmation is missing.
pub const USAGE: u8 = 2;
/// It ran, and found something: a policy that is not valid, keys that break
/// it, a KMS that cannot do what it asks, a certificate that ends soon.
pub const FINDINGS: u8 = 3;

/// One command: its words, its operands, its own flags, what it does and an
/// example.
pub struct Command {
    /// `key create`.
    pub path: &'static str,
    /// Its operands, as `--help` shows them.
    pub operands: &'static str,
    /// Its own flags, besides the global ones.
    pub flags: &'static [&'static str],
    /// What it does.
    pub help: &'static str,
    /// One example.
    pub example: &'static str,
}

const fn command(
    path: &'static str,
    operands: &'static str,
    flags: &'static [&'static str],
    help: &'static str,
    example: &'static str,
) -> Command {
    Command {
        path,
        operands,
        flags,
        help,
        example,
    }
}

/// Every command, in the order `--help` lists them.
pub const COMMANDS: &[Command] = &[
    command(
        "info",
        "",
        &[],
        "What the server is: its KMIP versions, vendor, product, operations and the profile KMIPKit has for it.",
        "kmipkit info --host kms.example.com --ca ca.pem",
    ),
    command(
        "config check",
        "",
        &[],
        "Where each setting of the connection comes from (flag, variable, file), then connects and says what it found, or what to check.",
        "kmipkit config check --server prod",
    ),
    command(
        "key create",
        "",
        &[
            "name",
            "algorithm",
            "length",
            "usage",
            "group",
            "activate",
            "recipe",
        ],
        "Makes a key on the server: AES 256 by default; RSA, EC, ECDSA, ECDH or DSA make a key pair. With --policy and --recipe, the key the policy's recipe says.",
        "kmipkit key create --name payments --activate",
    ),
    command(
        "key list",
        "",
        &["name", "state", "algorithm", "group", "limit"],
        "The keys of the server (Locate), with their type, algorithm, length, state and names.",
        "kmipkit key list --state active --algorithm aes --limit 20",
    ),
    command(
        "key show",
        "ID",
        &[],
        "The attributes of one key. Never its material.",
        "kmipkit key show 1f0c2a",
    ),
    command(
        "key activate",
        "ID",
        &[],
        "Makes a key Active: from then on it can be used.",
        "kmipkit key activate 1f0c2a",
    ),
    command(
        "key revoke",
        "ID",
        &["reason", "message", "yes"],
        "Revokes a key, saying why: compromise, superseded, cessation, affiliation-changed, privilege-withdrawn or unspecified. In KMIP 3.0, any but a compromise deactivates it. Asks first.",
        "kmipkit key revoke 1f0c2a --reason superseded --yes",
    ),
    command(
        "key destroy",
        "ID",
        &["yes"],
        "Destroys a key that is not Active (revoke it first). Asks first.",
        "kmipkit key destroy 1f0c2a --yes",
    ),
    command(
        "key rotate",
        "ID",
        &[],
        "Replaces a key with a new one of the same kind: Re-key, or Re-key Key Pair for the private key of a pair. The old one is kept.",
        "kmipkit key rotate 1f0c2a",
    ),
    command(
        "key export",
        "ID",
        &["out", "show"],
        "Writes the key's material to a new file only its owner can read; to the terminal, in hex, only with --show.",
        "kmipkit key export 1f0c2a --out payments.key",
    ),
    command(
        "key byok",
        "ID",
        &["cloud", "wrapping-key", "kek-id", "out"],
        "Takes a key to a cloud: the server wraps it with the public key the cloud gave, and the file is the one the cloud's command line imports. The key is never in clear here (docs/byok.md).",
        "kmipkit key byok 1f0c2a --cloud aws --wrapping-key WrappingPublicKey.bin --out EncryptedKeyMaterial.bin",
    ),
    command(
        "key import",
        "FILE",
        &["algorithm", "name", "usage", "activate"],
        "Registers a symmetric key from a file of its raw bytes (AES by default).",
        "kmipkit key import payments.key --name payments-restored",
    ),
    command(
        "inventory",
        "",
        &["format", "certificates"],
        "Every key of the server, without any policy: its type, algorithm, length, state and names, and whether it resists a quantum computer. As a CBOM, with its certificates too.",
        "kmipkit inventory --format cbom --certificates > cbom.json",
    ),
    command(
        "certificate expiring",
        "",
        &["within"],
        "The certificates of the server that end soon, by the date in each one. For a monitor: exit status 3 if one does, 1 if one cannot be read.",
        "kmipkit certificate expiring --within 30",
    ),
    command(
        "certificate renew",
        "ID",
        &["public-key", "request", "offset"],
        "Has the server issue the certificate again, for the same key pair (Re-certify) or for that of --public-key or --request, and gives it the names of the old one, which is kept.",
        "kmipkit certificate renew 5b2e90",
    ),
    command(
        "encrypt",
        "FILE",
        &["key-id", "out", "context", "suite"],
        "Seals a file with envelope encryption: a data key from the KMS key --key-id encrypts it locally.",
        "kmipkit encrypt report.pdf --key-id 1f0c2a --out report.pdf.sealed --context report-2026",
    ),
    command(
        "decrypt",
        "FILE",
        &["key-id", "out", "context", "show"],
        "Opens a sealed file into a new file only its owner can read; to the terminal only with --show. With --key-id, only what that key sealed.",
        "kmipkit decrypt report.pdf.sealed --out report.pdf --context report-2026",
    ),
    command(
        "rewrap",
        "FILE",
        &["to", "out"],
        "Encrypts a sealed file's data key for another KMS key, without decrypting the data. In place unless --out.",
        "kmipkit rewrap report.pdf.sealed --to 7d41be",
    ),
    command(
        "rewrap-all",
        "PATH...",
        &["to", "from"],
        "After a rotation of the KMS key: moves every sealed file of the PATHs (folders walked) from --from to --to, in place. It reads the header of every file, every time: run it again after a stop, and once more before the old key is destroyed.",
        "kmipkit rewrap-all invoices/ --from 1f0c2a --to 7d41be",
    ),
    command(
        "transfer",
        "NAME",
        &[
            "to-server",
            "journal",
            "wrapping-key-from",
            "wrapping-key-to",
            "allow-clear-material",
            "register-only",
            "only",
            "check-use",
            "table",
            "dry-run",
        ],
        "Moves the keys and other objects of the server to that of --to-server, and says what each became and what it lost. NAME is a name you give the old server, always the same. Only reads the old one. Run it again after a stop. Begin with --dry-run (docs/transfer.md).",
        "kmipkit transfer old-kms --server old --to-server new --journal old-kms.journal --wrapping-key-from 1f0c2a --wrapping-key-to 7d41be --dry-run",
    ),
    command(
        "inspect",
        "FILE",
        &[],
        "What a sealed file says of itself, without the server: its KMS key and sizes.",
        "kmipkit inspect report.pdf.sealed",
    ),
    command(
        "policy validate",
        "PATH",
        &[],
        "Checks a policy file, or a folder of them, without the server: each problem with its line.",
        "kmipkit policy validate policies/",
    ),
    command(
        "policy check",
        "PATH",
        &[],
        "Whether the KMS can make what each recipe of the policies asks.",
        "kmipkit policy check policies/payments.yaml",
    ),
    command(
        "policy inventory",
        "PATH",
        &["format", "certificates"],
        "Every key of the server against the policies: under which it was made, whether they allow it today, whether it is due to rotate.",
        "kmipkit policy inventory policies/ --json",
    ),
    command(
        "policy rotate",
        "PATH",
        &["dry-run", "yes"],
        "Rotates every key whose recipe says it is due. Says which first, and asks.",
        "kmipkit policy rotate policies/ --dry-run",
    ),
    command(
        "vendor check",
        "FILE",
        &[],
        "Checks the file with what a vendor's product adds to KMIP (vendor.yaml), without the server: all that is wrong, each with its line and an example of the right thing.",
        "kmipkit vendor check vendor.yaml",
    ),
    command(
        "run",
        "[--] PROGRAM [ARGUMENT...]",
        &[],
        "Runs a program with the secrets its environment names: a variable whose value is kmip@name=NAME, or kmip@ID, gets the value of that object. Its exit status is the program's.",
        "DB_PASSWORD=kmip@name=database-password kmipkit run -- ./server --port 80",
    ),
    command(
        "fips-state",
        "",
        &[],
        "Whether OpenSSL's FIPS module is in use by this program, with this configuration of OpenSSL, and which version. It is a fact, not a certificate. Needs no server.",
        "kmipkit fips-state --json",
    ),
    command(
        "completions",
        "SHELL",
        &[],
        "A completion script for bash, zsh, fish or powershell, on standard output.",
        "kmipkit completions bash > ~/.local/share/bash-completion/completions/kmipkit",
    ),
];

/// Every flag: its name, the placeholder of its value (empty for a switch)
/// and what it is for. The first ones are global.
pub const FLAGS: &[(&str, &str, &str)] = &[
    (
        "config",
        "FILE",
        "The configuration file. Default: ~/.config/kmipkit/config.yaml (%APPDATA%\\kmipkit\\config.yaml on Windows). Variable KMIP_CONFIG.",
    ),
    (
        "server",
        "NAME",
        "A server of the configuration file. Default: its `default:`. Variable KMIP_SERVER.",
    ),
    ("host", "HOST", "The server's host. Variable KMIP_HOST."),
    (
        "port",
        "PORT",
        "Its port. Default: 5696, also over HTTPS. Variable KMIP_PORT.",
    ),
    (
        "ca",
        "FILE",
        "The CA certificates the server is verified with (PEM). Variable KMIP_CA.",
    ),
    (
        "cert",
        "FILE",
        "The client certificate (PEM), with --key. Variable KMIP_CERT.",
    ),
    (
        "key",
        "FILE",
        "The client private key (PEM), with --cert. Variable KMIP_KEY.",
    ),
    (
        "key-passphrase-file",
        "FILE",
        "The file of the passphrase of --key, readable by its owner only. Variables KMIP_KEY_PASSPHRASE (the passphrase itself), KMIP_KEY_PASSPHRASE_FILE.",
    ),
    (
        "pkcs12",
        "FILE",
        "The client certificate and its key in one PKCS#12 archive, instead of --cert and --key. Variable KMIP_PKCS12.",
    ),
    (
        "pkcs12-password-file",
        "FILE",
        "The file of its password, readable by its owner only. Variables KMIP_PKCS12_PASSWORD (the password itself), KMIP_PKCS12_PASSWORD_FILE.",
    ),
    (
        "server-name",
        "NAME",
        "The name the server certificate is checked against. Variable KMIP_SERVER_NAME.",
    ),
    (
        "minimum-tls-version",
        "1.2|1.3",
        "The oldest TLS accepted. Default: 1.2. Variable KMIP_MINIMUM_TLS_VERSION.",
    ),
    (
        "maximum-tls-version",
        "1.2|1.3",
        "The newest TLS offered. Default: the newest of OpenSSL. Variable KMIP_MAXIMUM_TLS_VERSION.",
    ),
    (
        "cipher-list",
        "LIST",
        "The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. Variable KMIP_CIPHER_LIST.",
    ),
    (
        "cipher-suites",
        "LIST",
        "Those of TLS 1.3. Variable KMIP_CIPHER_SUITES.",
    ),
    (
        "groups",
        "LIST",
        "The key exchange groups of TLS, the first preferred. Variable KMIP_GROUPS.",
    ),
    (
        "signature-algorithms",
        "LIST",
        "The signature algorithms of the TLS handshake. Variable KMIP_SIGNATURE_ALGORITHMS.",
    ),
    (
        "crl-file",
        "FILE",
        "The revocation lists (PEM) the server's certificate and its chain are looked for in. Variable KMIP_CRL_FILE.",
    ),
    (
        "kmip-version",
        "X.Y",
        "The KMIP version: 2.0, 2.1 or 3.0. Default: negotiated. Variable KMIP_VERSION.",
    ),
    (
        "profile",
        "NAME",
        "The server's profile, product and version: \"Cosmian KMS 5.30.0\". Variable KMIP_PROFILE.",
    ),
    (
        "profile-file",
        "FILE",
        "A profile file to load first, which --profile then names. Variable KMIP_PROFILE_FILE.",
    ),
    (
        "transport",
        "NAME",
        "ttlv-tls (default), ttlv-https, json-https or xml-https. Variable KMIP_TRANSPORT.",
    ),
    (
        "https-path",
        "PATH",
        "The path of the requests over HTTPS. Default: /kmip. Variable KMIP_HTTPS_PATH.",
    ),
    (
        "timeout",
        "SECONDS",
        "The longest that connecting, a read or a write may take. Default: 30. Variable KMIP_TIMEOUT.",
    ),
    (
        "connect-timeout",
        "SECONDS",
        "The longest that connecting may take, when it is not --timeout. Variable KMIP_CONNECT_TIMEOUT.",
    ),
    (
        "exchange-timeout",
        "SECONDS",
        "The longest that a request and its whole answer may take. Default: 120. Variable KMIP_EXCHANGE_TIMEOUT.",
    ),
    (
        "connection",
        "persistent|per-request",
        "per-request closes the connection after each answer, for a server that does. Default: persistent. Variable KMIP_CONNECTION.",
    ),
    (
        "username",
        "NAME",
        "A user name for every request. Its password: KMIP_PASSWORD, --password-file, or asked on a terminal. Variable KMIP_USERNAME.",
    ),
    (
        "password-file",
        "FILE",
        "A file with the password, that only its owner can read. Variable KMIP_PASSWORD_FILE.",
    ),
    (
        "device-serial-number",
        "TEXT",
        "The serial number of the Device credential, sent with every request. Variable KMIP_DEVICE_SERIAL_NUMBER.",
    ),
    (
        "device-password-file",
        "FILE",
        "The file of its password, readable by its owner only. Variables KMIP_DEVICE_PASSWORD (the password itself), KMIP_DEVICE_PASSWORD_FILE.",
    ),
    (
        "device-identifier",
        "TEXT",
        "Its device identifier. Variable KMIP_DEVICE_IDENTIFIER.",
    ),
    (
        "network-identifier",
        "TEXT",
        "Its network identifier. Variable KMIP_NETWORK_IDENTIFIER.",
    ),
    (
        "machine-identifier",
        "TEXT",
        "Its machine identifier. Variable KMIP_MACHINE_IDENTIFIER.",
    ),
    (
        "media-identifier",
        "TEXT",
        "Its media identifier. Variable KMIP_MEDIA_IDENTIFIER.",
    ),
    (
        "insecure",
        "",
        "Do not verify the server certificate. For tests only.",
    ),
    (
        "policy",
        "FILE|DIR",
        "Crypto-agility policies every request follows (enforced): what the tool makes is what they allow.",
    ),
    (
        "json",
        "",
        "Output as JSON, one document (docs/cli.md says each shape).",
    ),
    (
        "version",
        "",
        "The version of this program, and nothing else. Also -V.",
    ),
    ("help", "", "This help."),
    (
        "name",
        "NAME",
        "The key's name (key create, key import); only keys with it (key list).",
    ),
    (
        "algorithm",
        "NAME",
        "AES (default), RSA, EC... (key create, key import); only keys of it (key list).",
    ),
    (
        "length",
        "BITS",
        "The key's length. Default: 256 for AES and EC, 3072 for RSA.",
    ),
    (
        "usage",
        "LIST",
        "What the key may do, separated by commas: encrypt, decrypt, sign, verify, wrap, unwrap. Default: encrypt,decrypt; sign for a pair, whose public key gets the other half.",
    ),
    (
        "group",
        "NAME",
        "The key's Object Group; only keys of it (key list).",
    ),
    ("activate", "", "Activate the key once made."),
    (
        "recipe",
        "NAME",
        "The recipe of --policy to make the key by.",
    ),
    (
        "state",
        "NAME",
        "Only keys in this state: pre-active, active, deactivated, compromised, destroyed.",
    ),
    ("limit", "N", "At most this many keys. Default: 100."),
    ("reason", "CODE", "Why it is revoked. Required."),
    ("message", "TEXT", "A revocation message."),
    (
        "yes",
        "",
        "Do it without asking: required when the input is not a terminal.",
    ),
    ("out", "FILE", "The file to write."),
    (
        "show",
        "",
        "Print the key or the plaintext on standard output.",
    ),
    ("cloud", "NAME", "aws, azure or google. Required."),
    (
        "wrapping-key",
        "FILE",
        "The public key the cloud gave to wrap with, PEM or DER. Required.",
    ),
    (
        "kek-id",
        "URL",
        "Azure's identifier of that key, its `kid`, with the version. Required for azure.",
    ),
    ("key-id", "ID", "The KMS key, by its Unique Identifier."),
    (
        "context",
        "TEXT",
        "The context the data is bound to: the same to open it. Default: none.",
    ),
    (
        "suite",
        "1|2",
        "The suite of the sealed file. 2 is for approved cryptography (docs/fips.md) and needs 1.5.0 or later to open. Default: 1.",
    ),
    ("to", "ID", "The KMS key to encrypt the data key for."),
    (
        "from",
        "ID",
        "The KMS key the files are sealed with now (rewrap-all).",
    ),
    ("dry-run", "", "Say what would be done, change nothing."),
    (
        "to-server",
        "NAME",
        "The server the objects go to, of the configuration file. Required.",
    ),
    (
        "journal",
        "FILE",
        "Where the transfer writes what it did, to go on after a stop: identifiers, and no key. Required.",
    ),
    (
        "wrapping-key-from",
        "ID",
        "The AES key that wraps the others on the way, by its identifier in the old server. With --wrapping-key-to.",
    ),
    (
        "wrapping-key-to",
        "ID",
        "The same key, by its identifier in the new server.",
    ),
    (
        "allow-clear-material",
        "",
        "Let secret keys pass in clear through the memory of this program. Without it, what cannot go wrapped is not moved.",
    ),
    (
        "register-only",
        "",
        "Use Register also if the new server has Import.",
    ),
    (
        "only",
        "LIST",
        "Only these objects: their identifiers in the old server, separated by commas.",
    ),
    (
        "check-use",
        "",
        "Use each key once in both servers, to know that it is the same.",
    ),
    (
        "table",
        "FILE",
        "Write the old and the new identifiers to this CSV file.",
    ),
    (
        "within",
        "DAYS",
        "How soon a certificate has to end to be told. Default: 30.",
    ),
    (
        "public-key",
        "ID",
        "The public key of a new pair of the server, for a certificate of another key.",
    ),
    (
        "request",
        "FILE",
        "A PKCS#10 certificate request, DER or PEM, for the server to certify.",
    ),
    (
        "offset",
        "SECONDS",
        "How long until the new certificate is Active in the server. Default: at once.",
    ),
    (
        "format",
        "FORMAT",
        "text (default), json, csv, or cbom (a CycloneDX 1.6 CBOM).",
    ),
    (
        "certificates",
        "",
        "With --format cbom: the certificates of the server too.",
    ),
];

/// The global flags: every command takes them.
pub const GLOBAL: usize = 40;

/// The flags that take no value.
const SWITCHES: &[&str] = &[
    "insecure",
    "json",
    "certificates",
    "version",
    "help",
    "activate",
    "yes",
    "show",
    "dry-run",
    "allow-clear-material",
    "register-only",
    "check-use",
];

/// A command line, read.
pub struct Args {
    /// The command.
    pub command: &'static Command,
    /// Its operands.
    pub operands: Vec<String>,
    values: BTreeMap<String, String>,
    switches: BTreeSet<String>,
}

impl Args {
    /// The value of a flag.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(String::as_str)
    }

    /// Whether a switch is on.
    pub fn on(&self, name: &str) -> bool {
        self.switches.contains(name)
    }

    /// Its one operand.
    pub fn operand(&self) -> Result<&str, Failure> {
        match self.operands.as_slice() {
            [one] => Ok(one),
            _ => Err(Failure::Usage(format!(
                "{} takes {}: {}",
                self.command.path,
                self.command.operands,
                usage(self.command)
            ))),
        }
    }
}

/// Why a command did not end well.
pub enum Failure {
    /// The command line is wrong.
    Usage(String),
    /// The library failed.
    Kmip(kmipkit::Error),
    /// Something else failed, with a hint or none.
    Other(String, Option<String>),
}

impl From<kmipkit::Error> for Failure {
    fn from(error: kmipkit::Error) -> Failure {
        Failure::Kmip(error)
    }
}

/// What a command found: its JSON shape, the same for people, and the exit
/// status.
pub struct Done {
    /// The `--json` document.
    pub json: Value,
    /// The text for people.
    pub text: String,
    /// The exit status.
    pub code: u8,
}

impl Done {
    /// It went well.
    pub fn ok(json: Value, text: impl Into<String>) -> Done {
        Done {
            json,
            text: text.into(),
            code: OK,
        }
    }
}

/// How one command is written.
fn usage(command: &Command) -> String {
    let mut line = format!("kmipkit {}", command.path);
    if !command.operands.is_empty() {
        line.push(' ');
        line.push_str(command.operands);
    }
    for flag in command.flags {
        let (_, value, _) = FLAGS
            .iter()
            .find(|(name, ..)| name == flag)
            .expect("a flag");
        line.push_str(&if value.is_empty() {
            format!(" [--{flag}]")
        } else {
            format!(" [--{flag} {value}]")
        });
    }
    line
}

fn flag_lines(names: &mut dyn Iterator<Item = &str>) -> String {
    let mut text = String::new();
    for name in names {
        let (_, value, help) = FLAGS
            .iter()
            .find(|(flag, ..)| *flag == name)
            .expect("a flag");
        let left = if value.is_empty() {
            format!("--{name}")
        } else {
            format!("--{name} {value}")
        };
        text.push_str(&format!("  {left:<24} {help}\n"));
    }
    text
}

/// `kmipkit --help`, or that of one command.
fn help(command: Option<&Command>) -> String {
    let global = || flag_lines(&mut FLAGS[..GLOBAL].iter().map(|(name, ..)| *name));
    match command {
        Some(command) => format!(
            "{}\n\nusage: {}\n\n{}example:\n  {}\n\nGlobal options:\n{}",
            command.help,
            usage(command),
            if command.flags.is_empty() {
                String::new()
            } else {
                format!(
                    "Options:\n{}\n",
                    flag_lines(&mut command.flags.iter().copied())
                )
            },
            command.example,
            global()
        ),
        None => {
            let mut text = String::from(
                "kmipkit: the command line of KMIPKit, against any KMIP server.\n\n\
                 usage: kmipkit COMMAND [OPTIONS]   (kmipkit COMMAND --help for one)\n\nCommands:\n",
            );
            for command in COMMANDS {
                text.push_str(&format!("  {:<20} {}\n", command.path, command.help));
            }
            text.push_str(&format!(
                "\nGlobal options:\n{}\nExit status: 0 ok, 1 failed, 2 usage, 3 findings. \
                 Guide: docs/cli.md\n",
                global()
            ));
            text
        }
    }
}

/// Reads the command line. `Ok(None)` is a request for help or for the
/// version, already answered.
fn parse(arguments: Vec<String>) -> Result<Option<Args>, Failure> {
    let mut words = Vec::new();
    let mut values = BTreeMap::new();
    let mut switches = BTreeSet::new();
    let mut arguments = arguments.into_iter();
    let mut only_operands = false;
    while let Some(argument) = arguments.next() {
        if only_operands || !argument.starts_with('-') || argument == "-" {
            words.push(argument);
            continue;
        }
        if argument == "--" {
            only_operands = true;
            continue;
        }
        let text = argument.trim_start_matches('-');
        let (name, inline) = match text.split_once('=') {
            Some((name, value)) => (name.to_string(), Some(value.to_string())),
            None => {
                let name = match text {
                    "h" => "help",
                    "V" => "version",
                    name => name,
                };
                (name.to_string(), None)
            }
        };
        if !FLAGS.iter().any(|(flag, ..)| *flag == name) {
            return Err(Failure::Usage(format!(
                "{argument}: no such option (kmipkit --help)"
            )));
        }
        if SWITCHES.contains(&name.as_str()) {
            if inline.is_some() {
                return Err(Failure::Usage(format!("--{name} takes no value")));
            }
            switches.insert(name);
            continue;
        }
        let value = match inline {
            Some(value) => value,
            None => arguments
                .next()
                .filter(|value| !value.starts_with("--"))
                .ok_or_else(|| {
                    Failure::Usage(format!(
                        "--{name} needs a value (one that begins with -- is given as --{name}=VALUE)"
                    ))
                })?,
        };
        if values.insert(name.clone(), value).is_some() {
            return Err(Failure::Usage(format!("--{name} is given twice")));
        }
    }
    if switches.contains("version") {
        println!("kmipkit {}", env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }
    if words.first().is_some_and(|word| word == "help") {
        words.remove(0);
        switches.insert("help".into());
    }
    let found = COMMANDS.iter().find(|command| {
        let path: Vec<&str> = command.path.split(' ').collect();
        words.len() >= path.len() && words[..path.len()] == path[..]
    });
    let Some(command) = found else {
        if switches.contains("help") || words.is_empty() {
            print!("{}", help(None));
            return if words.is_empty() && !switches.contains("help") {
                Err(Failure::Usage("no command".into()))
            } else {
                Ok(None)
            };
        }
        return Err(Failure::Usage(format!(
            "{}: no such command (kmipkit --help)",
            words.join(" ")
        )));
    };
    if switches.contains("help") {
        print!("{}", help(Some(command)));
        return Ok(None);
    }
    let allowed = |name: &String| {
        FLAGS[..GLOBAL].iter().any(|(flag, ..)| flag == name)
            || command.flags.contains(&name.as_str())
    };
    if let Some(name) = values
        .keys()
        .chain(switches.iter())
        .find(|name| !allowed(name))
    {
        return Err(Failure::Usage(format!(
            "--{name} is not an option of {} (kmipkit {} --help)",
            command.path, command.path
        )));
    }
    let skip = command.path.split(' ').count();
    Ok(Some(Args {
        command,
        operands: words.split_off(skip),
        values,
        switches,
    }))
}

/// `text` for a terminal: what a server said (a key's name, an error) cannot
/// move the cursor, clear a line or write the clipboard. `--json` escapes by
/// itself.
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A document as JSON for a terminal: as [`plain`], written so that it is
/// still JSON. Only a string can hold such a character, and serde escapes
/// those below U+0020 but not DEL nor U+0080 to U+009F.
fn plain_json(document: &Value) -> String {
    format!("{document:#}")
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' {
                format!("\\u{:04x}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Asks before something that cannot be undone, saying what it touches. On
/// a terminal it asks; otherwise it needs `--yes`.
pub fn confirm(args: &Args, what: &str) -> Result<(), Failure> {
    if args.on("yes") {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(Failure::Usage(format!(
            "{what}\nnot done: the input is not a terminal, so --yes is required"
        )));
    }
    eprint!("{}\nType yes to go on: ", plain(what));
    let _ = std::io::stderr().flush();
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .map_err(|error| Failure::Other(error.to_string(), None))?;
    if answer.trim() == "yes" {
        Ok(())
    } else {
        Err(Failure::Other(
            "not confirmed: nothing was done".into(),
            None,
        ))
    }
}

/// The completion script of `shell`.
fn completions(shell: &str) -> Result<String, Failure> {
    let firsts: BTreeSet<&str> = COMMANDS
        .iter()
        .map(|command| command.path.split(' ').next().expect("a word"))
        .collect();
    let firsts: Vec<&str> = firsts.into_iter().collect();
    let seconds = |first: &str| -> Vec<&str> {
        COMMANDS
            .iter()
            .filter_map(|command| command.path.strip_prefix(first)?.strip_prefix(' '))
            .collect()
    };
    let flags: Vec<String> = FLAGS.iter().map(|(name, ..)| format!("--{name}")).collect();
    let groups: Vec<&str> = firsts
        .iter()
        .copied()
        .filter(|first| !seconds(first).is_empty())
        .collect();
    Ok(match shell {
        "bash" | "zsh" => {
            let mut cases = String::new();
            for group in &groups {
                cases.push_str(&format!(
                    "        {group}) words=\"{}\" ;;\n",
                    seconds(group).join(" ")
                ));
            }
            format!(
                "# kmipkit completion for {shell}\n{}_kmipkit() {{\n    local current=\"${{COMP_WORDS[COMP_CWORD]}}\" words\n    \
                 if [[ \"$current\" == -* ]]; then words=\"{}\"\n    elif [ \"$COMP_CWORD\" -eq 1 ]; then words=\"{}\"\n    \
                 elif [ \"$COMP_CWORD\" -eq 2 ]; then\n      case \"${{COMP_WORDS[1]}}\" in\n{cases}        completions) words=\"bash zsh fish powershell\" ;;\n        *) COMPREPLY=($(compgen -f -- \"$current\")); return ;;\n      esac\n    \
                 else COMPREPLY=($(compgen -f -- \"$current\")); return\n    fi\n    COMPREPLY=($(compgen -W \"$words\" -- \"$current\"))\n}}\ncomplete -F _kmipkit kmipkit\n",
                if shell == "zsh" {
                    "autoload -U +X bashcompinit && bashcompinit\n"
                } else {
                    ""
                },
                flags.join(" "),
                firsts.join(" ")
            )
        }
        "fish" => {
            let mut text = format!(
                "# kmipkit completion for fish\ncomplete -c kmipkit -n __fish_use_subcommand -f -a \"{}\"\n",
                firsts.join(" ")
            );
            for group in &groups {
                text.push_str(&format!(
                    "complete -c kmipkit -n \"__fish_seen_subcommand_from {group}\" -f -a \"{}\"\n",
                    seconds(group).join(" ")
                ));
            }
            text.push_str("complete -c kmipkit -n \"__fish_seen_subcommand_from completions\" -f -a \"bash zsh fish powershell\"\n");
            for (name, ..) in FLAGS {
                text.push_str(&format!("complete -c kmipkit -l {name}\n"));
            }
            text
        }
        "powershell" => {
            let mut cases = String::new();
            for group in &groups {
                cases.push_str(&format!(
                    "        '{group}' {{ '{}' }}\n",
                    seconds(group).join("','")
                ));
            }
            format!(
                "# kmipkit completion for PowerShell\nRegister-ArgumentCompleter -Native -CommandName kmipkit -ScriptBlock {{\n    \
                 param($word, $ast, $cursor)\n    $parts = @($ast.CommandElements | ForEach-Object {{ $_.ToString() }})\n    \
                 if ($word -like '-*') {{ $all = @('{}') }}\n    elseif ($parts.Count -le 2 -and $word -ne '' -or $parts.Count -le 1) {{ $all = @('{}') }}\n    \
                 else {{ $all = switch ($parts[1]) {{\n{cases}        'completions' {{ 'bash','zsh','fish','powershell' }}\n        default {{ @() }} }} }}\n    \
                 $all | Where-Object {{ $_ -like \"$word*\" }} | ForEach-Object {{ [System.Management.Automation.CompletionResult]::new($_) }}\n}}\n",
                flags.join("','"),
                firsts.join("','")
            )
        }
        _ => {
            return Err(Failure::Usage(format!(
                "completions {shell}: bash, zsh, fish or powershell"
            )));
        }
    })
}

/// Runs a command line and says how it ended.
fn run(arguments: Vec<String>) -> u8 {
    // Not what comes after `--`: that is of the program of `kmipkit run`.
    let mut own = arguments.iter().take_while(|argument| *argument != "--");
    let mut json = own.any(|argument| argument == "--json");
    let result = parse(arguments).and_then(|args| match args {
        None => Ok(None),
        Some(args) if args.command.path == "completions" => {
            completions(args.operand()?).map(|script| Some(Done::ok(Value::Null, script)))
        }
        Some(args) if args.command.path == "vendor check" => vendor::check(&args).map(Some),
        Some(args) => {
            json |= matches!(args.value("format"), Some("json" | "cbom"));
            commands::run(&args).map(Some)
        }
    });
    match result {
        Ok(None) => OK,
        Ok(Some(done)) => {
            let mut out = std::io::stdout().lock();
            let written = if json && done.json != Value::Null {
                writeln!(out, "{}", plain_json(&done.json))
            } else {
                write!(out, "{}", plain(&done.text))
            };
            // A closed pipe (`| head`) is not a failure of the command.
            drop(written);
            done.code
        }
        Err(failure) => {
            let (code, kind, message, hint) = match failure {
                Failure::Usage(message) => (USAGE, "usage".to_string(), message, None),
                Failure::Other(message, hint) => (FAILED, "failed".to_string(), message, hint),
                Failure::Kmip(error) => (
                    FAILED,
                    error.kind().to_string(),
                    error.to_string(),
                    error.hint().map(|hint| hint.to_string()),
                ),
            };
            if json {
                eprintln!(
                    "{}",
                    plain_json(&json!({"error": {"kind": kind, "message": message, "hint": hint}}))
                );
            } else {
                eprintln!("kmipkit: error ({kind}): {}", plain(&message));
                if let Some(hint) = hint {
                    eprintln!("hint: {}", plain(&hint));
                }
            }
            code
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run(std::env::args().skip(1).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guide names every command and every flag.
    #[test]
    fn the_guide_names_every_command_and_flag() {
        let guide = include_str!("../../../docs/cli.md");
        for command in COMMANDS {
            assert!(
                guide.contains(&format!("kmipkit {}", command.path)),
                "docs/cli.md lacks {}",
                command.path
            );
        }
        for (name, ..) in FLAGS {
            assert!(
                guide.contains(&format!("--{name}")),
                "docs/cli.md lacks --{name}"
            );
        }
    }

    #[test]
    fn every_flag_of_a_command_is_known_and_global_ones_are_first() {
        assert_eq!(FLAGS[GLOBAL - 1].0, "help");
        for command in COMMANDS {
            for flag in command.flags {
                assert!(
                    FLAGS[GLOBAL..].iter().any(|(name, ..)| name == flag),
                    "{flag}"
                );
            }
        }
    }
}
