//! The central server of policies as a program (decision 0036, point 5):
//! [`kmipkit_agility::CentralServer`] with its settings on the command line.
//! The documentation is `docs/agility/central-server.md`.

use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::Limits;
use kmipkit_agility::{
    CentralServer, DEFAULT_EVERY, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HANDSHAKES,
    DEFAULT_HANDSHAKES_PER_ADDRESS, DEFAULT_MAX_CONNECTIONS, DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
    DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_PING, TrustedKey, shown,
};

const USAGE: &str = "\
kmipkit-agility-server: a central server of policies over KMIP

Usage:
  kmipkit-agility-server --folder <folder> --certificate <server.pem> --key <server.key> --ca <ca.pem> [options]
  kmipkit-agility-server validate --folder <folder> [--clients <file>] [--trusted <public.pem>]... [--state <folder>]
  kmipkit-agility-server deprecate <policy> --folder <folder> [--sign-with <private.pem>] [--state <folder>]
  kmipkit-agility-server restore <policy> --folder <folder> [--sign-with <private.pem>] [--state <folder>]
  kmipkit-agility-server status (--state <folder> | --folder <folder>)
  kmipkit-agility-server check <file.yaml> --cn <pattern> (--state <folder> | --folder <folder>) [--wait <seconds>]

validate checks the folder as the server would publish it, without the network:
each file, two files with one name, clients.yaml and the sets it gives, and,
with --state, that no serial goes down. One line per mistake; exit 1 if any.
deprecate writes a new version of the policy's file with deprecated: true and
its serial raised; restore takes the mark away. A signed file needs
--sign-with. A version older than the one published last, as the journal in
--state says (default <folder>/.state, if it is there), is refused.
status shows what the running server knows (its status.json);
exit 1 if a version or a program was refused, something is wrong, or the server
has not written it for 60 seconds: it writes it every 10.
check has the running server ask the programs whose Common Name matches
--cn (* for any text) whether their KMSs can make the keys of the policy's
recipes, and waits --wait seconds (default 30) for their answers. Nothing is
published, applied or made on a KMS. Exit 1 if a program did not answer, no
program matches, or a KMS cannot make a key; what is not known is shown.

Required:
  --folder <folder>         the policies: every *.yaml and *.yml file, each the policy
                            its name: says; read again every --every. Its clients.yaml
                            says which policies each program is given, by the Common
                            Name of its certificate (docs/agility/clients-format.md)
  --certificate <file>      the server's certificate in PEM (and the chain after it)
  --key <file>              its private key in PEM
  --ca <file>               the authorities the clients' certificates must be signed by, in PEM

Options:
  --address <host:port>     where to listen (default 0.0.0.0:5696)
  --every <seconds>         how often the folder is read (default 1)
  --ping <seconds>          how often each store that listens is asked whether it is there (default 10)
  --clients <file>          the assignments, if not the folder's clients.yaml
  --state <folder>          the server's own folder: history, journal.jsonl, status.json
                            (default <folder>/.state); it must be writable
  --timeout <seconds>       how long each read and write may wait (default 10)
  --message-timeout <s>     how long a whole message may take, however its bytes are spread
                            (default 120, or --timeout if it is longer)
  --minimum-tls-version <v> the oldest TLS accepted, 1.2 or 1.3 (default 1.2)
  --cipher-list <list>      the TLS 1.2 cipher suites accepted, in OpenSSL's syntax
                            (default Mozilla's \"intermediate\" list)
  --cipher-suites <list>    the TLS 1.3 cipher suites accepted, in OpenSSL's syntax
  --crl-file <lists.pem>    the revocation lists of the authorities (CRL): a client whose
                            certificate is in one is not let in. Read again for each
                            connection; while it cannot be used, nobody is let in
  --client-name <name>      a name (a host or an address) that the certificate of a client
                            has to be for, or it is not let in; given more than once, one
                            of them (default: any certificate of --ca)
  --allow-common-name       look for those names in the Common Name too, of a certificate
                            that has no host name in its Subject Alternative Name
  --handshake-timeout <s>   how long a whole TLS handshake may take (default 5)
  --handshakes <number>     how many TLS handshakes are made at once (default 64)
  --handshakes-per-address <number>
                            how many of them from one address (default 8)
  --max-connections <n>     how many connections are kept open at once (default 2048);
                            the limit of open files must allow them (ulimit -n)
  --max-connections-per-client <n>
                            how many of them with one Common Name (default 256): the
                            copies of a program that share a certificate are one client
  --max-message-size <n>    the largest answer to a check read, in bytes (default 2097152,
                            2 MiB); any other message has 64 KiB at most
  --max-message-items <n>   the most items of a message of a client (default 16384)
  --trusted <public.pem>    publish only policies signed by this key; may be given more than once
  --help                    this text

It runs until it is stopped (Ctrl-C). Its log goes to the standard error:
KMIPKIT_LOG=debug for more, KMIPKIT_LOG=warn for less (default info).
";

/// The longest line of the log, in characters.
const LONGEST_LINE: usize = 8192;

/// The largest `status.json` read.
const LARGEST_STATUS: usize = 64 * 1024 * 1024;

/// Writes the log lines to the standard error.
struct Logger;

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            // One line, and not of any length: others' words are in it.
            let line = shown(&record.args().to_string());
            let line: String = line.chars().take(LONGEST_LINE).collect();
            eprintln!("{} {line}", record.level());
        }
    }

    fn flush(&self) {}
}

static LOGGER: Logger = Logger;

struct Settings {
    folder: String,
    certificate: String,
    key: String,
    ca: String,
    address: String,
    every: Duration,
    ping: Duration,
    timeout: Duration,
    message_timeout: Option<Duration>,
    minimum_tls_version: Option<TlsVersion>,
    cipher_list: Option<String>,
    cipher_suites: Option<String>,
    crl_file: Option<String>,
    clients: Option<String>,
    state: Option<String>,
    handshake_timeout: Duration,
    handshakes: usize,
    handshakes_per_address: usize,
    max_connections: usize,
    max_connections_per_client: usize,
    max_message_size: usize,
    max_message_items: Option<usize>,
    client_names: Vec<String>,
    allow_common_name: bool,
    trusted: Vec<String>,
}

fn seconds(flag: &str, value: &str) -> Result<Duration, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|seconds| *seconds > 0.0)
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .ok_or_else(|| format!("{flag}: {value:?} is not a number of seconds above 0"))
}

fn count(flag: &str, value: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .ok()
        .filter(|count| *count > 0)
        .ok_or_else(|| format!("{flag}: {value:?} is not a whole number above 0"))
}

fn settings(arguments: &[String]) -> Result<Option<Settings>, String> {
    let (mut folder, mut certificate, mut key, mut ca) = (None, None, None, None);
    let mut address = "0.0.0.0:5696".to_string();
    let (mut every, mut ping) = (DEFAULT_EVERY, DEFAULT_PING);
    let mut timeout = Duration::from_secs(10);
    let mut message_timeout = None;
    let (mut minimum_tls_version, mut cipher_list, mut cipher_suites) = (None, None, None);
    let (mut handshakes, mut max_connections) = (DEFAULT_HANDSHAKES, DEFAULT_MAX_CONNECTIONS);
    let (mut handshake_timeout, mut handshakes_per_address) =
        (DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_HANDSHAKES_PER_ADDRESS);
    let (mut max_connections_per_client, mut max_message_size) =
        (DEFAULT_MAX_CONNECTIONS_PER_CLIENT, DEFAULT_MAX_MESSAGE_SIZE);
    let (mut clients, mut state, mut crl_file) = (None, None, None);
    let (mut max_message_items, mut client_names) = (None, Vec::new());
    let mut allow_common_name = false;
    let mut trusted = Vec::new();
    let mut rest = arguments.iter();
    while let Some(flag) = rest.next() {
        if flag == "--help" || flag == "-h" {
            return Ok(None);
        }
        if flag == "--allow-common-name" {
            allow_common_name = true;
            continue;
        }
        let value = rest
            .next()
            .ok_or_else(|| format!("{flag}: a value is missing"))?
            .clone();
        match flag.as_str() {
            "--folder" => folder = Some(value),
            "--certificate" => certificate = Some(value),
            "--key" => key = Some(value),
            "--ca" => ca = Some(value),
            "--address" => address = value,
            "--every" => every = seconds(flag, &value)?,
            "--ping" => ping = seconds(flag, &value)?,
            "--timeout" => timeout = seconds(flag, &value)?,
            "--message-timeout" => message_timeout = Some(seconds(flag, &value)?),
            "--minimum-tls-version" => {
                minimum_tls_version = Some(match value.as_str() {
                    "1.2" => TlsVersion::Tls12,
                    "1.3" => TlsVersion::Tls13,
                    _ => return Err(format!("{flag}: {value:?} is not 1.2 or 1.3")),
                });
            }
            "--cipher-list" => cipher_list = Some(value),
            "--cipher-suites" => cipher_suites = Some(value),
            "--crl-file" => crl_file = Some(value),
            "--clients" => clients = Some(value),
            "--state" => state = Some(value),
            "--handshake-timeout" => handshake_timeout = seconds(flag, &value)?,
            "--handshakes" => handshakes = count(flag, &value)?,
            "--handshakes-per-address" => handshakes_per_address = count(flag, &value)?,
            "--max-connections" => max_connections = count(flag, &value)?,
            "--max-connections-per-client" => max_connections_per_client = count(flag, &value)?,
            "--max-message-size" => max_message_size = count(flag, &value)?,
            "--max-message-items" => max_message_items = Some(count(flag, &value)?),
            "--client-name" => client_names.push(value),
            "--trusted" => trusted.push(value),
            _ => return Err(format!("{flag}: not an option of this program")),
        }
    }
    let required = |value: Option<String>, flag: &str| value.ok_or(format!("{flag} is required"));
    Ok(Some(Settings {
        folder: required(folder, "--folder")?,
        certificate: required(certificate, "--certificate")?,
        key: required(key, "--key")?,
        ca: required(ca, "--ca")?,
        address,
        every,
        ping,
        timeout,
        message_timeout,
        minimum_tls_version,
        cipher_list,
        cipher_suites,
        crl_file,
        clients,
        state,
        handshake_timeout,
        handshakes,
        handshakes_per_address,
        max_connections,
        max_connections_per_client,
        max_message_size,
        max_message_items,
        client_names,
        allow_common_name,
        trusted,
    }))
}

fn run(settings: Settings) -> Result<CentralServer, String> {
    let mut limits = Limits::default();
    limits.max_message_size = settings.max_message_size;
    if let Some(items) = settings.max_message_items {
        limits.max_message_items = items;
    }
    let mut listener = ListenerConfig::new()
        .limits(limits)
        .identity_files(&settings.certificate, &settings.key)
        .ca_file(&settings.ca)
        .timeout(Some(settings.timeout));
    if settings.message_timeout.is_some() {
        listener = listener.message_timeout(settings.message_timeout);
    }
    if let Some(version) = settings.minimum_tls_version {
        listener = listener.minimum_version(version);
    }
    if let Some(list) = settings.cipher_list {
        listener = listener.cipher_list(list);
    }
    if let Some(suites) = settings.cipher_suites {
        listener = listener.cipher_suites(suites);
    }
    if let Some(lists) = settings.crl_file {
        listener = listener.crl_file(lists);
    }
    for name in settings.client_names {
        listener = listener.server_name(name);
    }
    if settings.allow_common_name {
        listener = listener.allow_common_name();
    }
    let mut builder = CentralServer::builder(&settings.folder, listener)
        .address(settings.address)
        .every(settings.every)
        .ping_every(settings.ping)
        .handshakes(settings.handshakes)
        .handshakes_per_address(settings.handshakes_per_address)
        .handshake_timeout(settings.handshake_timeout)
        .max_connections(settings.max_connections)
        .max_connections_per_client(settings.max_connections_per_client);
    if let Some(clients) = &settings.clients {
        builder = builder.clients(clients);
    }
    if let Some(state) = &settings.state {
        builder = builder.state(state);
    }
    for path in &settings.trusted {
        let pem = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
        let key = TrustedKey::from_pem(&pem).map_err(|error| format!("{path}: {error}"))?;
        builder = builder.signed_by(key);
    }
    builder.start().map_err(|error| error.to_string())
}

/// The words of a command, and its `--flag value` pairs.
type Options = (Vec<String>, Vec<(String, String)>);

/// The options of a command: `--flag value` pairs, and the words before.
fn options(arguments: &[String]) -> Result<Options, String> {
    let (mut words, mut pairs) = (Vec::new(), Vec::new());
    let mut rest = arguments.iter();
    while let Some(argument) = rest.next() {
        if argument.starts_with("--") {
            let value = rest
                .next()
                .ok_or_else(|| format!("{argument}: a value is missing"))?;
            pairs.push((argument.clone(), value.clone()));
        } else {
            words.push(argument.clone());
        }
    }
    Ok((words, pairs))
}

fn trusted_keys(paths: &[&String]) -> Result<Vec<TrustedKey>, String> {
    paths
        .iter()
        .map(|path| {
            let pem = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
            TrustedKey::from_pem(&pem).map_err(|error| format!("{path}: {error}"))
        })
        .collect()
}

/// `validate`, `deprecate`, `restore`, `status` or `check`: what it prints, and
/// whether all is well.
fn command(name: &str, arguments: &[String]) -> Result<bool, String> {
    let (words, pairs) = options(arguments)?;
    let get = |flag: &str| {
        pairs
            .iter()
            .rev()
            .find(|(given, _)| given == flag)
            .map(|(_, value)| value)
    };
    let known: &[&str] = match name {
        "validate" => &["--folder", "--clients", "--trusted", "--state"],
        "deprecate" | "restore" => &["--folder", "--sign-with", "--state"],
        "check" => &["--folder", "--state", "--cn", "--wait"],
        _ => &["--folder", "--state"],
    };
    if let Some((flag, _)) = pairs
        .iter()
        .find(|(flag, _)| !known.contains(&flag.as_str()))
    {
        return Err(format!("{flag}: not an option of {name}"));
    }
    if let ("validate" | "status", [word, ..]) = (name, &words[..]) {
        return Err(format!("{word:?}: {name} takes only options"));
    }
    let folder = get("--folder");
    let state = || match (get("--state"), folder) {
        (Some(state), _) => Ok(std::path::PathBuf::from(state)),
        (None, Some(folder)) => Ok(Path::new(folder).join(kmipkit_agility::STATE_FOLDER)),
        (None, None) => Err("--state or --folder is required"),
    };
    match name {
        "validate" => {
            let folder = folder.ok_or("--folder is required")?;
            let trusted: Vec<&String> = pairs
                .iter()
                .filter(|(flag, _)| flag == "--trusted")
                .map(|(_, value)| value)
                .collect();
            let trusted = trusted_keys(&trusted)?;
            let mistakes = kmipkit_agility::validate(
                folder,
                get("--clients").map(Path::new),
                &trusted,
                get("--state").map(Path::new),
            );
            for mistake in &mistakes {
                println!("{mistake}");
            }
            if mistakes.is_empty() {
                println!("{folder}: ok");
            }
            Ok(mistakes.is_empty())
        }
        "deprecate" | "restore" => {
            let [policy] = &words[..] else {
                return Err(format!("{name} takes one policy's name"));
            };
            let folder = folder.ok_or("--folder is required")?;
            let signing = match get("--sign-with") {
                Some(path) => {
                    // Erased when dropped: it is a private key.
                    let pem = kmipkit::Secret::new(
                        std::fs::read(path).map_err(|error| format!("{path}: {error}"))?,
                    );
                    Some(
                        kmipkit_agility::SigningKey::from_pem(&pem)
                            .map_err(|error| format!("{path}: {error}"))?,
                    )
                }
                None => None,
            };
            let written = kmipkit_agility::mark(
                Path::new(folder),
                policy,
                name == "deprecate",
                signing.as_ref(),
                get("--state").map(Path::new),
            )?;
            let serial = kmipkit_agility::Policy::from_file(&written)
                .map_err(|error| error.to_string())?
                .serial();
            let path = shown(&written.to_string_lossy());
            println!("{path}: a new version of {policy:?} written, serial {serial}");
            Ok(true)
        }
        "check" => {
            let [file] = &words[..] else {
                return Err("check takes the file of one policy".into());
            };
            let cn = get("--cn").ok_or("--cn is required")?;
            let wait = match get("--wait") {
                Some(value) => seconds("--wait", value)?,
                None => Duration::from_secs(30),
            };
            let state = state()?;
            // Read and checked here first: a mistake in it is told at once.
            // More than any policy has is not read.
            let most = 1024 * 1024;
            let mut policy = Vec::new();
            std::fs::File::open(file)
                .and_then(|file| file.take(most).read_to_end(&mut policy))
                .map_err(|error| format!("{file}: {error}"))?;
            let whole = (policy.len() as u64) < most;
            let policy = match String::from_utf8(policy) {
                Err(error) if whole => return Err(format!("{file}: {error}")),
                // Too long, which is told below: a character may be cut.
                Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
                Ok(policy) => policy,
            };
            kmipkit_agility::Policy::from_yaml(&policy).map_err(|why| format!("{file}: {why}"))?;
            match kmipkit_agility::check_with_server(state, &policy, cn, wait) {
                Ok(answers) => {
                    if answers.is_empty() {
                        eprintln!("the server knows no program whose Common Name matches {cn:?}");
                    }
                    for answer in &answers {
                        print!("{answer}");
                    }
                    Ok(!answers.is_empty() && !answers.iter().any(|answer| answer.has_trouble()))
                }
                Err(why) => {
                    eprintln!("{}", shown(&why));
                    Ok(false)
                }
            }
        }
        _ => {
            let state = state()?;
            let path = state.join(kmipkit_agility::STATUS_FILE);
            let text = kmipkit_agility::read_file(&path, LARGEST_STATUS)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            let text = String::from_utf8_lossy(&text);
            let status = kmipkit_agility::Status::from_json(&text)
                .map_err(|why| format!("{}: {why}", path.display()))?;
            print!("{status}");
            Ok(!status.has_trouble())
        }
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if let Some(name) = arguments.first().filter(|first| {
        ["validate", "deprecate", "restore", "status", "check"].contains(&first.as_str())
    }) {
        return match command(name, &arguments[1..]) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(why) => {
                eprintln!("{why}\n\n{USAGE}");
                ExitCode::from(2)
            }
        };
    }
    let settings = match settings(&arguments) {
        Ok(Some(settings)) => settings,
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(why) => {
            eprintln!("{why}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(kmipkit::logging::env_level().unwrap_or(log::LevelFilter::Info));
    }
    match run(settings) {
        Ok(server) => {
            println!("listening on {}", server.local_addr());
            loop {
                std::thread::park();
            }
        }
        Err(why) => {
            eprintln!("the server could not start: {why}");
            ExitCode::FAILURE
        }
    }
}
