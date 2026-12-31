//! The central server of policies: `kmipkit policy server` runs it, and its
//! words are what an administrator does with its folders, without the network.
//! The program `kmipkit-agility-server` does the same with the same words.

use std::path::{Path, PathBuf};
use std::time::Duration;

use kmipkit::transport::listener::ListenerConfig;
use kmipkit::transport::tls::TlsVersion;
use kmipkit::ttlv::Limits;
use kmipkit::{Error, Secret, logging};
use kmipkit_agility::{
    CentralServer, DEFAULT_MAX_MESSAGE_SIZE, Policy, STATE_FOLDER, STATUS_FILE, Status,
    check_with_server,
};
use serde_json::{Value, json};

use super::policy::{SIGN_WITH, files, read, signing_key, text_of};
use super::{DRY_RUN, YES, positive};
use crate::args::{Args, Command, Flag, Run, command, confirm, flag, many};
use crate::connection::trusted;
use crate::{Done, FINDINGS, Failure, OK, items, one_line, say, server};

const FOLDER: Flag = flag(
    "folder",
    "FOLDER",
    "The policies, each a .yaml file, and the clients.yaml that says which program gets which.",
);
const CLIENTS: Flag = flag(
    "clients",
    "FILE",
    "Which program gets which policies, if it is not the clients.yaml of --folder.",
);
const STATE: Flag = flag(
    "state",
    "FOLDER",
    "The server's own folder: its history and its status. Default: .state in --folder.",
);
const ADDRESS: Flag = flag(
    "address",
    "HOST:PORT",
    "Where it listens. Default: 0.0.0.0:5696, every address of the machine.",
);
const EVERY: Flag = flag(
    "every",
    "SECONDS",
    "How often it reads the folder. Default: 1.",
);
const PING: Flag = flag(
    "ping",
    "SECONDS",
    "How often it asks each program whether it is there. Default: 10.",
);
const MESSAGE_TIMEOUT: Flag = flag(
    "message-timeout",
    "SECONDS",
    "The longest that a whole message may take. Default: 120, or --timeout if it is longer.",
);
const HANDSHAKE_TIMEOUT: Flag = flag(
    "handshake-timeout",
    "SECONDS",
    "The longest that a whole TLS handshake may take. Default: 5.",
);
const HANDSHAKES: Flag = flag(
    "handshakes",
    "NUMBER",
    "The most TLS handshakes at once. Default: 64.",
);
const HANDSHAKES_PER_ADDRESS: Flag = flag(
    "handshakes-per-address",
    "NUMBER",
    "The most of them from one address. Default: 8.",
);
const MAX_CONNECTIONS: Flag = flag(
    "max-connections",
    "NUMBER",
    "The most connections open at once; the next ones wait. Default: 2048.",
);
const MAX_CONNECTIONS_PER_CLIENT: Flag = flag(
    "max-connections-per-client",
    "NUMBER",
    "The most of them with one Common Name: the copies of a program that share a certificate are one client. Default: 256.",
);
const MAX_MESSAGE_SIZE: Flag = flag(
    "max-message-size",
    "BYTES",
    "The largest answer to policy server check that is read. Default: 2097152, 2 MiB. Any other message has 64 KiB at most.",
);
const CLIENT_NAME: Flag = many(
    "client-name",
    "NAME",
    "A name (a host or an address) that the certificate of a program has to be for, or it is not let in; given several times, one of them. Default: any certificate of --ca.",
);
const MAX_MESSAGE_ITEMS: Flag = flag(
    "max-message-items",
    "NUMBER",
    "The most items of a message of a program. Default: 16384.",
);
const CN: Flag = flag(
    "cn",
    "PATTERN",
    "The programs to ask, by the Common Name of their certificate; * is any text. Required.",
);
const WAIT: Flag = flag(
    "wait",
    "SECONDS",
    "How long to wait for their answers. Default: 30.",
);

/// Its commands. The words of the server are before it: the first command that
/// begins as the command line does is the one that runs.
pub const COMMANDS: &[Command] = &[
    command(
        "policy server validate",
        "",
        &[FOLDER, CLIENTS, STATE],
        "Checks the folder as the central server would publish it: each policy, clients.yaml, the sets it gives, and, with --state, that no serial goes down.",
        "kmipkit policy server validate --folder /etc/kmipkit/policies",
        Run::Offline(validate),
    ),
    command(
        "policy server deprecate",
        "POLICY",
        &[FOLDER, STATE, SIGN_WITH, YES, DRY_RUN],
        "Writes a new version of the policy that says that it is deprecated: every program that has it stops applying it. Asks first.",
        "kmipkit policy server deprecate payments --folder /etc/kmipkit/policies --sign-with signing.key",
        Run::Offline(deprecate),
    ),
    command(
        "policy server restore",
        "POLICY",
        &[FOLDER, STATE, SIGN_WITH],
        "Writes a new version of a deprecated policy, as it was: the programs apply it again.",
        "kmipkit policy server restore payments --folder /etc/kmipkit/policies --sign-with signing.key",
        Run::Offline(restore),
    ),
    command(
        "policy server status",
        "",
        &[STATE, FOLDER],
        "What the running central server knows: its policies, where each program stands with them, and what is wrong.",
        "kmipkit policy server status --folder /etc/kmipkit/policies",
        Run::Offline(status),
    ),
    command(
        "policy server check",
        "FILE|-",
        &[CN, STATE, FOLDER, WAIT],
        "Has the running central server ask its programs whether their KMSs can make the keys of a policy, before you publish it.",
        "kmipkit policy server check next.yaml --cn 'pay-*' --folder /etc/kmipkit/policies",
        Run::Offline(check),
    ),
    command(
        "policy server",
        "",
        &[
            FOLDER,
            CLIENTS,
            STATE,
            ADDRESS,
            EVERY,
            PING,
            MESSAGE_TIMEOUT,
            HANDSHAKE_TIMEOUT,
            HANDSHAKES,
            HANDSHAKES_PER_ADDRESS,
            MAX_CONNECTIONS,
            MAX_CONNECTIONS_PER_CLIENT,
            MAX_MESSAGE_SIZE,
            MAX_MESSAGE_ITEMS,
            CLIENT_NAME,
        ],
        "Runs the central server of policies until you stop it (Ctrl-C). --cert and --key, or --pkcs12, are its own certificate, and --ca signs those of the programs: on the command line, as the variables and the configuration file are of a client. validate, deprecate, restore, status and check after it are commands too.",
        "kmipkit policy server --folder /etc/kmipkit/policies --cert server.pem --key server.key --ca clients-ca.pem",
        Run::Offline(serve),
    ),
];

/// The global options of TLS that are of a client only: the server would not
/// do what they say.
const OF_A_CLIENT: &[&str] = &[
    "maximum-tls-version",
    "groups",
    "signature-algorithms",
    "server-name",
];

fn no_operands(args: &Args) -> Result<(), Failure> {
    let path = args.command.path;
    match args.operands.first() {
        None => Ok(()),
        Some(word) => Err(Failure::Usage(format!(
            "{path} does not take {word} (kmipkit {path} --help)"
        ))),
    }
}

fn failed(why: String) -> Failure {
    Failure::Other(why, None)
}

/// The state folder: `--state`, or that of `--folder`.
fn state(args: &Args) -> Result<PathBuf, Failure> {
    match (args.value(STATE.name), args.value(FOLDER.name)) {
        (Some(state), _) => Ok(state.into()),
        (None, Some(folder)) => Ok(Path::new(folder).join(STATE_FOLDER)),
        (None, None) => Err(Failure::Usage(format!(
            "{} needs --state or --folder",
            args.command.path
        ))),
    }
}

fn validate(args: &Args) -> Result<Done, Failure> {
    no_operands(args)?;
    let folder = args.needed(FOLDER.name)?;
    let path = |flag: Flag| args.value(flag.name).map(Path::new);
    let problems = kmipkit_agility::validate(folder, path(CLIENTS), &trusted(args)?, path(STATE));
    let valid = problems.is_empty();
    Ok(Done {
        json: json!({"folder": folder, "valid": valid, "problems": problems}),
        text: match valid {
            true => format!("{folder}: valid\n"),
            false => problems.iter().map(|one| one_line(one) + "\n").collect(),
        },
        code: if valid { OK } else { FINDINGS },
    })
}

fn deprecate(args: &Args) -> Result<Done, Failure> {
    let policy = args.operand()?;
    let folder = args.needed(FOLDER.name)?;
    let mut files = files(folder)?.into_iter();
    let is = |file: &String| Policy::from_file(file).is_ok_and(|its| its.name() == policy);
    let file = files
        .find(is)
        .ok_or_else(|| failed(format!("{folder}: it has no policy {policy}")))?;
    let what = format!(
        "This deprecates the policy {policy}, of {file}: every program that has it stops applying it, and what only it refused is let through"
    );
    confirm(args, &one_line(&what))?;
    if args.on(DRY_RUN.name) {
        return Ok(Done::ok(
            json!({"policy": policy, "deprecated": false, "file": file}),
            one_line(&format!(
                "not written, as this is a dry run: a new version of {policy} in {file}, deprecated"
            )) + "\n",
        ));
    }
    mark(args, true)
}

fn restore(args: &Args) -> Result<Done, Failure> {
    mark(args, false)
}

fn mark(args: &Args, deprecated: bool) -> Result<Done, Failure> {
    let policy = args.operand()?;
    let folder = args.needed(FOLDER.name)?;
    let key = signing_key(args)?;
    // An older version than the one that the state folder knows is refused.
    let state = args.value(STATE.name).map(Path::new);
    let written = kmipkit_agility::mark(Path::new(folder), policy, deprecated, key.as_ref(), state);
    let file = written.map_err(failed)?.display().to_string();
    let now = if deprecated { "deprecated" } else { "in force" };
    Ok(Done::ok(
        json!({"policy": policy, "deprecated": deprecated, "file": file}),
        one_line(&format!("{file}: a new version of {policy}, {now}")) + "\n",
    ))
}

/// The largest `status.json` that is read.
const LARGEST_STATUS: usize = 64 << 20;

fn status(args: &Args) -> Result<Done, Failure> {
    no_operands(args)?;
    let path = state(args)?.join(STATUS_FILE);
    let read = kmipkit_agility::read_file(&path, LARGEST_STATUS);
    let status = read
        .map_err(|error| error.to_string())
        .and_then(|text| Status::from_json(&String::from_utf8_lossy(&text)))
        .map_err(|why| {
            let hint = "the central server writes it in its state folder while it runs";
            Failure::Other(format!("{}: {why}", path.display()), Some(hint.into()))
        })?;
    let trouble = status.has_trouble();
    let mut json: Value = serde_json::from_str(&status.to_json()).expect("the crate's JSON");
    json["trouble"] = json!(trouble);
    Ok(Done {
        json,
        text: status.to_string(),
        code: if trouble { FINDINGS } else { OK },
    })
}

fn check(args: &Args) -> Result<Done, Failure> {
    let file = args.operand()?;
    let cn = args.needed(CN.name)?;
    let state = state(args)?;
    let wait = seconds(args, WAIT.name)?.unwrap_or(Duration::from_secs(30));
    let policy = text_of(file)?;
    read(&policy, &trusted(args)?).map_err(|why| failed(format!("{file}: {why}")))?;
    let answers = check_with_server(state, &policy, cn, wait).map_err(failed)?;
    let trouble = answers.is_empty() || answers.iter().any(|answer| answer.has_trouble());
    let listed: Vec<Value> = answers
        .iter()
        .map(|answer| serde_json::from_str(&answer.to_json()).expect("the crate's JSON"))
        .collect();
    let mut text: String = answers.iter().map(ToString::to_string).collect();
    if answers.is_empty() {
        text = format!("the server knows no program whose Common Name is like {cn}\n");
    }
    Ok(Done {
        json: json!({"answers": listed, "trouble": trouble}),
        text,
        code: if trouble { FINDINGS } else { OK },
    })
}

/// A time of the command line; without it, the default of the library.
fn seconds(args: &Args, name: &str) -> Result<Option<Duration>, Failure> {
    let get = |name: &str| args.value(name).map(str::to_string);
    Ok(server::seconds("--", name, get)?)
}

fn count(args: &Args, flag: Flag) -> Result<Option<usize>, Failure> {
    Ok(positive(args, flag.name)?.map(|count| count as usize))
}

/// How the server listens, from the global options that a server has too.
fn listener(args: &Args) -> Result<ListenerConfig, Failure> {
    if let Some(name) = OF_A_CLIENT.iter().find(|name| args.value(name).is_some()) {
        return Err(Failure::Usage(format!(
            "--{name} is of a client: {} has no such setting",
            args.command.path
        )));
    }
    if args.on("insecure") {
        return Err(Failure::Usage(
            "the programs always show a certificate that --ca signs: --insecure is of a client"
                .into(),
        ));
    }
    let secret = |name: &str| -> Result<Option<Secret<String>>, Failure> {
        let get = |name: &str| args.value(name).map(str::to_string);
        Ok(server::secret("--", name, get)?)
    };
    let mut limits = Limits::default();
    limits.max_message_size = count(args, MAX_MESSAGE_SIZE)?.unwrap_or(DEFAULT_MAX_MESSAGE_SIZE);
    if let Some(items) = count(args, MAX_MESSAGE_ITEMS)? {
        limits.max_message_items = items;
    }
    let mut listener = ListenerConfig::new()
        .limits(limits)
        .ca_file(args.needed("ca")?)
        .timeout(Some(
            seconds(args, "timeout")?.unwrap_or(Duration::from_secs(10)),
        ));
    listener = match (args.value("pkcs12"), args.value("cert"), args.value("key")) {
        (Some(archive), None, None) => {
            let password = secret("pkcs12-password")?.unwrap_or_else(|| "".into());
            listener.identity_pkcs12(items::bytes(archive)?.to_vec(), password.to_string())
        }
        (None, Some(certificate), Some(key)) => listener.identity_files(certificate, key),
        _ => {
            return Err(Failure::Usage(
                "the server needs its certificate: --cert and --key, or --pkcs12".into(),
            ));
        }
    };
    if let Some(passphrase) = secret("key-passphrase")? {
        listener = listener.key_passphrase(passphrase.to_string());
    }
    if let Some(longest) = seconds(args, MESSAGE_TIMEOUT.name)? {
        listener = listener.message_timeout(Some(longest));
    }
    listener = match args.value("minimum-tls-version") {
        None | Some("1.2") => listener.minimum_version(TlsVersion::Tls12),
        Some("1.3") => listener.minimum_version(TlsVersion::Tls13),
        Some(other) => {
            return Err(Failure::Usage(format!(
                "--minimum-tls-version {other}: 1.2 or 1.3"
            )));
        }
    };
    if let Some(lists) = args.value("crl-file") {
        listener = listener.crl_file(lists);
    }
    for name in args.every(CLIENT_NAME.name) {
        listener = listener.server_name(name);
    }
    if args.value("allow-common-name") == Some("true") {
        listener = listener.allow_common_name();
    }
    if let Some(list) = args.value("cipher-list") {
        listener = listener.cipher_list(list);
    }
    if let Some(suites) = args.value("cipher-suites") {
        listener = listener.cipher_suites(suites);
    }
    Ok(listener)
}

/// The log of the server, on standard error: what it publishes, who connects
/// and what each program answers.
struct Logger;

/// The longest line of the log, in characters.
const LONGEST_LINE: usize = 8192;

impl log::Log for Logger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            // One line, and not of any length: others' words are in it.
            let line = one_line(&record.args().to_string());
            let line: String = line.chars().take(LONGEST_LINE).collect();
            eprintln!("{} {line}", record.level());
        }
    }

    fn flush(&self) {}
}

fn serve(args: &Args) -> Result<Done, Failure> {
    no_operands(args)?;
    let folder = args.needed(FOLDER.name)?;
    let mut builder = CentralServer::builder(folder, listener(args)?);
    if let Some(address) = args.value(ADDRESS.name) {
        builder = builder.address(address);
    }
    if let Some(clients) = args.value(CLIENTS.name) {
        builder = builder.clients(clients);
    }
    if let Some(state) = args.value(STATE.name) {
        builder = builder.state(state);
    }
    if let Some(every) = seconds(args, EVERY.name)? {
        builder = builder.every(every);
    }
    if let Some(ping) = seconds(args, PING.name)? {
        builder = builder.ping_every(ping);
    }
    if let Some(longest) = seconds(args, HANDSHAKE_TIMEOUT.name)? {
        builder = builder.handshake_timeout(longest);
    }
    if let Some(handshakes) = count(args, HANDSHAKES)? {
        builder = builder.handshakes(handshakes);
    }
    if let Some(handshakes) = count(args, HANDSHAKES_PER_ADDRESS)? {
        builder = builder.handshakes_per_address(handshakes);
    }
    if let Some(connections) = count(args, MAX_CONNECTIONS)? {
        builder = builder.max_connections(connections);
    }
    if let Some(connections) = count(args, MAX_CONNECTIONS_PER_CLIENT)? {
        builder = builder.max_connections_per_client(connections);
    }
    for key in trusted(args)? {
        builder = builder.signed_by(key);
    }
    if log::set_logger(&Logger).is_ok() {
        log::set_max_level(logging::env_level().unwrap_or(log::LevelFilter::Info));
    }
    let server = builder
        .start()
        .map_err(|error| Failure::Kmip(Error::Transport(error)))?;
    let listening = server.local_addr().to_string();
    // Said now, and not when it ends, which is when somebody stops it.
    say(&match args.on("json") {
        true => json!({"listening": listening}).to_string() + "\n",
        false => format!("listening on {listening}\n"),
    })?;
    loop {
        std::thread::park();
    }
}
