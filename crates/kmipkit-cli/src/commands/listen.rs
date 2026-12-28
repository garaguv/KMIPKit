//! `kmipkit listen`: the end that a server sends requests to. It says each *Put*
//! and *Notify* as it comes, and keeps the objects in a folder if it is given one.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kmipkit::codec::{Naming, describe_naming};
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::message::{MessageExtension, RequestMessage};
use kmipkit::protocol::operations::{
    AttributeReference, NotifyRequest, Payload, PutRequest, QueryRequest, QueryResponse,
};
use kmipkit::s2c::{Handler, Refusal, default_message_extensions, default_query, respond_with};
use kmipkit::spec::{EndpointRole, Enumeration, Operation, ResultReason, Tag};
use kmipkit::transport::listener::{Connection, Incoming, Listener, ListenerConfig};
use kmipkit::transport::tls::TlsVersion;
use kmipkit::transport::{Encoding, Error, Responder};
use kmipkit::ttlv::{self, Limits, Ttlv};
use kmipkit::{Secret, Version};
use openssl::x509::X509;
use serde_json::{Value, json};

use super::{fill, owner_file};
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::connection::Settings;
use crate::{Done, Failure, items, plain, plain_json};

const OUT: Flag = flag(
    "out",
    "FOLDER",
    "Keep each object that a server sends (Put) in a new file of this folder, that only you can read. Without it a Put is refused.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[command(
    "listen",
    "ADDRESS:PORT",
    &[OUT],
    "Waits for the requests that a server sends by itself, and says each one as it comes: Notify, that attributes changed, and Put, an object, which it keeps with --out. It takes the certificate and the authority of the connection (--cert, --key, --ca), and does not connect. Ctrl-C ends it.",
    "kmipkit listen 0.0.0.0:5696 --cert me.pem --key me.key --ca kms-ca.pem --out received/",
    Run::Settings(listen),
)];

/// The most connections at once.
// shortcut: a number that nobody sets, until a server needs more than these.
const MOST: usize = 64;

/// The settings of a connection that a listener does not have. To go on without
/// one would accept what the person did not want.
const NOT_HERE: [&str; 4] = [
    "maximum-tls-version",
    "groups",
    "signature-algorithms",
    "crl-file",
];

/// What all the connections have.
struct Shared {
    folder: Option<PathBuf>,
    names: Naming,
    json: bool,
    trace: bool,
    /// How many there are.
    open: AtomicUsize,
}

impl Shared {
    /// Says something that happened, in a line.
    fn tell(&self, event: &Value, text: &str) {
        let line = if self.json {
            // The lines of a document begin with its indent, and no text of it
            // has the end of one.
            let document = plain_json(event);
            document.lines().map(str::trim_start).collect()
        } else {
            plain(&text.replace('\n', "\\n"))
        };
        let mut out = std::io::stdout().lock();
        if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
            // Nobody reads it any more (`| head`).
            std::process::exit(0);
        }
    }
}

fn configuration(args: &Args, settings: &Settings) -> Result<ListenerConfig, Failure> {
    let usage = |why: String| Err(Failure::Usage(why));
    if let Some(name) = NOT_HERE.iter().find(|name| settings.get(name).is_some()) {
        return usage(format!(
            "listen has no {name}: it is of a connection to a server"
        ));
    }
    let mut config = ListenerConfig::new()
        .naming(settings.names()?)
        .hand_over_unreadable(true)
        .accept_timeout(None);
    config = match (
        settings.get("cert"),
        settings.get("key"),
        settings.get("pkcs12"),
    ) {
        (Some(certificate), Some(key), None) => config.identity_files(certificate, key),
        (None, None, Some(archive)) => {
            let password = settings.secret("pkcs12-password")?.unwrap_or_default();
            config.identity_pkcs12(items::bytes(archive)?.to_vec(), password.as_str())
        }
        _ => {
            return usage(
                "listen needs the certificate it shows to who connects: --cert and --key, or --pkcs12"
                    .into(),
            );
        }
    };
    if let Some(passphrase) = settings.secret("key-passphrase")? {
        config = config.key_passphrase(passphrase.as_str());
    }
    config = match (settings.insecure(), settings.get("ca")) {
        (Some("flag"), _) => config.insecure_accept_anyone(),
        (Some(_), _) => {
            return usage(
                "insecure of the configuration file is of the connections to the server: to let anyone send requests here, --insecure"
                    .into(),
            );
        }
        (None, Some(ca)) => config.ca_file(ca),
        (None, None) => {
            return usage(
                "listen needs --ca, the authority of the certificates of the servers it lets in"
                    .into(),
            );
        }
    };
    if let Some(version) = settings.get("minimum-tls-version") {
        config = config.minimum_version(match version {
            "1.2" => TlsVersion::Tls12,
            "1.3" => TlsVersion::Tls13,
            _ => return usage("--minimum-tls-version: 1.2 or 1.3".into()),
        });
    }
    if let Some(list) = settings.get("cipher-list") {
        config = config.cipher_list(list);
    }
    if let Some(suites) = settings.get("cipher-suites") {
        config = config.cipher_suites(suites);
    }
    let time = |name: &str| {
        crate::server::seconds("--", name, |name| settings.get(name).map(str::to_string))
    };
    if let Some(time) = time("timeout")? {
        config = config.timeout(Some(time));
    }
    if let Some(time) = time("connect-timeout")? {
        config = config.handshake_timeout(Some(time));
    }
    if let Some(time) = time("exchange-timeout")? {
        config = config.message_timeout(Some(time));
    }
    match settings.get("transport") {
        None | Some("ttlv-tls") => {}
        // Each request says its encoding.
        Some("ttlv-https" | "json-https" | "xml-https") => {
            config = config.https_path(settings.get("https-path").unwrap_or("/kmip"));
        }
        Some(other) => {
            return usage(format!(
                "--transport {other}: ttlv-tls, ttlv-https, json-https or xml-https"
            ));
        }
    }
    if args.value("policy").is_some() {
        return usage(
            "listen has no --policy: the policies are of what is asked of a server".into(),
        );
    }
    Ok(config)
}

fn listen(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let address = args.operand()?;
    let folder = args.value("out").map(PathBuf::from);
    if let Some(folder) = folder.as_deref().filter(|folder| !folder.is_dir()) {
        return Err(Failure::Usage(format!(
            "--out {}: it is not a folder",
            folder.display()
        )));
    }
    let config = configuration(args, settings)?;
    let asks = config.verifies_clients();
    let listener = Listener::bind(address, &config).map_err(|error| settings.refused(error))?;
    let local = listener
        .local_addr()
        .map_err(|error| settings.refused(error))?;
    let shared = Arc::new(Shared {
        folder,
        names: settings.names()?,
        json: args.on("json"),
        trace: args.on("trace"),
        open: AtomicUsize::new(0),
    });
    let (address, says) = (
        local.to_string(),
        match asks {
            true => "only for a server with a certificate of --ca",
            false => "for ANYBODY: no certificate is asked for",
        },
    );
    shared.tell(
        &json!({"event": "listening", "address": address, "asks_for_certificate": asks}),
        &format!("listening on {address}, {says}"),
    );
    loop {
        match listener.incoming() {
            Ok(incoming) => {
                let shared = Arc::clone(&shared);
                std::thread::spawn(move || attend(incoming, &shared));
            }
            Err(error) => {
                // Not of one connection (too many files open): it may pass.
                eprintln!("kmipkit: {}", plain(&error.to_string()));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
}

/// One connection, from its handshake to its end.
fn attend(incoming: Incoming, shared: &Shared) {
    let from = incoming.peer_addr();
    let from = from.map_or_else(|| "unknown".into(), |address| address.to_string());
    let others = shared.open.fetch_add(1, Ordering::SeqCst);
    let ended = if others < MOST {
        incoming
            .handshake()
            .map_err(|error| error.to_string())
            .and_then(|connection| serve(connection, &from, shared))
    } else {
        Err(format!("there are {MOST} connections already"))
    };
    shared.open.fetch_sub(1, Ordering::SeqCst);
    let why = ended.err();
    let because = why.as_ref().map(|why| format!(": {why}"));
    shared.tell(
        &json!({"event": "closed", "from": from, "error": why}),
        &format!("{from}  closed{}", because.unwrap_or_default()),
    );
}

/// The subject of the certificate that the other end showed.
fn subject(connection: &Connection) -> Option<String> {
    let certificate = X509::from_der(&connection.peer_certificate()?).ok()?;
    let entries = certificate.subject_name().entries();
    let entries = entries.map(|entry| {
        let name = entry.object().nid().short_name().unwrap_or("?");
        let value = String::from_utf8_lossy(entry.data().as_slice());
        format!("{name}={value}")
    });
    Some(entries.collect::<Vec<_>>().join(", "))
}

/// Answers its requests, one by one, until the other end closes it.
fn serve(mut connection: Connection, from: &str, shared: &Shared) -> Result<(), String> {
    let who = subject(&connection);
    shared.tell(
        &json!({"event": "connected", "from": from, "certificate": who}),
        &format!(
            "{from}  connected: {}",
            who.as_deref().unwrap_or("without a certificate")
        ),
    );
    let mut receiver = Receiver {
        from,
        shared,
        version: Version::LATEST,
    };
    let limits = connection.limits();
    loop {
        let request = match connection.receive() {
            Ok(None) => return Ok(()),
            // Erased when dropped: a Put has an object.
            Ok(Some(request)) => Secret::new(request),
            Err(error @ Error::DecodeText { .. }) => {
                receiver.unreadable(connection.encoding(), &error.to_string());
                // Of nothing, the answer is that the message is not valid.
                Secret::new(Vec::new())
            }
            Err(error) => return Err(error.to_string()),
        };
        if !request.is_empty() {
            match read(&request, &limits) {
                Ok(message) if shared.trace => {
                    eprintln!("{}", plain(&describe_naming(&message, &shared.names)));
                }
                Ok(_) => {}
                Err(why) => receiver.unreadable(connection.encoding(), &why),
            }
        }
        let now = items::date("", "now").unwrap_or_default();
        let reply = respond_with(&mut receiver, &request, now, &limits);
        let answered = connection.reply(&reply.message);
        answered.map_err(|error| error.to_string())?;
        if reply.role == EndpointRole::Client {
            return Ok(());
        }
    }
}

/// The message, if it is one of KMIP.
fn read(request: &[u8], limits: &Limits) -> Result<Ttlv, String> {
    let message = ttlv::decode_with(request, limits).map_err(|error| error.to_string())?;
    RequestMessage::decode(&message).map_err(|error| error.to_string())?;
    Ok(message)
}

/// Who answers the requests of one connection.
struct Receiver<'a> {
    from: &'a str,
    shared: &'a Shared,
    /// That of the message being answered.
    version: Version,
}

impl Receiver<'_> {
    fn unreadable(&self, encoding: Encoding, why: &str) {
        let (from, encoding) = (self.from, format!("{encoding:?}").to_lowercase());
        self.shared.tell(
            &json!({"event": "unreadable", "from": from, "encoding": encoding, "error": why}),
            &format!("{from}  a request that cannot be read ({encoding}): {why}"),
        );
    }
}

impl Handler for Receiver<'_> {
    fn on_message(&mut self, version: Version) {
        self.version = version;
    }

    fn on_put(&mut self, put: PutRequest) -> Result<(), Refusal> {
        let (id, from) = (put.unique_identifier.to_string(), self.from);
        let replaces = put.replaced_unique_identifier.as_ref();
        let replaces = replaces.map(ToString::to_string);
        let (function, kind) = (
            put.put_function.to_string(),
            put.object.object_type().name(),
        );
        // To say that it is kept when it is not would lose it.
        let kept = match &self.shared.folder {
            None => Err(Refusal::new(
                ResultReason::PermissionDenied,
                "nothing is kept here: kmipkit listen has no --out",
            )),
            Some(folder) => keep(folder, &id, &put, self.version, &self.shared.names)
                .map_err(|failure| Refusal::new(ResultReason::GeneralFailure, failure.said().1)),
        };
        let (file, error) = match &kept {
            Ok(path) => (Some(path), None),
            Err(refusal) => (None, Some(&refusal.message)),
        };
        let mut text = format!("{from}  Put {id}: {kind}, {function}");
        if let Some(replaces) = &replaces {
            text.push_str(&format!(" {replaces}"));
        }
        text.push_str(&match &kept {
            Ok(path) => format!(", in {path}"),
            Err(refusal) => format!(", refused: {}", refusal.message),
        });
        self.shared.tell(
            &json!({"event": "put", "from": from, "id": id, "type": kind, "function": function,
                "replaces": replaces, "file": file, "error": error}),
            &text,
        );
        kept.map(drop)
    }

    fn on_notify(&mut self, notification: NotifyRequest) -> Result<(), Refusal> {
        let (id, from) = (notification.unique_identifier.to_string(), self.from);
        let (mut changed, mut said) = (Vec::new(), Vec::new());
        for attribute in notification.attributes.iter().flatten() {
            let shown = items::shown(attribute, self.version, &self.shared.names);
            let (name, value) = shown.map_err(|failure| {
                Refusal::new(ResultReason::InvalidAttributeValue, failure.said().1)
            })?;
            said.push(format!("{name}: {}", items::in_a_line(&value)));
            changed.push(json!({"name": name, "value": value}));
        }
        let deleted = notification.deleted_attributes.iter();
        let deleted: Vec<String> = deleted.map(name_of).collect();
        said.extend(deleted.iter().map(|name| format!("{name} deleted")));
        self.shared.tell(
            &json!({"event": "notify", "from": from, "id": id, "attributes": changed,
                "deleted": deleted}),
            &format!("{from}  Notify {id}: {}", said.join("; ")),
        );
        Ok(())
    }

    fn on_query(
        &mut self,
        query: QueryRequest,
        version: Version,
    ) -> Result<QueryResponse, Refusal> {
        let from = self.from;
        self.shared.tell(
            &json!({"event": "query", "from": from}),
            &format!("{from}  Query"),
        );
        Ok(default_query(&query, version))
    }

    fn on_message_extensions(
        &mut self,
        operation: Enumerated<Operation>,
        extensions: &[MessageExtension],
        _: Version,
    ) -> Result<Vec<MessageExtension>, Refusal> {
        let (from, operation) = (self.from, operation.to_string());
        for extension in extensions {
            let (vendor, critical) = (
                &extension.vendor_identification,
                extension.criticality_indicator,
            );
            let end = if critical { ", critical: refused" } else { "" };
            self.shared.tell(
                &json!({"event": "message_extension", "from": from, "operation": operation,
                    "vendor": vendor, "critical": critical}),
                &format!("{from}  a Message Extension of {vendor} in {operation}{end}"),
            );
        }
        default_message_extensions(extensions)
    }
}

/// The name of an attribute that was deleted.
fn name_of(reference: &AttributeReference) -> String {
    match reference {
        AttributeReference::Standard(tag) => {
            (tag.known()).map_or_else(|| tag.to_string(), |tag| tag.name().into())
        }
        AttributeReference::Vendor {
            vendor_identification,
            attribute_name,
        } => format!("{vendor_identification}:{attribute_name}"),
    }
}

/// Writes the object, with all that came with it, in a new file of the folder.
fn keep(
    folder: &Path,
    id: &str,
    put: &PutRequest,
    version: Version,
    names: &Naming,
) -> Result<String, Failure> {
    let fields = put.encode(version);
    let fields = fields.map_err(|error| Failure::Other(error.to_string(), None))?;
    let item = Ttlv::structure(Tag::RequestPayload, fields);
    let text = items::write(&item, Encoding::Json, names)?;
    let name = file_name(id);
    // One of the same name is of an earlier Put, and is kept too.
    let mut path = folder.join(format!("{name}.json"));
    for number in 2.. {
        if path.symlink_metadata().is_err() {
            break;
        }
        path = folder.join(format!("{name}.{number}.json"));
    }
    let path = path.display().to_string();
    fill(owner_file(&path)?, &path, &text)?;
    Ok(path)
}

/// The identifier as the name of a file: the server chose it, and it may have
/// what leads to another folder.
fn file_name(id: &str) -> String {
    let safe = |c: char| match c.is_ascii_alphanumeric() || "-_.".contains(c) {
        true => c,
        false => '_',
    };
    let name: String = id.chars().take(100).map(safe).collect();
    match name.trim_start_matches('.') {
        "" => "object".into(),
        name => name.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::file_name;

    #[test]
    fn an_identifier_does_not_lead_out_of_the_folder() {
        for (id, name) in [
            ("3f6c-a_1.b", "3f6c-a_1.b"),
            ("../../etc/passwd", "_.._etc_passwd"),
            ("a/b\\c:d\n", "a_b_c_d_"),
            ("..", "object"),
            ("", "object"),
            ("clé", "cl_"),
        ] {
            assert_eq!(file_name(id), name);
        }
        assert_eq!(file_name(&"a".repeat(300)).len(), 100);
    }
}
