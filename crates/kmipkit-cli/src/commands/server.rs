//! What the server is, the connection to it, and this program.

use std::time::Instant;

use kmipkit::codec::Naming;
use kmipkit::protocol::operations::{Payload, QueryRequest};
use kmipkit::spec::{Enumeration, QueryFunction, Tag};
use kmipkit::ttlv::Ttlv;
use kmipkit::{Client, profiles};
use serde_json::{Value, json};

use super::DRY_RUN;
use crate::args::{Args, Command, Flag, Run, command, flag};
use crate::connection::Settings;
use crate::{Done, Failure, items, one_line};

const ALL: Flag = flag(
    "all",
    "",
    "Everything the server says of itself (each function of Query), and not only the usual.",
);
const OFFLINE: Flag = flag(
    "offline",
    "",
    "Do not connect: look only at the settings, the files of TLS and the key of the client.",
);

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "info",
        "",
        &[ALL],
        "What the server is: its KMIP versions, vendor, product, operations and the profile KMIPKit has for it.",
        "kmipkit info --host kms.example.com --ca ca.pem",
        Run::Client(|args, client, _| {
            let names = Settings::read(args)?.names()?;
            let (json, text) = info(client, args.on("all").then_some(&names))?;
            Ok(Done::ok(json, text))
        }),
    ),
    command(
        "config check",
        "",
        &[OFFLINE],
        "Where each setting of the connection comes from (flag, variable, file), then connects and says what it found, or what to check.",
        "kmipkit config check --server prod",
        Run::Settings(config_check),
    ),
    command(
        "server ping",
        "",
        &[],
        "Asks the server only whether it answers (Ping, from KMIP 2.1 on), and says in how long.",
        "kmipkit server ping",
        Run::Client(|_, client, _| ping(client)),
    ),
    command(
        "server log",
        "MESSAGE",
        &[DRY_RUN],
        "Writes a message in the log of the server (Log): that a work begins, or who did it and why.",
        "kmipkit server log \"rotation of 2027 begins, ticket 4711\"",
        Run::Client(log),
    ),
    command(
        "fips-state",
        "",
        &[],
        "Whether OpenSSL's FIPS module is in use by this program, with this configuration of OpenSSL, and which version. It is a fact, not a certificate. Needs no server.",
        "kmipkit fips-state --json",
        Run::Offline(|_| Ok(fips_state())),
    ),
    command(
        "completions",
        "SHELL",
        &[],
        "A completion script for bash, zsh, fish or powershell, on standard output.",
        "kmipkit completions bash > ~/.local/share/bash-completion/completions/kmipkit",
        Run::Offline(crate::completions::completions),
    ),
];

/// `fips-state`: what OpenSSL says of its FIPS module.
fn fips_state() -> Done {
    let state = kmipkit::fips_state();
    let yes = |answer| if answer { "yes" } else { "no" };
    let module = match (&state.provider_name, &state.provider_version) {
        (Some(name), Some(version)) => format!("yes, {name} {version}"),
        _ => yes(state.provider_loaded).into(),
    };
    Done::ok(
        json!({"in_use": state.in_use, "openssl_version": state.openssl_version,
            "fips_by_default": state.fips_by_default, "provider_loaded": state.provider_loaded,
            "provider_name": state.provider_name, "provider_version": state.provider_version}),
        format!(
            "FIPS module in use: {}\nOpenSSL: {}\nfips=yes in the default properties: {}\n\
             provider \"fips\" loaded: {module}\n",
            yes(state.in_use),
            state.openssl_version,
            yes(state.fips_by_default),
        ),
    )
}

fn ping(client: &mut Client) -> Result<Done, Failure> {
    let asked = Instant::now();
    client.ping().send()?;
    let took = u64::try_from(asked.elapsed().as_millis()).unwrap_or(u64::MAX);
    let version = client.version().to_string();
    Ok(Done::ok(
        json!({"answers": true, "version": version, "milliseconds": took}),
        format!("it answers, over KMIP {version}, in {took} ms\n"),
    ))
}

fn log(
    args: &Args,
    client: &mut Client,
    _: Option<&kmipkit_agility::Guard>,
) -> Result<Done, Failure> {
    let message = args.operand()?;
    client.log(message).send()?;
    Ok(Done::ok(
        json!({"logged": message}),
        format!("logged: {}\n", one_line(message)),
    ))
}

/// All that Query says: the fields of its answers, by their names, and the
/// functions it does not answer, or not as KMIP says. Each function goes in a request of its own: one
/// the server does not know does not hide the others.
fn all(client: &mut Client, names: &Naming) -> Result<(Value, Vec<&'static str>), Failure> {
    let version = client.version();
    let (mut fields, mut silent) = (Vec::new(), Vec::new());
    for function in QueryFunction::ENTRIES {
        if !function.versions.contains(version) {
            continue;
        }
        let request = QueryRequest {
            query_functions: vec![function.item.into()],
            object_groups: None,
        };
        match client.send(&request) {
            Ok(answer) => {
                let said = answer.encode(version);
                let said = said.map_err(|error| Failure::Other(error.to_string(), None))?;
                // A server may say something, as who it is, in several.
                for field in said {
                    if !fields.contains(&field) {
                        fields.push(field);
                    }
                }
            }
            Err(error) if error.is_connection_failure() => return Err(error.into()),
            Err(_) => silent.push(function.name),
        }
    }
    let fields = Ttlv::structure(Tag::ResponsePayload, fields);
    Ok((items::shown_value(&fields, names), silent))
}

/// `info`: the answers to Discover Versions and Query; to all of Query if it is
/// given how to name the items of a vendor.
fn info(client: &mut Client, names: Option<&Naming>) -> Result<(Value, String), Failure> {
    let versions: Vec<String> = client
        .discover_versions()
        .send()?
        .protocol_versions
        .iter()
        .map(|version| format!("{}.{}", version.major, version.minor))
        .collect();
    let answer = client
        .query([
            QueryFunction::QueryOperations,
            QueryFunction::QueryObjects,
            QueryFunction::QueryServerInformation,
        ])
        .send()?;
    let detected = profiles::identify(&answer);
    let profile = detected
        .profile()
        .or(detected.nearest)
        .map(|profile| profile.to_string());
    let operations: Vec<String> = answer.operations.iter().map(ToString::to_string).collect();
    let objects: Vec<String> = answer
        .object_types
        .iter()
        .map(ToString::to_string)
        .collect();
    let (all, silent) = names.map(|names| all(client, names)).transpose()?.unzip();
    let json = json!({"versions": versions, "version": client.version().to_string(),
        "vendor": detected.vendor_identification, "server_name": detected.server_name,
        "product_name": detected.product_name, "server_version": detected.server_version,
        "operations": operations, "object_types": objects, "profile": profile,
        "profile_exact": detected.profile().is_some(), "all": all, "not_answered": silent});
    let mut text = format!(
        "server: {detected}\nKMIP versions: {} (this connection: {})\noperations: {}\nobject types: {}\nprofile: {}\n",
        versions.join(", "),
        client.version(),
        operations.join(", "),
        objects.join(", "),
        match (detected.profile(), &profile) {
            (Some(_), Some(profile)) => format!("{profile} (--profile \"{profile}\")"),
            (None, Some(profile)) =>
                format!("none for this version; the nearest is {profile}, to try with care"),
            _ => "none: standard KMIP".into(),
        }
    );
    // What is above is not said twice.
    let above = [Tag::Operation, Tag::ObjectType, Tag::VendorIdentification];
    for (name, value) in all.iter().filter_map(Value::as_object).flatten() {
        if above.iter().all(|tag| tag.name() != name) {
            text.push_str(&format!("{name}: {}\n", items::in_a_line(value)));
        }
    }
    if let Some(silent) = silent.filter(|silent| !silent.is_empty()) {
        text.push_str(&format!("not answered: {}\n", silent.join(", ")));
    }
    Ok((json, text))
}

fn config_check(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (described, mut text) = settings.describe();
    let found = if args.on("offline") {
        settings.check(args).map(|()| None)
    } else {
        settings.connect(args).and_then(|(mut client, _)| {
            let tls = client.tls_details();
            info(&mut client, None).map(|found| Some((tls, found)))
        })
    };
    match found {
        Ok(None) => {
            text.push_str("nothing wrong is seen in the settings; the server was not asked.\n");
            Ok(Done::ok(
                json!({"ok": true, "settings": described, "tls": null, "server": null}),
                text,
            ))
        }
        Ok(Some((tls, (server, about)))) => {
            text.push_str("connected.\n");
            let tls = tls.map(|tls| {
                let agreed = [&tls.cipher_suite, &tls.group].into_iter().flatten();
                let agreed = agreed.fold(tls.version.clone(), |all, one| format!("{all}, {one}"));
                text.push_str(&format!("TLS: {agreed}\n"));
                json!({"version": tls.version, "cipher_suite": tls.cipher_suite, "group": tls.group})
            });
            text.push_str(&about);
            Ok(Done::ok(
                json!({"ok": true, "settings": described, "tls": tls, "server": server}),
                text,
            ))
        }
        Err(failure) => {
            let (kind, message, hint) = match failure {
                Failure::Usage(message) => ("usage".to_string(), message, None),
                Failure::Other(message, hint) => ("failed".to_string(), message, hint),
                Failure::Kmip(error) => {
                    let ours = error.is_connection_failure().then_some(
                        "check --host and --port, that the server runs, and the TLS files: --ca for its \
                         certificate, --cert and --key if it asks for a client certificate, --server-name \
                         if its certificate has another name",
                    );
                    let hint = match (error.hint(), ours) {
                        (Some(hint), Some(ours)) => Some(format!("{hint}; {ours}")),
                        (Some(hint), None) => Some(hint.to_string()),
                        (None, ours) => ours.map(str::to_string),
                    };
                    (error.kind().to_string(), error.to_string(), hint)
                }
            };
            text.push_str(&format!("not connected: ({kind}) {message}\n"));
            if let Some(hint) = &hint {
                text.push_str(&format!("hint: {hint}\n"));
            }
            Ok(Done {
                json: json!({"ok": false, "settings": described, "error": {"kind": kind, "message": message, "hint": hint}}),
                text,
                code: crate::FAILED,
            })
        }
    }
}
