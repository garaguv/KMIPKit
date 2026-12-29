//! What the server is, the connection to it, and this program.

use kmipkit::spec::QueryFunction;
use kmipkit::{Client, profiles};
use serde_json::{Value, json};

use crate::args::{Args, Command, Run, command};
use crate::connection::Settings;
use crate::{Done, Failure};

/// Its commands.
pub const COMMANDS: &[Command] = &[
    command(
        "info",
        "",
        &[],
        "What the server is: its KMIP versions, vendor, product, operations and the profile KMIPKit has for it.",
        "kmipkit info --host kms.example.com --ca ca.pem",
        Run::Client(|_, client, _| info(client).map(|(json, text)| Done::ok(json, text))),
    ),
    command(
        "config check",
        "",
        &[],
        "Where each setting of the connection comes from (flag, variable, file), then connects and says what it found, or what to check.",
        "kmipkit config check --server prod",
        Run::Settings(config_check),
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

/// `info`: the answers to Discover Versions and Query.
fn info(client: &mut Client) -> Result<(Value, String), Failure> {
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
    let json = json!({"versions": versions, "version": client.version().to_string(),
        "vendor": detected.vendor_identification, "server_name": detected.server_name,
        "product_name": detected.product_name, "server_version": detected.server_version,
        "operations": operations, "object_types": objects, "profile": profile,
        "profile_exact": detected.profile().is_some()});
    let text = format!(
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
    Ok((json, text))
}

fn config_check(args: &Args, settings: &Settings) -> Result<Done, Failure> {
    let (described, mut text) = settings.describe();
    let found = settings.connect(args).and_then(|(mut client, _)| {
        let tls = client.tls_details();
        info(&mut client).map(|found| (tls, found))
    });
    match found {
        Ok((tls, (server, about))) => {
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
