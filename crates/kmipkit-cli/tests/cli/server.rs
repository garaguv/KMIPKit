//! `kmipkit info --all`, `config check --offline`, `server` and the settings of
//! the connection that came with them.

use super::*;
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{LogRequest, Payload, ServerInformation};
use serde_json::json;

#[test]
fn info_says_all_that_query_says() {
    let lab = Lab::new("info-all");
    let mut state = lab.server.state.lock().unwrap();
    state.vendor_identification = Some("example".into());
    state.server_information = Some(
        ServerInformation::default()
            .with(|made| made.server_serial_number = Some("serial-1".into())),
    );
    let mut settings = fake::Settings::some();
    settings.refuses = true;
    state.settings = Some(settings);
    drop(state);
    let info = lab.ok(&["info", "--all", "--json"]);
    let said = &info["all"];
    assert_eq!(said["Vendor Identification"], "example");
    assert_eq!(
        said["Server Information"]["Server Serial Number"],
        "serial-1"
    );
    assert_eq!(said["RNG Parameters"]["RNG Algorithm"], "Unspecified");
    assert!(said["Operation"].as_array().unwrap().len() > 5, "{said}");
    // One that is refused does not hide the others, and it is said.
    assert_eq!(info["not_answered"], json!(["Query Defaults Information"]));
    let text = lab.run(&["info", "--all"]).out;
    assert!(
        text.contains("\nServer Information: {\"Server Serial Number\":\"serial-1\"}\n"),
        "{text}"
    );
    assert!(
        text.ends_with("not answered: Query Defaults Information\n"),
        "{text}"
    );
    assert_eq!(text.matches("Create Key Pair").count(), 1, "{text}");
    // Without --all, the keys are there and say nothing.
    let info = lab.ok(&["info", "--json"]);
    assert!(info["all"].is_null() && info["not_answered"].is_null());
    assert_eq!(info.as_object().unwrap().len(), 12, "{info}");
}

#[test]
fn the_settings_are_looked_at_without_a_connection() {
    let lab = Lab::new("offline");
    let connections = &lab.server.connections;
    let check = |more: &[&str]| {
        let mut all = vec!["config", "check", "--offline", "--json"];
        all.extend_from_slice(more);
        lab.run(&all)
    };
    let good = check(&[]);
    assert_eq!(good.code, 0, "{}{}", good.out, good.err);
    let said = good.json();
    assert_eq!(said["ok"], true);
    assert_eq!(said["settings"]["host"]["from"], "flag");
    assert!(said["tls"].is_null() && said["server"].is_null());
    assert_eq!(said.as_object().unwrap().len(), 4);
    let text = lab.run(&["config", "check", "--offline"]).out;
    assert!(text.ends_with("the server was not asked.\n"), "{text}");
    for (more, why) in [
        (&["--groups", "none-such"][..], "--groups none-such"),
        (&["--crl-file", "/no/such/file"], "--crl-file /no/such/file"),
        (&["--retry", "often"], "--retry often"),
        (&["--setting", "mask_names=red"], "--setting mask_names=red"),
        (
            &["--password-file", "/no/such/file"],
            "password-file needs username",
        ),
    ] {
        let wrong = check(more);
        assert_eq!(wrong.code, 1, "{more:?}: {}", wrong.out);
        let message = &wrong.json()["error"]["message"];
        assert!(message.as_str().unwrap().contains(why), "{message}");
    }
    // The key of the client, which only a connection looked at before.
    let (certificate, key) = (lab.path("client.pem"), lab.secret("other.key", "not a key"));
    let port = lab.server.port.to_string();
    let wrong = lab.bare(
        &[
            "config",
            "check",
            "--offline",
            "--host",
            "localhost",
            "--port",
            &port,
            "--cert",
            &certificate,
            "--key",
            &key,
        ],
        &[],
    );
    assert_eq!(wrong.code, 1);
    assert!(wrong.out.contains(&format!("--key {key}")), "{}", wrong.out);
    assert_eq!(connections.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn the_server_is_asked_whether_it_answers_and_told_a_message() {
    let lab = Lab::new("ping");
    // One without the operations says so.
    let refused = lab.run(&["server", "ping"]);
    assert_eq!(refused.code, 1);
    assert!(refused.err.contains("not supported"), "{}", refused.err);

    lab.server.state.lock().unwrap().later = Some(Vec::new());
    let ping = lab.ok(&["server", "ping", "--json"]);
    assert_eq!(ping["answers"], true);
    assert!(ping["version"].is_string() && ping["milliseconds"].is_u64());
    assert_eq!(ping.as_object().unwrap().len(), 3);
    let text = lab.run(&["server", "ping"]).out;
    assert!(text.starts_with("it answers, over KMIP "), "{text}");

    let logged = || {
        let state = lab.server.state.lock().unwrap();
        let items = state
            .received
            .iter()
            .flat_map(|message| &message.batch_items);
        items
            .filter(|item| item.operation == Operation::Log)
            .map(|item| {
                LogRequest::decode(&item.payload, Version::V2_1)
                    .unwrap()
                    .log_message
            })
            .collect::<Vec<_>>()
    };
    let dry = lab.run(&["server", "log", "a work begins", "--dry-run"]);
    assert_eq!((dry.code, logged().len()), (0, 0));
    let log = lab.ok(&["server", "log", "a work begins", "--json"]);
    assert_eq!(log, json!({"logged": "a work begins"}));
    assert_eq!(logged(), ["a work begins"]);
    let log = lab.run(&["server", "log", "one\ntwo"]);
    assert_eq!(log.out, "logged: one\\ntwo\n");
    assert_eq!(lab.run(&["server", "log"]).code, 2);
}

/// The credentials of the last message the server had.
fn credentials(lab: &Lab) -> Vec<Credential> {
    let state = lab.server.state.lock().unwrap();
    let header = &state.received.last().unwrap().header;
    header.credentials.clone()
}

#[test]
fn a_credential_of_a_file_goes_with_every_request() {
    let lab = Lab::new("credential-file");
    let text = r#"<Credential><CredentialType type="Enumeration" value="OneTimePassword"/><CredentialValue><Username type="TextString" value="ana"/><OneTimePassword type="TextString" value="hunter2"/></CredentialValue></Credential>"#;
    let file = lab.secret("otp.xml", text);
    let ran = lab.run(&["info", "--credential-file", &file]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let sent = credentials(&lab);
    assert!(
        matches!(sent.as_slice(), [Credential::OneTimePassword { username, one_time_password, .. }]
        if username == "ana" && one_time_password.as_str() == "hunter2")
    );
    // One that is wrong, which could be a password by itself, is not shown.
    let plain = lab.secret("plain", "hunter2");
    let wrong = lab.run(&["info", "--credential-file", &plain]);
    assert_eq!(wrong.code, 1);
    assert!(wrong.err.contains("not a Credential"), "{}", wrong.err);
    assert!(!wrong.err.contains("hunter2"), "{}", wrong.err);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let open = lab.run(&["info", "--credential-file", &file]);
        assert_eq!(open.code, 1);
        assert!(open.err.contains("chmod 600"), "{}", open.err);
    }
}

#[test]
fn what_the_server_needs_is_said_one_by_one() {
    let lab = Lab::new("setting");
    let tls = lab
        .certificates
        .acceptor(openssl::ssl::SslVersion::TLS1_3)
        .build();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (send, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let stream = tls.accept(stream.unwrap()).unwrap();
            let request = servers::read_request(&mut std::io::BufReader::new(stream));
            send.send(request.unwrap().body).unwrap();
        }
    });
    let sent = |settings: &[&str]| {
        let mut all = vec!["info", "--transport", "json-https"];
        all.extend_from_slice(settings);
        let ran = lab.run_at(port, &all);
        let body = received.recv_timeout(std::time::Duration::from_secs(10));
        String::from_utf8(body.unwrap_or_else(|_| panic!("{}", ran.err))).unwrap()
    };
    assert!(sent(&[]).contains("RequestMessage"));
    let both = [
        "--setting",
        "tag_names=hexadecimal",
        "--setting",
        "structure-types=written",
    ];
    let body = sent(&both);
    assert!(
        body.contains("0x420078") && !body.contains("RequestMessage"),
        "{body}"
    );
    assert!(body.contains("Structure"), "{body}");
    assert!(!sent(&["--setting", "identifier_check=off"]).contains("0x420078"));
}

#[test]
fn a_connection_that_cannot_be_opened_is_tried_again() {
    let lab = Lab::new("retry");
    // Nobody listens there any more. By its number: on Windows each refused try
    // of a name costs seconds.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap();
    let port = closed.port().to_string();
    let tries = |retry: &[&str]| {
        let mut all = vec!["info", "--host", "127.0.0.1", "--port", &port, "--trace"];
        all.extend_from_slice(retry);
        let ran = lab.bare(&all, &[]);
        assert_eq!(ran.code, 1);
        ran.err.matches("kmip: retry ").count()
    };
    assert_eq!(tries(&[]), 0);
    assert_eq!(tries(&["--retry", "2,0"]), 2);
    assert_eq!(tries(&["--retry", "0"]), 0);
}
