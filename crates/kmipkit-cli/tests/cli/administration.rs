//! `kmipkit constraints`, `defaults`, `session`, `user`, `group`, `credential` and
//! `async`.

use super::*;
use fake::administration::{DATA, Later};
use kmipkit::protocol::credential::Credential;
use kmipkit::protocol::operations::{
    CreateCredentialRequest, CreateUserRequest, DelegatedLoginRequest, LeaseTime, LoginRequest,
    LogoutRequest, Payload,
};
use kmipkit::ttlv::Ttlv;
use serde_json::json;

/// The payload of the last request of this operation that the server had.
fn sent(lab: &Lab, operation: Operation) -> Option<Vec<Ttlv>> {
    let state = lab.server.state.lock().unwrap();
    let mut items = state
        .received
        .iter()
        .flat_map(|message| &message.batch_items);
    let last = items.rfind(|item| item.operation == operation);
    last.map(|item| item.payload.clone())
}

fn changes(lab: &Lab) -> usize {
    let state = lab.server.state.lock().unwrap();
    state.settings.as_ref().unwrap().changes
}

#[test]
fn the_constraints_and_the_defaults_are_read_kept_and_replaced() {
    for (what, now, first) in [
        (
            "constraints",
            "Symmetric Key  \n",
            json!([{"object_types": ["Symmetric Key"], "groups": [], "attributes": []}]),
        ),
        (
            "defaults",
            "Symmetric Key  Cryptographic Length: 192; Contact Information: hunter2\n",
            json!([{"object_types": ["Symmetric Key"], "groups": [], "attributes": [
                {"name": "Cryptographic Length", "value": 192},
                {"name": "Contact Information", "value": "hunter2"}]}]),
        ),
    ] {
        let lab = Lab::new(&format!("administration-{what}"));
        assert_eq!(
            lab.run(&["constraints", "get"]).code,
            1,
            "it has none of it"
        );
        lab.server.state.lock().unwrap().settings = Some(fake::Settings::some());
        assert_eq!(lab.run(&[what, "get"]).out, now);
        let file = lab.path("before.json");
        let got = lab.ok(&[what, "get", "--out", &file, "--json"]);
        assert_eq!(got, json!({what: first, "file": file}));

        // Asks, says what it changes, and does nothing without a yes.
        let asked = lab.run(&[what, "set", "--none"]);
        assert_eq!((asked.code, changes(&lab)), (2, 0), "{}", asked.err);
        assert!(
            asked
                .err
                .contains(&format!("the {what} of the whole server"))
        );
        assert!(
            asked.err.contains(&format!("Now:\n{now}After it:\nnone\n")),
            "{}",
            asked.err
        );
        let dry = lab.run(&[what, "set", "--none", "--dry-run"]);
        assert_eq!((dry.code, changes(&lab)), (0, 0), "{}", dry.err);
        assert!(dry.out.starts_with("not sent, as this is a dry run: Set "));

        let none = lab.ok(&[what, "set", "--none", "--yes", "--json"]);
        assert_eq!(none, json!({ what: [] }));
        assert_eq!(lab.run(&[what, "get"]).out, "none\n");
        // The file puts back what there was.
        let back = lab.ok(&[what, "set", &file, "--yes", "--json"]);
        assert_eq!(back, json!({ what: first }));
        assert_eq!(lab.run(&[what, "get"]).out, now);
        let state = lab.server.state.lock().unwrap();
        assert!(state.settings.as_ref().unwrap().kept());
        drop(state);

        let other = lab.path("other.json");
        std::fs::write(
            &other,
            r#"{"tag": "Comment", "type": "TextString", "value": "a"}"#,
        )
        .unwrap();
        for wrong in [
            &[what, "set", "--yes"][..],
            &[what, "set", &file, "--none", "--yes"],
            &[what, "set", &other, "--yes"],
        ] {
            assert_eq!(lab.run(wrong).code, 2, "{wrong:?}");
        }
        assert_eq!(changes(&lab), 2);
    }
}

#[test]
fn a_ticket_is_a_file_that_authenticates_and_ends() {
    let lab = Lab::new("session");
    let mut state = lab.server.state.lock().unwrap();
    (state.agrees, state.later) = (true, Some(Vec::new()));
    drop(state);
    let file = lab.path("ticket.json");
    let login = ["session", "login", "--lease", "60", "--requests", "5"];
    // Where it goes is said before the server is asked.
    assert_eq!(lab.run(&login).code, 2);
    assert!(sent(&lab, Operation::Login).is_none());
    let dry = lab.run(&[&login[..], &["--out", &file, "--dry-run"]].concat());
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert!(!std::path::Path::new(&file).exists());

    let made = lab.run(&[&login[..], &["--out", &file, "--json"]].concat());
    assert_eq!(made.code, 0, "{}", made.err);
    let shape = json!({"ticket_type": "Login", "file": file, "credential": null});
    assert_eq!(made.json(), shape);
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    let asked = LoginRequest::decode(&sent(&lab, Operation::Login).unwrap(), Version::V2_1);
    let asked = asked.unwrap();
    assert_eq!(asked.lease_time, Some(LeaseTime::Interval(60)));
    assert_eq!(asked.request_count, Some(5));
    // The ticket of the fake server is 32 times 07.
    let ticket = "07".repeat(32);
    assert!(!made.out.contains(&ticket) && !made.err.contains(&ticket));
    let shown = lab.ok(&["session", "login", "--show", "--json"]);
    assert!(shown["credential"].to_string().contains(&ticket), "{shown}");
    // A file that is there is not written over, and the server is not asked.
    let before = lab.server.state.lock().unwrap().received.len();
    assert_eq!(lab.run(&["session", "login", "--out", &file]).code, 1);
    let state = lab.server.state.lock().unwrap();
    let after = state.received[before..]
        .iter()
        .flat_map(|message| &message.batch_items);
    assert!(
        after
            .map(|item| item.operation)
            .all(|did| did != Operation::Login)
    );
    drop(state);

    assert_eq!(lab.run(&["info", "--credential-file", &file]).code, 0);
    let state = lab.server.state.lock().unwrap();
    let credentials = &state.received.last().unwrap().header.credentials;
    assert!(matches!(credentials.as_slice(), [Credential::Ticket(_)]));
    drop(state);

    let out = lab.ok(&["session", "logout", &file, "--json"]);
    assert_eq!(out, json!({"file": file, "logged_out": true}));
    let ended = LogoutRequest::decode(&sent(&lab, Operation::Logout).unwrap(), Version::V2_1);
    assert_eq!(ended.unwrap().ticket.ticket_value.as_slice(), [7; 32]);
    let none = lab.run(&["session", "logout", &lab.secret("plain", "hunter2")]);
    assert_eq!(none.code, 2);
    assert!(!none.err.contains("hunter2"), "{}", none.err);
}

#[test]
fn a_ticket_for_another_says_what_it_is_for() {
    let lab = Lab::new("delegate");
    lab.server.state.lock().unwrap().later = Some(Vec::new());
    for (version, group) in [(Version::V2_1, "blue"), (Version::V3_0, "group-1")] {
        lab.server.state.lock().unwrap().versions = vec![version];
        let file = lab.path(&format!("ticket-{version}.json"));
        let made = lab.ok(&[
            "session",
            "delegate",
            "--operations",
            "get, get-attributes",
            "--objects",
            "a,b",
            "--group",
            group,
            "--requests",
            "1",
            "--out",
            &file,
            "--json",
        ]);
        assert_eq!(
            made,
            json!({"ticket_type": "Login", "file": file, "credential": null})
        );
        let asked = sent(&lab, Operation::DelegatedLogin).unwrap();
        let asked = DelegatedLoginRequest::decode(&asked, version).unwrap();
        assert_eq!(asked.request_count, Some(1));
        let [right] = asked.rights.rights.as_slice() else {
            panic!("{asked:?}");
        };
        let operations = &right.operations.as_ref().unwrap().operations;
        assert!(operations[0] == Operation::Get && operations[1] == Operation::GetAttributes);
        let objects = &right.objects.as_ref().unwrap().unique_identifiers;
        assert_eq!(objects.len(), 2);
        let groups = &right.object_groups.as_ref().unwrap().groups;
        assert_eq!(groups[0].to_string(), group);
    }
    let out = lab.path("never.json");
    for wrong in [
        &["session", "delegate", "--out", &out][..],
        &["session", "delegate", "--operations", "fly", "--out", &out],
        &["session", "delegate", "--operations", ",", "--out", &out],
        &[
            "session",
            "delegate",
            "--operations",
            "get",
            "--objects",
            ",",
            "--out",
            &out,
        ],
        &[
            "session",
            "delegate",
            "--operations",
            "get",
            "--requests",
            "0",
            "--out",
            &out,
        ],
        &["session", "delegate", "--operations", "get"],
    ] {
        assert_eq!(lab.run(wrong).code, 2, "{wrong:?}");
    }
    assert!(!std::path::Path::new(&out).exists());
}

#[test]
fn a_user_with_what_it_authenticates_with_and_its_group() {
    let lab = Lab::new("users");
    // KMIP 2.1 has no users.
    assert_eq!(
        lab.run(&["user", "create", "--name", "ana", "--yes"]).code,
        1
    );
    let mut state = lab.server.state.lock().unwrap();
    (state.agrees, state.versions) = (true, vec![Version::V3_0]);
    drop(state);
    let asked = lab.run(&["group", "create", "--name", "operators"]);
    assert_eq!(asked.code, 2);
    assert!(
        asked
            .err
            .contains("a group of users of the server: operators"),
        "{}",
        asked.err
    );
    assert!(sent(&lab, Operation::CreateGroup).is_none());
    let group = lab.ok(&["group", "create", "--name", "operators", "--yes", "--json"]);
    assert_eq!(group, json!({"id": "fake-1"}));

    let password = lab.secret("ana.password", "hunter2\n");
    let create = ["credential", "create", &password, "--type", "password"];
    let asked = lab.run(&create);
    assert_eq!(asked.code, 2);
    let dry = lab.run(&[&create[..], &["--dry-run"]].concat());
    assert_eq!(dry.code, 0, "{}", dry.err);
    let made = lab.run(&[&create[..], &["--name", "ana-1", "--yes", "--json"]].concat());
    assert_eq!(made.json(), json!({"id": "fake-2"}), "{}", made.err);
    for ran in [&asked, &dry, &made] {
        assert!(!ran.out.contains("hunter2") && !ran.err.contains("hunter2"));
    }
    let read = |lab: &Lab| {
        let payload = sent(lab, Operation::CreateCredential).unwrap();
        let request = CreateCredentialRequest::decode(&payload, Version::V3_0).unwrap();
        (
            request.credential_type.to_string(),
            request.credential.encode(Version::V3_0).unwrap(),
        )
    };
    let (kind, object) = read(&lab);
    assert_eq!(kind, "Password");
    let field = object.child(Tag::Password).unwrap();
    assert_eq!(
        field.value,
        kmipkit::ttlv::Value::TextString("hunter2".into())
    );

    let certificate = ["credential", "create", &lab.path("client.pem"), "--yes"];
    // Without --type it would have to be an object of KMIP.
    assert_eq!(lab.run(&certificate).code, 2);
    assert_eq!(
        lab.run(&[&certificate[..], &["--type", "certificate"]].concat())
            .code,
        0
    );
    assert_eq!(read(&lab).0, "Certificate");
    let device = r#"{"tag": "DeviceCredential", "value": [
        {"tag": "DeviceSerialNumber", "type": "TextString", "value": "serial-1"}]}"#;
    let device = lab.secret("device.json", device);
    assert_eq!(lab.run(&["credential", "create", &device, "--yes"]).code, 0);
    assert_eq!(read(&lab).0, "Device");
    for wrong in [
        &["credential", "create", &password, "--yes"][..],
        &[
            "credential",
            "create",
            &password,
            "--type",
            "certificate",
            "--yes",
        ],
        &[
            "credential",
            "create",
            &password,
            "--type",
            "device",
            "--yes",
        ],
    ] {
        let ran = lab.run(wrong);
        assert_eq!(ran.code, 2, "{wrong:?}");
        assert!(!ran.err.contains("hunter2"), "{}", ran.err);
    }

    let user = lab.ok(&[
        "user",
        "create",
        "--name",
        "ana",
        "--credential",
        "fake-2",
        "--group",
        "fake-1",
        "--attribute",
        "example:floor=3",
        "--yes",
        "--json",
    ]);
    assert_eq!(user, json!({"id": "fake-5"}));
    let asked = sent(&lab, Operation::CreateUser).unwrap();
    let asked = CreateUserRequest::decode(&asked, Version::V3_0).unwrap();
    let said = format!("{:?}", asked.attributes);
    for part in [
        "ana",
        "CredentialLink",
        "fake-2",
        "GroupLink",
        "fake-1",
        "floor",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let text = lab.run(&["user", "create", "--yes"]);
    assert_eq!(
        (text.code, text.out.as_str()),
        (0, "fake-6\n"),
        "{}",
        text.err
    );
}

#[test]
fn what_is_answered_later_is_listed_waited_for_and_canceled() {
    let lab = Lab::new("async");
    let later = |value: u8, done| Later {
        correlation_value: vec![value, 0xff],
        done,
    };
    lab.server.state.lock().unwrap().later = Some(vec![later(1, false), later(2, true)]);
    let listed = lab.ok(&["async", "list", "--json"]);
    let one = |id, stage| {
        json!({"id": id, "operation": "Decrypt", "stage": stage,
            "submitted": "2001-01-01T00:00:00+00:00"})
    };
    assert_eq!(
        listed,
        json!({"requests": [one("01ff", "Submitted"), one("02ff", "Completed")]})
    );
    let text = lab.run(&["async", "list"]).out;
    assert!(
        text.starts_with("01ff  Decrypt  Submitted  2001-01-01T00:00:00+00:00\n"),
        "{text}"
    );
    assert_eq!(lab.run(&["async", "list", "--ids"]).out, "01ff\n02ff\n");
    assert_eq!(
        lab.ok(&["async", "list", "--ids", "--json"]),
        json!({"ids": ["01ff", "02ff"]})
    );

    // Not yet: another exit status, and no file.
    let file = lab.path("answer.json");
    let poll = ["async", "poll", "01FF", "--out", &file, "--json"];
    let waits = lab.run(&poll);
    assert_eq!(waits.code, 3, "{}", waits.err);
    let shape =
        json!({"id": "01ff", "pending": true, "payload": null, "hidden": true, "file": null});
    assert_eq!(waits.json(), shape);
    assert!(!std::path::Path::new(&file).exists());
    // Nor in the time it is given.
    let waits = lab.run(&["async", "poll", "01ff", "--wait", "1"]);
    assert_eq!((waits.code, &waits.out[..]), (3, "01ff: not finished\n"));
    let done = lab.ok(&["async", "process", "01ff", "--json"]);
    assert_eq!(done, json!({"id": "01ff", "processed": true}));
    let polled = lab.run(&poll);
    assert_eq!(polled.code, 0, "{}", polled.err);
    let shape =
        json!({"id": "01ff", "pending": false, "payload": null, "hidden": true, "file": file});
    assert_eq!(polled.json(), shape);
    #[cfg(unix)]
    assert_eq!(mode(&file), 0o600);
    let data: String = DATA.iter().map(|byte| format!("{byte:02x}")).collect();
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(
        kept.contains("ResponsePayload") && kept.to_lowercase().contains(&data),
        "{kept}"
    );
    // On the screen only with --show.
    let text = lab.run(&["async", "poll", "01ff"]).out;
    assert!(
        text.starts_with("01ff: finished\n") && text.contains("hidden)"),
        "{text}"
    );
    assert!(!text.to_lowercase().contains(&data), "{text}");
    let shown = lab.ok(&["async", "poll", "01ff", "--show", "--json"]);
    assert_eq!(shown["hidden"], false);
    assert!(shown["payload"].to_string().to_lowercase().contains(&data));

    lab.server.state.lock().unwrap().later = Some(vec![later(1, false), later(2, true)]);
    let dry = lab.run(&["async", "cancel", "01ff", "--dry-run"]);
    assert!(
        dry.out
            .starts_with("not sent, as this is a dry run: Cancel\n"),
        "{}",
        dry.out
    );
    let canceled = lab.run_with(&["async", "cancel", "-", "--json"], b"01ff\n02ff\n");
    assert_eq!(canceled.code, 3, "{}", canceled.err);
    assert_eq!(
        canceled.json(),
        json!({"results": [{"id": "01ff", "canceled": true, "result": "Canceled"},
            {"id": "02ff", "canceled": false, "result": "Completed"}]})
    );
    assert_eq!(lab.run(&["async", "list"]).out, "none\n");
    assert_eq!(lab.run(&["async", "poll", "01ff"]).code, 1, "it is gone");
    for wrong in ["", "0", "0g", "clé"] {
        assert_eq!(lab.run(&["async", "poll", wrong]).code, 2, "{wrong}");
    }
}
