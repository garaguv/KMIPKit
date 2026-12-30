//! `kmipkit send` and `kmipkit message`: each thing a file may be, what asks,
//! and the secrets that are not on the screen.

use kmipkit::ttlv;

use super::*;
use fake::administration::Later;

/// The key of the tests, and what must not be on any screen.
const SECRET: &str = "0123456789abcdef";
const SECRET_HEX: &str = "30313233343536373839616263646566";

fn write(lab: &Lab, name: &str, text: &str) -> String {
    let path = lab.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn stored_key(lab: &Lab) -> String {
    let file = lab.secret("raw.key", SECRET);
    let made = lab.ok(&["key", "import", &file, "--name", "stored", "--json"]);
    made["id"].as_str().unwrap().to_string()
}

/// A Request Payload with only the identifier of an object.
fn of_object(id: &str) -> String {
    format!(
        r#"{{"tag":"RequestPayload","value":[{{"tag":"UniqueIdentifier","type":"TextString","value":"{id}"}}]}}"#
    )
}

fn no_secret(ran: &Ran) {
    for text in [&ran.out, &ran.err] {
        assert!(
            !text.contains(SECRET) && !text.contains(SECRET_HEX),
            "{text}"
        );
    }
}

#[test]
fn a_payload_is_sent_and_its_answer_told_without_secrets() {
    let lab = Lab::new("send-payload");
    let id = stored_key(&lab);
    let get = write(&lab, "get.json", &of_object(&id));
    let ran = lab.run(&["send", &get, "--operation", "Get"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.starts_with("Get: Success\n"), "{}", ran.out);
    assert!(ran.out.contains("(16 bytes, hidden)"), "{}", ran.out);
    no_secret(&ran);
    let ran = lab.run(&["send", &get, "--operation", "get", "--json"]);
    no_secret(&ran);
    let json = ran.json();
    assert_eq!(json["hidden"], true);
    assert_eq!(json["file"], Value::Null);
    assert_eq!(json["bytes"], Value::Null);
    let answer = &json["answers"][0];
    assert_eq!(answer["operation"], "Get");
    assert_eq!(answer["status"], "Success");
    for name in ["reason", "message", "correlation_value", "payload"] {
        assert_eq!(answer.get(name), Some(&Value::Null), "{name}");
    }

    // Whole where it was asked for, in the encoding of the request or another.
    let shown = lab.run(&["send", &get, "--operation", "Get", "--show"]);
    let payload: Value = serde_json::from_str(&shown.out).unwrap();
    assert_eq!(payload["tag"], "ResponsePayload");
    assert!(shown.out.contains(SECRET_HEX), "{}", shown.out);
    let out = lab.path("answer.xml");
    let ran = lab.run(&[
        "send",
        &get,
        "--operation",
        "Get",
        "--as",
        "xml",
        "--out",
        &out,
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    no_secret(&ran);
    let xml = std::fs::read_to_string(&out).unwrap();
    assert!(xml.starts_with("<ResponsePayload>") && xml.contains(SECRET_HEX));
    #[cfg(unix)]
    assert_eq!(mode(&out), 0o600);
    // Never over a file, and that is known before the server does anything.
    let create = r#"{"tag":"RequestPayload","value":[{"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"},
        {"tag":"Attributes","value":[{"tag":"Name","value":[{"tag":"NameValue","type":"TextString","value":"late"},
        {"tag":"NameType","type":"Enumeration","value":"UninterpretedTextString"}]}]}]}"#;
    let create = write(&lab, "create.json", create);
    let again = lab.run(&["send", &create, "--operation", "Create", "--out", &out]);
    assert_eq!(again.code, 1, "{}", again.out);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), xml);
    let listed = lab.ok(&["key", "list", "--name", "late", "--json"]);
    assert_eq!(listed["keys"], serde_json::json!([]));
    // What fails leaves no file.
    let none = lab.path("none.json");
    let ran = lab.run(&["send", &create, "--operation", "Destroy", "--out", &none]);
    assert_eq!(ran.code, 2, "{}", ran.out);
    assert!(!std::path::Path::new(&none).exists());
}

#[test]
fn a_refusal_is_the_error_of_any_command() {
    let lab = Lab::new("send-refused");
    let get = of_object("no-such-key");
    let ran = lab.run_with(
        &["send", "-", "--operation", "Get", "--json"],
        get.as_bytes(),
    );
    assert_eq!(ran.code, 1);
    let error: Value = serde_json::from_str(&ran.err).unwrap();
    assert_eq!(error["error"]["kind"], "SERVER");
}

#[test]
fn what_may_not_be_undone_asks() {
    let lab = Lab::new("send-asks");
    let id = stored_key(&lab);
    let destroy = write(&lab, "destroy.json", &of_object(&id));
    let ran = lab.run(&["send", &destroy, "--operation", "Destroy"]);
    assert_eq!(ran.code, 2, "{}", ran.out);
    assert!(
        ran.err.contains("Destroy") && ran.err.contains("--yes"),
        "{}",
        ran.err
    );
    // Nobody knows what one of a vendor does.
    let vendor = lab.run(&["send", &destroy, "--operation", "0x80000001"]);
    assert_eq!(vendor.code, 2, "{}", vendor.out);
    let dry = lab.run(&["send", &destroy, "--operation", "Destroy", "--dry-run"]);
    assert_eq!(dry.code, 0, "{}", dry.err);
    assert!(dry.out.contains("not sent, as this is a dry run: Destroy"));
    assert_eq!(
        lab.ok(&["key", "show", &id, "--json"])["state"],
        "Pre-Active"
    );
    // In a dry run not even what changes nothing is sent.
    let dry = lab.run(&["send", &destroy, "--operation", "Get", "--dry-run"]);
    assert!(
        dry.out.contains("not sent, as this is a dry run: Get"),
        "{}",
        dry.out
    );
    let done = lab.run(&["send", &destroy, "--operation", "Destroy", "--yes"]);
    assert_eq!(done.code, 0, "{}", done.err);
    let gone = lab.run(&["send", &destroy, "--operation", "Get"]);
    assert_eq!(gone.code, 1);
}

#[test]
fn an_operation_of_a_vendor_goes_by_its_number() {
    let lab = Lab::new("send-vendor");
    let payload = write(&lab, "vendor.json", &of_object("anything"));
    let args = [
        "send",
        &payload,
        "--operation",
        "0x80000001",
        "--yes",
        "--show",
    ];
    let ran = lab.run(&args);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("anything"), "{}", ran.out);
}

/// A batch: the connection writes the header, and an answer that failed is told
/// with the others.
#[test]
fn a_message_without_header_is_a_batch() {
    let lab = Lab::new("send-batch");
    let id = stored_key(&lab);
    let item = |id: &str| {
        format!(
            "<BatchItem><Operation type=\"Enumeration\" value=\"GetAttributes\"/><RequestPayload>\
             <UniqueIdentifier type=\"TextString\" value=\"{id}\"/></RequestPayload></BatchItem>"
        )
    };
    let message = format!(
        "<RequestMessage>{}{}{}</RequestMessage>",
        item(&id),
        item("no-such-key"),
        item(&id)
    );
    let file = write(&lab, "batch.xml", &message);
    let ran = lab.run(&["send", &file, "--on-error", "continue", "--json"]);
    assert_eq!(ran.code, 1, "{}{}", ran.out, ran.err);
    let json = ran.json();
    let statuses: Vec<&Value> = (json["answers"].as_array().unwrap().iter())
        .map(|answer| &answer["status"])
        .collect();
    assert_eq!(statuses, ["Success", "Operation Failed", "Success"]);
    assert!(json["answers"][1]["reason"].is_string());
    // What is written is the whole message.
    let shown = lab.run(&["send", &file, "--on-error", "continue", "--show"]);
    assert!(shown.out.starts_with("<ResponseMessage>"), "{}", shown.out);
    // One Batch Item alone is one too.
    let one = lab.run_with(&["send", "-"], item(&id).as_bytes());
    assert_eq!(one.code, 0, "{}", one.err);
    assert!(
        one.out.starts_with("Get Attributes: Success\n"),
        "{}",
        one.out
    );
}

/// The answer comes in the encoding of the connection, and is told the same in all: what
/// was done, a refusal, what comes later, and fields and operations of a vendor.
#[test]
fn an_answer_is_told_the_same_in_every_encoding() {
    let lab = Lab::new("send-encodings");
    let create = r#"{"tag":"RequestPayload","value":[
        {"tag":"ObjectType","type":"Enumeration","value":"SymmetricKey"},
        {"tag":"Attributes","value":[
            {"tag":"CryptographicAlgorithm","type":"Enumeration","value":"AES"},
            {"tag":"CryptographicLength","type":"Integer","value":256},
            {"tag":"CryptographicUsageMask","type":"Integer","value":"Encrypt|Decrypt"}]}]}"#;
    let item = format!(
        r#"{{"tag":"BatchItem","value":[{{"tag":"Operation","type":"Enumeration","value":"Create"}},{create}]}}"#
    );
    let poll = r#"{"tag":"RequestPayload","value":[
        {"tag":"AsynchronousCorrelationValue","type":"ByteString","value":"01"}]}"#;
    let vendor = r#"{"tag":"RequestPayload","value":[
        {"tag":"0x54F001","type":"TextString","value":"of a vendor"},
        {"tag":"0x54F002","value":[{"tag":"0x54F003","type":"Enumeration","value":"0x80000002"}]}]}"#;
    let create = write(&lab, "create.json", create);
    let vendor = write(&lab, "vendor.json", vendor);
    let item = write(&lab, "item.json", &item);
    let poll = write(&lab, "poll.json", poll);
    let none = write(&lab, "none.json", &of_object("no-such-key"));
    let told = |transport: &str| -> Vec<(i32, String, String)> {
        let mut server = fake::FakeServer::new(&[Version::V2_1]);
        server.later = Some(vec![Later {
            correlation_value: vec![1],
            done: false,
        }]);
        let reply = servers::Reply::KeepAlive;
        let port = servers::serve_https_as(&lab.certificates, reply, server).0;
        [
            &["send", &create, "--operation", "Create"][..],
            &["send", &create, "--operation", "Create", "--show"],
            &["send", &item, "--json"],
            &["send", &none, "--operation", "Get"],
            &["send", &poll, "--operation", "Poll", "--json"],
            &[
                "send",
                &vendor,
                "--operation",
                "0x80000001",
                "--yes",
                "--show",
            ],
        ]
        .map(|args| {
            let ran = lab.run_at(port, &[args, &["--transport", transport]].concat());
            (ran.code, ran.out, ran.err)
        })
        .into()
    };
    let ttlv = told("ttlv-https");
    let codes: Vec<i32> = ttlv.iter().map(|ran| ran.0).collect();
    assert_eq!(codes, [0, 0, 0, 1, 0, 0], "{ttlv:?}");
    assert!(ttlv[0].1.starts_with("Create: Success\n"), "{ttlv:?}");
    assert!(ttlv[4].1.contains("Operation Pending"), "{ttlv:?}");
    assert!(ttlv[5].1.contains("0x54F003"), "{ttlv:?}");
    for transport in ["json-https", "xml-https"] {
        assert_eq!(told(transport), ttlv, "{transport}");
    }
}

/// What the server answers, and what is wrong in a file, stays on its line.
#[test]
fn an_answer_begins_no_line() {
    let lab = Lab::new("send-lines");
    let item = "<BatchItem><Operation type=\"Enumeration\" value=\"GetAttributes\"/><RequestPayload>\
                <UniqueIdentifier type=\"TextString\" value=\"no&#10;such: Success\"/></RequestPayload></BatchItem>";
    let message = format!("<RequestMessage>{item}{item}</RequestMessage>");
    let ran = lab.run_with(&["send", "-", "--on-error", "continue"], message.as_bytes());
    assert_eq!(ran.code, 1, "{}", ran.err);
    assert!(ran.out.contains("no object no\\nsuch"), "{}", ran.out);
    assert_eq!(ran.out.lines().count(), 2, "{}", ran.out);

    let odd = r#"{"tag":"Odd\nhint: done","type":"Integer","value":1}"#;
    for args in [&["message", "show", "-"][..], &["send", "-"]] {
        let ran = lab.run_with(args, odd.as_bytes());
        assert!(ran.err.contains("Odd\\nhint"), "{}", ran.err);
        assert_eq!(ran.err.lines().count(), 1, "{}", ran.err);
    }
}

#[test]
fn a_message_with_its_header_is_sent_as_it_is() {
    let lab = Lab::new("send-whole");
    let id = stored_key(&lab);
    let message = format!(
        "<RequestMessage><RequestHeader><ProtocolVersion>\
         <ProtocolVersionMajor type=\"Integer\" value=\"2\"/>\
         <ProtocolVersionMinor type=\"Integer\" value=\"1\"/></ProtocolVersion>\
         <ClientCorrelationValue type=\"TextString\" value=\"mine\"/>\
         <BatchCount type=\"Integer\" value=\"1\"/></RequestHeader>\
         <BatchItem><Operation type=\"Enumeration\" value=\"Get\"/><RequestPayload>\
         <UniqueIdentifier type=\"TextString\" value=\"{id}\"/></RequestPayload></BatchItem>\
         </RequestMessage>"
    );
    let xml = write(&lab, "whole.xml", &message);
    let ran = lab.run(&["send", &xml, "--trace"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.err.contains("mine"), "{}", ran.err);
    no_secret(&ran);
    // The same, in TTLV.
    let ttlv = lab.path("whole.ttlv");
    let converted = lab.bare(
        &["message", "convert", &xml, "--as", "ttlv", "--out", &ttlv],
        &[],
    );
    assert_eq!(converted.code, 0, "{}", converted.err);
    let ran = lab.run(&["send", &ttlv, "--as", "json", "--show"]);
    let answer: Value = serde_json::from_str(&ran.out).unwrap();
    assert_eq!(answer["tag"], "ResponseMessage");
    let wrong = lab.run(&["send", &xml, "--on-error", "stop"]);
    assert_eq!(wrong.code, 2, "{}", wrong.err);
}

/// What nobody can read is for who tests a server: it asks.
#[test]
fn bytes_that_are_no_message_ask_first() {
    let lab = Lab::new("send-bytes");
    let file = write(&lab, "noise", "BxBxBxBxBxBx");
    let ran = lab.run(&["send", &file]);
    assert_eq!(ran.code, 2);
    assert!(
        ran.err.contains("no message that can be read"),
        "{}",
        ran.err
    );
}

#[test]
fn what_is_no_request_says_why() {
    let lab = Lab::new("send-wrong");
    let payload = of_object("1");
    for (text, more, why) in [
        (payload.as_str(), &[][..], "needs --operation"),
        (
            payload.as_str(),
            &["--operation", "Explode"],
            "no operation of KMIP",
        ),
        (r#"{"tag":"Name","value":[]}"#, &[], "what is sent is"),
        ("{", &[], "-: "),
        ("", &[], "empty"),
    ] {
        let mut args = vec!["send", "-"];
        args.extend_from_slice(more);
        let ran = lab.run_with(&args, text.as_bytes());
        assert_eq!(ran.code, 2, "{text}: {}", ran.err);
        assert!(ran.err.contains(why), "{text}: {}", ran.err);
    }
}

#[test]
fn a_message_is_shown_and_converted_without_a_server() {
    let lab = Lab::new("message");
    let text = format!(r#"{{"tag":"KeyMaterial","type":"ByteString","value":"{SECRET_HEX}"}}"#);
    let file = lab.secret("item.json", &text);
    let shown = lab.bare(&["message", "show", &file], &[]);
    assert_eq!(shown.code, 0, "{}", shown.err);
    assert!(shown.out.contains("(16 bytes, hidden)"), "{}", shown.out);
    no_secret(&shown);
    let json = lab.bare(&["message", "show", &file, "--json"], &[]);
    no_secret(&json);
    let json = json.json();
    assert_eq!(
        (&json["file"], &json["encoding"]),
        (&Value::from(file.as_str()), &Value::from("json"))
    );
    assert!(json["text"].is_string());

    let asked = lab.bare(&["message", "convert", &file, "--as", "xml"], &[]);
    assert_eq!(asked.code, 2);
    no_secret(&asked);
    let xml = lab.bare(&["message", "convert", &file, "--as", "xml", "--show"], &[]);
    assert!(
        xml.out.contains(SECRET_HEX) && xml.out.starts_with("<KeyMaterial"),
        "{}",
        xml.out
    );
    let out = lab.path("item.ttlv");
    let args = [
        "message", "convert", &file, "--as", "ttlv", "--out", &out, "--json",
    ];
    let ran = lab.bare(&args, &[]);
    no_secret(&ran);
    let json = ran.json();
    assert_eq!(
        (&json["out"], &json["encoding"]),
        (&Value::from(out.as_str()), &Value::from("ttlv"))
    );
    assert_eq!(json["bytes"], 24);
    assert_eq!(json["text"], Value::Null);
    let bytes = std::fs::read(&out).unwrap();
    assert!(ttlv::decode(&bytes).is_ok());
    #[cfg(unix)]
    assert_eq!(mode(&out), 0o600);
}

/// In a dry run the connection asks for its version, and the message of the file is
/// not sent, whatever it asks for.
#[test]
fn a_dry_run_does_not_send_the_question_of_the_versions() {
    let lab = Lab::new("send-dry-discover");
    let item = r#"{"tag":"RequestPayload","value":[]}"#;
    let file = write(&lab, "discover.json", item);
    let send = [
        "send",
        &file,
        "--operation",
        "Discover Versions",
        "--dry-run",
    ];
    let ran = lab.run(&[&send[..], &["--kmip-version", "2.1"]].concat());
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("not sent"), "{}", ran.out);
    assert!(lab.server.state.lock().unwrap().received.is_empty());
    let ran = lab.run(&send);
    assert!(ran.out.contains("not sent"), "{}{}", ran.out, ran.err);
}

/// What changes an object that is there asks too.
#[test]
fn a_change_of_an_object_asks() {
    let lab = Lab::new("send-change");
    let id = stored_key(&lab);
    let payload = write(&lab, "payload.json", &of_object(&id));
    for operation in ["Activate", "AddAttribute"] {
        let ran = lab.run(&["send", &payload, "--operation", operation]);
        assert_eq!(ran.code, 2, "{operation}: {}", ran.out);
        assert!(ran.err.contains("--yes"), "{}", ran.err);
    }
}
