//! `certificate import`, `show`, `issue` and `validate`. The renewal is in
//! `main.rs`.

use super::objects::{sent, text};
use super::*;
use fake::authority;
use kmipkit::protocol::operations::{CertifyRequest, RegisterRequest, ValidateRequest};
use kmipkit::spec::{CertificateType, CryptographicAlgorithm, CryptographicUsageMask};
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;
use serde_json::json;

#[test]
fn a_certificate_is_registered_and_shown() {
    let lab = Lab::new("certificate-import");
    let file = lab.path("web.pem");
    let key = authority::key();
    let request = authority::request("web.example.com", &["web.example.com", "10.0.0.1"], &key);
    let mut state = lab.server.state.lock().unwrap();
    state.issues = true;
    drop(state);
    let csr = lab.path("web.csr");
    std::fs::write(&csr, request).unwrap();
    let issued = lab.ok(&["certificate", "issue", "--request", &csr, "--json"]);
    let out = ["--key-format", "pem", "--out", &file, "--json"];
    let export = [&["key", "export", text(&issued["id"])][..], &out].concat();
    assert_eq!(lab.ok(&export)["format"], "X.509");

    let pem = std::fs::read(&file).unwrap();
    let one = X509::from_pem(&pem).unwrap();
    let import = ["certificate", "import", &file, "--name", "web", "--json"];
    let made = lab.ok(&import);
    let id = text(&made["id"]);
    let subject = made["subject"].clone();
    assert!(text(&subject).contains("CN=web.example.com"), "{made}");
    assert_eq!(
        made,
        json!({"id": id, "activated": false, "subject": subject})
    );

    let shown = lab.ok(&["certificate", "show", id, "--json"]);
    let days = |from: &Value, to: &Value| (to.as_i64().unwrap() - from.as_i64().unwrap()) / 86_400;
    assert!(
        days(&shown["not_before"], &shown["not_after"]) >= 364,
        "{shown}"
    );
    assert_eq!(shown["pem"].as_str().unwrap().as_bytes(), pem);
    let digest = one.digest(openssl::hash::MessageDigest::sha256()).unwrap();
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(shown["sha256"], digest.as_str());
    assert_eq!(shown["subject"], subject);
    assert_eq!(shown["names"], json!(["web"]));
    assert_eq!(shown["state"], "Pre-Active");
    let names = shown["alternative_names"].to_string();
    assert!(names.contains("DNS:web.example.com"), "{names}");
    let keys: Vec<&String> = shown.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 14, "{keys:?}");
    for key in ["issuer", "serial_number", "signature_algorithm"] {
        assert!(shown[key].is_string(), "{key}: {shown}");
    }
    assert!(shown["key_algorithm"].is_string() && shown["key_length"].is_number());

    // One line for each thing, with the identifier: also for several.
    let each = lab.run_with(&["certificate", "show", "-"], format!("{id}\n").as_bytes());
    assert_eq!(each.code, 0, "{}", each.err);
    let begins = format!("{id}  ");
    assert!(each.out.lines().all(|line| line.starts_with(&begins)));
    assert!(each.out.contains("Subject: ") && each.out.contains("Until: "));

    let aes = lab.ok(&["key", "create", "--json"]);
    let ran = lab.run(&["certificate", "show", text(&aes["id"])]);
    assert!(
        ran.code == 1 && ran.err.contains("not a certificate"),
        "{}",
        ran.err
    );
    // Several in a file, and none.
    let chain = lab.path("chain.pem");
    std::fs::write(&chain, [&pem[..], &pem].concat()).unwrap();
    let ran = lab.run(&["certificate", "import", &chain]);
    assert!(
        ran.code == 2 && ran.err.contains("has 2 certificates"),
        "{}",
        ran.err
    );
    assert_eq!(lab.run(&["certificate", "import", &csr]).code, 1);
}

#[test]
fn a_certificate_is_issued() {
    let lab = Lab::new("certificate-issue");
    lab.server.state.lock().unwrap().issues = true;
    let pair = lab.ok(&["key", "create", "--algorithm", "rsa", "--json"]);
    let public = text(&pair["public_key"]);
    let subject = "certificate subject cn=web.example.com";
    let made = lab.ok(&[
        "certificate",
        "issue",
        public,
        "--attribute",
        subject,
        "--name",
        "web",
        "--activate",
        "--json",
    ]);
    let id = text(&made["id"]);
    assert_eq!(made, json!({"id": id, "activated": true}));
    let asked: CertifyRequest = sent(&lab, Operation::Certify);
    // KMIP asks for the type when there is no request.
    let has = |tag: Tag| {
        let all = asked.attributes.as_ref().unwrap();
        all.iter().any(|its| its.tag() == tag)
    };
    assert!(has(Tag::CertificateType) && has(Tag::Name));
    let shown = lab.ok(&["certificate", "show", id, "--json"]);
    assert_eq!(shown["subject"], "CN=web.example.com");

    // The request in PEM is sent in DER, with its type.
    let request = authority::request("mail.example.com", &[], &authority::key());
    let request = openssl::x509::X509Req::from_der(&request).unwrap();
    let csr = lab.path("mail.csr");
    std::fs::write(&csr, request.to_pem().unwrap()).unwrap();
    lab.ok(&["certificate", "issue", "--request", &csr, "--json"]);
    let asked: CertifyRequest = sent(&lab, Operation::Certify);
    assert_eq!(asked.certificate_request_value, request.to_der().ok());
    assert_eq!(asked.unique_identifier, None);

    assert_eq!(lab.run(&["certificate", "issue"]).code, 2);
    let both = ["certificate", "issue", public, "--request", &csr];
    assert_eq!(lab.run(&both).code, 2);
    let other = ["certificate", "issue", "--request", &lab.path("ca.pem")];
    assert_eq!(lab.run(&other).code, 1);
    let dry = lab.run(&["certificate", "issue", "--request", &csr, "--dry-run"]);
    assert!(dry.out.contains("dry run: Certify"), "{}", dry.out);
}

#[test]
fn a_chain_is_validated_by_the_server() {
    let lab = Lab::new("certificate-validate");
    lab.server.state.lock().unwrap().keeps = true;
    let ca = lab.path("ca.pem");
    let id = lab.ok(&["certificate", "import", &ca, "--json"])["id"].clone();
    let id = text(&id);
    let validate = |more: &[&str]| {
        lab.run(&[&["certificate", "validate", id, "--certificate", &ca], more].concat())
    };
    let ran = validate(&["--json"]);
    assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    assert_eq!(
        ran.json(),
        json!({"certificates": [id], "files": [ca], "at": null, "validity": "Valid", "valid": true})
    );
    let late = validate(&["--at", "2199-01-01", "--json"]);
    assert_eq!(late.code, 3, "{}", late.err);
    assert_eq!(late.json()["valid"], false);
    let asked: ValidateRequest = sent(&lab, Operation::Validate);
    assert_eq!(asked.certificates.len(), 1);
    assert_eq!(asked.validity_date, Some(7_226_582_400));
    let said = validate(&["--at", "2199-01-01"]).out;
    assert_eq!(said, format!("{id}, {ca}: Invalid\n"));
    assert_eq!(lab.run(&["certificate", "validate"]).code, 2);
    assert_eq!(validate(&["--at", "tomorrow"]).code, 2);
    lab.server.state.lock().unwrap().keeps = false;
    assert_eq!(validate(&[]).code, 1);
}

/// A command to be pasted has no identifier that a shell would read.
#[test]
fn what_is_no_certificate_is_shown_with_a_command_to_paste() {
    let lab = Lab::new("certificate-hint");
    lab.server.state.lock().unwrap().identifiers = "a; reboot ";
    let aes = lab.ok(&["key", "create", "--json"]);
    let ran = lab.run(&["certificate", "show", text(&aes["id"])]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.ends_with("hint: kmipkit key show ID\n"),
        "{}",
        ran.err
    );
}

/// Register requires the usage, the length and the algorithm of a certificate (KMIP
/// 2.1 6.1.43); what --attribute says of them is what is sent.
#[test]
fn what_register_requires_of_a_certificate_is_sent() {
    let lab = Lab::new("certificate-required");
    let ed25519 = PKey::generate_ed25519().unwrap();
    let x25519 = PKey::generate_x25519().unwrap();
    let rsa = authority::key();
    let import = |key: &PKey<Private>, unknown: bool, more: &[&str]| {
        let mut one = X509::builder().unwrap();
        one.set_pubkey(key).unwrap();
        one.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        one.set_not_after(&Asn1Time::days_from_now(9).unwrap())
            .unwrap();
        one.sign(&rsa, MessageDigest::sha256()).unwrap();
        let mut der = one.build().to_der().unwrap();
        if unknown {
            // Ed25519 is 1.3.101.112; this is of nobody.
            let at = der.windows(3).position(|oid| oid == [0x2b, 0x65, 0x70]);
            der[at.unwrap() + 2] = 0x63;
        }
        let file = lab.path("one.der");
        std::fs::write(&file, &der).unwrap();
        lab.ok(&[&["certificate", "import", &file, "--json"], more].concat());
        let asked: RegisterRequest = sent(&lab, Operation::Register);
        (asked.attributes, der.len() as i32)
    };
    let required = |usage, size, algorithm: CryptographicAlgorithm, length| {
        vec![
            Attribute::CryptographicUsageMask(usage),
            Attribute::CertificateType(CertificateType::X509.into()),
            Attribute::CertificateLength(size),
            Attribute::CryptographicAlgorithm(algorithm.into()),
            Attribute::CryptographicLength(length),
        ]
    };
    use CryptographicAlgorithm as A;
    use CryptographicUsageMask as U;
    let (all, size) = import(&rsa, false, &[]);
    let bits = rsa.bits() as i32;
    let algorithm = if rsa.rsa().is_ok() { A::Rsa } else { A::Ec };
    assert_eq!(all, required(U::VERIFY, size, algorithm, bits));
    let (all, size) = import(&ed25519, false, &[]);
    assert_eq!(all, required(U::VERIFY, size, A::Ed25519, 256));

    let own = ["--attribute", "cryptographic usage mask=encrypt"];
    let (all, _) = import(&rsa, false, &own);
    let masks = all
        .iter()
        .filter(|own| own.tag() == Tag::CryptographicUsageMask);
    let masks: Vec<_> = masks.collect();
    assert_eq!(masks, [&Attribute::CryptographicUsageMask(U::ENCRYPT)]);
    assert_eq!(all.len(), 5);

    // One that 1.6.1 registered goes on being registered.
    let (all, size) = import(&ed25519, true, &[]);
    assert_eq!(all, [Attribute::CertificateLength(size)]);

    lab.server.state.lock().unwrap().versions = vec![Version::V3_0];
    let (all, size) = import(&x25519, false, &[]);
    assert_eq!(all, required(U::KEY_AGREEMENT, size, A::X25519, 256));
}
