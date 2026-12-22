//! The player against the replay double, over TLS on the loopback
//! interface: a server that answers what the case says passes it, and one
//! that answers anything else fails it at that item (`docs/oasis-player.md`).

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use kmipkit::spec::Tag;
use kmipkit::transport::listener::{Connection, Listener, ListenerConfig};
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit::transport::{Error, Responder};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_oasis_player::{Case, case_files, play, replay};

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/oasis")
}

/// The 49 mandatory cases of KMIP 2.1 a server of stage 1 must pass: those
/// of the profiles Baseline, Symmetric Key Lifecycle, Symmetric Key Foundry
/// and Basic Cryptographic.
fn stage_1() -> Vec<PathBuf> {
    let folder = vectors().join("2.1/kmip-profiles-v2.1-os/test-cases/kmip-v2.1/mandatory");
    let mut files = case_files(&folder).unwrap();
    files.retain(|file| {
        let name = file.file_name().unwrap().to_str().unwrap();
        ["BL-M-", "SKLC-M-", "SKFF-M-", "CS-BC-M-"]
            .iter()
            .any(|profile| name.starts_with(profile))
    });
    assert_eq!(files.len(), 49);
    files
}

/// What a double does to each response before it sends it.
type Change = Box<dyn FnMut(&mut Ttlv) + Send>;

/// The connection of a double, which changes its responses on the way out.
struct Changing<'a>(&'a mut Connection, &'a mut Change);

impl Responder for Changing<'_> {
    fn receive(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.0.receive()
    }

    fn reply(&mut self, response: &[u8]) -> Result<(), Error> {
        let mut response = ttlv::decode(response).unwrap();
        (self.1)(&mut response);
        self.0.reply(&ttlv::encode(&response).unwrap())
    }
}

/// A replay double on a port of the loopback interface: it answers the
/// first connection with the first case, the second with the second...
struct Double {
    port: u16,
    certificates: certificates::Certificates,
    /// Ends after the last case, with what `replay` said of each that was
    /// not played as the case says.
    serving: JoinHandle<Vec<String>>,
}

impl Double {
    fn start(cases: Arc<Vec<Case>>, mut change: Change) -> Double {
        let certificates = certificates::Certificates::new();
        let config = ListenerConfig::new()
            .identity_pem(
                certificates.server.certificate_pem(),
                certificates.server.key_pem(),
            )
            .ca_pem(certificates.authority.certificate_pem());
        let listener = Listener::bind("127.0.0.1:0", &config).unwrap();
        let port = listener.local_addr().unwrap().port();
        let serving = thread::spawn(move || {
            let mut complaints = Vec::new();
            for case in cases.iter() {
                let mut connection = listener.accept().unwrap();
                if let Err(error) = replay(case, &mut Changing(&mut connection, &mut change)) {
                    complaints.push(format!("{}: {error}", case.name));
                }
            }
            complaints
        });
        Double {
            port,
            certificates,
            serving,
        }
    }

    fn tls(&self) -> TlsConfig {
        self.certificates.config()
    }

    fn play(&self, case: &Case) -> Result<(), String> {
        let mut server = TlsTransport::connect("localhost", self.port, &self.tls()).unwrap();
        play(case, &mut server)
    }
}

/// The files the player cannot read: a part of the error, and the cases.
/// They are the three names the cases use that KMIP does not define, which
/// the library's XML decoder refuses (the known deviations of
/// `docs/testing.md`), and no other.
const NOT_READ: [(&str, &[&str]); 3] = [
    (
        "write \"C_Initialize\" in hexadecimal",
        &["PKCS11-M-1-20", "PKCS11-M-1-21", "PKCS11-M-1-30"],
    ),
    (
        "unknown mask bit \"ContentCommitment\"",
        &[
            "TC-CERTATTR-1-20",
            "TC-CERTATTR-1-21",
            "TC-CERTATTR-1-30",
            "TC-PKCS12-1-20",
            "TC-PKCS12-1-21",
            "TC-PKCS12-1-30",
            "TC-PKCS12-3-30",
        ],
    ),
    (
        "unknown value \"NotAuthorized\"",
        &[
            "TC-DLOGIN-2-20",
            "TC-DLOGIN-2-21",
            "TC-DLOGIN-5-21",
            "TC-DLOGIN-7-21",
            "TC-DLOGIN-9-21",
            "TC-DLOGIN-11-21",
            "TC-DLOGIN-13-21",
        ],
    ),
];

#[test]
fn every_case_is_read_or_is_listed_with_its_reason() {
    let files = case_files(&vectors()).unwrap();
    assert_eq!(files.len(), 609);
    let mut listed: Vec<(&str, &str)> = NOT_READ
        .iter()
        .flat_map(|(why, cases)| cases.iter().map(move |case| (*case, *why)))
        .collect();
    for file in &files {
        let name = file.file_stem().unwrap().to_str().unwrap();
        let Err(error) = Case::load(file) else {
            continue;
        };
        let known = listed
            .iter()
            .position(|(case, why)| *case == name && error.contains(why));
        let known = known.unwrap_or_else(|| panic!("{name} is not read: {error}"));
        listed.remove(known);
    }
    assert!(listed.is_empty(), "read now, and still listed: {listed:?}");
}

#[test]
fn the_double_passes_every_case() {
    let files = case_files(&vectors()).unwrap();
    let cases: Vec<Case> = files.iter().filter_map(|f| Case::load(f).ok()).collect();
    let cases = Arc::new(cases);
    let double = Double::start(cases.clone(), Box::new(|_| {}));
    let failed: Vec<String> = cases
        .iter()
        .filter_map(|case| Some(format!("{}: {}", case.name, double.play(case).err()?)))
        .collect();
    assert!(failed.is_empty(), "failed:\n{}", failed.join("\n"));
    // The requests were the cases' too.
    assert_eq!(double.serving.join().unwrap(), Vec::<String>::new());

    for file in stage_1() {
        let name = file.file_stem().unwrap().to_str().unwrap();
        assert!(cases.iter().any(|case| case.name == name), "{name}");
    }
    println!("{} cases played and passed", cases.len());
}

/// The first item with each of `tags` in turn, from `tree` down.
fn item<'a>(tree: &'a mut Ttlv, tags: &[Tag]) -> &'a mut Ttlv {
    tags.iter().fold(tree, |item, tag| {
        let Value::Structure(children) = &mut item.value else {
            panic!("{tag:?} is not in a structure");
        };
        children.iter_mut().find(|child| child.tag == *tag).unwrap()
    })
}

/// Plays BL-M-1-21 against a double that changes its response to the
/// request `step` (from 1).
fn play_changed(step: usize, change: fn(&mut Ttlv)) -> Result<(), String> {
    let file = stage_1().into_iter().find(|f| f.ends_with("BL-M-1-21.txt"));
    let cases = Arc::new(vec![Case::load(&file.unwrap()).unwrap()]);
    let mut count = 0;
    let change: Change = Box::new(move |response| {
        count += 1;
        if count == step {
            change(response);
        }
    });
    let double = Double::start(cases.clone(), change);
    let result = double.play(&cases[0]);
    assert_eq!(double.serving.join().unwrap(), Vec::<String>::new());
    result
}

#[test]
fn a_changed_response_fails_and_says_where() {
    const PAYLOAD: [Tag; 2] = [Tag::BatchItem, Tag::ResponsePayload];
    assert_eq!(play_changed(2, |_| {}), Ok(()));

    // Register is refused.
    let refused = play_changed(2, |response| {
        item(response, &[Tag::BatchItem, Tag::ResultStatus]).value = Value::Enumeration(1);
    });
    assert_eq!(
        refused.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResultStatus: \
         expected Enumeration(Success), got Enumeration(OperationFailed)"
    );

    // Locate finds another object than the one Register made.
    let another = play_changed(3, |response| {
        let found = item(response, &[PAYLOAD[0], PAYLOAD[1], Tag::UniqueIdentifier]);
        found.value = Value::TextString("another".into());
    });
    let another = another.unwrap_err();
    assert!(
        another.starts_with(
            "step 3: ResponseMessage/BatchItem/ResponsePayload/UniqueIdentifier: \
             expected $UNIQUE_IDENTIFIER_0, which was TextString(\"unique_identifier_0-"
        ) && another.ends_with("got TextString(\"another\")"),
        "{another}"
    );

    // Get returns another key.
    let another = play_changed(4, |response| {
        let key = [
            Tag::SymmetricKey,
            Tag::KeyBlock,
            Tag::KeyValue,
            Tag::KeyMaterial,
        ];
        item(response, &[&PAYLOAD[..], &key[..]].concat()).value = Value::ByteString(vec![1]);
    });
    assert_eq!(
        another.unwrap_err(),
        "step 4: ResponseMessage/BatchItem/ResponsePayload/SymmetricKey/KeyBlock/KeyValue/\
         KeyMaterial: expected ByteString(0123456789ABCDEF0123456789ABCDEF), got ByteString(01)"
    );

    // An item is missing, and an item is there that the case has not.
    let missing = play_changed(2, |response| {
        let Value::Structure(items) = &mut item(response, &PAYLOAD).value else {
            panic!("the payload is a structure");
        };
        items.clear();
    });
    assert_eq!(
        missing.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResponsePayload/UniqueIdentifier: missing"
    );
    let added = play_changed(2, |response| {
        let Value::Structure(items) = &mut item(response, &PAYLOAD).value else {
            panic!("the payload is a structure");
        };
        items.push(Ttlv::new(Tag::ObjectType, Value::Enumeration(2)));
    });
    assert_eq!(
        added.unwrap_err(),
        "step 2: ResponseMessage/BatchItem/ResponsePayload/ObjectType: not in the case"
    );
}
