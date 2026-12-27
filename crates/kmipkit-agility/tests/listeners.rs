//! What a listener that panics leaves: a line in the log, in the words of
//! every language, and nothing else.

mod common;

use std::sync::Mutex;

use common::{folder, write};
use kmipkit::Version;
use kmipkit::client::Verdict;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage};
use kmipkit::spec::{CryptographicAlgorithm, Enumeration, Operation, Tag};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_agility::{ChangeKind, Mode, Source, Store};

struct Lines(Mutex<Vec<String>>);

static LINES: Lines = Lines(Mutex::new(Vec::new()));

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if record.level() == log::Level::Error {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

#[test]
fn a_listener_that_panics_is_said_in_the_log_and_stops_nothing() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Error);
    let folder = folder("listeners");
    write(
        &folder,
        "payments",
        &common::policy("payments", "DES", "AES"),
    );
    let store = Store::builder(Source::folder(&folder)).build();
    let guard = store.guard(Mode::Warn).unwrap();

    guard.on_finding(|_| panic!("the audit has a defect"));
    let des = Ttlv::structure(
        Tag::Attributes,
        vec![Ttlv::new(
            Tag::CryptographicAlgorithm,
            Value::Enumeration(CryptographicAlgorithm::Des.value()),
        )],
    );
    let create = RequestMessage::new(
        Version::V2_1,
        vec![RequestBatchItem::new(Operation::Create, vec![des])],
    );
    assert!(!matches!(guard.decide(&create), Verdict::Refuse(_)));

    store.on_change(|_| panic!("the audit has a defect"));
    write(
        &folder,
        "payments",
        &common::policy("payments", "3DES", "AES"),
    );
    let changes = store.refresh();
    assert_eq!(changes[0].kind, ChangeKind::Applied);

    assert_eq!(
        *LINES.0.lock().unwrap(),
        [
            "a listener of findings failed; the request goes on",
            "a listener of changes failed; the store goes on",
        ]
    );

    // Taken away, neither is called: there is no other line.
    guard.clear_listener();
    store.clear_listener();
    assert!(!matches!(guard.decide(&create), Verdict::Refuse(_)));
    write(
        &folder,
        "payments",
        &common::policy("payments", "DES", "AES"),
    );
    assert_eq!(store.refresh()[0].kind, ChangeKind::Applied);
    assert_eq!(LINES.0.lock().unwrap().len(), 2);
}
