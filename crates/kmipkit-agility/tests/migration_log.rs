//! That a new pair which is not tried says why in the log: in a binary of its own, as
//! there is one logger for each process.

mod keys;

use std::sync::Mutex;

use keys::{active, after, before, connected};
use kmipkit::Version;

struct Lines(Mutex<Vec<String>>);

static LINES: Lines = Lines(Mutex::new(Vec::new()));

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if record.level() == log::Level::Info && record.target() == "kmipkit::agility" {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

#[test]
fn a_pair_that_is_not_tried_says_why() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Info);
    let (mut client, _, guard) = connected(Version::V2_1);
    active(&mut client, &guard, "signing", "k");
    let mut said = || {
        let migrated = guard.migrate(&mut client, "signing", "k");
        assert_eq!(migrated.unwrap().unwrap().problems, []);
        let mut lines = std::mem::take(&mut *LINES.0.lock().unwrap());
        lines.retain(|line| line.contains("without a trial"));
        lines
    };
    guard.set_policy(after());
    assert_eq!(said(), [""; 0]);
    guard.set_policy(before()); // back to ECDSA
    let lines = said();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("parameters to choose"), "{lines:?}");
}
