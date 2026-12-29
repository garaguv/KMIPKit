//! What crypto-agility logs, by the logger of the program: in a binary of its own,
//! as there is one logger for each process.

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
mod serving;

use std::sync::Mutex;

use certificates::Certificates;
use common::{folder, policy, write};
use serving::builder;

struct Lines(Mutex<Vec<(log::Level, String, String)>>);

static LINES: Lines = Lines(Mutex::new(Vec::new()));

impl log::Log for Lines {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let target = record.target().to_string();
        let line = (record.level(), target, record.args().to_string());
        self.0.lock().unwrap().push(line);
    }

    fn flush(&self) {}
}

#[test]
fn common_agility_log_of_the_program() {
    let certificates = Certificates::new();
    let folder = folder("log");
    write(&folder, "payments", &policy("payments", "DES", "AES"));
    write(&folder, "broken", "format: 1\nname: broken\nrules: 7\n");
    let clients = "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n";
    std::fs::write(folder.join("clients.yaml"), clients).unwrap();
    log::set_logger(&LINES).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    drop(builder(&certificates, &folder).start().unwrap());
    log::set_max_level(log::LevelFilter::Off);
    let told = std::mem::take(&mut *LINES.0.lock().unwrap());
    let broken = |(level, target, text): &(log::Level, String, String)| {
        *level == log::Level::Warn && target == "kmipkit::agility" && text.contains("broken.yaml")
    };
    assert!(told.iter().any(broken), "{told:?}");
    drop(builder(&certificates, &folder).start().unwrap());
    assert!(LINES.0.lock().unwrap().is_empty());
}
