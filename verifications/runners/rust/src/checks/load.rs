//! How many operations a second the server does, and how long each takes, with
//! the clock of `kmipkit-bench` (docs/performance.md). It says how fast this
//! machine, the network and the server are together, and no check fails for being
//! slow: only for a call that does.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kmipkit::Error;
use kmipkit::client::Client;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::operations::KeyPurpose;
use kmipkit::spec::{QueryFunction, Tag};

use crate::harness::{Area, Checked, Fail, Session};
use crate::kit;
use crate::options;

#[path = "../../../../../crates/kmipkit-bench/src/harness.rs"]
#[allow(dead_code)] // The bench measures more.
mod clock;

// `recorded.rs` runs this too, and measures nothing.
const WARM_UP: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 1 });

/// What the calls of a check use.
struct Key {
    id: Identifier,
    name: String,
    /// How many keys they made, each with its number in its name.
    made: AtomicUsize,
    /// Those they could not destroy.
    left: Mutex<Vec<Identifier>>,
}

/// A call that is made again and again.
type Again = fn(&mut Client, &Key) -> Result<(), Error>;

const OPERATIONS: &[(&str, &str, Again)] = &[
    ("Query", "Server Information", |c, _| {
        c.query([QueryFunction::QueryServerInformation]).send()?;
        Ok(())
    }),
    ("Get", "an AES-256 key", get),
    ("Get Attributes", "its State", |c, key| {
        c.get_attributes(&key.id).attribute(Tag::State).send()?;
        Ok(())
    }),
    ("Locate", "by its name", |c, key| {
        c.locate().name(&key.name).send()?;
        Ok(())
    }),
    ("Encrypt", "1 KB, AES-GCM", |c, key| {
        c.encrypt(&key.id, [7; 1024])
            .parameters(kit::gcm())
            .send()?;
        Ok(())
    }),
    ("Create and Destroy", "an AES-256 key, both", |c, key| {
        let number = key.made.fetch_add(1, Ordering::Relaxed);
        let made = c.create_aes_key(256, KeyPurpose::Encrypt).unwrap();
        let made = made.name(format!("{}-{number}", key.name)).send()?;
        let id = made.unique_identifier;
        c.destroy(&id).send().inspect_err(|_| {
            key.left.lock().unwrap().push(id.clone());
        })?;
        Ok(())
    }),
];

fn get(c: &mut Client, key: &Key) -> Result<(), Error> {
    c.get(&key.id).send()?;
    Ok(())
}

fn connections() -> Vec<usize> {
    let asked = options::list("connections").unwrap_or_else(|| {
        let default = ["1", "4", "16"];
        default.map(String::from).to_vec()
    });
    let number = |text: &String| text.parse().expect("read with the options");
    asked.iter().map(number).collect()
}

pub fn run(s: &mut Session) {
    if !options::asks_suite("load") {
        return;
    }
    let seconds = options::number("duration", 3);
    let connections = connections();
    let names: Vec<&str> = OPERATIONS.iter().map(|(name, ..)| *name).collect();
    let listed: Vec<String> = connections.iter().map(ToString::to_string).collect();
    println!(
        "load: for {seconds} s each, one call after another as fast as they are answered: {} over one \
         connection, and then Get over {} at once. Some {} s in all. The keys it makes are destroyed.",
        names.join(", "),
        listed.join(", "),
        (seconds + WARM_UP.as_secs()) * (OPERATIONS.len() + connections.len()) as u64,
    );
    for &(row, what, call) in OPERATIONS {
        // [load/operation]
        // How many of that operation the server does in a second, one after another over one
        // connection, and how long they take. It fails if one of them does.
        // It makes 6 checks: Query: Server Information | Get: an AES-256 key | Get Attributes: its
        // State | Locate: by its name | and more.
        // No message here: the message is sent thousands of times: a Create and an Activate of the
        // key, and then that operation.
        measure(s, Area::LoadOperations, (row, what), 1, call);
    }
    for number in connections {
        let variant = match number {
            1 => "1 connection".to_string(),
            _ => format!("{number} connections at once"),
        };
        // [load/connections]
        // How many Get the server answers in a second with more connections at once, and how long
        // they take. It fails if one of them does.
        // It makes 3 checks: 1 connection | 4 connections at once | 16 connections at once.
        // No message here: the message is sent thousands of times: a Create and an Activate of the
        // key, and then Get.
        measure(s, Area::LoadConnections, ("Get", &variant), number, get);
    }
}

#[track_caller]
fn measure(s: &mut Session, area: Area, (row, variant): (&str, &str), workers: usize, call: Again) {
    let sent = format!("Create, Activate; {row}, again and again; Destroy");
    s.check_once(area, row, variant, &sent, &[], |s| {
        let name = s.name();
        let made = s.go("Create", |c| {
            c.create_aes_key(256, KeyPurpose::Encrypt)
                .unwrap()
                .name(&name)
        })?;
        let key = Key {
            id: made.unique_identifier,
            name,
            made: AtomicUsize::new(0),
            left: Mutex::default(),
        };
        s.track(&key.id);
        kit::activate(s, &key.id)?;
        let plan = clock::Plan {
            warmup: WARM_UP,
            measure: Duration::from_secs(options::number("duration", 3)),
        };
        let text = |error: Error| error.to_string();
        let builder = s.builder();
        let measured = clock::threads(&plan, workers, 1, |_| {
            let mut client = builder.clone().connect().map_err(text)?;
            let key = &key;
            Ok(move || call(&mut client, key).map_err(text))
        });
        for id in key.left.lock().unwrap().iter() {
            s.track(id);
        }
        let measured = measured
            .map_err(|error| Fail::wrong(format!("{workers} connections at once: {error}")))?;
        result(s, &measured)
    });
}

fn result(s: &mut Session, measured: &clock::Measured) -> Checked {
    let ms = |time: Duration| format!("{:.2} ms", time.as_secs_f64() * 1000.0);
    s.note(format!(
        "{:.0} a second; half of them in {} or less, 99 of 100 in {}, the longest {}",
        measured.operations_per_second(),
        ms(measured.p50),
        ms(measured.p99),
        ms(measured.max)
    ));
    if let Some(error) = &measured.first_error {
        return Err(Fail::wrong(format!(
            "{} calls failed, and {} did not; the first one: {error}",
            measured.errors, measured.operations
        )));
    }
    if measured.operations == 0 {
        return Err(Fail::wrong("no call ended in that time"));
    }
    Ok(())
}
