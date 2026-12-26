//! What the fake server of the tests says that it does is what it does: the
//! tests of every binding and the verification programs run against it, and
//! these skip what *Query* does not list.

mod fake;

use fake::moving::Moves;
use fake::{FakeServer, Settings};
use kmipkit::Version;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::spec::{Enumeration, Operation};
use kmipkit::ttlv;

/// Whether it has an answer of its own for `operation`, right or wrong.
fn answers(server: &mut FakeServer, operation: Operation, version: Version) -> bool {
    let message = RequestMessage::new(version, vec![RequestBatchItem::new(operation, vec![])]);
    let message = ttlv::encode(&message.encode().unwrap()).unwrap();
    let answer = ttlv::decode(&server.handle(&message)).unwrap();
    let answer = ResponseMessage::decode(&answer).unwrap();
    let said = answer.batch_items[0].result_message.as_deref();
    said != Some(format!("{} is not supported", operation.name()).as_str())
}

#[test]
fn query_lists_what_it_does() {
    let kinds: [fn(&mut FakeServer); 9] = [
        |_| (),
        |server| server.certifies = true,
        |server| server.issues = true,
        |server| server.signs = true,
        |server| server.computes = true,
        |server| server.signs_tokens = true,
        |server| server.post_quantum = true,
        |server| server.moves = Moves::ExportAndImport,
        |server| server.settings = Some(Settings::some()),
    ];
    for version in [Version::V2_0, Version::V2_1, Version::V3_0] {
        for (kind, set) in kinds.iter().enumerate() {
            let mut server = FakeServer::new(&[version]);
            set(&mut server);
            let listed = server.does(version);
            for entry in Operation::ENTRIES {
                let operation = entry.item;
                if entry.versions.contains(version) {
                    let answers = answers(&mut server, operation, version);
                    let lists = listed.contains(&operation);
                    assert_eq!(lists, answers, "{operation:?}, {version}, kind {kind}");
                }
            }
        }
    }
}
