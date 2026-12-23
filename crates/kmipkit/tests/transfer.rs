//! Moving the objects of a server to another (`kmipkit::transfer`), between two
//! fake servers that do what KMIP says of *Export*, *Import*, *Register* and the
//! wrapping of keys (`fake/moving.rs`), and that do some of it badly.

mod certificates;
mod fake;
mod servers;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fake::moving::{AES, KEK, MADE, Moves, PASSWORD, marked, source, with_wrapping_key};
use fake::wrapping::{CLOUD_KEY, Wraps};
use fake::{FakeServer, Shared};
use kmipkit::protocol::attributes::{
    AlternativeName, Attribute, CryptographicParameters, Link, Name,
};
use kmipkit::protocol::message::RequestMessage;
use kmipkit::protocol::objects::{
    KeyBlock, KeyInformation, KeyValue, KeyWrappingData, ManagedObject,
};
use kmipkit::spec::{
    AlternativeNameType, BlockCipherMode, CryptographicAlgorithm, EncodingOption, KeyFormatType,
    LinkType, Operation, State, Tag, WrappingMethod,
};
use kmipkit::transfer::{
    TransferMaterial, TransferOptions, TransferOutcome, TransferReport, TransferWay,
    TransferredObject, transfer,
};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, ErrorKind, Version, ttlv};

/// A server, all that travels to and from it, and where it is cut.
#[derive(Clone)]
struct Line {
    server: Shared,
    travelled: Arc<Mutex<Vec<u8>>>,
    /// The operation whose next request fails, and whether it is done first.
    cut: Arc<Mutex<Option<(Operation, bool)>>>,
}

impl Transport for Line {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let operation = message.batch_items[0].operation.known().unwrap();
        let mut cut = self.cut.lock().unwrap();
        let broken = || transport::Error::Io(std::io::ErrorKind::ConnectionReset.into());
        let is_cut = cut.is_some_and(|(at, _)| at == operation);
        if is_cut && cut.take().is_some_and(|(_, done)| !done) {
            return Err(broken());
        }
        let answer = self.server.exchange(request)?;
        if is_cut {
            return Err(broken());
        }
        let mut travelled = self.travelled.lock().unwrap();
        travelled.extend_from_slice(request);
        travelled.extend_from_slice(&answer);
        Ok(answer)
    }
}

/// Two servers and a journal.
struct Pair {
    from: Line,
    to: Line,
    versions: (Version, Version),
    journal: PathBuf,
}

fn line(server: FakeServer) -> Line {
    Line {
        server: Shared(Arc::new(Mutex::new(server))),
        travelled: Arc::default(),
        cut: Arc::default(),
    }
}

impl Pair {
    fn new(versions: (Version, Version), from: Moves, to: Moves) -> Pair {
        let mut random = [0; 8];
        openssl::rand::rand_bytes(&mut random).unwrap();
        let name = format!("kmipkit-transfer-{:x}", u64::from_ne_bytes(random));
        let mut target = with_wrapping_key(&[versions.1], to, "kek-target");
        target.signs = true;
        target.authenticates = true;
        Pair {
            from: line(source(&[versions.0], from)),
            to: line(target),
            versions,
            journal: std::env::temp_dir().join(name),
        }
    }

    fn try_run(&self, options: &TransferOptions) -> Result<TransferReport, Error> {
        let mut from = Client::over(self.from.clone(), self.versions.0);
        let mut to = Client::over(self.to.clone(), self.versions.1);
        transfer(&mut from, &mut to, "old", &self.journal, options)
    }

    fn run(&self, options: &TransferOptions) -> TransferReport {
        self.try_run(options).unwrap()
    }

    fn target<T>(&self, look: impl FnOnce(&mut FakeServer) -> T) -> T {
        look(&mut self.to.server.0.lock().unwrap())
    }

    fn source<T>(&self, look: impl FnOnce(&mut FakeServer) -> T) -> T {
        look(&mut self.from.server.0.lock().unwrap())
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(&self.journal).unwrap_or_default()
    }

    /// What the target has of the object `id` of the source.
    fn moved(&self, id: &str) -> Vec<String> {
        self.target(|target| {
            let has = |own: &String| marked(&target.look(own).unwrap().0, "old", id);
            target.identifiers().into_iter().filter(has).collect()
        })
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.journal);
    }
}

fn wrapped() -> TransferOptions {
    TransferOptions::new().wrapping_key("kek-source", "kek-target")
}

fn of<'a>(report: &'a TransferReport, id: &str) -> &'a TransferredObject {
    let mut found = report.objects.iter().filter(|its| its.source_id == id);
    let object = found
        .next()
        .unwrap_or_else(|| panic!("no {id} in {report:#?}"));
    assert!(found.next().is_none(), "{id} is twice in {report:#?}");
    object
}

fn lost(object: &TransferredObject, what: &str) -> bool {
    object.lost.iter().any(|lost| lost.starts_with(what))
}

fn reason(object: &TransferredObject) -> &str {
    object.reason.as_deref().unwrap_or_default()
}

fn contains(all: &[u8], part: &[u8]) -> bool {
    all.windows(part.len()).any(|window| window == part)
}

/// Fails if a secret, in the forms a text could have it, is in `text`.
fn has_no_secret(text: &str) {
    let der = CLOUD_KEY.private_key_to_pkcs8().unwrap();
    for secret in [&KEK[..], &AES, PASSWORD, &der[der.len() - 40..]] {
        let hex: String = secret.iter().map(|byte| format!("{byte:02x}")).collect();
        let base64 = openssl::base64::encode_block(secret);
        let base64 = base64.trim_end_matches('=');
        let decimal = format!("{secret:?}");
        assert!(!contains(text.as_bytes(), secret), "{text}");
        assert!(!text.to_lowercase().contains(&hex), "{text}");
        assert!(!text.contains(&base64[..base64.len() - 1]), "{text}");
        assert!(!text.contains(&decimal[1..decimal.len() - 1]), "{text}");
    }
}

const EACH: [Version; 3] = Version::ALL;

#[test]
fn export_and_import_keep_the_identifier_the_state_and_the_dates() {
    for from in EACH {
        for to in EACH {
            let pair = Pair::new((from, to), Moves::ExportAndImport, Moves::ExportAndImport);
            let before = pair.source(|source| source.live());
            let report = pair.run(&wrapped());
            assert_eq!(pair.source(|source| source.live()), before);
            assert_eq!(report.stopped, None);
            for id in [
                "aes",
                "aes-old",
                "aes-leaked",
                "rsa-private",
                "rsa-public",
                "password",
            ] {
                let object = of(&report, id);
                let case = format!("{from} to {to}: {object:#?}");
                assert_eq!(object.outcome, TransferOutcome::Moved, "{case}");
                assert_eq!(object.target_id.as_deref(), Some(id), "{case}");
                assert_eq!(object.way, Some(TransferWay::Import), "{case}");
                assert!(object.compared.contains(&"Digest".to_string()), "{case}");
                assert!(object.compared.contains(&"State".to_string()), "{case}");
                let (own, state, bytes) = pair.source(|source| source.look(id).unwrap());
                let (its, its_state, its_bytes) = pair.target(|target| target.look(id).unwrap());
                assert_eq!((its_state, its_bytes), (state, bytes), "{case}");
                assert!(its.contains(&Attribute::InitialDate(MADE)), "{case}");
                assert!(marked(&its, "old", id), "{case}");
                // All that the target's version has, and nothing is lost.
                for attribute in &own {
                    match attribute.as_link() {
                        Some(link) => {
                            let link = link.to_attribute(to).unwrap();
                            let has = |its: &Attribute| its.as_link() == link.as_link();
                            assert!(its.iter().any(has), "{link:?} {case}");
                        }
                        None if attribute.encode(to).is_ok() => {
                            assert!(its.contains(attribute), "{attribute:?} {case}");
                        }
                        None => assert!(lost(object, &attribute.tag().to_string()), "{case}"),
                    }
                }
                if from == to {
                    assert!(object.lost.is_empty(), "{case}");
                }
            }
            assert_eq!(of(&report, "aes").material, Some(TransferMaterial::Wrapped));
            assert_eq!(
                of(&report, "rsa-public").material,
                Some(TransferMaterial::Public)
            );
            // The wrapping key is there already.
            let kek = of(&report, "kek-source");
            assert_eq!(kek.outcome, TransferOutcome::AlreadyThere, "{kek:#?}");
            assert_eq!(kek.target_id.as_deref(), Some("kek-target"));
            // What cannot be moved says why.
            let opaque = of(&report, "opaque");
            assert_eq!(opaque.outcome, TransferOutcome::NotMoved);
            assert!(reason(opaque).contains("KMIP cannot wrap"), "{opaque:#?}");
            let hsm = of(&report, "hsm-only");
            assert_eq!(hsm.outcome, TransferOutcome::NotMoved);
            assert!(reason(hsm).contains("Extractable is false"), "{hsm:#?}");
            assert!(!report.is_complete());
        }
    }
}

#[test]
fn get_and_register_rebuild_the_state_and_say_what_is_lost() {
    for from in EACH {
        for to in EACH {
            for refuses_past_dates in [false, true] {
                let pair = Pair::new((from, to), Moves::GetAndRegister, Moves::GetAndRegister);
                pair.target(|target| target.refuses_past_dates = refuses_past_dates);
                // Register keeps a wrapped key wrapped, so these go in clear.
                let options = TransferOptions::new().allow_clear_material(true);
                let report = pair.run(&options);
                for id in [
                    "aes",
                    "aes-old",
                    "aes-leaked",
                    "rsa-private",
                    "password",
                    "opaque",
                ] {
                    let object = of(&report, id);
                    let case = format!("{from} to {to}: {object:#?}");
                    assert_eq!(object.outcome, TransferOutcome::Moved, "{case}");
                    assert_eq!(object.way, Some(TransferWay::Register), "{case}");
                    assert_eq!(object.material, Some(TransferMaterial::Clear), "{case}");
                    let new = object.target_id.as_deref().unwrap();
                    assert_ne!(new, id);
                    let (_, state, bytes) = pair.source(|source| source.look(id).unwrap());
                    let (its, its_state, its_bytes) =
                        pair.target(|target| target.look(new).unwrap());
                    assert_eq!((its_state, its_bytes), (state, bytes), "{case}");
                    assert!(
                        its.contains(&Attribute::OriginalCreationDate(MADE)),
                        "{case}"
                    );
                    assert!(lost(object, "Unique Identifier: "), "{case}");
                    assert!(lost(object, "Initial Date: "), "{case}");
                    let dates_kept = !refuses_past_dates || ["password", "opaque"].contains(&id);
                    assert_ne!(lost(object, "Activation Date: "), dates_kept, "{case}");
                }
                // The date of the compromise is that of the run; when it
                // happened, KMIP lets it be said.
                let leaked = of(&report, "aes-leaked");
                assert!(lost(leaked, "Compromise Date: "), "{leaked:#?}");
                assert!(!lost(leaked, "Compromise Occurrence Date"), "{leaked:#?}");
                // The links are of the new identifiers.
                let new = |id: &str| of(&report, id).target_id.clone().unwrap();
                for (one, kind, other) in [
                    ("aes", LinkType::ReplacedObjectLink, "aes-old"),
                    ("aes-old", LinkType::ReplacementObjectLink, "aes"),
                    ("rsa-private", LinkType::PublicKeyLink, "rsa-public"),
                    ("rsa-public", LinkType::PrivateKeyLink, "rsa-private"),
                ] {
                    let (its, ..) = pair.target(|target| target.look(&new(one)).unwrap());
                    let links: Vec<Link> = its.iter().filter_map(Attribute::as_link).collect();
                    assert_eq!(links, [Link::new(kind, new(other).as_str())]);
                }
            }
        }
    }
}

#[test]
fn a_rehearsal_changes_nothing_and_says_what_would_happen() {
    for (moves, way) in [
        (Moves::ExportAndImport, TransferWay::Import),
        (Moves::GetAndRegister, TransferWay::Register),
    ] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        let state = || {
            let from = pair.source(|source| source.live());
            (from, pair.target(|target| target.live()))
        };
        let before = state();
        let report = pair.run(&wrapped().dry_run(true));
        assert!(report.dry_run);
        assert_eq!(state(), before);
        assert!(!pair.journal.exists());
        for server in [&pair.from, &pair.to] {
            for message in &server.server.0.lock().unwrap().received {
                let operation = message.batch_items[0].operation.known().unwrap();
                assert!(
                    matches!(
                        operation,
                        Operation::Query
                            | Operation::Locate
                            | Operation::GetAttributes
                            | Operation::Get
                            | Operation::Export
                    ),
                    "{operation:?}"
                );
            }
        }
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::WouldMove, "{aes:#?}");
        assert_eq!((aes.way, aes.target_id.as_deref()), (Some(way), None));
        let registers = way == TransferWay::Register;
        assert_eq!(lost(aes, "Initial Date"), registers, "{aes:#?}");
        assert_eq!(lost(aes, "Unique Identifier"), registers, "{aes:#?}");
        // Nothing in clear, nor asked for in clear.
        let options = TransferOptions::new()
            .allow_clear_material(true)
            .dry_run(true);
        pair.from.travelled.lock().unwrap().clear();
        let clear = pair.run(&options);
        let aes = of(&clear, "aes");
        assert_eq!(aes.material, Some(TransferMaterial::Clear));
        assert!(aes.not_compared[0].contains("not asked for in clear"));
        assert!(!contains(&pair.from.travelled.lock().unwrap(), &AES));
        // What the rehearsal said is what happens.
        let real = pair.run(&wrapped());
        for object in &report.objects {
            let done = of(&real, &object.source_id);
            let same = match object.outcome {
                TransferOutcome::WouldMove => TransferOutcome::Moved,
                other => other,
            };
            assert_eq!(done.outcome, same, "{object:#?} {done:#?}");
            assert_eq!(done.reason, object.reason);
        }
    }
}

#[test]
fn a_run_that_is_cut_goes_on_and_makes_nothing_twice() {
    use Operation as O;
    for (moves, at) in [
        (Moves::ExportAndImport, O::Import),
        (Moves::ExportAndImport, O::AddAttribute),
        (Moves::ExportAndImport, O::GetAttributes),
        (Moves::GetAndRegister, O::Register),
        (Moves::GetAndRegister, O::Activate),
        (Moves::GetAndRegister, O::Revoke),
        (Moves::GetAndRegister, O::AddAttribute),
    ] {
        for done in [true, false] {
            let case = format!("{at:?}, done {done}");
            let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
            pair.target(|target| target.refuses_past_dates = true);
            let options = TransferOptions::new().allow_clear_material(true);
            // Something is moved already: the target is known to find by mark.
            pair.run(&options.clone().only(["opaque"]));
            *pair.to.cut.lock().unwrap() = Some((at, done));
            let stopped = pair.run(&options);
            let why = stopped.stopped.as_deref().unwrap_or_default();
            assert!(why.starts_with("target: "), "{case}: {stopped:#?}");
            assert!(!stopped.is_complete());
            // What was not reached says so.
            assert!(
                (stopped.objects.iter())
                    .all(|its| its.outcome != TransferOutcome::NotMoved || its.reason.is_some()),
                "{case}: {stopped:#?}"
            );
            let report = pair.run(&options);
            assert_eq!(report.stopped, None, "{case}");
            for id in [
                "aes",
                "aes-old",
                "aes-leaked",
                "rsa-private",
                "rsa-public",
                "opaque",
            ] {
                assert_eq!(pair.moved(id).len(), 1, "{case} {id}: {report:#?}");
                let object = of(&report, id);
                assert!(
                    matches!(
                        object.outcome,
                        TransferOutcome::Moved | TransferOutcome::AlreadyThere
                    ),
                    "{case}: {object:#?}"
                );
                let new = object.target_id.as_deref().unwrap();
                let (_, state, _) = pair.source(|source| source.look(id).unwrap());
                let (its, its_state, _) = pair.target(|target| target.look(new).unwrap());
                assert_eq!(its_state, state, "{case} {id}");
                if id == "aes" {
                    assert!(its.contains(&Attribute::Name(Name::new("payments-2026"))));
                    assert!(its.iter().any(|its| its.as_link().is_some()), "{case}");
                }
            }
            // And a third run finds all there and changes nothing.
            let before = pair.target(|target| target.live());
            let third = pair.run(&options);
            assert_eq!(pair.target(|target| target.live()), before, "{case}");
            let of_first = |its: &TransferredObject| its.outcome == TransferOutcome::Moved;
            assert!(!third.objects.iter().any(of_first), "{case}: {third:#?}");
        }
    }
}

#[test]
fn a_line_cut_in_half_is_as_if_it_was_not_written() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::GetAndRegister,
        Moves::GetAndRegister,
    );
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "aes-old"]);
    pair.run(&options);
    let journal = pair.journal();
    let last = journal.trim_end().rfind('\n').unwrap() + 1;
    assert!(
        journal[last..].starts_with("{\"done\":\"aes-old\""),
        "{journal}"
    );
    std::fs::write(&pair.journal, &journal[..last + 9]).unwrap();
    let report = pair.run(&options);
    assert_eq!(pair.moved("aes-old").len(), 1);
    let old = of(&report, "aes-old");
    assert!(old.reason.is_none(), "{old:#?}");
    assert_eq!(pair.journal(), journal);
}

#[test]
fn without_its_journal_an_object_is_known_by_its_mark() {
    for moves in [Moves::ExportAndImport, Moves::GetAndRegister] {
        let pair = Pair::new((Version::V3_0, Version::V2_1), moves, moves);
        let options = TransferOptions::new().allow_clear_material(true);
        pair.run(&options);
        let before = pair.target(|target| target.live());
        std::fs::remove_file(&pair.journal).unwrap();
        let report = pair.run(&options);
        assert_eq!(pair.target(|target| target.live()), before);
        assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
        assert!(pair.journal().contains("{\"done\":\"aes\""));
        // A target that has the mark and does not find by it: Import kept the
        // identifier, and the object is known by it.
        if moves == Moves::ExportAndImport {
            std::fs::remove_file(&pair.journal).unwrap();
            pair.target(|target| target.locates_alternative_names = false);
            let report = pair.run(&options);
            pair.target(|target| target.locates_alternative_names = true);
            assert_eq!(pair.target(|target| target.live()), before);
            assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
        }
        // From another source, an object with the same identifier is another.
        std::fs::remove_file(&pair.journal).unwrap();
        let mut from = Client::over(pair.from.clone(), Version::V3_0);
        let mut to = Client::over(pair.to.clone(), Version::V2_1);
        let options = options.only(["aes"]);
        let other = transfer(&mut from, &mut to, "older", &pair.journal, &options).unwrap();
        let aes = of(&other, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Moved, "{aes:#?}");
        assert_ne!(aes.target_id.as_deref(), Some("aes"));
        assert!(lost(aes, "Unique Identifier: "), "{aes:#?}");
    }
}

#[test]
fn a_target_that_keeps_no_mark_is_not_given_an_object_twice() {
    let versions = (Version::V2_1, Version::V2_1);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes"]);
    // Import keeps the identifier: the object is known by it, and by its Digest.
    let pair = Pair::new(versions, Moves::ExportAndImport, Moves::ExportAndImport);
    pair.target(|target| target.keeps_alternative_names = false);
    *pair.to.cut.lock().unwrap() = Some((Operation::Import, true));
    assert!(pair.run(&options).stopped.is_some());
    let report = pair.run(&options);
    assert_eq!(
        of(&report, "aes").outcome,
        TransferOutcome::Moved,
        "{report:#?}"
    );
    assert_eq!(pair.target(|target| target.stored()), 2);
    // Register does not: the user has to look.
    let pair = Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
    pair.target(|target| target.keeps_alternative_names = false);
    *pair.to.cut.lock().unwrap() = Some((Operation::Register, true));
    assert!(pair.run(&options).stopped.is_some());
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved);
    assert!(reason(aes).contains("{\"start\":\"aes\"}"), "{aes:#?}");
    assert_eq!(pair.target(|target| target.stored()), 2);
    // As the reason says.
    let journal = pair.journal().replace("{\"start\":\"aes\"}\n", "");
    std::fs::write(&pair.journal, journal).unwrap();
    assert_eq!(
        of(&pair.run(&options), "aes").outcome,
        TransferOutcome::Moved
    );
}

#[test]
fn a_refusal_is_not_a_cut() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::GetAndRegister,
        Moves::GetAndRegister,
    );
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "opaque"]);
    pair.target(|target| target.refuses = vec![Operation::Register]);
    let report = pair.run(&options);
    assert_eq!(report.stopped, None);
    for id in ["aes", "opaque"] {
        let object = of(&report, id);
        assert_eq!(object.outcome, TransferOutcome::NotMoved);
        assert!(reason(object).contains("Permission Denied"), "{object:#?}");
    }
    pair.target(|target| target.refuses.clear());
    assert!(pair.run(&options).is_complete());
}

#[test]
fn no_secret_is_in_the_journal_the_report_or_an_error() {
    for moves in [Moves::ExportAndImport, Moves::GetAndRegister] {
        for (options, in_clear) in [
            (wrapped(), false),
            (TransferOptions::new().allow_clear_material(true), true),
        ] {
            let pair = Pair::new((Version::V3_0, Version::V3_0), moves, moves);
            let report = pair.run(&options);
            for text in [
                pair.journal(),
                report.to_text(),
                report.to_json(),
                report.to_csv(),
                format!("{report:?}"),
            ] {
                has_no_secret(&text);
            }
            // With a wrapping key, no secret travels in clear either.
            for line in [&pair.from, &pair.to] {
                let travelled = line.travelled.lock().unwrap();
                assert!(!travelled.is_empty());
                assert_eq!(contains(&travelled, &AES), in_clear);
                assert_eq!(contains(&travelled, PASSWORD), in_clear);
            }
        }
    }
}

#[test]
fn secret_material_is_in_clear_only_if_it_is_allowed() {
    let both = (Version::V2_1, Version::V2_1);
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    let report = pair.run(&TransferOptions::new());
    let aes = of(&report, "aes");
    assert!(
        reason(aes).contains("give a wrapping key, or allow"),
        "{aes:#?}"
    );
    assert_eq!(of(&report, "rsa-public").outcome, TransferOutcome::Moved);
    assert_eq!(pair.target(|target| target.stored()), 2);
    // A Sensitive key does not leave in clear, allowed or not; wrapped it does.
    pair.source(|source| {
        let (mut its, state, bytes) = source.look("aes").unwrap();
        its.push(Attribute::Sensitive(true));
        let key = KeyBlock::raw(bytes.unwrap(), CryptographicAlgorithm::Aes, 256);
        source.place("aes", ManagedObject::SymmetricKey(key), state, its);
    });
    let clear = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes"]);
    let aes = of(&pair.run(&clear), "aes").clone();
    assert!(reason(&aes).contains("Sensitive is true"), "{aes:#?}");
    assert!(pair.run(&wrapped().only(["aes"])).is_complete());
    assert!(!contains(&pair.from.travelled.lock().unwrap(), &AES));

    // A source that gives it in clear when it is asked for wrapped.
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    pair.source(|source| source.wraps = Wraps::InClear);
    let report = pair.run(&wrapped().allow_clear_material(true).only(["aes"]));
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved);
    assert!(reason(aes).contains("was erased"), "{aes:#?}");
    assert!(!contains(&pair.to.travelled.lock().unwrap(), &AES));
}

#[test]
fn the_keys_are_used_only_when_it_is_asked() {
    for moves in [Moves::ExportAndImport, Moves::GetAndRegister] {
        let pair = Pair::new((Version::V2_1, Version::V3_0), moves, moves);
        let options = TransferOptions::new().allow_clear_material(true);
        let uses = |line: &Line| {
            let state = line.server.0.lock().unwrap();
            let is_use = |message: &&RequestMessage| {
                let operation = message.batch_items[0].operation.known().unwrap();
                use Operation as O;
                matches!(
                    operation,
                    O::Encrypt | O::Decrypt | O::Sign | O::SignatureVerify
                )
            };
            state.received.iter().filter(is_use).count()
        };
        pair.run(&options);
        assert_eq!((uses(&pair.from), uses(&pair.to)), (0, 0));
        let report = pair.run(&options.clone().check_use(true));
        assert_eq!((uses(&pair.from), uses(&pair.to)), (2, 2), "{report:#?}");
        for id in ["aes", "rsa-private"] {
            let object = of(&report, id);
            assert!(object.compared.contains(&"Use".to_string()), "{object:#?}");
        }
        let old = of(&report, "aes-old");
        assert!(
            old.not_compared.iter().any(|it| it.contains("not Active")),
            "{old:#?}"
        );
    }
}

#[test]
fn an_object_that_is_not_the_same_differs() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::ExportAndImport,
        Moves::ExportAndImport,
    );
    let mark = |id: &str| {
        Attribute::AlternativeName(AlternativeName {
            value: format!("kmipkit-transfer:old:{id}"),
            name_type: AlternativeNameType::UninterpretedTextString.into(),
        })
    };
    let options = wrapped().only(["aes"]).check_use(true);
    for digests in [true, false] {
        pair.target(|target| {
            target.digests = digests;
            let (mut its, ..) = pair.source(|source| source.look("aes").unwrap());
            its.push(mark("aes"));
            let key = KeyBlock::raw(vec![1; 32], CryptographicAlgorithm::Aes, 256);
            target.place("aes", ManagedObject::SymmetricKey(key), State::Active, its);
        });
        let report = pair.run(&options);
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Differs, "{aes:#?}");
        assert!(reason(aes).contains("Use: "), "{aes:#?}");
        assert_eq!(
            reason(aes).contains("Digest: it is not the same key"),
            digests
        );
        assert!(!report.is_complete());
    }
    // The state is looked at, and what an earlier run ended is not changed.
    let pair = Pair::new(
        pair.versions,
        Moves::ExportAndImport,
        Moves::ExportAndImport,
    );
    let options = wrapped().only(["password"]);
    pair.run(&options);
    let mut to = Client::over(pair.to.clone(), Version::V2_1);
    to.activate("password").send().unwrap();
    let report = pair.run(&options);
    let password = of(&report, "password");
    assert_eq!(
        reason(password),
        "State: Pre-Active in the source and Active in the target"
    );
    // Nor is what somebody destroyed made again.
    to.destroy("password").send().unwrap();
    let report = pair.run(&options);
    let password = of(&report, "password");
    assert_eq!(password.outcome, TransferOutcome::NotMoved);
    assert!(
        reason(password).contains("it is not made again"),
        "{password:#?}"
    );
    assert_eq!(pair.target(|target| target.stored()), 1);
}

#[test]
fn servers_that_do_less_than_kmip_says_are_no_obstacle() {
    let both = (Version::V2_1, Version::V2_1);
    // Import gives another identifier, and forgets the state.
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    pair.target(|target| {
        target.keeps_identifiers = false;
        target.keeps_states = false;
        target.refuses_attributes = vec![Tag::ContactInformation];
    });
    let report = pair.run(&wrapped());
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::Moved, "{aes:#?}");
    assert!(
        lost(aes, "Unique Identifier: the target gave another"),
        "{aes:#?}"
    );
    assert!(lost(aes, "Contact Information: target: "), "{aes:#?}");
    assert_eq!(of(&report, "aes-leaked").outcome, TransferOutcome::Moved);

    // With it, Register is asked for.
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    let report = pair.run(&wrapped().register_only(true).only(["aes"]));
    let aes = of(&report, "aes");
    assert_eq!(aes.way, Some(TransferWay::Register));
    assert!(
        aes.not_compared
            .iter()
            .any(|it| it.contains("keeps it wrapped")),
        "{aes:#?}"
    );

    // A source that writes an attribute against KMIP, and refuses Export.
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    pair.source(|source| {
        source.refuses = vec![Operation::Export];
        source.longest_page = 2;
        source.archived = vec!["opaque".into()];
    });
    let report = pair.run(&wrapped());
    assert_eq!(report.objects.len(), 9, "{report:#?}");
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::Moved);
    assert!(reason(of(&report, "opaque")).contains("archived"));

    // A target that makes everything Active cannot have a Pre-Active object.
    let pair = Pair::new(both, Moves::GetAndRegister, Moves::GetAndRegister);
    pair.target(|target| target.active_keys = true);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["password"]);
    let report = pair.run(&options);
    let password = of(&report, "password");
    assert_eq!(password.outcome, TransferOutcome::Differs);
    assert!(
        lost(password, "State: the target made it Active"),
        "{password:#?}"
    );
}

#[test]
fn a_key_stored_wrapped_goes_after_the_one_it_is_wrapped_with() {
    let both = (Version::V2_1, Version::V2_1);
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::GetAndRegister);
    let parameters = CryptographicParameters {
        block_cipher_mode: Some(BlockCipherMode::AESKeyWrapPadding.into()),
        ..Default::default()
    };
    pair.source(|source| {
        let mut key = KeyBlock::new(KeyFormatType::Raw, Vec::new());
        key.key_value = Some(KeyValue::Wrapped(vec![5; 40].into()));
        key.key_wrapping_data = Some(KeyWrappingData {
            wrapping_method: WrappingMethod::Encrypt.into(),
            encryption_key_information: Some(KeyInformation {
                unique_identifier: "zz-other-kek".into(),
                cryptographic_parameters: Some(parameters),
            }),
            mac_signature_key_information: None,
            mac_signature: None,
            iv_counter_nonce: None,
            encoding_option: Some(EncodingOption::NoEncoding.into()),
        });
        let (mut its, _, bytes) = source.look("aes").unwrap();
        its.retain(|its| its.as_link().is_none());
        let kek = KeyBlock::raw(bytes.unwrap(), CryptographicAlgorithm::Aes, 256);
        let link = Link::new(LinkType::WrappingKeyLink, "zz-other-kek");
        let mut own = its.clone();
        own.push(link.to_attribute(Version::V2_1).unwrap());
        source.place(
            "stored-wrapped",
            ManagedObject::SymmetricKey(key),
            State::Active,
            own,
        );
        source.place(
            "zz-other-kek",
            ManagedObject::SymmetricKey(kek),
            State::Active,
            its,
        );
    });
    let options = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&options.clone().only(["stored-wrapped"]));
    let object = of(&report, "stored-wrapped");
    assert_eq!(
        reason(object),
        "it is stored wrapped with `zz-other-kek`, which was not moved"
    );
    let both = options.only(["stored-wrapped", "zz-other-kek"]);
    assert_eq!(
        of(&pair.run(&both.clone().dry_run(true)), "stored-wrapped").outcome,
        TransferOutcome::WouldMove
    );
    let report = pair.run(&both);
    let object = of(&report, "stored-wrapped");
    assert_eq!(object.outcome, TransferOutcome::Moved, "{object:#?}");
    assert_eq!(object.material, Some(TransferMaterial::AsStored));
    assert!(!lost(object, "Wrapping Key Link"), "{object:#?}");
    let new = of(&report, "zz-other-kek").target_id.clone().unwrap();
    let mut to = Client::over(pair.to.clone(), Version::V2_1);
    let got = to.get(object.target_id.as_deref().unwrap()).send().unwrap();
    let how = got
        .object
        .key_block()
        .unwrap()
        .key_wrapping_data
        .clone()
        .unwrap();
    let with = how.encryption_key_information.unwrap().unique_identifier;
    assert_eq!(with.to_string(), new);
}

#[test]
fn a_link_to_an_object_that_was_not_moved_is_told_and_rebuilt_later() {
    let pair = Pair::new(
        (Version::V2_1, Version::V3_0),
        Moves::ExportAndImport,
        Moves::GetAndRegister,
    );
    let options = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&options.clone().only(["rsa-private"]));
    let private = of(&report, "rsa-private");
    assert!(
        lost(private, "Public Key Link to `rsa-public`"),
        "{private:#?}"
    );
    let report = pair.run(&options.only(["rsa-public", "rsa-private"]));
    for object in &report.objects {
        assert!(!lost(object, "Public Key Link"), "{object:#?}");
        assert!(!lost(object, "Private Key Link"), "{object:#?}");
    }
}

#[test]
fn an_identifier_that_is_a_uuid_is_kept_by_register_in_kmip_3_0() {
    const ID: &str = "0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0";
    for (to, kept) in [(Version::V3_0, true), (Version::V2_1, false)] {
        let pair = Pair::new(
            (Version::V2_1, to),
            Moves::GetAndRegister,
            Moves::GetAndRegister,
        );
        pair.source(|source| source.renumber("aes", ID));
        let options = TransferOptions::new().allow_clear_material(true).only([ID]);
        let report = pair.run(&options);
        let object = of(&report, ID);
        assert_eq!(object.target_id.as_deref() == Some(ID), kept, "{object:#?}");
        assert_eq!(lost(object, "Unique Identifier"), !kept, "{object:#?}");
    }
}

#[test]
fn what_no_object_can_go_without_is_an_error() {
    let both = (Version::V2_1, Version::V2_1);
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    let refused = |pair: &Pair, options: TransferOptions, why: &str| {
        let error = pair.try_run(&options).unwrap_err();
        assert!(matches!(error, Error::Transfer(_)), "{error:?}");
        assert_eq!(error.kind(), ErrorKind::Configuration);
        assert!(error.to_string().contains(why), "{error}");
        assert_eq!(pair.target(|target| target.stored()), 1);
    };
    // The name.
    let mut from = Client::over(pair.from.clone(), both.0);
    let mut to = Client::over(pair.to.clone(), both.1);
    for name in ["", "a:b", "a b", &"x".repeat(65)] {
        let options = TransferOptions::new();
        let error = transfer(&mut from, &mut to, name, &pair.journal, &options).unwrap_err();
        assert!(
            error.to_string().contains("the name of the source"),
            "{error}"
        );
        assert!(!pair.journal.exists());
    }
    // The wrapping key.
    let options = |a: &str, b: &str| TransferOptions::new().wrapping_key(a, b);
    refused(
        &pair,
        options("nothing", "kek-target"),
        "`nothing` of the source: ",
    );
    refused(
        &pair,
        options("kek-source", "nothing"),
        "`nothing` of the target: ",
    );
    refused(&pair, options("aes", "kek-target"), "is not for Wrap Key");
    refused(&pair, options("aes-old", "kek-target"), "is not Active");
    refused(
        &pair,
        options("rsa-public", "kek-target"),
        "is not an AES key",
    );
    pair.target(|target| {
        let (its, ..) = target.look("kek-target").unwrap();
        let key = KeyBlock::raw(vec![3; 32], CryptographicAlgorithm::Aes, 256);
        target.place(
            "kek-target",
            ManagedObject::SymmetricKey(key),
            State::Active,
            its,
        );
    });
    refused(&pair, wrapped(), "are not the same key");
    // The journal.
    std::fs::write(&pair.journal, "my shopping list\n").unwrap();
    refused(&pair, TransferOptions::new(), "is not a journal");
    std::fs::write(&pair.journal, "milk").unwrap();
    refused(&pair, TransferOptions::new(), "is not a journal");
    assert_eq!(pair.journal(), "milk");
    std::fs::write(&pair.journal, "{\"kmipkit_transfer\":\"other\"}\n").unwrap();
    refused(&pair, TransferOptions::new(), "of the source `other`");
    std::fs::write(&pair.journal, "{\"kmipkit_transfer\":\"old\"}\nnonsense\n").unwrap();
    refused(&pair, TransferOptions::new(), "line 2 cannot be read");
    std::fs::write(&pair.journal, "{\"kmipkit_transfer\":\"old\"}\n").unwrap();
    let held = std::fs::File::open(&pair.journal).unwrap();
    held.lock().unwrap();
    refused(&pair, TransferOptions::new(), "another run is using");
}

#[test]
fn the_report_is_text_json_and_a_table() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::ExportAndImport,
        Moves::ExportAndImport,
    );
    let report = pair.run(&wrapped());
    let text = report.to_text();
    assert!(
        text.starts_with("transfer from old: 9 objects, 6 moved, 1 already there, 2 not moved\n"),
        "{text}"
    );
    assert!(
        text.contains("\naes -> aes: moved (Symmetric Key, payments)\n"),
        "{text}"
    );
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["complete"], false);
    assert_eq!(json["source"], "old");
    assert_eq!(json["objects"].as_array().unwrap().len(), 9);
    let aes = (json["objects"].as_array().unwrap().iter())
        .find(|its| its["source_id"] == "aes")
        .unwrap();
    assert_eq!(aes["outcome"], "moved");
    assert_eq!(aes["way"], "import");
    assert_eq!(aes["material"], "wrapped");
    let csv = report.to_csv();
    assert!(csv.starts_with("source_id,target_id,object_type,name,outcome\r\n"));
    assert!(
        csv.contains("\r\naes,aes,Symmetric Key,payments,moved\r\n"),
        "{csv}"
    );
    assert!(!csv.contains("hsm-only"));
    assert!(text.is_ascii() && csv.is_ascii());
}

#[test]
fn the_example_runs() {
    let certificates = certificates::Certificates::new();
    let (source, target) = servers::serve_transfer(&certificates, Moves::ExportAndImport);
    let count = |server: &servers::Server| server.state.lock().unwrap().stored();
    let before = (count(&source), count(&target));
    target.state.lock().unwrap().signs_tokens = true; // makes RSA key pairs
    let more = [("KMIP_TARGET_PORT", target.port.to_string())];
    let printed = servers::run_example_with("transfer", &certificates, source.port, &more);
    assert!(printed.contains("1 objects, 1 would move"), "{printed}");
    assert!(printed.contains("1 objects, 1 moved"), "{printed}");
    assert!(printed.contains("material wrapped"), "{printed}");
    assert_eq!((count(&source), count(&target)), before);
}
