//! Moving the objects of a server to another (`kmipkit::transfer`), between two
//! fake servers that do what KMIP says of *Export*, *Import*, *Register* and the
//! wrapping of keys (`fake/moving.rs`), and that do some of it badly.

mod certificates;
mod fake;
mod servers;

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fake::moving::{AES, KEK, MADE, Moves, PASSWORD, marked, source, with_wrapping_key};
use fake::wrapping::{CLOUD_KEY, Wraps};
use fake::{FakeServer, Shared};
use kmipkit::client::Verdict;
use kmipkit::protocol::attributes::{
    AlternativeName, Attribute, CryptographicParameters, DeactivationReason, Digest, Link, Name,
    RevocationReason,
};
use kmipkit::protocol::message::{
    RequestMessage, ResponseBatchItem, ResponseHeader, ResponseMessage,
};
use kmipkit::protocol::objects::{
    KeyBlock, KeyInformation, KeyMaterial, KeyValue, KeyWrappingData, ManagedObject, OpaqueObject,
};
use kmipkit::protocol::operations::{Payload, SignRequest};
use kmipkit::spec::{
    AlternativeNameType, BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask,
    DeactivationReasonCode, EncodingOption, HashingAlgorithm, KeyFormatType, LinkType, ObjectType,
    Operation, PaddingMethod, RecommendedCurve, ResultReason, ResultStatus, RevocationReasonCode,
    State, Tag, WrappingMethod,
};
use kmipkit::transfer::{
    TransferMaterial, TransferOptions, TransferOutcome, TransferReport, TransferWay,
    TransferredObject, transfer,
};
use kmipkit::transport::{self, Transport};
use kmipkit::{Client, Error, Version, ttlv};
use openssl::pkey::PKey;

/// A server, all that travels to and from it, and where it is cut.
#[derive(Clone)]
struct Line {
    server: Shared,
    travelled: Arc<Mutex<Vec<u8>>>,
    cut: Arc<Mutex<Option<Cut>>>,
}

/// What happens to one request of an operation, once `spare` of them went well.
#[derive(Clone, Copy)]
struct Cut {
    at: Operation,
    spare: usize,
    how: How,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// The connection is lost, and the server does it.
    LostAfter,
    /// The connection is lost before the server has it.
    LostBefore,
    /// A gateway answers that the server is not available.
    Unavailable,
    /// The server does it, and says that it is not done yet.
    Pending,
    /// The same, without the value to ask for it with.
    PendingUnnamed,
    /// The server refuses it for now: *Server Limit Exceeded*.
    Limited,
}

impl Transport for Line {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, transport::Error> {
        let message = RequestMessage::decode(&ttlv::decode(request).unwrap()).unwrap();
        let operation = message.batch_items[0].operation.known().unwrap();
        let mut cut = self.cut.lock().unwrap();
        let how = match &mut *cut {
            Some(cut) if cut.at == operation && cut.spare > 0 => {
                cut.spare -= 1;
                None
            }
            Some(at) if at.at == operation => cut.take().map(|cut| cut.how),
            _ => None,
        };
        let answered = |item| {
            let header = ResponseHeader::new(message.header.version, fake::NOW);
            let batch_items = vec![item];
            let answer = ResponseMessage {
                header,
                batch_items,
            };
            Ok(ttlv::encode(&answer.encode().unwrap()).unwrap())
        };
        let reason = ResultReason::ServerLimitExceeded;
        let refusal = fake::failure(Some(operation), (reason, "later".into()));
        match how {
            Some(How::LostBefore) => {
                return Err(transport::Error::Io(ErrorKind::ConnectionReset.into()));
            }
            Some(How::Unavailable) => return Err(transport::Error::Http("status 503".into())),
            Some(How::Limited) => return answered(refusal),
            _ => {}
        }
        let answer = self.server.exchange(request)?;
        match how {
            Some(How::Pending | How::PendingUnnamed) => {
                return answered(ResponseBatchItem {
                    result_status: ResultStatus::OperationPending.into(),
                    result_reason: None,
                    result_message: None,
                    asynchronous_correlation_value: (how == Some(How::Pending)).then(|| vec![1]),
                    ..refusal
                });
            }
            Some(_) => return Err(transport::Error::Io(ErrorKind::ConnectionReset.into())),
            None => {}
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

    /// Cuts the target at the next request of `at`, after `spare` of them.
    fn cut(&self, at: Operation, spare: usize, how: How) {
        *self.to.cut.lock().unwrap() = Some(Cut { at, spare, how });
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

/// The name by which a run from `old` knows that it moved `id`.
fn mark(id: &str) -> Attribute {
    Attribute::AlternativeName(AlternativeName {
        value: format!("kmipkit-transfer:old:{id}"),
        name_type: AlternativeNameType::UninterpretedTextString.into(),
    })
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
        for how in [How::LostAfter, How::LostBefore] {
            let case = format!("{at:?}, {how:?}");
            let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
            pair.target(|target| target.refuses_past_dates = true);
            let options = TransferOptions::new().allow_clear_material(true);
            // Something is moved already: the target is known to find by mark.
            pair.run(&options.clone().only(["opaque"]));
            pair.cut(at, 0, how);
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

/// The journal says `failed` only of what is certain: the target may have made
/// the object of an answer that did not come, or that says to wait.
#[test]
fn what_the_target_may_have_made_is_not_said_to_have_failed() {
    use Operation as O;
    for (moves, at, spare, how) in [
        // The second Register is the one without the dates that were refused.
        (Moves::GetAndRegister, O::Register, 1, How::LostAfter),
        (Moves::GetAndRegister, O::Register, 1, How::Pending),
        (Moves::GetAndRegister, O::Register, 0, How::Pending),
        (Moves::ExportAndImport, O::Import, 0, How::Pending),
    ] {
        let case = format!("{at:?} {spare} {how:?}");
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.target(|target| target.refuses_past_dates = spare > 0);
        let options = TransferOptions::new().allow_clear_material(true);
        pair.run(&options.clone().only(["opaque"]));
        pair.cut(at, spare, how);
        let options = options.only(["aes"]);
        let cut = pair.run(&options);
        assert_eq!(cut.stopped.is_some(), how == How::LostAfter, "{cut:#?}");
        assert_eq!(of(&cut, "aes").outcome, TransferOutcome::NotMoved, "{case}");
        assert!(!pair.journal().contains("failed"), "{}", pair.journal());
        let report = pair.run(&options);
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Moved, "{case}: {aes:#?}");
        assert_eq!(pair.moved("aes").len(), 1, "{case}");
        let new = aes.target_id.as_deref().unwrap();
        let (its, state, _) = pair.target(|target| target.look(new).unwrap());
        assert_eq!(state, State::Active, "{case}");
        assert!(its.contains(&Attribute::Name(Name::new("payments-2026"))));
    }
}

/// A list of none moves none, and says it: it is not to be read as all done.
#[test]
fn a_run_with_no_object_chosen_says_so() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::ExportAndImport,
        Moves::ExportAndImport,
    );
    let before = pair.target(|target| target.stored());
    let report = pair.run(&wrapped().only([""; 0]));
    assert!(report.objects.is_empty(), "{report:#?}");
    assert_eq!(pair.target(|target| target.stored()), before);
    let said = "no object was chosen, so nothing is moved";
    assert!(report.notes.iter().any(|note| note == said), "{report:#?}");
    assert!(report.to_text().contains(said) && report.to_json().contains(said));
}

/// A question about an object that the target does not answer is not a no.
#[test]
fn an_object_that_could_not_be_looked_for_is_not_made() {
    use Operation as O;
    let ids = ["aes", "password"];
    for (at, spare) in [(O::Locate, 0), (O::GetAttributes, 0), (O::GetAttributes, 1)] {
        for how in [How::Unavailable, How::Limited] {
            let case = format!("{at:?} {spare} {how:?}");
            let moves = Moves::ExportAndImport;
            let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
            let options = TransferOptions::new().allow_clear_material(true).only(ids);
            pair.run(&options);
            std::fs::remove_file(&pair.journal).unwrap();
            // Get Attributes alone tells that it is there.
            pair.target(|target| target.locates_alternative_names = at == O::Locate);
            let before = pair.target(|target| target.stored());
            pair.cut(at, spare, how);
            let report = pair.run(&options);
            assert_eq!(pair.target(|target| target.stored()), before, "{case}");
            // A server that cannot be reached stops the run; a refusal, the object.
            let stops = how == How::Unavailable;
            assert_eq!(report.stopped.is_some(), stops, "{case}: {report:#?}");
            let (aes, password) = (of(&report, "aes"), of(&report, "password"));
            assert!(aes.reason.is_some(), "{case}: {aes:#?}");
            assert_eq!(password.reason.is_some(), stops, "{case}: {password:#?}");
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
        // It has the same name too, which a strict target does not take.
        pair.target(|target| target.repeats_names = true);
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

/// *Locate* by the mark gives other objects first: more than one answer has.
#[test]
fn a_target_that_does_not_look_at_the_mark_is_not_given_an_object_twice() {
    let versions = (Version::V2_1, Version::V2_1);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "opaque"]);
    let new = || {
        // Register gives new identifiers: only the mark tells.
        let pair = Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
        pair.target(|target| target.ignores_alternative_names = true);
        pair.run(&options.clone().only(["opaque"]));
        pair.target(|target| {
            for index in 0..12 {
                let key = KeyBlock::raw(vec![index; 32], CryptographicAlgorithm::Aes, 256);
                let key = ManagedObject::SymmetricKey(key);
                target.place(&format!("other-{index}"), key, State::Active, Vec::new());
            }
        });
        pair
    };
    // Without the journal.
    let pair = new();
    assert!(pair.run(&options).stopped.is_none());
    std::fs::remove_file(&pair.journal).unwrap();
    let before = pair.target(|target| target.live());
    let report = pair.run(&options);
    for id in ["aes", "opaque"] {
        let outcome = of(&report, id).outcome;
        assert_eq!(outcome, TransferOutcome::AlreadyThere, "{report:#?}");
    }
    assert_eq!(pair.target(|target| target.live()), before);

    // After a cut.
    let pair = new();
    pair.cut(Operation::Register, 0, How::LostAfter);
    assert!(pair.run(&options).stopped.is_some());
    let aes = of(&pair.run(&options), "aes").clone();
    assert_eq!(aes.outcome, TransferOutcome::Moved, "{aes:#?}");
    assert_eq!(pair.moved("aes").len(), 1);

    // If it does not list them all either, whether it was made is not known.
    let pair = new();
    pair.cut(Operation::Register, 0, How::LostAfter);
    assert!(pair.run(&options).stopped.is_some());
    pair.target(|target| target.furthest = 11);
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved, "{aes:#?}");
    assert!(reason(aes).contains("does not say whether"), "{aes:#?}");
    assert!(report.notes.iter().any(|note| note.contains("the target")));
    assert_eq!(pair.moved("aes").len(), 1);
}

/// Another object of the target, whose answer cannot be read, does not stop the
/// others, and is not taken for one that is not the object that is looked for.
#[test]
fn an_object_of_the_target_that_cannot_be_read_stops_no_other() {
    let versions = (Version::V2_1, Version::V2_1);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "opaque"]);
    // Register gives new identifiers: only the mark tells.
    let new = || {
        let pair = Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
        pair.target(|target| {
            target.ignores_alternative_names = true;
            for id in ["other", "other-2"] {
                let key = KeyBlock::raw(vec![7; 32], CryptographicAlgorithm::Aes, 256);
                let key = ManagedObject::SymmetricKey(key);
                target.place(id, key, State::Active, Vec::new());
            }
        });
        pair
    };
    let count = |pair: &Pair| pair.target(|target| target.live());
    let noted = |report: &TransferReport| {
        let about = |note: &&String| note.contains("cannot be read (the first is `other`: ");
        report.notes.iter().find(about).cloned()
    };

    // Only what cannot be read is something else than its names. That they are
    // asked for alone is seen in the second run, where there are some.
    let pair = new();
    pair.run(&options);
    std::fs::remove_file(&pair.journal).unwrap();
    let before = count(&pair);
    pair.target(|target| target.unreadable_whole = vec!["other".into()]);
    let report = pair.run(&options);
    for id in ["aes", "opaque"] {
        let outcome = of(&report, id).outcome;
        assert_eq!(outcome, TransferOutcome::AlreadyThere, "{report:#?}");
    }
    assert_eq!(noted(&report), None);
    assert_eq!(count(&pair), before);

    // A target that gives no names to who asks only for them.
    std::fs::remove_file(&pair.journal).unwrap();
    pair.target(|target| {
        target.unreadable_whole.clear();
        target.gives_names_alone = false;
    });
    let report = pair.run(&options);
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
    assert_eq!(count(&pair), before);

    // Nothing of them can be read: the others are moved, or known, and it is told.
    let pair = new();
    pair.target(|target| target.unreadable = vec!["other".into(), "other-2".into()]);
    let report = pair.run(&options);
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::Moved);
    let note = noted(&report).unwrap_or_else(|| panic!("{report:#?}"));
    assert!(note.contains("about 2 of its objects"), "{note}");
    std::fs::remove_file(&pair.journal).unwrap();
    let report = pair.run(&options);
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
    assert!(noted(&report).is_some());

    // After a cut, one of them may be the object that was being made.
    let pair = new();
    pair.cut(Operation::Register, 0, How::LostAfter);
    assert!(pair.run(&options).stopped.is_some());
    let made = pair.moved("aes");
    pair.target(|target| target.unreadable = made.clone());
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved, "{aes:#?}");
    assert!(reason(aes).contains("does not say whether"), "{aes:#?}");
    assert_eq!(pair.moved("aes"), made);

    // One with the identifier that Import would keep may be the object itself.
    let moves = Moves::ExportAndImport;
    let pair = Pair::new(versions, moves, moves);
    let options = wrapped().only(["aes", "password"]);
    pair.run(&options);
    std::fs::remove_file(&pair.journal).unwrap();
    let before = count(&pair);
    pair.target(|target| {
        target.ignores_alternative_names = true;
        target.unreadable = vec!["aes".into()];
    });
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved, "{aes:#?}");
    assert!(reason(aes).starts_with("target: "), "{aes:#?}");
    let password = of(&report, "password").outcome;
    assert_eq!(password, TransferOutcome::AlreadyThere);
    assert_eq!(count(&pair), before);
}

/// A run that could not see all of the source is not complete.
#[test]
fn a_source_that_does_not_list_all_leaves_the_run_incomplete() {
    let versions = (Version::V2_1, Version::V2_1);
    let moves = Moves::ExportAndImport;
    let list = |source: fn(&mut FakeServer)| {
        let pair = Pair::new(versions, moves, moves);
        pair.source(|server| {
            for index in 0..500 {
                let made = OpaqueObject {
                    opaque_data_type: 0,
                    opaque_data_value: vec![1].into(),
                };
                let made = ManagedObject::OpaqueObject(made);
                server.place(&format!("o-{index}"), made, State::PreActive, Vec::new());
            }
            source(server);
        });
        pair.run(&TransferOptions::new().dry_run(true))
    };
    // It says how many there are.
    let report = list(|source| source.furthest = 100);
    assert_eq!(report.objects.len(), 100);
    let why = report.stopped.unwrap();
    assert!(why.contains("509 objects") && why.contains("100"), "{why}");
    // It gives the same page again, and says nothing.
    let report = list(|source| source.ignores_offset_items = true);
    assert_eq!(report.objects.len(), 500);
    assert!(!report.is_complete());
    let why = report.stopped.unwrap();
    assert!(why.contains("the same 500 again"), "{why}");
    // Also a page that is short because it gives no more at once.
    let report = list(|source| {
        source.ignores_offset_items = true;
        source.longest_page = 100;
    });
    assert_eq!(report.objects.len(), 100);
    let why = report.stopped.unwrap();
    assert!(why.contains("the same 100 again"), "{why}");
    // And one that gives them all.
    let report = list(|source| source.longest_page = 100);
    assert_eq!((report.objects.len(), report.stopped), (509, None));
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
    pair.cut(Operation::Import, 0, How::LostAfter);
    assert!(pair.run(&options).stopped.is_some());
    let report = pair.run(&options);
    assert_eq!(
        of(&report, "aes").outcome,
        TransferOutcome::Moved,
        "{report:#?}"
    );
    assert_eq!(pair.target(|target| target.stored()), 2);
    // Its journal is believed.
    let again = pair.run(&options);
    assert_eq!(of(&again, "aes").outcome, TransferOutcome::AlreadyThere);
    // Register does not: the user has to look.
    let pair = Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
    pair.target(|target| target.keeps_alternative_names = false);
    pair.cut(Operation::Register, 0, How::LostAfter);
    assert!(pair.run(&options).stopped.is_some());
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::NotMoved);
    assert!(reason(aes).contains("{\"start\":\"aes\"}"), "{aes:#?}");
    assert_eq!(pair.target(|target| target.stored()), 2);
    // As the reason says.
    let journal = pair.journal().replace("{\"start\":\"aes\"}\n", "");
    std::fs::write(&pair.journal, &journal).unwrap();
    // It is there, and has the name: KMIP lets no other have it.
    let report = pair.run(&options);
    let aes = of(&report, "aes");
    assert!(reason(aes).contains("Non Unique Name"), "{aes:#?}");
    std::fs::write(&pair.journal, journal).unwrap();
    pair.target(|target| target.repeats_names = true);
    assert_eq!(
        of(&pair.run(&options), "aes").outcome,
        TransferOutcome::Moved
    );
}

/// The source was asked before the target.
#[test]
fn a_request_refused_at_the_target_does_not_say_that_nothing_was_sent() {
    let version = Version::V2_1;
    let both = Moves::ExportAndImport;
    let pair = Pair::new((version, version), both, both);
    for (refuses, nothing_was_sent) in [(0, true), (1, false)] {
        let mut clients = [&pair.from, &pair.to].map(|line| Client::over(line.clone(), version));
        clients[refuses].set_request_hook(|_| Verdict::Refuse("not now".into()));
        let [source, target] = &mut clients;
        let error = transfer(source, target, "old", &pair.journal, &wrapped()).unwrap_err();
        assert_eq!(error.kind(), kmipkit::ErrorKind::Refused);
        assert_eq!(error.nothing_was_sent(), nothing_was_sent, "{error}");
    }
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

    // A source that gives it in clear when it is asked for wrapped: no other
    // secret is asked for, in a rehearsal neither.
    for dry_run in [true, false] {
        let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
        pair.source(|source| source.wraps = Wraps::InClear);
        let options = wrapped().allow_clear_material(true).dry_run(dry_run);
        let report = pair.run(&options.only(["aes", "password"]));
        assert!(report.stopped.is_some(), "{report:#?}");
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::NotMoved);
        assert!(reason(aes).contains("was erased"), "{aes:#?}");
        let password = of(&report, "password");
        assert_eq!(password.outcome, TransferOutcome::NotMoved);
        assert!(!contains(&pair.from.travelled.lock().unwrap(), PASSWORD));
        assert!(!contains(&pair.to.travelled.lock().unwrap(), &AES));
        assert!(!pair.journal().contains("start"));
    }
}

/// A source that unwraps what it is given wrapped, as ESKM 8.54.9 does: the
/// first that comes in clear is the last that is asked for as it is stored. And
/// one that answers with an object that has no key to be wrapped.
#[test]
fn a_source_that_unwraps_what_it_stores_is_asked_once() {
    let both = (Version::V2_1, Version::V2_1);
    let new = || {
        let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
        pair.source(|source| {
            let link = Link::new(LinkType::WrappingKeyLink, "gone");
            for (id, bytes) in [("one", [21; 32]), ("two", [22; 32])] {
                let key = KeyBlock::raw(bytes.to_vec(), CryptographicAlgorithm::Aes, 256);
                let its = vec![link.to_attribute(both.0).unwrap()];
                source.place(id, ManagedObject::SymmetricKey(key), State::Active, its);
            }
        });
        pair
    };
    let pair = new();
    let report = pair.run(&wrapped().only(["one", "two"]));
    for id in ["one", "two"] {
        let object = of(&report, id);
        assert_eq!(object.material, Some(TransferMaterial::Wrapped));
        assert!(object.target_id.is_some(), "{object:#?}");
    }
    assert!(!contains(&pair.from.travelled.lock().unwrap(), &[22; 32]));
    // Without a wrapping key there is nothing else to ask for.
    let pair = new();
    let report = pair.run(&TransferOptions::new().only(["one", "two"]));
    assert!(report.stopped.is_some(), "{report:#?}");
    assert!(!contains(&pair.from.travelled.lock().unwrap(), &[22; 32]));
    // And if they may go in clear, a rehearsal does not ask for the others.
    let pair = new();
    let clear = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&clear.clone().only(["one", "two"]).dry_run(true));
    for id in ["one", "two"] {
        let object = of(&report, id);
        assert_eq!(object.material, Some(TransferMaterial::Clear));
        assert_eq!(object.outcome, TransferOutcome::WouldMove, "{object:#?}");
    }
    assert!(!contains(&pair.from.travelled.lock().unwrap(), &[22; 32]));

    // But a Sensitive one, never: neither the one that shows that the source
    // unwraps nor those after it, which are not asked for. The same if what it
    // says of Sensitive cannot be read.
    for (dry_run, unread) in [(false, false), (true, false), (false, true), (true, true)] {
        let pair = new();
        pair.source(|source| {
            source.gives_sensitive = true;
            if unread {
                source.garbles = vec![Tag::Sensitive];
            }
            for id in ["one", "two"] {
                say(source, id, Attribute::Sensitive(true));
            }
        });
        let report = pair.run(&clear.clone().only(["one", "two"]).dry_run(dry_run));
        for id in ["one", "two"] {
            let object = of(&report, id);
            assert_eq!(object.outcome, TransferOutcome::NotMoved, "{object:#?}");
            assert!(reason(object).contains("only leaves the source wrapped"));
        }
        assert!(reason(of(&report, "one")).contains("was erased"));
        assert!(!contains(&pair.from.travelled.lock().unwrap(), &[22; 32]));
        assert!(!contains(&pair.to.travelled.lock().unwrap(), &[21; 32]));
        assert!(!pair.journal().contains("start"));
    }

    // It says that it is a key, and gives an Opaque Object.
    let pair = Pair::new(both, Moves::ExportAndImport, Moves::ExportAndImport);
    pair.source(|source| {
        source.wraps = Wraps::InClear;
        source.place(
            "odd",
            ManagedObject::OpaqueObject(OpaqueObject {
                opaque_data_type: 0,
                opaque_data_value: AES.to_vec().into(),
            }),
            State::PreActive,
            vec![Attribute::ObjectType(ObjectType::SymmetricKey.into())],
        );
    });
    let report = pair.run(&wrapped().only(["odd"]));
    let odd = of(&report, "odd");
    assert!(reason(odd).contains("was erased"), "{odd:#?}");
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
        // The signature is verified here.
        assert_eq!((uses(&pair.from), uses(&pair.to)), (1, 2), "{report:#?}");
        for id in ["aes", "rsa-private", "rsa-public"] {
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

/// How a key signs is read in its public key, not in what a server says of it.
#[test]
fn a_key_whose_algorithm_is_not_said_is_used() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.source(|source| source.hides = vec![Tag::CryptographicAlgorithm]);
    let options = TransferOptions::new().allow_clear_material(true);
    let options = options.only(["rsa-private", "rsa-public"]).check_use(true);
    let report = pair.run(&options);
    for id in ["rsa-private", "rsa-public"] {
        let object = of(&report, id);
        assert_eq!(object.outcome, TransferOutcome::Moved, "{object:#?}");
        assert!(object.compared.contains(&"Use".to_string()), "{object:#?}");
    }
}

/// A key that may be used only with PSS and SHA-384 is not asked for another.
#[test]
fn a_key_is_used_with_its_own_parameters() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.source(|source| {
        let (mut its, state, bytes) = source.look("rsa-private").unwrap();
        its.push(Attribute::CryptographicParameters(
            CryptographicParameters {
                padding_method: Some(PaddingMethod::Pss.into()),
                hashing_algorithm: Some(HashingAlgorithm::Sha384.into()),
                ..Default::default()
            },
        ));
        let key = KeyBlock::new(KeyFormatType::Pkcs8, bytes.unwrap());
        source.place("rsa-private", ManagedObject::PrivateKey(key), state, its);
    });
    let options = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&options.only(["rsa-private"]).check_use(true));
    let object = of(&report, "rsa-private");
    assert!(object.compared.contains(&"Use".to_string()), "{object:#?}");
    let asked = pair.target(|target| {
        let mut requests = target.received.iter().map(|one| &one.batch_items[0]);
        let sign = requests
            .rfind(|item| item.operation == Operation::Sign)
            .unwrap();
        SignRequest::decode(&sign.payload, Version::V2_1).unwrap()
    });
    let asked = asked.cryptographic_parameters.unwrap();
    assert_eq!(asked.padding_method, Some(PaddingMethod::Pss.into()));
    let hash = Some(HashingAlgorithm::Sha384.into());
    assert_eq!(asked.hashing_algorithm, hash);
}

/// A key wrapped with another than the one of both servers is not sent: the
/// target would keep what it cannot open.
#[test]
fn what_is_not_wrapped_as_it_was_asked_is_not_sent() {
    for moves in [Moves::ExportAndImport, Moves::GetAndRegister] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.source(|source| source.wraps = Wraps::WithAnotherKey);
        let report = pair.run(&wrapped().only(["aes"]));
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::NotMoved, "{aes:#?}");
        assert!(reason(aes).contains("did not wrap it as"), "{aes:#?}");
        assert_eq!(pair.target(|target| target.stored()), 1);
    }
}

/// The wrapping key only wraps in the source and only unwraps in the target,
/// as docs/transfer.md says: that is no difference.
#[test]
fn a_wrapping_key_with_one_use_in_each_server_is_not_a_difference() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let only = |server: &mut FakeServer, id: &str, usage| {
        say(server, id, Attribute::CryptographicUsageMask(usage));
    };
    pair.source(|source| only(source, "kek-source", CryptographicUsageMask::WRAP_KEY));
    pair.target(|target| only(target, "kek-target", CryptographicUsageMask::UNWRAP_KEY));
    // And its Digest is another, which is told in a note.
    let other = Digest {
        hashing_algorithm: HashingAlgorithm::Sha256.into(),
        digest_value: Some(vec![1; 32]),
        key_format_type: Some(KeyFormatType::Raw.into()),
    };
    pair.source(|source| say(source, "kek-source", Attribute::Digest(other)));
    let report = pair.run(&wrapped().only(["kek-source", "aes"]));
    assert!(report.is_complete(), "{report:#?}");
    let kek = of(&report, "kek-source");
    assert_eq!(kek.outcome, TransferOutcome::AlreadyThere);
    for what in ["Cryptographic Usage Mask: ", "Digest: "] {
        let told = |its: &String| its.starts_with(what);
        assert!(kek.not_compared.iter().any(told), "{kek:#?}");
    }
}

/// A target whose *Import* gives an identifier of its own, and that does not
/// find by the mark: whether a run that was cut made the object is not known.
#[test]
fn an_import_that_gives_another_identifier_is_not_made_twice() {
    let moves = Moves::ExportAndImport;
    for keeps in [true, false] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.target(|target| {
            target.keeps_identifiers = keeps;
            target.locates_alternative_names = false;
        });
        let options = wrapped().only(["aes", "password"]);
        let how = match keeps {
            true => How::LostBefore,
            false => How::LostAfter,
        };
        pair.cut(Operation::Import, 0, how);
        assert!(pair.run(&options).stopped.is_some());
        let report = pair.run(&options);
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome == TransferOutcome::Moved, keeps, "{aes:#?}");
        assert_eq!(reason(aes).contains("does not say whether"), !keeps);
        assert_eq!(pair.moved("aes").len(), 1);
    }
}

/// The reason of a revocation goes with the object, and what KMIP 2.1 has no
/// code for goes in its message.
#[test]
fn the_reason_of_a_revocation_is_kept() {
    use RevocationReasonCode as Code;
    let aa = "AA Compromise";
    let hold = "Certificate Hold";
    let withdrawn = "Privilege Withdrawn";
    for (to, id, code, message, wanted, says) in [
        // Compromised, for a reason that is not a compromise.
        (
            Version::V3_0,
            "aes-leaked",
            Code::PrivilegeWithdrawn,
            Some("former admin"),
            Code::KeyCompromise,
            Some("former admin"),
        ),
        (
            Version::V3_0,
            "aes-leaked",
            Code::PrivilegeWithdrawn,
            None,
            Code::KeyCompromise,
            Some(withdrawn),
        ),
        (
            Version::V2_1,
            "aes-leaked",
            Code::Unspecified,
            Some("lost laptop"),
            Code::KeyCompromise,
            Some("lost laptop"),
        ),
        (
            Version::V3_0,
            "aes-leaked",
            Code::AaCompromise,
            None,
            Code::AaCompromise,
            None,
        ),
        (
            Version::V2_1,
            "aes-leaked",
            Code::AaCompromise,
            None,
            Code::KeyCompromise,
            Some(aa),
        ),
        (
            Version::V2_1,
            "aes-old",
            Code::CertificateHold,
            None,
            Code::Unspecified,
            Some(hold),
        ),
        (
            Version::V2_1,
            "aes-old",
            Code::CertificateHold,
            Some("x"),
            Code::Unspecified,
            Some("x"),
        ),
    ] {
        let moves = Moves::GetAndRegister;
        let pair = Pair::new((Version::V3_0, to), moves, moves);
        let reason = |code: Code, message: Option<&str>| {
            Attribute::RevocationReason(RevocationReason {
                code: code.into(),
                message: message.map(Into::into),
            })
        };
        pair.source(|source| say(source, id, reason(code, message)));
        // So that the revocation is the client's to ask for.
        pair.target(|target| target.refuses_past_dates = true);
        let report = pair.run(&TransferOptions::new().allow_clear_material(true).only([id]));
        let object = of(&report, id);
        assert_eq!(object.outcome, TransferOutcome::Moved, "{object:#?}");
        let new = object.target_id.as_deref().unwrap();
        let its = pair.target(|target| target.look(new).unwrap().0);
        assert!(its.contains(&reason(wanted, says)), "{its:#?}");
    }
    // Between the reason to revoke of 2.1 and that to deactivate of 3.0.
    let revoked = |code: Code, message: Option<&str>| {
        Attribute::RevocationReason(RevocationReason {
            code: code.into(),
            message: message.map(Into::into),
        })
    };
    let deactivated = |code: DeactivationReasonCode, message: Option<&str>| {
        Attribute::DeactivationReason(DeactivationReason {
            code: code.into(),
            message: message.map(Into::into),
        })
    };
    let (old, new) = (Version::V2_1, Version::V3_0);
    let limit = DeactivationReasonCode::UsageLimit;
    let unspecified = DeactivationReasonCode::Unspecified;
    for (versions, own, wanted) in [
        (
            (old, new),
            revoked(Code::Superseded, None),
            deactivated(unspecified, Some("Superseded")),
        ),
        (
            (new, old),
            deactivated(limit, None),
            revoked(Code::Unspecified, Some("Usage Limit")),
        ),
        (
            (new, old),
            deactivated(unspecified, None),
            revoked(Code::Unspecified, None),
        ),
    ] {
        let pair = Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
        pair.source(|source| say(source, "aes-old", own));
        pair.target(|target| target.refuses_past_dates = true);
        let options = TransferOptions::new().allow_clear_material(true);
        let report = pair.run(&options.only(["aes-old"]));
        let new = of(&report, "aes-old").target_id.clone().unwrap();
        let its = pair.target(|target| target.look(&new).unwrap().0);
        assert!(its.contains(&wanted), "{its:#?}");
    }
}

#[test]
fn an_object_that_is_not_the_same_differs() {
    let pair = Pair::new(
        (Version::V2_1, Version::V2_1),
        Moves::ExportAndImport,
        Moves::ExportAndImport,
    );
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
    let ended = RevocationReason::new(RevocationReasonCode::CessationOfOperation);
    to.revoke("password", ended).send().unwrap();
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

/// The target would take an object with the mark of another for that one.
#[test]
fn a_mark_that_the_source_has_is_not_copied() {
    for moves in [Moves::ExportAndImport, Moves::GetAndRegister] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.source(|source| say(source, "aes-old", mark("aes")));
        let options = TransferOptions::new().allow_clear_material(true);
        let options = options.only(["aes-old", "aes"]);
        let told = |object: &TransferredObject| {
            (object.lost.iter()).any(|lost| lost.contains("mark") || lost.contains("not copied"))
        };
        let rehearsal = pair.run(&options.clone().dry_run(true));
        assert!(told(of(&rehearsal, "aes-old")), "{rehearsal:#?}");
        let report = pair.run(&options);
        assert!(told(of(&report, "aes-old")), "{report:#?}");
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Moved, "{aes:#?}");
        assert!(!told(aes), "{aes:#?}");
        assert_eq!(pair.moved("aes"), [aes.target_id.clone().unwrap()]);
        assert_eq!(pair.moved("aes-old").len(), 1);
    }
}

/// Whoever makes objects in the target can give one that name.
#[test]
fn an_object_with_only_the_name_is_not_said_to_be_the_key() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let options = wrapped().only(["aes"]);
    pair.target(|target| target.digests = false);
    pair.run(&options);
    std::fs::remove_file(&pair.journal).unwrap();

    // Nothing shows that it is the same: it is told, and not only once.
    for _ in 0..2 {
        let report = pair.run(&options);
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Differs, "{aes:#?}");
        assert!(reason(aes).contains("nothing shows"), "{aes:#?}");
        assert!(!report.is_complete());
        assert!(!pair.journal().contains("done"), "{}", pair.journal());
    }
    // Its use shows it, and the journal has it from then on.
    let report = pair.run(&options.clone().check_use(true));
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
    let report = pair.run(&options);
    assert_eq!(of(&report, "aes").outcome, TransferOutcome::AlreadyThere);
    assert!(report.is_complete());
}

/// Without the journal too, and whether the target finds by the mark or not.
#[test]
fn what_was_destroyed_in_the_target_is_not_made_again() {
    for ignores in [false, true] {
        let moves = Moves::GetAndRegister;
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.target(|target| target.ignores_alternative_names = ignores);
        let options = TransferOptions::new()
            .allow_clear_material(true)
            .only(["password"]);
        let first = pair.run(&options);
        let id = of(&first, "password").target_id.clone().unwrap();
        let mut to = Client::over(pair.to.clone(), Version::V2_1);
        to.destroy(&id).send().unwrap();
        std::fs::remove_file(&pair.journal).unwrap();
        let before = pair.target(|target| target.stored());
        let report = pair.run(&options);
        let object = of(&report, "password");
        assert_eq!(object.outcome, TransferOutcome::NotMoved, "{object:#?}");
        assert!(
            reason(object).contains("it is not made again"),
            "{object:#?}"
        );
        assert_eq!(pair.target(|target| target.stored()), before);

        // A target that does not look for it, or that finds nothing by the mark
        // and destroyed too many to read each: the report says that.
        std::fs::remove_file(&pair.journal).unwrap();
        pair.target(|target| {
            target.refuses_storage = !ignores;
            target.repeats_names = true;
            for index in 0..if ignores { 500 } else { 0 } {
                let key = KeyBlock::raw(vec![1; 32], CryptographicAlgorithm::Aes, 256);
                let key = ManagedObject::SymmetricKey(key);
                target.place(&format!("gone-{index}"), key, State::Destroyed, Vec::new());
            }
        });
        let report = pair.run(&options);
        let told = |note: &&String| note.contains("archived and destroyed");
        assert_eq!(report.notes.iter().filter(told).count(), 1, "{report:#?}");
        let object = of(&report, "password");
        assert_eq!(object.outcome, TransferOutcome::Moved, "{object:#?}");
    }
}

/// A target whose *Locate* gives fewer objects at a time than it is asked for:
/// what is destroyed is looked for in every page, and the report says if there
/// may be more.
#[test]
fn what_was_destroyed_is_looked_for_in_every_page() {
    for repeats in [false, true] {
        let moves = Moves::GetAndRegister;
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.target(|target| {
            target.ignores_alternative_names = true;
            for index in 0..15 {
                let key = KeyBlock::raw(vec![1; 32], CryptographicAlgorithm::Aes, 256);
                let key = ManagedObject::SymmetricKey(key);
                target.place(&format!("gone-{index}"), key, State::Destroyed, Vec::new());
            }
        });
        let options = TransferOptions::new()
            .allow_clear_material(true)
            .only(["password"]);
        let first = pair.run(&options);
        let id = of(&first, "password").target_id.clone().unwrap();
        let mut to = Client::over(pair.to.clone(), Version::V2_1);
        to.destroy(&id).send().unwrap();
        std::fs::remove_file(&pair.journal).unwrap();
        pair.target(|target| {
            target.longest_page = 10;
            target.ignores_offset_items = repeats;
        });
        let report = pair.run(&options);
        let told = |note: &&String| note.contains("archived and destroyed");
        let told = report.notes.iter().filter(told).count();
        assert_eq!(told, usize::from(repeats), "{report:#?}");
        let outcome = match repeats {
            true => TransferOutcome::Moved,
            false => TransferOutcome::NotMoved,
        };
        assert_eq!(of(&report, "password").outcome, outcome, "{report:#?}");
    }
}

/// Cosmian KMS 5.30.0 gives a *Digest* that is not of the *Key Material* of the
/// keys it made.
#[test]
fn a_digest_of_something_else_is_not_another_key() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.source(|source| {
        for id in ["aes", "rsa-private", "rsa-public"] {
            let (mut its, state, bytes) = source.look(id).unwrap();
            let bytes = bytes.unwrap();
            let (object, format) = match id {
                "aes" => {
                    let key = KeyBlock::raw(bytes, CryptographicAlgorithm::Aes, 256);
                    (ManagedObject::SymmetricKey(key), KeyFormatType::Raw)
                }
                "rsa-private" => {
                    let key = KeyBlock::new(KeyFormatType::Pkcs8, bytes);
                    (ManagedObject::PrivateKey(key), KeyFormatType::Pkcs8)
                }
                _ => {
                    let key = KeyBlock::new(KeyFormatType::X509, bytes);
                    (ManagedObject::PublicKey(key), KeyFormatType::X509)
                }
            };
            its.push(Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: Some(vec![1; 32]),
                key_format_type: Some(format.into()),
            }));
            source.place(id, object, state, its);
        }
    });
    let options = wrapped().only(["aes", "rsa-private", "rsa-public"]);
    // Nothing else says that it is the same key.
    for object in pair.run(&options).objects {
        assert_eq!(object.outcome, TransferOutcome::Differs, "{object:#?}");
        assert!(reason(&object).starts_with("Digest: it is not the same key, or "));
    }
    let report = pair.run(&options.check_use(true));
    assert!(report.is_complete(), "{report:#?}");
    for object in &report.objects {
        assert!(object.compared.contains(&"Use".into()), "{object:#?}");
        assert!(!object.compared.contains(&"Digest".into()), "{object:#?}");
        let told = |its: &String| its.starts_with("Digest: it is another");
        assert!(object.not_compared.iter().any(told), "{object:#?}");
    }
}

/// Cosmian KMS 5.30.0 gives the attributes of a key inside it too, and keeps
/// those it is given so.
#[test]
fn the_attributes_inside_a_key_stay_in_the_source() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let old = Link::new(LinkType::PrivateKeyLink, "rsa-private");
    let old = old.to_attribute(Version::V2_1).unwrap();
    pair.source(|source| {
        let (its, state, bytes) = source.look("rsa-public").unwrap();
        let mut key = KeyBlock::new(KeyFormatType::X509, bytes.unwrap());
        if let Some(KeyValue::Plain { attributes, .. }) = &mut key.key_value {
            attributes.push(old.clone());
        }
        source.place("rsa-public", ManagedObject::PublicKey(key), state, its);
    });
    let report = pair.run(&wrapped().only(["rsa-public"]));
    assert_eq!(
        of(&report, "rsa-public").outcome,
        TransferOutcome::Moved,
        "{report:#?}"
    );
    let mut target = Client::over(pair.to.clone(), Version::V2_1);
    let object = target.get("rsa-public").send().unwrap().object;
    let Some(KeyValue::Plain { attributes, .. }) = &object.key_block().unwrap().key_value else {
        panic!("{object:?}");
    };
    assert_eq!(attributes, &[]);
}

/// What is wrapped with No Encoding is a Byte String, and a transparent key is a
/// structure: it is asked for in PKCS#8.
#[test]
fn a_private_key_that_is_kept_as_a_structure_goes_wrapped() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let mut key = KeyBlock::new(KeyFormatType::TransparentEcPrivateKey, Vec::new())
        .cryptographic_algorithm(CryptographicAlgorithm::Ec)
        .cryptographic_length(256);
    key.key_value = Some(KeyValue::Plain {
        key_material: KeyMaterial::TransparentEcPrivateKey {
            recommended_curve: RecommendedCurve::P256.into(),
            d: vec![7; 32].into(),
        },
        attributes: Vec::new(),
    });
    let its = vec![
        Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Ec.into()),
        Attribute::KeyFormatType(KeyFormatType::TransparentEcPrivateKey.into()),
    ];
    let key = ManagedObject::PrivateKey(key);
    pair.source(|source| source.place("ec", key, State::Active, its));
    let report = pair.run(&wrapped().only(["ec"]));
    let ec = of(&report, "ec");
    assert_eq!(ec.outcome, TransferOutcome::Moved, "{ec:#?}");
    assert_eq!(ec.material, Some(TransferMaterial::Wrapped));
    let (_, _, bytes) = pair.target(|target| target.look("ec").unwrap());
    let key = PKey::private_key_from_der(&bytes.unwrap()).unwrap();
    assert_eq!(key.ec_key().unwrap().private_key().to_vec(), [7; 32]);
}

/// The same of a key with its seed, of KMIP 3.0 (§3.4).
#[test]
fn a_private_key_that_is_kept_with_its_seed_goes_wrapped() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V3_0, Version::V3_0), moves, moves);
    let mut key = KeyBlock::new(KeyFormatType::SeedPrivateKey, Vec::new())
        .cryptographic_algorithm(CryptographicAlgorithm::MlDsa65);
    key.key_value = Some(KeyValue::Plain {
        key_material: KeyMaterial::SeedPrivateKey {
            seed: Some(vec![7; 32].into()),
            key: Some(vec![8; 48].into()),
        },
        attributes: Vec::new(),
    });
    let its = vec![Attribute::KeyFormatType(
        KeyFormatType::SeedPrivateKey.into(),
    )];
    let key = ManagedObject::PrivateKey(key);
    pair.source(|source| source.place("seed", key, State::Active, its));
    let report = pair.run(&wrapped().only(["seed"]));
    let seed = of(&report, "seed");
    assert_eq!(seed.outcome, TransferOutcome::Moved, "{seed:#?}");
    assert_eq!(seed.material, Some(TransferMaterial::Wrapped));
    let (_, _, bytes) = pair.target(|target| target.look("seed").unwrap());
    assert_eq!(bytes, Some(vec![8; 48]));
}

/// The *Digest* that is compared is the target's own: the source's is not sent,
/// since *Import* keeps what it is given and it would be compared with itself.
#[test]
fn a_target_that_stores_other_bytes_is_never_said_to_have_the_same_key() {
    for digests in [true, false] {
        for check_use in [true, false] {
            let pair = Pair::new(
                (Version::V2_1, Version::V2_1),
                Moves::ExportAndImport,
                Moves::ExportAndImport,
            );
            pair.target(|target| {
                target.imports_wrapped_bytes = true;
                target.digests = digests;
            });
            let report = pair.run(&wrapped().only(["aes"]).check_use(check_use));
            let (its, _, bytes) = pair.target(|target| target.look("aes").unwrap());
            assert_ne!(bytes.as_deref(), Some(&AES[..]));
            let aes = of(&report, "aes");
            assert!(!aes.compared.contains(&"Digest".to_string()), "{aes:#?}");
            assert!(!aes.compared.contains(&"Use".to_string()), "{aes:#?}");
            let told = |list: &[String]| list.iter().any(|it| it.starts_with("the material: "));
            assert_eq!(told(&aes.not_compared), !digests, "{aes:#?}");
            assert_eq!(
                aes.outcome == TransferOutcome::Differs,
                digests || check_use,
                "{aes:#?}"
            );
            assert_eq!(reason(aes).contains("Digest: "), digests, "{aes:#?}");
            assert_eq!(reason(aes).contains("Use: "), check_use, "{aes:#?}");
            assert!(!its.iter().any(|its| matches!(its, Attribute::Digest(_))));
        }
    }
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
        // Its *Name* is of `aes`.
        its.retain(|its| its.as_link().is_none() && !matches!(its, Attribute::Name(_)));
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
        assert_eq!(error.kind(), kmipkit::ErrorKind::Configuration);
        assert!(error.to_string().contains(why), "{error}");
        assert!(!error.nothing_was_sent(), "{error}");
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
    // Of an Import it is a note: `a_wrapping_key_with_another_digest`.
    refused(&pair, wrapped().register_only(true), "are not the same key");
    // The journal.
    std::fs::write(&pair.journal, "my shopping list\n").unwrap();
    refused(&pair, TransferOptions::new(), "is not a journal");
    std::fs::write(&pair.journal, "\n").unwrap();
    refused(&pair, TransferOptions::new(), "is not a journal");
    std::fs::write(&pair.journal, "milk").unwrap();
    refused(&pair, TransferOptions::new(), "is not a journal");
    refused(
        &pair,
        TransferOptions::new().dry_run(true),
        "is not a journal",
    );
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

/// With *Import* the target unwraps, and with another key it cannot: a *Digest*
/// that differs is not a reason to refuse the key a server made (Cosmian KMS
/// 5.30.0).
#[test]
fn a_wrapping_key_with_another_digest() {
    let moves = Moves::ExportAndImport;
    for is_same in [true, false] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.target(|target| {
            let (mut its, ..) = target.look("kek-target").unwrap();
            its.push(Attribute::Digest(Digest {
                hashing_algorithm: HashingAlgorithm::Sha256.into(),
                digest_value: Some(vec![1; 32]),
                key_format_type: Some(KeyFormatType::Raw.into()),
            }));
            let bytes = if is_same { KEK } else { [3; 32] };
            let key = KeyBlock::raw(bytes.to_vec(), CryptographicAlgorithm::Aes, 256);
            let key = ManagedObject::SymmetricKey(key);
            target.place("kek-target", key, State::Active, its);
        });
        let before = pair.target(|target| target.stored());
        let report = pair.run(&wrapped().only(["aes"]));
        let told = |note: &String| note.starts_with("the Digest of the wrapping key is not");
        assert!(report.notes.iter().any(told), "{report:#?}");
        let made = pair.target(|target| target.stored()) - before;
        assert_eq!((report.is_complete(), made), (is_same, is_same as usize));
    }
}

/// A *State* that came and cannot be read is not one the server does not say:
/// a wrapping key with one is refused, and of an object it is told.
#[test]
fn a_state_that_cannot_be_read_is_not_taken_for_nothing() {
    let moves = Moves::ExportAndImport;
    for (source, place) in [(true, "source"), (false, "target")] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        let garble = |server: &mut FakeServer| server.garbles = vec![Tag::State];
        match source {
            true => pair.source(garble),
            false => pair.target(garble),
        }
        let error = pair.try_run(&wrapped().only(["aes"])).unwrap_err();
        let error = error.to_string();
        let says = format!("of the {place} has a State that cannot be read");
        assert!(error.contains(&says), "{error}");
    }

    for dry_run in [true, false] {
        let clear = TransferOptions::new().allow_clear_material(true);
        let clear = clear.only(["aes", "aes-leaked"]).dry_run(dry_run);
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.source(|source| {
            source.garbles = vec![Tag::State];
            let (its, ..) = source.look("aes").unwrap();
            let key = KeyBlock::raw(AES.to_vec(), CryptographicAlgorithm::Aes, 256);
            source.place(
                "aes",
                ManagedObject::SymmetricKey(key),
                State::Destroyed,
                its,
            );
        });
        let report = pair.run(&clear);
        for id in ["aes", "aes-leaked"] {
            let told = of(&report, id).lost.iter();
            let told = told.filter(|lost| lost.starts_with("State: "));
            assert_eq!(told.count(), 1, "{report:#?}");
        }
    }

    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.target(|target| target.garbles = vec![Tag::State]);
    let clear = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&clear.only(["aes-leaked"]));
    let told = &of(&report, "aes-leaked").not_compared;
    assert!(
        told.contains(&"State: it cannot be read in the target".to_string()),
        "{told:?}"
    );
}

/// The attribute `extra`, in the object `id` of a server, instead of its own.
fn say(server: &mut FakeServer, id: &str, extra: Attribute) {
    let (mut its, state, bytes) = server.look(id).unwrap();
    its.retain(|attribute| attribute.tag() != extra.tag());
    its.push(extra);
    let key = KeyBlock::raw(bytes.unwrap(), CryptographicAlgorithm::Aes, 256);
    server.place(id, ManagedObject::SymmetricKey(key), state, its);
}

/// A key that was served is not new in the target (KMIP 2.1 §4.24).
#[test]
fn a_key_that_is_not_fresh_does_not_become_so() {
    for (moves, refuses, refuses_dates) in [
        (Moves::ExportAndImport, false, false),
        (Moves::GetAndRegister, false, false),
        (Moves::GetAndRegister, true, false),
        (Moves::GetAndRegister, false, true),
        (Moves::GetAndRegister, true, true),
    ] {
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        pair.source(|source| {
            say(source, "aes", Attribute::Fresh(false));
            say(source, "aes-old", Attribute::Fresh(true));
        });
        if refuses {
            pair.target(|target| target.refuses_attributes = vec![Tag::Fresh]);
        }
        pair.target(|target| target.refuses_past_dates = refuses_dates);
        let options = TransferOptions::new().allow_clear_material(true);
        let report = pair.run(&options.only(["aes", "aes-old"]));
        let its = |id: &str| {
            let new = of(&report, id).target_id.clone().unwrap();
            pair.target(|target| target.look(&new).unwrap().0)
        };
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Moved, "{aes:#?}");
        assert_eq!(its("aes").contains(&Attribute::Fresh(false)), !refuses);
        assert_eq!(lost(aes, "Fresh: "), refuses, "{aes:#?}");
        // What is refused for it does not cost the dates, nor the other way round.
        let dated = its("aes").contains(&Attribute::ActivationDate(MADE + 10));
        assert_eq!(dated, !refuses_dates, "{aes:#?}");
        // True is what a server says of a new object by itself; this one does not.
        assert!(!its("aes-old").contains(&Attribute::Fresh(true)));
        assert!(lost(of(&report, "aes-old"), "Fresh: "), "{report:#?}");
    }
}

/// Asked for again without what a server may refuse, there would be two.
#[test]
fn a_registration_that_is_pending_is_not_asked_for_again() {
    let moves = Moves::GetAndRegister;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.source(|source| say(source, "aes", Attribute::Fresh(false)));
    pair.cut(Operation::Register, 0, How::PendingUnnamed);
    let options = TransferOptions::new().allow_clear_material(true);
    let report = pair.run(&options.only(["aes"]));
    assert_eq!(pair.moved("aes").len(), 1, "{report:#?}");
    assert!(!pair.journal().contains("failed"), "{}", pair.journal());
}

#[test]
fn a_journal_of_another_target_is_not_believed() {
    let versions = (Version::V2_1, Version::V2_1);
    let new = || Pair::new(versions, Moves::GetAndRegister, Moves::GetAndRegister);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "aes-old"]);
    let (one, other) = (new(), new());
    let report = one.run(&options);
    other.target(|target| {
        for id in ["aes", "aes-old"] {
            let id = of(&report, id).target_id.as_deref().unwrap();
            let key = KeyBlock::raw(vec![1; 32], CryptographicAlgorithm::Aes, 256);
            let key = ManagedObject::SymmetricKey(key);
            target.place(id, key, State::Active, Vec::new());
        }
    });
    std::fs::copy(&one.journal, &other.journal).unwrap();
    let before = other.target(|target| target.live());
    let report = other.run(&options);
    for object in &report.objects {
        assert_eq!(object.outcome, TransferOutcome::NotMoved, "{object:#?}");
        assert_eq!(object.target_id, None);
        assert!(reason(object).contains("another target"), "{object:#?}");
    }
    assert_eq!(other.target(|target| target.live()), before);
}

/// What protects the key is compared, and is not only a loss.
#[test]
fn a_key_that_is_less_protected_in_the_target_differs() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    for (kept, weaker, why) in [
        (
            Attribute::Sensitive(true),
            Attribute::Sensitive(false),
            "Sensitive: true",
        ),
        (
            Attribute::Extractable(true),
            Attribute::Extractable(false),
            "Extractable: true",
        ),
    ] {
        pair.source(|source| say(source, "aes", kept));
        pair.run(&wrapped().only(["aes"]));
        pair.target(|target| say(target, "aes", weaker));
        let report = pair.run(&wrapped().only(["aes"]));
        let aes = of(&report, "aes");
        assert_eq!(aes.outcome, TransferOutcome::Differs, "{aes:#?}");
        assert!(reason(aes).contains(why), "{aes:#?}");
    }
}

/// A target that refuses the test of the key has its links all the same, and the
/// reason says that it is a refusal.
#[test]
fn an_object_that_is_not_compared_has_its_links() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.target(|target| target.refuses = vec![Operation::Encrypt]);
    let report = pair.run(&wrapped().only(["aes", "aes-old"]).check_use(true));
    let aes = of(&report, "aes");
    assert_eq!(aes.outcome, TransferOutcome::Differs);
    assert!(
        reason(aes).contains("does not say that it is another key"),
        "{aes:#?}"
    );
    let (its, ..) = pair.target(|target| target.look("aes").unwrap());
    let links: Vec<Link> = its.iter().filter_map(Attribute::as_link).collect();
    assert_eq!(links, [Link::new(LinkType::ReplacedObjectLink, "aes-old")]);
}

/// What a run was cut at goes last in the next one: Cosmian KMS 5.30.0 keeps the
/// marks and its *Locate* does not look at them, and the objects made after the
/// cut are what says that it keeps them.
#[test]
fn the_first_object_of_a_run_that_was_cut_is_made_by_the_next() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.target(|target| {
        target.ignores_alternative_names = true;
        // Another has its identifier: that it is there says nothing.
        let key = KeyBlock::raw(vec![9; 32], CryptographicAlgorithm::Aes, 256);
        let key = ManagedObject::SymmetricKey(key);
        target.place("aes", key, State::Active, Vec::new());
    });
    let options = wrapped().only(["aes", "password"]);
    pair.cut(Operation::Import, 0, How::LostBefore);
    assert!(pair.run(&options).stopped.is_some());
    let report = pair.run(&options);
    assert_eq!(
        of(&report, "aes").outcome,
        TransferOutcome::Moved,
        "{report:#?}"
    );
    assert_eq!(pair.moved("aes").len(), 1);
}

/// The same of a target whose *Locate* looks at the marks: the first object the
/// next run makes shows it, though no run ended one before.
#[test]
fn the_first_object_registered_by_a_run_that_was_cut_is_made_by_the_next() {
    for how in [How::LostBefore, How::LostAfter] {
        let moves = Moves::GetAndRegister;
        let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
        let options = TransferOptions::new()
            .allow_clear_material(true)
            .only(["aes", "password"]);
        pair.cut(Operation::Register, 0, how);
        assert!(pair.run(&options).stopped.is_some());
        let report = pair.run(&options);
        assert_eq!(
            of(&report, "aes").outcome,
            TransferOutcome::Moved,
            "{how:?}: {report:#?}"
        );
        assert_eq!(pair.moved("aes").len(), 1, "{how:?}");
    }
}

/// The table of a run that stopped has what the journal knows, since it is
/// written over that of the run before.
#[test]
fn the_table_of_a_run_that_stopped_has_what_was_moved_before() {
    let moves = Moves::GetAndRegister;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let options = TransferOptions::new()
        .allow_clear_material(true)
        .only(["aes", "aes-old", "password"]);
    let identifiers = |report: &TransferReport| -> Vec<_> {
        (report.objects.iter())
            .map(|object| object.target_id.clone().unwrap())
            .collect()
    };
    let all = identifiers(&pair.run(&options));
    pair.cut(Operation::GetAttributes, 0, How::LostBefore);
    let stopped = pair.run(&options);
    assert!(stopped.stopped.is_some());
    let text = stopped.to_text();
    assert!(text.contains("\nSTOPPED before the end: "), "{text}");
    assert_eq!(identifiers(&stopped), all);
    assert!(stopped.objects.iter().all(|object| object.reason.is_some()));
    assert_eq!(stopped.to_csv().lines().count(), 4);
    // Also of what was destroyed in the source since then.
    let mut from = Client::over(pair.from.clone(), Version::V2_1);
    from.destroy("password").send().unwrap();
    assert_eq!(identifiers(&pair.run(&options)), all);
}

#[test]
fn a_name_does_not_forge_a_line_of_the_report() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let forged = Attribute::Name(Name::new("x)\n\nabc -> def: moved"));
    pair.source(|source| say(source, "aes", forged));
    let text = pair.run(&wrapped().only(["aes"])).to_text();
    assert!(!text.lines().any(|line| line.starts_with("abc")), "{text}");
    assert!(text.contains("x)\\n\\nabc -> def: moved"), "{text}");
}

#[test]
fn a_short_wrapping_key_is_told() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let told = |report: &TransferReport| report.notes.iter().any(|note| note.contains("128 bits"));
    let options = wrapped().only(["aes"]).dry_run(true);
    assert!(!told(&pair.run(&options)));
    pair.source(|source| say(source, "kek-source", Attribute::CryptographicLength(128)));
    assert!(told(&pair.run(&options)));
}

/// It has no key, and it has the identifiers of all of them.
#[cfg(unix)]
#[test]
fn only_its_owner_reads_the_journal() {
    use std::os::unix::fs::PermissionsExt;
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.run(&wrapped().only(["aes"]));
    let mode = std::fs::metadata(&pair.journal)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// It is believed: what it says was moved is not moved again.
#[cfg(unix)]
#[test]
fn a_journal_that_others_may_have_written_is_not_read() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    let options = wrapped().only(["aes"]);
    pair.run(&options);
    let refused = |why: &str| {
        for options in [options.clone(), options.clone().dry_run(true)] {
            let error = pair.try_run(&options).unwrap_err();
            assert!(matches!(error, Error::Transfer(_)), "{error:?}");
            assert!(error.to_string().contains(why), "{error}");
        }
    };
    let mode = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&pair.journal, mode).unwrap();
    };
    mode(0o620);
    refused("others than its owner can write it");
    mode(0o602);
    refused("others than its owner can write it");
    mode(0o644);
    pair.run(&options);

    let real = pair.journal.with_extension("real");
    std::fs::rename(&pair.journal, &real).unwrap();
    symlink(&real, &pair.journal).unwrap();
    refused("it is a link");
    std::fs::remove_file(&pair.journal).unwrap();
    std::fs::remove_file(&real).unwrap();
    // A pipe is not waited for.
    let made = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&pair.journal)
        .status();
    assert!(made.unwrap().success());
    refused("not a regular file");
}

/// What the journal says and the target does not is told.
#[test]
fn what_only_the_journal_says_is_told() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.target(|target| target.keeps_alternative_names = false);
    let options = wrapped().only(["aes"]);
    let only = |report: &TransferReport| {
        (of(report, "aes").not_compared.iter()).any(|not| not.contains("only the journal"))
    };
    let (first, second) = (pair.run(&options), pair.run(&options));
    assert_eq!(of(&first, "aes").outcome, TransferOutcome::Moved);
    assert_eq!(of(&second, "aes").outcome, TransferOutcome::AlreadyThere);
    assert!(!only(&first) && only(&second), "{second:#?}");
}

/// A source can say as many attributes as a message has room for.
#[test]
fn many_attributes_do_not_hold_the_run() {
    let moves = Moves::ExportAndImport;
    let pair = Pair::new((Version::V2_1, Version::V2_1), moves, moves);
    pair.source(|source| {
        let (mut its, state, bytes) = source.look("kek-source").unwrap();
        its.extend((0..60_000).map(|number| {
            let tag = ttlv::TagId::new(0x54_1000 + number).unwrap();
            Attribute::Other(ttlv::Ttlv::new(tag, ttlv::Value::Integer(1)))
        }));
        let key = KeyBlock::raw(bytes.unwrap(), CryptographicAlgorithm::Aes, 256);
        source.place("kek-source", ManagedObject::SymmetricKey(key), state, its);
    });
    let started = std::time::Instant::now();
    let report = pair.run(&wrapped().only(["kek-source"]));
    let took = started.elapsed();
    assert!(of(&report, "kek-source").lost.len() >= 60_000);
    assert!(took < std::time::Duration::from_secs(30), "{took:?}");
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
