//! What whoever administers a central server does: validate a folder,
//! deprecate and restore a policy, and read what the server keeps (its
//! history, journal and status) (decision 0037).

#[path = "../../kmipkit/tests/certificates/mod.rs"]
mod certificates;
mod common;
mod serving;

use std::path::Path;
use std::process::Command;

use certificates::Certificates;
use common::{folder, write};
use kmipkit_agility::{
    Mode, PolicyState, SigningKey, Source, Store, TrustedKey, deprecate, restore, validate,
};
use serving::{builder as server, eventually, store, store_as};

/// The policy of every test, at `serial`.
fn policy(name: &str, serial: u64, deny: &str) -> String {
    common::policy(name, deny, "AES").replacen('\n', &format!("\nserial: {serial}\n"), 1)
}

fn everyone(folder: &Path, names: &str) {
    write(
        folder,
        "clients",
        &format!("format: 1\nclients:\n  - cn: \"*\"\n    policies: [{names}]\n"),
    );
}

fn keys() -> (SigningKey, TrustedKey) {
    let (signing, trusted, _) = keys_with_pem();
    (signing, trusted)
}

/// [`keys`], and the private one as the program reads it.
fn keys_with_pem() -> (SigningKey, TrustedKey, Vec<u8>) {
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let pem = key.private_key_to_pem_pkcs8().unwrap();
    (
        SigningKey::from_pem(&pem).unwrap(),
        TrustedKey::from_pem(&key.public_key_to_pem().unwrap()).unwrap(),
        pem,
    )
}

#[test]
fn validate_says_each_mistake_on_a_line_of_its_own() {
    let folder = folder("validate");
    write(&folder, "a", &policy("payments", 1, "DES"));
    write(&folder, "b", &policy("base", 1, "RC4"));
    everyone(&folder, "base, payments");
    assert_eq!(validate(&folder, None, &[], None), Vec::<String>::new());

    // A mistake in a file: where, as a compiler says it.
    write(&folder, "c", &policy("orders", 1, "ECD"));
    // Two files with one name.
    write(&folder, "d", &policy("base", 2, "RC4"));
    // Assignments that name what no file says, and a set that does not go
    // together: two recipes payments-dek.
    write(
        &folder,
        "e",
        &policy("billing", 1, "RC4").replace("billing-dek:", "payments-dek:"),
    );
    everyone(&folder, "payments, billing, missing");
    let mistakes = validate(&folder, None, &[], None);
    let all = mistakes.join("\n");
    assert!(
        mistakes
            .iter()
            .any(|line| line.contains("c.yaml:14:12:") && line.contains("rules[0].deny")),
        "{all}"
    );
    assert!(all.contains("2 files say name: base"), "{all}");
    assert!(
        all.contains("names policies no file says: missing"),
        "{all}"
    );
    assert!(all.contains("do not go together"), "{all}");
    // Signatures asked for: every file unsigned is a mistake.
    let (_, trusted) = keys();
    let unsigned = validate(&folder, None, &[trusted], None);
    assert!(
        unsigned
            .iter()
            .filter(|line| line.contains("signature"))
            .count()
            >= 4,
        "{unsigned:?}"
    );
}

#[test]
fn deprecate_and_restore_write_a_new_version() {
    let folder = folder("deprecate");
    write(&folder, "pay", &policy("payments", 4, "DES"));
    let written = deprecate(&folder, "payments", None).unwrap();
    assert_eq!(written, folder.join("pay.yaml"));
    let text = std::fs::read_to_string(&written).unwrap();
    let deprecated = kmipkit_agility::Policy::from_yaml(&text).unwrap();
    assert!(deprecated.deprecated());
    assert_eq!(deprecated.serial(), 5);
    // Its rules and recipes stay in the file.
    assert!(
        text.contains("no-weak") && text.contains("payments-dek"),
        "{text}"
    );
    assert!(
        deprecate(&folder, "payments", None)
            .unwrap_err()
            .contains("already")
    );
    restore(&folder, "payments", None).unwrap();
    let restored = kmipkit_agility::Policy::from_file(folder.join("pay.yaml")).unwrap();
    assert!(!restored.deprecated());
    assert_eq!(restored.serial(), 6);
    assert!(
        deprecate(&folder, "nothing", None)
            .unwrap_err()
            .contains("no file")
    );

    // Without a serial, one is added.
    write(
        &folder,
        "pay",
        &policy("payments", 0, "DES").replace("serial: 0\n", ""),
    );
    deprecate(&folder, "payments", None).unwrap();
    let text = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
    assert!(text.contains("serial: 1\ndeprecated: true\n"), "{text}");

    // A line of a text that starts as a key does is not one: YAML takes it
    // there in a policy written between braces.
    let text = "{format: 1, name: payments,\ndeprecated: true,\nrules: [{rule: r, field: Name, deny: a, reason: \"not a,\ndeprecated: since 2024,\nat all\"}],\nserial: 1\n}\n";
    write(&folder, "pay", text);
    kmipkit_agility::Policy::from_yaml(text).unwrap();
    let error = restore(&folder, "payments", None).unwrap_err();
    assert!(error.contains("by hand"), "{error}");
    let after = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
    assert_eq!(after, text);

    // A signed file is signed again, and needs the key.
    let (signing, trusted) = keys();
    write(
        &folder,
        "pay",
        &signing.sign(&policy("payments", 7, "DES")).unwrap(),
    );
    assert!(
        deprecate(&folder, "payments", None)
            .unwrap_err()
            .contains("--sign-with")
    );
    deprecate(&folder, "payments", Some(&signing)).unwrap();
    let text = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
    let signed = kmipkit_agility::Policy::from_signed_yaml(&text, &[trusted]).unwrap();
    assert!(signed.deprecated());
    assert_eq!(signed.serial(), 8);
}

#[test]
fn the_server_keeps_each_version_and_refuses_an_older_serial_across_restarts() {
    let certificates = Certificates::new();
    let folder = folder("history");
    let state = folder.join("state");
    write(&folder, "pay", &policy("payments", 3, "DES"));
    everyone(&folder, "payments");
    let first = server(&certificates, &folder)
        .state(&state)
        .start()
        .unwrap();
    write(&folder, "pay", &policy("payments", 4, "DES, RC4"));
    assert_eq!(first.refresh(), ["payments"]);
    let journal = std::fs::read_to_string(state.join("journal.jsonl")).unwrap();
    assert_eq!(journal.lines().count(), 2, "{journal}");
    assert!(journal.contains("\"serial\":4"), "{journal}");
    let kept: Vec<String> = std::fs::read_dir(state.join("history").join("payments"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert!(
        kept.iter().any(|name| name.starts_with("0004-")),
        "{kept:?}"
    );

    // An old file put back: not published, and said among the problems.
    write(&folder, "pay", &policy("payments", 3, "DES"));
    assert!(first.refresh().is_empty());
    let problems = first.status().problems;
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("not above 4")),
        "{problems:?}"
    );
    drop(first);

    // After a restart too: the journal remembers, and the version published
    // last is published again from the history, not taken away.
    let again = server(&certificates, &folder)
        .state(&state)
        .start()
        .unwrap();
    let published = again.status().policies;
    assert_eq!(published.len(), 1, "{published:?}");
    assert_eq!(published[0].serial, 4);
    write(&folder, "pay", &policy("payments", 5, "DES"));
    assert_eq!(again.refresh(), ["payments"]);
    // validate with the state says the same of a serial going down.
    write(&folder, "pay", &policy("payments", 2, "DES"));
    let mistakes = validate(&folder, None, &[], Some(&state));
    assert!(
        mistakes.iter().any(|line| line.contains("not above 5")),
        "{mistakes:?}"
    );
}

#[test]
fn a_journal_line_cut_short_is_taken_away_and_a_mended_file_leaves_the_problems() {
    let certificates = Certificates::new();
    let folder = folder("torn");
    let state = folder.join(".state");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    drop(server(&certificates, &folder).start().unwrap());
    let journal = state.join("journal.jsonl");
    let whole = std::fs::read_to_string(&journal).unwrap();
    std::fs::write(&journal, format!("{whole}{{\"time\":1,\"pol")).unwrap();
    let server = server(&certificates, &folder).start().unwrap();
    assert_eq!(std::fs::read_to_string(&journal).unwrap(), whole);

    // A file that says no name is a problem until it is mended.
    write(&folder, "broken", "format: 1\n");
    server.refresh();
    assert_eq!(server.status().problems.len(), 1);
    write(&folder, "broken", &policy("other", 1, "RC4"));
    server.refresh();
    assert!(
        server.status().problems.is_empty(),
        "{:?}",
        server.status().problems
    );
}

#[test]
fn a_state_folder_that_cannot_be_written_keeps_the_server_from_starting() {
    let certificates = Certificates::new();
    let folder = folder("no-state");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    // A file where the folder should be.
    std::fs::write(folder.join("blocked"), "").unwrap();
    let error = server(&certificates, &folder)
        .state(folder.join("blocked"))
        .start()
        .unwrap_err();
    assert!(error.to_string().contains("--state"), "{error}");
}

#[test]
fn the_status_says_where_each_program_stands() {
    let certificates = Certificates::new();
    let folder = folder("status");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    write(&folder, "base", &policy("base", 1, "RC4"));
    everyone(&folder, "base, payments");
    let server = server(&certificates, &folder).start().unwrap();
    let store = store(&certificates, &server).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    let applied = eventually("both applied", || {
        let status = server.status();
        let client = status.clients.first()?.clone();
        (client.policies.len() == 2
            && client
                .policies
                .iter()
                .all(|(_, state)| *state == PolicyState::Applied))
        .then_some(client)
    });
    assert_eq!(applied.line, Some(1));
    assert_eq!(applied.cn.as_deref(), Some("client"));

    // Deprecated: the program stops applying it, and the status says so.
    deprecate(&folder, "payments", None).unwrap();
    server.refresh();
    eventually("payments deprecated there", || {
        let status = server.status();
        let client = status.clients.first()?.clone();
        client
            .policies
            .contains(&("payments".to_string(), PolicyState::Deprecated))
            .then_some(())
    });
    assert_eq!(guard.policies().len(), 1);
    let status = server.status();
    assert!(
        status
            .policies
            .iter()
            .any(|policy| policy.name == "payments" && policy.deprecated)
    );
    assert!(!status.has_trouble(), "{status}");

    // status.json says the same, and the program shows it.
    let path = folder.join(".state").join("status.json");
    let written = eventually("status.json", || {
        let text = std::fs::read_to_string(&path).ok()?;
        let read = kmipkit_agility::Status::from_json(&text).unwrap();
        let mut now = server.status();
        now.written = read.written;
        (read == now).then_some(read)
    });
    let shown = written.to_string();
    assert!(shown.contains("payments: deprecated"), "{shown}");
    let output = Command::new(env!("CARGO_BIN_EXE_kmipkit-agility-server"))
        .args(["status", "--folder"])
        .arg(&folder)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("POLICIES"));

    // A mistake makes the status, and the program, say there is trouble.
    write(&folder, "bad", &policy("bad", 1, "ECD"));
    server.refresh();
    assert!(server.status().has_trouble());
}

#[test]
fn a_store_with_signatures_keeps_a_policy_withdrawn_and_the_server_knows() {
    let certificates = Certificates::new();
    let folder = folder("kept");
    let (signing, trusted) = keys();
    write(
        &folder,
        "pay",
        &signing.sign(&policy("payments", 1, "DES")).unwrap(),
    );
    write(
        &folder,
        "base",
        &signing.sign(&policy("base", 1, "RC4")).unwrap(),
    );
    everyone(&folder, "base, payments");
    let server = server(&certificates, &folder).start().unwrap();
    let store = store(&certificates, &server).signed_by(trusted).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    // Not only listening: the server asks for a policy back on a connection
    // where it sent it.
    eventually("both sent", || {
        server
            .clients()
            .iter()
            .any(|client| client.deliveries.len() == 2)
            .then_some(())
    });
    everyone(&folder, "base");
    server.refresh();
    let state = eventually("kept", || {
        let status = server.status();
        status
            .clients
            .first()?
            .policies
            .iter()
            .find(|(name, _)| name == "payments")
            .map(|(_, state)| state.clone())
            .filter(|state| matches!(state, PolicyState::Kept(_)))
    });
    assert!(
        format!("{state:?}").contains("signed deprecation"),
        "{state:?}"
    );
    assert_eq!(guard.policies().len(), 2);

    // A deprecated policy is not applied: withdrawn, it is not kept.
    deprecate(&folder, "base", Some(&signing)).unwrap();
    server.refresh();
    eventually("deprecated", || (guard.policies().len() == 1).then_some(()));
    everyone(&folder, "");
    server.refresh();
    let base = eventually("withdrawn", || {
        let answer = server
            .clients()
            .into_iter()
            .find(|client| client.listening)?
            .deliveries
            .iter()
            .find(|delivery| delivery.policy == "base")
            .map(|delivery| delivery.answer.clone());
        match answer {
            Some(kmipkit_agility::Answer::Kept(why)) => Some(Some(why)),
            Some(_) => None,
            None => Some(None),
        }
    });
    assert_eq!(base, None);
}

#[test]
fn a_store_that_refused_the_last_version_still_says_it_keeps_the_policy() {
    let certificates = Certificates::new();
    let folder = folder("kept-older");
    let (signing, trusted) = keys();
    write(
        &folder,
        "pay",
        &signing.sign(&policy("payments", 1, "DES")).unwrap(),
    );
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    let store = store(&certificates, &server).signed_by(trusted).build();
    let guard = store.guard(Mode::Enforce).unwrap();
    eventually("listening", || {
        server
            .clients()
            .iter()
            .any(|client| client.listening)
            .then_some(())
    });
    // A version without a signature: the store refuses it, keeps the first.
    write(&folder, "pay", &policy("payments", 2, "DES"));
    server.refresh();
    eventually("refused", || {
        let status = server.status();
        status
            .clients
            .first()?
            .policies
            .iter()
            .find_map(|(_, state)| matches!(state, PolicyState::Refused(_)).then_some(()))
    });
    // No longer given: the Notify names the version refused, and the store
    // says it keeps the policy all the same.
    write(
        &folder,
        "base",
        &signing.sign(&policy("base", 1, "RC4")).unwrap(),
    );
    everyone(&folder, "base");
    server.refresh();
    eventually("kept", || {
        let status = server.status();
        status
            .clients
            .first()?
            .policies
            .iter()
            .find_map(|(name, state)| {
                (name == "payments" && matches!(state, PolicyState::Kept(_))).then_some(())
            })
    });
    assert!(
        guard
            .policies()
            .iter()
            .any(|policy| policy.name() == "payments")
    );
}

#[test]
fn the_program_validates_and_says_so_with_its_exit_code() {
    let folder = folder("program");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let run = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_kmipkit-agility-server"))
            .args(arguments)
            .arg("--folder")
            .arg(&folder)
            .output()
            .unwrap()
    };
    assert!(run(&["validate"]).status.success());
    write(&folder, "bad", &policy("bad", 1, "ECD"));
    let failed = run(&["validate"]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&failed.stdout).contains("bad.yaml:"));
    std::fs::remove_file(folder.join("bad.yaml")).unwrap();
    assert!(run(&["deprecate", "payments"]).status.success());
    assert!(run(&["restore", "payments"]).status.success());
    assert_eq!(run(&["restore", "payments"]).status.code(), Some(2));
    assert_eq!(
        run(&["status"]).status.code(),
        Some(2),
        "no status.json yet"
    );
    // Over the limit, although the part read ends in half a character.
    let big = folder.join("big.txt");
    std::fs::write(&big, format!("#{}", "\u{e9}".repeat(1024 * 1024))).unwrap();
    let output = run(&["check", big.to_str().unwrap(), "--cn", "*"]);
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("at most 262144"), "{said}");
    // A word it does not take is not passed over.
    for command in ["validate", "status"] {
        let output = run(&[command, "elsewhere"]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("elsewhere"));
    }
}

#[test]
fn what_is_not_a_file_is_said_and_never_waited_for() {
    let folder = folder("not-files");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    std::fs::create_dir(folder.join("sub.yaml")).unwrap();
    let long = format!("format: 1\nname: long\n#{}", "\u{f1}".repeat(1024 * 1024));
    write(&folder, "long", &long);
    let mistakes = validate(&folder, None, &[], None);
    let said = |file: &str, what: &str| {
        mistakes
            .iter()
            .any(|one| one.contains(file) && one.contains(what))
    };
    assert!(said("sub.yaml", "not a file"), "{mistakes:?}");
    assert!(said("long.yaml", "at most"), "{mistakes:?}");

    // The mkfifo that comes with Git for Windows makes no pipe there.
    if cfg!(windows) {
        return;
    }
    std::fs::remove_file(folder.join("clients.yaml")).unwrap();
    let made = Command::new("mkfifo")
        .arg(folder.join("clients.yaml"))
        .status();
    if made.is_ok_and(|status| status.success()) {
        let mistakes = validate(&folder, None, &[], None);
        let said = |one: &String| one.contains("clients.yaml") && one.contains("not a file");
        assert!(mistakes.iter().any(said), "{mistakes:?}");
    }
}

#[test]
fn what_a_program_says_does_not_reach_the_terminal_as_it_came() {
    let text = r#"{"policies": [], "clients": [{"number": 1, "identity": "CN=x", "cn": "x\u001b[2J", "line": 1, "connected": true, "since": 0, "policies": [{"policy": "payments", "state": "refused", "why": "no\n\u001b[31mapplied"}]}], "problems": []}"#;
    let shown = kmipkit_agility::Status::from_json(text)
        .unwrap()
        .to_string();
    assert!(!shown.contains('\u{1b}'), "{shown:?}");
    assert!(!shown.contains("no\n"), "{shown:?}");
}

#[test]
fn a_restart_while_a_file_assigned_is_gone_or_wrong_publishes_it_from_the_history() {
    let certificates = Certificates::new();
    let folder = folder("restart-gone");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    write(&folder, "bill", &policy("billing", 1, "RC4"));
    everyone(&folder, "payments, billing");
    drop(server(&certificates, &folder).start().unwrap());

    std::fs::remove_file(folder.join("bill.yaml")).unwrap();
    let again = server(&certificates, &folder).start().unwrap();
    assert_eq!(again.status().policies.len(), 2);
    drop(again);
    write(&folder, "bill", ":::");
    let again = server(&certificates, &folder).start().unwrap();
    assert_eq!(again.status().policies.len(), 2);
}

#[test]
fn validate_writes_nothing() {
    let certificates = Certificates::new();
    let folder = folder("validate-reads");
    let state = folder.join(".state");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    drop(server(&certificates, &folder).start().unwrap());
    // As the server leaves it while it writes a line.
    let journal = state.join("journal.jsonl");
    let writing = format!(
        "{}{{\"time\":1,\"pol",
        std::fs::read_to_string(&journal).unwrap()
    );
    std::fs::write(&journal, &writing).unwrap();
    assert!(validate(&folder, None, &[], Some(&state)).is_empty());
    assert_eq!(std::fs::read_to_string(&journal).unwrap(), writing);
}

#[test]
fn a_journal_version_that_is_not_the_server_s_is_refused() {
    let certificates = Certificates::new();
    let folder = folder("journal-version");
    let state = folder.join(".state");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    std::fs::create_dir_all(&state).unwrap();
    // Its digits name a file of the history: no path may be made of them.
    std::fs::write(
        state.join("journal.jsonl"),
        "{\"time\":1,\"policy\":\"payments\",\"version\":\"payments-../../x\",\"serial\":1}\n",
    )
    .unwrap();
    let error = server(&certificates, &folder).start().unwrap_err();
    assert!(
        error.to_string().contains("not one the server names"),
        "{error}"
    );
}

#[test]
fn the_largest_serial_cannot_be_raised() {
    let folder = folder("largest-serial");
    write(&folder, "pay", &policy("payments", u64::MAX, "DES"));
    let error = deprecate(&folder, "payments", None).unwrap_err();
    assert!(error.contains("the largest there is"), "{error}");
}

/// The lines logged, but those of debugging, by any test of this binary, each
/// after the thread that logged it.
static LOGGED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

struct Logged;

impl log::Log for Logged {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let line = format!("{:?} {}", std::thread::current().id(), record.args());
            LOGGED.lock().unwrap().push(line);
        }
    }

    fn flush(&self) {}
}

fn keep_logs() {
    // Another test may have done it.
    let _ = log::set_logger(&Logged);
    log::set_max_level(log::LevelFilter::Info);
}

/// The name in a certificate is whoever asked for it's to write: it cannot
/// end the line of the log and write another.
#[test]
fn the_name_of_a_client_is_one_line_of_the_log() {
    keep_logs();
    let certificates = Certificates::new();
    let folder = folder("forged-log");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    let forged = "eve\nconnection 9 from CN=root";
    let store = store_as(&certificates, &server, forged).build();
    store.guard(Mode::Enforce).unwrap();
    let logged = LOGGED.lock().unwrap().clone();
    let mut lines = logged.iter().filter(|line| line.contains("CN=eve"));
    let line = lines.next().expect("the connection is logged");
    assert!(!line.contains('\n'), "{line}");
}

/// Without the serials it took, a program that starts again takes an older
/// policy that was signed then: it is said, once.
#[test]
fn a_store_that_forgets_the_serials_of_signed_policies_says_so() {
    keep_logs();
    let (signing, trusted) = keys();
    let folder = folder("forgotten-serials");
    let text = signing.sign(&policy("payments", 1, "DES")).unwrap();
    write(&folder, "payments", &text);
    // Other tests make such stores at the same time, on their own threads.
    let this = format!("{:?} ", std::thread::current().id());
    let warned = || {
        let logged = LOGGED.lock().unwrap();
        logged
            .iter()
            .filter(|line| line.starts_with(&this) && line.contains("remember_serials"))
            .count()
    };
    let before = warned();
    let remembers = Store::builder(Source::folder(&folder))
        .signed_by(trusted.clone())
        .remember_serials(folder.join("serials.json"))
        .build();
    remembers.guard(Mode::Enforce).unwrap();
    assert_eq!(warned(), before);
    let forgets = Store::builder(Source::folder(&folder))
        .signed_by(trusted)
        .build();
    for _ in 0..2 {
        forgets.guard(Mode::Enforce).unwrap();
    }
    assert_eq!(warned(), before + 1);
}

#[test]
fn a_problem_that_stays_is_logged_once() {
    keep_logs();
    let certificates = Certificates::new();
    let folder = folder("logged-once");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    write(&folder, "broken", "format: 1\n");
    write(&folder, "clients", "format: 1\nclients: x\n");
    for _ in 0..3 {
        server.refresh();
        assert_eq!(server.status().problems.len(), 2);
    }
    let lines = |file: &str| {
        let path = folder.join(file).display().to_string();
        LOGGED
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.contains(&path))
            .count()
    };
    assert_eq!(lines("broken.yaml"), 1);
    assert_eq!(lines("clients.yaml"), 1);
}

#[test]
fn a_version_that_cannot_be_kept_is_not_published() {
    let certificates = Certificates::new();
    let folder = folder("not-kept");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    // A file where the history of the policy should be.
    let history = folder.join(".state").join("history").join("payments");
    std::fs::rename(&history, folder.join("away")).unwrap();
    std::fs::write(&history, "").unwrap();
    write(&folder, "pay", &policy("payments", 2, "DES, RC4"));
    assert!(server.refresh().is_empty());
    let status = server.status();
    assert_eq!(status.policies[0].serial, 1);
    assert!(
        status
            .problems
            .iter()
            .any(|why| why.contains("not be kept")),
        "{:?}",
        status.problems
    );
    std::fs::remove_file(&history).unwrap();
    std::fs::rename(folder.join("away"), &history).unwrap();
    assert_eq!(server.refresh(), ["payments"]);
    assert!(server.status().problems.is_empty());
}

#[test]
fn a_journal_cut_inside_a_character_is_read() {
    let certificates = Certificates::new();
    let folder = folder("torn-character");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    drop(server(&certificates, &folder).start().unwrap());
    let journal = folder.join(".state").join("journal.jsonl");
    let whole = std::fs::read(&journal).unwrap();
    std::fs::write(&journal, [&whole[..], b"{\"policy\":\"pa\xc3"].concat()).unwrap();
    server(&certificates, &folder).start().unwrap();
    assert_eq!(std::fs::read(&journal).unwrap(), whole);
}

#[test]
fn a_file_changed_since_it_was_signed_is_not_signed_again() {
    let folder = folder("sign-tampered");
    let (signing, _) = keys();
    let text = policy("payments", 1, "DES, RC4").replacen(
        "serial: 1\n",
        "serial: 1\ndeprecated: true\n",
        1,
    );
    let signed = signing.sign(&text).unwrap();
    let tampered = signed.replace("DES, RC4", "DES");
    let unsigned = text.replace("DES, RC4", "DES");
    for wrong in [&tampered, &unsigned] {
        write(&folder, "pay", wrong);
        let error = restore(&folder, "payments", Some(&signing)).unwrap_err();
        assert!(error.contains("not signed again"), "{error}");
        let left = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
        assert_eq!(left, **wrong);
    }
    write(&folder, "pay", &signed);
    restore(&folder, "payments", Some(&signing)).unwrap();
}

#[test]
fn a_new_version_over_the_limit_is_not_written() {
    let folder = folder("over-the-limit");
    let text = policy("payments", 1, "DES");
    let padding = "#".repeat(256 * 1024 - text.len() - 1);
    let text = format!("{text}{padding}\n");
    write(&folder, "pay", &text);
    let error = deprecate(&folder, "payments", None).unwrap_err();
    assert!(error.contains("at most"), "{error}");
    assert_eq!(
        std::fs::read_to_string(folder.join("pay.yaml")).unwrap(),
        text
    );
}

#[test]
fn validate_puts_the_policies_of_a_line_together_as_a_program_does() {
    let folder = folder("order");
    let fill = |name: &str, bits: u32| {
        format!(
            "format: 1\nname: {name}\nrules:\n  - rule: length\n    operations: [Create]\n    field: Cryptographic Length\n    fill: {bits}\n"
        )
    };
    write(&folder, "a", &fill("a", 128));
    write(&folder, "b", &fill("b", 256));
    write(
        &folder,
        "c",
        "format: 1
name: c
recipes:
  dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
rules:
  - rule: only-256
    operations: [Create]
    field: Cryptographic Length
    allow: 256
",
    );
    // The line names first the one that would do: programs go by name.
    everyone(&folder, "b, a, c");
    let mistakes = validate(&folder, None, &[], None);
    assert!(
        mistakes
            .iter()
            .any(|line| line.contains("do not go together")),
        "{mistakes:?}"
    );
}

#[test]
fn a_status_is_shown_whole_and_only_a_status_is_read() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let client = |line: &str, connected: bool, ago: u64, policies: &str| {
        format!(
            r#"{{"number": 1, "identity": "CN=x, O=y", "cn": null, "line": {line}, "connected": {connected}, "since": {}, "policies": [{policies}]}}"#,
            now - ago
        )
    };
    let given = r#"{"policy": "a", "state": "pending"}, {"policy": "b", "state": "kept", "why": "signed"}, {"policy": "c", "state": "applied"}, {"policy": "d", "state": "deprecated"}"#;
    let text = format!(
        r#"{{"policies": [{{"name": "a", "version": "a-1", "serial": 3, "state": "in force", "since": {}}}], "clients": [{}, {}], "problems": ["wrong file"]}}"#,
        now - 2 * 86_400 - 60,
        client("4", true, 2 * 3600 + 60, given),
        client("null", false, 150, ""),
    );
    let status = kmipkit_agility::Status::from_json(&text).unwrap();
    assert!(status.has_trouble());
    assert_eq!(
        status.to_string(),
        "POLICIES
  a  a-1  serial 3  in force  for 2 days

CLIENTS
  CN=x, O=y  line 4  connected 2 h  a: pending  b: kept (signed)  c: applied  d: deprecated
  CN=x, O=y  no line  gone 2 min  refused

PROBLEMS
  wrong file
"
    );
    assert_eq!(
        kmipkit_agility::Status::from_json(&status.to_json()).unwrap(),
        status
    );
    for wrong in [
        "",
        "[]",
        r#"{"policies": [{}], "clients": [], "problems": []}"#,
        r#"{"policies": [], "clients": [{}], "problems": []}"#,
        r#"{"policies": [], "clients": [], "problems": [1]}"#,
    ] {
        let error = kmipkit_agility::Status::from_json(wrong).unwrap_err();
        assert_eq!(error, "not a status of the central server", "{wrong}");
    }
}

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kmipkit-agility-server"))
}

/// The program as it is run: every option is used, and a store is served.
#[cfg(unix)] // stopped with a signal
#[test]
fn the_program_serves_with_each_of_its_options() {
    use std::io::BufRead as _;
    let certificates = Certificates::new();
    let (folder, own) = (folder("serves"), folder("serves-own"));
    let (signing, trusted) = {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        std::fs::write(own.join("trusted.pem"), key.public_key_to_pem().unwrap()).unwrap();
        let private = key.private_key_to_pem_pkcs8().unwrap();
        std::fs::write(own.join("signing.pem"), &private).unwrap();
        (SigningKey::from_pem(&private).unwrap(), "trusted.pem")
    };
    write(
        &folder,
        "pay",
        &signing.sign(&policy("payments", 1, "DES")).unwrap(),
    );
    // Not signed: not published.
    write(&folder, "bill", &policy("billing", 1, "DES"));
    everyone(&own, "payments");
    let file = |name: &str, bytes: Vec<u8>| {
        std::fs::write(own.join(name), bytes).unwrap();
        own.join(name)
    };
    let certificate = file("server.pem", certificates.server.certificate_pem());
    let key = file("server.key", certificates.server.key_pem());
    let ca = file("ca.pem", certificates.authority.certificate_pem());

    /// Stopped when the test ends, however it does.
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let lists = own.join("lists.pem");
    std::fs::write(&lists, certificates.authority.revocation_list(&[], 30)).unwrap();
    let mut running = Running(
        program()
            .arg("--folder")
            .arg(&folder)
            .arg("--certificate")
            .arg(&certificate)
            .arg("--key")
            .arg(&key)
            .arg("--ca")
            .arg(&ca)
            .arg("--clients")
            .arg(own.join("clients.yaml"))
            .arg("--state")
            .arg(own.join("state"))
            .arg("--trusted")
            .arg(own.join(trusted))
            .args(["--address", "127.0.0.1:0", "--every", "0.2"])
            .args([
                "--ping",
                "0.5",
                "--timeout",
                "5",
                "--handshake-timeout",
                "3",
            ])
            .args(["--handshakes", "4", "--handshakes-per-address", "2"])
            .args(["--max-connections", "8", "--message-timeout", "7"])
            .args(["--max-connections-per-client", "6"])
            .args(["--max-message-size", "1000000"])
            .args(["--max-message-items", "1000"])
            .args(["--client-name", "elsewhere.example"])
            .args(["--client-name", "client"])
            .args(["--minimum-tls-version", "1.3"])
            .args(["--cipher-list", "ECDHE+AESGCM"])
            .args(["--cipher-suites", "TLS_AES_256_GCM_SHA384"])
            .arg("--crl-file")
            .arg(&lists)
            .env("KMIPKIT_LOG", "info")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(running.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port: u16 = line
        .trim()
        .strip_prefix("listening on 127.0.0.1:")
        .unwrap_or_else(|| panic!("{line:?}"))
        .parse()
        .unwrap();
    let config = certificates.config();
    // The TLS the options ask for, and no other.
    use kmipkit::transport::tls::{TlsTransport, TlsVersion};
    let accepted = TlsTransport::connect("localhost", port, &config).unwrap();
    assert_eq!(accepted.cipher_suite(), Some("TLS_AES_256_GCM_SHA384"));
    let older = config.clone().maximum_version(TlsVersion::Tls12);
    assert!(TlsTransport::connect("localhost", port, &older).is_err());
    let store = kmipkit_agility::Store::builder(kmipkit_agility::Source::central(move || {
        kmipkit::Client::builder("localhost")
            .port(port)
            .tls(config.clone())
            .connect()
    }))
    .build();
    let guard = store.guard(Mode::Enforce).unwrap();
    assert_eq!(guard.policies().len(), 1);
    // `deprecate` signs with the key given, and --every reads it.
    let output = program()
        .args(["deprecate", "payments", "--folder"])
        .arg(&folder)
        .arg("--sign-with")
        .arg(own.join("signing.pem"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    eventually("deprecated", || guard.policies().is_empty().then_some(()));
    // The state is where it was told, and `status` reads it there.
    let shown = eventually("the status", || {
        let output = program()
            .args(["status", "--state"])
            .arg(own.join("state"))
            .output()
            .unwrap();
        let shown = String::from_utf8(output.stdout).unwrap();
        shown.contains("payments: deprecated").then_some(shown)
    });
    assert!(
        shown.contains("PROBLEMS") && shown.contains("billing"),
        "{shown}"
    );
    assert!(!folder.join(".state").exists());

    // `validate` with the same files says the same.
    let validate = |clients: &Path| {
        program()
            .args(["validate", "--folder"])
            .arg(&folder)
            .arg("--clients")
            .arg(clients)
            .arg("--trusted")
            .arg(own.join(trusted))
            .arg("--state")
            .arg(own.join("state"))
            .output()
            .unwrap()
    };
    let output = validate(&own.join("clients.yaml"));
    let said = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert_eq!(said.lines().count(), 1, "{said}");
    assert!(said.contains("bill.yaml"), "{said}");

    // The list of the authority is read again for each connection. With TLS 1.3 a
    // client hears that it is not let in when it reads.
    let answered = || {
        use kmipkit::transport::Transport;
        let request = kmipkit::ttlv::Ttlv::structure(kmipkit::spec::Tag::RequestMessage, vec![]);
        let request = kmipkit::ttlv::encode(&request).unwrap();
        TlsTransport::connect("localhost", port, &certificates.config())
            .is_ok_and(|mut opened| opened.exchange(&request).is_ok())
    };
    assert!(answered());
    let revoked = [&certificates.client];
    std::fs::write(&lists, certificates.authority.revocation_list(&revoked, 30)).unwrap();
    assert!(!answered());

    let _ = running.0.kill();
    let mut log = String::new();
    std::io::Read::read_to_string(&mut running.0.stderr.take().unwrap(), &mut log).unwrap();
    assert!(
        log.contains("INFO central server of policies listening on"),
        "{log}"
    );
}

#[test]
fn the_program_says_what_is_wrong_with_its_options() {
    let run = |arguments: &[&str]| {
        let output = program().args(arguments).output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (
            output.status.code(),
            text(&output.stdout),
            text(&output.stderr),
        )
    };
    let (code, out, _) = run(&["--help"]);
    assert_eq!(code, Some(0));
    assert!(out.contains("Usage:"), "{out}");
    for (arguments, says) in [
        (&[][..], "--folder is required"),
        (&["--folder", "x"], "--certificate is required"),
        (&["--folder"], "--folder: a value is missing"),
        (&["--folders", "x"], "--folders: not an option"),
        (&["--every", "0"], "not a number of seconds above 0"),
        (&["--ping", "soon"], "not a number of seconds above 0"),
        (&["--handshakes", "0"], "not a whole number above 0"),
        (&["--minimum-tls-version", "1.1"], "is not 1.2 or 1.3"),
        (&["--max-connections", "1.5"], "not a whole number above 0"),
        (
            &["--max-connections-per-client", "0"],
            "not a whole number above 0",
        ),
        (&["--max-message-size", "2M"], "not a whole number above 0"),
        (
            &["--max-message-items", "0"],
            "not a whole number above 0",
        ),
        (&["status"], "--state or --folder is required"),
        (&["validate"], "--folder is required"),
        (
            &["validate", "--cn", "x"],
            "--cn: not an option of validate",
        ),
        (&["deprecate", "--folder", "x"], "takes one policy's name"),
        (&["check", "--cn", "x"], "takes the file of one policy"),
        (
            &["validate", "--folder", "x", "--trusted", "/nonexistent.pem"],
            "/nonexistent.pem: ",
        ),
    ] {
        let (code, _, error) = run(arguments);
        assert_eq!(code, Some(2), "{arguments:?}: {error}");
        let first = error.lines().next().unwrap_or_default();
        assert!(first.contains(says), "{arguments:?}: {first}");
    }
    // Options that are right, of a server that cannot start.
    let (code, _, error) = run(&[
        "--folder",
        "/nonexistent",
        "--certificate",
        "a",
        "--key",
        "b",
        "--ca",
        "c",
    ]);
    assert_eq!(code, Some(1));
    assert!(error.contains("the server could not start: "), "{error}");
}

/// Text that would end a line and write another, and clear a terminal.
const FORGED: &str = "x\nfolder: ok\u{1b}[2J";

/// The names in a folder are of whoever writes in it, signed or not.
#[test]
fn a_mistake_is_one_line_whatever_the_names_are() {
    let folder = folder("forged-mistakes");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    let quoted = FORGED.replace('\n', "\\n").replace('\u{1b}', "\\e");
    everyone(&folder, &format!("payments, \"{quoted}\""));
    if cfg!(unix) {
        std::fs::write(folder.join(format!("{FORGED}.yaml")), "- a\n").unwrap();
    }
    let mistakes = validate(&folder, None, &[], None);
    assert_eq!(mistakes.len(), 1 + usize::from(cfg!(unix)), "{mistakes:?}");
    for mistake in &mistakes {
        assert!(!mistake.contains(['\n', '\u{1b}']), "{mistake:?}");
        assert!(mistake.contains("x\\nfolder: ok\\u{1b}[2J"), "{mistake}");
    }
    let mut run = program();
    run.args(["validate", "--folder"]).arg(&folder);
    let output = String::from_utf8(run.output().unwrap().stdout).unwrap();
    assert_eq!(output.lines().count(), mistakes.len(), "{output}");
    // Nor what `deprecate` says of a file.
    write(&folder, "other", &format!("name: \"{quoted}\"\n"));
    let why = deprecate(&folder, FORGED, None).unwrap_err();
    assert!(!why.contains(['\n', '\u{1b}']), "{why:?}");
}

#[test]
fn a_name_in_the_folder_is_one_line_of_the_log() {
    keep_logs();
    let certificates = Certificates::new();
    let folder = folder("forged-names");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    // Two files of one name, which is read before any signature.
    let quoted = "eve-name\\nINFO policy \\\"payments\\\": published\\e[2J";
    for file in ["one", "two"] {
        write(&folder, file, &format!("name: \"{quoted}\"\n"));
    }
    // Windows has no file whose name has the end of a line: there it is a question like
    // any other.
    let end = if cfg!(windows) { "" } else { "\n" };
    let question = format!(".state/checks/a{end}forged-question.question.json");
    std::fs::write(folder.join(question), "{").unwrap();
    server.refresh();
    let logged = |what: &str| -> Vec<String> {
        let logged = LOGGED.lock().unwrap();
        let lines = logged.iter().filter(|line| line.contains(what));
        lines.cloned().collect()
    };
    let mut lines = logged("eve-name");
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines.extend(eventually("the question is left out", || {
        let lines = logged("forged-question");
        (!lines.is_empty()).then_some(lines)
    }));
    for line in lines {
        assert!(!line.contains(['\n', '\u{1b}']), "{line:?}");
    }
}

/// A name that no file says any more is nobody's problem, and there may be as
/// many of them as reads of the folder.
#[test]
fn a_file_that_is_gone_or_says_another_name_is_no_problem() {
    let certificates = Certificates::new();
    let folder = folder("many-names");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    for number in 0..5 {
        let name = format!("wrong-{number}");
        write(&folder, "wrong", &policy(&name, 1, "ECD"));
        // Its own name, and a long one: the line is cut.
        let long = format!("name: \"{}\"\n", "n".repeat(100_000 + number));
        write(&folder, "long", &long);
        server.refresh();
        let problems = server.status().problems;
        assert_eq!(problems.len(), 2, "{number}");
        assert!(problems.iter().any(|problem| problem.contains(&name)));
        assert!(problems.iter().all(|problem| problem.len() <= 4096));
    }
    std::fs::remove_file(folder.join("wrong.yaml")).unwrap();
    std::fs::remove_file(folder.join("long.yaml")).unwrap();
    server.refresh();
    assert_eq!(server.status().problems, Vec::<String>::new());
}

/// An older version put back in the folder is not signed again, with a serial
/// above that of the one published last.
#[test]
fn an_older_version_is_neither_deprecated_nor_restored() {
    let certificates = Certificates::new();
    let (signing, trusted, pem) = keys_with_pem();
    for own in [false, true] {
        let folder = folder(if own { "older-own" } else { "older" });
        let state = common::folder("older-state");
        let state = if own { state } else { folder.join(".state") };
        let first = signing.sign(&policy("payments", 1, "DES")).unwrap();
        let second = signing.sign(&policy("payments", 2, "DES, RC4")).unwrap();
        everyone(&folder, "payments");
        write(&folder, "pay", &first);
        let server = server(&certificates, &folder)
            .state(&state)
            .signed_by(trusted.clone())
            .start()
            .unwrap();
        write(&folder, "pay", &second);
        assert_eq!(server.refresh(), ["payments"]);
        drop(server);

        let key = folder.join("signing.pem");
        std::fs::write(&key, &pem).unwrap();
        let run = |command: &str| {
            let mut run = program();
            run.args([command, "payments", "--folder"]).arg(&folder);
            run.arg("--sign-with").arg(&key);
            if own {
                run.arg("--state").arg(&state);
            }
            let output = run.output().unwrap();
            let said = [output.stdout, output.stderr].concat();
            (output.status.success(), String::from_utf8(said).unwrap())
        };
        write(&folder, "pay", &first);
        for command in ["deprecate", "restore"] {
            let (done, said) = run(command);
            assert!(!done, "{said}");
            assert!(
                command == "restore" || said.contains("an older version"),
                "{said}"
            );
        }
        let left = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
        assert_eq!(left, first);
        // The last one is, and says what serial it has now.
        write(&folder, "pay", &second);
        let (done, said) = run("deprecate");
        assert!(done && said.contains("serial 3"), "{said}");
        let (done, said) = run("restore");
        assert!(done && said.contains("serial 4"), "{said}");
    }
}

/// `status` is an alarm: a server that is gone does not leave it at rest.
#[test]
fn a_status_that_is_not_written_any_more_is_trouble() {
    let certificates = Certificates::new();
    let folder = folder("old-status");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    let path = folder.join(".state").join("status.json");
    let read = || {
        let text = std::fs::read_to_string(&path).ok()?;
        kmipkit_agility::Status::from_json(&text).ok()
    };
    let first = eventually("status.json", read);
    assert!(!first.has_trouble());
    // With nothing new to say, it is written again.
    let second = eventually("it is written again", || {
        read().filter(|status| status.written > first.written)
    });
    assert_eq!(second.policies, first.policies);
    drop(server);

    let command = |file: &Path| {
        let output = program()
            .args(["status", "--state"])
            .arg(file.parent().unwrap())
            .output()
            .unwrap();
        let shown = String::from_utf8(output.stdout).unwrap();
        (output.status.code(), shown)
    };
    assert_eq!(command(&path).0, Some(0), "stopped a moment ago");
    let mut old = second;
    old.written = old.written.map(|written| written - 600);
    assert!(old.has_trouble());
    std::fs::write(&path, old.to_json()).unwrap();
    let (code, shown) = command(&path);
    assert_eq!(code, Some(1), "{shown}");
    assert!(
        shown.contains("PROBLEMS\n  the server wrote this 10 min ago"),
        "{shown}"
    );
    // Of a server that did not say when.
    old.written = None;
    assert!(!old.has_trouble());
}

/// The journal is what an older signed version is told by.
#[test]
fn a_server_of_signed_policies_says_that_its_journal_is_not_safe() {
    keep_logs();
    let certificates = Certificates::new();
    let (signing, trusted) = keys();
    let folder = folder("journal-inside");
    let own = common::folder("journal-elsewhere");
    let text = signing.sign(&policy("payments", 1, "DES")).unwrap();
    write(&folder, "payments", &text);
    everyone(&folder, "payments");
    let this = format!("{:?} ", std::thread::current().id());
    let warned = |state: &Path| -> [bool; 2] {
        let before = LOGGED.lock().unwrap().len();
        let server = server(&certificates, &folder)
            .state(state)
            .signed_by(trusted.clone())
            .start();
        drop(server.unwrap());
        let logged = LOGGED.lock().unwrap();
        let logged = logged[before..]
            .iter()
            .filter(|line| line.starts_with(&this));
        let lines: Vec<&String> = logged.collect();
        [
            "is in the folder of the policies",
            "no version published is remembered",
        ]
        .map(|what| lines.iter().any(|line| line.contains(what)))
    };
    assert_eq!(warned(&folder.join(".state")), [true, true]);
    assert_eq!(warned(&folder.join(".state")), [true, false]);
    assert_eq!(warned(&own), [false, true]);
    assert_eq!(warned(&own), [false, false]);
}

/// What a client answers when it is asked whether it is there goes to the log,
/// cut.
#[test]
fn why_a_client_is_gone_is_cut_in_the_log() {
    use kmipkit::protocol::operations::{NotifyRequest, PutRequest, QueryRequest, QueryResponse};
    use kmipkit::s2c::{Handler, Refusal};
    struct Gone;
    impl Handler for Gone {
        fn on_put(&mut self, _: PutRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_notify(&mut self, _: NotifyRequest) -> Result<(), Refusal> {
            Ok(())
        }
        fn on_query(
            &mut self,
            _: QueryRequest,
            _: kmipkit::Version,
        ) -> Result<QueryResponse, Refusal> {
            let why = "gone-".repeat(2000);
            let reason = kmipkit::spec::ResultReason::PermissionDenied;
            Err(Refusal::new(reason, why))
        }
    }
    keep_logs();
    let certificates = Certificates::new();
    let folder = folder("gone-client");
    write(&folder, "pay", &policy("payments", 1, "DES"));
    everyone(&folder, "payments");
    let server = server(&certificates, &folder).start().unwrap();
    let mut client = kmipkit::Client::builder("localhost")
        .port(server.local_addr().port())
        .tls(certificates.config())
        .connect()
        .unwrap();
    std::thread::spawn(move || client.serve(&mut Gone));
    let line = eventually("it is closed", || {
        let logged = LOGGED.lock().unwrap();
        let of_it = |line: &&String| line.contains("did not answer") && line.contains("gone-gone");
        logged.iter().find(of_it).cloned()
    });
    assert!(line.len() < 700, "{} characters", line.len());
}

/// A key that signs is compared with what it published, whatever another did: one
/// that is trusted no more does not stop the one that came after it.
#[test]
fn what_is_older_is_of_the_key_that_signs() {
    let key_id = |signing: &openssl::pkey::PKey<openssl::pkey::Private>| {
        let public = signing.public_key_to_der().unwrap();
        let digest = openssl::sha::sha256(&public);
        digest.map(|byte| format!("{byte:02x}")).concat()
    };
    let [one, other] = [(); 2].map(|()| openssl::pkey::PKey::generate_ed25519().unwrap());
    let of = |key: &openssl::pkey::PKey<openssl::pkey::Private>| {
        SigningKey::from_pem(&key.private_key_to_pem_pkcs8().unwrap()).unwrap()
    };
    let folder = folder("older-of-each-key");
    std::fs::create_dir_all(folder.join(".state")).unwrap();
    let line = |serial: u64, key: &str| {
        format!(
            "{{\"time\":1,\"policy\":\"payments\",\"version\":\"payments-{serial:016x}\",\"serial\":{serial},\"deprecated\":false,\"file\":\"a\",\"key\":\"{key}\"}}\n"
        )
    };
    let journal = line(100, &key_id(&one)) + &line(2, &key_id(&other));
    std::fs::write(folder.join(".state/journal.jsonl"), journal).unwrap();
    // The last one published is of the other key, and lower.
    let older = of(&one).sign(&policy("payments", 50, "DES")).unwrap();
    write(&folder, "pay", &older);
    let why = deprecate(&folder, "payments", Some(&of(&one))).unwrap_err();
    assert!(why.contains("50 is not above 100"), "{why}");
    // And the highest is of a key that does not sign now.
    let newer = of(&other).sign(&policy("payments", 3, "DES")).unwrap();
    write(&folder, "pay", &newer);
    deprecate(&folder, "payments", Some(&of(&other))).unwrap();
    let written = std::fs::read_to_string(folder.join("pay.yaml")).unwrap();
    assert!(written.contains("serial: 4"), "{written}");
    let older = of(&other).sign(&policy("payments", 1, "DES")).unwrap();
    write(&folder, "pay", &older);
    let why = deprecate(&folder, "payments", Some(&of(&other))).unwrap_err();
    assert!(why.contains("1 is not above 2"), "{why}");
}
