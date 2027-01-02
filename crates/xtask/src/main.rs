//! Repository tooling for KMIPKit, run with `cargo xtask <command>`.
//!
//! Commands:
//!
//! - `check`: repository rules that `cargo clippy` cannot express. It runs
//!   them all and reports every problem before it fails:
//!   - no KMIP tag value is written by hand outside generated code (see
//!     `docs/decisions/0005-no-hardcoded-protocol-constants.md`);
//!   - the fuzzer of payloads reads every operation (`docs/testing.md`);
//!   - the versions and changelogs of the packages agree (`release`);
//!   - the catalogues of the verification battery, one per language under
//!     `verifications/`, hold the same tables and rows (`verifications.rs`);
//!   - every language has the common tests, those of `tests/common/cases.txt`
//!     (`common_tests.rs`);
//!   - `docs/evaluating/supply-chain.md` states the trees, versions and
//!     package count of `Cargo.lock`, the lock file of `kmipkit-kubernetes`
//!     has the same OpenSSL, and the pages that count the crates the library
//!     depends on count and name them all (`supply_chain.rs`);
//!   - the tests and the OASIS cases that `docs/client-profiles.md` names
//!     exist, and the README has its table (`client_profiles.rs`);
//!   - the texts of the library and of the bindings are ASCII (`ascii.rs`);
//!   - every language has the names of every product of `vendors/`
//!     (`vendor_names.rs`);
//!   - the catalogues of the documentation in other languages can be read, and
//!     each translation has the code, links and names of its English
//!     (`translations.rs`).
//! - `extract-spec <docs-dir>`: copies the specification tables into `spec/`.
//! - `operation-pages [--check]`: writes the pages of the operations but for
//!   their examples, their indexes and their part of the sidebar.
//! - `doc-examples [--check]`: copies the Rust examples of the documentation
//!   into a test file, so that they compile (see `docs/testing.md`).
//! - `generate [--check]`: the eight commands below that generate code, in
//!   order: `codegen`, `ffi`, `java`, `csharp`, `cpp`, `python`, `go` and
//!   `node`. After any change of `spec/`, `vendors/`, `profiles/` or the
//!   operations, it is the only one that has to be run.
//! - `codegen [--check]`: generates Rust from `spec/`, `vendors/` and
//!   `profiles/`, and what says how the files of these two are written: the
//!   JSON Schemas, `vendors/example.yaml` and the tables of its page (see
//!   `docs/codegen.md`, `docs/vendors.md` and `docs/profiles.md`).
//! - `python [--check]`: generates the Python binding's ctypes declarations,
//!   constants and operations from the C ABI (see `docs/python.md`).
//! - `node [--check]`: generates the generated part of the Node.js binding
//!   and of its package of crypto-agility: the calls of the addon, the layouts,
//!   constants and operations (see `docs/node/internals.md`).
//! - `go [--check]`: generates the typed layer of the Go binding (see
//!   `docs/go.md`).
//! - `java [--check]`: generates the generated part of the Java binding
//!   (`Native`, the layouts, constants, requests and responses) from the C
//!   ABI (see `docs/java.md`).
//! - `csharp [--check]`: generates the generated part of the C# binding
//!   (`Native`, structs, constants, requests and responses) from the C ABI
//!   (see `docs/csharp.md`).
//! - `cpp [--check]`: generates the typed layer of the C++20 binding (see
//!   `docs/cpp.md`).
//! - `ffi [--check | --since <abi.txt> [c-agility]]`: generates the C ABI; with
//!   `--since`, fails if it breaks the ABI of an earlier `abi.txt` without
//!   a new `KMIP_ABI_VERSION` (see `docs/releases.md`).
//! - `release versions | files ... | plan ...`: the versions and tags of the
//!   published packages, and the release of GitHub with its files, steps and
//!   text, for `.github/workflows/release.yml` (see `crates/xtask/src/release.rs`
//!   and `crates/xtask/src/one_release.rs`).
//! - `release branch <name>`: what a `release/` or `hotfix/` branch
//!   releases, checked against the versions (see `docs/branching.md`).
//! - `branches check --head <branch> --base <branch> | rules`: whether a
//!   pull request between those branches is allowed by the branch model
//!   (see `docs/branching.md`).
//! - `common-tests`: writes in `docs/languages.md` which common tests hold each
//!   row.
//! - `verify [--languages LIST] [--build-only] [--published [VERSION]] OPTIONS`:
//!   builds the verification programs of every language, runs them one after
//!   another against a server and compares what they say (`verify.rs`); with
//!   `--published`, on the packages of the registries (`published.rs`).
//! - `server-pages [--check] [--report FILE]...`: the page of each tested
//!   server in `docs/interop`: the tables and checks of its report, with a
//!   comment on each row from its analysis (`server_pages.rs`).
//! - `verification-table [--check | --add DIR [--from TEXT]]`: the page of the
//!   checks that passed against a real server, in each language, from
//!   `verifications/results`; `--add` keeps there what the reports of a run say
//!   (`verification_table.rs`).
//! - `measured [--check]`: generates the table of the keys each tested
//!   server makes, for `kmipkit-agility`, from those pages (`measured.rs`).
//! - `vendor check [FILE...] | take <number>`: checks the files of the vendors,
//!   and makes the branch with the code of one that came in a pull request
//!   (`vendor_take.rs`; see `docs/vendors.md`).
//! - `check-comments [--check]`: writes the comment above each check of the
//!   verification programs from `verifications/checks.txt`
//!   (`check_comments.rs`).
//! - `client-profiles [--check]`: writes the table of the client profiles of the
//!   README from `docs/client-profiles.md` (`client_profiles.rs`).
//! - `changelog --since <rev> | gather`: every package whose shipped code changed
//!   since `<rev>` has a line more for its changelog, a file of `docs/changes`;
//!   and what those files say, moved to the changelogs for a release
//!   (`changelog.rs`).
//! - `openssl`: whether the OpenSSL that the packages carry has support and is the
//!   newest of its line, by OpenSSL's page (`supply_chain.rs`). The network can
//!   make it fail, so `check` does not run it: `.github/workflows/openssl.yml` does.
//! - `site [options] [en] [<language>...] | lines | publish ...`: builds the
//!   website of the documentation in `target/site/book` (or `--out`), in
//!   English and in the languages named, or in all, failing on a link that
//!   leads nowhere; `publish` assembles the versioned GitHub Pages site from
//!   `v2.0.0` onwards (see `docs/website/README.md`).
//! - `translations update | check | status | todo | fill`: the catalogues of
//!   the documentation in other languages (see `docs/translating.md`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, fs};

mod abi;
mod ascii;
mod attributes;
mod branches;
mod changelog;
mod check_comments;
mod cli_coverage;
mod client_profiles;
mod closed;
mod codegen;
mod common_tests;
mod cpp;
mod csharp;
mod csv;
mod doc_examples;
mod docx;
mod editors;
mod extract;
mod ffi;
mod ffi_header;
mod fuzzed;
mod go;
mod hardcoded_tags;
mod ident;
mod java;
mod measured;
mod node;
mod oldest;
mod one_release;
mod operation_pages;
mod profiles;
mod published;
mod python;
mod python_c;
mod release;
mod samples;
mod search;
mod server_pages;
mod site;
mod starts;
mod supply_chain;
mod translations;
mod unsafe_code;
mod vendor_format;
mod vendor_names;
mod vendor_take;
mod vendors;
mod verification_table;
mod verifications;
mod verify;

/// The KMIP versions whose specifications are extracted, oldest first. Must
/// match `kmipkit::Version::ALL`.
pub(crate) const VERSIONS: [&str; 3] = ["2.0", "2.1", "3.0"];

/// The commands that write files and take only `--check`.
const WRITERS: [&str; 13] = [
    "generate",
    "codegen",
    "go",
    "java",
    "csharp",
    "cpp",
    "python",
    "node",
    "doc-examples",
    "operation-pages",
    "measured",
    "client-profiles",
    "check-comments",
];

type Generator = fn(&Path, bool) -> Result<(), String>;

/// What generates code, in order: each reads what those before it wrote.
const GENERATORS: [(&str, Generator); 8] = [
    ("codegen", codegen::run),
    ("ffi", ffi::run),
    ("java", java::run),
    ("csharp", csharp::run),
    ("cpp", cpp::run),
    ("python", python::run),
    ("go", go::run),
    ("node", node::run),
];

/// Runs every generator. A check says all that is out of date; a writer stops
/// at the first that fails.
fn generate(root: &Path, checking: bool) -> Result<(), String> {
    let mut failed = Vec::new();
    for (name, run) in GENERATORS {
        match run(root, checking) {
            Err(error) if !checking => return Err(format!("{name}: {error}")),
            Err(error) => failed.push(format!("{name}: {error}")),
            Ok(()) => {}
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{}\nrun `cargo xtask generate` and commit what it changes",
        failed.join("\n")
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    // A word that is not understood must not turn a check into a writer.
    let checking = match args.get(1..).unwrap_or_default() {
        [] => false,
        [flag] if flag == "--check" => true,
        _ if WRITERS.contains(&args[0].as_str()) => {
            eprintln!("usage: cargo xtask {} [--check]", args[0]);
            return ExitCode::FAILURE;
        }
        _ => false,
    };
    match args.first().map(String::as_str) {
        Some("check") => check(),
        Some("extract-spec") => match &args[1..] {
            [dir] if !dir.starts_with('-') => {
                report(extract::run(Path::new(dir), &repo_root().join("spec")))
            }
            _ => {
                eprintln!("usage: cargo xtask extract-spec <docs-dir>");
                ExitCode::FAILURE
            }
        },
        Some("generate") => report(generate(&repo_root(), checking)),
        Some("codegen") => report(codegen::run(&repo_root(), checking)),
        Some("ffi") => match &args[1..] {
            [] => report(ffi::run(&repo_root(), false)),
            [flag] if flag == "--check" => report(ffi::run(&repo_root(), true)),
            [flag, old] if flag == "--since" => {
                report(abi::since(&repo_root(), &abi::CORE, Path::new(old)))
            }
            [flag, old, library] if flag == "--since" && library == "c-agility" => {
                report(abi::since(&repo_root(), &abi::AGILITY, Path::new(old)))
            }
            _ => {
                eprintln!(
                    "usage: cargo xtask ffi [--check | --since <abi.txt of an earlier library> [c-agility]]"
                );
                ExitCode::FAILURE
            }
        },
        Some("release") => report(release::run(&repo_root(), &args[1..])),
        Some("branches") => report(branches::run(&repo_root(), &args[1..])),
        Some("go") => report(go::run(&repo_root(), checking)),
        Some("java") => report(java::run(&repo_root(), checking)),
        Some("csharp") => report(csharp::run(&repo_root(), checking)),
        Some("cpp") => report(cpp::run(&repo_root(), checking)),
        Some("python") => report(python::run(&repo_root(), checking)),
        Some("node") => report(node::run(&repo_root(), checking)),
        Some("doc-examples") => report(doc_examples::run(&repo_root(), checking)),
        Some("operation-pages") => report(operation_pages::run(&repo_root(), checking)),
        Some("site") => report(site::run(&repo_root(), &args[1..])),
        Some("translations") => report(translations::run(&repo_root(), &args[1..])),
        Some("verify") => report(verify::run(&repo_root(), &args[1..])),
        Some("server-pages") => report(server_pages::run(&repo_root(), &args[1..])),
        Some("verification-table") => report(verification_table::run(&repo_root(), &args[1..])),
        Some("common-tests") => report(common_tests::run(&repo_root())),
        Some("measured") => report(measured::run(&repo_root(), checking)),
        Some("openssl") => report(supply_chain::openssl(&repo_root())),
        Some("vendor") => report(vendor_take::run(&repo_root(), &args[1..])),
        Some("check-comments") => report(check_comments::run(&repo_root(), checking)),
        Some("client-profiles") => report(client_profiles::run(&repo_root(), checking)),
        Some("changelog") => report(changelog::run(&repo_root(), &args[1..])),
        Some("help" | "--help" | "-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command `{other}`\n");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        "usage: cargo xtask <command>\n\n\
         commands:\n  \
         check                    run repository rules (no hand-written KMIP tags, every payload fuzzed, versions and changelogs,\n                           \
         the same catalogue in every verification battery, the common tests in every language, the supply chain page against Cargo.lock, the tests and cases the client profiles name,\n                           \
         texts in ASCII)\n  \
         extract-spec <docs-dir>  copy the spec tables from the OASIS .docx files into spec/\n  \
         generate [--check]       generate all the code there is, in order: the eight commands below, from codegen to node (--check: fail if any is out of date)\n  \
         codegen [--check]        generate Rust from spec/, vendors/ and profiles/, and the schema of profile files (--check: fail if out of date)\n  \
         ffi [--check]            generate the C ABI of the operations and the C constants (--check: fail if out of date)\n  \
         ffi --since <abi.txt>    fail if the C ABI breaks that of an earlier library without a new KMIP_ABI_VERSION\n  \
         go [--check]             generate the typed layer of the Go binding (--check: fail if out of date)\n  \
         java [--check]           generate the generated part of the Java binding (--check: fail if out of date)\n  \
         csharp [--check]         generate the generated part of the C# binding (--check: fail if out of date)\n  \
         cpp [--check]            generate the typed layer of the C++20 binding (--check: fail if out of date)\n  \
         python [--check]         generate the Python binding's ctypes, constants and operations (--check: fail if out of date)\n  \
         node [--check]           generate the calls, layouts, constants and operations of the Node.js binding (--check: fail if out of date)\n  \
         doc-examples [--check]   make the examples of the documentation compile (--check: fail if out of date)\n  \
         operation-pages [--check]\n                           \
         write what is the same in the pages of every operation, and their index and sidebar (--check: fail if out of date or an example is missing)\n  \
         release versions         the version and tag of each published package\n  \
         release files <package> <version> <directory>\n                           \
         check the SBOMs of a package, name its files as the release of GitHub has them, and write their checksums\n  \
         release plan ...         which release of GitHub a run makes or updates, its steps and its text\n  \
         release branch <name>    what a release/ or hotfix/ branch releases, checked against the versions and changelogs\n  \
         branches check --head <branch> --base <branch>\n                           \
         whether a pull request from <head> into <base> is allowed by the branch model\n  \
         branches rules           the branch names a pull request may come from, and where each may go\n  \
         server-pages [--check] [--report FILE]   the page of each tested server: tables, comments from its analysis, checks\n  \
         verification-table [--check | --add DIR [--from TEXT]]\n                           \
         the page of the checks that passed against a real server, in each language; --add keeps what the reports of a run say\n  \
         measured [--check]       generate the table of the keys each tested server makes, from those pages (--check: fail if out of date)\n  \
         openssl                  whether the OpenSSL inside the packages has support and is the newest of its line, by OpenSSL's page (reads the network)\n  \
         vendor check [FILE...]   all that is wrong in the files of vendors/, or in those files\n  \
         vendor take <number>     from the pull request of a vendor, which has its file alone, the branch with the code\n  \
         check-comments [--check] write the comment above each check of the verification programs from verifications/checks.txt (--check: fail if out of date)\n  \
         client-profiles [--check]\n                           \
         write the table of the client profiles of the README from docs/client-profiles.md (--check: fail if out of date)\n  \
         common-tests             write in docs/languages.md which common tests hold each row\n  \
         changelog --since <rev>  every package whose code changed since <rev> has a line more for its changelog\n  \
         changelog gather         move the changes of docs/changes to the changelogs, to prepare a release\n  \
         site [--version ID] [--out DIR] [en] [<language>...]\n                           \
         build one version of the documentation website, checking every link;\n                           \
         `site lines` lists released vX.Y lines (>= 2.0); `site publish` assembles `/`, `/vX.Y/` and `/dev/`\n  \
         translations update [<language>...]\n                           \
         bring the catalogues of the documentation in other languages to the English of today\n  \
         translations check | status\n                           \
         whether the catalogues can be read and agree with their English; how much of each language there is\n  \
         translations todo <language> <page or catalogue> [<words>]\n                           \
         the texts without a translation, with numbers\n  \
         translations fill <language> <file of todo> <file of translations>\n                           \
         put in the catalogues the translations of those numbers\n  \
         verify [--languages LIST] [--build-only] [--published [VERSION] [--wait MINUTES]] OPTIONS\n                           \
         build the verification programs of every language, run them against a server and compare what they say;\n                           \
         with --published, on the packages of the registries and not on the sources\n  \
         help                     show this message"
    );
}

fn report(result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Root of the repository (two levels above this crate's manifest). Cargo says
/// where that is when it runs a program, so one that was built in another copy of
/// the repository works on the one it is run in.
fn repo_root() -> PathBuf {
    env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| env!("CARGO_MANIFEST_DIR").into(), PathBuf::from)
        .ancestors()
        .nth(2)
        .expect("xtask lives in <root>/crates/xtask")
        .to_path_buf()
}

fn check() -> ExitCode {
    let root = repo_root();
    // Each rule reports every problem it finds; the summary names the rules
    // that failed.
    let mut failed: Vec<String> = Vec::new();
    for source in [
        "crates/kmipkit/src",
        "crates/kmipkit-agility/src",
        "crates/kmipkit-probe/src",
        "crates/kmipkit-cli/src",
    ] {
        let src = root.join(source);
        match hardcoded_tags::scan_dir(&src) {
            Ok(violations) => {
                for v in &violations {
                    let path = v.path.strip_prefix(&root).unwrap_or(&v.path);
                    eprintln!(
                        "{}:{}: hand-written KMIP tag `{}`; use the generated `Tag` enum instead",
                        path.display(),
                        v.line,
                        v.literal
                    );
                }
                if !violations.is_empty() {
                    failed.push(format!("{} hand-written KMIP tag(s)", violations.len()));
                }
            }
            Err(e) => {
                eprintln!("error: cannot scan {}: {e}", src.display());
                failed.push("the scan for hand-written KMIP tags could not run".into());
            }
        }
    }
    match fuzzed::missing(&root) {
        Ok(unfuzzed) => {
            for name in &unfuzzed {
                eprintln!(
                    "fuzz/fuzz_targets/payloads.rs: `{name}` is not in the list of payloads the fuzzer reads"
                );
            }
            if !unfuzzed.is_empty() {
                failed.push(format!("{} payload(s) not fuzzed", unfuzzed.len()));
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            failed.push("the list of fuzzed payloads could not be read".into());
        }
    }
    let releases = release::problems(&root);
    for problem in &releases {
        eprintln!("{problem}");
    }
    if !releases.is_empty() {
        failed.push(format!(
            "{} problem(s) of versions, changelogs and licences",
            releases.len()
        ));
    }
    let mut rule = |name: &str, result: Result<Vec<String>, String>| match result {
        Ok(problems) => {
            for problem in &problems {
                eprintln!("{problem}");
            }
            if !problems.is_empty() {
                failed.push(format!("{} problem(s) of {name}", problems.len()));
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            failed.push(format!("the check of {name} could not run"));
        }
    };
    rule(
        "the catalogues of the verifications",
        verifications::problems(&root),
    );
    rule(
        "the warning of the pages that explain a verification",
        verifications::without_warning(&root),
    );
    rule("the common tests", common_tests::problems(&root));
    rule("the links to releases", one_release::problems(&root));
    rule("the oldest versions tested", oldest::problems(&root));
    rule(
        "structures that a field more would break",
        closed::problems(&root),
    );
    rule("the supply chain page", supply_chain::problems(&root));
    rule(
        "the page of the client profiles",
        client_profiles::problems(&root),
    );
    rule(
        "the table of what the command line does",
        cli_coverage::problems(&root),
    );
    rule("texts that are not ASCII", ascii::problems(&root));
    rule(
        "the names of the products in every language",
        vendor_names::problems(&root),
    );
    rule(
        "the documentation in other languages",
        translations::problems(&root),
    );
    rule(
        "`unsafe` outside its file of the library",
        unsafe_code::problems(&root),
    );
    if failed.is_empty() {
        println!(
            "check: ok (no hand-written KMIP tags outside generated code; every payload is fuzzed; \
             versions, changelogs and licences agree; the catalogues of the verifications agree; \
             every language has the common tests; the supply chain page agrees with Cargo.lock; the tests and cases \
             of the client profiles exist; the texts of the library are ASCII; the catalogues of the translations are right; \
             its `unsafe` is in one file)"
        );
        ExitCode::SUCCESS
    } else {
        eprintln!("check: {}", failed.join("; "));
        ExitCode::FAILURE
    }
}

/// Recursively lists `.rs` files under `dir`, skipping any directory named
/// `generated`.
pub(crate) fn rust_files(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    entries.sort_by_key(fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "generated") {
                continue;
            }
            out.extend(rust_files(&path)?);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(out)
}
