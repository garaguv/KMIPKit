//! Building the C programs of the tests: the library they link, and the
//! compiler with its warnings and sanitizers.

#![allow(dead_code, unreachable_pub)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Builds the library as a C program links it (`cargo test` builds only
/// what the Rust tests need) and says where it is. Once for all the tests of a
/// program: each `cargo build` takes the file away and puts it back, also if
/// nothing changed, and another test may be linking it then.
pub fn library_dir() -> PathBuf {
    static BUILT: OnceLock<()> = OnceLock::new();
    BUILT.get_or_init(|| {
        let built = Command::new(env!("CARGO"))
            .args(["build", "--package", "kmipkit-ffi", "--quiet"])
            .args(cfg!(feature = "vendored-openssl").then_some("--features=vendored-openssl"))
            .status()
            .expect("cargo runs");
        assert!(built.success(), "`cargo build -p kmipkit-ffi` failed");
    });
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("the directory for tests is in the target directory");
    target.join("debug")
}

pub fn compiler() -> String {
    env::var("CC").unwrap_or_else(|_| "cc".into())
}

/// The warnings every C file of the repository is compiled with.
pub const WARNINGS: [&str; 5] = ["-std=c11", "-Wall", "-Wextra", "-Wpedantic", "-Werror"];

/// Compiles and links a C program against the header and the library, with
/// the sanitizers; `more` is given to the compiler too.
pub fn compile(source: &Path, program: &Path, more: &[&str]) {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let library = library_dir();
    let compiler = compiler();
    let output = Command::new(&compiler)
        .args(WARNINGS)
        .arg("-g")
        .args(more)
        .args([
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
        ])
        .arg("-I")
        .arg(crate_dir.join("include"))
        .arg(source)
        .arg("-o")
        .arg(program)
        .arg("-L")
        .arg(&library)
        .arg(format!("-Wl,-rpath,{}", library.display()))
        .args(["-lkmipkit_c", "-lpthread"])
        .output()
        .unwrap_or_else(|error| panic!("cannot run the C compiler `{compiler}`: {error}"));
    assert!(
        output.status.success(),
        "{} does not compile:\n{}",
        source.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn leak_detection() -> &'static str {
    if cfg!(target_os = "linux") {
        "detect_leaks=1"
    } else {
        ""
    }
}

// --- The C of the documentation ----------------------------------------------
