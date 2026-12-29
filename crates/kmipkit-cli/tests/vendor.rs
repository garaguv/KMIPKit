//! `kmipkit vendor check`, on the files of the repository.
#![allow(missing_docs)]

use std::path::Path;
use std::process::{Command, Output};

fn check(file: &str, json: bool) -> (i32, String, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit"));
    command.current_dir(root).args(["vendor", "check", file]);
    if json {
        command.arg("--json");
    }
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (status.code().unwrap(), text(stdout), text(stderr))
}

/// The example and the files of the repository are valid. One that is not says all
/// that is wrong, each with its place, and ends with 3.
#[test]
fn a_file_is_checked_without_a_server() {
    for file in ["vendors/example.yaml", "vendors/cosmian/vendor.yaml"] {
        let (code, out, err) = check(file, false);
        assert_eq!((code, out), (0, format!("{file}: valid\n")), "{err}");
    }
    let file = "tests/vendors/wrong/tag-numbers.yaml";
    let (code, out, _) = check(file, false);
    assert_eq!((code, out.lines().count()), (3, 5), "{out}");
    let first = format!("{file}:5:16: tags[0].value: \"420001\" ");
    assert!(out.starts_with(&first), "{out}");

    let (code, out, _) = check(file, true);
    assert_eq!(code, 3);
    let answer: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(answer["valid"], false);
    let problems = answer["problems"].as_array().unwrap();
    assert_eq!(problems.len(), 5);
    assert_eq!(
        (&problems[1]["line"], &problems[1]["file"]),
        (&6.into(), &file.into())
    );

    let (code, _, err) = check("no-such-file.yaml", false);
    assert!(code == 1 && err.contains("no-such-file.yaml"), "{err}");
}
