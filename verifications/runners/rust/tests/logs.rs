//! `KMIPKIT_LOG` and `KMIPKIT_LOG_FILE` in this program.

#[path = "../../../../crates/kmipkit-probe/tests/common/logs.rs"]
mod common;

use std::process::Command;

#[test]
fn the_environment_turns_the_librarys_logs_on() {
    let directory =
        std::env::temp_dir().join(format!("kmipkit-verify-logs-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    common::check("kmipkit-verify", &directory, || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_kmipkit-verify"));
        command.args(["--host", "127.0.0.1", "--tls-port", "1"]);
        command.arg("--output").arg(&directory);
        command
    });
    std::fs::remove_dir_all(&directory).unwrap();
}
