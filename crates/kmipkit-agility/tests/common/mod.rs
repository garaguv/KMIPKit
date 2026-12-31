//! What the tests of kmipkit-agility share: a folder of their own, policy
//! files written whole, and a policy to write.
#![allow(dead_code)] // each test binary uses a different part

use std::path::{Path, PathBuf};

/// A folder of its own for each test, empty: `<binary>-<test>`.
pub fn folder(test: &str) -> PathBuf {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{}-{test}", env!("CARGO_CRATE_NAME")));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// Writes `<name>.yaml` as a program should: a file of its own, then
/// renamed, so that a refresh never reads half of it.
pub fn write(folder: &Path, name: &str, text: &str) {
    let temporary = folder.join(format!(".{name}.yaml.new"));
    std::fs::write(&temporary, text).unwrap();
    replace(&temporary, &folder.join(format!("{name}.yaml")));
}

/// Puts `new` in the place of `old`. Windows refuses it while a store reads the
/// file: it is tried again, for a second at most.
pub fn replace(new: &Path, old: &Path) {
    for _ in 0..100 {
        if std::fs::rename(new, old).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::fs::rename(new, old).unwrap();
}

/// A policy `name` with the recipe `<name>-dek` (`algorithm`, 256 bits)
/// that refuses a Create of `deny`.
pub fn policy(name: &str, deny: &str, algorithm: &str) -> String {
    format!(
        "format: 1
name: {name}
recipes:
  {name}-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: {algorithm}
      Cryptographic Length: 256
rules:
  - rule: no-weak
    operations: [Create]
    field: Cryptographic Algorithm
    deny: [{deny}]
"
    )
}
