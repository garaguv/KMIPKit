//! `cargo xtask measured`: the table of the keys each verified server makes,
//! which `kmipkit-agility` compares a policy's recipes with (decision
//! 0038), from the pages of the tested servers (`docs/interop/*.md`): the
//! columns "Measured" of their tables of symmetric keys and of key pairs.
//!
//! A row says one key or, when its checks send several requests, all of
//! them: it is taken as a yes only if every check passed (with the server's
//! profile or without it), and as a no only if the server refused to make the
//! key in all: the checks read the key back too, and one refused at that
//! *Get* was made.
//! Anything else (some passed, another kind of failure, not in that version
//! of KMIP) is not known.
//!
//! The keys are written once, and each server has a letter for each of them: `y` if it
//! made it, `n` if it refused to, and `-` if it is not known.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::VERSIONS;
use crate::codegen::rustfmt;
use crate::server_pages::{cells, numbered_headings};

const PAGES: &str = "docs/interop";
const TABLE: &str = "crates/kmipkit-agility/src/generated/measured.rs";

/// What the checks of a row ask the server for: the algorithm, the length
/// and the curve, by their names in the library; empty or 0 for none.
type Key = (&'static str, i32, &'static str);

/// A row of the tables, and the keys its checks ask for.
type Row = (&'static str, &'static [Key]);

/// The rows of "symmetric key generation", as
/// `verifications/runners/rust/src/checks/algorithms.rs` sends them.
const SYMMETRIC: [Row; 18] = [
    ("AES-128", &[("Aes", 128, "")]),
    ("AES-192", &[("Aes", 192, "")]),
    ("AES-256", &[("Aes", 256, "")]),
    ("AES-512 (for XTS)", &[("Aes", 512, "")]),
    ("ChaCha20-256", &[("ChaCha20", 256, "")]),
    ("ChaCha20-Poly1305-256", &[("ChaCha20Poly1305", 256, "")]),
    ("HMAC-SHA1", &[("HmacSha1", 160, "")]),
    ("HMAC-SHA224", &[("HmacSha224", 224, "")]),
    ("HMAC-SHA256", &[("HmacSha256", 256, "")]),
    ("HMAC-SHA384", &[("HmacSha384", 384, "")]),
    ("HMAC-SHA512", &[("HmacSha512", 512, "")]),
    ("HMAC-SHA3-256", &[("HmacSha3_256", 256, "")]),
    ("HMAC-SHA3-512", &[("HmacSha3_512", 512, "")]),
    ("3DES-168", &[("TripleDes", 168, "")]),
    ("Camellia-256", &[("Camellia", 256, "")]),
    ("ARIA-256", &[("Aria", 256, "")]),
    ("SM4-128", &[("Sm4", 128, "")]),
    ("Twofish-256", &[("Twofish", 256, "")]),
];

/// The row of that table that makes a *Secret Data*.
const SECRET_DATA: Row = ("Secret Data (Create)", &[("", 256, "")]);

/// The rows of "key pairs".
const PAIRS: [Row; 24] = [
    ("RSA-1024", &[("Rsa", 1024, "")]),
    ("RSA-2048", &[("Rsa", 2048, "")]),
    ("RSA-3072", &[("Rsa", 3072, "")]),
    ("RSA-4096", &[("Rsa", 4096, "")]),
    ("EC P-192", &[("Ec", 192, "P192")]),
    ("EC P-224", &[("Ec", 224, "P224")]),
    (
        "EC P-256",
        &[
            ("Ec", 256, "P256"),
            ("Ecdsa", 256, "P256"),
            ("Ecdh", 256, "P256"),
            ("Ec", 256, ""),
        ],
    ),
    ("EC P-384", &[("Ec", 384, "P384")]),
    ("EC P-521", &[("Ec", 521, "P521")]),
    ("EC secp256k1", &[("Ec", 256, "Secp256k1")]),
    ("EC brainpoolP256r1", &[("Ec", 256, "Brainpoolp256r1")]),
    (
        "X25519",
        &[("Ecdh", 256, "Curve25519"), ("Ec", 256, "Curve25519")],
    ),
    ("X448", &[("Ecdh", 448, "Curve448")]),
    (
        "Ed25519",
        &[("Ed25519", 256, ""), ("Ed25519", 256, "Curve25519")],
    ),
    ("Ed448", &[("Ed448", 456, "")]),
    ("DSA-2048", &[("Dsa", 2048, "")]),
    ("DH-2048", &[("Dh", 2048, "")]),
    ("ML-KEM-512", &[("MlKem512", 0, "")]),
    ("ML-KEM-768", &[("MlKem768", 0, "")]),
    ("ML-KEM-1024", &[("MlKem1024", 0, "")]),
    ("ML-DSA-44", &[("MlDsa44", 0, "")]),
    ("ML-DSA-65", &[("MlDsa65", 0, "")]),
    ("ML-DSA-87", &[("MlDsa87", 0, "")]),
    ("SLH-DSA-SHA2-128s", &[("SlhDsaSha2_128s", 0, "")]),
];

/// What makes the keys of each group of rows; that of the key pairs is the last.
const KINDS: [(&str, &[Row]); 3] = [
    ("KEY", &SYMMETRIC),
    ("SECRET", &[SECRET_DATA]),
    ("PAIR", &PAIRS),
];

/// Whether the checks that `comment` links to, in their list in `page`, say
/// that what the server refused was making the key, and nothing else.
fn refused_to_make(page: &str, comment: &str) -> bool {
    let Some(checks) = comment
        .strip_prefix("Refused by the server ([checks](#")
        .and_then(|rest| rest.split_once(')'))
        .and_then(|(anchor, _)| page.split_once(&format!("<a id=\"{anchor}\"></a>")))
        .and_then(|(_, rest)| rest.split("\n- <a id=").next())
    else {
        return false;
    };
    let mut refusals = checks.split("server refuses ").skip(1).peekable();
    refusals.peek().is_some()
        && refusals
            .all(|what| what.starts_with("Create: ") || what.starts_with("Create Key Pair: "))
}

/// What a cell "Measured" says: made, refused, or neither for sure.
fn made(page: &str, cell: &str, comment: &str) -> Option<bool> {
    let all = |wrong: [char; 2]| !cell.contains(wrong);
    if cell.starts_with(['✅', '🔧']) && all(['❌', '⚠']) {
        Some(true)
    } else if cell == "❌" && refused_to_make(page, comment) {
        Some(false)
    } else {
        None
    }
}

/// A key as Rust, of what `makes` it.
fn rust(makes: &str, (algorithm, length, curve): &Key) -> String {
    let some = |there: bool, value: String| match there {
        true => format!("Some({value})"),
        false => "None".into(),
    };
    format!(
        "({makes}, {}, {}, {})",
        some(!algorithm.is_empty(), format!("A::{algorithm}")),
        some(*length != 0, length.to_string()),
        some(!curve.is_empty(), format!("C::{curve}")),
    )
}

/// Every key of the rows, as Rust, in the order of the letters of a server.
fn keys() -> Vec<String> {
    let of = |(makes, rows): (&'static str, &'static [Row])| {
        let keys = rows.iter().flat_map(|(_, keys)| *keys);
        keys.map(move |key| rust(makes, key))
    };
    KINDS.into_iter().flat_map(of).collect()
}

/// The table of `page` whose title starts with `title`: its lines, as cells.
fn table(page: &str, title: &str) -> Result<Vec<Vec<String>>, String> {
    let (at, _) = numbered_headings(page)
        .into_iter()
        .find(|(_, found)| found.starts_with(title))
        .ok_or_else(|| format!("no table \"{title}\""))?;
    Ok(page[at..]
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .map(cells)
        .collect())
}

/// For each version of KMIP, the keys made and the keys refused, as Rust.
type Found = [[Vec<String>; 2]; VERSIONS.len()];

/// Adds to `found` what the table `title` of `page` says. Every row must be
/// one of `kinds`, each with what it makes, so that a new one is not missed.
fn read(
    page: &str,
    title: &str,
    kinds: &[(&str, &[Row])],
    found: &mut Found,
) -> Result<(), String> {
    let lines = table(page, title)?;
    let [header, _, rows @ ..] = &lines[..] else {
        return Err(format!("the table \"{title}\" has no rows"));
    };
    for cells in rows {
        let name = cells[0].as_str();
        let (makes, keys) = kinds
            .iter()
            .find_map(|(makes, rows)| {
                let (_, keys) = rows.iter().find(|(row, _)| *row == name)?;
                Some((makes, keys))
            })
            .ok_or_else(|| {
                format!("the row \"{name}\" of \"{title}\" is not in crates/xtask/src/measured.rs")
            })?;
        let comment = cells.last().map_or("", String::as_str);
        for (index, version) in VERSIONS.iter().enumerate() {
            let column = format!("Measured {version}");
            let cell = header.iter().position(|title| *title == column);
            let Some(made) = cell
                .and_then(|at| cells.get(at))
                .and_then(|cell| made(page, cell, comment))
            else {
                continue;
            };
            let keys = keys.iter().map(|key| rust(makes, key));
            found[index][usize::from(!made)].extend(keys);
        }
    }
    Ok(())
}

/// The entries of the table for one page.
fn entries(page: &str) -> Result<String, String> {
    let (product, version) = page
        .lines()
        .next()
        .and_then(|line| line.strip_prefix("# "))
        .and_then(|title| title.rsplit_once(' '))
        .ok_or("the first line is not `# <product> <version>`")?;
    // A product that changed its name still gives the old one in its answer to Query.
    let product = product
        .split_once(" (formerly ")
        .and_then(|(_, old)| old.strip_suffix(')'))
        .unwrap_or(product);
    let mut found = Found::default();
    let (pairs, symmetric) = KINDS.split_last().expect("not empty");
    read(
        page,
        "Algorithms: symmetric key generation",
        symmetric,
        &mut found,
    )?;
    read(
        page,
        "Algorithms: key pairs",
        std::slice::from_ref(pairs),
        &mut found,
    )?;
    // The versions that gave the same results are one entry.
    let mut groups: Vec<(Vec<String>, &[Vec<String>; 2])> = Vec::new();
    for (kmip, results) in VERSIONS.iter().zip(&found) {
        if results.iter().all(Vec::is_empty) {
            continue;
        }
        let kmip = format!("Version::V{}", kmip.replace('.', "_"));
        match groups.iter_mut().find(|(_, known)| *known == results) {
            Some((versions, _)) => versions.push(kmip),
            None => groups.push((vec![kmip], results)),
        }
    }
    let mut out = String::new();
    for (kmip, [makes, refuses]) in groups {
        let letter = |key| match (makes.contains(&key), refuses.contains(&key)) {
            (true, _) => 'y',
            (_, true) => 'n',
            _ => '-',
        };
        let keys: String = keys().into_iter().map(letter).collect();
        let _ = writeln!(
            out,
            "Measured {{ product: {product:?}, version: {version:?}, kmip: &[{}], \
             keys: {keys:?} }},",
            kmip.join(", "),
        );
    }
    Ok(out)
}

pub fn run(root: &Path, check: bool) -> Result<(), String> {
    let pages = root.join(PAGES);
    let mut names: Vec<_> = fs::read_dir(&pages)
        .map_err(|e| format!("cannot read {PAGES}: {e}"))?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".md") && name != "README.md")
        .collect();
    names.sort();
    let keys = keys();
    let mut source = format!(
        "//! Generated by `cargo xtask measured` from `docs/interop/*.md`. Do not edit.\n\n\
         use kmipkit::Version;\n\
         use kmipkit::spec::{{CryptographicAlgorithm as A, RecommendedCurve as C}};\n\n\
         use crate::check::{{KEY, Key, Measured, PAIR, SECRET}};\n\n\
         /// The keys that a server is asked for.\n\
         pub(crate) const KEYS: [Key; {}] = [{}];\n\n\
         /// Which of them each server verified makes, in each version of KMIP.\n\
         pub(crate) const MEASURED: &[Measured] = &[\n",
        keys.len(),
        keys.join(", "),
    );
    for name in names {
        let page = fs::read_to_string(pages.join(&name)).map_err(|e| format!("{name}: {e}"))?;
        source += &entries(&page).map_err(|e| format!("{PAGES}/{name}: {e}"))?;
    }
    source += "];\n";
    let wanted = rustfmt(root, &source)?;
    let path = root.join(TABLE);
    if fs::read_to_string(&path).unwrap_or_default() == wanted {
        println!("measured: {TABLE} is up to date");
        return Ok(());
    }
    if check {
        return Err(format!(
            "{TABLE} is not what the pages of {PAGES} say; run `cargo xtask measured`"
        ));
    }
    fs::create_dir_all(path.parent().expect("in a folder")).map_err(|e| e.to_string())?;
    fs::write(&path, wanted).map_err(|e| format!("{TABLE}: {e}"))?;
    println!("wrote {TABLE}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "# Example KMS 1.2.3\n\n\
        ## 8. Algorithms: symmetric key generation (Create)\n\n\
        | Key | Claimed 2.1 | Measured 2.0 | Measured 2.1 | Passed 2.1 |  | Comment |\n\
        | --- | --- | --- | --- | --- | --- | --- |\n\
        | AES-128 | ❌ | ✅ | 🔧 (TTLV/TLS ✅, JSON/HTTPS 🔧) | 2/2 |  |  |\n\
        | AES-192 | ✅ | N/A | ⚠️ (TTLV/TLS ✅, JSON/HTTPS ❌) | 1/2 |  | |\n\
        | AES-256 | ✅ | ❌ | ❌ | 0/2 |  | Refused by the server ([checks](#a)) |\n\
        | SM4-128 | ✅ | ❌ | ❌ | 0/2 |  | The server: wrong key |\n\
        | ARIA-256 | ✅ | ❌ | ❌ | 0/2 |  | Refused by the server ([checks](#b)) |\n\
        | Twofish-256 | ✅ | ❌ | ❌ | 0/2 |  | Refused by the server ([checks](#c)) |\n\
        | Secret Data (Create) | ✅ | ✅ | ✅ | 1/1 |  | |\n\n\
        ## 9. Algorithms: key pairs (Create Key Pair)\n\n\
        | Key pair | Measured 2.0 | Comment |\n| --- | --- | --- |\n\
        | Ed25519 | ✅ |  |\n\n\
        - <a id=\"a\"></a>**AES-256**\n\
        \x20   - *AES*. Sent: Create (AES, 256); Get.\n\
        \x20       - every configuration: server refuses Create: Invalid Field: no\n\
        - <a id=\"b\"></a>**ARIA-256**\n\
        \x20   - *ARIA*. Sent: Create (ARIA, 256); Get.\n\
        \x20       - every configuration: server refuses Get: Key Value Not Present\n\
        - <a id=\"c\"></a>**Twofish-256**\n\
        \x20       - 2.0: server refuses Create: Invalid Field: no\n\
        \x20       - 2.1: server refuses Get: Key Value Not Present\n";

    #[test]
    fn only_what_is_sure_is_a_yes_or_a_no() {
        let entry = |kmip: &str, made: &[&str]| {
            let letter = |key: String| match key.as_str() {
                "(KEY, Some(A::Aes), Some(256), None)" => 'n',
                key if made.contains(&key) => 'y',
                _ => '-',
            };
            let keys: String = keys().into_iter().map(letter).collect();
            format!(
                "Measured {{ product: \"Example KMS\", version: \"1.2.3\", \
                 kmip: &[Version::{kmip}], keys: \"{keys}\" }},\n"
            )
        };
        let [aes, secret, pair, curve] = [
            "(KEY, Some(A::Aes), Some(128), None)",
            "(SECRET, None, Some(256), None)",
            "(PAIR, Some(A::Ed25519), Some(256), None)",
            "(PAIR, Some(A::Ed25519), Some(256), Some(C::Curve25519))",
        ];
        assert_eq!(
            entries(PAGE).unwrap(),
            entry("V2_0", &[aes, secret, pair, curve]) + &entry("V2_1", &[aes, secret])
        );
    }

    #[test]
    fn versions_with_the_same_results_are_one_entry() {
        let page = PAGE.replace("Measured 2.0", "Measured 3.0").replace(
            "| Key pair | Measured 3.0 | Comment |",
            "| Key pair | Measured 2.1 | Comment |",
        );
        let page = page.replace("| Ed25519 | ✅ |", "| Ed25519 | N/A |");
        let entries = entries(&page).unwrap();
        assert_eq!(entries.matches("Measured {").count(), 1, "{entries}");
        assert!(entries.contains("kmip: &[Version::V2_1, Version::V3_0]"));
    }

    #[test]
    fn a_product_with_a_new_name_is_known_by_the_old_one() {
        let page = PAGE.replace("# Example KMS", "# New KMS (formerly Example KMS)");
        assert_eq!(entries(&page), entries(PAGE));
    }

    #[test]
    fn a_row_nobody_mapped_is_an_error() {
        let why = entries(&PAGE.replace("SM4-128", "SM5-128")).unwrap_err();
        assert!(why.contains("SM5-128"), "{why}");
    }
}
