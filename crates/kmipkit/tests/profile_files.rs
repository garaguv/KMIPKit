//! Profiles loaded at run time (feature `profile-files`): a loaded profile
//! is checked as a built-in one is, behaves as one on the wire, is found
//! and detected as one, and never contradicts or replaces one.
//!
//! Every test of this file shares the profiles loaded by the others (they
//! belong to the process), so each loads products of its own.

mod certificates;
mod fake;
mod servers;

use std::path::{Path, PathBuf};

use certificates::Certificates;
use kmipkit::client::{EnumerationNames, MaskNames, Negotiation};
use kmipkit::profiles::{self, Error, LoadError, Profile};
use kmipkit::protocol::attributes::Attribute;
use kmipkit::spec::CryptographicUsageMask;
use kmipkit::transport::Encoding;
use kmipkit::{Client, Version};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/profile-files/example-kms.yaml")
}

fn cosmian() -> String {
    std::fs::read_to_string(repository().join("profiles/cosmian-kms/profile.yaml")).unwrap()
}

/// A small profile of `product` at `versions`, setting the masks.
fn small(product: &str, vendor: &str, versions: &str) -> String {
    format!(
        "format: 1\n\
         product: {product}\n\
         identifies:\n  vendor_identification: {vendor}\n  version_from: server_version\n\
         versions: [{versions}]\n\
         source: a test\n\
         settings:\n\
         \x20 - setting: mask_names\n\
         \x20   value: number\n\
         \x20   since: 0.0.0\n\
         \x20   note:\n\
         \x20     date: 2026-12-10\n\
         \x20     change: masks as numbers\n\
         \x20     reason: a test\n\
         \x20     standard: KMIP Profiles 2.1 §5.5.1.6.4\n\
         \x20     evidence: tests/profile_files.rs\n"
    )
}

fn refusal(result: Result<impl std::fmt::Debug, Error>) -> LoadError {
    match result {
        Err(Error::Load(error)) => error,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn a_loaded_profile_is_found_and_says_what_its_file_says() {
    let profile = Profile::from_file(example(), "1.2.0").unwrap();
    assert_eq!(profile.product_name(), "Example KMS");
    assert_eq!(profile.name(), "example_kms");
    assert!(!profile.table().built_in);
    let settings = profile.settings();
    assert_eq!(settings.mask_names, Some(MaskNames::Number));
    assert_eq!(
        settings.enumeration_names,
        Some(EnumerationNames::Hexadecimal)
    );
    let entry = profile.entries().next().unwrap();
    assert_eq!(entry.note.tested, "crates/kmipkit/tests/profile_files.rs");
    assert!(
        entry
            .note
            .reason
            .starts_with("An example: the product refuses")
    );
    assert_eq!(profiles::find("Example KMS", "1.2.0").unwrap(), profile);
    assert_eq!(profiles::find("example_kms", "1.2.0").unwrap(), profile);
    assert!(
        profiles::tables()
            .iter()
            .any(|t| std::ptr::eq(*t, profile.table()))
    );
    // Loaded again, from the file or as text: the same profile, not a copy.
    let text = std::fs::read_to_string(example()).unwrap();
    assert!(std::ptr::eq(
        profiles::load_str(&text).unwrap(),
        profile.table()
    ));
    assert_eq!(Profile::from_str(&text, "1.2.0").unwrap(), profile);
    // A version it was not prepared for, as for a built-in one.
    assert!(matches!(
        profiles::find("Example KMS", "1.3.0"),
        Err(Error::UnknownVersion { .. })
    ));
}

#[test]
fn the_file_of_a_built_in_profile_gives_the_built_in_profile() {
    let table = profiles::load_str(&cosmian()).unwrap();
    assert!(std::ptr::eq(table, &profiles::COSMIAN_KMS));
    // Anything else of the same product and version is refused.
    let changed = cosmian().replacen("K2 of the discrepancies", "K2", 1);
    let error = refusal(profiles::load_str(&changed));
    assert!(
        error
            .message
            .contains("already has a profile of Cosmian KMS 5.30.0")
    );
    assert!(error.message.contains("built in"), "{error}");
    // Another version of the same product is another profile, found by
    // the product's name with the built-in one.
    let newer = cosmian().replace("[\"5.30.0\"]", "[\"5.31.0\"]");
    let newer = profiles::load_str(&newer).unwrap();
    assert!(!newer.built_in);
    let found = profiles::find("Cosmian KMS", "5.31.0").unwrap();
    assert!(std::ptr::eq(found.table(), newer));
    assert_eq!(
        profiles::find("Cosmian KMS", "5.30.0").unwrap(),
        profiles::cosmian_kms("5.30.0").unwrap()
    );
    match profiles::find("Cosmian KMS", "5.32.0") {
        // Every version known of the product: those of another test too.
        Err(Error::UnknownVersion { known, .. }) => {
            for version in [(5, 30, 0), (5, 31, 0)] {
                let version =
                    kmipkit::vendors::ProductVersion::new(version.0, version.1, version.2);
                assert!(known.contains(&version), "{known:?}");
            }
        }
        other => panic!("{other:?}"),
    }
}

/// The K of this product is the Kelvin sign: another product, which does not take the
/// place of the built-in one.
#[test]
fn a_product_that_only_looks_like_another_is_another() {
    let text =
        "format: 1\nproduct: Cosmian \u{212a}MS\nversions: [5.30.0]\nsource: mine\nsettings: []\n";
    let loaded = profiles::load_str(text).unwrap();
    let find = |product| profiles::find(product, "5.30.0").unwrap();
    assert_eq!(
        find("Cosmian KMS"),
        profiles::cosmian_kms("5.30.0").unwrap()
    );
    assert!(std::ptr::eq(find(loaded.product).table(), loaded));
}

#[test]
fn a_loaded_profile_writes_what_the_built_in_one_writes() {
    // The profile of Cosmian KMS, loaded for a version the library does
    // not have, against the built-in one: the same requests on the wire.
    let renamed = cosmian().replace("[\"5.30.0\"]", "[\"5.30.1\"]");
    let loaded = Profile::from_str(&renamed, "5.30.1");
    // Another test may have loaded it already: the same table either way.
    let loaded = loaded.unwrap();
    let built_in = profiles::cosmian_kms("5.30.0").unwrap();
    assert_eq!(loaded.settings(), built_in.settings());
    assert_eq!(loaded.negotiation(), Some(Negotiation::UnreadableIsRefusal));
    assert_eq!(
        loaded.product().map(|product| product.vendor),
        built_in.product().map(|product| product.vendor)
    );
    let certificates = Certificates::new();
    let port = servers::serve_echo(&certificates);
    for encoding in [Encoding::Json, Encoding::Xml] {
        let wire = |profile: Profile| {
            let mut client = Client::builder("localhost")
                .port(port)
                .tls(certificates.config())
                .encoding(encoding)
                .version(Version::V2_1)
                .profile(profile)
                .connect()
                .unwrap();
            match client
                .create_aes_key(256)
                .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
                .attribute(Attribute::ActivationDate(978_307_200))
                .send()
            {
                Err(kmipkit::Error::Server {
                    message: Some(message),
                    ..
                }) => message,
                other => panic!("not an echo: {other:?}"),
            }
        };
        assert_eq!(wire(loaded), wire(built_in), "{encoding:?}");
    }
}

#[test]
fn a_refusal_says_the_file_the_line_and_the_key() {
    let path = repository().join("target/tmp-profile-files");
    std::fs::create_dir_all(&path).unwrap();
    let file = path.join("bad.yaml");
    let text = std::fs::read_to_string(example())
        .unwrap()
        .replace("value: number", "value: numbers");
    std::fs::write(&file, text).unwrap();
    let error = refusal(profiles::load_file(&file));
    assert_eq!(
        error.file.as_deref(),
        Some(file.display().to_string().as_str())
    );
    assert_eq!(error.line, 15);
    assert_eq!(error.key, "settings[0].value");
    let message = error.to_string();
    assert!(
        message.contains("bad.yaml was refused: line 15, column 12"),
        "{message}"
    );
    assert!(
        message.contains("mask_names is one of by_name, number"),
        "{message}"
    );
    // A file that is not there.
    let error = refusal(profiles::load_file(path.join("none.yaml")));
    assert!(error.message.contains("cannot open it"), "{error}");
    // Larger than a profile may be.
    std::fs::write(&file, "#".repeat(70_000)).unwrap();
    assert!(
        refusal(profiles::load_file(&file))
            .message
            .contains("larger than")
    );
    // validate says the same without loading.
    assert!(profiles::validate("format: 1\n").is_err());
}

#[test]
fn a_refusal_is_one_line_whatever_the_file_says() {
    let text = small("One Line KMS", "one line", "1.0.0");
    for key in ["\"x\\nERROR kmipkit: y\\e[31m\": 1\n", "\"x\\u2028\": 1\n"] {
        let error = refusal(profiles::load_str(&format!("{key}{text}")));
        let shown = error.to_string();
        assert!(shown.contains("x\\"), "{shown:?}");
        assert!(
            !shown.contains(|c: char| c.is_control() || c == '\u{2028}'),
            "{shown:?}"
        );
    }
}

#[test]
fn a_profile_never_sets_what_belongs_to_the_program() {
    for name in [
        "identifier_check",
        "keep_unread_answer",
        "tls",
        "credential",
        "host",
        "port",
        "path",
        "https_path",
    ] {
        let text = small("Never KMS", "never", "\"1.0.0\"")
            .replace("setting: mask_names", &format!("setting: {name}"));
        let error = refusal(profiles::load_str(&text));
        assert!(
            error
                .message
                .contains(&format!("a profile never sets {name}")),
            "{error}"
        );
        assert_eq!(error.key, "settings[0].setting");
    }
    // Nor as a key of its own beside the settings: refused by name too.
    let text = small("Never KMS", "never", "\"1.0.0\"").replace("source:", "port: 5696\nsource:");
    let error = refusal(profiles::load_str(&text));
    assert!(
        error.message.contains("a profile never sets port"),
        "{error}"
    );
    assert_eq!(error.key, "port");
}

#[test]
fn profiles_loaded_from_many_threads_are_one() {
    let text = small("Threaded KMS", "threaded", "\"3.0.0\"");
    let tables: Vec<usize> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| profiles::load_str(&text).unwrap() as *const _ as usize))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(tables.windows(2).all(|pair| pair[0] == pair[1]));
}

#[test]
fn the_hints_name_loaded_profiles() {
    profiles::load_str(&small("Hinted KMS", "hinted", "\"4.0.0\"")).unwrap();
    let error = kmipkit::Error::DecodeText {
        encoding: Encoding::Json,
        error: kmipkit::codec::Error::new("ResponseMessage", "unknown"),
        answer: None,
    };
    let hint = error.hint().unwrap();
    assert!(
        hint.contains("`profiles::find(\"Hinted KMS\", \"4.0.0\")`"),
        "{hint}"
    );
    assert!(
        hint.contains("`profiles::cosmian_kms(\"5.30.0\")`"),
        "{hint}"
    );
}
