//! Which profile a server needs (feature `profile-files`): the loaded
//! profiles before the built-in ones, and the first loaded before the
//! next, for the exact version and for the nearest older one.
//!
//! In a process of its own: the profiles loaded belong to the process, and
//! the other tests of `profile_files.rs` load other versions of Cosmian KMS
//! that would come first.

use kmipkit::profiles;
use kmipkit::protocol::operations::{QueryResponse, ServerInformation};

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

#[test]
fn identify_sees_loaded_profiles_first() {
    let answer = |vendor: &str, version: &str| {
        QueryResponse::default().with(|made| {
            made.vendor_identification = Some(vendor.into());
            made.server_information = Some(
                ServerInformation::default()
                    .with(|made| made.server_version = Some(version.into())),
            );
        })
    };
    assert_eq!(
        profiles::identify(&answer("detected", "2.0.0")).product,
        None
    );
    let first = profiles::load_str(&small("Detected KMS", "detected", "\"2.0.0\"")).unwrap();
    let second = profiles::load_str(&small("Detected KMS Fork", "detected", "\"2.0.0\"")).unwrap();
    let detected = profiles::identify(&answer("DETECTED", "2.0.0"));
    assert_eq!(detected.product, Some("Detected KMS"));
    let tables: Vec<_> = detected.profiles.iter().map(|p| p.table()).collect();
    assert!(std::ptr::eq(tables[0], first) && std::ptr::eq(tables[1], second));
    assert!(
        detected
            .to_string()
            .contains("(also: Detected KMS Fork 2.0.0)")
    );
    // Loaded first, built in after.
    let mine = small("Cosmian KMS Patched", "cosmian", "\"5.30.0\"")
        .replace("version_from", "server_name: Cosmian KMS\n  version_from");
    let mine = profiles::load_str(&mine).unwrap();
    let mut cosmian = answer("cosmian", "5.30.0");
    cosmian.server_information.as_mut().unwrap().server_name = Some("Cosmian KMS".into());
    let detected = profiles::identify(&cosmian);
    assert!(std::ptr::eq(detected.profiles[0].table(), mine));
    assert!(detected.profiles[1].table().built_in);
    // A version none was prepared for: the nearest older one is chosen in
    // the same order, the loaded profile before the built-in one, and the
    // first loaded before the second.
    cosmian.server_information.as_mut().unwrap().server_version = Some("5.31.0".into());
    let detected = profiles::identify(&cosmian);
    assert_eq!(detected.product, Some("Cosmian KMS Patched"));
    assert!(std::ptr::eq(detected.nearest.unwrap().table(), mine));
    let detected = profiles::identify(&answer("detected", "2.1.0"));
    assert!(std::ptr::eq(detected.nearest.unwrap().table(), first));
}
