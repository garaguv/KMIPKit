//! `kmipkit profile` and `kmipkit probe`.

use super::*;
use serde_json::json;

const PROFILE: &str = r#"format: 1
product: Example KMS
versions: [1.2.0, 1.3.0]
source: by hand
settings:
  - setting: mask_names
    value: number
    since: 1.3.0
    note:
      date: 2026-12-10
      change: A mask is written as its number.
      reason: It reads no names.
      standard: Both are valid.
      evidence: a test
"#;

#[test]
fn the_profiles_there_are_and_that_of_a_file() {
    let lab = Lab::new("profile");
    let file = lab.path("example.kmip-profile.yaml");
    std::fs::write(&file, PROFILE).unwrap();
    let all = lab
        .bare(&["profile", "list", "--profile-file", &file, "--json"], &[])
        .json();
    let all = all["profiles"].as_array().unwrap();
    assert!(
        all.iter()
            .any(|one| one["product"] == "Cosmian KMS" && one["built_in"] == true)
    );
    let mine = json!({"product": "Example KMS", "versions": ["1.2.0", "1.3.0"],
        "vendor": null, "built_in": false, "source": "by hand"});
    assert_eq!(all.last(), Some(&mine));
    let text = lab.bare(&["profile", "list"], &[]).out;
    assert!(
        text.contains("Cosmian KMS  5.30.0\n") && !text.contains("Example"),
        "{text}"
    );
    // One that sets nothing says so.
    for (product, version) in [("keytend-kmip-server", "0.10.0"), ("PyKMIP", "0.11.0")] {
        let line = format!("{product}  {version}  (needs nothing beyond KMIP)\n");
        assert!(text.contains(&line), "{text}");
        let named = format!("{product} {version}");
        let shown = lab.bare(&["profile", "show", &named], &[]).out;
        assert!(
            shown.starts_with(&format!("{named}\nmeasured: kmipkit-probe 1.6.1"))
                && shown.ends_with("\nit needs nothing beyond KMIP\n"),
            "{shown}"
        );
    }

    // The file of a server whose built-in profile sets nothing takes its place, and one
    // that names a vendor needs the items of that vendor.
    let taken = lab.path("taken.kmip-profile.yaml");
    let text = "format: 1\nproduct: PyKMIP\nvendor: cosmian\nversions: [0.11.0]\nsource: mine\nsettings: []\n";
    std::fs::write(&taken, text).unwrap();
    let with = ["--profile-file", taken.as_str()];
    let listed = lab
        .bare(&[&["profile", "list"][..], &with].concat(), &[])
        .out;
    assert_eq!(listed.matches("PyKMIP").count(), 1, "{listed}");
    assert!(listed.contains("PyKMIP  0.11.0\n"), "{listed}");
    let shown = lab
        .bare(
            &[&["profile", "show", "PyKMIP 0.11.0"][..], &with].concat(),
            &[],
        )
        .out;
    assert_eq!(shown, "PyKMIP 0.11.0\nmeasured: mine\n");

    let show = |version: &str| {
        lab.bare(
            &[
                "profile",
                "show",
                version,
                "--profile-file",
                &file,
                "--json",
            ],
            &[],
        )
    };
    let shown = show("Example KMS 1.3.0").json();
    let note = json!({"date": "2026-12-10", "change": "A mask is written as its number.",
        "reason": "It reads no names.", "standard": "Both are valid.", "evidence": "a test"});
    let setting = json!({"setting": "mask_names", "value": "number", "since": "1.3.0",
        "until": null, "note": note});
    assert_eq!(
        shown,
        json!({"product": "Example KMS", "version": "1.3.0", "vendor": null,
            "built_in": false, "source": "by hand", "settings": [setting]})
    );
    // An older one does not need it, and one that nobody measured is not known.
    assert_eq!(show("Example KMS 1.2.0").json()["settings"], json!([]));
    assert_eq!(show("Example KMS 9.9.9").code, 1);
    let text = lab.bare(
        &[
            "profile",
            "show",
            "Example KMS 1.3.0",
            "--profile-file",
            &file,
        ],
        &[],
    );
    assert!(
        text.out.contains("mask_names=number\n  what: A mask is"),
        "{}",
        text.out
    );

    let check = lab.bare(&["profile", "check", &file, "--json"], &[]);
    assert_eq!(check.code, 0, "{}", check.err);
    assert_eq!(
        check.json(),
        json!({"path": file, "valid": true, "problems": []})
    );
    std::fs::write(&file, PROFILE.replace("number\n", "red\n")).unwrap();
    let check = lab.bare(&["profile", "check", &file, "--json"], &[]);
    assert_eq!(check.code, 3, "{}", check.err);
    let problem = &check.json()["problems"][0];
    assert_eq!(
        (&problem["file"], &problem["line"]),
        (&json!(file), &json!(7))
    );
    assert!(problem["column"].is_u64() && problem["message"].is_string());
    assert_eq!(
        lab.bare(&["profile", "check", "/no/such/file"], &[]).code,
        1
    );
}

#[test]
fn the_probe_measures_with_the_connection_of_kmipkit() {
    let lab = Lab::new("probe");
    let out = lab.path("measured");
    let ran = lab.run(&[
        "probe",
        "--kmip-version",
        "2.1",
        "--transport",
        "ttlv-tls",
        "--disable-tls-session-reuse",
        "true",
        "--dry-run",
        "--",
        "--out",
        &out,
        "--product",
        "Example KMS",
        "--product-version",
        "1.0.0",
        "--product-vendor",
        "example",
    ]);
    // 3: something needs a person; which it is depends on the server.
    assert!(
        [0, 3].contains(&ran.code),
        "{}: {}{}",
        ran.code,
        ran.out,
        ran.err
    );
    assert!(ran.out.contains("kmipkit-probe: run "), "{}", ran.out);
    let report = std::path::Path::new(&out).join("example-kms-1.0.0-report.md");
    assert!(report.is_file(), "{}", ran.out);
    // A dry run makes nothing.
    let state = lab.server.state.lock().unwrap();
    assert!(!state.received.is_empty() && state.stored() == 0);
    drop(state);

    let ran = lab.run(&["probe", "--disable-tls-session-reuse", "maybe"]);
    assert!(
        ran.code == 2 && ran.err.contains("true or false"),
        "{}",
        ran.err
    );
    // No password in the command line, not even for the probe.
    for option in ["password", "device-password", "pkcs12-password"] {
        for given in [
            &[&*format!("--{option}=hunter2")][..],
            &[&*format!("--{option}"), "hunter2"],
        ] {
            let ran = lab.run(&[&["probe", "--", "--username", "ana"], given].concat());
            assert_eq!(ran.code, 2, "{given:?}: {}", ran.out);
            assert!(ran.err.contains("never an option"), "{}", ran.err);
            assert!(!ran.err.contains("hunter2"));
        }
    }

    let help = lab.bare(&["probe", "--", "--help"], &[]);
    assert_eq!(help.code, 0, "{}", help.err);
    assert!(help.out.contains("--read-only"), "{}", help.out);
    let credential = lab.secret("credential.json", "{}");
    for (option, value) in [("policy", "a.yaml"), ("credential-file", &credential)] {
        let ran = lab.run(&["probe", &format!("--{option}"), value]);
        assert_eq!(ran.code, 2, "{option}");
        assert!(
            ran.err.contains(&format!("probe has no --{option}")),
            "{}",
            ran.err
        );
    }
    let ran = lab.bare(
        &["probe", "--host", "127.0.0.1", "--key", "a", "--cert", "b"],
        &[("KMIP_KEY_PASSPHRASE", "hunter2")],
    );
    assert_eq!(ran.code, 2);
    assert!(
        ran.err.contains("KMIPKIT_PROBE_KEY_PASSPHRASE"),
        "{}",
        ran.err
    );
    assert!(!ran.err.contains("hunter2"));
}
