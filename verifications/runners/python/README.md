# kmipkit-verify-python

The verification battery of KMIPKit, written in Python on the package
`kmipkit` ([`bindings/python`](../../../bindings/python)) and, for crypto-agility,
`kmipkit-agility` ([`bindings/python-agility`](../../../bindings/python-agility)). It is the counterpart
of [`verifications/runners/rust`](../rust) and [`verifications/runners/c`](../c): the same
command line, the same claims files ([`verifications/vendors`](../../vendors)), the
same catalogue of checks and the same report, so that the reports of one
server can be compared line by line. What the battery is and how to read its
report is in [`../../README.md`](../../README.md).

Its second purpose is to prove the Python package: every check the Rust
battery makes with the Rust API is made here with the Python one. How the
package is used is in its guide, [`docs/python.md`](../../../docs/python.md);
how it finds the library named below, in
[install](../../../docs/python/install.md#how-the-library-is-found).

## Installing

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi   # the libraries, in target/debug
cd verifications/runners/python
uv venv && uv pip install --require-hashes -r requirements.txt   # cryptography, at the version CI uses
uv pip install -e . -e ../../../bindings/python -e ../../../bindings/python-agility
export KMIPKIT_LIBRARY=$PWD/../../../target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/../../../target/debug/libkmipkit_agility_c.so
```

It needs Python 3.11 or later, the KMIPKit packages and libraries, and the
package `cryptography`, which is what the battery computes with on its own
side, to compare with what the server answers (a signature the server makes
is verified here, a key the server wraps is unwrapped here); the Rust battery
uses the `openssl` crate and the C battery OpenSSL for the same. The KMIP
client itself is only `kmipkit`, which needs nothing. An installation made
before the battery used `kmipkit-agility` needs the second `uv pip install`
again.

## Running

> [!WARNING]
> Run it against a test server, never against the one with your keys. It creates,
> revokes and destroys objects.
>
> - **Constraints or defaults that the server has of its own change the results**: it may
>   refuse or fill in what a check sends, so a failure may be theirs. The program asks for
>   them before the first check, and warns on the screen and at the top of the report.
> - **`--server-settings` changes them for every client** while some checks run. They are
>   put back after each check, but not if the run is stopped (Ctrl-C). Without the option
>   they are not touched.
> - If at the end they are not those of before, the program says which there were, and ends
>   with 1. It does not show a value that may say something of somebody: write yours down
>   first, with *Get Constraints*, and *Query* with *Query Defaults Information*.

```sh
C=/path/to/certs
.venv/bin/kmipkit-verify-python \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims ../../vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`python -m kmipkit_verify` is the same program. `--help` lists every option;
they are those of the Rust battery but for what
only it has, and each one can also come from the
environment (`KMIPKIT_INTEROP_<OPTION>`). The report is written to
`<output>/<name>-results.md`. The program ends with 0 when the battery ran,
whatever the server answered, and with 1 when it could not run (wrong
options, no connection), left objects on the server, or left it with other
constraints or defaults.

`--suite` chooses what is verified, and `--list-suites` shows what there is
to choose; without it, the suite is `kmip`, and `vendor` too with `--vendor`. The suites that only the program
of Rust has are named there, and refused here:

```sh
.venv/bin/kmipkit-verify-python --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --suite data,client:pool
```

## With a profile

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and
nothing else: a check that passes shows that the profile is enough for it.
The report says which profile it was.

```sh
.venv/bin/kmipkit-verify-python --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## The sources

| File | What it holds | In C | In Rust |
|---|---|---|---|
| `main.py` | The run: configurations, identification of the server, the report file | `main.c` | `main.rs` |
| `options.py` | The command line and its environment variables | `options.c` | `options.rs` |
| `settings.py` | The constraints and defaults of the server, before and after | | `settings.rs` |
| `claims.py` | The claims file of a server | `claims.c` | `claims.rs` |
| `catalogue.py` | The tables of the report and their rows | `catalogue.c` | `catalogue.rs` |
| `harness.py` | Connections, the standard and the flexible way, outcomes, clean-up | `harness.c` | `harness.rs` |
| `kit.py` | Steps many checks share: create, register, read, compare | `kit.c` | `kit.rs` |
| `local.py` | Cryptography on this side, with `cryptography` | `local.c` | `local.rs` |
| `report.py` | The report | `report.c` | `report.rs` |
| `checks/operations.py` | One check or more for every operation; from 1.3.0 on, *Import* and *Register* of [a key of another server](../../README.md#moving-keys-from-another-server) | `checks_operations.c` | `checks/operations.rs` |
| `checks/messages.py` | Batches, the Asynchronous Indicator and the Maximum Response Size | `checks_messages.c` | `checks/messages.rs` |
| `checks/connection.py` | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6 | `checks_connection.c` | `checks/connection.rs` |
| `checks/objects.py` | Object types, key formats, transparent keys | `checks_objects.c` | `checks/objects.rs` |
| `checks/algorithms.py` | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping; from 1.3.0 on, tokens signed with `JwsKey` ([what these rows are](../../README.md#tokens)), signing a digest, and wrapping a key for a cloud | `checks_algorithms.c` | `checks/algorithms.rs` |
| `checks/attributes.py` | Every attribute, set by the client and by the server | `checks_attributes.c` | `checks/attributes.rs` |
| `checks/versions.py` | What each KMIP version defines of its own, and what KMIP 3.0 adds | `checks_versions.c` | `checks/versions.rs` |
| `checks/agility.py` | Crypto-agility: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (*Ephemeral*), replacement links, automatic rotation, *Quantum Safe*, and whether *Protect Stop Date* and *Set Constraints* are applied, and where the *Application Specific Information* that `kmipkit-agility` writes in each object is kept (two instances, a long text, the common attributes of a key pair, *Register*, *Re-key*) | `checks_agility.c` | `checks/agility.rs` |
| `checks/policies.py` | The package of crypto-agility, `kmipkit_agility`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again and two signatures ([what these rows are](../../README.md#the-package-of-crypto-agility)); from 1.3.0 on, the certificates that end soon and their renewal ([certificates](../../README.md#certificates)) | `checks_policies.c` | `checks/policies.rs` |
| `checks/policy_places.py` | Where policies are kept: in the KMS, signed in a folder, in those of `--policy`, and in a central server that the program starts on its own machine | | `checks/policy_places.rs` |
| `checks/envelope.py` | Envelope encryption against the server: seal and open, a changed byte or another context refused, rewrap to a second key, `rewrap_files` of a folder, streams, files and data keys used again ([what these rows are](../../README.md#envelope-encryption)) | `checks_envelope.c` | `checks/envelope.rs` |
| `checks/data.py` | The suite `data`: a column, a blind index and a secret of the configuration | | `checks/data.rs` |
| `checks/signing.py` | The suite `signing`: the keys of tokens over a change, and a key of the KMS as a private key of the package `cryptography`. `ssl` takes no such key: the TLS server is another process, with the PKCS#11 module that `--pkcs11-module` names, and is not run without it | | `checks/signing.rs` |
| `checks/transfer.py` | The suite `transfer`: keys wrapped for the clouds, and keys moved within the server and to that of `--to-host` | | `checks/transfer.rs` |
| `checks/client.py` | The suite `client`: pools, cancelling, batches, lost connections, hooks, errors, calls, the listener and the profiles | | `checks/client.rs` |
| `checks/vendor.py` | The suite `vendor`: what the product that `--vendor` names adds to KMIP; the rows of its algorithms are beside those of KMIP. The cases in files are only in Rust | | `checks/vendor.rs` |

A check is a function `body(s: Session, argument) -> bool` given to
`Session.check()`. Every step that can fail returns a false value (`False`,
or `None` where it gives something) after recording why in the session; the
first failure is the one that counts. Code adapted to one server carries an
`INTEROP` block, as in the other batteries.

## Checking the code

```sh
uv pip install --require-hashes -r requirements-dev.txt   # ruff and mypy, once
.venv/bin/ruff check src && .venv/bin/ruff format --check src && .venv/bin/mypy
.venv/bin/python tests/test_private_key.py                # its own test, without a server
```

CI (the `checks` and `verifier` jobs of
[`python.yml`](../../../.github/workflows/python.yml)) runs these, installs the
battery, reads its `--help` and checks that it fails as it should without a
server. Against a server it runs [every night](../../README.md#every-night).

## Tested against

The last runs, against each server, are in
[the status of the battery](../../README.md#status). The first ones of this program:

| Date | Server | Result |
|---|---|---|
| 2026-12-08 | Eviden KMS (formerly Cosmian KMS) 5.30.0; KMIP 2.0 and 2.1 over TTLV/TLS, TTLV/HTTPS and JSON/HTTPS | The counts of every configuration are those of the Rust and C batteries (3216 checks: 2038 pass, 360 pass only the flexible way, 458 refused, 30 library errors, 243 wrong results, 87 not in the version, 0 transport errors). The report differs from the C one only in the lines naming the program, the dates and random values the server returned, and one note: `cryptography` cannot read an SLH-DSA public key, which OpenSSL 3.5 can. |
| 2026-12-09 | Eviden KMS 5.30.0, the same configurations; masks written by name by default, and when both ways fail the flexible way's outcome recorded | The report is the Rust one, line for line but for the notes (3216 checks: 1662 pass, 736 pass only the flexible way, 416 refused, 4 library errors, 311 wrong results, 87 not in the version, 0 transport errors), and the C one but for the values the server makes anew in each run. |
| 2026-12-12 | Eviden KMS 5.30.0, the same configurations, with the table *Crypto-agility* and TLS 1.3 with `X25519MLKEM768` | `cargo xtask verify`: every check has the same outcome as in the other four languages (3588 checks: 1756 pass, 765 pass only the flexible way, 437 refused, 4 library errors, 320 wrong results, 306 not in the version, 0 transport errors). |
| 2026-12-13 | Eviden KMS 5.30.0, the same configurations, with the checks of *Application Specific Information* (the mark of `kmipkit-agility`) | `cargo xtask verify`: every check has the same outcome as in the other four languages (3618 checks: 1772 pass, 773 pass only the flexible way, 443 refused, 4 library errors, 320 wrong results, 306 not in the version, 0 transport errors). |
