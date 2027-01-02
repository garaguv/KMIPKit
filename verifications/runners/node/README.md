# kmipkit-verify-node

The verification battery of KMIPKit, written in TypeScript on the package
`kmipkit` ([`bindings/node`](../../../bindings/node)) and, for crypto-agility,
`kmipkit-agility` ([`bindings/node-agility`](../../../bindings/node-agility)). It is the counterpart
of [`verifications/runners/rust`](../rust) and [`verifications/runners/c`](../c): the same
command line, the same claims files ([`verifications/vendors`](../../vendors)), the
same catalogue of checks and the same report, so that the reports of one
server can be compared line by line. What the battery is and how to read its
report is in [`../../README.md`](../../README.md).

Its second purpose is to prove the Node.js package: every check the Rust
battery makes with the Rust API is made here with the Node.js one. How the
package is used is in its guide, [`docs/node.md`](../../../docs/node.md);
how it finds the library named below, in
[install](../../../docs/node/install.md#how-the-library-is-found).

## Installing

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi   # the libraries, in target/debug
npm --prefix bindings/node ci --ignore-scripts
npm --prefix bindings/node run build:addon   # the native part of both: a C compiler
for package in bindings/node bindings/node-agility; do
    npm --prefix $package ci --ignore-scripts
    npm --prefix $package run build          # the JavaScript of the package
done
cd verifications/runners/node
npm ci --ignore-scripts
export KMIPKIT_LIBRARY=$PWD/../../../target/debug/libkmipkit_c.so
export KMIPKIT_AGILITY_LIBRARY=$PWD/../../../target/debug/libkmipkit_agility_c.so
```

It needs Node.js 22.18 or later, which runs TypeScript as it is, and the two
packages, taken from their folders. What the battery computes on its own
side, to compare with what the server answers (a signature the server makes
is verified here, a key the server wraps is unwrapped here), it does with
`node:crypto`, the OpenSSL of Node.js; the Rust battery uses the `openssl`
crate and the C battery OpenSSL for the same. No other package is needed.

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
>   first, with _Get Constraints_, and _Query_ with _Query Defaults Information_.

```sh
C=/path/to/certs
node src/main.ts \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims ../../vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`--help` lists every option; they are those of the Rust battery but for what
only it has, and each one
can also come from the environment (`KMIPKIT_INTEROP_<OPTION>`). The report is
written to `<output>/<name>-results.md`. The program ends with 0 when the battery ran,
whatever the server answered, and with 1 when it could not run (wrong
options, no connection), left objects on the server, or left it with other
constraints or defaults.

`--suite` chooses what is verified, and `--list-suites` shows what there is
to choose; without it, the suite is `kmip`, and `vendor` too with `--vendor`. The suites that only the program
of Rust has are named there, and refused here:

```sh
node src/main.ts --host kms.example.com \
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
node src/main.ts --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## The sources

| File                     | What it holds                                                                                                                                                                                                                                                                                                                                                                                                                                                              | In C                  | In Rust                   |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------- | ------------------------- |
| `main.ts`                | The run: configurations, identification of the server, the report file                                                                                                                                                                                                                                                                                                                                                                                                     | `main.c`              | `main.rs`                 |
| `options.ts`             | The command line and its environment variables                                                                                                                                                                                                                                                                                                                                                                                                                             | `options.c`           | `options.rs`              |
| `settings.ts`            | The constraints and defaults of the server, before and after                                                                                                                                                                                                                                                                                                                                                                                                               |                       | `settings.rs`             |
| `claims.ts`              | The claims file of a server                                                                                                                                                                                                                                                                                                                                                                                                                                                | `claims.c`            | `claims.rs`               |
| `catalogue.ts`           | The tables of the report and their rows                                                                                                                                                                                                                                                                                                                                                                                                                                    | `catalogue.c`         | `catalogue.rs`            |
| `harness.ts`             | Connections, the standard and the flexible way, outcomes, clean-up                                                                                                                                                                                                                                                                                                                                                                                                         | `harness.c`           | `harness.rs`              |
| `kit.ts`                 | Steps many checks share: create, register, read, compare                                                                                                                                                                                                                                                                                                                                                                                                                   | `kit.c`               | `kit.rs`                  |
| `local.ts`               | Cryptography on this side, with `node:crypto`                                                                                                                                                                                                                                                                                                                                                                                                                              | `local.c`             | `local.rs`                |
| `der.ts`                 | The DER those need: certificates, requests, PKCS#12                                                                                                                                                                                                                                                                                                                                                                                                                        |                       |                           |
| `report.ts`              | The report                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | `report.c`            | `report.rs`               |
| `checks/operations.ts`   | One check or more for every operation                                                                                                                                                                                                                                                                                                                                                                                                                                      | `checks_operations.c` | `checks/operations.rs`    |
| `checks/messages.ts`     | Batches, the Asynchronous Indicator and the Maximum Response Size                                                                                                                                                                                                                                                                                                                                                                                                          | `checks_messages.c`   | `checks/messages.rs`      |
| `checks/connection.ts`   | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6                                                                                                                                                                                                                                                                                                                                                                                                                 | `checks_connection.c` | `checks/connection.rs`    |
| `checks/objects.ts`      | Object types, key formats, transparent keys                                                                                                                                                                                                                                                                                                                                                                                                                                | `checks_objects.c`    | `checks/objects.rs`       |
| `checks/algorithms.ts`   | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping                                                                                                                                                                                                                                                                                                                                                                                             | `checks_algorithms.c` | `checks/algorithms.rs`    |
| `checks/attributes.ts`   | Every attribute, set by the client and by the server                                                                                                                                                                                                                                                                                                                                                                                                                       | `checks_attributes.c` | `checks/attributes.rs`    |
| `checks/versions.ts`     | What each KMIP version defines of its own, and what KMIP 3.0 adds                                                                                                                                                                                                                                                                                                                                                                                                          | `checks_versions.c`   | `checks/versions.rs`      |
| `checks/agility.ts`      | Crypto-agility: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (_Ephemeral_), replacement links, automatic rotation, _Quantum Safe_, and whether _Protect Stop Date_ and _Set Constraints_ are applied, and where the _Application Specific Information_ that `kmipkit-agility` writes in each object is kept (two instances, a long text, the common attributes of a key pair, _Register_, _Re-key_) | `checks_agility.c`    | `checks/agility.rs`       |
| `checks/policies.ts`     | The package of crypto-agility, `kmipkit-agility`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again and two signatures ([what these rows are](../../README.md#the-package-of-crypto-agility))                                                                                                                                                            | `checks_policies.c`   | `checks/policies.rs`      |
| `checks/policyPlaces.ts` | Where policies are kept: in the KMS, signed in a folder, in those of `--policy`, and in a central server that the program starts on its own machine                                                                                                                                                                                                                                                                                                                        |                       | `checks/policy_places.rs` |
| `checks/envelope.ts`     | Envelope encryption against the server: seal and open, a changed byte or another context refused, rewrap to a second key, `rewrapFiles` of a folder, streams, files and data keys used again ([what these rows are](../../README.md#envelope-encryption))                                                                                                                                                                                                                     | `checks_envelope.c`   | `checks/envelope.rs`      |
| `checks/data.ts`         | The suite `data`: a column, a blind index and a secret of the configuration                                                                                                                                                                                                                                                                                                                                                                                                |                       | `checks/data.rs`          |
| `checks/signing.ts`      | The suite `signing`: the keys of tokens over a change, and a key of the KMS as a `KmipKey`. `node:tls` takes no such key: the TLS server is another process, with the PKCS#11 module that `--pkcs11-module` names, and is not run without it                                                                                                                                                                                                                               |                       | `checks/signing.rs`       |
| `checks/transfer.ts`     | The suite `transfer`: keys wrapped for the clouds, and keys moved within the server and to that of `--to-host`                                                                                                                                                                                                                                                                                                                                                             |                       | `checks/transfer.rs`      |
| `checks/client.ts`       | The suite `client`: pools, cancelling, batches, lost connections, hooks, errors, calls, the listener and the profiles                                                                                                                                                                                                                                                                                                                                                      |                       | `checks/client.rs`        |
| `checks/vendor.ts`       | The suite `vendor`: what the product that `--vendor` names adds to KMIP; the rows of its algorithms are beside those of KMIP. The cases in files are only in Rust                                                                                                                                                                                                                                                                                                          |                       | `checks/vendor.rs`        |

A check is a function `body(s: Session, argument)` given to
`Session.check()`, which resolves to whether it passed. Every step that can
fail gives a false value (`false`, or `null` where it gives something) after
recording why in the session; the first failure is the one that counts. Code
adapted to one server carries an `INTEROP` block, as in the other batteries.

## Checking the code

```sh
npx tsc && npm run lint && npm test
```

CI (the `checks` and `verifier` jobs of
[`node.yml`](../../../.github/workflows/node.yml)) runs these, installs the
battery, reads its `--help` and checks that it fails as it should without a
server. Against a server it runs [every night](../../README.md#every-night).

## Tested against

| Date       | Server                                                                                                                                        | Result                                                                                                                    |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| 2026-12-23 | The test server of the repository (`kmipkit-test-server`): KMIP 2.1 over TTLV/TLS, and 2.0 and 3.0 over JSON/HTTPS and XML/HTTPS              | Every check has the same outcome, with the same text (but for the words of the crypto library), as in the Python battery. |
| 2026-12-24 | Eviden KMS (formerly Cosmian KMS) 5.30.0 in a container, in the run of every night: KMIP 2.0 and 2.1 over TTLV/TLS, TTLV/HTTPS and JSON/HTTPS | `cargo xtask verify`: every check has the same outcome as in the other seven languages.                                   |
