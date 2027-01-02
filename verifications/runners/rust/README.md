# kmipkit-verify

The verification of a KMIP server, written with the Rust library: it tries
everything KMIP defines against the server, check by check, and writes what
it found as a report. What a run does, every option, the report and the
claims files are described once for the eight languages, in
[`verifications/README.md`](../../README.md). This page is what is particular
to the Rust program.

It is the first of the eight and the one the others follow: a check is
added here first.

## Running it

With the published crates: [the page of the eight](../../README.md#with-the-published-packages).
With the sources, from anywhere in the repository; it needs what the library needs
([platforms](../../../docs/platforms.md)):

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem
```

`--help` lists the options. The program ends with 0 when the verification
was done, whatever the server supports, and with 1 when it could not be
done or it left objects on the server:

```bash
cargo run -p kmipkit-verify -- --host 127.0.0.1 --tls-port 1
```

```text
kmipkit-verify: cannot connect over TTLV/TLS: KMIPKit: could not connect to 127.0.0.1:1 (connection refused). nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

To see what the library does while it runs, turn on
[its logs](../../../docs/diagnostics.md#the-librarys-logs), as in any program
over the C library: off by default, to the standard error, or appended to
the file `KMIPKIT_LOG_FILE` names.

```bash
KMIPKIT_LOG=debug KMIPKIT_LOG_FILE=verify.log \
    cargo run -p kmipkit-verify -- --host kms.example.com ...
```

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

## With a profile

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and
nothing else: a check that passes shows that the profile is enough for it.
The report says which profile it was.

```bash
cargo run -p kmipkit-verify -- --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## How it is made

It uses the library as any other program does, through its public
interface, and nothing in it names a server
([decision 0016](../../../docs/decisions/0016-verification-is-its-own-project.md)).

| File in `src/` | What it has |
|---|---|
| `main.rs` | The run: the configurations (a KMIP version over a transport), each check in each. |
| `options.rs` | The options: flags, or the same names in the environment (`--tls-port` is `KMIPKIT_INTEROP_TLS_PORT`). A flag wins. |
| `catalogue.rs` | What is verified: the tables of the report and their rows, in the order they are shown. |
| `checks/operations.rs` | One or more checks for every operation, the ones the server says it does not support included. |
| `checks/objects.rs` | Managed objects, base objects, transparent key structures, key format types. |
| `checks/algorithms.rs` | Algorithms and modes: key generation, encryption, signatures, MACs, hashes, derivation, wrapping. |
| `checks/attributes.rs` | For each attribute, whether a client can set it, read it back and find objects by it, or whether the server sets it. |
| `checks/messages.rs` | Batches, the *ID Placeholder*, what happens when a request of a batch fails, the *Asynchronous Indicator*, the *Maximum Response Size*. |
| `checks/connection.rs` | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6. |
| `checks/versions.rs` | What each KMIP version defines of its own. |
| `checks/agility.rs` | What changing keys and algorithms over time needs of a server: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (*Ephemeral*), replacement links, automatic rotation, *Quantum Safe*, and whether *Protect Stop Date* and *Set Constraints* are applied, and where the *Application Specific Information* that `kmipkit-agility` writes in each object is kept (two instances, a long text, the common attributes of a key pair, *Register*, *Re-key*). |
| `checks/policies.rs`, `checks/policy_places.rs` | [The package of crypto-agility](../../README.md#the-package-of-crypto-agility), and where its policies are: a folder, the KMS and a central server. |
| `checks/envelope.rs`, `checks/data.rs` | [Envelope encryption](../../README.md#envelope-encryption), and what is built on it. |
| `checks/signing.rs`, `checks/transfer.rs`, `checks/client.rs` | The suites of those names. |
| `checks/vendor.rs` | What a product adds to KMIP, and [the cases in files](../../../docs/vendor-cases.md). |
| `checks/oasis.rs` | [The test cases of OASIS](../../README.md#the-test-cases-of-oasis), and the guard that sends nothing that is of others. Only here. |
| `checks/security.rs` | [What a server must refuse](../../README.md#security). Only here. |
| `checks/load.rs` | [Load](../../README.md#load), with the clock of `kmipkit-bench`. Only here. |
| `checks/tools.rs` | [The programs of KMIPKit](../../README.md#the-programs-of-kmipkit). Only here. |
| `settings.rs` | What constraints and defaults the server has, before and after. |
| `harness.rs` | Connecting, running one check without letting it stop the run, the standard way and then the flexible way, recording, cleaning up. |
| `kit.rs` | Steps most checks share: making keys on the server, reading attributes, building parameters. |
| `local.rs` | Cryptography done on this side with OpenSSL, to compare with what the server computes: a round trip through the server alone does not show that both ends mean the same algorithm. |
| `claims.rs` | Reading a claims file ([`../../vendors/`](../../README.md#claims)). |
| `report.rs` | Writing the report. |

Its dependencies are the crates of KMIPKit, `openssl` (for `local.rs`), `rustls` (the TLS server of
`signing`), `cryptoki` (a program that uses the PKCS#11 module), `tokio` (the asynchronous pool) and
`log` (for `KMIPKIT_LOG`).

## Adding a check

A check goes in the file of `src/checks/` for its part of KMIP, and its row
in `src/catalogue.rs` if it is new. It is about KMIP, not about a server:
what only one product does is a row of the suite `vendor`, in the table of
that product, and runs only when `--vendor` names it. Try it alone with `--only TEXT`, which runs the
rows whose name contains the text and writes no report.

Then add it to the programs of the other languages
([`c/`](../c/README.md), [`java/`](../java/README.md),
[`csharp/`](../csharp/README.md), [`cpp/`](../cpp/README.md),
[`python/`](../python/README.md), [`go/`](../go/README.md), [`node/`](../node/README.md)): the eight must
give the same counts against the same server.
