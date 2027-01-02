# kmipkit-verify-go

The verification battery of KMIPKit, written in Go with the Go package
(`bindings/go`). It is the counterpart of `verifications/runners/rust` and
of those of the other languages: the same command line, the same claims files
(`verifications/vendors`), the same catalogue of checks and the same report,
so that the reports of one server can be compared line by line. What the
battery is and how to read its report is in [`../../README.md`](../../README.md).

Its second purpose is to prove the Go package: every check the Rust battery
makes with the Rust API is made here with the package's types and methods.

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

It is a module of its own, which uses the package of this repository
and the one of crypto-agility (`replace ... => ../../../bindings/go` and
`../../../bindings/go-agility` in `go.mod`), so the C libraries are found as they
find them: with the `kmipkit.pc` and the `kmipkit_agility.pc` that `make` in
`bindings/go-agility` writes ([installing and building](../../../docs/go/install.md#how-the-native-library-is-found)).

```sh
make -C bindings/go-agility                           # the libraries, and their .pc in bindings/go/.pkgconfig
export PKG_CONFIG_PATH=$PWD/bindings/go/.pkgconfig
cd verifications/runners/go && go build -o kmipkit-verify-go .
go test ./...                                         # its own tests, without a server
```

On macOS, with OpenSSL 3 from Homebrew, its `.pc` files are added:

```sh
export PKG_CONFIG_PATH=$PWD/bindings/go/.pkgconfig:$(brew --prefix openssl@3)/lib/pkgconfig
```

It needs Go 1.26 or later, a C compiler (cgo), the two KMIPKit libraries and
their headers, and OpenSSL 3 (`libcrypto` and its headers, found with pkg-config).
Linux and macOS are the targets; Windows, where the C battery does not build
either, has not been tried.

### Why OpenSSL, and not Go's crypto

The battery computes on its own side, to compare with what the server
answers: a signature the server makes is verified here, a key the server
wraps is unwrapped here, a key pair the server generates is checked to be
one. Go's standard library covers part of that and not the rest: it has no
Ed448 or X448, no secp256k1, no finite-field Diffie-Hellman (and its DSA is
deprecated), no
CCM, XTS or plain ChaCha20, no AES Key Wrap (RFC 3394 and 5649), no CMAC, no
RIPEMD-160, and does not write PKCS #12. A module outside the standard
library for each would be several dependencies, each computing its own way.
OpenSSL does all of it, is what the Rust battery (the `openssl` crate) and
the C battery compute with, and is already linked by the library under
test, so the three batteries compute the same thing the same way and their
reports can be compared line for line. `local.c` holds the OpenSSL code;
`local.go` the Go side of it. The KMIP client itself is only the Go package.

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
verifications/runners/go/kmipkit-verify-go \
    --host localhost --ca $C/ca.crt --cert $C/client.crt --key $C/client.key \
    --https-port 9998 --transports ttlv-tls,ttlv-https,json-https --versions 2.0,2.1 \
    --vendor cosmian \
    --claims verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims \
    --name cosmian-kms-5.31.0 --output reports
```

`--help` lists every option; they are those of the Rust battery but for what
only it has, and each one
can also come from the environment (`KMIPKIT_INTEROP_<OPTION>`). The report is
written to `<output>/<name>-results.md`. The program ends with 0 when the
battery ran, whatever the server answered, and with 1 when it could not
run (wrong options, no connection), it left objects on the server (it removes
every object it creates, and names those it could not), or the constraints or the
defaults of the server are not those of before.

`--suite` says what is tried, and `--list-suites` what there is: `kmip`, what the
standard defines, is the default, and with `--vendor` also `vendor`, what the product adds to
it. Each suite has its own result, and a check that needs an option or an operation that is
not there is *not run*, which is no failure. The suites `oasis`, `security`, `load` and
`tools`, and the cases in files of `--vendor-cases`, are only in the program of Rust
([why](../../../docs/decisions/0082-the-verification-in-suites.md), and
[what else differs](../../README.md#the-suites)).

```sh
verifications/runners/go/kmipkit-verify-go --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --suite data,client
```

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and nothing
else: a check that passes shows that the profile is enough for it. The report
says which profile it was.

```sh
verifications/runners/go/kmipkit-verify-go \
    --host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## The sources

| File | What it holds | In Rust |
|---|---|---|
| `main.go` | The run: configurations, identification of the server, the report file | `main.rs` |
| `options.go` | The command line and its environment variables | `options.rs` |
| `claims.go` | The claims file of a server | `claims.rs` |
| `catalogue.go` | The suites, the tables of the report and their rows | `catalogue.rs` |
| `settings.go` | The constraints and the defaults of the server, before the checks and after | `settings.rs` |
| `harness.go` | Connections, the standard and the flexible way, outcomes, clean-up | `harness.rs` |
| `kit.go` | Steps many checks share: create, register, read, compare | `kit.rs` |
| `local.go`, `local.c`, `local.h` | Cryptography on this side, with OpenSSL | `local.rs` |
| `report.go` | The report | `report.rs` |
| `checks_operations.go` | One check or more for every operation | `checks/operations.rs` |
| `checks_messages.go` | Batches, the Asynchronous Indicator and the Maximum Response Size | `checks/messages.rs` |
| `checks_connection.go` | The versions of TLS the server accepts, the hybrid post-quantum key exchange, and reaching it at an IPv6 address | `checks/connection.rs` |
| `checks_objects.go` | Object types, key formats, transparent keys | `checks/objects.rs` |
| `checks_algorithms.go` | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping | `checks/algorithms.rs` |
| `checks_attributes.go` | Every attribute, set by the client and by the server | `checks/attributes.rs` |
| `checks_versions.go` | What each KMIP version defines of its own: what the server lists in each, links and groups, what 2.1 and 3.0 add | `checks/versions.rs` |
| `checks_agility.go` | What changing keys and algorithms over time needs of a server: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (*Ephemeral*), replacement links, automatic rotation, *Quantum Safe*, and whether *Protect Stop Date* and *Set Constraints* are applied, and where the *Application Specific Information* that `kmipkit-agility` writes in each object is kept (two instances, a long text, the common attributes of a key pair, *Register*, *Re-key*) | `checks/agility.rs` |
| `checks_policies.go` | The package of crypto-agility, `bindings/go-agility`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again, two signatures and certificates ([what these rows are](../../README.md#the-package-of-crypto-agility)) | `checks/policies.rs` |
| `checks_policy_places.go` | Where policies are kept: in the KMS, signed in a folder, and in a central server that this program starts on its own machine | `checks/policy_places.rs` |
| `checks_envelope.go` | Envelope encryption against the server: seal and open, a changed byte or another context refused, rewrap to a second key, `rewrap_files` of a folder, the two suites, a data key used again, streams that come in pieces or fail, a large file ([what these rows are](../../README.md#envelope-encryption)) | `checks/envelope.rs` |
| `checks_data.go` | The columns of a database (the package `sqlfield`), the blind index, and a secret of a configuration | `checks/data.rs` |
| `checks_client.go` | What the library does between the program and the server: pools, cancelling, batches, what is sent again after a lost connection, hooks, telemetry, the log, errors, calls the program writes, the listener and the profile of the server | `checks/client.rs` |
| `checks_signing.go` | A key of the server as a `crypto.Signer` and a `crypto.Decrypter`: signatures, RSA-OAEP, a certificate request and a TLS server; and the keys of tokens over a change | `checks/signing.rs` |
| `checks_transfer.go` | Keys that go to another place: wrapped for a cloud, and moved to a second server | `checks/transfer.rs` |
| `checks_vendor.go` | What a product adds to KMIP and no other check is near to; the rest of the suite `vendor` is beside the checks of KMIP | `checks/vendor.rs` |

A check is a function `func(s *session) bool` given to `s.check`. A step
that fails records why and returns false, and the check returns false in
turn. `s.send(step, request, response)` sends with the way of the attempt
(standard or flexible) and records a refusal; objects the check creates are
tracked by the session and destroyed when the attempt ends. The program
runs on one OS thread (`runtime.LockOSThread`), because OpenSSL keeps its
errors per thread.

## Where it differs from the Rust battery

The catalogue is the same, check for check, and so are the outcomes: against
Eviden KMS (formerly Cosmian KMS) 5.30.0, in KMIP 2.0 and 2.1 over TTLV/TLS, TTLV/HTTPS and
JSON/HTTPS, the report has the numbers of the Rust and C reports in every
configuration. Its text is that of the C battery's report, line for line,
but for the dates and random bytes the server returns; with the Rust one it
differs where the C battery's does, because both are on the C ABI:

- **Notes that print a value** show it as the library describes it
  (`State: Active`), not as Rust's `Debug` does (`State(Known(Active))`).
- **A batch.** Adding a request to a batch cannot fail in Go (a batch is Go
  values until it is sent), so a request the library cannot write is
  refused when the batch is sent; the step and the outcome are the same.

## Tested against

The last runs, against each server, are in
[the status of the battery](../../README.md#status). The first ones of this program:

| Date | Server | Result |
|---|---|---|
| 2026-12-09 | Eviden KMS 5.30.0; KMIP 2.0 and 2.1 over TTLV/TLS, TTLV/HTTPS and JSON/HTTPS; masks written by name by default, and when both ways fail the flexible way's outcome recorded | The counts of every configuration are those of the Rust and C batteries (3216 checks: 1662 pass, 736 pass only the flexible way, 416 refused, 4 library errors, 311 wrong results, 87 not in the version, 0 transport errors). The report differs from the C one only in the lines naming the program and the values the server makes anew in each run (dates, random bytes). [The report published now](../../../docs/interop/cosmian-kms-5.31.0.md#every-check) is of a later run, with more checks. |
| 2026-12-12 | Eviden KMS 5.30.0, the same configurations, with the table *Crypto-agility* and TLS 1.3 with `X25519MLKEM768` | `cargo xtask verify`: every check has the same outcome as in the other four languages (3588 checks: 1756 pass, 765 pass only the flexible way, 437 refused, 4 library errors, 320 wrong results, 306 not in the version, 0 transport errors). |
| 2026-12-13 | Eviden KMS 5.30.0, the same configurations, with the checks of *Application Specific Information* (the mark of `kmipkit-agility`) | `cargo xtask verify`: every check has the same outcome as in the other four languages (3618 checks: 1772 pass, 773 pass only the flexible way, 443 refused, 4 library errors, 320 wrong results, 306 not in the version, 0 transport errors). |
