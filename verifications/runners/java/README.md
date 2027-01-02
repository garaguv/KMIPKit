# kmipkit-verify-java

The verification battery of KMIPKit, written in Java on the Java binding
(`bindings/java`) and its package of crypto-agility
(`bindings/java-agility`). It is the counterpart of `verifications/runners/rust` and
`verifications/runners/c`: the same command line, the same claims files
(`verifications/vendors`), the same catalogue of checks and the same report, so
that the reports of one server can be compared line by line. What the battery
is and how to read its report is in [`../../README.md`](../../README.md).

Its second purpose is to prove the Java binding: every check the Rust battery
makes with the Rust API is made here with the binding. The binding's guide is
[`docs/java.md`](../../../docs/java.md).

## Building

With the published package, and no source of KMIPKit nor Rust: [the page of the
eight](../../README.md#with-the-published-packages). With the sources of this repository:

```sh
cargo build -p kmipkit-ffi -p kmipkit-agility-ffi            # the libraries, in target/debug
mvn -B -f bindings/java/pom.xml install -DskipTests          # the binding, into the local Maven repository
mvn -B -f bindings/java-agility/pom.xml install -DskipTests  # the package of crypto-agility, the same
mvn -B -f verifications/runners/java/pom.xml package                 # target/kmipkit-verify.jar
```

Java 25 or later. The jar has both inside (maven-shade-plugin), so it
runs from anywhere with nothing next to it but the C libraries. It is a file
of its own, next to `kmipkit-verify-classes.jar` (the battery's classes
alone): each build puts in it the binding installed at that moment, so after
a change of the binding, install it again and package again. Its manifest
has `Enable-Native-Access: ALL-UNNAMED`, which Java reads from the jar given
to `java -jar`: no `--enable-native-access` flag is needed to run it that way
([native access](../../../docs/java/install.md#native-access)).

On every change, the job `battery (Java) / Linux` of
[`java.yml`](../../../.github/workflows/java.yml) builds it, prints its `--help`
and checks that it fails, as it must, when no server answers. Against a real
server it runs [every night](../../README.md#every-night).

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
java -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
    -Dkmipkit.agility.library.path=target/debug/libkmipkit_agility_c.so \
    -jar verifications/runners/java/target/kmipkit-verify.jar \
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
run (wrong options, no connection), it left objects on the server, or the
constraints or the defaults of the server are not those of before.

`--suite` says what is tried, and `--list-suites` what there is: `kmip`, what the
standard defines, is the default, and with `--vendor` also `vendor`, what the product adds to
it. Each suite has its own result, and a check that needs an option or an operation that is
not there is *not run*, which is no failure. The suites `oasis`, `security`, `load` and
`tools`, and the cases in files of `--vendor-cases`, are only in the program of Rust
([why](../../../docs/decisions/0082-the-verification-in-suites.md), and
[what else differs](../../README.md#the-suites)).

```sh
java -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
    -Dkmipkit.agility.library.path=target/debug/libkmipkit_agility_c.so \
    -jar verifications/runners/java/target/kmipkit-verify.jar --host kms.example.com \
    --ca ca.pem --cert client-cert.pem --key client-key.pem --suite data,client
```

### With a profile

`--profile FILE` gives a [server profile](../../../docs/profiles/format.md),
such as the one [`kmipkit-probe`](../../../docs/probe.md) writes. The flexible
way is then the settings of that profile, at its newest version, and
nothing else: a check that passes shows that the profile is enough for it.
The report says which profile it was.

```sh
java -Dkmipkit.library.path=target/debug/libkmipkit_c.so \
    -Dkmipkit.agility.library.path=target/debug/libkmipkit_agility_c.so \
    -jar verifications/runners/java/target/kmipkit-verify.jar \
    --host kms.example.com --ca ca.pem --cert client-cert.pem --key client-key.pem \
    --transports json-https --profile acme-kms-1.2.0-profile.yaml
```

## The sources

In `src/main/java/io/github/kmipkit/verify`:

| File | What it holds | In Rust |
|---|---|---|
| `Main.java` | The run: configurations, identification of the server, the report file | `main.rs` |
| `Options.java` | The command line and its environment variables | `options.rs` |
| `Claims.java` | The claims file of a server | `claims.rs` |
| `Catalogue.java` | The suites, the tables of the report and their rows | `catalogue.rs` |
| `Settings.java` | The constraints and the defaults of the server, before the checks and after | `settings.rs` |
| `Session.java`, `Outcome.java`, `Fail.java`, `Record.java`, `Transport.java`, `Config.java`, `Way.java`, `Area.java`, `Reach.java` | Connections, the standard and the flexible way, outcomes, clean-up | `harness.rs` |
| `Kit.java` | Steps many checks share: create, register, read, compare | `kit.rs` |
| `Local.java`, `Ec.java`, `Der.java` | Cryptography on this side | `local.rs` |
| `Report.java` | The report | `report.rs` |
| `checks/Operations.java` | One check or more for every operation | `checks/operations.rs` |
| `checks/Messages.java` | Batches, the Asynchronous Indicator and the Maximum Response Size | `checks/messages.rs` |
| `checks/Connection.java` | TLS 1.2, TLS 1.3, the key exchange X25519MLKEM768 and IPv6 | `checks/connection.rs` |
| `checks/Objects.java` | Object types, key formats, transparent keys | `checks/objects.rs` |
| `checks/Algorithms.java` | Algorithms: generation, encryption, signature, MAC, hash, derivation, wrapping | `checks/algorithms.rs` |
| `checks/Attributes.java` | Every attribute, set by the client and by the server | `checks/attributes.rs` |
| `checks/Versions.java` | What each KMIP version defines of its own: KMIP 3.0's operations, users, groups, credentials and attributes | `checks/versions.rs` |
| `checks/Agility.java` | What changing keys and algorithms over time needs of a server: where the Name goes on Re-key, finding the key in use, re-encrypting in one batch without the plaintext coming back (*Ephemeral*), replacement links, automatic rotation, *Quantum Safe*, and whether *Protect Stop Date* and *Set Constraints* are applied, and where the *Application Specific Information* that `kmipkit-agility` writes in each object is kept | `checks/agility.rs` |
| `checks/Policies.java` | The package of crypto-agility, `bindings/java-agility`, against the server: keys by recipe, what rules refuse, fill in and report, the mark, the inventory, a new version from a folder, rotation, migration, encrypting again, two signatures and certificates ([what these rows are](../../README.md#the-package-of-crypto-agility)) | `checks/policies.rs` |
| `checks/PolicyPlaces.java` | Where policies are kept: in the KMS, signed in a folder, and in a central server that this program starts on its own machine | `checks/policy_places.rs` |
| `checks/Envelopes.java` | Envelope encryption against the server: seal and open, a changed byte or another context refused, rewrap to a second key, `rewrap_files` of a folder, the two suites, a data key used again, streams that come in pieces or fail, a large file ([what these rows are](../../README.md#envelope-encryption)) | `checks/envelope.rs` |
| `checks/Data.java` | The columns of a database, the blind index, and a secret of a configuration | `checks/data.rs` |
| `checks/Clients.java` | What the library does between the program and the server: pools, cancelling, batches, what is sent again after a lost connection, hooks, telemetry, the log, errors, calls the program writes, the listener and the profile of the server | `checks/client.rs` |
| `checks/Signing.java` | A key of the server as a `PrivateKey` of the JDK: signatures, RSA-OAEP, a certificate request and a TLS server; and the keys of tokens over a change | `checks/signing.rs` |
| `checks/Transfers.java` | Keys that go to another place: wrapped for a cloud, and moved to a second server | `checks/transfer.rs` |
| `checks/Vendors.java` | What a product adds to KMIP and no other check is near to; the rest of the suite `vendor` is beside the checks of KMIP | `checks/vendor.rs` |

A check is a `Session.Body` given to `session.check(area, row, variant,
sent, body)`; the first `Fail` it throws is its outcome. The objects it
creates are tracked by the session and revoked and destroyed when it ends.

## Cryptography on this side

The battery computes on its own side what it compares with the server's
answers (a signature the server makes is verified here, a key it wraps is
unwrapped here). The Rust battery uses OpenSSL; this one uses the JDK (JCA)
for everything it has: hashes, HMAC, AES in GCM, CBC, ECB, CTR, CFB and OFB,
ChaCha20 and ChaCha20-Poly1305, 3DES, AES key wrap (RFC 3394 and 5649), RSA
(PKCS #1 v1.5, OAEP, PSS signing), DSA, EdDSA, X25519, PKCS #12.

What the JDK lacks is written here, small and checked against the test
vectors of its standard, rather than adding a dependency:

- AES-CMAC, AES-XTS and AES-CCM: the JDK has none of them.
- PBKDF2 over any bytes (the JDK takes the password as characters) and HKDF
  (the JDK's key derivation API is newer than Java 22).
- RSA-PSS verification with any salt length, as OpenSSL's "auto" does (the
  JDK checks one salt length given in advance), and the primes of an RSA key
  from n, e and d.
- Elliptic curves P-256, P-384, P-521 and secp256k1 (`Ec.java`): the JDK
  dropped secp256k1, and one implementation keeps the handling of EC keys
  the same for all four. It is not constant-time: it computes only with
  public keys and the battery's own throwaway keys.
- DER, X.509 certificates and PKCS #10 requests (`Der.java`): the JDK reads
  certificates but cannot build them.

## Where it differs from the Rust battery

The catalogue is the same, check for check, and so are the outcomes: against
Eviden KMS (formerly Cosmian KMS) 5.30.0 the three reports have the same numbers in every
configuration. Like the C battery, it says one thing differently from the
Rust one, because the C ABI under the binding gives it differently:

- **Notes that print a value** show it as the ABI describes it
  (`State: Active`), not as Rust's `Debug` does (`State(Known(Active))`).

Against the C battery's report, the Java one differs only in the values the
server makes anew each run (dates, random bytes) and the line that names the
program.
