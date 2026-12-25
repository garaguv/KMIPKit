# Fuzzers

Programs that feed the library whatever a server, or anyone on the network,
could send, millions of times, looking for an input that makes it panic,
hang or contradict itself. A library that other languages call through C
must never panic on what it reads: there, a panic ends the caller's
process.

They run in CI on every pull request and every push to `main` and to the
branches releases are made from, twenty seconds each, and
every night, ten minutes each, starting from the corpus the last nightly
run kept, minimized (`cargo fuzz cmin`) before it is saved
([`fuzz.yml`](../.github/workflows/fuzz.yml)). What they cover of the
library's attack surface, and what they do not, is in
[docs/evaluating/security.md](../docs/evaluating/security.md#how-it-is-fuzzed).

| Fuzzer | What it reads |
|---|---|
| `ttlv` | Any bytes as TTLV; what is read is written and read again, in TTLV, JSON and XML. |
| `json`, `xml` | Any text in that encoding; what is read is written and read again. |
| `messages` | Any tree as a request message and as a response message. |
| `payloads` | Any structure as the payload of every operation, request and response, in KMIP 2.0, 2.1 and 3.0. Attributes, managed objects and key blocks are read here. |
| `client` | The whole client: 23 calls, and a batch, answered by a server that sends anything, as a whole message or as the payload of an otherwise correct response. |
| `serve` | The client answering a server (server-to-client operations) that sends anything. |
| `http` | HTTP responses and requests, as the HTTPS transport and the listener read them. |
| `stream` | Where a TTLV, JSON or XML message ends on a connection without HTTP. |
| `profiles` | Any text as a server profile file, as a program loads one (feature `profile-files`). |
| `envelope` | Any bytes as sealed data of envelope encryption: its header read, and opened and rewrapped with a KMS that cannot be reached. Starts from the test vectors. |
| `address` | Any bytes as the PEM file with the address of a key, which the PKCS#11 module reads as a provider of OpenSSL. |

## Running them

They need a nightly compiler and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```bash
rustup toolchain install nightly --profile minimal
```

```bash
cargo install cargo-fuzz --locked
```

CI does not use whatever nightly is newest: it names one by its date, and a
version of cargo-fuzz (`NIGHTLY` and the install line in `fuzz.yml`), so
that the fuzzers do not break because of a compiler nobody chose. Use the
same ones to repeat exactly what CI ran.

The fuzzers start from the messages of the OASIS test vectors, written in
the form each one reads (into `fuzz/corpus`, which is not committed):

```bash
cargo test -p kmipkit --test fuzz_seeds -- --ignored
```

Then, from `fuzz/`, one fuzzer for as long as wanted:

```bash
cargo +nightly fuzz run payloads -- -max_total_time=600 -max_len=16384
```

`-max_len=16384` is what CI gives: twice the longest HTTP line the library
reads (`MAX_LINE`, 8 KiB), so that `http` and `stream` can try a line one
byte too long.

## When a fuzz target fails

The input is left in `fuzz/artifacts/<fuzzer>/`, and running the fuzzer
with that file repeats the failure:

```bash
cargo +nightly fuzz run payloads artifacts/payloads/crash-...
```

Fix the library, and add the input (made as small as
`cargo fuzz tmin` gets it) to a test next to the code it broke, so that the
ordinary tests keep it fixed. If the fuzzer's own expectation was wrong,
fix the fuzzer and say why in it: `ttlv` once expected the bytes written to
be the bytes read, and KMIP does not say what padding bytes are.

## Adding a fuzz target

A file in `fuzz_targets/`, a `[[bin]]` in `Cargo.toml`, a line in the table
above and seeds in `crates/kmipkit/tests/fuzz_seeds.rs`. What a fuzzer
needs from inside the library goes in `kmipkit::transport::fuzzing`, which
exists only when the crate is built for fuzzing.

A new operation is added to the list in `fuzz_targets/payloads.rs`;
`cargo xtask check` fails while it is missing.
