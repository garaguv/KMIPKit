# The OASIS case player: `kmipkit-oasis-player`

OASIS publishes 609 test cases with KMIP 2.0, 2.1 and 3.0: files of
requests, each followed by the response a conformant server gives. They are
in [`tests/vectors/oasis/`](../tests/vectors/oasis/README.md), unchanged.
`kmipkit-oasis-player` sends the requests of a case to a running server and
compares what comes back with the case. It says, case by case, whether the
server passed, and where the first difference is.

It measures a **server**. The other tests that read these files
([testing.md](testing.md#oasis-test-vectors)) measure the library: that it
reads and writes every message of them.

The crate is in the repository and is not published
([decision 0051](decisions/0051-the-oasis-case-player.md)).

- [Running it](#running-it)
- [The report and the status](#the-report-and-the-status)
- [Cases that are known to fail](#cases-that-are-known-to-fail)
- [How a case is played](#how-a-case-is-played)
- [How a response is compared](#how-a-response-is-compared)
- [What it cannot do](#what-it-cannot-do)
- [How it is tested](#how-it-is-tested)
- [As a library](#as-a-library)

## Running it

```sh
cargo run -p kmipkit-oasis-player -- \
    --host kms.example.com --port 5696 \
    --ca ca.pem --cert client.pem --key client.key \
    --cases tests/vectors/oasis/2.1/kmip-profiles-v2.1-os/test-cases/kmip-v2.1/mandatory \
    --only 'BL-M-*' --only 'SKLC-M-*' --only 'SKFF-M-*' --only 'CS-BC-M-*' \
    --report report.txt
```

That plays the 49 mandatory cases of KMIP 2.1 of four server profiles:
Baseline, Symmetric Key Lifecycle, Symmetric Key Foundry and Basic
Cryptographic.

| Option | |
|---|---|
| `--host HOST` | The server. Required. Its certificate must be for this name. |
| `--port PORT` | Its port, for TTLV over TLS or, with `--https`, for HTTPS. 5696 if not given. |
| `--https` | Over HTTPS, and not straight over TLS. |
| `--https-path PATH` | The same, on this path. `/kmip` if not given. |
| `--encoding ENCODING` | `ttlv` (if not given), `json` or `xml`. The last two are over HTTPS. The answers in them are read only in the forms the Profiles define. |
| `--ca FILE` | The authority of the server's certificate, in PEM. |
| `--cert FILE`, `--key FILE` | The client certificate and its key, in PEM. They go together. |
| `--cases FOLDER` | The cases: every `*.txt` in the folder and in the folders in it. Required. |
| `--only PATTERN` | Only the cases of this name. `*` is any text. Given several times, the cases of any of the patterns. |
| `--expect-fail FILE` | The cases that are known to fail ([below](#cases-that-are-known-to-fail)). |
| `--report FILE` | Write the report there too. |

The name of a case is the name of its file without `.txt`: `BL-M-1-21`.
The cases are played in the order of their paths.

## The report and the status

One line for each case, then the counts. The same lines go to the standard
output and to the file of `--report`.

```text
PASS BL-M-1-21
FAIL BL-M-2-21: step 3: ResponseMessage/BatchItem/ResultStatus: expected Enumeration(Success), got Enumeration(OperationFailed), ResultReason: Enumeration(ItemNotFound)
XFAIL SKLC-M-1-21: step 2: ResponseMessage/BatchItem/ResponsePayload/Attributes/Digest: missing (expected: no digests yet)
3 cases: 1 passed, 1 failed, 1 failed as expected, 0 passed against --expect-fail
```

| Line | Meaning |
|---|---|
| `PASS` | Every response was the case's. |
| `FAIL` | One was not. The line says the first: the step (the first request is step 1), the item, what the case expects and what the server sent. When the result of an operation differs, the server's reason and message follow. |
| `XFAIL` | It failed, and `--expect-fail` has it. The reason of the file is at the end. A case for which no connection could be opened was not played: it is a `FAIL`, whatever the file says. |
| `XPASS` | It passed, and `--expect-fail` has it. |

A value is written as the library writes a tree: its type, then the value,
with the names of KMIP. A report may hold what the server sent, key
material too: the cases use test keys only.

The status of the program:

| Status | When |
|---|---|
| 0 | Every case chosen passed, or failed and is in `--expect-fail`. |
| 1 | A case failed. Or a case of `--expect-fail` passed: its line must be taken out of the file, so the file cannot go stale. |
| 2 | Nothing was played: a wrong option, a file that cannot be read, or no case with those names. |

## Cases that are known to fail

`--expect-fail` takes a text file. Each line is the name of a case, a space,
and why it fails. The reason is required. Empty lines and lines that start
with `#` say nothing.

```text
# Stage 1 has no digests.
SKLC-M-1-21 no Digest attribute yet
SKLC-M-2-21 no Digest attribute yet
```

A case of the file that is not among those chosen is ignored, so one file
serves runs with different `--only`.

## How a case is played

- **One connection for each case**, opened before its first
  request and closed after its last.
- Each request is sent as the case has it, as a raw tree. The player does
  not use the typed requests of the library, so it can send what they would
  not write, and read an answer they would refuse.
- **Symbols.** The cases write `$UNIQUE_IDENTIFIER_0`, `$DATA_1` and such
  where a value differs from run to run. The first response that has a
  symbol gives it its value; a later request carries that value. A symbol
  in a request that no response has given yet (`$UNIQUE_IDENTIFIER_RANDOM_0`,
  the identifier a client chooses in *Import*) gets a value made for the
  run.
- **Time.** `$NOW` is the second the case starts. `$NOW-3600` is an hour
  before it.
- **After a difference the rest of the case is still sent.** The last
  requests of a case revoke and destroy what it created; what is left on a
  server would be found by the *Locate* of the next case. The report has
  the first difference only, and the identifiers of that response are used as
  those of any other. If the connection fails, the case ends there.

## How a response is compared

Item by item, in order: the same tag, the same type, the same value. KMIP
Profiles 2.1, section 4.1 (*Permitted Test Case Variations*), lists what
may differ and says that any other difference is not conformant. These are
the rules, each with its words in the Profiles. They are the constants at
the top of
[`compare.rs`](../crates/kmipkit-oasis-player/src/compare.rs).

| What may differ | Rule | Profiles |
|---|---|---|
| The value of a symbol that names an object (`$UNIQUE_IDENTIFIER_0`, `$SHORT_UNIQUE_IDENTIFIER_0`) | The first response gives it. Every later one must have the same value. | 4.1.1, *Unique Identifier* |
| The value of any other symbol (`$DATA_0`, `$KEY_MATERIAL`, `$TICKET_VALUE`...) | Any value of the type. The last one is what the next request carries: the cases use one name for several values. | 4.1.1 |
| `$NOW` in a response | Any date. | 4.1.1, *Time Stamp*, and the dates "not specified in the request" |
| `$NOW-3600` and the like in a response | The second the request gave, if a request of the case carried the same symbol. | 4.1.1: a date the request fixes does not vary |
| *Time Stamp*, *Server Correlation Value* | Any value. The item must be there. | 4.1.1 |
| *Result Message*, *Message Extension* | May be there or not, with any content. | 4.1.1, "may or may not be included" |
| *Located Items* | May be there where the case has none. | 4.1.1 |
| *Server Information*, *Random Number Generator* | Any content. The item must be there. | 4.1.1 |
| *Vendor Identification* in the answer to *Query* | Any value. | 4.1.1 |
| The attributes inside *Attributes* | In any order, and with others than the case's. Each one of the case must be there. | 4.1.2, "any permutation", and 4.1.1, "additional attributes" |
| The answer to *Query* | The items of the case, in any order, with others than the case's. | 4.1.1: a server reports its own operations and object types. **The Profiles do not say that the order may vary: the cases do**, because they contradict each other. `SASED-M-1` has *Query*, *Locate* and *Destroy* in that order, and `QS-M-1` has the same ones by their names |
| The operations and object types in the answer to *Query*, in `MSGENC-HTTPS-M-1`, `MSGENC-XML-M-1` and `MSGENC-JSON-M-1` of the three versions | Any, but at least one of each. | 5.3.3, 5.4.4 and 5.5.4, in those cases and no other: "The specific list of operations and object types returned in the response MAY vary" |
| The answer to *Discover Versions* | The versions of the case, in its order, with others between them. | 4.1.1 |
| The answer to *Get Attribute List* | The names of the case, in any order, with others than the case's. | 4.1.1, "additional attributes". The cases give no order to keep: SKFF-M-9-30 has the same 26 names in one order, and SKFF-M-10-30, 11 and 12 in another |
| A text that has the name of the case (the *Name* of an object) | May have something before it: `tenant7/BL-M-1-21`. | 4.1.1, "additional vendor or application prefixes" |
| *Key Material*, *Digest Value*, *Data*, *Signature Data*, *MAC Data*, *IV/Counter/Nonce*, the authentication tag and a wrapped *Key Value*, **of a key the server generated** | Any value ([below](#keys-the-server-generated)). | 4.1.1, "generated by the server" |
| *Data* in the answer to *RNG Retrieve* | Any value. | 4.1.1, "inherently contains variable output" |
| What *Encrypt* and *Sign* give when they draw a random number: RSA encryption, RSASSA-PSS, ECDSA, DSA, an IV of the server. The parameters may be those of the request or those the key was registered with. | Any value: that it opens or is valid is for a later request of the case, if it has one. | 4.1.1, "the operation inherently contains variable output" |
| A *Big Integer* | Compared as a number: TTLV pads it to eight bytes. | not a variation |

A server that adds a *Client Correlation Value* or a *Server Correlation Value* to the header
of its responses, or leaves one out, has that difference in the first step of every case.
`play_with_any_correlation` plays a case without looking at those two, to see what comes
after: it is not the conformance of the Profiles.

Read strictly, where the Profiles leave room:

- an item whose value may vary must still be there (*Server Correlation
  Value* in the header of every response whose case has one);
- an attribute of the case must be in the response, also *Object Group*
  and the attributes of a vendor;
- *Key Format Type* and the *Hashing Algorithm* of a digest are compared.

### Keys the server generated

A case that creates a key on the server and then reads it has the key of
the server the case was written with: SKFF-M-5-21 expects
`ff52f70583d7321722c6d4e5e4605071`. No other server draws that key, and the
Profiles let it vary. So does everything that comes of that key: its
digest, and what *Encrypt*, *Sign* or *MAC* give with it.

The player follows which objects the server generated: those that *Create*,
*Create Key Pair*, *Re-key*, *Re-key Key Pair* and *Create Split Key* make,
and a key that *Derive Key* makes from one of them. In a batch item that is
about such an object (it names it, or its request does), the values of the
row above are not compared. For an object the case registers, they are: its
key is the case's, and so is its ciphertext.

Fourteen of the 49 cases above need this rule: SKFF-M-5 to 12, SKLC-M-1 to 3
and CS-BC-M-1 to 3.

## What it cannot do

- **14 of the 609 cases are not read.** They use two names KMIP does not
  define, which the library's XML decoder refuses
  ([the known deviations](testing.md#known-deviations)): `TC-CERTATTR-1` and
  `TC-PKCS12-1` in the three versions, `TC-PKCS12-3-30`, and
  seven `TC-DLOGIN` cases. None is a mandatory case. The player reports such a
  case as failed, with the reason.
- **It does not choose the encoding of a case.** Those of the HTTPS, JSON and
  XML profiles (`MSGENC-*`) are played as `--encoding` says, like the others: one
  run for each, with `--only`.
- **It does not prepare the server.** Some cases need objects, users or
  settings that exist before the first request.
- **It sends the values of the case.** When a case encrypts with a
  generated key and then sends the ciphertext back in *Decrypt*, the player
  sends the ciphertext written in the case, not the one the server gave.
  With a mode that checks the ciphertext (padding, an authentication tag),
  such a case fails. None of the 49 above is one.
- **No user name and password.** The cases that need them carry them in
  their requests.

## How it is tested

In `crates/kmipkit-oasis-player`, with no server but the player's own:

- **The replay double** (`replay`, in the library) answers a client what
  the case says, with a value of its own for each symbol. `tests/replay.rs`
  plays every case against it over TLS: the 595 that are read pass, the 49
  above among them, and the double checks that each request was the case's
  too. The 14 that are not read are listed there with their reason, and a
  case that is read again fails the test until it is taken off the list.
- **A double that answers something else**: a result that is a failure,
  another identifier, another key, an item less, an item more. The case
  fails, and the test checks the step and the item the player names.
- **Every item of every response**, changed and then left out, one at a
  time (`compare.rs`): some 78,000 answers that are not the case's are told
  apart, and the 6,600 the rules permit pass.
- **The library's client in the player's place**: `tests/client_profiles.rs`
  sends the mandatory cases of each client profile with typed requests
  ([the KMIP client profiles](client-profiles.md)).
- **The program**: its report, its status, `--expect-fail` in both
  directions, a run that plays nothing, and the cases of the HTTPS, JSON and XML
  profiles, each in its encoding.

## As a library

The example is not built with those of the other pages, which are tests of
the library: this crate is not one of its dependencies.

```rust,ignore
use kmipkit::transport::tls::{TlsConfig, TlsTransport};
use kmipkit_oasis_player::{Case, play};

let case = Case::load("BL-M-1-21.txt".as_ref())?;
let mut server = TlsTransport::connect("kms.example.com", 5696, &TlsConfig::new())?;
match play(&case, &mut server) {
    Ok(()) => println!("passed"),
    Err(difference) => println!("failed: {difference}"),
}
```

`play` takes any `kmipkit::transport::Transport`. `replay` is the replay
double: it takes a `kmipkit::transport::Responder`, such as a connection a
`kmipkit::transport::listener::Listener` accepted. `case_files` lists the
cases of a folder.
