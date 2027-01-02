# 0082. The verification in suites: every function of KMIPKit against a server

**Status:** Accepted · 2026-12-26, from KMIPKit 1.5.0 on. Extends
[0016](0016-verification-is-its-own-project.md) and
[0020](0020-the-bindings.md).

## Context

The programs of [`verifications/`](../../verifications/README.md) are for the
maker of a KMS to try it with KMIPKit. They tried what KMIP defines, and in one
more table some functions of KMIPKit: policies, the envelope, the certificates.
Half of the functions of the library had met no server but by hand. And the
result was one sum, in which a failure of a policy counted as one of KMIP.

A maker runs these programs where there are objects of other people, whatever
our pages say. Reading the checks for this decision showed that some of them were
not safe there: *Set Constraints* and *Set Defaults* ended with the server having
none, also when it had its own; and *Re-Provision*, on a server that does it, makes
invalid the credential of whoever asks for it (KMIP 2.1, *Re-Provision*).

## Decision

- **Twelve suites, chosen with `--suite`**, in the one project of each language.
  A suite has parts (`kmip:algorithms`). The default is `kmip`, which is what the
  programs did. `all` is every suite but `load`, which has to be named.
- **One result for each suite, and never a sum of all.** "KMIP: 420 of 455" says
  something of a server only if nothing of ours is in it.
- **A row is in one suite.** `post-quantum` has no rows of its own: it is a view of
  rows of other suites, which run once and count in both.
- **Four outcomes**: passes; passes the flexible way; fails; **not run, with
  why**. Not run is no failure and is in no total. What a version of KMIP does not
  have is not run either.
- **`kmip` and `post-quantum` are always tried**, whatever *Query* says: to try is how
  they measure, and what a server says it has and what it does are not always the
  same. In the other suites a check says the operations it cannot do without, and one
  that *Query* does not list is why it is not run: the maker reads what the KMS lacks for
  that function, and not ten failures with one cause.
- **Four suites are only in the program of Rust**: `oasis`, `security`, `load` and `tools`. They
  measure the server, or one program of KMIPKit. Seven more copies would say nothing
  new of a library. Another language that is asked for one says so, and stops.
- **One place for each case.** The cases of `tests/common/cases.txt` that any server
  can run are rows of these suites and not tests of the packages. The list says the row of
  each, and `cargo xtask check` that every language has it.

### Nothing that was in the server is changed

- Every object made has a name that starts with `kmipkit-interop-`, and only what the
  run made is changed or destroyed, by its identifier. No check destroys what a *Locate*
  gave.
- **What is of the whole server is not run** unless `--server-settings` asks for it:
  *Set Constraints* and *Set Defaults*, which for a moment change what every client
  gets. With it, what the server had is read first and put back after. If it cannot be
  read, the check is not run.
- ***Re-Provision* is never sent.** No option makes it safe.
- **The cases of OASIS** are not ours: some destroy or change what a *Locate* finds by a
  name that others may use. A guard between the player and the server lets a request
  change only what the same run made. A case it stops is not run, and says why.
- A lost answer is imitated by the program itself, with a relay on its own machine. The relay
  cuts a *Create* before the server has it, so that none is left without an owner.
- `kubernetes` runs only with `--kube-context`: never in the context that happens to be active.

### The settings of the server are looked at, always

The *Constraints* and the defaults of a server are applied to what a check asks too: a failure
may be theirs, and whoever reads the report would look for it in the server. So, whatever the suites:

- **Before the first check** the program asks for them (*Get Constraints*, and *Query* with *Query
  Defaults Information*), in the newest version of the run that has them. Four answers are told
  apart: there are none; there are, and which; there is no such function; they could not be read, and
  why.
- **If there are any, or nobody knows, it is a `WARNING`** on the screen, in a block at the top of
  the report, and beside the result of each suite with failures. If there are none, the report says
  that it was asked.
- It says the types of object and the names of the attributes. It shows a value only of
  *Cryptographic Algorithm*, *Cryptographic Length*, *Sensitive* and *Extractable*: the others may say
  something of somebody.
- A refusal with the reason *Constraint Violation* (KMIP 2.1 and 3.0) says by itself, in its line,
  that it is of a constraint. A server may give another reason.
- **At the end it asks again.** If they are not those of before, it is another `WARNING`, with those
  there were, and the program ends with 1.
- `--server-settings` puts them back after each check that changes them, also if it failed, on
  another connection, and compares them. A run that is stopped does not, and the help says it.
- An answer of which something could not be read is not taken for the whole: what is not read cannot
  be put back.

`verifications/tests/check-settings.sh` tries all of it with each program, against `kmipkit-test-server`; and
`cargo xtask check` fails if a page that explains a run does not warn of it.

What still happens by reading: *Get* of a certificate makes its *Fresh* attribute false, as KMIP
says. The list of certificates reads every one the client sees.

## The suites

| Suite | Parts | Languages |
|---|---|---|
| `kmip` | `operations`, `messages`, `connection`, `objects`, `formats`, `algorithms`, `attributes`, `versions`, `rotation` | the eight |
| `post-quantum` | `keys`, `formats`, `kem`, `signatures`, `migration`, `connection` | the eight |
| `agility` | `policies`, `rotate`, `migrate`, `inventory`, `certificates`, `store`, `central` | the eight |
| `data` | `envelope`, `field-encryption`, `blind-index`, `secrets` | the eight |
| `signing` | `tokens`, `platform-keys` | the eight |
| `transfer` | `cloud`, `servers` | the eight |
| `client` | `pool`, `async`, `cancel`, `batches`, `retry`, `hooks`, `errors`, `calls`, `listener`, `profile` | the eight |
| `vendor` | a part for each product (`cosmian`), and `cases` | the eight; `cases` only Rust |
| `oasis` | `profiles`, `cases` | Rust |
| `security` | `tls`, `clients`, `messages` | Rust |
| `load` | `operations`, `connections` | Rust |
| `tools` | `cli`, `probe`, `pkcs11`, `terraform`, `kubernetes` | Rust |

What reading every row changed in the first proposal:

- `client` has two parts more. `errors`: what an error says of a refusal that a real server
  wrote. `calls`: what a program sends and reads by itself, and the retiring of an object.
- `post-quantum` has `connection`, the key exchange of TLS that resists a quantum computer.
- The rows `JWS:` were in the table of signatures of KMIP. They use a function of KMIPKit, so
  they are in `signing:tokens`.
- `oasis` has `cases` beside `profiles`: 321 of the 609 cases are of the KMIP Test Cases and of
  no profile.

## Where each function is

Each row of [what each language has](../languages.md).

| Rows | Suite and part |
|---|---|
| **The operations of KMIP**: the 66 but the four below | `kmip:operations` |
| *Encapsulate*, *Decapsulate* | `kmip:operations`, and `post-quantum:kem` |
| *Notify*, *Put* | Sent by a server: `client:listener`. That a program sends them: `kmip:operations` |
| *Re-Provision* | None: see above. Its messages are compared with the cases of OASIS in the tests of the library |
| **Messages**: every field; one call for each operation | `kmip:operations`; with the asynchronous pool, `client:async` |
| Several requests in one message | `kmip:messages`; each with its own answer, `client:batches` |
| An answer of a batch that cannot be read; one that was read; the receipt of another batch; a batch as it was added; one sent twice | None: a server cannot be asked for an answer that is wrong, and the rest happens before anything is sent. The common tests |
| An identifier that is an empty text; a 0 told from none; an item with a zero character; limits of the program's own; no limits | None: how the library writes and reads. The common tests |
| A payload the program writes; a message already encoded; the answer as the server wrote it | `client:calls` |
| *Asynchronous Indicator*, *Poll*, *Cancel*, *Process*; the answer of *Poll* | `kmip:messages`, `kmip:operations` |
| *Client Correlation Value* | `kmip:messages` |
| Fields and operations of a vendor | `vendor`, with `--vendor`. One that KMIPKit has no table for: `vendor:cases`, with what its maker says it answers |
| A header field that only the program can say | `kmip:messages` (*Maximum Response Size*) |
| Checking and showing a request | `client:calls`, compared with what is then sent. With a pool that has no connection: none, it has no server |
| **Tags, attributes and objects** | `kmip:objects`, `kmip:formats`, `kmip:attributes` |
| A number KMIP does not define | `kmip:algorithms`, in the algorithms sent as a number |
| An attribute that is not understood, refused or kept | The two ways of every check |
| **Credentials** | `kmip:objects` (*Credential*) and `kmip:operations` (*Login*, *Create Credential*). `--username`, in every check |
| **Connection**: versions, encodings, transports | Each configuration of a run |
| Certificates and keys, PKCS#12, names, ciphers | The options of the connection; `kmip:connection`; what a server refuses, `security:tls` |
| Signature algorithms; lists of revoked certificates | None: they are what the client accepts, tried with certificates made for it |
| The version, cipher and group of a connection | `kmip:connection` |
| Time limits; sizes and depths | None: a real server is not slow nor hostile when it is asked. `--timeout` |
| Opening again, and retrying | `client:retry` |
| A pool; its closing | `client:pool` |
| A pool of size zero; a longest wait of zero | None: no request is sent |
| An asynchronous pool; its version; one client kept | `client:async` |
| Cancelling, and what it says | `client:cancel` |
| A transport of the program's own | `client:retry`, whose relay is under it, and `oasis` |
| **Servers that differ**: settings and vendors | The flexible way, `--vendor`, `--profile` |
| Profiles, and which fits | `client:profile` |
| The probe | `tools:probe`. It is one program inside every language |
| **Requests of the server** | `client:listener`. On the connection of the client: `agility:central` |
| Whether a listener was closed, asks for a certificate, its address | None: they are of the listener, which has no server |
| **Errors**: what each says | `client:errors` |
| A cancelled call told from one out of time | `client:cancel` |
| The request hook | `client:hooks` |
| A log, and events | `client:hooks` |
| The adapter for OpenTelemetry | None: it is given those events, and sees nothing of a server |
| The FIPS module | None: it is of the program's machine |
| **Helpers**: the envelope, its two suites, its key | `data:envelope` |
| Its limits as constants | None |
| The blind index | `data:blind-index` |
| JWT, JWS, JWK Set | `signing:tokens` |
| Keys for a cloud | `transfer:cloud` |
| Moving keys | `transfer:servers` |
| Retiring an object | `client:calls` |
| A key of the platform: signing, decrypting, TLS | `signing:platform-keys` |
| **Crypto-agility**: rules, marks, recipes | `agility:policies` |
| Rotating; migrating, encrypting again, two signatures | `agility:rotate`; `agility:migrate` |
| The inventory, CSV, CBOM | `agility:inventory` |
| Certificates | `agility:certificates` |
| Policies from a folder or a KMS, signed, refreshed; a function for each connection | `agility:store` |
| Whether a server can make the keys of a policy | `agility:policies`; asked by a central server, `agility:central` |
| The central server, its certificate, its status and reports | `agility:central`, with a central server and an authority that the program makes |
| Its limits | None: they are against a client that is slow or hostile |
| The tasks over the asynchronous pool | `agility:rotate` |
| A task cancelled once the key was made | None: the moment cannot be chosen with a real server, and the key would be left |
| A key named by a *Reference* | `agility:migrate`, on a server that names objects so |
| **Examples** | They run whole against Eviden KMS (formerly Cosmian KMS) every night ([`cosmian/`](../../verifications/servers/cosmian/README.md)) |

And the guides that are of no row:

| Guide | Suite and part |
|---|---|
| [field-encryption.md](../field-encryption.md) | `data:field-encryption`: with what each language has, without a database |
| [config-secrets.md](../config-secrets.md) | `data:secrets`; with `kmipkit run`, `tools:cli` |
| [client-profiles.md](../client-profiles.md), [oasis-player.md](../oasis-player.md) | `oasis:profiles` measures the server side of each profile |
| [tls-recipes.md](../tls-recipes.md) | `--cipher-list` and `kmip:connection`. The recipes themselves are tried with connections in the tests |
| [performance.md](../performance.md) | `load` |
| [cli.md](../cli.md), [probe.md](../probe.md), [pkcs11.md](../pkcs11.md), [terraform.md](../terraform.md), [kubernetes.md](../kubernetes.md) | `tools` |
| [secrets.md](../secrets.md), [fips.md](../fips.md), [editors.md](../editors.md) | None: nothing of a server |
| Spring Boot and ASP.NET Core | None of their own: they put in place the pool, the envelope and the secrets above. Their tests |

## Consequences

- The published reports are made again: rows moved from one table to others, and three
  checks are no longer run without being asked for.
- A program of another language is a translation: the tables, the text of `--list-suites`
  (`verifications/catalog/suites.txt`) and the messages of the options (`check-options.sh`) are the same in the
  eight, and compared. So is what they say of each check that they ran. What is not run is no
  difference: `cargo xtask verify` lists it, with the languages that ran it.
- `security` has two options more than the first proposal, `--ended-cert` and `--ended-key`: a
  certificate that has ended and that the server would take otherwise cannot be made by a
  verification.
- **`security` finds faults of products.** Its report says at the top that they go to the maker in
  private first, and it names no product. Nothing it finds is written in this repository.
- What no suite has is in the table above, with why. A new function of the library is a row of
  a suite or a line there, in the same change.
