# 0036. Crypto-agility: a package of its own, driven by policies kept outside the application

**Status:** Accepted · 2026-12-12. Adds to
[0021](0021-versions-and-releases.md) (new packages) and to
[0026](0026-branches-and-contributions.md) (this work comes by pull request). Points 4 and 5
amended by [0037](0037-the-central-server-who-gets-what.md). Since 2026-12-26 all
of `main` changes by pull request, not only this work (point 8). The envelope
left out below was made later, by [0043](0043-envelope-encryption.md)

## Context

The owner wants crypto-agility as an advanced feature of KMIPKit: a program
should be able to change the algorithms it uses, retire old ones and move
its keys to new ones, post-quantum ones included, without changing its own
code. He set the conditions on 2026-12-12:

- KMIPKit must stay usable exactly as it is, by anyone who does not want
  this. The feature is optional, and separate from the library in every
  language.
- It is driven by policies that live outside the library: in a folder, on a
  server, or, if the program wants it, as objects of the KMS. The client
  refreshes them by itself, in the background.
- A small central server pushes policies to the clients, and the clients
  answer. The messages are KMIP.
- The policies say two things: what is refused (a request for a DES key,
  when only AES is allowed), and how a key is made (a call that names a key
  and gets it made exactly as the policy says).
- The documentation explains everything, with complete examples. The owner
  called this the most important point.

What KMIP and the servers give was measured first. KMIP 2.1 and 3.0 have
*Set Defaults*, which fills what a client omits when it makes an object,
and *Set Constraints*, which the specification applies only to "operations
that create Managed Objects" (KMIP 3.0 §7.6, *Constraint*). There is no rule
by algorithm on *Encrypt* or *Sign*. Utimaco ESKM accepts both operations;
Eviden KMS (formerly Cosmian KMS) has neither. *Quantum Safe* exists, but no server we test
evaluates it. *Re-key* and *Re-key Key Pair* work on both servers and carry
the *Name* to the new key, with links both ways. So the standard covers
part of what is wanted, servers cover less, and a layer in the client is
what can cover the rest against any server.

## Decision

**1. A package of its own in each language, named `kmipkit-agility`.** It
depends on `kmipkit` and never the other way round. Its name in each
registry:

| Language | Package |
|---|---|
| Rust | crate `kmipkit-agility` |
| C | library `kmipkit_agility_c` |
| Java | `io.github.kmipkit:kmipkit-agility` |
| C# | `KmipKit.Agility` |
| C++ | `kmipkit-agility-cpp` |
| Python | `kmipkit-agility` |
| Go | its own module |

Each has its own version line, changelog and tag, as in
[0021](0021-versions-and-releases.md); their tags and the release workflow
are settled in the pull request that first releases them (settled on
2026-12-16: [releases](../releases.md#each-package-has-its-own-version)). A program that
does not install the package gets no new dependency and no change in what
the library sends.

**2. The core gains one generic extension point, and nothing more.** Today
a program cannot see a request before it leaves: `Core::outgoing`, the one
place where every message is encoded, is internal, and `ClientBuilder` has
no hook. The core gets a hook there, off by default, that receives each
request message and answers *send it*, *refuse it, with this reason*, or
*send it with these fields filled in*. It knows nothing of policies. It
covers single requests and batches, the synchronous and the asynchronous
client, and reaches every binding through the C ABI. The rest of the layer
uses the public API, which is enough.

In Java, Python, Go and C there will then be two native libraries that must
agree. The proposal is that what passes between them is the encoded
request (TTLV) and a verdict, so that no internal type is shared. This is
the one technical risk of the design: a prototype checks it before the hook
is written, and the pull request of the hook says what it found.

**3. Policies are YAML files in a format of KMIPKit's own, apart from
profiles.** A profile says how to talk to one server; a policy says what
cryptography is allowed and how keys are made. They are different files,
in different folders, read by different code; they share only the syntax.
A policy has two sections:

- **Recipes** say how each kind of key is made: object type, algorithm,
  length, usage mask, rotation, and any attribute. `create_key("payments-dek")`
  makes the key the recipe says, and the program names no algorithm.
- **Rules** say what is refused. A rule has a scope (one operation, several
  or all; optionally an object type or a key name pattern), a condition on
  the fields of the request, named as in the specification (*Cryptographic
  Algorithm*, *Cryptographic Length*, *Block Cipher Mode*, ...), and an
  effect: allow, deny, warn, require a field, or fill it if the request
  omits it. The vocabulary of conditions is the generated tables of the
  specification, so any field of any operation of KMIP 2.0, 2.1 and 3.0
  can be constrained.

Rules are evaluated in two passes: first what fills omitted fields, then
what allows and denies, where the first *deny* wins. A rule never changes a
field the program wrote; it may only fill one the program left out, and
the program is told what was filled (in the result and in the trace). A
policy whose recipes break its own rules does not load.

Rules about the request cost nothing. Rules about the object a request
uses (*Encrypt* names a key, not its algorithm) need that object's
attributes, at the cost of a *Get Attributes*; they are a setting
(2026-12-17: not written yet; only two signatures and re-encrypting read
the key, [the scope](../agility/policy-format.md#the-scope)). In a
batch, an object made earlier in the same batch is known only by its ID
placeholder, so only rules about the request apply to it.

The layer has three modes, a setting as in
[0017](0017-client-decisions-are-settings.md): off (the default), warn, and
enforce. It is a guard rail for the program, not a security boundary: a
program can turn it off, and only the server can enforce anything.

**4. Policies come from outside, and are refreshed in the background.** A
policy store, shared by the clients and pools given it, reads from:

- a folder;
- a KMIP server, where each policy is an *Opaque Object* found by name:
  the central server of point 5, or the KMS itself if the program wants it
  and the server keeps such objects (Eviden KMS and Utimaco ESKM do).

Given an interval, the store starts one thread of its own and, at each
interval, compares each policy's fingerprint with the one it holds (SHA-256
of a file; *Digest* or *Last Change Date* of an object) and fetches only
what changed. Without an interval there is no thread and the program calls
`refresh()`. A new policy is validated whole before it takes effect; if it
is invalid, the previous one stays and the program is told (log, trace and
a callback). A request in flight finishes under the policy it started
with.

Two safeguards, because the policy is outside the program: a local floor
that no external policy can lower, and a setting for when no policy can be
had at all (keep the last valid one, or fail). Never "no policy" silently.

**Signed policies are optional.** Off by default. When the program gives
the store a public key, the store accepts only policies signed with the
matching private key, wherever they come from. The fingerprint says a
policy changed; the signature says who changed it. The format of the
signature is settled in the pull request that implements it.

**5. A central server pushes policies to the clients, over standard KMIP.**

| Step | KMIP |
|---|---|
| The client opens the connection, with mutual TLS | as always |
| The client hands its turn to the server | *Set Endpoint Role* (KMIP 3.0 §6.1.61): the roles swap and the channel "remains as established". The library already does this: `Client::serve` |
| The server sends the new policy | *Put* (§6.2.3), *Put Function* `Replace`, the policy as an *Opaque Object* |
| The client answers | the response the specification requires: success, or a failure with its reason and message. The library already does this: `s2c::Handler::on_put` returns `Ok` or a `Refusal` |

The answer says only *applied* or *refused, and why* (invalid, or below
the local floor). The server knows, for each client, who it is (its
certificate), whether it is connected, what it was last sent and what it
answered. The store also takes *Notify* (§6.2.2), for a server that only
announces a change: it is treated as an order to refresh.

The periodic refresh stays on as a safety net, and is KMIP too (*Get
Attributes*, *Get*). For the client, "the central server" and "objects in
the KMS" are the same source at another address. The channel is TTLV over
TLS only: the HTTPS transport has no connection to hand over. `serve` is
synchronous, so the store keeps its own connection and thread for it,
which serves programs with a synchronous or an asynchronous client alike.

The server's engine is written once, in Rust, inside `kmipkit-agility`.
Each language has a class that starts it, and there is an executable for
Linux, macOS and Windows. It reads its policies from a local folder and
accepts no writes over the network: whoever administers it edits files.
It is a small server: one open TLS connection per client process.
(2026-12-17: for 1.0.0 the executable, `kmipkit-agility-server`, is installed
with `cargo install --locked kmipkit-agility`, on the three systems; no
prebuilt one is released.)

**6. The phases.** Each is a series of small pull requests.

| Phase | What |
|---|---|
| 0 | The base: the hook of point 2; *Ephemeral* on a batch item; TLS groups (for hybrid key exchange) and reading what TLS negotiated; and new checks in the verification (what *Re-key* does to the *Name* and the old key, re-encryption in one batch, hybrid TLS, whether servers enforce *Set Constraints* and *Protect Stop Date*, *Opaque Object* fingerprints) |
| 1 | Policies and capabilities: the format and the rule engine, the store and its sources, the central server, `capabilities()` and the capability tables the verification measures |
| 2 | Keys by name, rotation and inventory, driven by the policy: `key(name)`, `rotate()` with an overlap, `rotate_every(interval)` at creation, `create_key(purpose)`, and an inventory classified against the policy |
| 3 | Migration: re-encryption without the plaintext leaving the server where the server allows it, a migration plan over *Re-key* and the standard links, and dual signatures (classical and post-quantum) |

**7. Documentation and examples are part of every pull request.** Each
function of the layer has its page under *Advanced*
([0035](0035-the-documentation-by-language-and-level.md)), in the five
languages, with a basic and an advanced example that run as written. There
is a guide from end to end (write a policy, serve it from the central
server, see a refusal, migrate a key), a reference of the policy format
with an example of every kind of rule, sample policies, and a guide to
deploying the central server. The examples run in CI against the test
server. A pull request without its documentation and examples is not
finished.

**8. This work comes by pull request.** While the maintainer still commits
to `main` directly ([0026](0026-branches-and-contributions.md)), each piece
of crypto-agility comes on a `feature/`, `fix/`, `doc/` or `chore/` branch,
as a pull request to `main` that the owner reviews. This record is the
first.

## Alternatives that were rejected

- **A module inside each core package** (`kmipkit::agility`). Fewer
  packages and one native library, but every user of KMIPKit would carry
  it. The owner wants the core free of it.
- **Cedar, Rego, or rules in the style of AWS IAM.** Cedar (from AWS,
  Apache-2.0, written in Rust) is the closest fit for allow and deny. But
  these engines answer only yes or no: none can say how a key is to be
  made, which is half of what the policies are for. Recipes would need a
  format of our own anyway, and two languages in one policy is worse than
  one. There is no standard format for cryptographic policy per operation.
- **Policy on the server, as in the CACP lab of PQC Today.** Their KMIP 3.0
  server evaluates a YAML policy before each request and can re-key a key
  the moment it is used, returning another key than the one asked for. It
  works only with their server; it leaves two objects with one *Name*,
  where KMIP says "Names SHALL be unique within a given key management
  server"; and the link between the two keys cannot be read over KMIP. The
  standard part, *Set Defaults* and *Set Constraints*, covers only making
  objects. A client layer works with any server, and may later translate
  part of its policy into those operations where the server has them.
- **A KMIP proxy** that blocks or rewrites requests. It would cover clients
  that do not use KMIPKit, but it must end the clients' mutual TLS and
  speak to the KMS with its own identity, sees all key material in the
  clear, and is one more point of failure. Set aside for now; the rule
  engine of point 3 would serve it unchanged if it comes back.
- **Server-Sent Events, WebSocket or HTTPS polling for the central server.**
  KMIP already has the mechanism (*Set Endpoint Role*, *Put*, *Notify*), and
  the library already implements it.
- **An envelope**, a header written in front of each piece of encrypted
  data saying which key and algorithm made it. What a program stores next
  to its data is the program's business, not KMIP's, and a format of data
  must be readable forever. *Encrypt* already returns what has to be kept
  (the key's identifier, the IV, the tag); the documentation shows how to
  keep it.

## Consequences

- KMIPKit without `kmipkit-agility` sends exactly what it sends today. The
  hook of point 2 is the only change to the core, and it is off unless a
  program sets it.
- Each feature costs five languages, the synchronous and asynchronous
  clients and the pool, plus documentation and examples, as everything else
  in KMIPKit ([0020](0020-the-bindings.md)).
- The central server is new code that holds what every client obeys: its
  folder and its host must be guarded like a key. Signed policies and the
  local floor are what limit the damage if it is taken.
- The test server must grow: *Re-key*, the *Rotate* attributes, *Ephemeral*
  in a batch, *Opaque Object*, and sending *Put* and *Notify*.
- Some behaviour depends on the server and is measured before it is relied
  on: what *Re-key* does to the old key (Eviden KMS deactivates it at once,
  so there is no overlap), which rotation attributes a server returns, and
  whether it enforces constraints and dates at all. Where servers differ,
  the choice is a setting, with an entry in each server's profile.
