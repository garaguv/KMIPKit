# 0037. The central server, version 2: each client gets its own policies, and nothing is deleted

**Status:** Accepted · 2026-12-13. Amends points 4 and 5 of
[0036](0036-crypto-agility-a-package-of-its-own.md)

## Context

The central server of [0036](0036-crypto-agility-a-package-of-its-own.md)
sent every policy to every program, and each program answered "not
followed" for those it had not asked its store for. On reading it, the
owner set new conditions on 2026-12-12:

- A policy is always followed. "Not followed" must not exist. A program
  gets the policies meant for it and applies them all.
- The server must know who each client is, and send each one only its
  own: one policy for one client only, or a client that must not get one.
- A policy created, updated or deleted on the server is created, updated
  or deleted on the clients. Nothing is deleted outright: a policy is
  *deprecated*, and the server has commands to deprecate one and to check
  the format of policies.
- The server keeps every version; a client keeps only the one in force.
- A policy is named by the `name:` inside its YAML; its file may be named
  anything.
- Signatures accept any algorithm: "we will never restrict anything in the
  policies".
- What the server knows of its clients can be seen without writing code.
- A connection that says nothing is closed.
- Every object a program creates on a KMS carries, where the server allows
  it, the policy it was created with.

He also asked whether MQTT, or Kafka, would serve better than KMIP. The
design was weighed in full first; the owner approved its five open points
on 2026-12-13.

## Decision

**1. The transport stays KMIP: *Set Endpoint Role*, *Put* and *Notify*,
over mutual TLS.** Every need has a standard form in KMIP:

| Need | KMIP |
|---|---|
| A new policy | *Put*, *Put Function* `New` (KMIP 3.0 §6.2.3) |
| A new version, or a deprecation | *Put*, `Replace` |
| A policy no longer meant for a client | *Notify* (§6.2.2); the client reads its list again |
| A client that was away | it reads its whole list (*Locate*, *Get*) before it listens |
| "Applied", or "refused, and why" | the response to *Put*, which the client must send (§6.2.3) |
| Whether the client is still there | *Query* (§6.2.4), every 10 seconds |

MQTT keeps the heartbeat (its *Keep Alive*) and the problem of silent
connections, has no answer from the client, needs access lists in the
broker that would repeat the assignments, and would bring a second TLS
stack into the C ABI and every binding. Kafka needs a cluster and a C
library, and cannot address one client. The cost of KMIP is scale: one
thread and one TLS connection per program suits hundreds or a few thousand
programs. A broker could come later as one more source of the store, in a
package of its own, without undoing this.

**2. A client is the Common Name of its certificate.** Nothing the program
declares about itself. A file `clients.yaml`, beside the policies, says who
gets what:

```yaml
format: 1
clients:
  - cn: pay-07
    policies: [base, payments-pqc]
  - cn: [pay-*, billing-*]
    policies: [base, payments]
  - cn: "*"
    policies: [base]
```

From the top, the first entry that matches the Common Name decides, and
only that one. The file is required. A client that matches no entry gets
*Permission Denied*. An entry that names a policy no file has makes the
whole file invalid: the server keeps the last good one, and does not start
without one.

**3. A program applies every policy it is given, at once.** The store holds
a set; `store.guard(mode)` takes no name. A request must pass the rules of
every policy, recipes are their union, and two policies of a set with a
recipe of the same name make the set invalid. "Not followed" is removed.
"Refused" remains for a version the program cannot apply (invalid,
unsigned, a serial not above the one in force, below the local floor, at
odds with another policy of its set): the program keeps the previous
version, says why in its answer, and the server shows it.

**4. Nothing is deleted: a policy is deprecated.** A deprecation is a new
version of the policy with `deprecated: true` and a higher `serial`, so it
is signed like any version, and an older one cannot undo it. A program
stops applying a deprecated policy. The executable gains the commands
`validate` (for CI, errors as a compiler gives them), `deprecate`,
`restore` and `status`. The server writes nothing but its state folder
(`.state` in the folder of policies, or another one given, as a folder that
cannot be written in, such as a ConfigMap, needs): it keeps every version
published, a journal, and `status.json`, which `status` shows. A file
removed, a folder empty by mistake, or a file wrong at a restart takes no
policy from anyone: the version published last is published again from the
history.

**5. Signatures accept any key OpenSSL verifies with.** The digest, for the
keys that need one, is written in the signature line (`sha256:` before the
signature); SHA-256 when the line says none. Since 2026-12-17 only SHA-2 and
SHA-3 of 256 bits or more, and SM3: whoever supplies the policy writes that
line, and could have named MD5 or SHA-1.

**6. A program can keep the last serial of each policy in a file**
(`remember_serials`), so that a restart does not accept an older signed
version. Off unless asked. Since 2026-12-28 the file, and the journal of the
server, have the last serial of each key that signed, and only those of the keys
trusted now count: those of a key that is trusted no more say nothing of the
versions of the others.

**7. Silent connections are closed.** The core's listener makes the TLS
handshake with a deadline for the whole of it, on the connection's own
thread, with a limit of handshakes at once and per address.

**8. Each object created carries the policies it was created under**, in
one *Application Specific Information* (KMIP 3.0 §4.4) of namespace
`kmipkit-agility`: the name, version and serial of each policy in force,
and the recipe. On by default, in `Enforce` mode and by `create_key`,
never on *Locate*; the rules do not see it; it can be put in *Vendor
Attribute* or *Description* instead, or turned off. It is measured on
Eviden KMS (formerly Cosmian KMS) first; ESKM later, when its owner runs it.

## Alternatives that were rejected

- **MQTT, with a broker inside the server or outside it, and Kafka**: see
  point 1.
- **Every entry that matches adds its policies, with exclusions**: saves
  repeating `base`, at the cost of having to work out what a client gets.
- **No assignments file, everyone gets everything**: a file deleted by
  mistake would again delete a policy everywhere.
- **A deprecated policy still applied, with a warning**: rules already
  have the effect `warn` for a gradual retirement; a third state adds
  nothing.
- **The server's state on an HTTP page, or answered over KMIP**: a new port
  and authentication to protect, or no standard field and every client
  seeing every other.

## Consequences

- The work comes in this order, each a pull request on the one before: the
  policy's name, signatures with any key, the set of policies and
  deprecation, the file of serials, the deadline of the handshake in the
  core, the assignments, the server's state and commands, the mark on the
  objects, then the C ABI and the bindings, so that the API is carried to
  the other languages once.
- With signatures, two limits remain and are documented: a server can
  leave out a policy for a program that starts, and can send a program a
  signed policy meant for another, because the assignments are not signed.
  The local floor is what bounds both.
- The server suits hundreds or a few thousand programs.
