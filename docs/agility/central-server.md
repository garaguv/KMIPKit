# The central server of policies

A small server that holds the policies of many programs and pushes each
new version to them as soon as it is written, over standard KMIP
([decision 0036](../decisions/0036-crypto-agility-a-package-of-its-own.md),
point 5, as [decision 0037](../decisions/0037-the-central-server-who-gets-what.md)
amends it). Each program is given the policies its line of
[`clients.yaml`](clients-format.md) says, by the Common Name of its
certificate, and applies them all. Each program answers whether it put
each version in force, and the server keeps the answer. It is optional: a program can read its
policies from a folder, or from its KMS, without it
([the store](../agility.md#where-policies-are-kept-the-store)).

## What happens, in KMIP

| Step | KMIP |
|---|---|
| The program's store opens a connection, with mutual TLS | as any client |
| It reads every policy the server gives it: only those its line of `clients.yaml` names | *Locate* (the *Opaque Objects*), *Get Attributes* (*Name*, *Digest*), *Get* |
| A program whose Common Name has no line is refused, and its connection closed | *Permission Denied*, with the reason |
| Then, on a connection of its own, it hands the server its turn | *Set Endpoint Role*: the roles swap, and the connection stays open |
| The server sends every version in force of what it gives the program, then each new one, and each policy given to it later | *Put*, the policy as an *Opaque Object* with its *Name*, *Digest* and *Last Change Date*; *Put Function* `New` the first time, `Replace` after |
| A policy no longer given to the program | *Notify*, with the version last sent and a new *Last Change Date*: the program reads its set again, and stops applying it |
| The store answers | success: in force (or already was); a failure with its reason and message: refused, and why |
| Whoever administers the server asks what the KMSs can do of a policy | *Query* with a *Message Extension* ([below](#asking-what-the-kmss-can-do)); asked again until it is answered, and the policies go first |
| When it has nothing to send, the server asks whether the store is there | *Query*, every 10 seconds |
| After a lost connection, the store reads its set again, then listens | as above: what changed meanwhile is not missed |

The program applies every policy it is sent, all at once: a new policy
joins its set. The store answers a version it cannot put in force with
*Invalid Field* and the reason (invalid, not signed, not later than the
version in force, below its floor, at odds with another policy of its
set), and keeps the previous one. When another policy of the set changes,
the store tries the refused version again, and the server sends it again to
know whether it is in force now. A *Notify* from a server makes the store
read its set again.

A version of a policy the store was not given at its last read may be new,
or a late one of a policy taken away: the store reads its set again to know.
If it cannot, it answers *General Failure* and does not apply it; it reads
its set again with the server's next message, at most one `--ping` later,
and applies then what it is given.

The server also answers batches as KMIP says: a *Get* or *Get Attributes*
without an identifier reads what the *Locate* before it found (the *ID
Placeholder*), and a failure stops the batch unless the client asked to go
on. A batch that asks to be undone (*Undo*) is refused whole, with *Feature
Not Supported*. A version replaced lately is still read by *Get* and *Get
Attributes* (the last two of each policy), so a store that located it just
before reads it whole; *Locate* finds only the version in force. A response
is not larger than the *Maximum Response Size* of the request, nor than the
largest message the server takes: *Response Too Large*. The answers are
counted as they are made, and the batch stops where they are too much.

The periodic refresh of the store stays on, if it was asked for, and is the
same KMIP on the first connection: a version missed while the second
connection was down is read then. The connection is TTLV over TLS: the
HTTPS transport has no connection to hand over.

## Running it

The program `kmipkit-agility-server`, from the crate `kmipkit-agility`:

```bash
cargo install --locked kmipkit-agility
```

(From 1.0.0 on. From a clone of the repository:
`cargo install --locked --path crates/kmipkit-agility`.)

[`kmipkit policy server`](../cli/central.md) of the command line runs the same server, with the same words
after it, from 1.6.0 on.

```bash
kmipkit-agility-server --folder /etc/kmipkit/policies --certificate server.pem --key server.key --ca clients-ca.pem
```

| Option | What it is | Default |
|---|---|---|
| `--folder <folder>` | The policies: every `*.yaml` and `*.yml` file, each the policy its `name:` says; read again every `--every`. And `clients.yaml`, the assignments | required |
| `--clients <file>` | The assignments, if not the folder's `clients.yaml` ([its format](clients-format.md)) | `<folder>/clients.yaml` |
| `--state <folder>` | The server's own folder: the history, the journal and the status ([what it keeps](#what-the-server-keeps)). It must be writable, or the server does not start | `<folder>/.state` |
| `--certificate <file>` | The server's certificate in PEM, and the chain after it | required |
| `--key <file>` | Its private key in PEM | required |
| `--ca <file>` | The authorities the programs' certificates must be signed by, in PEM. A file with a revocation list in it is an error (from 1.6.0 on): that goes in `--crl-file` | required |
| `--crl-file <file>` | The revocation lists (CRL) of those authorities, in PEM: a program whose certificate, or one of its chain, is in them is not let in. The file is read again for each connection, and **while it cannot be used, or a list in it has ended, no program is let in**. A connection already open goes on. From 1.6.0 on | nothing is checked |
| `--client-name <name>` | A name, a host or an address, that the certificate of a program has to be for, among its *Subject Alternative Names*: another is not let in. Can be given more than once, and one of them is enough. From 1.6.0 on | any certificate of `--ca` is let in |
| `--allow-common-name` | Look for those names in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on | the *Common Name* does not count |
| `--address <host:port>` | Where to listen | `0.0.0.0:5696` |
| `--every <seconds>` | How often the folder is read | 1 |
| `--ping <seconds>` | How often each store that listens is asked whether it is there | 10 |
| `--timeout <seconds>` | How long each read and write may wait, and so a program's next request | 10 |
| `--handshake-timeout <seconds>` | How long a whole TLS handshake may take, however its bytes are spread | 5 |
| `--message-timeout <seconds>` | How long a whole message may take, a program's or the answer to it, from its first byte to its last, however its bytes are spread. From 1.1.0 on | 120, or `--timeout` if it is longer |
| `--minimum-tls-version <1.2 or 1.3>` | The oldest TLS accepted. A program that offers only an older one fails the handshake. From 1.1.0 on | 1.2 |
| `--cipher-list <list>`, `--cipher-suites <list>` | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings. A list OpenSSL does not accept is an error, and the server does not start. From 1.1.0 on | Mozilla's "intermediate" list for servers; the three suites of TLS 1.3 |
| `--handshakes <number>` | How many TLS handshakes are made at once, each on a thread of its own; a connection past it is closed | 64 |
| `--handshakes-per-address <number>` | How many of them from one address | 8 |
| `--max-connections <number>` | How many connections are kept open at once; past it, new ones wait | 2048 |
| `--max-connections-per-client <number>` | How many of them of one client: past it, a new one is closed, with a line in the log. A client is a Common Name, so the copies of a program that share a certificate are one: give more for more than some 200 copies. From 1.6.0 on | 256 |
| `--max-message-size <bytes>` | The largest answer of a program to a [check](#asking-what-the-kmss-can-do) that is read. Anything else that a program sends has 64 KiB at most, whatever this says. Past it, the connection is closed. From 1.6.0 on | 2097152 (2 MiB) |
| `--max-message-items <number>` | The most items of a message of a program. Past it, the connection is closed. From 1.6.0 on | 16384 |
| `--trusted <public.pem>` | Publish only policies signed by this key; can be given more than once | none: no signature asked for |
| `--help` | The options | |

Without valid assignments it does not start, and says the shortest that
would do (every program, every policy). It prints `listening on <address>`
and runs until it is stopped. Its log
goes to the standard error: a line for each version published or left
out, each connection, and each answer of a program. `KMIPKIT_LOG=debug`
for more, `KMIPKIT_LOG=warn` for less; `info` by default.

### Commands

The same program, with a command first, does what an administrator does
by hand, without the network:

> [!WARNING]
> **`deprecate` and `restore` are for every program that has the policy.** With `deprecate`, each
> stops applying it as soon as the server reads the file, and what only it refused is let through.

```bash
kmipkit-agility-server validate --folder /etc/kmipkit/policies --trusted signing.pub.pem --state /var/lib/kmipkit
kmipkit-agility-server deprecate payments --folder /etc/kmipkit/policies --sign-with signing.pem --state /var/lib/kmipkit
kmipkit-agility-server restore payments --folder /etc/kmipkit/policies --sign-with signing.pem --state /var/lib/kmipkit
kmipkit-agility-server status --state /var/lib/kmipkit
kmipkit-agility-server check next.yaml --cn 'pay-*' --state /var/lib/kmipkit
```

| Command | What it does | Exit code |
|---|---|---|
| `validate --folder <f> [--clients <file>] [--trusted <key>]... [--state <s>]` | Checks the folder as the server would publish it: each file (format, names, rules, recipes, and the signature with `--trusted`), two files with one `name:`, `clients.yaml` and that each policy it names exists, each set of policies it gives a program (two recipes of one name, a recipe another policy refuses), and, with `--state`, that no serial goes below the one published last. It writes nothing, not even in `--state`. One line per mistake, as a compiler writes them (`policies/payments.yaml:14:17: rules[0].deny: "ECD" is not a value of ...`): for CI, before publishing | 0 if all is valid, 1 if not |
| `deprecate <policy> --folder <f> [--sign-with <key>] [--state <s>]` | Writes a new version of the file whose `name:` is the policy: `serial` raised by one (refused at the largest serial there is), `deprecated: true` added; its rules and recipes stay. A signed file is signed again with `--sign-with`, which it then needs: the key that signed it, since what the file says is checked against its signature first. With `--sign-with`, a file not signed by that key, or changed since, is refused: read it, and sign it yourself if it is right. So is a version older than the last one published, as the journal in `--state` says (`<folder>/.state` by default, if there is one): signed again, it would come after it. With `--sign-with`, the last one published is the last that the same key signed. Written whole, and the serial it has now is said; the server in force sees it at its next read | 0, or 2 with why |
| `restore <policy> --folder <f> [--sign-with <key>] [--state <s>]` | The same, taking `deprecated` away | 0, or 2 with why |
| `status (--state <s> \| --folder <f>)` | Shows what the running server knows (its `status.json`): each policy, each program and where it stands with each policy it is given, and what is wrong | 1 if a version or a program was refused, something is wrong, or the server has not written it for 60 seconds, since it does not run or cannot write there: ready for an alarm |
| `check <file.yaml> --cn <pattern> (--state <s> \| --folder <f>) [--wait <seconds>]` | Has the running server ask the programs whose Common Name matches the pattern (`*` for any text) whether their KMSs can make the keys of the policy ([below](#asking-what-the-kmss-can-do)). `--wait` is how long to wait for them: 30 seconds by default, an hour at most | 0 if every program asked answered and no answer is *no*; 1 if not, if no program matches, or if no server runs; 2 if the policy is not valid |

`status` shows:

```text
POLICIES
  base  base-4f0c2b1e9a77d310  serial 3  in force  for 12 days
  payments  payments-91ab33f0c2d4e5f6  serial 8  deprecated  for 2 h

CLIENTS
  pay-01  line 2  connected 3 h  base: applied  payments: deprecated
  pay-07  line 1  connected 3 h  base: applied  payments-pqc: refused (below the local floor: ...)
  bill-03  line 2  gone 14 min  base: applied  payments: pending
  lab-9  no line  gone 2 min  refused

PROBLEMS
  policy "payments": 2 files say name: payments, /etc/kmipkit/policies/old.yaml, /etc/kmipkit/policies/pay.yaml; neither is published; the version published stays
```

A program stands, with each policy: `applied` (the version published is
in force there), `deprecated` (the deprecated version was taken: it no
longer applies the policy), `refused` (and why), `kept` (no longer given
to it, and kept, and why: with signatures, only a signed deprecation
takes a policy away; or its line is gone and it can no longer read its
policies), or `pending` (no answer for the version published yet).

The server writes `status.json` every 10 seconds, also with nothing new to
say, and when it did is in it (`written`, from 1.6.0 on). Over 60 seconds old,
`status` says so among the problems and ends with 1. Read on another machine,
the two clocks must agree. Of a server before 1.6.0, which does not say when,
whether it still runs is not known.

A signed policy taken from a program while it is not connected is kept
there, and the program says so (`on_change`), but `status.json` does not:
the server only asks for a policy back on a connection where it sent it.

### Asking what the KMSs can do

`check` asks before a policy is published. The file need not be in the
folder, nor signed. No program applies it, and nothing is made on a KMS
([what the answers mean](../agility.md#can-the-kms-do-it)).

```text
pay-01  connection 2
  main: Cosmian KMS 5.31.0, KMIP 2.1, compared with Cosmian KMS 5.31.0
    next-dek      yes      verified on Cosmian KMS 5.31.0 over KMIP 2.1
    next-legacy   no       Cosmian KMS 5.31.0 over KMIP 2.1 refused it when verified
    next-signing  no       KMIP 2.1 does not have Cryptographic Algorithm ML-DSA-65: the library does not send it
pay-02  connection 5  registers no KMS to check
pay-07  not connected
```

A program is shown even if it has nothing to say:

| It shows | Why | Fails the command |
|---|---|---|
| its KMSs, each apart | The program registered them (`store.check_with(name, connect)` in Rust, [its like in each language](../agility.md#can-the-kms-do-it)) and checked them | if a recipe is *no* |
| `main: not checked: ...` | That KMS cannot be reached, or refused the *Query*; or its report is of a later version of the library. Only the kind of failure is told (the settings, the connection, TLS, a timeout...): the whole error is in the log of the program | yes |
| `registers no KMS to check` | The program registered none | no |
| `does not know how to check` | An older version of the library, or another program | yes |
| `cannot read the policy: ...` | The program's version of the library does not accept it | yes |
| `could not answer: ...` | It refused the question, or its answer cannot be read. Or it was not asked: it still listens, but `clients.yaml` gives it no line any more, and it is sent no policy, the one under check neither | yes |
| `no answer` | It did not answer within `--wait`. A KMS that does not respond takes as long as its client waits (30 seconds by default): give it more | yes |
| `not connected` | The server knows the program, from a connection it had since it started or from a name without `*` in `clients.yaml`, and it does not listen now | yes |

How it travels:

| Step | How |
|---|---|
| The command asks the server | A file in `checks/`, in the state folder: the server takes no orders over the network. The answers come back in another, and both are removed. Eight are asked at once: the others wait for one to end, and give up after their own `--wait` |
| The server asks each program | *Query* with a *Message Extension*, not critical, of the vendor `kmipkit_agility`: one Text String (*Attribute Value*) of JSON, `{"check": <text>, "policy": <text>}`; `check` is the number of the question, in hexadecimal |
| The program checks | On a thread of its own, one check at a time, each KMS with a *Query* |
| It answers | In a *Message Extension* too: `{"state": "pending"}` until it ends, and the server asks again, 100 milliseconds later and up to a second; then `checked`, with a report for each KMS, `no connections`, or `invalid` and why |

In a Rust program, the same server is `CentralServer`
([in Rust](../rust/agility.md#a-central-server)), which also gives what it
knows of each program.

## Writing policies

Whoever administers the policies writes them in the server's folder, as
for a store of a folder:

- **One file per policy**, named as you like, ending in `.yaml` or
  `.yml`: the policy is the `name:` inside. Two files that say the same
  name are both left out, and logged, and the version published stays.
  Files in folders of the folder are not read. A link to a file is
  read as the file (as Kubernetes mounts a ConfigMap); a folder, a pipe or
  anything else that is not a file is left out, and logged once.
- **Write a new version whole**: to another file in the folder, whose
  name does not end in `.yaml` or `.yml` (`.payments.yaml.new`), then
  renamed over the old one. A file read half written is invalid at best.
  So too with `clients.yaml`. On Windows the rename fails with "access denied" if
  it falls on the moment the server reads the file: try again a moment later,
  as the examples do, for up to a second.
- **Each new version is checked** before it is published: an invalid file
  is logged once and left out, and the version published stays. With
  `--trusted`, an unsigned one too.
- **Each version is an object of its own**: its *Unique Identifier* is the
  name and the start of its SHA-256 (`payments-26cb2313bcb69d98`).
- **Who is given what is `clients.yaml`**, in the same folder
  ([its format](clients-format.md)): the first line whose `cn` matches the
  Common Name of a program's certificate decides. It is read again with
  the folder: what a change gives a program that listens is sent to it,
  and what it takes away, told (*Notify*). Assignments that name a policy
  that is not published (no file says it, or its file is not valid) are not
  put in force: logged, and the last valid ones
  stay.
- **A file removed** takes nothing away: while the assignments name it,
  its last version stays published, and assignments may still name it. To take a policy away from the programs,
  deprecate it (`deprecate`, which writes a new version with
  `deprecated: true`), or take it out of their lines. Nothing is deleted:
  `restore` brings it back.
- **The serial never goes down**: a version whose `serial` is below that
  of the version published last (with `--trusted`, also the same) is not
  published: an old file put back by mistake. The server remembers the
  last across restarts, from its journal. With `--trusted`, from 1.6.0 on, only the versions
  signed with a key trusted now count, as in the
  [file of serials](policy-format.md#signed-policies) of a program: once a key is trusted no
  more, its serials do not stop the versions signed with another, and they count
  again if it is trusted again.
- **A restart takes nothing away either**: if, when it starts, the file of
  a policy is wrong, older, gone while the assignments name it, or one of
  two with its name, the version published last is published again from
  the history, and the log says so. A journal whose last line was cut
  short (the server stopped while writing it) loses that line, with a
  warning.
- **Raise `serial`** with every version if the programs ask for signed
  policies: they refuse a version that is not later than theirs.

The server accepts no policy over the network: whoever can write in its
folder decides, and nobody else.

## What the server keeps

The server writes nothing but its state folder: `--state`, `.state` in
the folder of the policies by default. If that folder cannot be written in
(a Kubernetes ConfigMap is read only), give it another one with `--state`:
it does not start without one it can write in.

```text
policies/
  clients.yaml
  pay.yaml                     name: payments
  .state/                      the server's
    history/payments/0007-26cb2313bcb69d98.yaml
    history/payments/0008-91ab33f0c2d4e5f6.yaml
    journal.jsonl
    status.json
    checks/
```

- **`history/`**: each version published, byte for byte, signature
  included, named by its serial and the start of its SHA-256. Plain
  files: open them, compare them, copy them. Nothing is removed from it;
  whoever administers the server prunes it if it grows.
- A version that cannot be written there is **not published**: the last one
  stays, the log and `status` say why, and it is tried again at each read.
- **`journal.jsonl`**: a line for each version published: when, the
  policy, the version, its serial, whether it is a deprecation, the
  file it came from and, from 1.6.0 on, the key that signed it (`key`, the SHA-256 of the
  public key). The server reads it at start to know the last
  serial of each policy. A line that a version before 1.6.0 wrote has no `key` and counts
  whatever the keys: it is read as it is, and never written again. If a signing key was
  stolen and those lines have its serials, move the journal away once, with the
  server stopped: it begins another with the versions there are.
- **`status.json`**: what the server knows now (below), rewritten whole
  within a second of each change, and every 10 seconds without one. On
  Windows it cannot be while another program has it open: read it and close it.
- **`checks/`**: the questions of the command `check` and their answers,
  for as long as they last. A question (`*.question.json`) that cannot be
  read is removed with a line in the log, and a question or an answer left
  there for two hours is removed too. No other file is touched, and nothing
  is read or removed if `checks` is a link and not a folder.

> [!WARNING]
> **With signed policies (`--trusted`), keep the state folder out of the folder of the policies.**
> The journal tells an older version, signed in its day, from the one published last, so only the
> server should be able to write it. Its default place is in the folder of the policies: give `--state`
> another that nobody else writes in. The server starts all the same, and says it in its log; and so
> it does when the journal has nothing in it, and the serials there are now are taken as the last.

A version is **in force** if it is the last of its policy and not
deprecated, **deprecated** if it is the last and says so, and
**replaced** otherwise: all three are read off the journal.

## What the server knows of each program

For each connection: who opened it (the subject of its certificate), from
where, whether it is open, whether it listens, the policies its line of
`clients.yaml` gives it (none, if no line matches: it was refused), and,
for each policy, the version last sent and the answer: in force, refused
and why, kept, or not delivered because the connection ended. `clients()` gives
all of it, in every language. `status` and `status.json` have the
programs that listen or were refused: who each is, whether it is connected and
since when, the line of `clients.yaml` that decides for it, and where it stands
with each policy; not from where it connects. The reports of 256 connections
that ended are kept too. Past them, the first to go are those of connections
that never listened, then those of programs that listened again after; what a
program that is gone said last goes the last.

Who a program is and why it refused a version are its own words, not the
server's. The commands show them with their control characters escaped; a
program of yours that shows what `clients()` or `status.json` give does the
same.

## Programs

A program reads its policies from the server with
`Source::central(connect)` instead of `Source::kmip(connect, names)`, where
`connect` opens a connection to the server
([in Rust](../rust/agility.md#a-central-server)). Two connections, both
opened by the program, so that firewalls and NAT are no obstacle.

- **When the connection is lost**, the store opens it again after a wait
  that doubles from 1 second to 5 minutes, less a random part of up to
  half, so that a thousand programs do not all come back at once. The
  waits are a setting of the store. If the first attempt fails, the policies
  [cannot be had](../agility.md#where-policies-are-kept-the-store) until one
  works: with "refuse", that can be as long as the longest wait after the
  server is back.
- **A server that says nothing** for longer than the client's timeout (30
  seconds by default) is taken for gone, and the connection opened again:
  keep `--ping` well under it.
- **The server's certificate** must be one the program's client trusts,
  for the name it connects to.
- **A store that is closed**, or let go with no guard of it in use, refuses what
  the server sends from then on; the server closes its connection at its next question.

## Security

- **Whoever controls the server, or its folder, controls the cryptography
  of every program that listens to it.** Give each program a
  [floor](../agility.md#where-policies-are-kept-the-store) of what must
  never be allowed, and sign the policies
  ([signed policies](policy-format.md#signed-policies)) with a key the
  server does not hold: then a server taken can only send what was signed,
  and no older version than the one in force.
- **Mutual TLS**: the server accepts only programs whose certificate is
  signed by an authority of `--ca`, and the programs only a server their
  client trusts. From 1.5.1 on, every connection makes a whole handshake: the
  server gives no TLS ticket and keeps no session, so the certificate, its
  dates and its authority are looked at each time. In the other languages this
  is in the native library, which has to be `kmipkit_agility_c` 1.5.1 or newer.
  In Rust, a listener that accepts anyone
  (`insecure_accept_anyone`) keeps the server from starting.
- **A program sees only the policies its line gives it**: it cannot list
  or read the others. Who a program is, is the Common Name of its
  certificate, so whoever signs the certificates decides who is who: use
  an authority of its own for the programs of the policy server, not the
  one of the KMS. A program can answer as it likes, and its answers are
  kept under its certificate's subject.
- **A check tells the server what KMSs a program uses**: the name it gave
  each, the product and the version, or the kind of failure if it could
  not be asked: never the text of the error, which may have paths and
  addresses of the program. Only those it registered with
  `check_with`, and a program that registers none tells nothing. Whoever
  can write in the state folder can ask. A program's answer is not
  trusted: at most 1 MiB of it is read, with 1024 connections and 1024 recipes
  in each; why it refuses the question is cut at 500 characters; the answers
  of all the programs to a check are 16 MiB at most; and they are shown with
  their control characters escaped.
- **What one client can take of the server has a limit**: 256 connections
  with one Common Name (`--max-connections-per-client`), and 32 of all those
  without a line in `clients.yaml`, together. A message has 64 KiB at most, and
  of a client without a line 4 KiB; the answer to a check, 2 MiB
  (`--max-message-size`) and 16,384 items. Large messages are read a few at a
  time, over all the connections.
- **So has what it keeps** (from 1.6.0 on): it reads 256 MiB of its journal at most, and
  the command `status` 64 MiB of `status.json`; 8 [checks](#asking-what-the-kmss-can-do)
  are under way at once; a problem in its status is cut at 4,096 characters, and a line of
  the log of `kmipkit-agility-server` at 8,192.
- **A connection ends with the certificate** of the program that opened it,
  as a new one would be refused: nothing is sent on it from then on.
- **A connection that says nothing is closed**: within 5 seconds if its
  TLS handshake has not ended (`--handshake-timeout`, all told, however
  its bytes are spread), within 10 if it has and sends no request
  (`--timeout`), within 120 if it has begun one and its bytes trickle
  (`--message-timeout`), and when it does not answer the server's question if it
  listens. At most 64 handshakes are made at once, 8 from one address (of IPv6, one
  network of 64 bits); a connection past those is closed at once. Many addresses can still take
  them all for 5 seconds at a time: keep the port behind a firewall where
  others than the programs can reach it.
- A policy in the client is a guard rail for the program, not a security
  boundary ([what a policy is not](policy-format.md#what-a-policy-is-not)).

## Limits

It is small on purpose: one thread and one TLS connection per program
that listens, plus one per program that reads, closed when left idle. It
suits hundreds or a few thousands of programs, not a hundred thousand.
The copies of a program that share a certificate share its 256 connections
(`--max-connections-per-client`): each keeps one open, and another while it
reads. Past `--max-connections`, new connections wait; the system's limit of open
files must allow them (on Linux and macOS, `ulimit -n`: 1024 by default on
many systems, about 500 programs). While the system has no file for another
connection the server waits, and logs it once.
Each server reads its own folder: two servers behind one name need the
same folder, copied or shared, and a program listens to one of them at a
time.
