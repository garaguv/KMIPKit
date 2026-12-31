# Moving the keys of a KMIP server to another

From 1.3.0 on. For a change of vendor, a consolidation of two servers or a copy for disaster
recovery: every key, secret, certificate and other object of one server (the *source*) is made in
another (the *target*), with its attributes, its state and its links. The end is a report and the
table of old and new identifiers that your applications need.

```sh
# Writes nothing in either server: says what would happen to each object, and what would be lost.
kmipkit transfer old-hsm --everything --server old --to-server new --journal old-hsm.journal \
    --wrapping-key-from KEK-IN-OLD --wrapping-key-to KEK-IN-NEW --dry-run

# Does it. Run it again after a stop: it goes on where it was.
kmipkit transfer old-hsm --everything --server old --to-server new --journal old-hsm.journal \
    --wrapping-key-from KEK-IN-OLD --wrapping-key-to KEK-IN-NEW --table identifiers.csv
```

The same in a program: [Rust](rust/transfer.md), [C](c/transfer.md), [Java](java/transfer.md),
[C#](csharp/transfer.md), [C++](cpp/transfer.md), [Python](python/transfer.md),
[Go](go/transfer.md), [Node.js](node/transfer.md).

> **Of the real servers, it has been run on Eviden KMS (formerly Cosmian KMS) 5.30.0 and Utimaco
> ESKM 8.54.9 only, and never from one to the other**: between two connections to each, and between
> each and the test server of the project ([what each server does](#what-each-server-does)). Begin
> with a rehearsal, then move two or three keys that protect nothing (`--only`), and look at them in the
> target.

It is **not** the [migration of crypto-agility](agility.md#another-algorithm-migration), which moves
*data* from an old key to a new one, under a policy and in one server. Here the keys move, and the
data stays as it is.

Why it is made so: [decision 0062](decisions/0062-moving-keys-between-servers.md).

## What it does

For each object of the source that your user can see:

1. *Get Attributes*: what it is. What cannot be moved is told, and the rest goes on.
2. It looks in the journal, and then in the target, for whether it was moved already.
3. *Export* or *Get*: its material, [wrapped](#the-key-that-wraps-the-others).
4. *Import* or *Register* in the target, and what is missing after it: attributes, *Activate*,
   *Revoke* or *Deactivate*.
5. *Get Attributes* in the target: both servers are compared.

At the end, the links between objects (public and private key, certificate, replaced and replacement,
wrapping key...) are written with the new identifiers. In the source, everything it does only reads. One thing the
source changes by itself: *Get*, asked of a source without *Export* and in a rehearsal too, makes the *Fresh* of a key
false, as any *Get* does. A key that was not *Fresh* in the source is made so in the target.

## The two ways

It asks the target what it can do, and uses *Import* if it has it. `--register-only`
(`register_only`) makes it use *Register* anyway, for [a server whose *Import* does less than it
says](#what-each-server-does).

| | *Import* | *Register* |
|---|---|---|
| Identifier | The same, unless another object of the target has it | A new one. In KMIP 3.0 the same, if it is a UUID and is free |
| State | The same | The same, reached with *Activate*, *Revoke* or *Deactivate* |
| When it was made | The same | *Initial Date* is that of the run. The old one is written in *Original Creation Date* |
| When it was deactivated or compromised | The same | That of the run. When the compromise happened (*Compromise Occurrence Date*) is kept |
| Other attributes only a server sets: *Always Sensitive*, *Never Extractable*, *Revocation Reason*, *Rotate Generation*, counters | The same | The target's |
| *Usage Limits* | With its count | The count begins again at the total |
| A key that comes wrapped | The target unwraps it and stores the key | **The target stores it wrapped**, and needs the wrapping key to use it |

That is what KMIP says. What a server does is in the report: after each object, all that the source says and the target
does not is under `lost`.

## The key that wraps the others

No key has to be in clear between the two servers if both have the same AES key to wrap with: the
source wraps each object with it (AES Key Wrap with Padding, RFC 5649) and the target unwraps it.

| | In the source | In the target |
|---|---|---|
| Operations | *Get* or *Export* with a *Key Wrapping Specification* | *Import* with *Key Wrap Type* *Not Wrapped* |
| The key | AES, of 256 bits if it wraps any so long, Active, for *Wrap Key* | The same, Active, for *Unwrap Key* |
| Its *Cryptographic Parameters* | *Block Cipher Mode* `AESKeyWrapPadding`: the server refuses what the key does not say | The same |

To have the same key in both:

- **Without it being in clear anywhere**: the target makes an RSA key pair, its public key is registered in the source, the
  source wraps a new AES key with it, and the target imports it. The source has to wrap with
  RSA-OAEP. [The example of Rust](../crates/kmipkit/examples/transfer.rs) does all of it.
- With what the makers of both servers have for this: components, smart cards, a PKCS#11 wrapping.
- *Register* of the same 32 random bytes in both, from a machine you trust, erased afterwards. That key was in
  clear once, and whoever saw it can open what was wrapped with it.

Destroy it in both servers when you finish.

**Without a wrapping key nothing secret is moved**, unless you say `--allow-clear-material`
(`allow_clear_material`). Then the keys pass in clear through the memory of the program, inside TLS on
each side. They are erased after use, and are never in the journal, the report, a log or an error. Use it
on a machine you would trust with all of your keys. Certificates and public keys are not secret, and are
always moved.

**A source that answers with a key in clear when it was asked for it wrapped stops the run**, in a rehearsal too. That
key is erased and is not sent, but it did travel in clear inside TLS, and the others would. What it
stores wrapped with another key is asked for as it is stored; if the first comes in clear, the rest are asked
for wrapped with the wrapping key, or, without one and with `--allow-clear-material`, in clear. A *Sensitive* key is
never sent in clear, nor asked for in clear. One that it says is wrapped with another key, or in another way than it was asked, is not sent: the
object is told as not moved.

## The rehearsal

`--dry-run` asks both servers and writes nothing: neither has a new object nor attribute, and no
journal is written. It asks for the material of what goes wrapped, so that a refusal is known. Of what
would go in clear it does not, and says so. `--table` is not written.

It cannot know whether the target will take each object: only making it tells that.

## Stopping and going on

Stop it as you like, also with the machine: run the same command again. The journal is a text file
with the identifiers of what was begun and what was ended, and no key. On Unix only its owner can read it.
**It is believed**, so it is not read if somebody else may have written it: from 1.6.0 on a link is an error, and on
Unix so is a journal of another user or one that others can write (`chmod 600` it if they have not). A disk that has no
permissions, such as one of Windows seen from WSL, cannot keep one.

- What was ended is compared and **not changed**, since it may be in use. Only the links to objects that were moved
  later are added.
- What was cut in the middle is looked for in the target, and finished.
- What somebody destroyed in the target is not made again. Without the journal, from 1.6.0 on, the target is asked for
  destroyed and archived objects too. If it refuses to look for them, or it does not search by *Alternative Name* and has
  500 of them or more, or its list may not be whole, a note of the report says that they were not all looked at: do not
  lose the journal there.
- **Without the journal**, an object is known by its *Alternative Name*,
  `kmipkit-transfer:NAME:OLD-IDENTIFIER`, where NAME is the name you gave the source. A name does not show that it is
  the same key: from 1.6.0 on it is `already_there` only if its *Digest*, or its use with `--check-use`, does; if
  nothing does, it `differs`, and the reason says so. Use always the same name for the same server. Two sources into one target take two names and two journals; one source into two targets,
  two journals. If the target keeps the name, an object of the journal that does not have it is told as not moved.

If the target does not keep the *Alternative Name*, the journal is all there is: do not lose it. If it keeps it and
does not search by it, it depends on what it answers:

- Other objects: every object of the target is asked once in each run for its *Alternative Name*, a request for each,
  to find the marks. From 1.6.0 on, so are the destroyed and archived ones, if they are fewer than 500. If none gives
  one, they are asked once more for all their attributes, since a server may not give that one alone.
- None, or a refusal: an object is known without the journal only where it kept its identifier, as *Import* does.

An object of the target whose answer cannot be read does not stop the others. A note of the report says how many there
are: any of them may be what an earlier run moved, so without the journal an object may be moved again.

What was cut goes last in the next run. It may then end as "the target does not say whether it did", if nothing
else was moved that shows that the target keeps the names, or the identifiers: look for it there, and do what the reason says.

An *Alternative Name* of the source that begins with `kmipkit-transfer:`, from a transfer to it, is not copied, and is
told under `lost`: in the target it would say that the object is another one.

The *Alternative Name* stays. When no other run is needed you may delete it with *Delete Attribute*.

## The report

As text, as JSON (`--json`), and the table as CSV (`--table FILE`). Of each object:

| | |
|---|---|
| `source_id`, `target_id` | The old and the new identifier |
| `outcome` | `moved`; `already_there`, by an earlier run; `would_move`, in a rehearsal; `differs`: it is there, and the servers say different things of it or it could not be compared; `not_moved` |
| `reason` | Of the last two, why |
| `way`, `material` | `import` or `register`; `wrapped`, `as_stored` (the source keeps it wrapped), `public` or `clear` |
| `lost` | What the target does not have of it, each with its reason |
| `compared` | What both say the same of: type, algorithm, length, usage, *Sensitive*, *Extractable*, state and *Digest* |
| `not_compared` | What could not be compared, and why |

The table has a line for each object that is in the target. What a spreadsheet would run as a formula has a `'` before
it, also after blanks, and after a `;`, a tab or the end of a line inside a cell. An object with a zero byte in one of its identifiers has no line: it is in
the JSON, and in C and the languages over it the identifier is not given and `reason` says why.

**What says that it is the same key** is *Digest* under `compared`, or `Use`; the rest are attributes, which
the target may only repeat as they were given to it. The *Digest* compared is the one the target makes: that of the source is never
sent. If the target gives none, or none of the same hash and *Key Format Type*, `not_compared` has
`the material`, and the object is `moved` all the same: then only `--check-use` shows that the key is the same,
and of the keys it does not take, nothing does.

Of the wrapping key itself, its usage and its *Digest* are under `not_compared`: it may be only for *Wrap Key* in the
source and only for *Unwrap Key* in the target. That it is the same in both is looked at before anything is moved.

`--check-use` (`check_use`) uses each key: the target encrypts and the source decrypts, or the target signs
and the signature is verified here with the public key of the source. It takes Active AES keys and private keys
that sign (RSA, P-256, P-384, P-521, Ed25519) whose usage allows it, with PSS and SHA-384 or SHA-512 if the
*Cryptographic Parameters* of the key say so; of a public key it reads both, and compares
them; of the others it says why not. It counts as a use of the key in both servers. If the target refuses, the
object `differs` and the reason says so: that is not proof of another key.

A server may give a *Digest* that is not of the key, as Eviden KMS 5.30.0 does
([below](#what-each-server-does)). `Digest: it is not the same key` may be only that: run it again
with `--check-use`. If the use is right, the *Digest* is told under `not_compared` and the object
no longer `differs`.

## Afterwards

Keep the source until your applications work with the new identifiers, and until every key you need has *Digest* or
`Use` under `compared`, or was tried by hand. Then, with what there is:

1. Revoke the keys in the source, so that nothing uses them there: `kmipkit key revoke ID --reason
   superseded`. What still fails in some application is what was forgotten.
2. After as long as you would need to go back, `kmipkit key destroy ID`.

Data sealed with the [envelope](envelope.md) has the identifier of its KMS key inside. If the target
kept it, there is nothing to do. If it gave another, the target does not find the key of what was
sealed before: open those data with the source and seal them with the target (`kmipkit decrypt`,
`kmipkit encrypt`) while the source is there.

## What each server does

Transfers were run on Eviden KMS and on Utimaco ESKM on 2026-12-23. PQCToday is read from what it
answered in [its report](interop/README.md).

| Server | As the source | As the target |
|---|---|---|
| Eviden KMS 5.30.0 (KMIP 2.x) | Works, wrapped and in clear, for symmetric keys, RSA, EC and Ed25519 pairs, secrets and certificates, in every state. **Use `--check-use`**: the *Digest* of the AES and RSA keys it made is not of the key ([D33](interop/cosmian-kms-5.31.0.md#d33-the-digest-of-some-keys-is-not-of-their-key-material)), so without it such a key ends as `differs`; and so does one that is not Active, which cannot be used | Works, with the new state, names and links. It keeps the *Alternative Name* and does not search by it: it gives other objects, so all of them are read once. An EC pair (the public key only, with `--register-only`) becomes one of ECDH there ([D34](interop/cosmian-kms-5.31.0.md#d34-an-ec-key-that-is-registered-is-said-to-be-of-ecdh)), and is told as `differs`; Ed25519 does not change. With `--register-only` a wrapped key stays wrapped, and it uses it so |
| Utimaco ESKM 8.54.9 | Works, wrapped, for symmetric keys, RSA and EC pairs, secrets and certificates, in every state. It does not wrap with RSA-OAEP: the wrapping key has to be put there in another way. A key that is not *Extractable* does not leave | **Use `--register-only`**: its *Import* gives another identifier, and what it makes of an *Active* key can never be revoked nor destroyed. Works, with the new state, names and links, and it finds an object by its *Alternative Name*. It unwraps a key that is registered wrapped, and `--check-use` says that it is the same. What it does not keep: the *Initial Date*, the *Compromise Date*, the *Revocation Reason* of a *Deactivated* key and what was left of *Usage Limits*. It refuses the *Name* of another of its objects, as KMIP says, and *Object Group*. A *Deactivated* key arrives as *Deactivated* over KMIP 2.1 and 3.0, though in 3.0 it refuses the operation *Deactivate* |
| PQCToday KMIP 0.17.0 (KMIP 3.0) | *Export* works. What it wraps with AES is always in TTLV, and not the *No Encoding* that a transfer asks for: only in clear. Its own private keys do not leave it | *Import* forgets the state, which is then rebuilt, and stores a wrapped key as if its bytes were the key: only in clear. It refuses to search by *Alternative Name* |

For another server, or another version, run [the verifications](../verifications/README.md#moving-keys-from-another-server)
against a test one: they say what it does of what a transfer needs.

A transfer of four objects to Eviden KMS was cut at each of its 48 requests, and one to Utimaco
ESKM at each of its 32, before and after the server had it: the next run, with the journal or
without it, always ended with each object once.

Only your pair of servers can tell which attributes the target refuses, whether the *Digest* of both are of the same
format, whether a wrapped private key of one opens in the other, whether old dates are taken, and how long
some thousands of objects take.

## What does not work, and what to use then

| | What to do |
|---|---|
| **A key that is not *Extractable***, or one of an HSM that lets none out | No KMIP client can move it. Make a new key in the target and [migrate the data](agility.md#another-algorithm-migration), or ask both makers for their own tool |
| A *Sensitive* key without a wrapping key | Give a wrapping key: KMIP lets it leave wrapped |
| An *Opaque Object* without `--allow-clear-material` | KMIP cannot wrap it. Allow it for those alone, with `--only` |
| **A target without *Import*, with a wrapping key**: the keys stay wrapped there | See with `--check-use` whether the target uses them so. If it says `differs`, it does not: `--allow-clear-material` without a wrapping key |
| **A server of KMIP 3.0 that takes back only a *Reference*** | The journal, the report and `--only` keep each identifier as a text, and the transfer sends it as an *Identifier*: such a server does not find the object, and nothing is moved. Use KMIP 2.1 with it, if it speaks it |
| Objects your user cannot see | They are not listed, so the report cannot name them. Run it as a user who sees all |
| A source that does not list all of its objects: it says that it has more, or gives the same page again | What it lists is moved, and the run ends as stopped, with why. Name the rest with `--only` |
| More than 1,048,576 objects in a server, or more than 64 MiB of identifiers: the list is taken for one that does not end | Name those to move with `--only` |
| Archived objects | They are told. *Recover* them in the source, and run it again |
| Destroyed objects | There is nothing to move. Their record stays in the source |
| Users, groups and credentials of KMIP 3.0 | They are told, and not moved: make them in the target |
| Who may use each key: KMIP has no attribute for it | Give the permissions in the target with its own tools |
| A state the target does not let be reached | It is told as `differs` |
| A *State* the source gives and cannot be read | It is told under `lost`: the object may be revoked or destroyed there. See its state in the target before you use it |
| A link to an object that was not moved | It is told. It is written if a later run moves that object |
| Attributes of a KMIP version the target does not speak | They are told as lost. Between 2.x and 3.0 the links and the names are translated |
| Two servers used at once, with keys that change in both | It copies what is missing, and does not follow changes |
| Asynchronous calls, but in Node.js, where it gives a promise | It is run once by an operator: call it from a thread |

## Errors

What stops it before the first object. What happens to each object is in the report.

| What it says | What it means |
|---|---|
| `the name of the source has to be ...` | Letters, digits, `-`, `_` and `.`: it goes in the mark |
| `this journal is of the source ...`, `is not a journal of a transfer` | It is another file. Each source has its own |
| `another run is using this journal` | Wait for it, or stop it |
| `the journal cannot be used: it is a link`, `... of another user`, `others than its owner can write it` | Somebody else may have written it ([Stopping and going on](#stopping-and-going-on)) |
| `the wrapping key ... is not ...` | It is not Active, not AES, not for wrapping, or, with *Register*, not the same key in both by its *Digest*. With *Import* that is a note of the report: a target with another key unwraps nothing |
| `the wrapping key ... has a State that cannot be read` | The server does not write it as KMIP says, so that the key may not be Active. Use another key |
| `the target has no operation this can make an object with` | Your user there has neither *Import* nor *Register* |
| A refusal of *Locate* | Your user cannot list the source |
