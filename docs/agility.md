# Crypto-agility: policies outside the program

Crypto-agility is being able to change the cryptography a program uses
(retire an algorithm, lengthen keys, move to post-quantum ones) without
changing the program. KMIPKit does it with a package of its own,
`kmipkit-agility`, and policies kept outside the program
([decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md)).

The package is optional. A program that does not use it gets no new
dependency, and KMIPKit sends exactly what it sends without it.

## What a policy says

A policy is a YAML file ([its format](agility/policy-format.md); an editor
completes and checks it with [its schema](editors.md)) with two
sections:

- **Recipes say how each kind of key is made.** The program asks for a
  "payments-dek", and the key is made as the recipe says: AES, 256 bits, to
  encrypt and decrypt. The program names no algorithm, so moving to another
  one is editing the policy, not the program.
- **Rules say what is refused**, on any field of any operation, by the
  names of the specification: no DES key is made, symmetric keys are 256
  bits, encryption is GCM, SHA-1 is reported, every key has a name, keys
  named `payments-*` go in the group `payments`.

```yaml
format: 1
name: payments
recipes:
  payments-dek:
    object_type: Symmetric Key
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]
rules:
  - rule: no-des
    operations: [Create, Register]
    field: Cryptographic Algorithm
    deny: [DES, 3DES]
    reason: broken algorithms are not used for new keys
```

[Sample policies](agility/samples.md) go from this one to a company's
baseline, each with what it refuses and what it lets pass.
[Policies for standards](agility/packs.md) (PCI DSS, NIST SP 800-57, CNSA 2.0
and Spain's ENS) are to start from, each rule with the clause
it comes from.

## The whole path

From the file somebody writes to the request that is refused. Each step
has its section below, and its calls in the page of
[each language](#in-each-language).

```mermaid
flowchart LR
    A["Whoever administers<br/>the policies<br/>writes, signs"]
    subgraph Sources["Where policies are kept"]
        F["A folder"]
        K["The KMS:<br/>Opaque Objects"]
        C["The central server:<br/>its folder, clients.yaml"]
    end
    subgraph Program["The program"]
        S["Store<br/>checks each version:<br/>format, signature, serial,<br/>floor, the set"]
        G["Guard<br/>Enforce, Warn or Off"]
        P["The program's calls"]
        L["Client<br/>request hook"]
    end
    KMS[("KMIP server")]
    A --> F
    A --> K
    A --> C
    F -- "read, every interval" --> S
    K -- "read, every interval" --> S
    C -- "read, then pushed (Put)" --> S
    S -. "its answer" .-> C
    S -- "the set in force" --> G
    P --> L
    L -- "every request" --> G
    G -- "send, fill in<br/>or refuse" --> L
    L -- "what was not refused" --> KMS
```

1. **Somebody writes a policy**: a YAML file with recipes and rules
   ([the format](agility/policy-format.md), [samples](agility/samples.md),
   [for standards](agility/packs.md)).
   It may be signed: one last line, made with a key the programs trust.
2. **It is kept outside the program**: in a folder, on the KMS itself as
   an *Opaque Object*, or in the folder of a central server, which gives
   each program the policies its certificate's name is assigned
   ([the store](#where-policies-are-kept-the-store),
   [the central server](#the-central-server)). The simplest program reads
   one file itself and needs none of this.
3. **The program's store reads it and keeps it up to date**: at an
   interval, when the program asks, or at once when a central server
   pushes a new version. Each version is checked whole before it is put
   in force: its format, its signature and that its `serial` is higher
   (if the program asks for signed policies), the program's own floor, and
   that it goes together with the other policies of the set. A version
   that fails is reported, and the one in force stays.
4. **A guard applies the set to every request**, before it leaves the
   client ([how it is applied](#how-it-is-applied)): first the rules that
   fill in what the program left out, then the others in order. The first
   refusal stops the request: nothing is sent, and the call fails with the
   policy, the rule and the reason.
5. **Warn or Enforce is the guard's mode.** In Warn everything is sent as
   written and what would be refused is reported: the way to try a policy
   on a running program. In Enforce it is refused.
6. **If the policies cannot be had** (the folder, the KMS or the central
   server cannot be read), the guards keep the last valid set, or refuse
   every request until it is back: the program chooses. Either way it is
   reported when it starts and when it ends.
7. **An older version cannot come back** to a store that asks for
   signatures: it takes only a higher `serial`. With a file of its own for
   the serials, not after a restart either
   ([signed policies](agility/policy-format.md#signed-policies)).
8. **Before a policy is published**, a check says whether each KMS can
   make the keys of its recipes ([can the KMS do it](#can-the-kms-do-it)).
9. **Keys are made by recipe**, and marked with the policies they were
   made under ([the mark](#which-policies-each-object-was-made-under)).
   The **inventory** then says, of each key, which policies made it and
   whether today's rules would allow it
   ([the inventory](#the-inventory)).
10. **When a recipe says `rotate_every`**, the program rotates the key
    when it is due: new material, the same algorithm
    ([rotating a key](#rotating-a-key)).
11. **When a recipe changes its algorithm or its length**, the program
    migrates the key: a new key takes the name
    ([replacing a key](#replacing-a-key)); then it re-encrypts what the
    old key encrypted
    ([re-encrypting](#re-encrypting-what-the-old-key-encrypted)), and
    signs with two keys while verifiers learn the new algorithm
    ([two signatures](#two-signatures)). A deadline is a later version of
    the policy, which refuses what the earlier one reported
    ([a sample](agility/samples/07-migration.yaml)).

The library starts nothing by itself in steps 9 to 11: the program calls
each, when it decides ([what it is not](#what-it-is-not)).

## How it is applied

A **guard** holds a policy and a mode, and gives the client a
[request hook](request-hook.md): every request the client sends, single or
in a batch, from the synchronous or the asynchronous client, from every
client of a pool, goes through the policy before it leaves.

| Mode | What happens |
|---|---|
| Enforce | What the policy refuses is not sent: the call fails with the error *Refused*, whose message names the policy, the rule and why. Fields the policy fills in are added. |
| Warn | Everything is sent as the program wrote it, and what the policy would have refused or filled in is reported, every rule of it: to try a policy before enforcing it. |
| Off | Nothing: for a program that turns the layer on and off from its own configuration. |

The default mode is Off ([decision 0036](decisions/0036-crypto-agility-a-package-of-its-own.md)),
but making a guard asks for one all the same, so that a program says what
it is for.
What the policy does is logged under the target `kmipkit::agility`, which
starts with `kmipkit` like [the library's own lines](configuration.md#the-librarys-logs),
and given to a function of the program's, if it gives one. A rule that
warns is reported in Warn and Enforce modes; Off reports nothing.

A new policy can be put in force while the program runs; the requests sent
from then on follow it, and a request already on its way finishes under the
one it started with.

### Which policies each object was made under

The guard writes in each object made under its policies which ones they
were, in which version and serial, and, for a key made by recipe, which
recipe: an attribute of the object, so that it stays with it on the
server. By default it is *Application Specific Information*, the attribute
KMIP has for what an application attaches to an object, with its own
namespace, `kmipkit-agility`, and a short JSON text written the same way
every time:

```json
{"policies":[{"name":"base","version":"4f0c9a1e22b7d310","serial":3},{"name":"payments","version":"26cb2313bcb69d98","serial":7}],"recipe":"payments-dek"}
```

The version is the first 16 digits of the SHA-256 of the policy's file:
the central server names a version `<name>-<those digits>` in its history.
A *Locate* with that namespace and that text finds every object made under
the same versions the same way: a key made by recipe says the recipe too,
so its text is not that of an object made through the hook.

- **What it names.** The policies of the set, not the program's local
  floor. A policy signed again with the same text is not a new version for
  a store that already has it (the rules are the same), so its guards keep
  marking the version they took, while a program that starts afterwards
  marks the new file's digits: the server's history keeps both.

- **When.** In Enforce mode, in every request that makes an object
  (*Create*, *Create Key Pair*, in its common attributes, *Register*,
  *Derive Key*, *Re-key*, *Re-key Key Pair*, *Import*) and has attributes;
  in Warn mode, never, because the policies were not applied. A key made
  by recipe is marked in any mode: it was made as the recipe says. Never
  in a *Locate*, which it would narrow.
- **Never over the program's.** A request that has a mark already, in any of
  its lists of attributes, keeps it. In each of its places, a text is a mark only
  if it is exactly the JSON object above: another one, also with this namespace, is
  the program's. Rules do not see the mark: a rule on
  *Application Specific Information* applies to the program's only.
- **Not marked when the program wrote the attribute.** A request that
  makes an object with an *Application Specific Information* of the
  program's own, or, with the mark in a *Vendor
  Attribute*, a vendor attribute of its own, is sent unmarked: a request
  hook may add fields, never a second one of a field the program wrote,
  and KMIPKit refuses a hook that does. It is neither refused nor
  changed, and the guard reports a finding of kind `NotMarked` that says
  why.
- **Elsewhere, or off.** For a server that refuses the attribute, the mark
  can go in a *Vendor Attribute* (`kmipkit`, `agility-policy`), in the
  *Description* (only if the request has none), or nowhere. The creation
  fails with the server's error otherwise: nothing is retried without it.

| Server | The default |
|---|---|
| Eviden KMS (formerly Cosmian KMS) 5.30.0 | Works: written by *Create*, *Create Key Pair* (on both keys) and *Register*, read back, found by *Locate*, and given by *Re-key* to the new key (2026-12-13). The [examples of every language](#the-same-examples-in-every-language) run against it every night ([`agility-examples.sh`](../verifications/tests/examples/cosmian-agility-examples.sh)). But it refuses **two** instances in one request (`duplicate field`), which KMIP allows. The guard never sends two: a program that writes its own gets no mark (see above), and a policy cannot `fill` one. |
| Utimaco ESKM 8.54.9 | Works: written by the guard, read back, found by *Locate*, kept by *Register* and given by *Re-key* to the new key, in KMIP 2.0, 2.1 and 3.0 ([2026-12-16](interop/utimaco-eskm-8.54.9.md#18-crypto-agility-changing-keys-and-algorithms)). It takes two instances in one request. |

## Keys by name, rotation and the inventory

The calls are in the page of each language
([Rust](rust/agility.md#keys-by-name-rotation-and-the-inventory),
[C](c/agility.md#keys-by-name-rotation-and-the-inventory),
[Java](java/agility.md#keys-by-name-rotation-and-the-inventory),
[C#](csharp/agility.md#keys-by-name-rotation-and-the-inventory),
[C++](cpp/agility.md#keys-by-name-rotation-and-the-inventory),
[Python](python/agility.md#keys-by-name-rotation-and-the-inventory),
[Go](go/agility.md#keys-by-name-rotation-and-the-inventory),
[Node.js](node/agility.md#keys-by-name-rotation-and-the-inventory)),
and why they are so in
[decision 0039](decisions/0039-keys-by-name-rotation-inventory.md).

### The key in use, by its name

A program asks for a key by its *Name*, and gets the identifier of the one
that is *Active*. If none is, or more than one is, that is an error: the
library does not choose. The two keys of a pair have a name each.

From 1.6.0 on, it is an error too if the server may have another key with the name that
it does not give. One that says how many it found (*Located Items*) is asked once; one that does
not, a second time, for those after the first (*Offset Items*). If it gives the same key
again, nothing says that it is the only one: use its identifier with such a server.

A key just made is *Pre-Active*: the program activates it (*Activate*),
each key of a pair, before it is found by name. Nothing is remembered: a
program that asks again after a rotation gets the new key.

**Keep the identifier of the key with the data it encrypts**, not its name.
After a rotation the name leads to the new key, and the old data needs the
old one.

### Rotating a key

A rotation gives the key new material: a *Re-key*, or a *Re-key Key Pair*.
The server makes a new key with the same attributes and moves the name to
it in one step.

- Before the *Re-key* is sent, the key in use is compared with the recipe. If
  its type, algorithm, length or usage mask is another, the rotation is
  refused and the error says both values: *Re-key* does not change them. So
  it is if the server does not say one of them. And, from 1.6.0 on, if the recipe
  says `Sensitive: true` or `Extractable: false` and the server says that the key is
  not so, or says it in a way that cannot be read: the new one could leave the server too. The way out is a
  [migration](#replacing-a-key), which makes a new key by the recipe.
- If its mark names another recipe, the rotation is refused too. A key
  without a mark, or whose mark names no recipe, is compared only by its
  attributes. So keep the name of a recipe while there are keys made by it.
- *Re-key* gives the new key the *Protect Stop Date* and the *Deactivation
  Date* of the old one. If one has passed, the new key could not protect
  data, and the rotation is refused. The way out is a new key, made by the
  recipe.
- The new key ends *Active*, so the next program that asks by name uses it.
- The old key is left as the server leaves it. The library destroys and
  revokes nothing. KMIP leaves it as it was; Eviden KMS 5.30.0 deactivates
  it at once, and it still decrypts.
- The [mark](#which-policies-each-object-was-made-under) is written again
  on the new key, with the policies in force now.
- The answer has the identifiers of both keys, the state of each as read
  afterwards, and the problems. Once the server has made the new key the
  rotation does not fail: if something is not as it should be, the answer
  says what, with the identifier of the new key. **Look at the problems.**

Each problem has a kind and a text:

| The problem | What the program does |
|---|---|
| A new key does not have the name | Another program rotated the key first, or the server does not move names. Ask for the key by name, and use that one; nothing uses the new key. |
| A new key is not *Active* | Activate it, by the identifier in the answer. |
| The dates | The new key cannot protect data, or stops before its next rotation. Make a new key. |
| A new key is not as the recipe says | The server made another key than the one it replaces, or answered with that one. The library neither activated nor marked it. Do not use it, and look at the server: the name may lead to it. |
| A replaced key is not *Active*, with an *Offset* | Nothing protects data until the offset passes. |
| The mark was not written | The key is in use; the inventory says it was made under other policies. |
| Something could not be read | It may be right or not. Look at the key. |

Two cases stay open. If *Re-key* itself fails, and not because the server or
the request hook refused it, nobody knows whether it was done: the connection
was lost, the time ran out, or the answer says it is pending or cannot be
read. Before trying again, ask for the key by name and compare the
identifier. And if the program stops between
*Re-key* and *Activate*, on a server that leaves the new key *Pre-Active*,
no *Active* key has the name: the error of asking by name has the identifier
of the new key, and the program activates it. The library does not do it by
itself there, since a key that waits for its *Offset* looks the same.

**An overlap.** With an *Offset*, in seconds, the new key becomes *Active*
only when it passes. The name moves at once all the same, so until then no
*Active* key has the name, and asking by name is an error: go on with the
identifier of the old key. Eviden KMS 5.30.0 deactivates the old key at
once even so, which leaves **no key that encrypts** until the offset passes.
Do not use an offset there. The answer says it as a problem.

**When it is due.** A recipe may say
[`rotate_every`](agility/policy-format.md#recipes) (`90 days`),
and the program asks to rotate the key if it is due. The age counts from the
later of the key's *Initial Date* and *Activation Date*, which the server
says, to the clock of the program's machine: a wrong clock rotates early or
late. A recipe without `rotate_every` means never due. If the server does
not say the dates, or one is more than five minutes in the future, that is an
error and nothing is rotated.

**Rotate from one place.** KMIP has no "re-key only if nobody did": two
programs that rotate the same key at the same time may both do it. No key is
lost, but one of the two new keys has no name, and its program is told so as
a problem. The library starts no
thread for it: call it from one program, or one scheduled task.

**One address may lead to several servers**, and an identifier may be another key in each. So, with a client, what
changes a key goes only on the connection where it was looked at. If that connection is lost before, the key is looked at
again on the next one, a few times, and if it goes on so nothing is replaced. A new key that is still to be activated is
read again too, and it is activated there only if it is the one that was made. A migration does the same, and says what
is left to do.

- **A server that closes the connection after each answer** needs a client with
  [a connection for each request](adding-a-server.md): with the connection that is kept by default nothing is changed
  there. With one for each request the library cannot know that two of them lead to one server, so the address has to
  lead always to the same one, or to servers with the same keys.
- **In the languages other than Rust**, what changes a key goes where the request before it was answered, but what is only
  read may go on another connection: of a pair, or of the two keys of a migration, it is the last one read that is
  known to be there.
- **An asynchronous pool** (not the asynchronous client of Rust) may send each request on another of its connections: all
  of them have to lead to servers with the same keys.

### The inventory

The inventory lists the keys the client can see: symmetric keys, private and
public keys, and secret data. It only reads. Of each key it says:

| What | Values |
|---|---|
| Which policies it was made under, from its mark | Those in force; others (another version, usually older, or another set of policies); none, if it has no mark; unknown, if the mark cannot be read. |
| Whether the rules would allow it to be made today | Allowed; refused, by which rule and why; unknown, and what was missing, or that no policy is in force. |
| Whether it resists a quantum computer (from 1.2.0 on, 1.1.0 of Rust, C and Go) | Yes, no, or unknown, from its algorithm and length only. A key of a symmetric cipher (AES, ChaCha20, Camellia, ARIA...) of 128 bits or more does; DES and Triple DES keys do not. RSA, DSA, Diffie-Hellman and elliptic curve keys never do. ML-KEM, ML-DSA, SLH-DSA and XMSS keys do, and so do the hybrids of ML-KEM with a curve. This is how NIST reads it: AES-128 defines its security category 1. The NSA's CNSA 2.0 asks for 256 bits: whoever follows it says so in a policy ([a rule](agility/policy-format.md) of *Cryptographic Length* with `allow: {at_least: 256}`), and `today` then tells the shorter keys. Any other algorithm, or one the server did not say, is unknown: it is never guessed. |
| Whether it is due to rotate | Yes; no; or not known. Only an *Active* key with a name is due, and a public key never is: it rotates with its private key. A key a rotation would refuse is not due, however old: one that is not what its recipe says now needs a new key, not a rotation. Of a pair only the private key is looked at here; the rotation looks at both. Not known too if its mark names no policy in force, in any version, that has its recipe. So a policy that changes its name no longer finds its old keys here; a program still rotates or migrates them by their name and a recipe. |

The rules are the same engine that judges a request: the key is put as the
*Create*, or the *Create Key Pair*, that would make it. What the server did
not say is never taken for right: the answer is then "unknown". That is so
for what KMIP says every key has (*Extractable*, *Sensitive*, the usage mask)
and for the curve of an elliptic curve key. So is a rule on a field only a
request has (*Protection Storage Masks*), since a key does not show whether
it was there. Some things to know when reading it:

- The `fill` rules are run too: a rule that requires a field another one
  fills in does not refuse the key, although the key does not have it.
- A rule limited by `when` to a field that the key does not have (*Block Cipher Mode*, of a
  key without *Cryptographic Parameters*) is not about that key.
- A rule limited by `names` looks at the names the key has. It does not apply
  to a replaced key, which has none, nor to the public key of a pair, unless
  a name of the rule is also its own (`orders-*`, or `orders-public`).
- A new version of a policy, even with one comment changed, turns the keys
  made before into "made under others". That alone is no reason to rotate.

A key that cannot be read is listed with its error, and the others go on; if
the connection is lost half way, or the client closed, each key left has that
error. The
inventory says it is not complete if it got fewer keys than the server says
it has, or the same page again and again. A key others destroy between two
pages may hide another: on a server that does not say how many keys it has,
that is not seen. Archived keys are not listed. A large server takes one
request for each key. More than 1,048,576 objects of one type are an error
(from 1.3.0 on, 1.2.0 of Rust, C and Go), since a server that gives others with each page would never end;
and so are more than 256 MiB of identifiers, or of names and the rest of what is
listed (from 1.6.0 on). The same holds for the list of certificates.

**An inventory, or the list of certificates, takes an hour at most** unless the program
gives it another time limit (from 1.6.0 on). In an hour a server that answers in
10 ms gives 360,000 keys, and one far away that takes 50 ms, 72,000; an Eviden KMS on
the same machine gave some 300 each second, a million in an hour. The limit is looked at
before each request, and the one under way has the time limits of the client. If the server has not ended its list by
then, it is an error of the kind `InvalidResponse` that says so. If it has, the keys
that were not read yet are listed with that error, as when the connection is lost,
and they are not asked for: look at the `error` of each.

From 1.2.0 on (1.1.0 of Rust, C and Go), an inventory can be written out in
two formats, for a spreadsheet or for tools that read a bill of materials:

- **CSV** (RFC 4180): a header, then one row per key, with the columns
  `unique_identifier`, `object_type`, `names` (joined by `;`), `state`,
  `algorithm`, `length`, `quantum_safe`, `made_under`, `recipe`, `today`,
  `why`, `due` and `error`. Rows end with CRLF. A cell that a spreadsheet would
  run as a formula (it starts with `=`, `+`, `-` or `@`) gets a `'` in front; from
  1.6.0 on also after blanks, in full width, and in each part of a cell after a `;`,
  a tab or the end of a line, which some spreadsheets take for the next cell.
  `made_under` is `in-force`, `other`, `unmarked` or `unknown`. An inventory
  that is not complete looks like any other here: ask the inventory itself,
  or write the CBOM, which says it.
- **CBOM**: a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/)
  document in JSON. Each key is a `cryptographic-asset` component of type
  `related-crypto-material`, with its type, state, size and a reference to
  its algorithm. Each algorithm is also a component. The rest of what the
  inventory says is kept in properties named `kmipkit:quantum-safe`,
  `kmipkit:made-under`, `kmipkit:rules-today`, `kmipkit:due`,
  `kmipkit:state` (KMIP's state: CycloneDX has none for *Destroyed
  Compromised*, whose component says `compromised`), `kmipkit:recipe` and
  `kmipkit:error`. `kmipkit:complete` in the metadata says whether every key
  was listed.

Both are written by the library from the inventory already read: no new
request is sent.

#### The certificates in the CBOM

Certificates have a list of their own, with the date each one ends, and are
renewed in another way: [Certificates](certificates.md), which says from which version.
From 1.4.0 on (1.3.0 of Rust, C and Go) the CBOM can have them too. The program
reads the list and gives it to the inventory, which writes both; if it does not, the
CBOM has the keys only, as before:

| Language | The CBOM with the certificates | The inventory without policies |
|---|---|---|
| The command line | `--format cbom --certificates` | [`kmipkit inventory`](cli/policy.md#kmipkit-inventory) |
| [Rust](rust/agility.md#what-is-in-the-kms-without-policies) | `Inventory::cbom_with` | `inventory`, `inventory_async` |
| [C](c/agility.md#what-is-in-the-kms-without-policies) | `kmip_agility_inventory_cbom` | `kmip_agility_inventory_without_policies` |
| [Java](java/agility.md#what-is-in-the-kms-without-policies) | `Inventory.cbom(certificates)` | `Inventory.read` |
| [C#](csharp/agility.md#what-is-in-the-kms-without-policies) | `Inventory.Cbom(certificates)` | `Inventory.Read` |
| [C++](cpp/agility.md#what-is-in-the-kms-without-policies) | `Inventory::cbom(certificates)` | `inventory` |
| [Python](python/agility.md#what-is-in-the-kms-without-policies) | `Inventory.cbom(certificates)` | `inventory` |
| [Go](go/agility.md#what-is-in-the-kms-without-policies) | `Inventory.CBOMWith` | `ReadInventory` |
| [Node.js](node/agility.md#what-is-in-the-kms-without-policies) | `Inventory.cbom(certificates)` | `inventory` |

Each certificate is a `cryptographic-asset` of type `certificate`:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "certificate:5b2e90",
  "name": "web",
  "cryptoProperties": {
    "assetType": "certificate",
    "certificateProperties": {
      "certificateFormat": "X.509",
      "subjectName": "CN=web.example.com, O=Example",
      "issuerName": "CN=Example CA",
      "notValidBefore": "2026-01-01T09:30:00Z",
      "notValidAfter": "2027-01-01T09:30:00Z",
      "signatureAlgorithmRef": "algorithm:sha256WithRSAEncryption",
      "subjectPublicKeyRef": "key:88c1d4"
    }
  },
  "properties": [
    { "name": "kmipkit:state", "value": "Active" },
    { "name": "kmipkit:serial-number", "value": "1234" },
    { "name": "kmipkit:alternative-name", "value": "DNS:web.example.com" }
  ]
}
```

- `subjectPublicKeyRef` is the public key of the server the certificate is
  linked to. If it has no such link, or the inventory has not got that key, the key
  is a component of its own, `certificate-key:` and the identifier of the
  certificate, with the algorithm and the size the certificate says and whether it
  resists a quantum computer; and `kmipkit:public-key` is the link, if there is one.
- The algorithm of the signature has its name in OpenSSL. It is that of the
  authority's key, not of the certificate's.
- `kmipkit:alternative-name` is there once for each name, and
  `kmipkit:replaced-by` is the certificate that replaces it.
- One that could not be read, or is not X.509, has `kmipkit:error`, which says
  why, and only what is known.
- `kmipkit:complete` is `true` only if every key and every certificate was listed.
- Whether it ends soon is not there: it depends on the day somebody asks. The
  date is.

The document follows the schema of CycloneDX 1.6 as we read it; the tests of the
repository do not validate it against the schema.

#### Without policies

A program that has no policies can make the inventory too, from 1.4.0 on (1.3.0 of
Rust, C and Go), with a client and no guard: to know what is in the KMS, or to
write the CBOM. Of each key it says its type, names, state, algorithm and length,
and whether it resists a quantum computer. **It says nothing of the policies**: not
that a key is allowed, nor that it is not due. In the answer those fields say that it
was not asked; the CBOM has not got them, and in the CSV, whose columns are always the
same, they are empty.

It asks for fewer attributes, and the rest is as above: every page, one request for each
key, and a key that cannot be read is listed with its error. That error also says
if the server gave one of those attributes in a way that cannot be read (`its State
cannot be read`): a key whose state is not known may be a compromised one.

#### From the terminal

The command line [`kmipkit`](cli.md) (from 1.1.0 on) runs the same checks
with no program to write: `policy validate` offline, `policy check` against
the KMS, `policy inventory` (exit status 3 when a key breaks the policies;
[`kmipkit inventory`](cli/policy.md#kmipkit-inventory) is the one without policies)
and `policy rotate` of the keys that are due; `--policy` makes what any of
its commands creates follow the policies.

```bash
kmipkit policy validate policies/
kmipkit policy inventory policies/ --json
kmipkit policy inventory policies/ --format cbom --certificates > cbom.json
kmipkit policy rotate policies/ --dry-run
kmipkit key create --policy policies/ --recipe payments-dek --name payments --activate
```

### A task a request at a time

A rotation, an inventory, a migration and the other tasks are several requests, and each one depends on
the answer to the one before. The calls above send them with your client, or with your asynchronous
pool. A program that has to send them its own way (in a queue that others fill too, a few each second, the
next one tomorrow) asks for them one at a time: the task says the next request, the program sends it and
gives its answer, until there are no more. The requests and the result are those of the call.

1. Ask for what comes next. It is one request, or several that go in **one message** (a batch): they
   decrypt and encrypt again, and one names the output of the other, so that the plaintext does not
   leave the server. Those that say so go with *Ephemeral*.
2. Send it with a client whose hook is the guard, as always, and of the KMIP version you said when you
   began. Send a request that changes a key on the connection where the ones before it were answered: the library
   cannot see to it here, and another connection may lead to another server.
3. Give the answer, or why there is none. **Give every failure**: some requests have to be
   refused (a tag that is not right, to know that the server looks at it), and once the server made a new
   key a failure does not end the task: the result has the new key, with what was left to do.
4. When there is nothing more, ask for the result.

A task that is not run to its end is closed. If the server had already made a new key, the result
has it, as when the call is cancelled. The task lives in the memory of the program: if the program ends in the
middle, begin again. A rotation that was cut is seen by looking for the key by its name. A migration that was cut stays as it
is until the program begins it again, and then goes on with the [new key it had made](#replacing-a-key), if it can.

The requests may have a plaintext: do not log them, nor write them to a disk.

How, in [Rust](rust/agility.md#a-task-a-request-at-a-time), [C](c/agility.md#keys-by-name-rotation-and-the-inventory),
[Java](java/agility.md#a-request-at-a-time), [C#](csharp/agility.md#a-request-at-a-time),
[C++](cpp/agility.md#a-request-at-a-time), [Python](python/agility.md#a-request-at-a-time),
[Go](go/agility.md#a-request-at-a-time) and [Node.js](node/agility.md#a-request-at-a-time).

## Another algorithm: migration

In [Rust](rust/agility.md#migration-re-encryption-and-two-signatures),
[C](c/agility.md#migration-re-encryption-and-two-signatures),
[Java](java/agility.md#migration-re-encryption-and-two-signatures),
[C#](csharp/agility.md#migration-re-encryption-and-two-signatures),
[C++](cpp/agility.md#migration-re-encryption-and-two-signatures),
[Python](python/agility.md#migration-re-encryption-and-two-signatures),
[Go](go/agility.md#migration-re-encryption-and-two-signatures) and
[Node.js](node/agility.md#migration-re-encryption-and-two-signatures). Why it is so:
[decision 0040](decisions/0040-migration-and-dual-signatures.md).

This migration stays in one server: a new key takes the place of an old one, and the data
is moved to it. Moving the keys themselves to another server, with no new key and
no data touched, is [a transfer](transfer.md).

### Replacing a key

A rotation does not change the algorithm of a key, nor its length. When the
recipe changes, a migration replaces the key:

1. It makes a new key by the recipe, with the name of the key and
   `-migrating`, links it to the old one both ways and activates it.
2. It reads both keys again, and [tries a new pair that signs](#the-trial-of-a-new-pair). If
   anything is not as it should be, it stops, and the old key is still the one in use.
3. It takes the name from the old key and gives it to the new one.

> [!WARNING]
> **The old key has the data: do not destroy it** while anything is under it. The migration
> does not touch the data, nor destroys, revokes or deactivates the old key.

If the key is what the recipe says already, nothing is done. Of a pair, both
keys are looked at, and both are replaced: each has to lead to the other by
its link, which in KMIP 3.0 may say the *Name* of the other in place of its identifier. An
object of another type, or a key whose mark names
another recipe in force, is refused.

**Look at the problems of the answer**, as after a rotation. Once there is a
new key, the migration does not fail: it says here what went wrong. The kinds
are the same, and four more, the last ones:

| The problem | What the program does |
|---|---|
| A new key does not have the name | The migration stopped: the text says why, and which key has the name. Migrate again: it goes on with the same key, if the policies still let that name have such a key. |
| A new key is not as the recipe says | The server made another key than it was asked for. Nothing uses it. |
| The keys are not linked | The server did not keep the link, or another program rotated or migrated the key. Ask for the key by name. |
| The replaced key has other names | They still lead to the old key. Move them if a program asks by them. |
| The new pair was not tried (from 2.0.0 on) | A request of the trial failed: the text says which and why. If the program may not sign, turn the trial off. Otherwise migrate again. |
| The trial had a wrong answer (from 2.0.0 on) | The server does not verify what the new pair signs, or takes any signature for good. Do not use the pair on that server. |

Things to know:

- **For a moment no key has the name**: KMIP moves a name in two requests.
  A program that asks by name then gets the error that there is none, and
  tries again. One that keeps identifiers does not notice. If the program
  stops just there, or an asynchronous call is dropped there (a timeout), no
  key has the name **until somebody migrates again**.
- **Who has the name is read each time**, whatever the server answered. If
  the new key did not get it, the old one gets it back.
- **Calling it again is safe.** It goes on only with a key that is proved to
  be the replacement: what the recipe says now, and linked both ways. If not,
  it changes nothing and fails as *unfinished*. That happens if the
  connection was lost before both keys were linked, or if the recipe changed
  or went back before the end. Of a pair, the public key is looked at too.
- **Unfinished has the keys apart**: the one with the name, the old one and
  the new one. **The old one has the data: never destroy it.** If the recipe
  changed, put the one of the new key back and migrate again. If not, and no
  other program is at it, look at whether something was encrypted or signed
  with the new key. If nothing was, take it away, with the links to it; if no
  key has the name, give it back to the old one; and migrate again.
- **A rule on the names.** The new key is asked for as `<name>-migrating`, so
  a policy that allows only some exact names refuses it before it is made.
  Allow `<name>*`. The rules are asked about the final name too, so one that
  warns may be reported twice, once for each name.
- **A server that does not delete a name.** If *Delete Attribute* does not
  take the name from the old key, *Modify Attribute* changes it to
  `<name>-replaced-<identifier>`. Utimaco ESKM 8.54.9 needs it, by
  [what was measured on it](interop/utimaco-eskm-8.54.9.md#check-1-delete-attribute).
  The migration was run on it on 2026-12-16, in KMIP 2.0, 2.1 and 3.0.
- **The old key is left *Active***, without the name. What it
  encrypted needs it. Nothing is destroyed, revoked or deactivated.
- **Migrate from one place**, as with a rotation. Two programs at once do not
  lose the key, but one of them is told to stop, or both: then the old key
  is still in use, and the next call says which keys there are.

#### What it would do

From 2.0.0 on, `plan_migration` (`planMigration`, `PlanMigration`) says what the migration of a key would do, or that
there is nothing to do. It only looks for the keys and reads them: it changes nothing. It has:

- both keys, or both pairs: the algorithm, the length, the usage and the state of each;
- whether an earlier migration is gone on with, and with which key;
- the certificate of the old public key, by its *Certificate Link*. It is not of the new one: ask for
  another;
- the usages of the old key that the new one does not have. An RSA pair that signs and encrypts,
  replaced by one of ML-DSA, no longer encrypts, and one that signs certificates may no longer do it;
- whether the new pair will be tried.

What the server does not say is not known. It is advice: the migration looks at everything again. It
fails where the migration would before it makes a key, also if the policies refuse the new one. It does not
know what the server cannot make, nor what the program may not do: the server says that when it is asked for the
new key, and then nothing is left there.

#### The trial of a new pair

From 2.0.0 on, a new pair signs before it gets the name: a text of the library's own and 32 random bytes. The
server has to say that the signature is valid, and that it is not once one bit of the text changes. If not, the
migration stops there, and the old pair is still the one in use.

- **Only pairs of Ed25519, Ed448, ML-DSA and SLH-DSA**, which sign without parameters to choose, and whose
  usage is to sign and to verify. RSA and ECDSA are not tried.
- **The program needs to be allowed to *Sign* and *Signature Verify*.** One that is not turns the trial off:
  `trial(false)`, or its like in each language.
- A key with *Usage Limits* is not tried: it would spend one use.
- Nor is a pair that an earlier call began to give the name to. To stop there would leave
  the name of the public key on one pair and that of the private key on the other.
- A new pair that is not tried has a line in the log (*info*) that says why.

#### Only in a later version of KMIP

A recipe with an algorithm that the version of the connection does not have, as ML-DSA in KMIP 2.1, is
refused before anything is sent (from 2.0.0 on). Another attribute that it does not have is refused before
the key is made, and only if there is one to make.

### Re-encrypting what the old key encrypted

The program gives what it keeps (the data, the identifier of its key, the
IV, the tag, the additional data and the parameters) and gets the same under
the key in use. The library does not know where the data is: the program
goes through it, and the inventory says which keys are old.

**The plaintext stays in the server** by default: *Decrypt* and *Encrypt* go
in one message, and the server gives only the second answer. A server may
not do it: PQCToday KMIP 0.17.0 does not
([P32](interop/pqctoday-kmip-0.17.0.md#p32-ephemeral-is-not-followed)), and
Eviden KMS 5.30.0 says it did and encrypts something else
([D27](interop/cosmian-kms-5.31.0.md#d27-data-naming-an-earlier-output-is-encrypted-as-bytes)). So each call first tries it with
random data and reads that back. If it is not the same, the call fails with
an error of its own kind, and the program's data was not sent. The message of
the program's data has the random data once more, in case another server
answers at the same address.

> [!WARNING]
> **Store the new data whole before you let go of the old**, and keep the old key while any
> data is under it. What was under a key that is destroyed never opens again.

**Or it comes to the program, if the program allows it**: it is decrypted,
encrypted again, decrypted once more and compared, and wiped. It is the only
way with Eviden KMS 5.30.0.

- What is given was opened by the server with the new key. If it could not
  be, the call fails, and the old data is as good as before.
- Additional data is kept, and needs a mode that authenticates: if the
  server gives no tag, or opens the new data with other additional data, it
  is an error.
- GCM, CCM, CTR, ChaCha20 and, from 1.6.0 on, OFB and CFB need an IV that is never used twice with a
  key. If the server does not give the one it used, it is an error: ask for *Random IV*
  in the parameters, and with GCM say the *IV Length*, in bits, and the *Tag Length*, in
  bytes, too, which KMIP demands.
- New data shorter than the old allows is an error.
- A mode that does not authenticate (CBC, CTR) decrypts to something also
  with a wrong IV, and nobody can tell. Give the data whole.
- **What the data says of its key and its parameters is not believed** (from 1.6.0 on), since the
  new data has a good tag whatever the old was. The data is decrypted only if its key is the
  one in use, or one it replaced, and it has a tag that the server checks (GCM, CCM,
  ChaCha20-Poly1305), of 12 bytes at least and, if the parameters of the data or the
  key's own say a *Tag Length*, of exactly that length. If neither the data nor its key says the
  mode, the server chooses it, and the tag has to be there: to say the mode yourself, give the
  old key with its parameters, as below. Other data is refused, and no
  *Decrypt* is sent. Which keys it replaced, the *Replaced Object Link* of each says, from the key in
  use back, up to 64 of them: a rotation and a migration write it.
- **Or the program says which old keys it accepts** (`old_keys`), each with the *Cryptographic
  Parameters* of its data: then the key and the parameters of the data have to be those of one of
  them, all the parameters, and the links are not looked at. It is what needs the data
  of a server that does not keep the links, or of a mode that does not authenticate (CBC,
  CTR). Write the list from what the program knows, and not from what it
  kept with the data, unless something else says that nobody changed it. If the mode
  authenticates, the tag has to be there all the same, as long as the *Tag Length* says: that
  of the parameters or, if they leave it out, the key's own.
- The parameters of the new data are the program's to say, or the key's own.
  They cannot be written in a recipe. What those of the program leave out,
  the server may take from the key's own: a rule that refuses what those say
  refuses it.
- Data already under the key in use is left alone if it was encrypted with the
  parameters asked for, or, if none are, with the key's own.

### Two signatures

While some verifiers do not know a new algorithm yet, a program signs with
two keys, of two recipes, and keeps both signatures, each with the
identifier of its public key.

Verifying asks for both by default. It can be told that one is enough, for a
verifier that knows only one of the algorithms: then whoever can forge one
can forge the whole.

| What is refused | Why |
|---|---|
| The same key, or the same signature, twice | It is one signature. |
| Two keys of the same algorithm and length | They may be the same key under two identifiers: the server does not say. |
| A key with an algorithm, length or curve the policies refuse now | Unless the program accepts it, for what was signed before. |
| A pair with a *Compromised* key, the private or the public | Anybody may have signed. *Revoke* changes one key of the pair, so the private one is looked for by the link of the public one. Nothing accepts it. |
| A public key whose private key the server does not say | Whether it is *Compromised* is not known. A program whose public keys were imported alone has to accept it, and to know by other means that the private key is safe. |
| Parameters the policies refuse (a weak hash) | They may come from whoever sent the signature. Unless the program accepts it, as with the key. |
| Parameters that do not say what a rule looks at | A rule on the hash cannot be applied to an RSA signature whose hash nobody says: the answer is "unknown". Unless the program accepts it. |
| Any key, if no policy is in force | Nothing says what is allowed. Unless the program accepts it. |
| What the server does not say | Unknown is not valid. |

**Whose the keys are, the program has to know.** Identifiers that come with
the document from somebody else prove nothing. Nor do the parameters: without
a rule on the hash, whoever sends them chooses it.

**How a rule on the parameters is applied.** A request names a key and no
more. Here the rules see also the type, the names, the algorithm and the
length of the real key, so `object_types`, `names` and `when` work. If the
signature has no parameters, they are the key's own: those of the public key and those of the
private one, which signed. The rules see:

- the *Hashing Algorithm* and the *Padding Method* that are written, and
  those in the name of the *Digital Signature Algorithm* (*SHA-1 with RSA
  Encryption*). If they contradict each other, both are looked at;
- for PSS, what KMIP says is used if nothing is written: MGF1, with SHA-1;
- nothing else. A field that the algorithm uses and nobody says is
  "unknown". So is the *Salt Length* of PSS, since servers differ.

So with a rule on the hash, **write the hash when signing with RSA or ECDSA**,
and keep it with the signature, as `sign_dual` does.

**Ed25519, Ed448, ML-DSA and SLH-DSA have no hash to choose**: it is part of
the algorithm. A rule on *Hashing Algorithm* does not apply to them, not even
`allow: [SHA-256]`, and neither does one on the padding. The program writes
no hash and does nothing else, and the signature counts. To refuse one of
them, write a rule on *Cryptographic Algorithm*. If somebody writes a hash all
the same, it is looked at. The variants that hash first have it in their name
(*Hash-ML-DSA-65-with-SHA512*); KMIP has no name for the hash of those with
SHAKE, so with a rule on the hash they are "unknown".

**Signing and re-encrypting follow the same rules**, if the guard enforces
its policies. `sign_dual` signs nothing if one of the two signatures would be
refused or "unknown" for how its private key signs, and says why. It looks at
both keys by the policies in force when it is called: a refresh meanwhile does
not mix two versions of them. `reencrypt`
does not encrypt with parameters, written or the key's own, that a rule
refuses; if nobody says the mode, it is not refused, as in any *Encrypt*. A
rule on what nobody says is for `require`: here it sees the real key too, so
with `when: {Cryptographic Algorithm: AES}` and `require: true` on *Block Cipher Mode*, a mode
that neither the parameters nor the key say is refused. If only the key says it, and other
parameters are given, the answer is "unknown". Neither uses a key with an algorithm, a length
or a curve that the rules would not let be made now, also if its recipe does not say it.

A rule limited to some names is about a key that has one. A migrated key has
none, so if the rule would refuse it with a name, the answer is "unknown".

A recipe in KMIP 2.0 and 2.1 cannot name ML-DSA, the post-quantum signature:
it is of 3.0. Until then, two signatures can be RSA and Ed25519.

## Where policies are kept: the store

A program does not have to read its policies itself. A **store** reads them
from a **source**, keeps them up to date, and puts each new version in force
in the guards it gives. A store holds a **set**: every policy its source
gives the program, all applied at once
([decision 0037](decisions/0037-the-central-server-who-gets-what.md)):

- **Rules**: a request must pass the rules of every policy of the set. No
  policy can loosen another; each refusal and warning names its policy.
- **Recipes**: those of every policy. Two policies with a recipe of the
  same name do not go together, nor a recipe that a rule of another policy
  refuses: the version that brings it is not put in force.
- **Fields filled in**: by the policies in the order of their names, and
  the first that fills a field wins. Name them to order them (`00-base`,
  `50-payments`).
- **Deprecated**: a version that says `deprecated: true` takes the policy
  out of the set: its rules no longer apply and its recipes are gone. The
  store keeps its name and serial, so an older version cannot bring it
  back if it is signed. A later version without the mark restores it. A
  deprecated policy given to a guard by hand is not applied either; put
  under a floor first (`under`), it leaves the floor in force.
- **Taken away**: a policy a central server no longer gives the program is
  no longer applied. With signatures, only a signed deprecation takes one
  away: the store keeps it and reports it, and, if it remembers its
  serials, a restart does not drop it either. From a folder, a file
  removed, a folder emptied, or a file that cannot be read takes nothing
  away: it is reported, and the version in force stays. To take a policy
  away, deprecate it.

Where a store reads its set:

| Source | A policy is | Its fingerprint |
|---|---|---|
| A folder: every policy in it | the file of it that says `name:` the policy's name, whatever the file is called (`*.yaml` or `*.yml`) | the SHA-256 of the file |
| A KMIP server, the KMS itself: the policies the program names | the *Opaque Object* whose *Name* is the policy's name, its value the policy's text | its *Unique Identifier* and its *Digest*; its *Last Change Date* if it has no *Digest*; the SHA-256 of its value if it has neither |
| [The central server](agility/central-server.md): every policy it gives the program, as its [`clients.yaml`](agility/clients-format.md) says | as on a KMIP server | as on a KMIP server |

A policy is named by the `name:` inside it. In a folder the file may be
called anything; two files that say the same name are an error, and
neither is read. On a KMIP server the object named `payments` holds
`name: payments`, or it is invalid; the program names at least one
policy, or a KMS's every *Opaque Object* would be read.

- **Refreshing.** Given an interval, the store refreshes on a thread of its
  own; without one, the program calls *refresh* when it wants. Each refresh
  compares fingerprints, and only a new version is checked and put in
  force. A file is read whole to compute its fingerprint. On a KMIP server,
  a refresh is one *Locate* (of an *Opaque Object* by name) and one *Get
  Attributes* per policy, and a *Get* when the fingerprint changed (or
  every time, on a server that keeps neither *Digest* nor *Last Change
  Date*; a *Digest* without its value counts as none). A new fingerprint
  with the same text, as when the server changed an attribute, is not a
  new version; with signatures, only if its signature is good too.
- **A new version is checked whole** before it is put in force. An invalid
  one is reported once, and the previous one stays. It is tried again when
  another policy of the set changes, since it may have been refused for that
  one: a recipe can move from one policy to another, whichever of the two
  versions comes first. Versions that only go together go in together. A
  request never sees half of a refresh: the guards get all it changed at once.
- **A local floor**, a policy of the program's own, is put under every
  policy of the store: its rules come first and always apply, so no policy
  from outside can lower it, and a policy whose recipes break it is
  invalid. Its rules are reported as `floor/<rule>`.
- **Signed policies**, optional: a store given one or more public keys
  accepts only policies signed with a matching private key (of any
  kind OpenSSL verifies with: Ed25519, ML-DSA, ECDSA, RSA...), wherever they come from. A version not signed, changed
  after it was signed, or not later than the one in force (its `serial`),
  is invalid: reported, and the previous one stays. The signature is the
  policy's last line ([its format](agility/policy-format.md#signed-policies)).
  Trusting two keys at once lets the signing key be changed.
- **A source gives at most 1,024 policies**, of 16 MiB in all (from 1.6.0 on), and a
  server at most ten minutes to read them: past that, the policies cannot be had. Of
  what a server pushes under a name it does not give, nothing is kept if it can
  never be put in force (not signed, say). Of why a version was refused, 4,096 bytes are kept.
- **When the policies cannot be had** (the folder or the server cannot be
  read, the folder holds none, two objects have one name, or the server says
  it found more objects than it gives, or gives the same ones again when it is
  asked for the next and does not say how many there are; from a
  folder, also a policy whose file is gone or cannot be read, or that two
  files say), the store keeps the last valid ones in force, by default, or
  refuses every request until they are back (the guards that enforce; one that
  only warns reports it and sends). Either way it is reported, when it starts and when it ends: never "no
  policy" silently. With a central server it starts when the connection is
  lost and the first attempt to open it again fails: a server that only
  restarts fast is not reported. It ends when a later attempt works, or a
  refresh.
- **What it does is reported** in the log, under the same target, and given
  to a function of the program's: a version applied, a version invalid, a
  file of the folder whose policy cannot be known (no valid `name`), a
  policy deprecated, withdrawn or kept, and the policies unavailable and
  available again. A function that panics is
  logged, and the store goes on.
- **To replace a policy kept in a folder**, write the new version to
  another file in the same folder, then rename it over the old one: a
  refresh that read a file being written could find half a policy, and
  half a policy can be a valid one with fewer rules. On Windows the rename
  can fail with "access denied" if it falls on the moment the store reads
  the file: whoever publishes tries again a moment later.
- **To replace a policy kept on a KMIP server**, remove the old object, then
  add the new one with the same name: names are unique on a server that
  follows KMIP. If the server says the name is still taken (*Non Unique Name
  Attribute*; KMIP lets it keep the attributes of what is destroyed), remove
  the *Name* with *Delete Attribute* before *Destroy*.
  A refresh in between finds no policy: it keeps the version in force, or refuses until the next refresh if told to. On a server that
  lets two objects have one name, the store reads neither, and reports it.
- **A guard is asked for once, then cloned.** Each request for one makes a
  guard of its own, kept up to date while the program holds it. The first
  reads the whole set, and fails if a policy of it cannot be had or put in
  force: a program does not start with part of its policies.
- **The store's own client must not go through the store's guards**: with
  "refuse", its own requests would be refused, and the policy would never
  come back.
- **How the store connects may change** while it lives: a function of the
  program says it for each connection, with the password, the certificate or
  the host of that moment. In Rust it makes the client; in the other languages
  it gives the options of one, without a trace or a request hook ([decision
  0079](decisions/0079-the-connection-of-a-store-is-asked-for.md)).
- **Closing the store** stops its refreshes; its guards keep what they
  have, and one refusing for want of a policy goes on refusing. A store that the
  program lets go without closing it goes on while one of its guards is in use.

The first time a guard asks for a policy, the store reads it then, and the
guard is not made if the policy cannot be had or is invalid.

## The central server

A small server that holds the policies of many programs and **pushes each
new version** to them, over standard KMIP: the program's store hands it its
turn (*Set Endpoint Role*), the server sends the policy (*Put*), and the
store answers whether it put it in force, or why not. The server keeps who
each program is (its certificate), whether it is connected, and what it
answered. It reads the policies from a folder of its own, checks each new
version before publishing it, and accepts none over the network.

> [!WARNING]
> **It concentrates power**: whoever controls it controls the cryptography of every program
> that listens. Sign the policies, with a key it does not hold, and give each program a floor.

- A program uses it as a source, `central`, instead of `kmip`: it reads the
  policies as from any KMIP server, and listens on a connection of its own.
  A lost connection is opened again after a wait that grows.
- It runs as a program, `kmipkit-agility-server`, or inside a Rust program.
- **Many trusted certificates can hold every connection.** The server limits the
  connections open in all, and those of one Common Name: 256 unless told
  otherwise, and 32 for all the clients without a line in `clients.yaml`,
  together (from 1.6.0 on). Whoever has certificates of its authority with
  enough names that have a line can still take them all, and the other programs
  get no new version meanwhile. Give it an authority of its own.

[How to run it, and what it does](agility/central-server.md).

## Can the KMS do it

Whoever writes a policy may not know whether each KMS can make the keys
its recipes ask for. A check says so before the policy is published: for
each recipe, *yes*, *no* or *unknown*, and why
([decision 0038](decisions/0038-the-central-server-asks-what-a-kms-can-do.md)).

- A program checks its own KMS with one call.
- A central server asks its programs, each of the KMSs it registered, with
  the command `kmipkit-agility-server check`
  ([how](agility/central-server.md#asking-what-the-kmss-can-do)).

| Answer | When |
|---|---|
| *no* | The server's *Query* does not list the operation or the kind of object; or the connection's version of KMIP does not have the algorithm; or the server refused such a key when [its product was verified](interop/README.md) |
| *yes* | Such a key was made when the product was verified, over the same version of KMIP |
| *unknown* | Anything else. KMIP has no way to ask a server which algorithms it has |

**It is only information.** The KMS is sent a *Query* and nothing else: no
trial key is made. The policy is not applied, and a policy published later
is applied whatever the check said: its author answers for it.

What it does not see:

- The kind of key, its algorithm and its length are compared, and nothing
  else: not the recipe's other attributes, nor the policy's rules.
- The version verified may not be the server's. The report says both.
- A *yes* may need the server's [profile](profiles.md): some keys were made
  only with it (🔧 in the tables of [its page](interop/README.md)). On
  Eviden KMS over JSON, a connection without the profile may be refused a
  key the check says *yes* to.
- An elliptic curve pair is *unknown*, unless the algorithm says the curve
  (Ed25519): a recipe cannot name a curve.
- Of the servers verified, only Eviden KMS is recognised by its *Query*.
  Utimaco's ESKM and the PQCToday server do not say what they are, and
  keytend-kmip-server and PyKMIP do not say their version, so their profiles do
  not identify them. What the *Query* does not settle is *unknown*.

A program that knows its server is PyKMIP or keytend-kmip-server can say it, with a
[profile](profiles/format.md) that it loads. For the versions of Utimaco's ESKM that have a
built-in profile it cannot: that profile has a setting, and another is refused. The profile has the product as the page of the server names it, and
the *Vendor Identification* that the server answers. For PyKMIP, from 1.6.1 on:

```yaml
format: 1
product: PyKMIP
identifies:
  vendor_identification: PyKMIP 0.11.0 Software Server
  version_from: server_version
versions: ["0.11.0"]
source: named by hand
settings: []
```

The check then compares with what was measured. With keytend-kmip-server, the
*Vendor Identification* is the name of the product, and the version `"0.10.0"`.

How, in [Rust](rust/agility.md#whether-a-kms-can-make-the-keys),
[C](c/agility.md#whether-a-kms-can-make-the-keys),
[Java](java/agility.md#whether-a-kms-can-make-the-keys),
[C#](csharp/agility.md#whether-a-kms-can-make-the-keys),
[C++](cpp/agility.md#whether-a-kms-can-make-the-keys),
[Python](python/agility.md#whether-a-kms-can-make-the-keys),
[Go](go/agility.md#whether-a-kms-can-make-the-keys) and
[Node.js](node/agility.md#whether-a-kms-can-make-the-keys). A program that
registers no KMS answers that it has none to check.

## The reports as JSON

A program that keeps the reports, or hands them to another one, has each as one JSON document. It is
the same in the eight languages, and [the C library](c/agility.md) gives nothing else. A later version
may add a field, and does not change one; the order of the fields says nothing. No document has the bytes of a cryptographic key, a password or a PIN. The texts of a
server and of a program are in them as they came: JSON has their control characters escaped, and
whoever shows them has to do it again.

| Report | What it is |
|---|---|
| `KmsReport` | [What a KMS can do of a policy](#can-the-kms-do-it) (from 1.6.0 on) |
| `CheckAnswer` | What a program answered to the check of a central server (from 1.6.0 on) |
| `ClientReport` | What a [central server](#the-central-server) knows of a connection (from 1.6.0 on) |
| `Inventory` | [The keys of a server](#the-inventory) |
| `CertificateInventory` | [Its certificates](certificates.md) |

It is `to_json()` in Rust, `json()` in Java, `Json` in C#, `json` in C++, Python and Node.js, and
`JSON` in Go, where the first one is a `KMSReport`. In Rust, and in the first three of Java, it is
written from the fields that the value has; elsewhere it is what the library gave, and in a value that
the program made it is empty or null. The
[CSV and the CBOM](#the-inventory) of an inventory that the program filtered have the keys that remain in it, in every language.

A `KmsReport`:

```json
{"kmip":"2.1","measured":{"product":"Cosmian KMS","version":"5.30.0"},"product":"KMS","recipes":[{"can":"no","recipe":"legacy","why":"the server does not say that it does Create"}],"server":null,"server_version":"5.30.0","vendor":"Cosmian"}
```

| Key | |
|---|---|
| `kmip` | The version of KMIP of the connection |
| `vendor`, `server`, `product`, `server_version` | What the server says it is, or null |
| `measured` | The product and the version that the recipes were compared with, or null |
| `recipes` | Of each recipe, in the order of the policy: its name, `can` (`yes`, `no` or `unknown`) and `why` |

A `CheckAnswer` has `cn`, `connection` (a number, or null), `trouble` (what `has_trouble` says) and
`outcome`: its `state` (`checked`, `no connections`, `invalid`, `unsupported`, `not connected`,
`no answer` or `failed`), with `connections` if it is `checked`, each a `KmsReport` with the `name` of
the connection, or the `name` and an `error`; and with `why` if it is `invalid` or `failed`.

A `ClientReport` has `number`, `identity`, `address` (or null), `connected`, `listening`, `policies`
(or null) and `deliveries`, each with `policy`, `object`, `answer` (`applied`, `refused`, `failed` or
`kept`) and `why` (or null).

The two inventories have `complete` and `keys`, or `certificates`; what is in each of them is
[in the header of the C library](../crates/kmipkit-agility-ffi/include/kmipkit_agility.h).

## In each language

| Language | Status | Page |
|---|---|---|
| Rust | Policies, recipes, rules, the guard, the store, signed policies, the central server, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: crate `kmipkit-agility` | [Crypto-agility in Rust](rust/agility.md) |
| C | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: library `kmipkit_agility_c`, next to the core's | [Crypto-agility in C](c/agility.md) |
| Java | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: package `io.github.kmipkit:kmipkit-agility`, on the C library | [Crypto-agility in Java](java/agility.md) |
| C# | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: NuGet package `KmipKit.Agility`, on the C library | [Crypto-agility in C#](csharp/agility.md) |
| C++ | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: package `kmipkit-agility-cpp` (`kmipkit::agility_cpp`), on the C library | [Crypto-agility in C++](cpp/agility.md) |
| Python | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: package `kmipkit-agility` (module `kmipkit_agility`), on the C library | [Crypto-agility in Python](python/agility.md) |
| Go | Policies, signatures, the guard, keys by recipe, the store, the central server and its commands, whether a KMS can make the keys, keys by name, rotation and the inventory, and migration, re-encryption and two signatures: module `github.com/garaguv/KMIPKit/bindings/go-agility`, on the C library | [Crypto-agility in Go](go/agility.md) |
| Node.js | The same as Python: package `kmipkit-agility`, on the C library | [Crypto-agility in Node.js](node/agility.md) |

The engine is written once, in Rust; the other languages reach it through a
C ABI of its own, as they reach the library.

### The same examples in every language

Each is a whole program. In the seven languages on the C library, the tests
of the package run it against the repository's test server; the nightly
run against Eviden KMS runs them in the eight:

| What it shows | Rust | C | Java | C# | C++ | Python | Go | Node.js |
|---|---|---|---|---|---|---|---|---|
| A policy, a key by recipe, a refusal | [`policy.rs`](../crates/kmipkit-agility/examples/policy.rs) | [`policy.c`](../crates/kmipkit-agility-ffi/examples/policy.c) | [`PolicyExample.java`](../bindings/java-agility/examples/PolicyExample.java) | [`PolicyExample.cs`](../bindings/csharp-agility/examples/PolicyExample.cs) | [`policy.cpp`](../bindings/cpp-agility/examples/policy.cpp) | [`policy.py`](../bindings/python-agility/examples/policy.py) | [`policy`](../bindings/go-agility/examples/policy/main.go) | [`policy.ts`](../bindings/node-agility/examples/policy.ts) |
| Warn, then Enforce, then another policy | [`policy_rollout.rs`](../crates/kmipkit-agility/examples/policy_rollout.rs) | [`policy_rollout.c`](../crates/kmipkit-agility-ffi/examples/policy_rollout.c) | [`PolicyRolloutExample.java`](../bindings/java-agility/examples/PolicyRolloutExample.java) | [`PolicyRolloutExample.cs`](../bindings/csharp-agility/examples/PolicyRolloutExample.cs) | [`policy_rollout.cpp`](../bindings/cpp-agility/examples/policy_rollout.cpp) | [`policy_rollout.py`](../bindings/python-agility/examples/policy_rollout.py) | [`policy_rollout`](../bindings/go-agility/examples/policy_rollout/main.go) | [`policy-rollout.ts`](../bindings/node-agility/examples/policy-rollout.ts) |
| Which policies each key was made under | [`policy_tag.rs`](../crates/kmipkit-agility/examples/policy_tag.rs) | [`policy_tag.c`](../crates/kmipkit-agility-ffi/examples/policy_tag.c) | [`PolicyTagExample.java`](../bindings/java-agility/examples/PolicyTagExample.java) | [`PolicyTagExample.cs`](../bindings/csharp-agility/examples/PolicyTagExample.cs) | [`policy_tag.cpp`](../bindings/cpp-agility/examples/policy_tag.cpp) | [`policy_tag.py`](../bindings/python-agility/examples/policy_tag.py) | [`policy_tag`](../bindings/go-agility/examples/policy_tag/main.go) | [`policy-tag.ts`](../bindings/node-agility/examples/policy-tag.ts) |
| One guard for an asynchronous pool | [`policy_async.rs`](../crates/kmipkit-agility/examples/policy_async.rs) | [`policy_async.c`](../crates/kmipkit-agility-ffi/examples/policy_async.c) | [`PolicyAsyncExample.java`](../bindings/java-agility/examples/PolicyAsyncExample.java) | [`PolicyAsyncExample.cs`](../bindings/csharp-agility/examples/PolicyAsyncExample.cs) | [`policy_async.cpp`](../bindings/cpp-agility/examples/policy_async.cpp) | [`policy_async.py`](../bindings/python-agility/examples/policy_async.py) | [`policy_async`](../bindings/go-agility/examples/policy_async/main.go) | [`policy-async.ts`](../bindings/node-agility/examples/policy-async.ts) |
| A folder, changed while the program runs | [`policy_store.rs`](../crates/kmipkit-agility/examples/policy_store.rs) | [`store.c`](../crates/kmipkit-agility-ffi/examples/store.c) | [`StoreExample.java`](../bindings/java-agility/examples/StoreExample.java) | [`StoreExample.cs`](../bindings/csharp-agility/examples/StoreExample.cs) | [`store.cpp`](../bindings/cpp-agility/examples/store.cpp) | [`store.py`](../bindings/python-agility/examples/store.py) | [`store`](../bindings/go-agility/examples/store/main.go) | [`store.ts`](../bindings/node-agility/examples/store.ts) |
| A policy kept on the KMS, and replaced | [`policy_from_kmip.rs`](../crates/kmipkit-agility/examples/policy_from_kmip.rs) | [`policy_from_kmip.c`](../crates/kmipkit-agility-ffi/examples/policy_from_kmip.c) | [`PolicyFromKmipExample.java`](../bindings/java-agility/examples/PolicyFromKmipExample.java) | [`PolicyFromKmipExample.cs`](../bindings/csharp-agility/examples/PolicyFromKmipExample.cs) | [`policy_from_kmip.cpp`](../bindings/cpp-agility/examples/policy_from_kmip.cpp) | [`policy_from_kmip.py`](../bindings/python-agility/examples/policy_from_kmip.py) | [`policy_from_kmip`](../bindings/go-agility/examples/policy_from_kmip/main.go) | [`policy-from-kmip.ts`](../bindings/node-agility/examples/policy-from-kmip.ts) |
| Signed policies, and no older version | [`policy_signed.rs`](../crates/kmipkit-agility/examples/policy_signed.rs) | [`policy_signed.c`](../crates/kmipkit-agility-ffi/examples/policy_signed.c) | [`PolicySignedExample.java`](../bindings/java-agility/examples/PolicySignedExample.java) | [`PolicySignedExample.cs`](../bindings/csharp-agility/examples/PolicySignedExample.cs) | [`policy_signed.cpp`](../bindings/cpp-agility/examples/policy_signed.cpp) | [`policy_signed.py`](../bindings/python-agility/examples/policy_signed.py) | [`policy_signed`](../bindings/go-agility/examples/policy_signed/main.go) | [`policy-signed.ts`](../bindings/node-agility/examples/policy-signed.ts) |
| A central server that pushes | [`policy_central.rs`](../crates/kmipkit-agility/examples/policy_central.rs) | [`central.c`](../crates/kmipkit-agility-ffi/examples/central.c) | [`CentralExample.java`](../bindings/java-agility/examples/CentralExample.java) | [`CentralExample.cs`](../bindings/csharp-agility/examples/CentralExample.cs) | [`central.cpp`](../bindings/cpp-agility/examples/central.cpp) | [`central.py`](../bindings/python-agility/examples/central.py) | [`central`](../bindings/go-agility/examples/central/main.go) | [`central.ts`](../bindings/node-agility/examples/central.ts) |
| Which policies each program is given | [`policy_targeting.rs`](../crates/kmipkit-agility/examples/policy_targeting.rs) | [`policy_targeting.c`](../crates/kmipkit-agility-ffi/examples/policy_targeting.c) | [`PolicyTargetingExample.java`](../bindings/java-agility/examples/PolicyTargetingExample.java) | [`PolicyTargetingExample.cs`](../bindings/csharp-agility/examples/PolicyTargetingExample.cs) | [`policy_targeting.cpp`](../bindings/cpp-agility/examples/policy_targeting.cpp) | [`policy_targeting.py`](../bindings/python-agility/examples/policy_targeting.py) | [`policy_targeting`](../bindings/go-agility/examples/policy_targeting/main.go) | [`policy-targeting.ts`](../bindings/node-agility/examples/policy-targeting.ts) |
| A policy deprecated, and restored | [`policy_deprecate.rs`](../crates/kmipkit-agility/examples/policy_deprecate.rs) | [`policy_deprecate.c`](../crates/kmipkit-agility-ffi/examples/policy_deprecate.c) | [`PolicyDeprecateExample.java`](../bindings/java-agility/examples/PolicyDeprecateExample.java) | [`PolicyDeprecateExample.cs`](../bindings/csharp-agility/examples/PolicyDeprecateExample.cs) | [`policy_deprecate.cpp`](../bindings/cpp-agility/examples/policy_deprecate.cpp) | [`policy_deprecate.py`](../bindings/python-agility/examples/policy_deprecate.py) | [`policy_deprecate`](../bindings/go-agility/examples/policy_deprecate/main.go) | [`policy-deprecate.ts`](../bindings/node-agility/examples/policy-deprecate.ts) |
| Whether the KMSs can make the keys | [`policy_check.rs`](../crates/kmipkit-agility/examples/policy_check.rs) | [`policy_check.c`](../crates/kmipkit-agility-ffi/examples/policy_check.c) | [`PolicyCheckExample.java`](../bindings/java-agility/examples/PolicyCheckExample.java) | [`PolicyCheckExample.cs`](../bindings/csharp-agility/examples/PolicyCheckExample.cs) | [`policy_check.cpp`](../bindings/cpp-agility/examples/policy_check.cpp) | [`policy_check.py`](../bindings/python-agility/examples/policy_check.py) | [`policy_check`](../bindings/go-agility/examples/policy_check/main.go) | [`policy-check.ts`](../bindings/node-agility/examples/policy-check.ts) |
| A key by name, rotation, the inventory | [`policy_rotate.rs`](../crates/kmipkit-agility/examples/policy_rotate.rs) | [`policy_rotate.c`](../crates/kmipkit-agility-ffi/examples/policy_rotate.c) | [`PolicyRotateExample.java`](../bindings/java-agility/examples/PolicyRotateExample.java) | [`PolicyRotateExample.cs`](../bindings/csharp-agility/examples/PolicyRotateExample.cs) | [`policy_rotate.cpp`](../bindings/cpp-agility/examples/policy_rotate.cpp) | [`policy_rotate.py`](../bindings/python-agility/examples/policy_rotate.py) | [`policy_rotate`](../bindings/go-agility/examples/policy_rotate/main.go) | [`policy-rotate.ts`](../bindings/node-agility/examples/policy-rotate.ts) |
| Migration, re-encryption, two signatures | [`policy_migrate.rs`](../crates/kmipkit-agility/examples/policy_migrate.rs) | [`policy_migrate.c`](../crates/kmipkit-agility-ffi/examples/policy_migrate.c) | [`PolicyMigrateExample.java`](../bindings/java-agility/examples/PolicyMigrateExample.java) | [`PolicyMigrateExample.cs`](../bindings/csharp-agility/examples/PolicyMigrateExample.cs) | [`policy_migrate.cpp`](../bindings/cpp-agility/examples/policy_migrate.cpp) | [`policy_migrate.py`](../bindings/python-agility/examples/policy_migrate.py) | [`policy_migrate`](../bindings/go-agility/examples/policy_migrate/main.go) | [`policy-migrate.ts`](../bindings/node-agility/examples/policy-migrate.ts) |
| The certificates that expire, and their renewal | [`certificate_expiry.rs`](../crates/kmipkit-agility/examples/certificate_expiry.rs) | [`certificate_expiry.c`](../crates/kmipkit-agility-ffi/examples/certificate_expiry.c) | [`CertificateExpiryExample.java`](../bindings/java-agility/examples/CertificateExpiryExample.java) | [`CertificateExpiryExample.cs`](../bindings/csharp-agility/examples/CertificateExpiryExample.cs) | [`certificate_expiry.cpp`](../bindings/cpp-agility/examples/certificate_expiry.cpp) | [`certificate_expiry.py`](../bindings/python-agility/examples/certificate_expiry.py) | [`certificate_expiry`](../bindings/go-agility/examples/certificate_expiry/main.go) | [`certificate-expiry.ts`](../bindings/node-agility/examples/certificate-expiry.ts) |
| What is in the KMS, as a CBOM and without policies | [`kms_cbom.rs`](../crates/kmipkit-agility/examples/kms_cbom.rs) | [`kms_cbom.c`](../crates/kmipkit-agility-ffi/examples/kms_cbom.c) | [`KmsCbomExample.java`](../bindings/java-agility/examples/KmsCbomExample.java) | [`KmsCbomExample.cs`](../bindings/csharp-agility/examples/KmsCbomExample.cs) | [`kms_cbom.cpp`](../bindings/cpp-agility/examples/kms_cbom.cpp) | [`kms_cbom.py`](../bindings/python-agility/examples/kms_cbom.py) | [`kms_cbom`](../bindings/go-agility/examples/kms_cbom/main.go) | [`kms-cbom.ts`](../bindings/node-agility/examples/kms-cbom.ts) |

## What it is not

A policy in the client is a guard rail for the program, not a security
boundary: a program can leave it out or turn it off, and only the server can
enforce anything. Rules see the request, not the object it uses: an
*Encrypt* names a key, not its algorithm, so a rule on the algorithm does
not see it there ([the scope](agility/policy-format.md#the-scope)).

What the library does not do:

- **It reads no calendar.** No rule has a date, and nothing changes on a
  day: a deadline is a new version of the policy, published then.
- **It rotates and migrates nothing by itself.** It starts no thread for
  it: the program calls `rotate_if_due` and `migrate`, from one place.
- **It destroys, revokes and deactivates no key.** Old keys are left as
  the server leaves them; what they encrypted needs them.
- **It does not know where the program's data is.** Re-encrypting is one
  call for each piece of data the program gives it.
- **It does not see the key a request uses.** Only two signatures and
  re-encrypting read the key and apply the rules to it.
- **It does not stop another program**, nor a request sent without the
  guard's hook, nor whoever uses the KMS directly.
- **It makes no trial key** to learn what a KMS can do: the check sends a
  *Query* and compares with what was verified.
- **It does not keep the signing key**, and the central server takes no
  policy over the network: whoever writes in its folder decides.
- **It writes no file it was not asked for**: not the serials of signed
  policies, unless the program names their file.
