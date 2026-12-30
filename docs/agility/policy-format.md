# The format of a policy

A policy of [`kmipkit-agility`](../agility.md) is one YAML document with
two sections: **recipes**, how each kind of key is made, and **rules**,
what is refused, warned of, required or filled in. This page is the whole
format, `format: 1`, with an example of every kind of rule. Whole policies,
from one of five lines to a company's baseline, each tested, are the
[sample policies](samples.md); those for PCI DSS, NIST SP 800-57, CNSA 2.0 and
the ENS are the [policies for standards](packs.md).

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

A policy is not a [server profile](../profiles/format.md): a profile says
how to talk to one server, a policy says what cryptography is allowed and
how keys are made. They are different files, read by different code; they
share only the YAML.

## In an editor

The JSON Schema of this format, [`kmip-policy.schema.json`](../schemas/kmip-policy.schema.json),
gives an editor completion of every key and of the names below, the
documentation of each key, and a mark on a key the format does not have.
The [plugins](../editors.md) apply it to files named `*.kmip-policy.yaml`;
in any editor with the YAML language server, a first line names it:

```yaml
# yaml-language-server: $schema=https://garaguv.github.io/KMIPKit/docs/schemas/kmip-policy.schema.json
format: 1
name: payments
```

The schema cannot see everything the reader checks (the type of a number
field, a recipe its own rules refuse): `kmipkit policy validate` is what
decides.

## Names are the specification's

Every field, operation, object type and value is written as the KMIP
specification writes it in its tables: `Cryptographic Algorithm`, not
`CryptographicAlgorithm` or `cryptographic_algorithm`; `Create Key Pair`;
`Symmetric Key`; `AES`, `3DES`, `ML-DSA-65`; `SHA-256`; the bits of a mask
as `Encrypt`, `Wrap Key`. A name the specification does not have is a
mistake, and the policy is not read: the message says which names the
field has, when they are few.

The names come from the same tables of KMIP 2.0, 2.1 and 3.0 the library
is generated from, so any field of any operation of the three versions can
be named ([where it is looked for](#where-a-field-is-looked-for)), and a value of one version only (`ML-DSA-65` is of 3.0) is
known.

## The document

| Key | Required | What it is |
|---|---|---|
| `format` | yes | `1`: the version of this format. A library reads only the formats it knows. |
| `serial` | no | A whole number, 0 if not given, raised with every new version. A store that asks for [signed policies](#signed-policies) takes a new version only if its serial is higher than the one in force. |
| `name` | yes | The policy's name: what refusals, warnings and logs say. In a [store](../agility.md#where-policies-are-kept-the-store), it is also how the policy is found: in a folder, the file that says it, whatever the file is called; on a KMIP server, the object named so. Any text but none, of at most 1024 bytes, and without a zero character (`"\0"`), which the names of the recipes and the rules cannot have either: it is never a path. |
| `deprecated` | no | `true` or `false` (the default). A version that says `true` takes the policy out of a [store's set](../agility.md#where-policies-are-kept-the-store): its rules no longer apply, and its recipes are gone (asking for one says the policy is deprecated). Raise `serial` with it; a later version without it restores the policy. The policy's rules and recipes may stay in the file as they were. The central server's `deprecate` and `restore` commands write these versions ([commands](central-server.md#commands)). |
| `recipes` | no | How each kind of key is made: a mapping from a recipe's name to the recipe. |
| `rules` | no | What is refused, warned of, required or filled in: a list of rules, applied in order. |

A key the format does not have is a mistake, not ignored: a misspelt
`rule:` would otherwise be a rule silently missing.

## Recipes

A recipe says how one kind of key is made. A program asks for it by name, and
gives the name of the new key
(`guard.create_key(&mut client, "payments-dek", "payments-2026")`,
[in Rust](../rust/agility.md)), and the key is
made exactly as the recipe says: the program names no algorithm, so
changing the algorithm is changing the policy.

```yaml
recipes:
  # A symmetric key, made with Create.
  payments-dek:
    object_type: Symmetric Key
    rotate_every: 90 days
    attributes:
      Cryptographic Algorithm: AES
      Cryptographic Length: 256
      Cryptographic Usage Mask: [Encrypt, Decrypt]

  # A private and a public key, made with Create Key Pair.
  document-signing:
    object_type: Key Pair
    attributes:
      Cryptographic Algorithm: ML-DSA-65
    private_key_attributes:
      Cryptographic Usage Mask: Sign
    public_key_attributes:
      Cryptographic Usage Mask: Verify
```

| Key | Required | What it is |
|---|---|---|
| `object_type` | yes | `Symmetric Key` or `Secret Data`, made with *Create*, or `Key Pair`, made with *Create Key Pair*. |
| `attributes` | no | The attributes of the object; for a key pair, of both keys (*Common Attributes*). |
| `private_key_attributes` | no | For a `Key Pair` only: the attributes of the private key. |
| `public_key_attributes` | no | For a `Key Pair` only: the attributes of the public key. |
| `rotate_every` | no | How old a key may be before [`rotate_if_due`](../agility.md#rotating-a-key) rotates it: a whole number, 1 or more, one space, and `days` or `hours` (`day` and `hour` too): `90 days`, `12 hours`. At most 106,751 days, some 292 years, which is what every language can hold. Without it the key is never due. Not for `Secret Data`, which KMIP has no operation to rotate. A program with a version of the library that does not know this key refuses the whole policy: upgrade the programs first, then publish it. |

`rotate_every` is for the program: it rotates nothing by itself, and is not
sent to the server. To have the server rotate the key, if it does that,
write its attributes in the recipe (`Rotate Automatic: true`, `Rotate
Interval: 7776000`, of KMIP 2.1 and later), and not both: each would rotate
the key in its own time. Eviden KMS (formerly Cosmian KMS) keeps those attributes and
[does nothing with them by default](../interop/cosmian-kms-5.31.0.md#d28-rotate-automatic-does-nothing-by-default).

Each attribute is written by its name, with its value:

| The attribute holds | Write | Example |
|---|---|---|
| a value of an enumeration | its name | `Cryptographic Algorithm: AES` |
| bits of a mask | one name, or a list of names | `Cryptographic Usage Mask: [Encrypt, Decrypt]` |
| a number (Integer, Long Integer, Interval) | the number | `Cryptographic Length: 256`, `Rotate Interval: 86400` |
| a boolean | `true` or `false` | `Rotate Automatic: true` |
| a text | the text | `Object Group: payments` |

The type of each attribute is the one the library reads it with, so a value
of the wrong type (`Cryptographic Length: long`) is a mistake, and so is an
empty list. What a recipe cannot set:

- **Name.** The program names the key when it makes it: names are unique on
  a server, and a recipe makes many keys. For a key pair, the private key
  gets the name the program gives and the public key that name with
  `-public` after it, each in its own attributes.
- **What the server sets**: *Object Type* (the recipe's `object_type`
  says it), *Unique Identifier*, *State*, *Digest*, *Initial Date*, *Last
  Change Date*.
- **Structures and dates** (*Link*, *Cryptographic Parameters*, *Activation
  Date*...). Not in format 1.

An attribute a connection's KMIP version does not have (*Rotate Automatic*
in 2.0) fails the call that makes the key, before anything is sent.

## Rules

A rule says what to do with one **field** of the requests in its
**scope**:

```yaml
rules:
  - rule: aes-256                    # its name, unique in the policy
    operations: [Create]             # scope: which operations
    object_types: [Symmetric Key]    # scope: which object types
    field: Cryptographic Length      # the field it looks at
    allow: {at_least: 256}           # what it does: one effect
    reason: 128-bit keys are retired # said with a refusal or a warning
```

| Key | Required | What it is |
|---|---|---|
| `rule` | yes | Its name, not empty: what refusals, warnings and logs say. Two rules may not share one. |
| `field` | yes | The field it looks at, by the specification's name. |
| one effect | yes | `allow`, `deny`, `warn`, `require` or `fill`: exactly one. |
| `operations` | no | The operations it applies to: one, or a list. Without it, every operation. An empty list is a mistake: leave the key out to mean every one. The same for `object_types` and `names`. |
| `object_types` | no | The object types it applies to: one, or a list. |
| `names` | no | The names of the keys it applies to: one pattern or a list, where `*` stands for any text (`payments-*`). |
| `when` | no | Other fields, each with the values one of theirs must have, for the rule to apply. |
| `reason` | no | Why: added to what a refusal or a warning says. |

### Where a field is looked for

A rule looks for its field **anywhere in the payload of the request**: among the
attributes of a *Create*, inside the *Cryptographic Parameters* of an
*Encrypt* or a *Sign*, in the *Common Attributes* or the *Private Key
Attributes* of a *Create Key Pair*. One rule on *Cryptographic Algorithm*
sees the algorithm of a key being made and the algorithm a *Sign* asks
for. Every value the request has of that field is looked at: a request
with two is refused if either is. What is outside the payload is not looked
at: the header of the message (*Maximum Response Size*, the credentials), and
of a batch item its *Ephemeral*, its identifier and its extensions. A rule on
one of those never applies.

**The algorithm of the key that wraps another is not that of the key.** A *Register*
or an *Import* of a wrapped key may say, in its *Key Wrapping Data*, the
*Cryptographic Algorithm* of the key that wraps it. A rule with `operations` or
`object_types` judges the key itself and does not look at that one, and neither does
any rule's `when`, nor a `fill`. A rule with neither is about all that the request
says, and does look at it: to refuse what is wrapped with 3DES, deny 3DES in a rule
without `operations`. Up to 1.1.0 of the crate, the C library and the Go module, and
up to 1.2.0 of the other packages, every rule looked at it. The rest of the *Key
Wrapping Data* (its *Block Cipher Mode*, its *Padding Method*) is looked at by every
rule, as any field.

A value that may be a secret (a *Password*, any bytes) is compared all the
same, and what a rule says of it has `(hidden)` in its place. Bytes are written
in hexadecimal, whole, with `0x` before them or not (`IV/Counter/Nonce`,
`deny: 0x000000000000000000000000`); a Big Integer, as the *Public Exponent* of an
RSA key registered in its parts, as a whole number (`deny: 3`) or in hexadecimal
after `0x` (both from 1.6.0 on). A field that is a structure (*Cryptographic
Parameters*) has no value to compare: write the rule on the field inside it.

A *Name* (and a *Rotate Name*) is compared by its text in every version:
it is a structure up to KMIP 2.1, whose text is its *Name Value* (*Rotate
Name Value*), and a text in 3.0. In a request
that makes a key pair (*Create Key Pair*, *Re-key Key Pair*), a rule whose
`object_types` names only `Private Key` or only `Public Key` looks at the
common attributes and that key's own, not the other key's.

A rule without `operations` applies to every operation, ***Locate*
included**: a *Locate* for DES keys has *Cryptographic Algorithm: DES* in
it, and a rule that denies DES everywhere refuses the search too. To find
the old keys a policy retires, give the rules that refuse them their
`operations`.

### The scope

A rule applies to a request (each request of a batch, one by one) only if
all of these hold:

- its operation is one of `operations`, if given;
- an *Object Type* in the request is one of `object_types`, if given. *Create
  Key Pair* and *Re-key Key Pair* make a `Private Key` and a `Public Key`,
  *Re-key* a `Symmetric Key`, and *Certify* and *Re-certify* a
  `Certificate`, though their requests do not say it;
- a *Name* in the part of the request the rule looks at matches one of
  `names`, if given: of a key pair, a rule on one key does not take the
  name of the other;
- for each field of `when`, a value of that field in the request is one of
  those listed;
- the field exists in the request's KMIP version. *Object Group* is not in
  KMIP 3.0, so a rule on it does not apply to a 3.0 request: it cannot be
  required, nor filled in, where it does not exist.

**What a request does not show, a rule cannot see.** *Encrypt* names a key,
not its algorithm or its type: a rule with `object_types`, or on
*Cryptographic Algorithm*, does not apply to an *Encrypt* that does not
write them, and a rule with `names` does not apply to a request with no
*Name*. Rules about the object a request uses, at the cost of reading its
attributes, are not in this version of the layer. Only
[two signatures and re-encrypting](../agility.md#two-signatures) read the key
anyway, and apply the rules to it too.

```yaml
  # Only for RSA key pairs: when limits a rule by another field.
  - rule: rsa-3072
    operations: [Create Key Pair, Register]
    when:
      Cryptographic Algorithm: RSA
    field: Cryptographic Length
    allow: {at_least: 3072}
```

A [migration](../agility.md#replacing-a-key) makes the new key with the name
`<name>-migrating`, and may leave the old one with
`<name>-replaced-<identifier>`. A rule on *Name* that allows only exact names
refuses them: allow `<name>*`.

### The effects

**`allow`: every value must be one of these.** A request whose field has a
value outside them is refused. A request without the field is not: use
`require` for that.

```yaml
  - rule: gcm-only
    operations: [Encrypt, Decrypt]
    field: Block Cipher Mode
    allow: GCM

  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}

  # A mask is allowed if every bit it sets is listed.
  - rule: usage
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Usage Mask
    allow: [Encrypt, Decrypt, Wrap Key, Unwrap Key]
```

**`deny`: no value may be one of these.** For a mask, a request that sets
any of the bits listed is refused.

```yaml
  - rule: no-des
    operations: [Create, Create Key Pair, Register, Derive Key]
    field: Cryptographic Algorithm
    deny: [DES, 3DES, RC4]
    reason: broken algorithms are not used for new keys

  - rule: no-ecb
    operations: [Encrypt, Decrypt]
    field: Block Cipher Mode
    deny: ECB
```

**`warn`: a value that is one of these is reported, and sent.** For what is
being retired and still has to work.

```yaml
  - rule: sha1
    field: Hashing Algorithm
    warn: SHA-1
    reason: being replaced by SHA-256
```

**`require: true`: the field must be in the request.**

```yaml
  - rule: named
    operations: [Create, Create Key Pair, Register]
    field: Name
    require: true
```

*Re-key*, *Re-key Key Pair* and *Re-certify* copy the attributes of what
they replace, and the request does not repeat them. So `require` on an
attribute does not refuse those three, unless the rule names them in its `operations`. `allow` and
`deny` do look at what they ask for.

**`fill`: if the request does not have the field, it is added**, with the
value given, written as in a recipe. It is added only to requests that make
an object (*Create*, *Create Key Pair*, *Register*, *Derive Key*, *Re-key*,
*Re-key Key Pair*, *Import*), to their attributes (*Attributes*, or the
*Common Attributes* of a key pair; a rule whose `object_types` names only
`Private Key` or only `Public Key` fills that key's own attributes in, if
the request has them); a request without attributes gets nothing. A *Locate* has attributes too, but they are what it searches for:
a field added there would narrow the search without the program knowing.
A value the request's KMIP version does not have (`ML-KEM-768` is of 3.0)
is not added to a request of another version. A rule never changes a value
the program wrote: it only adds what the program left out, and the program
is told (in the log, and to the function it gives,
[`on_finding`](../rust/agility.md)). A *Name* cannot be filled in: names are
unique. Nor can what the server sets (*State*, *Initial Date*, *Digest*...),
nor an empty list. If the mark of the policies goes in the *Description*, a
key made by recipe has one already, and a `fill` of it adds nothing.

```yaml
  - rule: group
    operations: [Create, Create Key Pair]
    names: [payments-*]
    field: Object Group
    fill: payments

  - rule: rotate
    operations: [Create]
    object_types: [Symmetric Key]
    field: Rotate Automatic
    fill: true
```

### The values

`allow`, `deny` and `warn` take values of the field's type:

| The field holds | Write | Example |
|---|---|---|
| a value of an enumeration | one name, or a list | `deny: [DES, 3DES]` |
| bits of a mask | one name, or a list | `allow: [Encrypt, Decrypt]` |
| a number | one number, a list, or a range | `warn: 128`, `allow: [128, 256]`, `allow: {at_least: 256}`, `deny: {at_most: 2047}`, `allow: {at_least: 2048, at_most: 4096}` |
| a text | one text, or a list; `*` stands for any text | `deny: [test-*]` |
| the identifier of an object (*Unique Identifier*, *Public Key Link*) | a text, as above, or the name of a value of the *Unique Identifier* enumeration | `deny: [root-*]`, `deny: ID Placeholder` |
| an attribute (*Attribute Reference*) | its name, as a value of an enumeration. A request of KMIP 3.0 that names it with a text (what to wrap with a key) is seen too | `deny: [Name]` |
| a boolean | `true`, `false` | `allow: false` |

The type is the field's: the one the library reads the attribute with
(`Object Group: "2019"` is a text, `Cryptographic Length: abc` is a
mistake), or, for a field inside one, the one it reads it with there
(*Tag Length*, inside *Cryptographic Parameters*, is a number). For a
field whose type the library cannot tell (*Application Data*, which it
does not read alone), the values say it, and must all be of one type:
`[4, abc]` is a mistake (not so bytes and Big Integers, `["01", "0a"]` or `[3, 0x11]`: they are
written with digits alone or with letters too); a number or `true` so written also matches a
text that is written the same, so `"007"` matches the text `007` and not `7`. A range takes `at_least`, `at_most` or
both, is for numbers only (not for a field whose type the library cannot
tell), and may not be empty.

### The order

The rules are applied to a request in two passes:

1. **What fills in**, in order: each `fill` rule in scope adds its field if
   the request does not have it.
2. **What allows, denies, requires and warns**, in order, on the request as
   it will be sent (with what the first pass added). The first refusal wins:
   the request is refused with its rule's name and message, and no rule after
   it is looked at. A batch is one message: if any request in it is refused,
   none is sent. In warn mode every rule is looked at, past a refusal, so
   that everything the policy would do is reported.

A refusal says the policy, the rule, what it found and its reason:

```text
policy "payments", rule "no-des": Cryptographic Algorithm DES is denied: broken algorithms are not used for new keys
```

## What is checked when a policy is read

A policy is checked whole before it is used, and is not read at all if
anything is wrong; the message says the line, the column, the key and why.
For a first rule on *Block Cipher Mode* whose line 6 is `    deny: [ECB, ECD]`:

```text
line 6, column 17: rules[0].deny: "ECD" is not a value of Block Cipher Mode (its values: CBC, ECB, PCBC, CFB, OFB, CTR, CMAC, CCM, GCM, CBC-MAC, XTS, AESKeyWrapPadding, NISTKeyWrap, X9.102 AESKW, X9.102 TDKW, X9.102 AKW1, X9.102 AKW2, AEAD)
```

- the YAML is read strictly: anchors and aliases (`&a`, `*a`), tags (`!x`),
  a key given twice, a second document, more than 256 KiB, a nesting deeper
  than five levels and more than 1024 items in one list are refused. A
  policy may come from a server, and nothing in it is trusted;
- every key is one the format has, and every required key is there;
- every name is one of the specification, and every value is of its field's
  type;
- every rule has exactly one effect, and no two rules share a name;
- its recipes times its rules are at most 65,536 (from 1.6.0 on), since each recipe is
  put through each rule. So are those of all the policies in force at once;
- **every recipe passes the policy's own rules**: the request that makes it
  (the *Create* or *Create Key Pair*, with a name) is put through the policy
  as any request is, fills included, in each version of KMIP that has all
  its attributes, and a recipe its own rules would refuse makes the policy
  invalid. Rules that depend on the key's name (with `names`, on the field
  *Name*, or with *Name* in `when`) are left to the request itself, since the
  program names the key when it makes it. A recipe no version of KMIP can
  make is a mistake too.

## Signed policies

A program can accept only policies signed by whoever administers them
([the store](../agility.md#where-policies-are-kept-the-store) given a public
key). Signing is optional, and off by default. A signed policy is the
policy, then one last line with the signature:

```text
# kmipkit-signature: <the signature, in base64 on one line>
# kmipkit-signature: sha256:<the signature, in base64 on one line>
```

The second form is for keys that sign a digest of the text: the line names
the digest first, by the name OpenSSL knows it by: `sha256`, `sha384`,
`sha512`, `sha3-256`, `sha3-384`, `sha3-512` or `sm3`. Any other (`sha1`,
`md5`) is refused, whoever signed. A line that names none means SHA-256 for
those keys.

The signature is over the exact bytes before that line, the last newline
included; nothing may follow the line but its own line ending. The YAML
reader takes the line for a comment, so a signed policy is still a valid
policy, and the file or the object holds the policy and its signature
together. The whole file, signature included, must fit in 256 KiB: an
SLH-DSA signature takes up to about 66 KiB of it.

**An older version cannot come back.** A store that asks for signatures
takes a new version only if its [`serial`](#the-document) is higher than
the serial of the version in force, so a version signed in the past, which
an attacker who controls the folder or the server could put back, is
refused. Raise `serial` with every version. The store remembers the serial
in force while it runs. A program that starts again takes the signed
version it finds, unless it keeps its serials in a file of its own
(`remember_serials` in Rust; a version is put in force once its serial is
written there, and while it cannot be, the policies count as unavailable):
then it takes only the version it had, or a
later one, and a policy it applied is not dropped because its file or its
object is gone: the source counts as unavailable until it is given again,
unless its last version taken was a deprecation. Off by default, since the library writes no file it was not
asked for: a store that asks for signatures says at `warn` that it has none.
The processes of one program may share the file (from 1.6.0 on): before each new version,
a process reads it again, takes nothing older than what the others took, and keeps
their higher serials. They take turns with a file beside it,
of the same name and `.lock`, which cannot be a link on Linux and macOS. Two programs need two files, since each asks its
source for every policy of its file.
Without the file the [local floor](../agility.md#where-policies-are-kept-the-store)
stays the defence of what must never be allowed. A deprecation is a
version like any other: with the file, an older version cannot undo it
after a restart either.

**The file has the highest serial of each key** (from 1.6.0 on), and only those of
the keys trusted now count. So **if a signing key was stolen**, stop trusting it and sign
the policies with another: whatever serials were signed with the old one, the versions of
the new are taken, and no older version of the new than the last. The serials of the old
key stay in the file, and count again if it is trusted again. The log says at `warn`
that the highest serial does not count. A policy that only the old key signed is not dropped
for that: give it signed with the new one, or a deprecation of it.

A file that a version before 1.6.0 wrote is read as it is. It does not say which key signed, so
the serials in it count whatever the keys, also after the file is written again,
which is when a version with a higher serial is taken. To forget them, after a
key was stolen, delete the file once. In what 1.6.0 writes, each policy has what the versions
before it read (`serial`, `content`, `deprecated`), with the highest of all, and `keys`: the same
three for each key, named by the SHA-256 of its public key, which
`openssl pkey -pubin -in signer.pub -outform DER | sha256sum` gives. What an earlier version wrote is
there under an empty name.

**The key** is any key OpenSSL verifies with
([decision 0037](../decisions/0037-the-central-server-who-gets-what.md)):

| Key | Signs | The line |
|---|---|---|
| Ed25519, Ed448, ML-DSA, SLH-DSA (the last two with OpenSSL 3.5 or later) | the text itself | the signature alone |
| RSA (PKCS #1 v1.5), RSA-PSS (PSS, as its key says), ECDSA, DSA, SM2 | a digest of the text | `<digest>:` and the signature; SHA-256 unless another is named |

A key that cannot verify (X25519, ML-KEM...) is refused when it is read;
an RSA-PSS key bound to another digest (SHA-384) is taken, and verifies
signatures whose line names that digest. A signing key must not be
encrypted: one that is is refused, and no password is asked for.
The library signs in every language (`sign`, or `sign_with` to name the
digest), and so does the `openssl` command line. A key pair:

```bash
openssl genpkey -algorithm ed25519 -out signing.pem
```

```bash
openssl pkey -in signing.pem -pubout -out trusted.pem
```

`-algorithm ML-DSA-65` makes a post-quantum key the same way, and
`-algorithm EC -pkeyopt ec_paramgen_curve:P-256` or `-algorithm RSA` a key
that signs a digest. The program is given `trusted.pem`; only whoever signs
has `signing.pem`.

To sign `payments.yaml`: remove the signature it has, if any; end it with a
newline, if it lacks one; then add the signature line. The three commands
can be run again on a file already signed. With an Ed25519, Ed448, ML-DSA
or SLH-DSA key:

```bash
sed -i '/^# kmipkit-signature: /d' payments.yaml
```

```bash
sed -i -e '$a\' payments.yaml
```

```bash
printf '# kmipkit-signature: %s\n' "$(openssl pkeyutl -sign -rawin -inkey signing.pem -in payments.yaml | openssl base64 -A)" >> payments.yaml
```

With an RSA, ECDSA, DSA or SM2 key the last command is instead (`-sha384`
and `sha384:` for SHA-384, and so on):

```bash
printf '# kmipkit-signature: sha256:%s\n' "$(openssl dgst -sha256 -sign signing.pem payments.yaml | openssl base64 -A)" >> payments.yaml
```

To check a signed file as the store will:

```bash
head -n -1 payments.yaml > body.yaml && tail -n 1 payments.yaml | sed 's/^# kmipkit-signature: \([a-z0-9-]*:\)\{0,1\}//' | openssl base64 -d -A > signature.bin
```

```bash
openssl pkeyutl -verify -rawin -pubin -inkey trusted.pem -in body.yaml -sigfile signature.bin
```

or, for a key that signs a digest:

```bash
openssl dgst -sha256 -verify trusted.pem -signature signature.bin body.yaml
```

Every byte counts: a signed file whose line endings are changed (Git on
Windows, an editor) no longer verifies. Keep policies with their line
endings as they are, for example with a `.gitattributes` line
`*.yaml -text`.

What a signature does not cover: a policy the program reads itself
(`Policy::from_yaml` or `from_file`, rather than `from_signed_yaml`), and
one it puts in force by hand in a guard of a store (`set_policy`), which
holds until the store's next change. Both are the program's own doing.

## What a policy is not

A policy in the client is a guard rail for the program, not a security
boundary: a program can leave it out or turn it off, and only the server can
enforce anything. Where the server has them, KMIP's *Set Constraints* and
*Set Defaults* do part of this on the server
([decision 0036](../decisions/0036-crypto-agility-a-package-of-its-own.md)).
