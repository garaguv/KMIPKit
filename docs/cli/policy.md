# The keys of the server and the policies

What there is in the server, and the policies of [crypto-agility](../agility.md) over it. The program that
gives them to others is in [The central server of policies](central.md).

What a command sends follows the policies of its `PATH`, and those of `--policy` too if it is given: from 1.6.0 on, also
the requests of `policy check`, `inventory` and `rotate`.

From 1.6.0 on: `policy sign`, `verify`, `fetch`, `migrate`, `sign-dual` and `verify-dual`.

## Trying a policy: `--policy-mode`

What the policies of `--policy` do not allow is refused, and so is it in the commands of this page that take
the policies in `PATH`. From 1.6.0 on, `--policy-mode warn` tries them on what you already do: each request is
sent as it is, and what the policies would have refused, or filled in, is said on standard error, a line for
each, with the rule and why. `--policy-mode enforce` is the default.

```text
$ kmipkit key create --length 128 --policy payments.yaml --policy-mode warn
kmipkit: warning: against the policies: policy "payments", rule "aes-256": Create: Cryptographic Length 128 is not allowed (allowed: at least 256)
3f6c... (Pre-Active)
```

> [!WARNING]
> **With `warn`, a request that the policies do not allow IS sent**: the key above was made. To see what they
> would say and change nothing, add `--dry-run`, or look at the keys there are with
> [`policy inventory`](#kmipkit-policy-inventory-path).

- The exit status is 3 if there was anything to say, so that a script notices. A command that fails still ends
  with 1, and `kmipkit run` with the status of its program.
- With `--policy-mode`, whichever it is, the document of `--json` has `"findings"`: a list, empty if there are none.
  In an error it is beside `"error"`. A CBOM does not have it.
- What a `warn` rule finds is allowed: it is not one of these.
- It changes nothing of `policy verify-dual`: a signature that the policies refuse does not count, in any mode.

## `kmipkit inventory`

Every key of the server, for who has no policies and wants to know what is in
the KMS ([without policies](../agility.md#without-policies)); from 1.4.0 on. Of each
key, what `key list` says and whether it resists a quantum computer. It reads
every page, and it changes nothing. A key that could not be read says why, in its
line. From 1.6.0 on it takes an hour at most, or what `--time-limit SECONDS` says
([what happens then](../agility.md#the-inventory)): so do `kmipkit policy inventory`,
`kmipkit policy rotate` and [`kmipkit certificate expiring`](certificate.md#kmipkit-certificate-expiring).
With `--certificates`, the list of the certificates has as much again.
It says nothing of policies: to compare the keys with them,
[`kmipkit policy inventory PATH`](#kmipkit-policy-inventory-path). The exit
status is 0 whatever keys there are, and 1 if they cannot be listed.

```text
$ kmipkit inventory
3f6c...  Symmetric Key  AES 256  Active  payments  quantum-safe: yes
51e2...  Private Key  RSA 2048  Active  legacy  quantum-safe: no
```

`--format` is that of [`policy inventory`](#kmipkit-policy-inventory-path):
`text`, `json`, `csv` or `cbom`. In the CSV the columns of the policies are
there, and empty. With `--certificates`, the CBOM has the certificates of the
server too ([what it says of each](../agility.md#the-certificates-in-the-cbom)):

```bash
kmipkit inventory --format csv > keys.csv
kmipkit inventory --format cbom --certificates > cbom.json
```

## `kmipkit policy validate PATH`

Checks a [policy](../agility/policy-format.md) file, or a folder of them,
without a server. Each problem with its file, line and column. A folder with
a `clients.yaml` is checked as the [central server](../agility/central-server.md)
would publish it. Exit status 3 when there is a problem.

```text
$ kmipkit policy validate policies/
policies/payments.yaml:14:17: line 14, column 17: rules[0].deny: ...
```

With no policy yet, start from [one for a standard](../agility/packs.md).

## `kmipkit policy sign FILE|-`

Signs a policy, so that whoever takes it knows who wrote it and that it has not changed. The policy is
checked first, and one that is not valid is not signed. The signature is its last line, a comment for YAML:
a signed policy is a policy like the others, and signing it again changes that line.

| Option | |
|---|---|
| `--sign-with FILE` | The private key, in PEM and not encrypted: RSA, ECDSA, Ed25519, ML-DSA... `-` is the standard input, for a key that a vault gives. Required |
| `--out FILE` | The new file for the signed policy. Required, and never one that exists |
| `--digest NAME` | What is signed with a key that signs a digest: `sha256` (default), `sha384`, `sha512`, `sha3-256`, `sha3-384`, `sha3-512` or `sm3`. Not for Ed25519, Ed448, ML-DSA nor SLH-DSA |

Raise its `serial` before you sign a new version: who asks for signatures does not take an older one, nor
another with the same serial.

```text
$ kmipkit policy sign payments.yaml --sign-with signing.key --out signed/payments.yaml
signed/payments.yaml: policy payments 716b700de44b0493, serial 2, signed
```

> [!WARNING]
> **Whoever has the private key decides the cryptography of every program that trusts it.** Keep it out of
> the machine that serves the policies.

## `kmipkit policy verify PATH`

Whether a policy is signed by a key you trust, and has not changed since. Of a folder, each of its policies;
its `clients.yaml` is not signed and is left out. Exit status 3 when one is not.

`--trusted FILE` is a public key, in PEM. Give it several times while you change the key: one of them is
enough.

```text
$ kmipkit policy verify signed/ --trusted signing.pub
signed/billing.yaml: not a valid policy: the policy is not signed: its last line is not "# kmipkit-signature: ..."
signed/payments.yaml: signed: policy payments 716b700de44b0493, serial 2
```

## `kmipkit policy fetch [NAME...]`

Reads the policies that a server keeps, each an *Opaque Object* with the name of the policy, and checks them.
Without names, all those that a [central server](central.md) gives to your certificate; of the objects of
another server, only those marked as policies are looked at, and it says how many others there are.

| Option | |
|---|---|
| `--trusted FILE` | Only one signed by this public key is good. May be given several times |
| `--out FOLDER` | A new folder to write them in, for `--policy` and the other commands of this page |
| `--time-limit SECONDS` | The longest that finding and reading them all may take. Default: 3600 |

It reads 1024 objects at most, and 16 MiB of policies: more is an error. So is a server that has more objects than it
gives, or of which that is not known, and two policies of the same name to write.

If one is not good, nothing is written and the exit status is 3: a part of the policies would let through what
the others refuse. The folder is there once it has them all. Of an object that is not a valid policy it says the line
and the column where the problem is, and never shows its text: it may be a secret of another program.

```text
$ kmipkit policy fetch payments --trusted signing.pub --out policies
payments 716b700de44b0493  serial 2
policies: 1 written
```

## `kmipkit policy check PATH`

Whether the KMS can make what each recipe of the policies asks
([Can the KMS do it](../agility.md#can-the-kms-do-it)): `yes`, `no` or
`unknown`, with why. Exit status 3 when one is not `yes`.

## `kmipkit policy inventory PATH`

Every key of the server against the policies
([the inventory](../agility.md#the-inventory)): under which policies it was
made, whether they allow it today, whether it is due to rotate. Exit status
3 when a key breaks them (a rule refuses it). `--time-limit` as [`inventory`](#kmipkit-inventory).

```text
$ kmipkit policy inventory policies/payments.yaml
3f6c...  payments  made under: in-force  today: allowed  due: no
51e2...  legacy  made under: unmarked  today: refused (Cryptographic Length 128 is not at least 256)  due: unknown
```

`--format` says how it is written (from 1.2.0 on): `text`, the default,
above; `json`, the same document as `--json`; `csv`, a header and a row per
key; `cbom`, a CycloneDX 1.6 CBOM in JSON. CSV and CBOM say, for each key,
whether it resists a quantum computer
([the formats](../agility.md#the-inventory)). The CSV has no place to say that
the inventory is not complete: a warning on standard error does. On standard output the CSV rows
end with LF, not CRLF. The exit status is the same in every format.

```bash
kmipkit policy inventory policies/ --format csv > inventory.csv
kmipkit policy inventory policies/ --format cbom > cbom.json
```

With `--format cbom`, `--certificates` puts the certificates of the server in
the CBOM too ([what it says of each](../agility.md#the-certificates-in-the-cbom));
from 1.4.0 on. With another format it is wrong usage. Without policies, the same
is [`kmipkit inventory`](#kmipkit-inventory).

## `kmipkit policy rotate PATH`

Rotates, by its recipe, every key that is due (its recipe's `rotate_every`
has passed) and whose mark names one of these policies, in any version. It says which first and asks; `--dry-run` only says. `--time-limit` is for
finding them, as [`inventory`](#kmipkit-inventory), and not for rotating them. If the server does not give all its
keys, those it gives are rotated, it says so, and the exit status is 1 (from 1.6.0 on). It is 1 too if a new key cannot be
used as it is, which its `problem:` lines say ([when](#json)): from 2.0.0 on. A key whose name passed to another one
after it was listed is not rotated, nor is that other one: it says so, and the exit status is 1.

> [!WARNING]
> **It may touch many keys.** Look at `--dry-run` first. What was encrypted with a key that is replaced
> needs that key: do not destroy it.

```text
$ kmipkit policy rotate policies/ --dry-run
due: payments (3f6c...), recipe payments-dek
```

## `kmipkit policy migrate PATH`

A rotation gives a key new material, and not another algorithm or length. When the recipe of a key changes,
this makes a new key by the recipe as it is now, links it to the old one and gives it the name
([replacing a key](../agility.md#replacing-a-key)). It does it for every *Active* key whose mark names one of these policies, in any version, and
whose algorithm, length, usage, *Sensitive* or *Extractable* is not that of its recipe, and it goes on with a migration that stopped. It
says which first, with the reason, and asks. A key whose name passed to another one after it was listed is not
replaced, nor is that other one: it says so, and the exit status is 1. A policy that changes its name no longer
finds the keys it marked before: `policy rotate` does not either, and here `--name` and `--recipe` say which key.

| Option | |
|---|---|
| `--name NAME`, `--recipe NAME` | Only the key with this name, with this recipe: also one that was made without policies, or under a policy of another name. The key is compared by its attributes, and not by the recipe that its mark names: one whose recipe only changed its name is not replaced |
| `--dry-run` | Only says which, and what it would do with each ([the plan](../agility.md#what-it-would-do)) |
| `--no-trial` | Does not try a new pair before it gets the name, for who may not sign ([the trial](../agility.md#the-trial-of-a-new-pair)). From 2.0.0 on |
| `--yes` | Does not ask |
| `--time-limit SECONDS` | For finding them, as [`inventory`](#kmipkit-inventory), and not for replacing them |

```text
$ kmipkit policy migrate payments.yaml --dry-run
to migrate: payments (3f6c...), recipe payments-dek: the Cryptographic Length of 3f6c... is 128, and the recipe "payments-dek" says 256
  the key named "payments" would be replaced, by the recipe "payments-dek"
  replaced: 3f6c...: algorithm AES, 128 bits, usage [Encrypt, Decrypt], state Active
  replacement: to be made: algorithm AES, 256 bits, usage [Encrypt, Decrypt]
  the replaced key stays as it is, without the name: what it protected needs it
$ kmipkit policy migrate payments.yaml --yes
to migrate: payments (3f6c...), recipe payments-dek: the Cryptographic Length of 3f6c... is 128, and the recipe "payments-dek" says 256
migrated payments: 3f6c... -> 8b02...
```

> [!WARNING]
> **It may touch many keys, and the data stay under the old ones: do not destroy them.** The old key is still
> *Active*, without its name. What it encrypted goes to the new key only when you encrypt it again
> ([re-encrypting](../agility.md#re-encrypting-what-the-old-key-encrypted)).

- For a moment no key has the name: a program that asks for the key by its name tries again.
- The exit status is 1 if a key was not migrated, its migration stopped, or the server does not give all its keys. Run it again: it goes on with the
  same new key.
- A key migrated with a `problem` of another kind has its new name: read what it says.
- Run it from one place at a time.

## `kmipkit policy sign-dual PATH FILE|-`

Signs the data with two keys, of two recipes of the policies, for the time when some verifiers do not know
the new algorithm yet ([two signatures](../agility.md#two-signatures)). The data travel to the server. Give
`--with RECIPE=NAME` twice; the keys have to be of two kinds, as RSA and Ed25519. Each signs with its own
*Cryptographic Parameters*: if a policy has a rule on the hash, they have to say it.

Both signatures go to the new file of `--out`, in JSON, each with the identifier of its public key. If
either fails, there is no file.

```text
$ kmipkit policy sign-dual policies/ contract.pdf --with rsa=contracts --with ed=contracts-ed --out contract.sig
signed with contracts, public key 51e2...
signed with contracts-ed, public key a7d0...
contract.sig: both signatures
```

## `kmipkit policy verify-dual PATH FILE|- SIGNATURES`

Whether both signatures of a `policy sign-dual` are good: the server verifies each, its keys are not
*Compromised*, and the policies allow them today. Exit status 3 when they are not.

| Option | |
|---|---|
| `--signed-by ID` | A public key that may have signed: `policy sign-dual` says both. Given once for each. If the file names any other, the signatures are not verified |
| `--any-key` | In place of `--signed-by`: takes the keys that the file names, whoever wrote it |
| `--one-is-enough` | One good signature is enough. Whoever can forge one of the two algorithms can then forge the whole |
| `--without-private-key` | Accepts a public key whose private key the server does not have. Whether that one is *Compromised*, you have to know |

```text
$ kmipkit policy verify-dual policies/ contract.pdf contract.sig --signed-by 51e2... --signed-by a7d0...
51e2...: valid
a7d0...: valid
verified
```

> [!WARNING]
> **With `--any-key` it says that those keys signed, and not whose they are.** A file of signatures that comes with
> the data from somebody else may name keys of theirs.

## JSON

The document of each with `--json` ([what is promised of it](../cli.md#json)). With
[`--policy-mode`](#trying-a-policy---policy-mode), that of any command has also `"findings": [{"kind":
"not-allowed"/"not-filled", "policy", "rule", "operation", "message"}]`; `policy` and `rule` are null for a signature
of `policy sign-dual` and for the key of a `crypto reencrypt`, whose `message` says them.

| Command | Shape |
|---|---|
| `inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "quantum_safe": true/false/null, "error"}], "complete"}` |
| `policy validate` | `{"path", "valid", "problems": [{"file", "line", "column", "message"}]}`; `line` and `column` null for a problem with no place in the file; for a folder with a `clients.yaml`, `file` null too: `message` says which |
| `policy sign` | `{"policy", "version", "serial", "file"}` |
| `policy verify` | `{"path", "verified", "policies": [{"file", "policy", "version", "serial", "verified", "problem"}]}`; of one that is not good, `problem` says why and the three before are null |
| `policy fetch` | `{"policies": [{"id", "policy", "version", "serial", "deprecated", "problem"}], "others", "folder"}`; `others` is how many objects do not say that they are policies, and `folder` is null if nothing was written |
| `policy check` | `{"policies": [...]}`: per policy the report of the crate's `KmsReport::to_json`, with `"policy"` |
| `policy inventory` | `{"keys": [{"id", "type", "names", "state", "algorithm", "length", "made_under": "in-force"/"other"/"unmarked"/"unknown", "recipe", "today": "allowed"/"refused"/"unknown", "why", "due", "error", "quantum_safe": true/false/null}], "complete", "broken"}` |
| `policy rotate` | `{"due": [{"id", "name", "recipe"}], "unnamed": ["id", ...] (due keys without a Name, which a recipe cannot rotate: exit status 1), "complete" (from 1.6.0 on; false: exit status 1), "rotated": [{"name", "replaced", "id", "public_key" (from 2.0.0 on: of a pair, its new public key; else null), "problems"} or {"name", "replaced", "error"}]}`; a key rotated with `problems` leaves exit status **1** from 2.0.0 on if the new key is not *Active* or is not known to be (of a pair, either of the two), has not the name, is not as its recipe says, or has a date that has passed or comes before its next rotation: **there is a new key all the same**. With other problems alone it is 0: look at them too |
| `policy migrate` | `{"to_migrate": [{"id", "name", "recipe", "why", "plan", "error" (with `--dry-run` alone, from 2.0.0 on: what it would do, in words, or why it would fail, and then exit status 1)}], "complete", "migrated": [{"name", "replaced", "id", "problems", "error"}]}`; `replaced` and `id` are the old key and the new one, null with an `error` |
| `policy sign-dual` | `{"signatures": [{"recipe", "name", "public_key", "signature"}], "file"}`; `signature` in hexadecimal. The file has the same without `file` |
| `policy verify-dual` | `{"verified", "message", "signatures": [{"public_key", "check": "valid"/"invalid"/"denied"/"unknown", "why"}]}`; `message` is null if they are verified, and `check` if they were not looked at, being of one kind of key |
