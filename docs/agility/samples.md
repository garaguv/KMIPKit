# Sample policies, from the first to a company's baseline

Policies to read, copy and change, from the smallest to one that uses
almost everything [the format](policy-format.md) has. Each file says in
its first lines what it refuses, what it reports, what it fills in and
what it lets pass, and each line that is not obvious has its comment.

What the comments say is tested: a test reads every file of the folder
and puts to it the requests its comments name
([`tests/samples.rs`](../../crates/kmipkit-agility/tests/samples.rs)). A
rule no request proves, or a comment that names no rule, fails the test.

To start from a standard (PCI DSS, NIST SP 800-57, CNSA 2.0, ENS), see the
[policies for standards](packs.md).

To try one, give it to a guard
([in Rust](../rust/agility.md#making-keys-by-recipe-and-a-refusal), and the
same section of each language's page), or check it without a program:

```bash
kmipkit-agility-server validate --folder docs/agility/samples/by-client
```

## The samples

Read them in this order: each uses what the ones before it explained.

| Sample | What it shows | What it uses of the format |
|---|---|---|
| [`01-first-policy.yaml`](samples/01-first-policy.yaml) | The smallest useful policy: no DES, anywhere | `format`, `name`, `rules`; `rule`, `field`, `deny` with a list of an enumeration; a rule without `operations` |
| [`02-key-sizes.yaml`](samples/02-key-sizes.yaml) | Minimum key sizes, by kind of key | `operations`, `object_types`, `when` (one value, a list), `reason`; `allow` and `deny` with a number: `{at_least}`, `{at_most}`, both, a list; `require` |
| [`03-usage-separation.yaml`](samples/03-usage-separation.yaml) | One key, one job: what each key may be used for | `recipes` of a `Symmetric Key` and of a `Key Pair`, with `attributes`, `private_key_attributes` and `public_key_attributes`; the bits of a mask in `allow`, `deny` and `when`; a rule for one key of a pair |
| [`04-extractable-sensitive.yaml`](samples/04-extractable-sensitive.yaml) | Key material stays in the KMS | `fill`; a boolean in `fill`, `allow` and `deny`; `names`; `require` on a field of a *Get* |
| [`05-names-and-groups.yaml`](samples/05-names-and-groups.yaml) | Naming conventions, and each key in its group | texts with `*` in `allow`, `deny` and `names`; `require` on *Name*; `fill` with a text; a field KMIP 3.0 does not have |
| [`06-by-operation.yaml`](samples/06-by-operation.yaml) | Rules on *Encrypt*, *Sign*, *Destroy* and *Delete Attribute* | fields inside *Cryptographic Parameters*; `warn`; a range of a number that is not a length; an identifier and the name of its enumeration (`ID Placeholder`); an *Attribute Reference* |
| [`07-migration.yaml`](samples/07-migration.yaml) | A migration with a calendar: AES-128 replaced by AES-256 | `serial`; `rotate_every` in days and in hours; `warn` with a date in its `reason`; the names a migration needs |
| [`rollout/`](samples/rollout/1-warn.yaml) | Warn first, enforce later, then retire: three versions of one policy ([1](samples/rollout/1-warn.yaml), [2](samples/rollout/2-enforce.yaml), [3](samples/rollout/3-deprecated.yaml)) | `warn` that becomes `deny`; `serial` raised; `deprecated: true` |
| [`08-post-quantum-hybrid.yaml`](samples/08-post-quantum-hybrid.yaml) | Two signatures, one classical and one post-quantum | two recipes for `sign_dual`; a value only KMIP 3.0 has (`ML-DSA-65`); `allow` and `warn` on the same field |
| [`09-local-floor.yaml`](samples/09-local-floor.yaml) | The few rules a program keeps whatever its policies say | a policy used as the floor of a store |
| [`by-client/`](samples/by-client/clients.yaml) | Several policies, each program its own: a folder a central server serves as it is ([`clients.yaml`](samples/by-client/clients.yaml), [`base.yaml`](samples/by-client/base.yaml), [`cards.yaml`](samples/by-client/cards.yaml), [`cards-pqc.yaml`](samples/by-client/cards-pqc.yaml)) | [the clients file](clients-format.md): `cn` (one name, a list, patterns, `"*"`), `policies` (a list, one, `[]`); two policies applied together; the same recipe names in two policies |
| [`10-company-baseline.yaml`](samples/10-company-baseline.yaml) | A whole baseline: algorithms, sizes, usage, key material, names and use | almost everything above in one file; a recipe of `Secret Data`; a boolean and a text in a recipe |

Two more are the ones the examples of every language use:
[`payments.yaml`](samples/payments.yaml), a service's policy with all five
effects, and [`post-quantum.yaml`](samples/post-quantum.yaml), signatures
moved to ML-DSA.

## Where each option is

Every key and every form of value of the two formats, and a sample that
uses it. The test checks that each is in at least one sample.

| Option | Where | A sample that uses it |
|---|---|---|
| `format`, `name` | the document | every one |
| `serial` | the document | `07-migration`, `rollout/`, `by-client/` |
| `deprecated` | the document | `rollout/3-deprecated` |
| `recipes`, `object_type: Symmetric Key`, `attributes` | a recipe | `03-usage-separation` |
| `object_type: Key Pair`, `private_key_attributes`, `public_key_attributes` | a recipe | `03-usage-separation`, `08-post-quantum-hybrid` |
| `object_type: Secret Data` | a recipe | `10-company-baseline` |
| `rotate_every`, in `days` and in `hours` | a recipe | `07-migration` |
| an attribute that is an enumeration, a mask, a number | a recipe | `03-usage-separation` |
| an attribute that is a boolean, a text | a recipe | `10-company-baseline` |
| `rules`, `rule`, `field` | a rule | every one |
| `operations` | a rule's scope | `02-key-sizes` |
| `object_types` | a rule's scope | `02-key-sizes`; one key of a pair, `03-usage-separation` |
| `names` | a rule's scope | `04-extractable-sensitive`, `05-names-and-groups` |
| `when` | a rule's scope | `02-key-sizes`; with a mask, `03-usage-separation` |
| `reason` | a rule | `02-key-sizes` |
| `allow` | an effect | `02-key-sizes` |
| `deny` | an effect | `01-first-policy` |
| `warn` | an effect | `06-by-operation`, `rollout/1-warn` |
| `require: true` | an effect | `02-key-sizes`; of a field that is not an attribute, `04-extractable-sensitive` |
| `fill` | an effect | `04-extractable-sensitive` (a boolean), `05-names-and-groups` (a text) |
| a value of an enumeration, one or a list | a value | `01-first-policy`, `06-by-operation` |
| bits of a mask | a value | `03-usage-separation` |
| a number, a list of numbers | a value | `02-key-sizes` |
| `{at_least: }`, `{at_most: }`, both | a value | `02-key-sizes` |
| a text with `*` | a value | `05-names-and-groups` |
| `true`, `false` | a value | `04-extractable-sensitive`, `06-by-operation` |
| an identifier: `ID Placeholder` | a value | `06-by-operation` |
| an *Attribute Reference* | a value | `06-by-operation` |
| `clients`, `cn`, `policies` | [the clients file](clients-format.md) | `by-client/clients.yaml` |
| `cn` with `*`, a list of `cn`, `"*"` alone | the clients file | `by-client/clients.yaml` |
| `policies: []`, one policy without a list | the clients file | `by-client/clients.yaml` |

## What is not in a policy file

Some of what decides how a policy is applied is not written in it: it is
the program's, or the administrator's.

| What | Where it is set |
|---|---|
| Enforce, Warn or Off | The guard's mode, in the program ([how it is applied](../agility.md#how-it-is-applied)). A rule's `warn` is the policy's; the Warn mode is the program's |
| A deadline | Nothing reads a date: a deadline is a new version of the policy, published on its day ([`07-migration.yaml`](samples/07-migration.yaml), [`rollout/`](samples/rollout/1-warn.yaml)) |
| Which program gets which policy | [`clients.yaml`](clients-format.md), on the central server; from a folder or a KMS, the program takes what its source has |
| The floor | A policy the program gives its store, from a file of its own ([`09-local-floor.yaml`](samples/09-local-floor.yaml)) |
| The signature | One last line, added by whoever signs ([signed policies](policy-format.md#signed-policies)); the keys trusted are the program's |
| Where the mark of the policies goes in each key | The guard's tag, in the program ([the mark](../agility.md#which-policies-each-object-was-made-under)) |
| What to do when the policies cannot be had | The store, in the program: keep the last, or refuse ([the store](../agility.md#where-policies-are-kept-the-store)) |
| The parameters of an *Encrypt* or a *Sign* | The request, or the key's own on the server: a recipe cannot hold *Cryptographic Parameters* |
