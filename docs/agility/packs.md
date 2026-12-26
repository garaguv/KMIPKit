# Policies for standards: PCI DSS, NIST SP 800-57, CNSA 2.0 and ENS

Four [policies](policy-format.md) written against known standards, to start
from a file and not from a blank page. Each rule says in a comment which clause,
table or section it comes from, and whether that was checked in the standard's
own text.

> **A starting point, not a certification.** A program that passes one of
> these does not comply with the standard by that. Most of each standard is
> about procedures, people and systems, which a KMS client cannot see: each
> page says what is left out. Have whoever answers for compliance read the
> file before you rely on it.

| Pack | Written against | How it was checked (last on 2026-12-26) |
|---|---|---|
| [PCI DSS](packs/pci-dss.md): [`pci-dss.yaml`](packs/pci-dss.yaml) | PCI DSS v4.0.1, June 2024 (v4.0 with corrections; v4.0 was retired on 31 December 2024) | In the text, on 2026-12-22. No later version was found |
| [NIST SP 800-57](packs/nist-sp-800-57.md): [`nist-sp-800-57.yaml`](packs/nist-sp-800-57.yaml) | SP 800-57 Part 1 Revision 5, May 2020, with SP 800-131A Revision 2 | In the text, on 2026-12-22. Both are still in force; their next revisions are drafts |
| [CNSA 2.0](packs/cnsa-2.0.md): [`cnsa-2.0.yaml`](packs/cnsa-2.0.yaml) | The suite as two drafts of the NSA list it, of December 2026 | The algorithms, in those drafts. **The dates, not in the NSA's text**: the FAQ could not be read, [nor its edition confirmed](packs/cnsa-2.0.md) |
| [ENS](packs/ens.md): [`ens.yaml`](packs/ens.yaml) | Real Decreto 311/2022, and guide CCN-STIC 807, November 2026 | The decree, in the text, on 2026-12-22. **The guide, only in passages** a search engine shows |

## Using one

A pack is a policy like any other: a file. Copy it, make it yours, and give
it to the program, the central server or the command line.

1. **Get the file.** It is in `policies/`, next to the program, in each
   [release of the command line](../cli.md#install) from 1.3.0 on, or here:

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/garaguv/KMIPKit/main/docs/agility/packs/pci-dss.yaml
   ```

2. **Read it and change what is yours**: the cryptoperiods (`rotate_every`),
   which keys it applies to ([`names`](policy-format.md#the-scope)), and the
   names of the recipes. Raise `serial` with each change.
3. **See what it would say of the keys you have.** Nothing is changed:

   ```bash
   kmipkit policy validate pci-dss.yaml
   kmipkit policy inventory pci-dss.yaml
   ```

4. **Give it to the programs**, first in Warn, then in Enforce
   ([how it is applied](../agility.md#how-it-is-applied)).

In a program it is read as any policy file:

| Language | Call |
|---|---|
| [Rust](../rust/agility.md) | `Policy::from_file("pci-dss.yaml")?` |
| [C](../c/agility.md) | `kmip_agility_policy_from_file("pci-dss.yaml", &policy, &error)` |
| [Java](../java/agility.md) | `Policy.fromFile(Path.of("pci-dss.yaml"))` |
| [C#](../csharp/agility.md) | `Policy.FromFile("pci-dss.yaml")` |
| [C++](../cpp/agility.md) | `Policy::from_file("pci-dss.yaml")` |
| [Python](../python/agility.md) | `Policy.from_file("pci-dss.yaml")` |
| [Go](../go/agility.md) | `agility.PolicyFromFile("pci-dss.yaml")` |
| [Node.js](../node/agility.md) | `Policy.fromFile('pci-dss.yaml')` |

There is no call that gives a pack by its name, on purpose: an upgrade of
the library would then change your policy without you
([decision 0052](../decisions/0052-policies-for-standards-are-files.md)).

## What to know before using one

- **Cryptoperiods are in the recipes only.** A key made by a recipe of the
  pack is due after its `rotate_every`
  ([rotating a key](../agility.md#rotating-a-key)). A key made in any other
  way has no age for the policy, and no rule can refuse it for being old.
- **"Reports" is not "refuses".** What a standard only recommends, or allows
  until a date, is a `warn`: the request is sent, and the program is told.
  Nothing reads a date: when it comes, you change the `warn` to a `deny`.
- **What a request does not say is not seen.** An *Encrypt* names a key, not
  its algorithm; a *Sign* with no hash is not refused for its hash
  ([what a rule cannot see](policy-format.md#the-scope)).
- **A key that comes wrapped is judged by its own algorithm**, not by that of the
  key that wraps it, which no rule of these looks at
  ([where a field is looked for](policy-format.md#where-a-field-is-looked-for)).
- **In the inventory, a key can be "unknown"**: an elliptic curve key whose
  curve the server does not say, for instance.
- **Do not put the four in one folder.** They would be applied together, and
  they do not agree: CNSA 2.0 refuses the RSA pairs the others make. One pack
  and your own policy go well together.
- **They do not follow the standards by themselves.** Each says the version it
  was written against. A new version of a standard is a new version of the
  file, which you look at and publish.

What each file says is tested: every rule is put to a request it decides, and
every pack lets a few keys pass
([`tests/samples.rs`](../../crates/kmipkit-agility/tests/samples.rs)). That
proves the file does what it says, not that the standard says so.
