# 0052. Policies for standards are files to copy, not names in the library

**Status:** Accepted · 2026-12-22. Adds to
[0036](0036-crypto-agility-a-package-of-its-own.md) (policies are kept outside
the program) and [0044](0044-the-command-line.md) (its archives carry them)

## Context

A team that has to follow PCI DSS, NIST SP 800-57, CNSA 2.0 or the ENS starts
from a blank policy, and reads the standard to fill it in. Four policies
already written save that. They could be files, or also something a program
asks for by name: `Policy::standard("pci-dss")`, in seven languages.

## Decision

1. **Files only**, in [`docs/agility/packs/`](../agility/packs.md) and in the
   folder `policies/` of each archive of the command line. The engine, the
   format and the API do not change: `from_file`, the folder of a store, the
   central server and `kmipkit policy` take them as they are.
2. **No call by name, in any language.**
   - A policy lives outside the program so that it changes when who answers
     for it says so. One inside the library would change with an upgrade of
     the library, or stay old without one.
   - Every pack has something the organisation must set: the cryptoperiods,
     which keys it applies to, when a warning becomes a refusal. It has to be
     a file of theirs, with their `serial` and their signature.
   - Who only wants to try one has it with one download, and no code.
3. **Every rule says its source in a comment**, and whether it was checked in
   the standard's own text. A recommendation, or what is allowed until a date,
   is a `warn`. The exception is CNSA 2.0: its policy is the suite itself,
   which has no classical pair, and says that the suite is not mandatory yet.
   What the standard leaves open gets a default that says it is the pack's. A test fails if a rule has no source or
   is not in the pack's page.
4. **Never "compliant"**: each file and page says what it does not cover.

## Consequences

- A new version of a standard is a change of a file and its page, released
  with the next command line. Who copied the old one is not told: each file
  has the version and the date it was written against.
- The rules for CNSA 2.0 and most of those for the ENS were not checked in the
  documents themselves, whose sites refused automated reading. The files say
  so, until somebody reads them.
- Cryptoperiods are in recipes, as `rotate_every`: no rule can refuse a key for
  its age. A key not made by a recipe is not covered, and the pages say it.
