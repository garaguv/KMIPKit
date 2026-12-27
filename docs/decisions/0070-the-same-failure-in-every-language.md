# 0070. The same failure in every language

**Status:** Accepted · 2026-12-26. [0084](0084-one-way-in-the-eight-languages.md)
changed its last point on 2026-12-27. Adds to [0020](0020-the-bindings.md) (a
binding offers all that Rust offers) and to
[0018](0018-errors-have-a-kind-with-a-number.md).

## Context

The eight languages offer the same operations, and a comparison of what they do
when something is wrong found that they did not fail alike. `destroy(None)` in a
batch destroyed the key just made in Python, Node.js and Go, and was refused in
Java and C#. A file that did not open was sealed as an empty document in C++,
and as an empty array in C#. A trace that threw was silent in four languages
and said in different words in the rest.

## Decision

A mistake of a program has one outcome in every language, unless the language
cannot tell it from something right:

- **What is missing is refused, and what is empty is sent.** A null identifier
  or null data is an error before anything is sent; an empty text or empty data
  is a value, and the server answers. The *ID Placeholder* is always said, never
  the meaning of a missing identifier. A request written field by field is sent
  as written. In Go `TextID("")` is an empty text, and `ID{}` is a missing one.
  C cannot tell a missing one from a field not wanted, and its page says
  so.
- **A closed object says so in a type of its own**, which is still of the type
  it had.
- **What a function of the program throws, where nobody waits for it, is said in
  the logs in the same words**: `a trace failed; the call goes on`, `a listener
  of findings failed; the request goes on`, `a listener of changes failed; the
  store goes on`.
- **A setting that does nothing is said in the logs, not refused**: a program
  that connects today must connect.
- **A shortcut without an identifier, or without data, is refused in every
  language**, although the guides of 1.3.0 for Python, Node.js and Go said that it
  leaves the field out. It is the safe way
  ([0084](0084-one-way-in-the-eight-languages.md)).

## Consequences

- Each rule has a test in each language it is of, under the same names where the
  language allows it (`same_everywhere_test.go`, `test_same_everywhere.py`).
- A new function that takes an identifier or data follows the first rule: the
  generators of the shortcuts (`crates/xtask`) write the check.
- A new function of the program that the library calls and nobody waits for has
  its words here first.
