# 0081. One list of tests for every language

**Status:** Accepted · 2026-12-26, from KMIPKit 1.5.0 on. Follows
[0020](0020-the-bindings.md) and
[0070](0070-the-same-failure-in-every-language.md).

## Context

[What each language has](../languages.md) said that a behaviour was there, and
each language tested it in its own way, under its own name. Nobody could see
from the outside that one of them had no test for it, or tested something else.

## Decision

- **One list, as data**: [`tests/common/cases.txt`](../../tests/common/cases.txt).
  Each case has a name that does not change, what is done and what has to happen.
- **One test for each case in each language, under that name.** It is an ordinary
  test of the package, in the tool that language uses.
- **`cargo xtask check` compares the names** of the list with those in the source
  of the tests, so a missing one fails the same check as the other rules. A
  language is left out of a case only with a note that says why, and only after
  trying it.
- **What can be said with data is said once.** The bytes, limits and statuses are
  in the list, and the vectors in the files that they already had. Each test reads
  them from there.
- **What any server of KMIP can answer is not here** but in the verification
  programs, which already say the same in the eight languages.

## What was not chosen

- **A program that runs the cases in every language**, with the steps in the list
  too. It needs an interpreter of its own in the eight, and a failure would point
  at it and not at the line that is wrong.
- **To read the results of the tests**, and not their source. Eight formats, and a
  check that needs everything built. The source is read in less than a second.

## What the check does not prove

- **That a test does what its case says.** It sees the name, that it is marked as
  a test, and that the name of its data is in the same file. Whoever reviews the
  change compares the test with the case.
- **That the tests ran, or passed.** The workflow of each language does. A test
  that returns early, or that is left out of a build by a condition of its own, is
  not seen: the check knows the usual ways of skipping, and reads line by line.
- **That what is common is all in the list.** The rows without a case are those
  that the page does not name in [the tests of each row](../languages.md#the-tests-of-each-row).

## What has no case

What the C library decides for the seven that use it, and its own tests hold: how
data that was cut or changed fails to open, the times between attempts, the hints
of an error, the rules of a policy. A case is worth its eight tests where each
language has code of its own: how it gives a value, a text, a time or an error,
and what it does with a function of the program.

## Consequences

- A behaviour that all share costs one case and eight tests, in one change.
- The list found, on its first day, a trace of Rust that lost the answer of the
  call when it panicked, a request hook of Rust that did the same, and a time of
  Node.js that the other languages rounded and it refused.
