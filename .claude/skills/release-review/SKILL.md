---
name: release-review
description: Before a release of KMIPKit is published, a second review of the code by another model (Codex, through ~/.cache/codex2/run.sh), read-only, of the diff since the package's previous tag, and a second pass over what changed after the first. Use when a release is being prepared, or when asked for /release-review.
---

# Review before a release

Publishing cannot be undone, so before it the code goes to a model other
than the one that wrote it. This prepares and runs that review, and checks
what it finds before anything is fixed.

## Arguments

The packages being released, by their names in the table of
[docs/releases.md](../../../docs/releases.md), which gives the tag of each.
None given: every package with lines under *Unreleased* in its `CHANGELOG.md`, or
named by a file of `docs/changes`.

## Steps

1. **The range.** For each package, its previous tag:
   `git tag --list '<prefix>-v*' --sort=-v:refname | head -1` (for Go,
   `bindings/go/v*`, and `bindings/go-agility/v*`). The review covers
   `<tag>..<commit>`, the commit that will be published. Several packages: the
   oldest of their tags, so the whole change is seen once. A package with no
   tag yet is reviewed whole.

2. **The copy.** The reviewer reads a clone of this repository in
   `~/.cache/codex2/`, by default `kmipkit`, and sees no other folder of the
   projects. Bring it only the commit to review and the tags, from the root of
   this repository:

   ```bash
   git -C ~/.cache/codex2/kmipkit fetch --tags "$PWD" HEAD
   git -C ~/.cache/codex2/kmipkit checkout --detach FETCH_HEAD
   ```

   Only the public library goes there: nothing of a private repository, no
   material of a maker, no key.

3. **The task**, in `~/.cache/codex2/<name>.txt`. It begins with
   `~/.cache/codex2/common-151.txt`, with its versions and commits put up to
   date. That text says what KMIPKit is, that nothing may be changed, built or
   run, how to read the diff, and what a finding must have: its severity, the
   file and the line, a concrete case that goes wrong, and the smallest fix.
   After it, the part to review:
   - the range, as the `git diff` to read;
   - what to look at first: correctness, memory and threads at the C ABI and
     in the bindings, secrets that could leak in errors or logs, departures
     from KMIP, anything one language does that the others do not, the release
     workflow, and pages that say what is not true.

   A big range goes in several tasks, one for each part, or it is not read
   whole.

4. **The run**, one task at a time, in the background:

   ```bash
   ~/.cache/codex2/run.sh <name> [<copy>]
   ```

   The answer is `~/.cache/codex2/out/<name>.md`, and the log is beside it. The
   script starts nothing when the quota is near its limit, and says so: then
   wait or tell the maintainer, and do not go round it. An answer without
   findings that does not list the files it read is not a review: look at the
   log and ask again.

5. **Verify every finding** against the code before believing it: the
   reviewer runs nothing, and some are wrong. Keep the ones that hold, with
   the evidence, and say which were discarded and why. Those that hold are
   fixed, each with its test.

6. **The second pass.** What changed after the first review has been read by
   nobody. Repeat steps 2 to 5 with a new task that gives the commit already
   reviewed and asks only for `git diff <reviewed> <new>`: the fixes, whether
   a test could pass without its fix, and the changelogs and pages of the
   version. Repeat it until what changes is not code.

7. **Report** to the maintainer, in Spanish: what was reviewed (range, size,
   passes), the findings that held, most severe first, and what was done with
   each, those discarded, and what the reviewer did not get to read. Publishing
   waits for the maintainer's word.
