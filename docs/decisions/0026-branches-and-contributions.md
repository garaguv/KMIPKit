# 0026. Branches and contributions: `main`, branches named for a package's release, pull requests, the DCO

**Status:** Accepted · 2026-12-09; amended the same day by
[0027](0027-branch-names-and-merges.md) (the names of branches and where
each may be merged: `fix/` is free, `release/<name>` may release several
packages, and a pull request comes only from seven prefixes), and on
2026-12-26 (`main` is protected). Supersedes
[0009](0009-commit-directly-to-master.md). Amends
[0021](0021-versions-and-releases.md) (releases are made from `main` and
from `release/` and `hotfix/` branches, not from `master` alone) and
[0025](0025-publishing-to-registries.md) (the registries' environments
accept those branches).

## Context

[0009](0009-commit-directly-to-master.md) let the maintainer commit
directly to `master` during the build-out, and said a later record would
bring in pull requests and review rules when other contributors joined.
They are about to.

Several things a repository with more than one person needs did not
exist: a place where a release can be stabilised while other work goes on,
a way to fix a released version when the default branch has moved past
it, rules that keep a release line and its tags from being rewritten, a
way for GitHub to ask the right person for a review, templates for issues
and pull requests, a code of conduct, and a statement of what a
contributor certifies about the code they send.

Five packages are released apart, each with its own version and tag
([0021](0021-versions-and-releases.md)): `rust-vX.Y.Z`, `c-vX.Y.Z`,
`java-vX.Y.Z`, `python-vX.Y.Z`, `bindings/go/vX.Y.Z`. A branch that
prepares a release prepares the release of one of them.

## Decision

- **The default branch is `main`** (renamed from `master` on 2026-12-09).
  Everything lands there first, or comes back to it; releases are normally
  made from it, as before.
- **Branches with a package and a version in their name**, for the work
  that leads to a release:

  | Branch | For | Cut from | Merges into | Releases |
  |---|---|---|---|---|
  | `release/<package>-X.Y.Z` | Stabilising a release while `main` goes on | `main` | Its fixes come by pull request; after the release it is merged back into `main` | `<package>` X.Y.Z, when its last commit bumps the version |
  | `hotfix/<package>-X.Y.Z` | An urgent fix of a released version (a PATCH: Z above 0) | The tag of the release it fixes | After the release: back into `main` if that line is `main`'s; otherwise the fix reaches `main` by a pull request of its own | `<package>` X.Y.Z, when its last commit bumps the version |
  | `fix/<package>-X.Y.Z` | A fix aimed at that coming release | `main`, or the `release/` or `hotfix/` branch it goes into | That branch, by pull request | Nothing |

  `<package>` is one of `rust`, `c`, `java`, `python`, `go`: the names of
  the release workflow and of `cargo xtask release versions`. Any other
  name (`feat/...`, `docs/...`, `fix/<anything else>`, a fork's branch) is
  a topic branch, merged into `main` by pull request.
- **A release or hotfix branch releases its package, at its version, and
  nothing else.** The release workflow releases from `main` as before
  (every package whose version is new), and also from a `release/` or
  `hotfix/` branch, where it considers only the package of the name. As on
  `main`, the release is the commit that bumps the version and moves the
  changelog: the fixes come first, while the package is still at its old
  version, and that commit comes last. On such a branch the version may
  be below the package's last release (a hotfix of an older line),
  provided it is above the last release of its own MAJOR.MINOR; such a
  release is not marked as the repository's latest. A fix that needs two packages (a fix of the core that Python's
  wheels carry: C and Python) is two branches, the second cut from the
  first once the fix is in it.
- **The name is checked against the tree.** `cargo xtask release branch
  <name>` fails when the package of a `release/`, `hotfix/` or `fix/`
  branch is past the version of the name; when a `release/` or `hotfix/`
  branch has its package at that version and its changelog has no section
  for it; and when a `release/` or `hotfix/` name is not of the form. CI
  runs it on every push and pull request (for the branch a pull request
  goes into, and the one it comes from unless it is a fork's), and the
  release workflow runs it before it releases from such a branch.
- **No maintenance branch per line; tags are enough.** A fix of an older
  MINOR is a `hotfix/` branch cut from that line's last tag, released, and
  kept. The next fix of the same line is cut from the new tag. While the
  packages are 0.x, only the latest release of each is supported
  ([releases](../releases.md#what-is-supported)), so this should be rare.
  If a line ever needs fixes often, a long-lived `release/<package>-X.Y`
  branch is the next step, by a record that supersedes this point.
- **`main` is protected since 2026-12-26**, by a ruleset that nobody goes
  around, the maintainer neither: changes by pull request, with the
  required checks of the workflows a release waits for, no force push, no
  deletion. Until then the maintainer committed to it directly. It asks
  for no approval while there is one maintainer, because GitHub lets
  nobody approve their own pull request; with a second one it will ask for
  one approval and the code owners' review.
- **`release/` and `hotfix/` branches are protected now**, by rulesets:
  never force-pushed or deleted, by anyone; changed by pull request, with
  one approval, the code owners' review and the required checks. The
  maintainer (the repository's administrators) may push to them directly,
  to cut them and to commit a release; everyone else goes through a pull
  request. They are kept after the release: with the tag, they are the
  record of what was stabilised.
- **`fix/` branches are working branches**: no ruleset. Their author may
  rebase and force-push them, and they are deleted when merged. What
  protects a release is the rules of the branch they merge into.
- **Release tags are protected**: no one moves or deletes a tag
  `rust-v*`, `c-v*`, `java-v*`, `python-v*` or `bindings/go/v*`. Who may
  create one is not restricted: in a repository of a personal account
  GitHub refuses GitHub Actions as a bypass actor of a ruleset (HTTP 422,
  tried on 2026-12-09), so a creation rule would stop the release
  workflow as well. In an organization's repository it can be added.
- **Pull requests are squashed** into one commit on `main`: the pull
  request's title as its first line, the messages of its commits (their
  sign-offs with them) as its body. A `release/` or `hotfix/` branch is
  merged back with a merge commit, so that the commit its tag names is in
  `main`'s history. Rebase merges are off. History is not required to be
  linear, since merge-backs are merge commits.
- **The Developer Certificate of Origin, not a contributor licence
  agreement.** Every commit of a pull request carries `Signed-off-by:`
  with its author's address (`git commit -s`): its author certifies the
  [DCO 1.1](https://developercertificate.org), that they have the right to
  send it under the project's licence. A job of CI checks it on every pull
  request, except on Dependabot's commits (a bot certifies nothing; its
  commits only change versions, and the maintainer reviews them). The maintainer signs off his own commits too, from this record
  on, so that any branch can go through a pull request. No CLA: the code
  stays Apache-2.0 for everyone, with no assignment and no form to sign,
  and section 5 of the licence already licenses a contribution under its
  terms.
- **Signed commits are recommended, not required.** Requiring them would
  stop every contributor who has not set up signing; the commits GitHub
  makes when it merges a pull request are signed by GitHub. Required
  signatures are the maintainer's to add to the rulesets once his own
  commits are signed.
- **Who reviews**: `.github/CODEOWNERS` names the owner of each area (the
  Rust library, C, each binding, the tables and generators, the
  verification, the workflows, the policies). One person today, written
  per area so that a second is added on one line.
- **What comes with it**: a code of conduct (the Contributor Covenant 2.1,
  reports through the repository's private reporting channel, not an
  e-mail address); issue forms (bug, feature, interop report, question;
  vulnerabilities go to private reporting); a pull request template with
  the checklist of the project's rules; Dependabot, weekly, one grouped
  pull request per ecosystem; a set of labels; and repository settings:
  squash and merge commits, branches deleted on merge, no wiki (the
  documentation is in the repository), no discussions (questions are
  issues, one place for one maintainer to read), Dependabot alerts and
  security updates, secret scanning with push protection, actions pinned
  by commit required, workflows of first-time contributors approved by
  hand, the token of workflows read-only by default. The settings and
  rulesets are applied by the maintainer with GitHub's API; the commands
  are kept outside the repository, and
  [branching](../branching.md#what-github-enforces) lists what they set.

## Consequences

- A contributor works on a topic branch and opens a pull request to
  `main`; CI runs on it with a read-only token and no secret, from a fork
  as from the repository. The registries' secrets stay in environments
  that only the release workflow, from `main`, `release/*` or `hotfix/*`,
  reaches, after the maintainer's approval.
- Most releases are still a commit to `main`. A `release/` branch is used
  when a release needs time while `main` takes other work; a `hotfix/`
  branch when a released version needs a fix and `main` holds what is not
  ready.
- A release branch merged back brings conflicts in the changelogs when
  `main` has moved: resolved by hand in the merge, keeping both the new
  release's section and `main`'s *Unreleased*.
- The release workflow runs the definition of `main` for every branch
  (that is how `workflow_run` works), and builds what the branch's commit
  has. A branch cut from a commit older than this record would not run CI
  on push (its workflows named `master`) and so would not release; none
  exists, since nothing was released before it.
- Until `main` is protected, a change by the maintainer lands before its
  checks run, as [0009](0009-commit-directly-to-master.md) allowed; the
  releases still wait for every required workflow.
- A contributor who did not sign off a commit is asked to amend it
  (`git rebase --signoff`); history from before this record has no
  sign-offs, and needs none.
