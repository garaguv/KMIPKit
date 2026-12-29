# Branches, pull requests and releases

Which branch to work on, what it is named, where it may be merged, how a
change reaches `main`, and how a release is stabilised or a released
version fixed. The reasons are in
[decision 0026](decisions/0026-branches-and-contributions.md) and
[decision 0027](decisions/0027-branch-names-and-merges.md), which amends
it; what a release is and how it is made, in [releases](releases.md).

## Summary

| Branch | What for | Cut from | Goes into, by pull request | Who pushes |
|---|---|---|---|---|
| `main` | Everything, first. Releases are normally made from it. | | | Nobody: it changes only by pull request |
| `feature/<name>` | New functionality | `main` | `main` | Its author |
| `fix/<name>` | A fix | `main`, or the `release/` or `hotfix/` branch it is for | `main`, a `release/` or a `hotfix/` branch | Its author |
| `doc/<name>` | Documentation | `main`, or the `release/` branch it is for | `main` or a `release/` branch | Its author |
| `chore/<name>` | CI, dependencies, maintenance, tooling | `main`, or the `release/` branch it is for | `main` or a `release/` branch | Its author |
| `dependabot/<name>` | Dependabot's own updates | Made by Dependabot | `main` (a `release/` or `hotfix/` branch accepts them too) | Dependabot |
| `release/<package>-X.Y.Z` | Stabilising the release X.Y.Z of one package while `main` takes other work | `main` | After the release, back into `main` | The maintainer; others by pull request |
| `release/<name>` (any other name) | Stabilising a release of several packages: every package whose version is bumped on it | `main` | After the release, back into `main` | The maintainer; others by pull request |
| `hotfix/<package>-X.Y.Z` | An urgent fix of a published version (a PATCH) | The tag of that version | After the release, back into `main`, or the fix goes to `main` apart | The maintainer; others by pull request |

`<package>` is one of [the packages](releases.md#each-package-has-its-own-version):
`rust`, `c`, `java`, `csharp`, `cpp`, `python`, `go` or `node`, one of these with
`-agility` after it (`python-agility`: crypto-agility in that language), `probe`,
`cli`, `java-spring-boot`, `csharp-aspnetcore`, `vscode`, `jetbrains`,
`terraform`, `kubernetes` or `pkcs11`; and X.Y.Z is the
version that package will have: `release/rust-0.2.0`, `hotfix/c-0.1.1`.
The tags these lead to are the packages' own
([releases](releases.md#each-package-has-its-own-version)): `rust-v0.2.0`,
`c-v0.1.1`, `csharp-v0.1.0`, `cpp-v0.1.0`, `python-v0.1.1`, `bindings/go/v0.1.1`. `<name>` is free:
`feature/locate-by-digest`, `fix/decode-crash`, `doc/branching`,
`release/kmip-3.1`, `release/2027-03`.

A pull request comes **only** from a branch named like one of these
(`main` excepted), and goes only where the next table allows. Any other
name, `patch-1`, `feat/x`, `docs/x` or a fork's `main`, is refused
([what checks the names](#what-checks-the-names)).

Most changes need only `feature/`, `fix/`, `doc/` or `chore/` into
`main`. Most releases too: a release is still one commit to `main`
([making a release](releases.md#making-a-release)). The `release/` and
`hotfix/` branches are for when `main` holds something that must not be
released yet.

## Which branch goes into which

| Into | From | Why |
|---|---|---|
| `main` | `release/`, `hotfix/`, `fix/`, `feature/`, `chore/`, `doc/`, `dependabot/` | Everything reaches `main`: changes, and the release branches merged back. |
| `release/...` | `fix/`, `chore/`, `doc/`, `dependabot/` | A release branch is a freeze. It takes only what the release needs to ship well: fixes, documentation, the release's own preparation (the version, the changelog, CI) and security updates. A feature that comes late goes into `main` and ships in the next version. |
| `hotfix/...` | `fix/`, `dependabot/` | A hotfix is a published version and the fix it needs, and nothing else; Dependabot for a security update of that version. |
| Any other branch (`feature/x`, `fix/y`, ...) | Anything | Not checked: those are working branches. What reaches `main`, a `release/` or a `hotfix/` branch from them is checked then. |

`cargo xtask branches rules` prints the same rules.

## A change: a branch and a pull request

```sh
git switch main && git pull
git switch -c feature/locate-by-digest
# ... the change, with its tests, its documentation in every language, its file in docs/changes
git commit -s                                  # -s: the sign-off, below
git push -u origin feature/locate-by-digest    # or to your fork
gh pr create --base main                       # or on GitHub's page
```

- **The name** says what the branch is: `feature/` for something new,
  `fix/` for a fix, `doc/` for documentation alone, `chore/` for CI,
  dependencies, maintenance or tooling. After the prefix the name is
  free. From a fork too: GitHub's web editor proposes `patch-1`, which is
  refused; name the branch before proposing the change. A branch with
  another name is renamed (`git branch -m feature/x`,
  `git push -u origin feature/x`) and the pull request opened again from
  it: a pull request cannot change the branch it comes from. **The file of a
  vendor alone** (`vendors/<short name>/vendor.yaml`) may come from any
  branch, `patch-1` too: it is not merged as it is, but taken into a
  `feature/` branch with the code made from it
  ([vendors](vendors.md#what-happens-next)).
- **One subject per pull request.** What it must contain is the checklist
  of its template: tests, the documentation of every language it touches,
  [a file in `docs/changes`](releases.md#writing-down-a-change) for the changelogs, no protocol number
  typed by hand ([CONTRIBUTING](../CONTRIBUTING.md#hard-rules)).
- **The sign-off.** Every commit ends with
  `Signed-off-by: Your Name <your@address>`, the address of the commit's
  author: `git commit -s` writes it. It says you may send the change under
  the project's licence: the [Developer Certificate of
  Origin](https://developercertificate.org)
  ([CONTRIBUTING](../CONTRIBUTING.md#signing-off-commits-dco)). The job
  `sign-off (DCO)` checks every commit of the pull request (except
  Dependabot's, which cannot sign off); a
  commit without it is fixed with
  `git rebase --signoff origin/main` and a push with `--force-with-lease`.
- **CI runs on it**, from a fork as from the repository: every workflow
  of [testing](testing.md#continuous-integration), with a read-only token
  and no secret, and the check `branch names`. The first pull request of
  someone who has never contributed waits until the maintainer lets its
  workflows run.
- **Review.** GitHub asks the [code owners](../.github/CODEOWNERS) of what
  it changes. The maintainer reviews, asks for changes as comments, and
  merges when the checks pass.
- **Merge: squashed.** The pull request becomes one commit on `main`. Its
  first line is the pull request's title (for a pull request of one
  commit, that commit's), as [CONTRIBUTING](../CONTRIBUTING.md#commit-messages)
  describes; its body, the messages of the commits, sign-offs included,
  which the one who merges may shorten to the why. Rebase on `main` when
  asked (`git rebase origin/main`, then `git push --force-with-lease`).
  The branch is deleted after the merge.

## Stabilising a release: a `release/` branch

When a release (say Rust 0.2.0) needs time to settle while `main` takes
changes that must not be in it:

```mermaid
flowchart LR
  m1["main"] --> m2["main: other work, features"] --> m3["main: merge of release/rust-0.2.0"]
  m1 -->|cut| r1["release/rust-0.2.0: fixes"]
  f1["fix/decode-crash"] -->|pull request| r1
  r1 --> r2["release/rust-0.2.0: version 0.2.0, changelog<br/>tag rust-v0.2.0"]
  r2 -->|merge back| m3
```

1. **Cut it from `main`**, where the package is still at its last
   release (0.1.x):

   ```sh
   git switch main && git pull
   git switch -c release/rust-0.2.0
   git push -u origin release/rust-0.2.0
   ```

2. **Only what the release needs comes into it**, by pull request: fixes
   from `fix/` branches, documentation from `doc/`, the release's
   preparation and CI from `chore/`, security updates from Dependabot,
   each cut from the release branch (`git switch -c fix/decode-crash
   release/rust-0.2.0`) and proposed to it
   (`gh pr create --base release/rust-0.2.0`). No `feature/` branch: the
   branch is a freeze, and what is new goes to `main`, for the next
   version.
3. **The release is its last commit**, as on `main`: the version bumped
   to 0.2.0 in [the package's file](releases.md#each-package-has-its-own-version)
   and the changes of `docs/changes` gathered (`cargo xtask changelog gather`)
   and moved with the lines of *Unreleased* under `## [0.2.0] - <date>` in its
   changelog, nothing else. When CI, Java, C#, C++, Python, Go, Node and Dependencies
   have passed on it, the release workflow makes the tag `rust-v0.2.0` and
   [the GitHub release](releases.md#one-release-for-every-package), then publishes to the registry after the
   maintainer's approval ([releases](releases.md#making-a-release)).
   Until that commit, a push to the branch releases nothing.
4. **Merge it back into `main`**, with a merge commit (not squashed), so
   that the released commit is in `main`'s history and the fixes reach
   `main`: a pull request from `release/rust-0.2.0` to `main`. If `main` has moved, the
   changelog conflicts: keep both the `## [0.2.0]` section and `main`'s
   *Unreleased*. `main` then has the package at 0.2.0, and the release
   workflow, finding the tag made, does nothing more.
5. **The branch stays**: it cannot be deleted. With the tag, it is the
   record of what was stabilised.

A branch `release/<package>-X.Y.Z` releases **its package and no other**,
and only at X.Y.Z: a change of another package's version on it is
ignored by the release workflow.

### A release of several packages: `release/<name>`

When several packages are released together (a new KMIP version that
reaches the crate, the C library and the bindings, or the releases
of one month), the branch takes a name of its own instead of a package's:
`release/kmip-3.1`, `release/2027-03`. It is cut, fed, merged back and
kept as above. What it releases is what `main` would: **every package
whose version is bumped on it** and has no tag yet, each above its last
release, each with the section of its version in its changelog (the
release workflow and `cargo xtask release branch` refuse a package
released before whose version has no section).

The name must not start like a package's release: `release/rust-0.2`,
`release/rust-v0.2.0`, `release/rust` and `release/go-live` are refused,
as a release of one package written wrong, so that a typing mistake does
not release every bumped package. Keep the name to one level
(`release/kmip-3.1`, not `release/kmip/3.1`): the registries'
environments accept `release/*`, where `*` does not match `/`, for a
release started by hand ([releases](releases.md#environments-and-secrets)).

## Fixing a released version: a `hotfix/` branch

When a published version needs a fix now, and `main` holds changes that
must not go out with it. The branch starts from **the tag of the release
it fixes**, so that it holds exactly that release:

```sh
git fetch --tags
git switch -c hotfix/c-0.1.1 c-v0.1.0
git push -u origin hotfix/c-0.1.1
```

The name is strict: `hotfix/<package>-X.Y.Z`, Z above 0 (a PATCH), and a
tag of that package for X.Y.W with W below Z must exist (`c-v0.1.0`
here): a hotfix fixes what was published. What is not released yet is
fixed on a `fix/` branch, into `main` or its `release/` branch.

Then as for a release branch: the fix, by pull request from a `fix/`
branch cut from it (or committed by the maintainer), and Dependabot's
security updates; nothing else. The bump to 0.1.1 and its changelog
section come last; the release workflow releases `c-v0.1.1`.

After the release:

| `main`'s version of the package | What happens to the fix |
|---|---|
| Still in the same MINOR line (0.1.x): `main` has not released 0.2.0 | Merge the branch back into `main`, with a merge commit, as for a release branch. |
| Already past it (0.2.0 released) | Do not merge the branch back. The fix reaches `main` by a pull request of its own, if `main` still has the bug: cherry-pick it (`git cherry-pick -x <commit>`) onto a `fix/` branch from `main`. |

### A fix of an older MINOR

There is no maintenance branch per line: the tags are enough. To fix 0.1
when 0.2 is out, cut `hotfix/rust-0.1.3` from `rust-v0.1.2`, the last
release of 0.1. The release workflow accepts on a hotfix branch a version
below the package's last release, if it is above the last release of its
own MAJOR.MINOR (0.1.3 above 0.1.2), and does not mark that release as the
repository's latest. The next fix of 0.1 starts from `rust-v0.1.3`.

Only the latest release of each gets fixes
([what is supported](releases.md#what-is-supported)): fixing an older
MINOR is the maintainer's choice, for a security fix for example.

### A fix that two packages need

The Python wheels carry the C library
([which packages a change releases](releases.md#which-packages-a-change-releases)).
A fix of the core that Python users need is two releases, so two branches:
`hotfix/c-0.1.1` from `c-v0.1.0`, released first; then
`hotfix/python-0.1.1` cut from the released commit of `hotfix/c-0.1.1`
(the tag `c-v0.1.1`), so that the wheels carry `kmipkit_c` 0.1.1, and
released with Python's own bump. If the Python release being fixed was
not made from the same commit as the C one, check first that the Python
binding there is the released one
(`git diff python-v0.1.0 c-v0.1.1 -- bindings/python` shows nothing but
what the fix needs). Each branch releases its own package; the Python
release's notes name the C release.

## Working branches: `fix/`, `feature/`, `chore/`, `doc/`

Cut from the branch they will go into, merged into it by pull request,
deleted after. Their author may rebase and force-push them; nothing
protects them. A pull request into one of them (two people working on a
feature, say) is not checked: what protects `main` and the releases is
the check on the pull request that finally goes there.

## What checks the names

GitHub cannot refuse a branch name in this repository: a ruleset rule on
branch names (`branch_name_pattern`) is refused on the free plan of a
personal account (HTTP 422: [decision 0027](decisions/0027-branch-names-and-merges.md)). So the names are
enforced where they matter, on the pull request, by three things:

**The check `branch names`**: the job of
[`branches.yml`](../.github/workflows/branches.yml), on every pull
request (opened, pushed to, reopened, or moved to another base), from a
fork as from the repository. It runs
`cargo xtask branches check --head <branch> --base <branch>`, which fails
with the rules when the pull request is not allowed. The rulesets of
`main`, `release/` and `hotfix/` require it
([what GitHub enforces](#what-github-enforces)). The same command in a
clone:

```sh
git fetch --tags
cargo xtask branches check --head "$(git branch --show-current)" --base main
```

| The pull request | Passes when |
|---|---|
| Into `main`, a `release/` or a `hotfix/` branch | It comes from a name of [the table](#which-branch-goes-into-which) that the branch it goes into takes. |
| From or into `release/<package>-X.Y.Z` | The version is X.Y.Z, three numbers; `release/<anything else>` is a release of several packages, unless it starts like a package's release (`release/rust-0.2`, `release/rust`: refused). |
| From or into `hotfix/<package>-X.Y.Z` | Z is above 0, and a tag of the package for X.Y.W, W below Z, exists (`c-v0.1.0` for `hotfix/c-0.1.1`; for Go, `bindings/go/v0.1.0`). |
| Into any other branch | Always: not checked. |

A pull request that is refused stays open. The log of the check gives the
rules; to go on, change the base if that is what is wrong, or, for a wrong
name, push the commits to a branch with an allowed name and open a new pull
request from it, since GitHub cannot move an open pull request to another
branch.

**`cargo xtask release branch <name>`** checks what a `release/` or
`hotfix/` branch releases against the versions and changelogs of the
tree, and prints it:

| Name | Passes when | Prints |
|---|---|---|
| `release/<package>-X.Y.Z`, `hotfix/<package>-X.Y.Z` | The package is not past X.Y.Z; once at X.Y.Z (the release), its changelog has `## [X.Y.Z]` and none of its changes waits in `docs/changes`. | `release rust 0.2.0`, `hotfix c 0.1.1` |
| `release/<any other name>` | Every package released before has the section of its version in its changelog. | `coordinated` |
| A `release/` or `hotfix/` name of another form | Never: `release/rust-0.2`, `hotfix/urgent`, `hotfix/c-0.2.0` (not a PATCH) | |
| Anything else | Always | `none` |

CI runs it in the job `fmt, clippy, doc, repository rules`: on a push,
for the branch; on a pull request, for the branch it goes into and the
one it comes from (unless from a fork), against the tree the merge would
make. The release workflow runs it before it releases from a `release/`
or `hotfix/` branch.

**What this does not stop.** Anyone with write access to the repository
can still create and push a branch with any name, `release/` and
`hotfix/` ones of a wrong form included, and anyone can in a fork. Such a
branch cannot be merged into `main`, a `release/` or a `hotfix/` branch
by a pull request: the check fails and the rulesets require it. The
maintainer, as administrator, may go around the check on the `release/` and
`hotfix/` branches, and GitHub records it; on `main` nobody may. Today the maintainer is the only one
with write access.

**Dependabot's branches** are named `dependabot/<ecosystem>/...`
(`dependabot/cargo/...`, `dependabot/github_actions/...`). GitHub does not
let the prefix change; [`.github/dependabot.yml`](../.github/dependabot.yml)
keeps the default separator `/`, which the check needs.

## What runs where

| Branch | CI, Java, C#, Cpp, Python, Go, Node, Dependencies, Fuzz, CodeQL, zizmor | Release workflow |
|---|---|---|
| `main` | On every push | Releases every package whose version is new |
| `release/<package>-X.Y.Z`, `hotfix/*` | On every push | Releases the branch's package, once at the branch's version |
| `release/<any other name>` | On every push | Releases every package whose version is new, as `main` |
| A pull request, into any branch | On every push to it (with no secret, from a fork too), and the check `branch names` | Never |
| A pull request with one or more `vendors/<short name>/vendor.yaml` and nothing else | None of them: only [`vendors.yml`](../.github/workflows/vendors.yml), which checks the file and compiles what is made from it. The checks `main` requires stay pending, so it cannot be merged | Never |
| Anything else (`fix/*`, `feature/*`, `chore/*`, `doc/*`) | Only through their pull request, or by hand (`gh workflow run ci.yml --ref <branch>`) | Never (a dry run by hand: [releases](releases.md#making-a-release)) |

Also on a schedule, on `main`: CI, Java, C#, C++, Python, Go, Node, CodeQL and zizmor
weekly, Dependencies and Fuzz every night, for what changes without a commit (a new compiler, a new
advisory).

## What GitHub enforces

Rules set in the repository's settings, not in a file of it: the
maintainer applies them with GitHub's API.

| What | Rules | Who may go around them |
|---|---|---|
| `main` | Changed only by pull request, squashed or with a merge commit, with the checks below passed (ruleset "main: pull requests and checks", since 2026-12-26). Never force-pushed, never deleted. No approval is required while there is one maintainer: GitHub lets nobody approve their own pull request ([decision 0026](decisions/0026-branches-and-contributions.md)). | No one |
| `release/**`, `hotfix/**` | Never force-pushed, never deleted. | No one |
| `release/**`, `hotfix/**` | Changed by pull request: one approval, the code owners' review, approval after the last push, conversations resolved, the checks below passed with the branch up to date. | The administrators (the maintainer), who may push directly |
| `fix/**`, `feature/**`, `chore/**`, `doc/**` and every other branch | None | |
| Tags `v*` (the releases of KMIPKit, from 1.4.0 on), `rust-v*`, `c-v*`, `java-v*`, `python-v*`, `bindings/go/v*`, `probe-v*`, `csharp-v*`, `cpp-v*`, `rust-agility-v*`, `c-agility-v*`, `java-agility-v*`, `csharp-agility-v*`, `cpp-agility-v*`, `python-agility-v*`, `bindings/go-agility/v*`, `bindings/go/otel/v*`, `cli-v*`, `java-spring-boot-v*`, `csharp-aspnetcore-v*`, `vscode-v*`, `jetbrains-v*`, `node-v*`, `node-agility-v*`, `pkcs11-v*`, `kubernetes-v*`, `terraform-v*` | Never moved, never deleted. | No one |
| The same tags | Not restricted on creation: in a repository of a personal account GitHub does not let GitHub Actions go around a ruleset, so a rule on who creates them would stop the release workflow too. Anyone with write access could create one; the release workflow and the maintainer are the only ones who should. | |
| Branch names | Not restricted on creation: GitHub refuses a rule on branch names on this plan. Enforced on pull requests by the check `branch names` ([what checks the names](#what-checks-the-names)). | |

**The checks** a pull request into `main`, `release/` or `hotfix/`
needs: `CI passed`, `Java passed`,
`C# passed`, `C++ passed`, `Python passed`, `Go passed`, `Node passed` (each
the last job of its workflow, which passes only when every other job of the
workflow did), `cargo-deny`
(Dependencies), `audit the workflows` (zizmor) and `branch names`. The
first eight are the workflows a release waits for; then the audit of the
workflows themselves, and the branch model.

**Repository settings**: squash and merge commits allowed, rebase merges
not; branches deleted after their pull request is merged (not the
protected ones); no wiki, the documentation is in the repository; no
discussions, questions are issues; Dependabot alerts and security updates,
and version updates once a week ([`.github/dependabot.yml`](../.github/dependabot.yml));
secret scanning, with push protection; private vulnerability reporting
([SECURITY.md](../SECURITY.md)); actions must be pinned to a commit; the
workflows of a first-time contributor wait for the maintainer's approval;
the token of a workflow is read-only unless the workflow asks for more.
The registries' environments (`crates-io`, `pypi`, `npm`, `maven-central`,
`nuget`, `terraform-registry`, `ghcr`) accept `main`, `release/*` and
`hotfix/*`, and each waits for the maintainer's approval; that of the editors'
marketplaces (`marketplaces`) has no protection yet, and no secret
([registries](releases.md#environments-and-secrets)).
