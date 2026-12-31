# Contributing to KMIPKit

Thank you for helping. KMIPKit aims to be a KMIP client that anyone can
read, audit and extend, so the rules below favour clarity over cleverness.

A vulnerability is not reported here: see [`SECURITY.md`](SECURITY.md).
Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

In one screen: work on a branch named `feature/...`, `fix/...`,
`doc/...` or `chore/...` and open a pull request to `main` (other names
are refused: [branches](#branches-and-pull-requests)); sign off every commit,
`git commit -s` ([the sign-off](#signing-off-commits-dco)); run the [local
checks](#local-checks); add the change in every language it concerns, with
its documentation and a file in `docs/changes` that says it for the
changelogs ([hard rules](#hard-rules)). The pull request's template has the
checklist.

## Before you start

1. Read [`docs/architecture.md`](docs/architecture.md) to see where things
   live.
2. Read [`docs/versioning.md`](docs/versioning.md): every change touches
   KMIP versions somehow, and there are strict rules about where
   version-specific logic may go.
3. Skim the [decision records](docs/decisions/README.md) to learn why
   things are the way they are. If you want to change one of those
   decisions, propose a new record.

The task you have probably come for has its own page:

| To | Read |
|---|---|
| Add or change a KMIP operation | [`docs/adding-an-operation.md`](docs/adding-an-operation.md) |
| Add a tag, an enumeration value or a correction to the tables | [`docs/codegen.md`](docs/codegen.md) |
| Add what your KMS, or another, adds to KMIP | [`docs/vendors.md`](docs/vendors.md#adding-a-vendor): you write one file, from an example, and send it; the code is made by us. Nothing of the rest of this page is asked for it, but the [sign-off](#signing-off-commits-dco) |
| Record what a server does differently | [`docs/interop.md`](docs/interop.md) |
| Contribute the profile of a server | [below](#contributing-a-server-profile), and [`docs/profiles.md`](docs/profiles.md#adding-a-profile) |
| Add a check to the verification of a server | [`verifications/README.md`](verifications/README.md#adding-a-check) |
| Change the C ABI or a binding | [`docs/c-abi.md`](docs/c-abi.md), [`docs/java.md`](docs/java.md), [`docs/csharp.md`](docs/csharp.md), [`docs/cpp.md`](docs/cpp.md), [`docs/python.md`](docs/python.md), [`docs/go.md`](docs/go.md), [`docs/node.md`](docs/node.md) |
| Write or run tests | [`docs/testing.md`](docs/testing.md) |
| Release a package, or change the C ABI | [`docs/releases.md`](docs/releases.md) |
| Stabilise a release, or fix a released version | [`docs/branching.md`](docs/branching.md) |

## Requirements

Rust 1.94 or later, OpenSSL with its headers, and a C compiler
([`docs/platforms.md`](docs/platforms.md)). For the fuzzers, a nightly
compiler and cargo-fuzz ([`fuzz/README.md`](fuzz/README.md)). For a
binding, its language: Java 25 with Maven, .NET 10, a C++20 compiler with CMake 3.21+, Python 3.11 with
[uv](https://docs.astral.sh/uv/), Go 1.26, Node.js 22.13.

## Building and testing, per language

From a clone (`git clone https://github.com/garaguv/KMIPKit`), at
its root. Every binding's tests build the C library and the fake server
(`kmipkit-test-server`) with cargo when they need them; nothing needs a
real KMIP server ([testing](docs/testing.md)).

| Part | Build | Test | More |
|---|---|---|---|
| Rust | `cargo build --workspace --locked` | `cargo test --workspace --locked`; with the asynchronous client, `--features kmipkit/tokio` | [testing](docs/testing.md) |
| C | `cargo build -p kmipkit-ffi --locked`; the examples, `make -C crates/kmipkit-ffi/examples` | `cargo test -p kmipkit-ffi` (Unix; compiles and runs the C test program under the sanitizers) | [C building](docs/c/building.md), [testing](docs/testing.md#the-c-abi) |
| Java | `mvn -f bindings/java/pom.xml install -DskipTests` | `mvn -f bindings/java/pom.xml install` | [Java internals](docs/java/internals.md) |
| C# | `dotnet build bindings/csharp/KmipKit.sln` | `dotnet test bindings/csharp/KmipKit.sln` | [C# internals](docs/csharp/internals.md) |
| C++ | `cmake -S bindings/cpp -B bindings/cpp/build && cmake --build bindings/cpp/build` | `ctest --test-dir bindings/cpp/build --output-on-failure` | [C++ internals](docs/cpp/internals.md) |
| Python | `cd bindings/python && uv venv && uv pip install --require-hashes -r requirements-dev.txt && uv pip install --build-constraints requirements-build.txt -e .` (pytest, ruff, mypy and the build backend at the versions CI uses, checked against their hashes) | `.venv/bin/pytest -q`; `.venv/bin/ruff check .`, `.venv/bin/mypy` | [Python internals](docs/python/internals.md) |
| Go | `make -C bindings/go` | `make -C bindings/go test` | [Go internals](docs/go/internals.md) |
| Node.js | `npm run build:addon && npm run build` in `bindings/node`, after `npm ci --ignore-scripts` | `npm test`, `npm run check && npm run lint` | [Node.js internals](docs/node/internals.md) |

## The specification is the source of truth

- Behaviour must follow the OASIS KMIP specification, not another
  implementation. Cite the section you implement in the doc comment, for
  every version it applies to (for example `KMIP 2.1 §6.1.11, KMIP 3.0
  §6.1.12`).
- When the specification is ambiguous or contradicts itself, document the
  choice in the code and, if it affects behaviour, in a decision record.

## Hard rules

Most are checked by CI; a pull request or commit that breaks them will not
be accepted.

- **No hand-written protocol constants.** Tags, enumeration values and
  mask bits come from the generated code in
  `crates/kmipkit/src/**/generated/`. Write `Tag::UniqueIdentifier`, never
  its number. `cargo xtask check` enforces this for tags; reviewers
  enforce it for everything else.
- **No generated code edited by hand.** Change the extracted tables in
  `spec/` or the generator in `crates/xtask`, then run `cargo xtask generate`,
  which writes all the generated code there is, in order.
- **No `unsafe`** in the library (`unsafe_code` is denied), but in
  `crates/kmipkit/src/module.rs`, the few calls to OpenSSL that the crate `openssl` does not
  have ([why](docs/evaluating/security.md#unsafe-and-the-boundary-with-other-languages));
  `cargo xtask check` refuses a second file. Besides it, only
  the two C ABIs, `crates/kmipkit-ffi` and `crates/kmipkit-agility-ffi`, and the
  PKCS#11 module, `crates/kmipkit-pkcs11`, allow it.
- **Every public item is documented.**
- **The library's own words are ASCII.** Messages, hints, details and log
  lines, in Rust and in every binding, are printed on consoles of every
  kind (`cargo xtask check`;
  [decision 0032](docs/decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)).
- **Code written for one server says so.** Anything done only because a
  particular server or device departs from the specification carries an
  `INTEROP` note where it is done: date, server and version, change,
  reason and what the standard says. The format is in
  [`docs/interop.md`](docs/interop.md#marking-code-written-for-a-server);
  reviewers enforce it.
- **The standard is the default.** What a server needs beyond KMIP is an
  option, off unless asked for, never a change of what is sent by default
  ([decision 0013](docs/decisions/0013-standard-first-flexible-on-request.md)).
- **Nothing read from the other end makes the library panic.** A panic
  (`unwrap`, `expect`, an index) is only for what the code itself
  guarantees; what a server sends ends in an `Error`. The fuzzers in
  [`fuzz/`](fuzz/README.md) look for the exceptions.
- **A field that can hold a secret is a `Secret`**, and is listed in
  [`docs/secrets.md`](docs/secrets.md).
- **An error has a kind.** A new variant of `Error` gets an `ErrorKind`; a
  new kind gets the next number and never another's
  ([decision 0018](docs/decisions/0018-errors-have-a-kind-with-a-number.md)).
- **What Rust can do, C can do.** The C ABI is the whole library
  ([docs/c-abi.md](docs/c-abi.md)). Something new in the public API is
  reachable from C in the same change: an operation, by running
  `cargo xtask generate`; a setting, a field in `kmip_options`; anything else,
  a function in `crates/kmipkit-ffi` with its test in `tests/c/abi.c`. The
  headers are generated: never edited
  ([decision 0019](docs/decisions/0019-the-c-abi.md)).
- **What C can do, the bindings can do.** `cargo xtask generate` takes an
  operation or a constant to the six without writing a line. A new function of the
  ABI gets its wrapper in each runtime, with its test
  ([decision 0020](docs/decisions/0020-the-bindings.md)).
- **Every language has everything.** [What each language
  has](docs/languages.md) is the record. A change that adds something, or
  closes a gap, changes its row in the same pull request. A behaviour that all
  have to share gets its case in the list of the common tests, and a test of that
  name in the eight, in the same change
  ([how](docs/testing.md#the-common-tests)).
- **What the client decides is a setting.** A timeout, a number of
  attempts, a size: if the value is the program's to choose, it has a
  reasonable default, a method on the builder, a row in
  [`docs/configuration.md`](docs/configuration.md) and a test in
  `tests/settings.rs`
  ([decision 0017](docs/decisions/0017-client-decisions-are-settings.md)).
- **A new dependency is a decision.** The library has nine
  ([why each](docs/evaluating/supply-chain.md#the-nine-that-were-chosen)),
  and one more behind the feature `profile-files`, the YAML parser
  ([why](docs/evaluating/supply-chain.md#with-profile-files)); another
  needs a reason that outweighs what every user then has to review, and
  must pass [`deny.toml`](deny.toml). The bindings have none.
- **A change says what it changes for users.** A change to a published
  package ([the list](docs/releases.md#each-package-has-its-own-version)) adds, in the same
  commit, a new file to `docs/changes` with the heading, the packages and the
  line for their changelogs ([how](docs/releases.md#writing-down-a-change)).
  No `CHANGELOG.md` is edited: two pull requests would write in the same
  place. `cargo xtask changelog --since <rev>` finds the packages whose code
  changed and that no line was added for; a commit whose change needs
  no line says `Changelog: none` in its message, for itself only. A
  change that breaks the binary interface of the C library (see
  [`docs/releases.md`](docs/releases.md#the-abi-of-the-c-library)) says so
  there, and the next C release gets a new `KMIP_ABI_VERSION`.
- **Tests are never disabled silently.** No `#[cfg(any())]`, no
  commented-out tests. A known failure is marked
  `#[ignore = "reason and tracking note"]`.

## Contributing a server profile

A profile is how a connection talks to one server product at the versions
it was measured at ([docs/profiles.md](docs/profiles.md)); anyone who has
the server can write one, and it is data, not code.

The whole way, from preparing the server to reading the results, is in
[adding-a-server.md](docs/adding-a-server.md). What goes in the pull request:

1. Measure the server with [`kmipkit-probe`](docs/probe.md): it writes the
   profile and a report of every request. It destroys every object it
   makes; `--read-only` makes none. What no setting fixes is in the report
   as *no value works*: open an issue with it.
2. Put the file in `profiles/<product>/profile.yaml`
   ([the format](docs/profiles/format.md)): the directory is the product's
   name in lower case with `-` between its words. Every row has its note;
   make its `evidence` a test that runs without the server where there is
   one (an existing one, or one you add), beside the requests of the
   report. Check it on your own program first: every language loads the
   same file at run time.
3. Run `cargo xtask generate`: it checks the file with the library's loader
   and writes the profile into `crates/kmipkit/src/profiles/generated.rs`
   and the schema. Commit both.
4. Add the product to the table of [profiles](docs/profiles.md#profiles)
   with a section of its settings, its rows to
   [interop.md](docs/interop.md#servers-tested), and the report of the
   probe, and of the verification ([`verifications/`](verifications/README.md)),
   under `docs/interop/` if you can share them: read them first, they have
   the names your server gives. Say it in
   [a file of `docs/changes`](docs/releases.md#writing-down-a-change) that
   names `rust`, `c` and the bindings, whose built-in profiles are the
   library's.

A server that needs something no setting does is not a profile: it is a
new setting, with the standard as its default (see
[the hard rules](#hard-rules)); open an issue first.

## Local checks

Run these before committing; CI runs the same commands.

A hook of git runs the repository rules, the generated files and the
documentation of the crates before each push, the checks CI most often
fails on; turn it on once per clone:

```bash
git config core.hooksPath .githooks
```

Who works with Claude Code gets the project's settings in `.claude/`: a hook
that refuses a commit without its sign-off and `git add -A` (files are added
by name), and `/release-review`, the review of a release by a second model
before it is published.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p kmipkit --all-targets --locked -- -D warnings          # without the asynchronous client
cargo clippy -p kmipkit-agility --features tokio --all-targets --locked -- -D warnings   # crypto-agility with it
cargo clippy -p kmipkit-ffi --all-targets --no-default-features --locked -- -D warnings
cargo test --workspace --locked
cargo test -p kmipkit-agility --features tokio --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --features kmipkit/tokio --locked
cargo xtask check
cargo xtask changelog --since origin/main
cargo xtask generate --check
cargo xtask doc-examples --check
cargo xtask operation-pages --check
cargo xtask server-pages --check
cargo xtask measured --check
```

If the change reaches the C ABI, also the tests of the bindings it touches
([`docs/testing.md`](docs/testing.md#the-bindings)).

If the change touches a Markdown file, or moves or deletes a file one
links to, also the website and its links (with
[mdBook](docs/website/README.md#building-and-previewing-it)):

```bash
cargo xtask site
```

CI also runs the tests on macOS and Windows; the tests of the library
without its asynchronous client (`cargo test -p kmipkit`) and, on Linux,
of the C library without its asynchronous pool and the probe (`cargo test -p
kmipkit-ffi --no-default-features`); builds with the oldest Rust
supported; checks the dependencies against `deny.toml`
(`cargo deny check`, if you have
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny)); and runs the
fuzzers. See [`docs/testing.md`](docs/testing.md#continuous-integration).

## Releasing

A release is a commit to `main` (or, to stabilise a release or fix a
released version while `main` holds other work, to a `release/` or
`hotfix/` branch: [branching](docs/branching.md)); CI makes the tag and the
GitHub release, then publishes to the registries
([`docs/releases.md`](docs/releases.md#making-a-release),
[decision 0021](docs/decisions/0021-versions-and-releases.md),
[decision 0025](docs/decisions/0025-publishing-to-registries.md),
[decision 0026](docs/decisions/0026-branches-and-contributions.md),
[decision 0027](docs/decisions/0027-branch-names-and-merges.md)):

1. For each package to release, bump its version by SemVer: MAJOR when a
   user must change, MINOR when something is added (an operation, a
   setting, a KMIP version), PATCH for a fix. What makes the library
   stricter where that makes a program safer is a MINOR too, although a user may have to
   change ([the rule](docs/releases.md#where-a-minor-may-be-stricter)): its line in the
   changelog goes under *Changed*, first word *Breaking*, and
   `docs/upgrading-to-X.Y.0.md` says what to do. The file with the version of each
   package is in [this table](docs/releases.md#each-package-has-its-own-version).
   A new version of a package of the core is
   also the one that what depends on it asks for
   ([where](docs/releases.md#what-asks-for-the-version-of-another)).
2. `cargo xtask changelog gather`: it moves the changes of `docs/changes`
   under *Unreleased* of each package they name. Then, in the `CHANGELOG.md`
   of each package to release, move the lines under *Unreleased* to
   `## [X.Y.Z] - YYYY-MM-DD`, and leave an empty *Unreleased*. For the
   crate and the Python package, the links of the page the registry shows
   name the release's tag: change `rust-vX.Y.Z` in
   `crates/kmipkit/README.md`, or `python-vX.Y.Z` in
   `bindings/python/README.md` and in the `[project.urls]` of
   `pyproject.toml`, to the new version.
3. For the C library, if its binary interface broke since its last
   release, give `KMIP_ABI_VERSION` (in `crates/kmipkit-ffi/src/item.rs`)
   the next number and run `cargo xtask generate`.
   For that of crypto-agility, `KMIP_AGILITY_ABI_VERSION`
   ([where](docs/releases.md#the-abi-of-the-c-library-of-crypto-agility)).
   A fix of the core that Python users need is also a PATCH of the Python
   package, whose wheels carry the library; so are the other packages that carry it
   ([which](docs/releases.md#openssl-in-the-prebuilt-libraries)).
4. `cargo xtask check` (it checks the versions against the changelogs),
   the local checks above, one commit, push. On a `release/` or
   `hotfix/` branch, `cargo xtask release branch "$(git branch --show-current)"`
   checks the versions against the branch's name: on
   `release/<package>-X.Y.Z` or `hotfix/<package>-X.Y.Z` that package,
   at that version; on a `release/` branch of another name (a release of
   several packages), every package whose version is bumped.

When CI, Java, C#, C++, Python, Go, Node and Dependencies pass on that commit,
`release.yml` tags every package whose version is new and releases it.
A version without its dated section is never released. Then it publishes
each package to its registry, after the maintainer approves the job
([which registry](docs/releases.md#registries)); the Go modules need only
their tags. A dry run by hand,
`gh workflow run release.yml -f package=all -f publish=false`, builds the
files of a release and publishes nothing. The first release of a package is started by hand
(`gh workflow run release.yml --ref <branch> -f package=<package> -f publish=true`);
a package released before is released by the workflow itself. A crate that is
new on crates.io has
[steps of its own](docs/releases.md#the-first-release-of-crypto-agility).

## Documentation

The documentation is held to the same standard as the code: what it says
is true of the repository, and something checks it.

- **A sample that is shown is a sample that is built.** A ```` ```rust ````
  block in `README.md` or `docs/` is compiled by
  `cargo xtask doc-examples`; a whole program is shown from its file in
  `crates/kmipkit/examples/`. The C, Java, C#, C++, Python, Go and Node.js guides have the
  same kind of test ([`docs/testing.md`](docs/testing.md#the-examples-of-the-documentation)).
- **Every operation has a page in every language**, with a basic and an
  advanced example ([how they are
  made](docs/testing.md#a-page-for-each-operation)).
- **A command that is written was run.** If a document says a command
  prints something, it does.
- **One home for each fact.** Link to it; do not repeat it. What is true
  of every language is in the global documents; a binding's guide says
  what is particular to it.
- **What does not exist is said**, in
  [`docs/evaluating/`](docs/evaluating/README.md#known-gaps), not
  left for a reader to find.
- Plain words, short sentences, the concrete thing first. KMIP's own names
  in *italics*, as the specification writes them; names of code as the
  code has them.
- **English is the source.** A change of a page does not wait for its
  translations nor touch them: in the other languages the new text shows in
  English until somebody translates it ([translating](docs/translating.md)).
- Relative links between documents, and they must resolve: a moved
  heading breaks an anchor somewhere else. `cargo xtask site` builds
  [the website](docs/website/README.md) from every Markdown file and fails
  on a link or an anchor that leads nowhere; a new file needs its line in
  [`docs/website/SUMMARY.md`](docs/website/SUMMARY.md), the sidebar. To
  see the site as it will be published:

  ```bash
  cargo install --locked mdbook@0.5.4
  cargo xtask site en
  python3 -m http.server --directory target/site/book 8000
  ```

## Style

- Prefer one obvious way of doing something. Avoid abstractions that only
  have one user.
- Keep files focused: one KMIP operation per file, one concept per module.
- Error messages should tell the user what to do, in terms of the
  high-level API where possible.

## Commit messages

As `git log` shows them: a first line that says what the change does,
in a plain sentence, short (about 70 characters at most), with no full
stop; in front of it, when the change is to one part, that part
(`Go binding:`, `Java CI:`, `Docs:`). A blank line; then why, in plain
sentences, as long as it needs. For example:

```text
Go binding: the names table sees through the C wrappers

Why the change was needed, what it changes for a user, and anything a
reviewer should look at first.

Signed-off-by: Your Name <your@address>
```

Each commit builds and passes the checks on its own. On `main`, a pull
request becomes one commit: its first line is the pull request's title
(for a pull request of one commit, that commit's), and its body the
messages of its commits. So the title is written like that first line.

## Branches and pull requests

[`docs/branching.md`](docs/branching.md) has the whole model; the reasons
are [decision 0026](docs/decisions/0026-branches-and-contributions.md)
and [decision 0027](docs/decisions/0027-branch-names-and-merges.md).

- **A change** goes on a branch of its own, from `main`, and comes back as
  a pull request to `main`, from the repository or from a fork. **Its name
  says what it is**: `feature/<name>` (new functionality), `fix/<name>`
  (a fix), `doc/<name>` (documentation), `chore/<name>` (CI,
  dependencies, maintenance, tooling). A pull request from any other name
  (`patch-1`, `feat/x`, a fork's `main`) cannot be merged: the check
  `branch names` fails it, and its log gives the rules. It is not
  closed. GitHub cannot move an open pull request to another branch, so
  push the commits to a branch with an allowed name
  (`git branch -m feature/x`, `git push -u origin feature/x`), open a new
  pull request from it, and close the old one.
- **A release being stabilised** has a branch `release/<package>-X.Y.Z`
  (one package) or `release/<name>` (several, `release/kmip-3.1`);
  **a fix of a published version**, `hotfix/<package>-X.Y.Z`, cut from its
  tag. A release branch is a freeze: it takes pull requests from `fix/`,
  `doc/`, `chore/` and Dependabot, never from `feature/` (a late feature
  goes into `main`, for the next version). A hotfix branch takes only
  `fix/` and Dependabot.
- **Check before opening the pull request**:
  `cargo xtask branches check --head "$(git branch --show-current)" --base main`
  (after `git fetch --tags`, for a hotfix).
- **`main` changes only by pull request**, with its checks passed, for the
  maintainer too
  ([decision 0026](docs/decisions/0026-branches-and-contributions.md));
  the `release/` and `hotfix/` branches and the release tags are
  protected as well ([what GitHub enforces](docs/branching.md#what-github-enforces)).

### How a pull request is reviewed and merged

1. CI runs every workflow on it (the first pull request of a new
   contributor waits for the maintainer to let them run). A failure is
   yours to fix; ask if it is not clear why.
2. GitHub asks the [code owners](.github/CODEOWNERS) of what it changes
   for their review. They read it against the [hard rules](#hard-rules)
   and the template's checklist, and ask for changes in comments.
3. Push the changes to the same branch. Rebase on the target when asked
   (`git rebase origin/main`, `git push --force-with-lease`).
4. When the checks pass and a code owner approves, it is merged:
   **squashed** into one commit on `main` (or on the `release/` or
   `hotfix/` branch). A `release/` or `hotfix/` branch itself is merged
   back into `main` with a merge commit. Rebase merges are not used.

A pull request that changes a decision recorded in
[`docs/decisions/`](docs/decisions/README.md) adds a record that
supersedes it.

## Signing off commits (DCO)

Every commit of a pull request ends with a line
`Signed-off-by: Your Name <your@address>`, with the address of the
commit's author. `git commit -s` adds it; for commits already made,
`git rebase --signoff origin/main`. The job `sign-off (DCO)` of CI checks
it, except on merges: GitHub's button *Update branch* makes them without one.
Dependabot's commits, on a branch of this repository, are the other exception: a bot cannot certify
anything, its commits only change versions, and the maintainer reviews
them before merging.

With it you certify the [Developer Certificate of Origin
1.1](https://developercertificate.org): that you wrote the change, or have
the right to send it under the project's licence, and that it is public
with your sign-off. That is all: there is no contributor licence
agreement, nothing is assigned, and your contribution is licensed under
Apache-2.0 like the rest
([licensing](docs/evaluating/licensing.md#the-licence-of-kmipkit)).
Use a name and an address you are known by; GitHub's no-reply address
(`<id>+<user>@users.noreply.github.com`) is fine if it is the commit's
author address. The maintainer signs off his own commits too, those he
pushes directly included: a `release/` or `hotfix/` branch merged back
into `main` by pull request is checked commit by commit.
