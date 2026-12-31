# Governance and maintenance

Who maintains KMIPKit, how changes and decisions are made, what a version
number means today, what support exists, and what the library does with
your data. Stated as it is.

## Summary

| Question | Answer |
|---|---|
| Who maintains it? | One person, the owner of the repository. |
| Is there an organisation behind it? | None is named. |
| How long has it existed? | The history of the repository starts on 2026-12-07. |
| Is there a release? | Yes, 1.6.1, of all but the plugins of the editors, each package with its own version, changelog and tag, released by CI. Before it, 1.6.0 of every package, 1.5.1, of all but the plugins of the editors, 1.5.0 of every package, and 1.4.0, 1.3.0, 1.2.0 and 1.1.0 of most of them; before those, 1.0.0 of the first fifteen; before that, four of Rust, C, Java, Python and Go (0.1.0 to 0.4.0) and two of the profile probe (0.1.0 and 0.2.0); C#, C++ and crypto-agility start at 1.0.0; the command line, the integrations with frameworks and the plugins of the editors at 1.1.0; Node.js, the Terraform provider, the image for Kubernetes and the PKCS#11 module at 1.3.0. They are published to crates.io, Maven Central, PyPI, NuGet and npm, the Go modules by their tags, the image for Kubernetes on `ghcr.io`, the rest on their GitHub releases. |
| What compatibility is promised? | Semantic Versioning: from 1.0.0 on, only a MAJOR release breaks a program, though [a MINOR may be stricter](../releases.md#where-a-minor-may-be-stricter). The C library has an ABI number that says whether binaries fit. A few things are already fixed for good: see [Stability](#stability). |
| What support is there? | The issue tracker of the repository, answered by the maintainer when he can. No contract, no response times. |
| How do I report a vulnerability? | Privately, as [`SECURITY.md`](../../SECURITY.md) says. |
| Telemetry, data collection? | None. |
| If the maintainer stops? | The licence lets you keep and change the code, and everything needed to build, test and regenerate it is in the repository. |

## Who maintains it

One maintainer: the owner of the repository,
[garaguv](https://github.com/garaguv) on GitHub, who reviews
and merges every pull request. `git shortlog -sn` shows two authors:
the maintainer and Dependabot. There is no second maintainer, no company,
foundation or sponsor named behind the project, and no list of adopters.

For a dependency in a product, that is the main risk of this project, and
there is no way to write around it. What limits it:

- **The licence.** Apache-2.0: you may keep using, changing and
  distributing the code whatever happens to the project
  ([licensing](licensing.md)).
- **Nothing is kept outside the repository.** The source, the tables every
  protocol number is generated from, the generators, the tests, the 609
  OASIS test cases, the fuzzers and the CI definitions are all in it. The
  only input that is not is the OASIS specification itself, which is
  public; the tables record the SHA-256 of each file they came from.
- **It is written to be taken over.** One request and one response type
  per operation, each a table that reads like the specification's
  ([adding-an-operation.md](../adding-an-operation.md)); the reasons for
  every structural choice are written down ([decisions/](../decisions/README.md));
  rules that matter are enforced by a command, not by memory
  ([CONTRIBUTING.md](../../CONTRIBUTING.md#hard-rules)).
- **It can be wrapped and left** ([adoption](adoption.md#switching-to-another-library)).

## How changes are made

The rules are [decision 0026](../decisions/0026-branches-and-contributions.md),
amended by [decision 0027](../decisions/0027-branch-names-and-merges.md);
[branching](../branching.md) is the guide for contributors.

- **By pull request, the maintainer's too.** Since 2026-12-26 a ruleset lets
  `main` change only by a pull request with the required checks passed, and
  nobody can go around it. CI checks a contribution from anyone else and the
  maintainer reviews and merges it; its workflows run with a
  read-only token and no secret, and those of a first-time contributor
  only once the maintainer allows them.
- Still, **no second person reviews the maintainer's changes** before they
  land: no approval is required while there is one maintainer, as GitHub lets
  nobody approve their own pull request. The fuzzers and CodeQL run on each pull
  request, and are not among
  [the checks it requires](../branching.md#what-github-enforces).
- **What else is protected**, by GitHub's rulesets: the branches a
  release is stabilised or a released version fixed on (`release/*`,
  `hotfix/*`) cannot be force-pushed or deleted, and change only by pull
  request with the code owners' review and the checks passed (the
  maintainer may push to them); the release tags cannot be moved or
  deleted, and only the release workflow and the maintainer create them
  ([what GitHub enforces](../branching.md#what-github-enforces)).
- **Branch names are part of the model.** A pull request comes from a
  branch named `feature/`, `fix/`, `doc/`, `chore/`, `release/`,
  `hotfix/<package>-X.Y.Z` or `dependabot/`, and goes only where that
  name may go: a release branch, for instance, is a freeze that takes no
  feature. A required check, `branch names`, enforces it on `main`, on
  the `release/` and on the `hotfix/` branches: on a pull request that
  breaks the model it fails, and its log says the allowed names; it does not
  close the pull request. GitHub cannot refuse
  the name of a branch on this plan, so a branch of any name can still be
  pushed by someone with write access (only the maintainer today); it
  cannot be merged by a pull request. On the `release/` and `hotfix/` branches the
  maintainer can go around the check; on `main`, nobody
  ([what checks the names](../branching.md#what-checks-the-names)).
- **Who reviews what** is in [`.github/CODEOWNERS`](../../.github/CODEOWNERS):
  one person today, written per area (the library, C, each binding but that of
  Node.js, the tables, the workflows) so that another can take one on.
- **Contributors sign off** every commit (the [Developer Certificate of
  Origin](https://developercertificate.org), checked by CI); there is no
  contributor licence agreement. Everyone who takes part follows the
  [code of conduct](../../CODE_OF_CONDUCT.md) (the Contributor Covenant
  2.1), reported privately through the repository's private reporting.
- **The checks are many**, and they are the same for everyone: formatting,
  Clippy with warnings as errors, the tests on three systems, generated
  code compared with its sources, the dependency policy, the fuzzers,
  static analysis ([testing.md](../testing.md#continuous-integration),
  [security](security.md#what-ci-checks)).
- **Contributions** are welcome as pull requests;
  [CONTRIBUTING.md](../../CONTRIBUTING.md) has the rules.

## How decisions are recorded

Every decision that shapes the library has a record in
[`docs/decisions/`](../decisions/README.md): the context, what was decided
and what follows from it; [the index](../decisions/README.md) lists them.
A record is never rewritten to change a decision: a new one supersedes it and both stay, so the history of
why is in the repository, not in someone's head.

Decisions about one server are recorded apart: each difference found
between a server and the standard, with the evidence and what was done
about it, in [`docs/interop/`](../interop/README.md), and each piece of code
written for one server is marked where it is
([interop.md](../interop.md#marking-code-written-for-a-server)).

## Releases and versions

What exists today ([versions and releases](../releases.md) has all of it;
the reasons are in [decision 0021](../decisions/0021-versions-and-releases.md)):

| | State |
|---|---|
| Versions | One per package, each with its own tag: the Rust crate (`rust-vX.Y.Z`), the C library `kmipkit_c` (`c-vX.Y.Z`), Java (`java-vX.Y.Z`), C# (`csharp-vX.Y.Z`), C++ (`cpp-vX.Y.Z`), Python (`python-vX.Y.Z`), the Go module (`bindings/go/vX.Y.Z`), the profile probe (`probe-vX.Y.Z`) and crypto-agility in each language (`rust-agility-vX.Y.Z` and so on); [the whole list](../releases.md#each-package-has-its-own-version). Semantic Versioning, by compatibility. |
| The C library's binary interface | An ABI number of its own, `3` from 2.0.0 on, `2` from 1.5.0 on and `1` before (`KMIP_ABI_VERSION`, `kmip_abi_version()`). It changes only when a program built against an older header could no longer use the library; CI checks it, and every binding refuses a library of another ABI. |
| Tags and releases | 1.6.1, of all but the plugins of the editors; before it, 1.6.0 of every package, 1.5.1, of all but the plugins of the editors, 1.5.0 of every package, and 1.4.0, 1.3.0, 1.2.0 and 1.1.0 of most of them; 1.0.0 of the first fifteen; 0.1.0 to 0.4.0 of Rust, C, Java, Python and Go, and 0.1.0 and 0.2.0 of the profile probe. Releases are built by the workflow [`release.yml`](../../.github/workflows/release.yml), from a commit whose checks all passed, on `main` or on a `release/` or `hotfix/` branch; the first release of each package was started by hand, the later ones start by themselves. The release tags are protected: never moved or deleted. |
| What a release has | From KMIPKit 1.4.0 on, the files of every package in [one release](../releases.md#one-release-for-every-package); before, a release for each package. Checksums, an SBOM (the two editor plugins, after 1.2.0) and a build provenance attestation of each file ([what a release contains](../releases.md#what-a-release-contains)). |
| Published packages | The crate `kmipkit` on crates.io, `io.github.kmipkit:kmipkit` on Maven Central, `kmipkit` on PyPI, `KmipKit` on NuGet, and crypto-agility next to each, published with each release by the release workflow after the maintainer approved each job; `kmipkit` and `kmipkit-agility` on npm, whose first version, 1.3.0, was published by hand; the image for Kubernetes on `ghcr.io`; the Go module is fetched by its tag; the C library, the sources of the C++ binding, the Terraform provider, the PKCS#11 module and the plugins of the editors are the files of their GitHub releases ([registries](../releases.md#registries)). |
| Changelog | One per package, `CHANGELOG.md` next to its version: a section per release, and what is not released yet under *Unreleased* and in [`docs/changes`](../releases.md#writing-down-a-change). |
| Branches | `main`. A release can be stabilised on a branch `release/<package>-X.Y.Z` (one package) or `release/<name>` (several), and a published version fixed on `hotfix/<package>-X.Y.Z`, cut from its tag; all are kept and protected ([branching](../branching.md)). Changes come on `feature/`, `fix/`, `doc/` and `chore/` branches. No long-term-support branch: an older line is fixed, when it is, from its tag. |
| Release process | Written: [making a release](../releases.md#making-a-release). |

If you evaluate or use a release, record its version; if you use a
commit between releases, record the commit you built
([how](supply-chain.md#building-from-source-and-checking-what-you-built)).

## Stability

From 1.0.0 on, only a MAJOR release breaks a program, in any language
([releases](../releases.md#what-a-version-number-says)), with one exception: a MINOR may
make the library stricter where that makes a program safer, as with a limit on what it
takes ([where, and what a MINOR never does](../releases.md#where-a-minor-may-be-stricter)). The changelog
marks such a change *Breaking*, and the page of the version says what to do.
1.5.0 is the one version that went further ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)). What is deprecated is
said one MINOR before it is removed. Between two releases, the interface of
`main` may change from one commit to the next. What never changes, or is
checked by a machine:

| What | The promise | Where it is written |
|---|---|---|
| The number of each kind of error (`ErrorKind`, the statuses of C and of every binding) | Never changes, never reused; a new kind gets the next number. | [Decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md); a test holds the list. |
| The names of KMIP's things | They are the specification's, generated from its tables. They change only if the specification does. | [codegen.md](../codegen.md) |
| What is sent on the wire by default | What KMIP says. Anything a particular server needs is an option that is off by default, never a change of the default. | [Decision 0013](../decisions/0013-standard-first-flexible-on-request.md) |
| The C ABI, from the first release on | Numbers of statuses and constants never change; a structure only grows at its end; a function keeps its signature. | [c-abi.md](../c-abi.md) |
| The ABI number of the C library | Changes only when a program built against an older header could no longer use the library. `cargo xtask ffi --since <old abi.txt>` fails a break under the same number, and the release workflow runs it against the last C release; every binding refuses a library of another ABI. | [Releases](../releases.md#the-abi-of-the-c-library); [decision 0021](../decisions/0021-versions-and-releases.md) |
| The oldest Rust that builds it | 1.94, built on every change. | `rust-version` in `Cargo.toml`; `msrv` in `ci.yml` |

What is not promised: that a program written for 0.x builds with 1.0.0 (each
guide says what changed); when the minimum Rust, Java, .NET, C++, Python, Go or Node.js version may
be raised; anything about KMIP 3.0 beyond following the standard, which is
itself still a draft. What each language's guide says about its own
interface is under "Stability" there: [Rust](../rust/stability.md),
[C](../c/stability.md), [Java](../java/stability.md),
[C#](../csharp/stability.md), [C++](../cpp/stability.md),
[Python](../python/stability.md), [Go](../go/stability.md),
[Node.js](../node/stability.md).

## Support

- **Questions and bugs:** the issue tracker of the repository on GitHub.
  The maintainer answers when he can.
- **Vulnerabilities:** privately, see [`SECURITY.md`](../../SECURITY.md).
- **Which versions:** the latest release of
  each package gets fixes, as a PATCH of its latest MINOR; no backports to older
  MINORs ([what is supported](../releases.md#what-is-supported)).
- **What there is not:** paid support, a support contract, guaranteed
  response or fix times, a mailing list, a chat, security patches for old
  versions.

If your policy requires a supplier with a contract behind a dependency,
this project does not meet it today.

## Which servers it is known to work with

Five: Eviden KMS (formerly Cosmian KMS) 5.31.0 (KMIP 2.0 and 2.1, TTLV and JSON), Utimaco ESKM
8.54.9 (KMIP 2.0, 2.1 and 3.0, TTLV), the PQCToday KMIP server 0.17.0, a
laboratory server (KMIP 3.0, TTLV), the server of PyKMIP 0.11.0 (KMIP
2.0, TTLV) and keytend-kmip-server 0.10.0-rc.1, a server for tests (KMIP 2.0,
2.1 and 3.0, TTLV, JSON and XML), with every difference found written down
([interop](../interop/README.md)). Against any other server the library
does what the standard says, and that server has not been tried. The
program that did the verification is in the repository so that you can run
it against yours before deciding: one command, a report
([`verifications/`](../../verifications/README.md)).

## Privacy and telemetry

- **No telemetry.** The library collects nothing and reports nothing, to
  the project or to anyone.
- **Network.** It opens connections to the host and port the program gives
  it, and to nothing else. It listens only if the program starts a
  listener, on the address the program gives. It makes no other request:
  no update check, no download.
- **Files.** It reads and writes only files the program names: it reads the
  certificate, key and PKCS#12 files, and the [profiles](../profiles.md) it is
  told to load (OpenSSL reads the system's authorities, if it is given no others);
  it reads and writes the files that
  [envelope encryption](../envelope.md) seals, opens or rewraps (each result
  is written first in a temporary file beside it), and the journal of a
  [move of keys between servers](../transfer.md). It also writes the file
  `KMIPKIT_LOG_FILE` names for its logs, if they are turned on, and, when a
  program runs [the probe](../probe.md), its ledger where the program says
  (its command writes the profile and the report too, in `--out`).
- **Environment.** The Rust library reads no environment variable by
  itself. The C library, and every language through it, reads `KMIPKIT_LOG`
  and `KMIPKIT_LOG_FILE`, which turn its logs on; the command of the probe,
  its options, from `KMIPKIT_PROBE_*`. A program with more rights than who started
  it (setuid) reads none of these, from 1.6.0 on. The
  bindings read what they document to find the native library (for
  example `KMIPKIT_LIBRARY` in Python).
- **Logs.** Off by default; turned on by the program or by `KMIPKIT_LOG`,
  they go to the program's logger, the standard error or a file, never
  over the network, and carry no key, password or data
  ([diagnostics](../diagnostics.md#the-librarys-logs)). What it gives a program to log hides key
  material ([security](security.md#who-it-defends-against)).

These can be checked in the source: all network access of the Rust library is
in `crates/kmipkit/src/transport/`, and so is the reading of certificates and
keys; the other files are in `profiles/loaded.rs`, `envelope.rs` and
`transfer.rs` of `crates/kmipkit/src/`. The C library adds
the file of the logs (`crates/kmipkit-probe/src/logs/`, which it shares) and
the files of the probe (`crates/kmipkit-probe/src/`).

The verification programs are different by purpose: they talk to the
server you point them at and write a report in the directory you choose.
