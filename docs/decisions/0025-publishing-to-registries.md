# 0025. Publishing to the registries: after the release, with an approval, the files of the release

**Status:** Accepted · 2026-12-09. Supersedes the point "No registry yet"
of [0021](0021-versions-and-releases.md).

## Context

[0021](0021-versions-and-releases.md) made the release workflow tag each
package and make its GitHub release, and left the registries out: the
accounts did not exist, and the workflow had only a marked place for each.

A user of Rust, Python or Java looks for a library in the registry of the
language, not in the releases of a repository; until a package is there,
it is built from a clone. Publishing to a registry is also the step that
cannot be undone: a version on crates.io, PyPI or Maven Central stays
there, and nothing can replace its files.

The project has one maintainer, and every release goes through the same
workflow, started by a commit to `master` or by hand.

## Decision

- **Each package goes to the registry of its language, and only there.**
  The crate `kmipkit` to crates.io; the Python package `kmipkit` (its sdist
  and its wheels) to PyPI; the jar `io.github.kmipkit:kmipkit` to Maven
  Central, through the Central Portal. The Go module has no registry:
  proxy.golang.org reads it from its tag, and the workflow asks the proxy
  for each new version so that pkg.go.dev knows of it. The C library is
  published only as its GitHub release.
- **After the GitHub release of that package, and only then.** The job
  that makes the releases says which packages have theirs; a registry job
  runs for its package only if it is among them. A dry run publishes
  nothing. A failed release keeps its package out of every registry.
- **One job per registry, each on its own.** A registry that fails, or is
  not approved, stops none of the others. A job that finds its version in
  its registry does nothing, so a run started again cannot publish twice.
  A job that failed is started again from the same run, which still has
  the files.
- **The files of the release, not others.** PyPI gets the files of the
  release as they are. cargo cannot upload a `.crate` made elsewhere and
  Maven rebuilds what it deploys; both builds are reproducible, so the
  job builds again from the tagged commit and checks the result against
  the release's files before it publishes (the crate: the same archive,
  or at least the same files in it; the jars: byte for byte), and says
  the SHA-256 of what it published in its summary.
- **Each registry job runs in a GitHub environment that needs the
  maintainer's approval** and accepts only `master` (`crates-io`, `pypi`,
  `maven-central`). Its secrets are given only to that job, after the
  approval. The maintainer sets them in GitHub's interface, never in a
  file, a commit or a message.
- **Trusted publishing wherever the registry offers it.** PyPI: always, by
  a pending publisher registered before the first release; no token
  exists. crates.io: trusted publishing needs the crate to exist, so the
  first publish uses a token, the secret `CARGO_REGISTRY_TOKEN` of the
  environment; the job uses the token while the secret is set and trusted
  publishing when it is not, and says which. After the first release the
  maintainer configures trusted publishing on crates.io for this
  repository, `release.yml` and `crates-io`, and deletes the secret and
  the token. This keeps one switch, the presence of the secret, rather
  than a second setting that could disagree with it. Maven Central has no
  trusted publishing: a Central Portal user token and the project's GPG
  key are secrets of `maven-central`.
- **Maven Central with the Central Portal's own plugin**
  (`central-publishing-maven-plugin`), in a profile `release` of the pom,
  with `maven-gpg-plugin`'s Bouncy Castle signer (the key and passphrase
  from the environment, no `gpg` on the runner). It uploads, waits until
  Central has validated the bundle, and lets Central publish it
  (`autoPublish`). The old OSSRH service is not used.
- **The Maven group id is `io.github.kmipkit` for now.** It is the
  namespace a GitHub organisation, `KMIPKit`, proves without a domain;
  the Java package has the same name. When the project has a domain, both
  move to it in a MAJOR release of the Java binding, announced in its
  changelog, and a relocation pom is published under the old coordinates.
  (2026-12-31: it is final. Neither moves.)

## Consequences

- A release reaches the registries within the run that makes it, after
  one approval per registry; the maintainer can still stop it there.
- What each registry serves can be traced to a release, a commit and a
  run: the summary of the job, the release's `SHA256SUMS` and attestations,
  PyPI's attestations, Maven's signatures.
- Before the first release, the maintainer sets up each registry once
  ([releases](../releases.md#registries)): the crates.io token, PyPI's
  pending publisher, the GitHub organisation `KMIPKit` and the Central
  namespace, the Central token and the GPG key, and the environments
  `pypi` and `maven-central`.
- The jars on Maven Central are signed with a key of the project (RSA
  4096, valid until 2031-12-08), whose public half is in the repository
  and whose fingerprint the documentation gives; it signs nothing else.
- A re-run after a fix of the workflow itself is not possible from the
  same run (a re-run uses the workflow of its commit); the fix and a new
  version go together, or the package is published by hand.
- Moving the Maven coordinates later costs Java users a change of their
  build and their imports, once.

## Record: before the first release

What was tried while the registries were set up, and the packages could
only be taken from the repository. The guides state what holds; this is
the evidence, with its dates.

- **The crate from Git** (2026-12-09), each in an empty project: cargo
  1.100.1 fetched and built `kmipkit = { git = "..." }` with no `rev`, with
  `rev`, with `branch` and with `features = ["tokio"]`; cargo 1.94.1, the
  oldest the crate supports, with no `rev`; and `cargo fetch` worked with
  `net.git-fetch-with-cli = true` (the system's `git`, 2.53)
  ([installation](../rust/install.md)).
- **The crate from its `.crate` file** (2026-12-10): a new project built
  against the unpacked `kmipkit-0.1.0.crate` of `cargo package`, with
  `cargo build --offline` and the dependencies in cargo's cache.
- **The Go module from Git** (2026-12-09): with Go 1.27.5, `go get` also
  worked with `@master`, through the proxy and with `GOPROXY=direct`; each
  form resolved the last commit of `master`, the default branch then (it
  has been `main` since). After the repository was renamed KMIPKit, Go
  1.27.5 resolved `v0.0.0-20261209181835-826fd9046b4a` through the proxy
  and with `GOPROXY=direct` ([Go install](../go/install.md#installing-today)).
- **Reproducible builds** (2026-12-09): `cargo package` gave the same
  archive after the sources' timestamps changed, and so did the jars.
- **The release key on the key servers** (2026-12-09): `gpg --keyserver
  hkps://keys.openpgp.org --recv-keys 29C3530694DB050589F354BCB1B080DFFD2C1A70`
  did not import it, because keys.openpgp.org serves a key without a user
  ID unless its e-mail address is verified, and gpg skips such a key;
  keyserver.ubuntu.com did not find it yet.
- **The name on PyPI** (2026-12-09): `kmipkit` was free; a pending
  publisher does not reserve it.
- **The Maven Central bundle** (2026-12-09): the dry run of
  [releases](../releases.md#maven-central), signed with a throwaway key,
  ran with GnuPG 2.4, Maven 3.9 and Java 25.
