# Stability of the Go interface

Part of the [Go guide](../go.md). What can be relied on today, what can
change, and how to live with that. The project's releases, versions and
promises that hold for every language are in [releases](../releases.md) and
[governance](../evaluating/governance.md#releases-and-versions); this page
is what they mean for a Go program.

## Current status

| | Today |
|---|---|
| Version | `1.6.1`, the module's own: `ModuleVersion` in `bindings/go/version.go`, released as the tag `bindings/go/v1.6.1` (`go get github.com/garaguv/KMIPKit/bindings/go@v1.6.1`: [install](install.md#the-package-with-go-get)). The native library has its own version (`kmipkit.LibraryVersion()`, `1.6.1` today) and its ABI (`kmipkit.ABIVersion()`, `2`). |
| Releases | 0.1.0, 0.2.0, 0.3.0, 0.4.0, 1.0.0, 1.1.0, 1.1.1, 1.2.0, 1.3.0, 1.4.0, 1.5.0, 1.5.1, 1.6.0 and 1.6.1. The release workflow tags the module `bindings/go/vX.Y.Z` (the form Go requires of a module in a subdirectory) and makes a GitHub release whose notes say which `kmipkit_c` and which ABI it needs. `go get ...@vX.Y.Z` fetches it; no registry is involved. After the tag, the workflow asks proxy.golang.org for the new version, so that the proxy keeps it and pkg.go.dev learns of it ([releases](../releases.md#go)). |
| Changelog | [`bindings/go/CHANGELOG.md`](../../bindings/go/CHANGELOG.md): a section per release, and what is not released yet under *Unreleased* and in [`docs/changes`](../releases.md#writing-down-a-change). |
| Compatibility promise | Semantic Versioning by compatibility. From 1.0.0 on, only a MAJOR version breaks a program: a MINOR adds, a PATCH fixes, and what is deprecated is said one MINOR before it is removed ([what a version number says](../releases.md#what-a-version-number-says)). One exception: a MINOR may make the library stricter where that makes a program safer ([where](../releases.md#where-a-minor-may-be-stricter)). 1.5.0 is the one version that went further ([why](../decisions/0084-one-way-in-the-eight-languages.md), [what to change](../upgrading-to-1.5.0.md)). It is Go's own rule too: a MAJOR after this one has `/v2` at the end of its path, so `go get -u` never brings it. Between two releases, the interface can change from one commit to the next: a commit that is not tagged promises nothing. |
| The package and the native library | Compiled against the C headers, for their ABI (`kmipkit.ABI`, `3`). When the program starts, a library of another ABI stops it ([troubleshooting](troubleshooting.md#the-library-has-another-abi)). They work together when they have the same ABI and the library is the release of the headers or newer. |

A program that uses a release has its version in `go.mod`
(`github.com/garaguv/KMIPKit/bindings/go v1.6.1`), and runs with a
`kmipkit_c` of its ABI: the C release its notes name (`c-v1.6.1` for
1.6.1), or a newer one of that ABI. A program that uses a commit that is
not released has a pseudo-version in `go.mod` instead, and needs the
native library built from that same commit:

```bash
go list -m github.com/garaguv/KMIPKit/bindings/go   # the version, or the commit, of the package
git -C KMIPKit rev-parse HEAD                              # the commit the library was built from
```

Keep the two the same, and write the commit down where a reviewer reads it
(the project's README, the image's labels).

## What does not change

| What | Why it can be relied on |
|---|---|
| The number of each `Status` | A number is never changed or used again; a new kind gets the next one ([decision 0018](../decisions/0018-errors-have-a-kind-with-a-number.md)). A test of the library holds the list, and the Go constants take their values from the C header. |
| Which kind comes from where (`Origin()`, `ErrServer`, `ErrLibrary`) | Part of the interface, as the numbers are ([decision 0032](../decisions/0032-where-an-error-comes-from-and-the-librarys-logs.md)). |
| The constants of the specification | `Tag...`, every enumeration and every mask are generated from the tables of the specification, named as it names them ([codegen.md](../codegen.md)). A value never changes: it is the specification's number. |
| What is sent by default | What KMIP says. What a particular server needs is a setting that is off by default, never a new default ([decision 0013](../decisions/0013-standard-first-flexible-on-request.md)). |
| The oldest Go | 1.26: `go.mod` says `go 1.26.0`, and CI runs every test on 1.26 and on the newest Go ([where it is tested](install.md#where-it-is-tested)). A version is left in a MINOR, once it has no more security fixes from who makes it, and never before ([decision 0094](../decisions/0094-the-oldest-version-of-each-language.md)). |
| No dependency | The package imports the standard library and nothing else; `go.mod` has no `require`. A dependency added would be a change of `go.mod` that a reviewer sees. |

## What can change

Everything exported by the module stays as it is until a MAJOR release: the
names of types and functions, the fields of a request or a response, what a
function returns. A MINOR release adds to it, in the ways below, and
may [be stricter](../releases.md#where-a-minor-may-be-stricter).

The generated structs follow the C header. A field added to an operation
there is one more field of its request and response structs. That breaks
nothing written with field names (`kmipkit.GetRequest{UniqueIdentifier:
id}`), which is how every example writes them; a struct literal without
field names (`kmipkit.GetRequest{id, 0, 0, 0, nil}`) stops compiling, and
`go vet` already warns about those for types of another package.

KMIP 3.0 is still a draft at OASIS. What the library has of it follows the
draft, and will follow the standard if it changes.

The format of a server profile file is settled: a file with `format: 1`
will be read the same way by every later version
([format](../profiles/format.md)).

Of what [the probe](probe.md) gives, decide by `ProbeOutcome`, `ProbeRemains`,
`ProbeExit`, and the names in `Setting` and `Value`. Its
texts, its report and what its command prints are for people, and change
between versions ([what can change](../probe.md#what-can-change)).

## How the interface grows without breaking

| What may be added | What a program does about it |
|---|---|
| A value of an enumeration of KMIP, or a vendor's | Nothing: an enumeration is a `uint32` type, so a value the package has no constant for is sent and received as it is, and prints as its number. |
| A kind of error | `Status` is a number. A kind of a newer native library keeps its number and prints as `STATUS 99`. A `switch` over `failure.Kind` with a `default` handles it. |
| The text of an error | `Message`, `Hint`, `Detail()` and the lines of the logs are for people, and change between versions: decide by `Kind`, `Origin()` and `ResultReason`. |
| An event of the trace | An `EventKind` of its own number, with its `Text`. |
| A setting | A new field of `Options`, whose zero value is the library's default: code that does not set it is unchanged. |

```go
func advice(err error) string {
	var failure *kmipkit.Error
	if !errors.As(err, &failure) {
		return err.Error()
	}
	switch failure.Kind {
	case kmipkit.StatusConnection, kmipkit.StatusTimeout:
		return "the server may be down: try later"
	case kmipkit.StatusServer:
		return "the server refused: " + failure.ResultMessage
	default:
		return failure.Message
	}
}
```

## Go itself

| | |
|---|---|
| cgo | The package is cgo and will stay cgo: the client is the native library ([decision 0020](../decisions/0020-the-bindings.md)). A pure-Go KMIP client is not planned. |
| `runtime.AddCleanup`, `runtime/cgo.Handle` | What the package relies on beyond cgo itself; both are in every Go it runs on. |
| Raising the minimum | Not decided: there is no policy, such as "the two newest Go releases" (the ones the Go project supports). Raising it changes the `go` line of `go.mod`, and with `GOTOOLCHAIN=local` an older Go then says so. |

## Upgrading from one version to another

The changelog of each release says what it changed or removed, under
*Changed* and *Removed*. To move:

1. Read the changelog's sections between the two versions; to follow
   commits that are not released, `git log <old>..<new> -- bindings/go
   crates/kmipkit-ffi crates/kmipkit` in a clone.
2. `go get github.com/garaguv/KMIPKit/bindings/go@vX.Y.Z` (or
   `@<commit>`), and take the native library of the same release (the C
   release its notes name) or build it from the same commit. The compiler
   finds what was renamed. What it cannot find is a change of behaviour:
   a default, what is retried, what is validated. Those are what to read
   for in the changelog (and in the commits).
3. Build the program with `go build -a` once, if the library is found
   through pkg-config ([why](install.md#the-build-cache-and-kmipkitpc)),
   and deploy it with the new native library, never one of them alone.
4. Run the program against your server before trusting it. The library is
   tested against five servers
   ([what was tested](../interop.md#servers-tested)); yours may be another.

A program that keeps the binding behind an interface of its own has one
place to change
([how](../evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).

## Known gaps

- Anything signed with a key of the project: the tag of the module is not
  signed; Go's checksum database (sum.golang.org) records the module's
  hash the first time it is fetched. The C archives have GitHub's
  attestations, not a signature of the project
  ([checking a download](../releases.md#checking-a-download)).
- A check, when the program starts, that the native library is the very
  build the package was compiled against: the package checks the ABI, not
  the release.
- No tool in CI (`apidiff`, `gorelease`) compares the Go interface between
  commits.
- A long-term-support branch or backports.
- A policy for raising the minimum Go.
- Tested cross-compiling, fully static binaries, musl, or Linux on arm64
  ([what cgo costs](install.md#what-cgo-costs)).
