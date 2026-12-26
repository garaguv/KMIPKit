# KMIPKit for Go

A client of the Key Management Interoperability Protocol (KMIP 2.0, 2.1 and
3.0) for Go 1.24 and later: every operation, over TLS or HTTPS, in TTLV,
JSON or XML, with batches, a pool of connections for goroutines, an
asynchronous pool, and what a server sends to the client. It is the C
library of KMIPKit called through cgo, with nothing outside Go's standard
library.

```go
func readmeExample(ctx context.Context) error {
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host: "kms.example.com", CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
	})
	if err != nil {
		return err
	}
	defer client.Close()
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithName("backups"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return err
	}
	_, err = client.Activate(ctx, kmipkit.NewActivateRequest(created.UniqueIdentifier))
	return err
}
```

`CreateAESKey` and `NewActivateRequest` are the Rust client's
`create_aes_key` and `activate`: the requests programs write most have
the same shortcuts as in Rust, with Rust's names and defaults
([shortcuts](../../docs/go/shortcuts.md)). Every request is also a struct
that can be written whole, with every field of the operation
([the request form](../../docs/go/requests.md#requests-and-shortcuts)).

The library writes what KMIP says. When the server is a product the
library has a profile for, say so when connecting:

```go
func readmeProfile() (*kmipkit.Client, error) {
	profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
	if err != nil {
		return nil, err
	}
	return kmipkit.Connect(&kmipkit.Options{
		Host: "kms.example.com", CAFile: "ca.pem", CertificateFile: "client.pem", KeyFile: "client.key",
		Profile: profile,
	})
}
```

The profile (`Options.Profile`) does what that product needs where it
departs from KMIP, such as reading only some of the forms KMIP allows in
JSON and XML. Each of those is also a setting of `Options`, of
`CallOptions` for one request and of `Batch` for one batch, the most
specific first: a program that talks to
several servers makes one client for each and never asks which server it
is talking to ([a server's profile](../../docs/go/connecting.md#a-servers-profile)).
`client.DetectProfile()` asks a server which product it is and names the
profile the library has for it, without applying it; a server the library
has no profile for can be given one from a file
(`kmipkit.LoadProfile`,
[loading a profile](../../docs/go/connecting.md#loading-a-profile-at-run-time)).

An error is one of the server (`errors.Is(err, kmipkit.ErrServer)`: it
answered, and refused) or of the library (`kmipkit.ErrLibrary`: no answer
to act on), with a hint of what may fix it. `KMIPKIT_LOG=debug`, or
`kmipkit.EnableLogging`, shows what the library does.

For a server the library has no profile for, `kmipkit.Probe`, or the command
`cmd/kmipkit-probe`, measures what it needs and writes its profile
([the probe](../../docs/go/probe.md)). It is in every release from 0.3.0 on.

From 1.1.0 on, `kmipkit.NewEnvelope` seals data in the program with a key
of its own that a KMS key protects, and rotates the KMS key without
encrypting the data again ([envelope encryption](../../docs/go/envelope.md)).

The guide is [`docs/go.md`](../../docs/go.md); the examples, one program
per task, are in [`examples`](examples/README.md); `go doc` has the
reference of every type and function.

## Installing

Two parts: the Go package, which `go get` fetches, and the native library
`kmipkit_c`, of ABI 1: the archive of a release of the C library
(`c-v1.4.0`, for Linux x86-64 and arm64, macOS arm64 and x86-64, and
Windows x86-64), or built from a clone of the repository (Rust 1.94 and
OpenSSL 3 with its headers). It is found with pkg-config (`kmipkit.pc`),
or with the build tag `kmipkit_manual` and `CGO_CFLAGS`/`CGO_LDFLAGS`. A C
compiler is needed, as for any cgo package: without one Go turns cgo off,
and the build stops with `kmipkit needs cgo: set CGO_ENABLED=1 and install
a C compiler`.

From 1.1.0 on the command `kmipkit-library` fetches that archive for your
platform, checks it against the release's `SHA256SUMS`, unpacks it in your
cache and prints what to set (it needs neither cgo nor the library):

```bash
go get github.com/garaguv/KMIPKit/bindings/go@v1.4.0
eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.4.0)"
go run .
```

The archive can also be taken by hand
([installing](../../docs/go/install.md#installing)).

This is the path from 1.0.0 on. Version 0.4.0 and the older ones have
`github.com/NeverWe1come/KMIPKit/bindings/go`
([moving from it](../../docs/go/stability.md#from-04-to-10)). `go get` fetches the tag `bindings/go/v1.4.0`, through the default module
proxy or from Git itself (`GOPROXY=direct`), with Go 1.24 and later. It
brings only the Go package: `go build` needs the native library above,
found with pkg-config. The library built from source, and a clone with a
`replace` for changes not released yet, work as well. All
of it, with Windows, the build tags, static linking, cross-compiling and
the race detector, is in
[installing and building](../../docs/go/install.md).

## Developing

```bash
cd bindings/go
make                           # the library (cargo), .pkgconfig/kmipkit.pc, go build, go vet
make test                      # go test: needs cargo for the tests against the fake servers
make examples                  # the examples, in ./bin
export PKG_CONFIG_PATH=$PWD/.pkgconfig
go test -race ./... && gofmt -l . && go vet ./...
go vet -tags kmipkit_no_async,kmipkit_no_probe ./...   # the package without the optional parts
cargo xtask go --check                   # the generated files are up to date
```

`operations_gen.go`, `constants_gen.go` and `hints_gen.go` are generated
by `cargo xtask go`, from the same source as the C header and from the
headers: never edit them. The tests start the fake servers with the
workspace's `crates/kmipkit-test-server`, which they build with cargo.

## Versions

The module has its own version, `ModuleVersion` in
[`version.go`](version.go) (1.4.0), released as a tag `bindings/go/vX.Y.Z`
(the form Go requires of a module in a subdirectory of the repository) by
CI ([releases](../../docs/releases.md)); what changes is in the
[changelog](CHANGELOG.md). The first release was 0.1.0, the latest is
1.4.0. The C library has its own version; what must match is its ABI (`kmipkit.ABI`, 1): a program
run with a library of another ABI stops when it starts
([stability](../../docs/go/stability.md)). Apache-2.0, by the KMIPKit
contributors ([`LICENSE`](LICENSE)).
