# KMIPKit for Go

`github.com/garaguv/KMIPKit/bindings/go` (package `kmipkit`) is
a client library for [KMIP](kmip.md), the OASIS protocol that key
management servers (KMS, HSM front ends) speak. A program uses it to have a
server create, store, hand out and use keys, certificates and secrets,
without knowing how the protocol is written.

```go
func encryptWithNewKey(ctx context.Context, options *kmipkit.Options, data []byte) (*kmipkit.EncryptResponse, error) {
	client, err := kmipkit.Connect(options)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	created, err := client.CreateAESKey(ctx, 256, kmipkit.WithName("backups"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return nil, err
	}
	// A new key is Pre-Active: it encrypts nothing yet.
	if _, err := client.Activate(ctx, kmipkit.NewActivateRequest(created.UniqueIdentifier)); err != nil {
		return nil, err
	}
	ivLength, tagLength, randomIV := int32(96), int32(16), true // in bits and in bytes: GCM needs both; and the server makes the IV
	gcm := kmipkit.CryptographicParameters{
		BlockCipherMode: kmipkit.BlockCipherModeGCM, IVLength: &ivLength, TagLength: &tagLength, RandomIV: &randomIV,
	}.Item()
	// The ciphertext, and the IV and the tag that decrypting it needs.
	return client.Encrypt(ctx, kmipkit.NewEncryptRequest(created.UniqueIdentifier, data, kmipkit.WithParameters(gcm)))
}
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method of `Client`, `Pool` and `AsyncPool` ([the list](go/operations.md)); the server-to-client ones are answered ([guide](go/server-requests.md)). The 24 requests programs write most have the Rust client's shortcuts, with Rust's names ([shortcuts](go/shortcuts.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL inside the native library, not by `crypto/tls`. |
| **Shape** | A `Client` that waits for each answer, closed with `defer client.Close()`. A `Pool` for goroutines. An `AsyncPool` that keeps hundreds of requests in flight on one thread, with `context.Context` honoured while waiting ([what a context cancels](go/concurrency.md#what-a-context-does)). |
| **How it is made** | The Rust library of this project behind its [C ABI](c-abi.md), called through cgo. The Go types are generated from the same source as the C header. |
| **Needs** | Go 1.24 or later with cgo, so a C compiler (on Windows, MinGW-w64's GCC). The native library `kmipkit_c`: the archive of a C release (fetched by the command `kmipkit-library` from 1.1.0 on), or built from this repository (Rust 1.94, OpenSSL 3 with its headers: [platforms.md](platforms.md)); found with pkg-config or the build tag `kmipkit_manual` ([how](go/install.md#how-the-native-library-is-found)). |
| **Systems** | 64-bit. The tests run on Linux x86-64 (also with `-race`), macOS arm64 and Windows x86-64, with Go 1.24 and the newest Go, on every change ([where it is tested](go/install.md#where-it-is-tested)). |
| **Brings in** | No Go module: the package imports the standard library and nothing else. One native library, which, built from source, links to the system's OpenSSL; the C release's archives for macOS and Windows have OpenSSL built in ([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). |
| **Is not** | Pure Go: `CGO_ENABLED=0` does not build it ([cgo, what it costs](go/install.md#what-cgo-costs)). A cryptography library: the server computes, but for the data that an [envelope](go/envelope.md) seals and the fingerprints of a [blind index](go/envelope.md#a-blind-index), which are made in the program. A KMIP server. |
| **State** | Version 1.6.1 (`kmipkit.ModuleVersion`; the first stable release was 1.0.0): the tag `bindings/go/v1.6.1`, fetched by `go get` ([installing](go/install.md#installing)). Each release is a tag `bindings/go/vX.Y.Z`, with a [changelog](../bindings/go/CHANGELOG.md); a program needs a `kmipkit_c` of the ABI it was built for ([releases](releases.md)). Tested against three real servers so far ([what was tested](interop.md)). See [stability](go/stability.md). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md), [Java](java.md), [C#](csharp.md), [C++](cpp.md), [Python](python.md), [Node.js](node.md).

## Installation

The Go package and the native library come separately: `go get` fetches the
package, and from 1.1.0 on the command `kmipkit-library` fetches the
library, the archive of its C release for your platform, checked against
the release's checksums, into your cache, and prints what to set. With Go
and a C compiler installed (on Linux, OpenSSL 3 too):

```bash
cd your-module
go get github.com/garaguv/KMIPKit/bindings/go@v1.6.1
eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.6.1)"
go run .
```

The archives are for Linux (x86-64, arm64), macOS (arm64, x86-64) and
Windows (x86-64); the library can also be built from source with cargo
([installing](go/install.md#installing)). `go get` works with Go 1.24 and
later, through the default module proxy and from Git itself
(`GOPROXY=direct`). It fetches only the
Go package: `go build` then needs the native library, found with
pkg-config, and fails with `Package kmipkit was not found` until it is
installed ([troubleshooting](go/troubleshooting.md#pkg-config-does-not-find-the-library)).
Without a C compiler, cgo is off and the build fails with `kmipkit needs cgo`
([troubleshooting](go/troubleshooting.md#kmipkit-needs-cgo-cgo-is-off)).

[Installing and building](go/install.md) has the rest: the library built
from source, working from a clone with `replace` or a workspace, how the
native library is found at build time and at run time, Windows, the build
tags, cross-compiling, static linking, the race detector, what to ship.

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is
[`examples/quickstart/main.go`](../bindings/go/examples/quickstart/main.go);
it uses nothing of the other examples, so it can be copied as the `main.go`
of a new module.

<!-- go-example: bindings/go/examples/quickstart/main.go -->
```go
// The first request: connect, have the server make a key, read it back and
// destroy it.
//
// This file is a whole program and uses nothing of the other examples, so
// that it can be copied as the main.go of a new module.
//
//	KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//	    go run ./examples/quickstart
//
// With a server this library has a profile for, name it in KMIP_PROFILE,
// the product and then its version: KMIP_PROFILE="Cosmian KMS 5.30.0".
// Without one the client speaks standard KMIP.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		// An error says what happened; its hint, what may fix it.
		fmt.Fprintln(os.Stderr, "error:", err)
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.Hint != "" {
			fmt.Fprintln(os.Stderr, "hint:", failure.Hint)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	// Where the server is, from the environment. What is left at zero in
	// Options is the library's default: port 5696, TTLV over TLS.
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST")}
	if options.Host == "" {
		options.Host = "localhost"
	}
	if port := os.Getenv("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return fmt.Errorf("KMIP_PORT is not a port: %w", err)
		}
		options.Port = uint16(number)
	}

	// Whom to trust (the authority that signed the server's certificate)
	// and who we are (a client certificate and its private key).
	options.CAFile = os.Getenv("KMIP_CA")
	options.CertificateFile = os.Getenv("KMIP_CERT")
	options.KeyFile = os.Getenv("KMIP_KEY")

	// A server that needs more than KMIP says (Cosmian KMS, for one) is named
	// by its profile, which sets what it needs. A server that follows KMIP
	// needs none.
	if named := os.Getenv("KMIP_PROFILE"); named != "" {
		product, version := named, ""
		if space := strings.LastIndex(named, " "); space >= 0 {
			product, version = named[:space], named[space+1:]
		}
		profile, err := kmipkit.FindProfile(product, version)
		if err != nil {
			return err
		}
		options.Profile = profile
	}

	// Connecting agrees on a KMIP version both ends speak. Close
	// frees the connection when run returns.
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer client.Close()
	fmt.Println("connected, speaking KMIP", client.Version())

	// The server makes a 256-bit AES key for encrypting and decrypting, and
	// answers with its identifier.
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return err
	}
	id := created.UniqueIdentifier
	fmt.Println("created", id)
	// Destroyed at the end, also if what follows fails.
	defer func() {
		_, failed := client.Destroy(ctx, kmipkit.NewDestroyRequest(id))
		if failed == nil {
			fmt.Println("destroyed", id)
		}
		err = errors.Join(err, failed)
	}()

	// Get returns the object. The key is a kmipkit.Secret, which prints as
	// <redacted>; Wipe overwrites it with zeros once it is not needed, as
	// Go does not erase the memory it collects.
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return err
	}
	defer got.Wipe()
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Println("read it back:", len(key), "bytes of key")
	return nil
}
```

**No KMIP server at hand?** The repository has the one its tests use. It
answers *Create*, *Get*, *Destroy* and *Discover Versions*, which is what
this program needs, and *Register*, *Get Attributes*, *Locate*, *Activate*,
*Revoke*, *Deactivate*, the four that change attributes, *Re-key*, *Re-key
Key Pair*, *Query*, *Encrypt* and *Decrypt* (a XOR with the key, not a
cipher), keeping its objects in memory
([which](testing.md#the-fake-server)); it is not a KMS. In the clone:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

```text
ready 35577 43287
```

It wrote a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, and listens on the first port (KMIP
over TLS; the second is HTTPS) until its standard input is closed. In
another terminal, from `bindings/go` of the clone, with that first port:

```bash
make                                       # the native library and .pkgconfig/kmipkit.pc
export PKG_CONFIG_PATH=$PWD/.pkgconfig
export KMIP_PORT=35577
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
go run ./examples/quickstart
```

<!-- go-output: quickstart -->
```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server answers. The `kmipkit.pc` that `make` writes names the library in
`target/debug` and records where it is (an rpath), so the program runs
without `LD_LIBRARY_PATH`.

**Against your server**, the same command with its address and your
certificates:

```bash
export KMIP_HOST=kms.example.com KMIP_PORT=5696
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
```

**When the server is a product the library has a profile for** (today
Eviden KMS (formerly Cosmian KMS) 5.30.0, keytend-kmip-server 0.10.0, PyKMIP 0.11.0, Utimaco ESKM 8.50.0 and 8.54.9), say so in the `Options`: the library then writes and
reads what that product needs where it departs from KMIP, and nothing else
changes in the program
([a server's profile](go/connecting.md#a-servers-profile)):

```go
func connectToCosmianKMS() (*kmipkit.Client, error) {
	profile, err := kmipkit.FindProfile("Cosmian KMS", "5.30.0")
	if err != nil {
		return nil, err // a product or a version the library has no profile for
	}
	return kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
		Profile:         profile,
	})
}
```

Without it, the library writes what KMIP says, and a server that departs
from KMIP answers with an error whose hint names the profile to use.

**When it fails** it says why, and usually what to check:

<!-- go-error-hint: untrusted -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `Options`: `Options.CAFile` must be the authority that signed the server's certificate, `Options.ServerName` the name in it if that is not the host, and `Options.CertificateFile` and `Options.KeyFile` the certificate the server expects from this client.
```

That one is a missing `KMIP_CA`. `KMIPKit: ` says the error is not an
answer of the server, whose refusals start with `KMIP server: `. `Package kmipkit was not found in the
pkg-config search path` is the native library not found when building;
`error while loading shared libraries: libkmipkit_c.so` is the same when
running. These and the others that come up first are in
[troubleshooting](go/troubleshooting.md).

## How calls work

There is one pattern, and the sixty-odd operations follow it:

```go
func newKey(ctx context.Context, options *kmipkit.Options) (kmipkit.ID, error) {
	client, err := kmipkit.Connect(options) // a *Client: one connection
	if err != nil {
		return kmipkit.ID{}, err
	}
	defer client.Close() // closed when the function returns
	request := &kmipkit.CreateRequest{ // a request struct per operation...
		ObjectType: kmipkit.ObjectTypeSymmetricKey, // ...with a field per field of KMIP...
		Attributes: kmipkit.NewAttributes().
			Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
			AddInteger(kmipkit.TagCryptographicLength, 256),
	}
	response, err := client.Create(ctx, request) // ...a method per operation sends it...
	if err != nil {
		return kmipkit.ID{}, err // ...an error is a *kmipkit.Error...
	}
	return response.UniqueIdentifier, nil // ...and the response is a struct of Go values.
}
```

- **`Client`** is one connection to one server, made by
  `kmipkit.Connect(options)`. `Options` is where everything about the
  connection is said, once; a field left at zero is the library's default
  ([every setting](go/settings.md)). `Close` frees it, usually deferred.
- **A request** is a plain struct: `CreateRequest`, `GetRequest`... Nothing
  happens until it is given to a method. Before that it can be checked
  (`client.ValidateRequest`) and printed (`client.PreviewRequest`) without a
  server ([diagnostics](go/diagnostics.md)).
- **A shortcut** builds the requests programs write most in one line, with
  the Rust client's names and defaults: `kmipkit.NewAESKeyRequest(256,
  kmipkit.WithName("backups"))` is the request above with a name, Rust's
  `client.create_aes_key(256).name("backups")`, and
  `client.CreateAESKey(ctx, 256, ...)` sends it. The guides use them; the
  struct written whole, as above, reaches every field
  ([shortcuts](go/shortcuts.md)).
- **A response** is a struct with the fields the specification gives that
  operation: `response.UniqueIdentifier`, `response.Object`, `response.Data`.
  It is Go memory: it stays valid after the client is closed.
- **The context** comes first, as everywhere in Go. On a `Client` it is
  looked at before the request is sent; a request on the wire is bounded by
  `Options.Timeout` (each read and write) and `Options.ExchangeTimeout` (a
  whole exchange), not by the context. The `AsyncPool` stops waiting when
  the context ends ([what a context does](go/concurrency.md#what-a-context-does)).
- **An error** is a `*kmipkit.Error`. `errors.Is(err, kmipkit.ErrServer)`
  asks whether the server answered and refused, `kmipkit.ErrLibrary`
  whether there was no answer to act on, and `kmipkit.StatusTimeout` (or
  another) for one kind; `errors.As` gives the kind, the server's reason and a
  hint of what may fix it ([errors](go/errors.md)).
- **The numbers of the protocol** (tags, enumeration values, mask bits) are
  typed constants generated from the specification:
  `kmipkit.ObjectTypeSymmetricKey`, `kmipkit.TagCryptographicLength`,
  `kmipkit.CryptographicUsageMaskEncrypt`. A structure of KMIP that is not a
  field of a request is an `*Item`; the attributes of an object are an
  `*Attributes` list ([requests, responses, attributes and items](go/requests.md)).

The names are the specification's in Go's case: *Re-key* is
`client.ReKey(ctx, &kmipkit.ReKeyRequest{...})`, *Unique Identifier* is
`UniqueIdentifier`, *MAC Verify* is `MACVerify`.

Every block of Go in these pages is a whole function or type that compiles
against the package; the tests of the binding compile and vet them all, and
run the programs whose output a page shows
([how](go/internals.md#how-the-documentation-is-checked)).

## Guides

Each starts from a program of
[`bindings/go/examples/`](../bindings/go/examples/README.md) that runs
against any KMIP server.

### Introduction

| To | Read | Program |
|---|---|---|
| Add it to a module, find the native library, build for another system, ship it | [Installing and building](go/install.md) | [`quickstart`](../bindings/go/examples/quickstart/main.go) |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](go/connecting.md) | [`connect`](../bindings/go/examples/connect/main.go) |
| Build a request, read a response; attributes; any structure of KMIP | [Requests, responses, attributes and items](go/requests.md) | [`diagnostics`](../bindings/go/examples/diagnostics/main.go) |
| Write the requests programs send most in one line, as the Rust client does: `CreateAESKey`, `NewEncryptRequest(id, data, WithIV(iv))`... | [Shortcuts: the Rust calls in Go](go/shortcuts.md) | [`key_lifecycle`](../bindings/go/examples/key_lifecycle/main.go) |
| Create a key, find it, activate it, rotate it, retire it | [Keys: the life of a key](go/keys.md#the-life-of-a-key) | [`key_lifecycle`](../bindings/go/examples/key_lifecycle/main.go) |
| Read and change attributes; find objects with *Locate* | [Keys: attributes](go/keys.md#attributes), [Locate](go/keys.md#finding-objects-locate) | [`key_lifecycle`](../bindings/go/examples/key_lifecycle/main.go) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](go/keys.md#importing-and-exporting-keys) | [`wrap_export`](../bindings/go/examples/wrap_export/main.go) |
| Have the server issue a certificate | [Keys: certificates](go/keys.md#certificates) | [`certificate`](../bindings/go/examples/certificate/main.go) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](go/cryptography.md#encrypt-and-decrypt) | [`encrypt`](../bindings/go/examples/encrypt/main.go) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](go/cryptography.md#sign-and-verify) | [`sign`](../bindings/go/examples/sign/main.go) |
| Find out why something fails; see a response the library will not read | [Diagnostics](go/diagnostics.md), [the library's logs](go/diagnostics.md#the-librarys-logs), [Troubleshooting](go/troubleshooting.md), [`SendRaw`](go/requests.md#payloads-the-library-does-not-read), [an answer that cannot be read](go/diagnostics.md#an-answer-that-cannot-be-read) | [`diagnostics`](../bindings/go/examples/diagnostics/main.go) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](go/operations.md), and the ones
[the server sends](go/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None
of it is needed to start.

| To | Read | Program |
|---|---|---|
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](go/batches.md) | [`batch`](../bindings/go/examples/batch/main.go) |
| Use the server from many goroutines: a pool, `Acquire` | [Goroutines, pools and contexts](go/concurrency.md) | [`pool`](../bindings/go/examples/pool/main.go) |
| Keep many requests in flight; cancel the wait with a context | [Goroutines, pools and contexts](go/concurrency.md#the-asynchronous-pool) | [`async_pool`](../bindings/go/examples/async_pool/main.go) |
| Measure what a server needs beyond the standard, and write its profile: `kmipkit.Probe` and the command `kmipkit-probe` | [The probe](go/probe.md) | [`probe`](../bindings/go/examples/probe/main.go) |
| Receive what a server sends: *Put*, *Notify*, *Query*; stop listening | [Answering the server](go/server-requests.md), [stopping](go/server-requests.md#stopping) | [`listener`](../bindings/go/examples/listener/main.go) |
| Talk to a server that reads only some forms of JSON and XML: its profile, the settings of a connection, a call or a batch; several servers at once; list the profiles; change the settings of a connected client | [Connecting: a server's profile](go/connecting.md#a-servers-profile), [Settings](go/settings.md#changing-a-connected-client); for every language, [profiles.md](profiles.md#in-each-language) | [`profiles`](../bindings/go/examples/profiles/main.go) |
| Find out which server it is and which profile it needs (`client.DetectProfile()`, `kmipkit.IdentifyProfile`); load the profile of a server the library has none for, from a file (`kmipkit.LoadProfile`) | [Connecting: detecting the profile of a server](go/connecting.md#detecting-the-profile-of-a-server), [loading a profile at run time](go/connecting.md#loading-a-profile-at-run-time); for every language, [profiles.md](profiles.md#detecting-the-profile-of-a-server) | [`profiles`](../bindings/go/examples/profiles/main.go) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](go/batches.md#keeping-an-output-on-the-server-ephemeral) | [`reencrypt`](../bindings/go/examples/reencrypt/main.go) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](go/envelope.md) | [`envelope`](../bindings/go/examples/envelope/main.go) |
| Mark a column of a database with `database/sql`, so that it is sealed on write and opened on read (from 1.2.0 on); find a row by its exact value (from 1.3.0 on) | [Encrypted columns](go/field-encryption.md) | [`field_encryption`](../bindings/go/examples/field_encryption/main.go) |
| Manage the keys of a KMS with Terraform or OpenTofu: a provider written with this package | [Terraform](terraform.md) | [`examples`](../bindings/go-terraform/examples) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](go/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`connect`](../bindings/go/examples/connect/main.go) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](go/telemetry.md) | [`telemetry`](../bindings/go/examples/telemetry/main.go) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](go/post-quantum.md) | [`post_quantum`](../bindings/go/examples/post_quantum/main.go) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](go/jwt.md) | [`jwt`](../bindings/go/examples/jwt/main.go) |
| Give `crypto/tls` or `crypto/x509` a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](go/platform-keys.md) | [`tls_key`](../bindings/go/examples/tls_key/main.go) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](go/byok.md) | [`byok`](../bindings/go/examples/byok/main.go) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](go/tape.md) | [`tape`](../bindings/go/examples/tape/main.go) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](go/transfer.md) | [`transfer`](../bindings/go/examples/transfer/main.go) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.2.0 of the crypto-agility module on) | [Certificates that expire, and their renewal](go/agility.md#certificates-that-expire-and-their-renewal) | [`certificate_expiry`](../bindings/go-agility/examples/certificate_expiry/main.go) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.3.0 of the crypto-agility module on) | [What is in the KMS, without policies](go/agility.md#what-is-in-the-kms-without-policies) | [`kms_cbom`](../bindings/go-agility/examples/kms_cbom/main.go) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](go/request-hook.md) | [`request_hook`](../bindings/go/examples/request_hook/main.go) |
| Change algorithms without changing the program: a policy file says how each key is made and what is refused; rotate and migrate keys; follow the policies of a folder, a KMS or a central server (a package of its own) | [Crypto-agility in Go](go/agility.md), [the format of a policy](agility/policy-format.md) | [`policy`](../bindings/go-agility/examples/policy/main.go) |
| Use what a product adds to KMIP | [Vendor extensions](go/vendors.md) | [`certificate`](../bindings/go/examples/certificate/main.go) |

## Reference

| What | Where |
|---|---|
| Every setting, how Go spells it, its default | [go/settings.md](go/settings.md); when to change each: [configuration.md](configuration.md) |
| What happens when a connection is lost; what is sent again; pools | [connections.md](connections.md) |
| Every operation and its method, and its shortcut | [go/operations.md](go/operations.md), [go/shortcuts.md](go/shortcuts.md) |
| Every kind of error, its cause and what to do | [go/errors.md](go/errors.md), [diagnostics.md](diagnostics.md#error-kinds) |
| Closing, goroutines, cgo, callbacks, what blocks in C | [go/safety.md](go/safety.md), [go/concurrency.md](go/concurrency.md) |
| Secrets in memory, in `fmt` and in JSON | [go/safety.md](go/safety.md#secrets), [secrets.md](secrets.md) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| What is stable, what may change, supported Go | [go/stability.md](go/stability.md) |
| How the binding is made, generated and tested | [go/internals.md](go/internals.md) |
| Every type, function and constant | `go doc`, below |

`go doc` is the reference to search: every operation is a method of
`Client`, `Pool` and `AsyncPool`, every request and response a struct of the
package, every tag, enumeration and mask of the specification a typed
constant. pkg.go.dev renders it for each tagged version, at
`https://pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go` (the
release workflow asks the module proxy for a new version, and pkg.go.dev
learns of it from there). `go doc` shows the same from the module, for
any version, a commit not released included:

```bash
go doc github.com/garaguv/KMIPKit/bindings/go
go doc github.com/garaguv/KMIPKit/bindings/go.CreateRequest
go doc -all github.com/garaguv/KMIPKit/bindings/go | less
```

## Switching to another library

A program that wants to be able to change library keeps this one behind an
interface of its own with the few things it does (`Encrypt`, `Decrypt`,
`NewKey`...); [adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)
shows how, and in Go that interface is also what a test replaces with a
fake. Nothing in the library works against that: identifiers are text
(`id.Text`), and keys and data come out as `[]byte`. What stays on the other
side of the server (the keys, their names and attributes) is KMIP's, not
this library's: any other KMIP client reads it.
