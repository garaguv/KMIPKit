# Troubleshooting

Part of the [Go guide](../go.md). The things that go wrong first, in the
order they tend to: fetching, building, starting the program, connecting,
the first request, the requests after it. Each entry has what is seen and
what to do.

Every message shown here was printed when the case was reproduced, on
Linux with Go 1.27.5 and OpenSSL 3, against the test server of this
repository. In parentheses, a failure of TLS or of the network has
OpenSSL's or the system's reason, which can change with their versions;
their whole text is in `failure.Detail()`. The rest is the library's or
Go's. A test of the binding
(`TestDocumentationErrors`) reproduces the cases whose blocks are marked in
this page's source, and fails if the library's hint (and, where nothing of
the system is in it, its message) is no longer the one shown.

A message that starts with `KMIP server: ` is the server's refusal; one
that starts with `KMIPKit: ` had no KMIP answer behind it
([which is which](errors.md#the-servers-or-the-librarys)). To see what the
library did before it failed, **turn on the logs**: run the program again
with `KMIPKIT_LOG=debug` ([the library's logs](diagnostics.md#the-librarys-logs)).

Print both the error and its hint, as
[`examples/quickstart`](../../bindings/go/examples/quickstart/main.go)
does; the hint is often the answer
([errors](errors.md#three-questions-three-fields)).

| What is seen | Go to |
|---|---|
| `Package kmipkit was not found in the pkg-config search path`, `exec: "pkg-config": executable file not found` | [pkg-config does not find the library](#pkg-config-does-not-find-the-library) |
| `kmipkit-library: ...` | [The command kmipkit-library fails](#the-command-kmipkit-library-fails) |
| `fatal error: kmipkit.h: No such file or directory`, `cannot find -lkmipkit_c` | [The build tag kmipkit_manual without its flags](#the-build-tag-kmipkit_manual-without-its-flags) |
| `kmipkit needs cgo: set CGO_ENABLED=1 and install a C compiler` | [kmipkit needs cgo: cgo is off](#kmipkit-needs-cgo-cgo-is-off) |
| `undefined reference to kmip_async_pool_new` | [The library has no asynchronous pool](#the-library-has-no-asynchronous-pool) |
| The program still links to the library it was built with before | [The build cache kept the old flags](#the-build-cache-kept-the-old-flags) |
| `error while loading shared libraries: libkmipkit_c.so.1`, `Library not loaded`, a Windows program that exits at once | [The library is not found when the program starts](#the-library-is-not-found-when-the-program-starts) |
| `panic: kmipkit: the C library (...) has ABI ...` when the program starts | [The library has another ABI](#the-library-has-another-abi) |
| `Could not find directory of OpenSSL installation` while building the library | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `does not implement kmipkit.GetOption (missing method applyGet)` and the like, when compiling | [An option of a shortcut does not compile](#an-option-of-a-shortcut-does-not-compile) |
| `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted), [the name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `alert certificate required`, `alert unknown ca`, `the other end closed the connection` when connecting | [The server does not accept the client](#the-server-does-not-accept-the-client) |
| `cannot read the file ...`, `the private key cannot be read as PEM`, `the private key is encrypted` | [The certificate or key files cannot be read](#the-certificate-or-key-files-cannot-be-read) |
| `is not a host name` | [The host is refused](#the-host-is-refused) |
| `could not connect to ... (connection refused)`, `could not find the address of` | [Nothing answers](#nothing-answers) |
| The first request waits and then fails, `the server did not answer in time`, `the other end closed the connection`, `404 Not Found` | [The first request fails or hangs](#the-first-request-fails-or-hangs) |
| `... does not exist in KMIP 2.1`, `the server speaks no KMIP version this client does` | [The KMIP version](#the-kmip-version) |
| `Operation Not Supported`, `Item Not Found`, `Permission Denied` | [The server refuses](#the-server-refuses) |
| `Invalid Message` or another refusal over JSON or XML that works over TTLV, a hint that names `MaskNames` or a profile | [The server does not read a form of JSON or XML](#the-server-does-not-read-a-form-of-json-or-xml) |
| `the server's answer is not KMIP in JSON`, `the server's answer is not valid TTLV`, `the server's answer has attributes that are not as KMIP defines them` | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `the server's answer is about the object ..., not the one the request named` | [The response is about another object](#the-response-is-about-another-object) |
| `no connection of the pool was free` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| `no server connected to the listener in time` from `listener.Accept()` | Not a failure: [accept again](server-requests.md#what-the-listener-accepts) |
| Goroutines that do not wake up, a cancelled context that changes nothing, many threads | [A goroutine waits forever](#a-goroutine-waits-forever) |
| `fatal error: unexpected signal`, `SIGSEGV` | [The program crashes](#the-program-crashes) |

## pkg-config does not find the library

```text
# github.com/garaguv/KMIPKit/bindings/go
# [pkg-config --cflags  -- kmipkit]
Package kmipkit was not found in the pkg-config search path.
Perhaps you should add the directory containing `kmipkit.pc'
to the PKG_CONFIG_PATH environment variable
Package 'kmipkit' not found
```

The package asks pkg-config for `kmipkit.pc`, and there is none where it
looks. Point `PKG_CONFIG_PATH` at the directory that has it:
`<archive>/lib/pkgconfig` of an unpacked C release,
`$PREFIX/lib/pkgconfig` after `make install`, or `bindings/go/.pkgconfig`
of a clone after `make` there
([how the library is found](install.md#how-the-native-library-is-found)).

```text
github.com/garaguv/KMIPKit/bindings/go: exec: "pkg-config": executable file not found in $PATH
```

pkg-config itself is not installed (`apt install pkg-config`, `brew
install pkg-config`), or this is Windows, which has none: build with the
tag `kmipkit_manual` ([on Windows](install.md#on-windows)).

## The command kmipkit-library fails

| It says | What it means |
|---|---|
| `...: 404 Not Found (is there such a release? -version names another)` | No release of that version: `-version` takes one that exists, of the module's ABI. |
| `its SHA-256 is ..., and SHA256SUMS says ...: not unpacked` | The archive is not the one the release lists (a proxy that rewrites downloads, a damaged file). Nothing was unpacked. |
| `the entry ... is outside the archive's directory: refused`, `the link ... points to ..., outside its directory: refused` | Not an archive of a release. Nothing was unpacked. |
| `no release of the C library for ...` | A platform without archives: build the library from source ([install](install.md#from-source)). |
| `no cache directory`: | `$HOME` (or `%LocalAppData%`) is not set: give `-dir`. |

Behind a proxy it reads `https_proxy` as Go does. Once fetched, a run
says `... is already in ...` and downloads nothing; to fetch again, remove
that directory.

## The build tag kmipkit_manual without its flags

```text
# github.com/garaguv/KMIPKit/bindings/go
bindings/go/options.go:4:10: fatal error: kmipkit.h: No such file or directory
    4 | #include "kmipkit.h"
      |          ^~~~~~~~~~~
compilation terminated.
```

With `kmipkit_manual` the package says nothing about where the library
is: `CGO_CFLAGS` must name the directory of the headers
(`-I.../include`), and `CGO_LDFLAGS` the library (`-L... -lkmipkit_c`, or
the file itself). Without the second, the link fails with `cannot find
-lkmipkit_c` or with undefined references to `kmip_...` functions. A tag in
`GOFLAGS` holds for every go command run with that environment, those of
an IDE and a test included.

## kmipkit needs cgo: cgo is off

```text
# github.com/garaguv/KMIPKit/bindings/go
/home/you/KMIPKit/bindings/go/nocgo.go:10:13: cannot use "kmipkit needs cgo: set CGO_ENABLED=1 and install a C compiler" (untyped string constant) as int value in variable declaration
```

Every file of the package that calls the library uses cgo, so without cgo
they are all left out. One file is built only then,
[`nocgo.go`](../../bindings/go/nocgo.go), and it does not compile on
purpose: its error is the message above. Go turns cgo off when
`CGO_ENABLED=0` is set, when `GOOS` or `GOARCH` differ from the host's
(cross-compiling), and when it finds no C compiler (`CC`, else `gcc` or
`clang`). `go env CGO_ENABLED` says which; install a C compiler, or set
`CGO_ENABLED=1` ([what cgo costs](install.md#what-cgo-costs)). The path in
the message is where the module is: a clone, as above with a `replace`, or
the module cache (`go env GOMODCACHE`).

## The library has no asynchronous pool

A native library built without its asynchronous pool
(`--no-default-features`, `make install FEATURES=""`) does not have the
`kmip_async_*` functions, and a package built without the tag
`kmipkit_no_async` links to them: the link fails with undefined references
to `kmip_async_pool_new` and its neighbours. Build with `-tags
kmipkit_no_async`, or use a library with the pool
([build tags](install.md#the-build-tags)). It is the same with the probe:
undefined references to `kmip_probe_run` and its neighbours, and the tag
`kmipkit_no_probe`.

## The build cache kept the old flags

After pointing `PKG_CONFIG_PATH` at another `kmipkit.pc`, or editing it,
the program is built with the flags of the old one: the rpath of the
library it used before, or a linker error naming a directory that no
longer exists. Go's build cache does not see a change in what pkg-config
answers; a missing `.pc` can even go unnoticed while the cached package is
used. Build once with `go build -a`, or `go clean -cache`. `CGO_CFLAGS`
and `CGO_LDFLAGS` (the tag `kmipkit_manual`) are part of the cache key and
do not have the problem.

## An option of a shortcut does not compile

```text
cannot use kmipkit.WithIV(nil) (value of struct type kmipkit.CipherOption) as kmipkit.GetOption value in argument to kmipkit.NewGetRequest: kmipkit.CipherOption does not implement kmipkit.GetOption (missing method applyGet)
```

An option was given to a request it does not refine: here an IV to a
*Get*. Each constructor of the [shortcuts](shortcuts.md) takes the options
of its own request, as in Rust, where `.iv(...)` is a method of
`encrypt` and `decrypt` only; the table of
[every refinement](shortcuts.md#every-refinement) says which request
takes which. The same message names `UsageOption` for `WithUsage` given to
a *Locate* (Rust's `.usage` is for the calls that create an object), or
`CreateKeyPairOption` for `WithKeyPairUsage` given to a *Create*. A field
no option covers is set on the request the constructor returned
([a field no shortcut covers](shortcuts.md#a-field-no-shortcut-covers)).

## The library is not found when the program starts

```text
./app: error while loading shared libraries: libkmipkit_c.so.1: cannot open shared object file: No such file or directory
```

The program was linked with the shared library, and the system's loader
does not know where it is: the build found it (pkg-config told the linker)
but nothing told the loader. The installed `kmipkit.pc` adds no rpath, so a
program built with it needs the library in a directory the loader
searches. One of:

- Install to `/usr/local` (`sudo make install`, then `sudo ldconfig` on
  Linux).
- `LD_LIBRARY_PATH=$HOME/.local/lib` when running (Linux). On macOS,
  `make install` records the library's full path in it, so a program finds
  it where it was installed; `DYLD_LIBRARY_PATH` is for a library moved
  since.
- An rpath when building: the repository's `.pc` adds one; with
  `kmipkit_manual`, `-Wl,-rpath,<dir>`, or `-Wl,-rpath,$ORIGIN` with the
  library shipped next to the program
  ([when running](install.md#when-running)).
- Link it statically ([static linking](install.md#static-linking)).

On macOS the loader says `Library not loaded` and names the library; on
Windows the program does not start when `kmipkit_c.dll` or OpenSSL's DLLs
are neither in `PATH` nor next to it. Neither was reproduced for this
page.

## The library has another ABI

```text
panic: kmipkit: the C library (/usr/local/lib/libkmipkit_c.so.1) has ABI 2, and this program was built for ABI 1: run it with a release of kmipkit_c with ABI 1, or build it again against the headers of the library it runs with (docs/go/troubleshooting.md#the-library-has-another-abi)

goroutine 1 [running]:
...
```

The package is compiled against the C headers, for their binary
interface, `kmipkit.ABI`. The shared library is loaded when the program
starts, and it can be another one than the headers came from: a release
installed since, another file found first in the library path, a program
built on one machine and run on another. A library of another ABI would
misread the structures the package gives it, so the package stops the
program at once, in its `init`, naming the file loaded and both numbers
(or `linked into the program` for a static build). There is no switch to
turn it off.

One of:

- Run the program with a library of its ABI: a release of `kmipkit_c` with
  that ABI, the one whose headers it was built against or a newer one
  ([releases](../releases.md#the-abi-of-the-c-library)).
- Build the program again against the headers of the library it runs
  with (`go build -a` once if pkg-config finds them:
  [the build cache](#the-build-cache-kept-the-old-flags)).

`kmipkit.ABIVersion()` is the ABI of the library loaded,
`kmipkit.LibraryVersion()` its version and, from 1.3.0 on,
`kmipkit.LibraryPath()` its file. A library of the program's ABI but
older than its headers is seen differently: what it lacks returns an error
that names the version it needs, and with one older than 1.0.0 the loader,
or the linker, says a function is missing.

## The build does not find OpenSSL

The native library is built by cargo and links to the system's OpenSSL,
which it needs with its headers. The cure for each system is in the
[Rust troubleshooting](../rust/troubleshooting.md#the-build-does-not-find-openssl),
since it is the same build. The archive of a C release needs no build; those
for macOS and Windows have OpenSSL inside
([from a release archive](install.md#from-a-release-archive)).

## The server's certificate is not trusted

<!-- go-error-hint: untrusted -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `Options`: `Options.CAFile` must be the authority that signed the server's certificate, `Options.ServerName` the name in it if that is not the host, and `Options.CertificateFile` and `Options.KeyFile` the certificate the server expects from this client.
```

The words in parentheses are OpenSSL's reason. `self-signed certificate in
certificate chain` and `unable to get local issuer certificate` mean that
the authority that signed the server's certificate is not one the client
trusts. Without `CAFile` the client trusts the authorities OpenSSL finds on
the machine, and the one that signed the server's certificate may be a
private one. Give it:

```go
func trusting() *kmipkit.Options {
	return &kmipkit.Options{Host: "kms.example.com", CAFile: "ca.pem"}
}
```

`crypto/x509`'s system pool and a `tls.Config` play no part: TLS is
OpenSSL's ([why](connecting.md#openssl-not-cryptotls)). To see the
certificate the server presents:

```bash
openssl s_client -connect kms.example.com:5696 -showcerts </dev/null
```

`InsecureSkipVerification: true` makes the error go away by not checking
who the server is. It is for a test with throwaway certificates.

## The name in the certificate is not the host

<!-- go-error-hint: mismatch -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (IP address mismatch)
hint: check `Options`: `Options.CAFile` must be the authority that signed the server's certificate, `Options.ServerName` the name in it if that is not the host, and `Options.CertificateFile` and `Options.KeyFile` the certificate the server expects from this client.
```

`IP address mismatch` or `hostname mismatch`: the certificate is trusted
but was issued for another name than the one connected to, as happens when
connecting by address or through a tunnel. Say which name it has:

```go
func byAddressWithName() *kmipkit.Options {
	return &kmipkit.Options{Host: "10.0.0.7", CAFile: "ca.pem", ServerName: "kms.example.com"}
}
```

## The server does not accept the client

Against the test server of the repository, a client without a certificate
sees:

```text
error: KMIPKit: the other end closed the connection
```

A server may send a TLS alert instead, which the message has by its name in
OpenSSL:
`tlsv13 alert certificate required`, `alert unknown ca`, `alert bad
certificate`, `alert certificate expired`
([as the Rust guide shows](../rust/troubleshooting.md#the-server-does-not-accept-the-client)).
The server asks every client for a certificate, and this one sent none or
one it does not trust. A KMIP server knows the user by that certificate:
`CertificateFile` and `KeyFile` ([mutual TLS](connecting.md#client-certificates-mutual-tls)).

With TLS 1.3 the refusal arrives after the handshake, with the first
message, so the kind is `CONNECTION` and not `TLS`. If the certificate is
right and the server still refuses, the server's log says why: the client
sees only the alert.

## The certificate or key files cannot be read

They are read when connecting, and the kind is `CONFIGURATION`: nothing was
sent.

<!-- go-error-hint: unreadable -->
```text
error: KMIPKit: a setting cannot be used: cannot read the file /nonexistent/ca.pem (it does not exist)
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

```text
error: KMIPKit: a setting cannot be used: the private key cannot be read as PEM
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

| Seen | Cause |
|---|---|
| `cannot read the file <path>` | The path is wrong, or the program may not read the file. A relative path is relative to the working directory of the process, not to the source file or the binary. |
| `the private key cannot be read as PEM` | The file is not a PEM private key: the certificate given twice, or a key in DER (`openssl pkey -inform DER -in key.der -out key.pem`). |
| `the private key is not the one of the certificate` | `KeyFile` and `CertificateFile` are not a pair. |
| `the private key is encrypted and no passphrase was given for it` | The PEM key is encrypted: give its passphrase in `KeyPassphrase` ([connecting](connecting.md)). Nothing is asked on the terminal. |
| `cannot decrypt the private key with the passphrase` | `KeyPassphrase` is not the key's, or the key file is not the one meant. |
| `the PKCS#12 archive is protected with an algorithm that the OpenSSL in use does not have`, or `the encrypted private key is ...` | With OpenSSL's FIPS provider: an archive without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive or key, with RC2 or DES. [How to write them again](../fips.md#keys-and-archives-that-cannot-be-read). |
| A key from `crypto/tls`, an HSM or a cloud KMS (a `crypto.Signer`) | Not usable: the library needs the private key as PEM or PKCS #12 ([OpenSSL, not crypto/tls](connecting.md#openssl-not-cryptotls)). |

## The host is refused

The host is a name or an address alone. A port in it, or an IPv6 address in
brackets, is refused before anything is looked up, with
`StatusConfiguration`: nothing was sent.

```text
error: KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`Options.Port`), and an IPv6 address is written without brackets.
```

Give the port apart (`Options.Port`), and an IPv6 address as `::1` or
`fe80::1%eth0`.

## Nothing answers

<!-- go-error-hint: refused -->
```text
error: KMIPKit: could not connect to 127.0.0.1:1 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

```text
error: KMIPKit: could not find the address of kms.example.invalid
hint: the name of the host has no address: check the host name, and that this machine's DNS (or hosts file) knows it.
```

The first is a wrong port, a server that is not running, or a firewall that
refuses. In both, nothing left the program (`NothingWasSent` is true). The
second is a host name that does not resolve; names are
resolved by the system's resolver in C, not by Go's (`GODEBUG=netdns` does
not apply). A firewall that drops packets without refusing gives neither:
`Connect` waits for the connection timeout (30 seconds unless told
otherwise) and fails with the kind `TIMEOUT`;
`ConnectTimeout: 2 * time.Second` makes that shorter. `HTTPS_PROXY` and
`HTTP_PROXY` do not apply: the connection is made by the native library.

## The first request fails or hangs

The client and the server do not speak the same thing on that port. KMIP
travels straight over TLS or as HTTPS requests, which may be on another
port, and in three encodings:

| The client | The port | What is seen |
|---|---|---|
| Sends straight over TLS (the default) | Is the server's HTTPS port | Nothing until the timeout, then `the server did not answer in time`, kind `TIMEOUT`. The server is waiting for an HTTP request. |
| Sends HTTPS (`HTTPS: true`) | Is the server's KMIP port | `the other end closed the connection`, kind `CONNECTION`. |
| Sends JSON or XML (`Encoding`) | Reads only TTLV | `the other end closed the connection`, kind `CONNECTION`. |
| Sends HTTPS to a path the server does not have | Is HTTPS | `the HTTPS exchange failed: the server answered 404 Not Found`, kind `HTTP`. |

What each prints, with its hint:

<!-- go-error-hint: wrong-port -->
```text
error: KMIPKit: the server did not answer in time
hint: the server did not answer in time: `Options.Timeout` sets how long to wait for each read and write (30 seconds unless told otherwise), and `Options.ExchangeTimeout` how long a whole exchange may take (120 seconds). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `Options.HTTPS`.
```

<!-- go-error-hint: closed -->
```text
error: KMIPKit: the other end closed the connection
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`Options.CertificateFile` and `Options.KeyFile`) or not accept this one, or it may not speak this transport or encoding on this port (`Options.HTTPS`, `Options.Encoding`).
```

<!-- go-error: not-found -->
```text
error: KMIPKit: the HTTPS exchange failed: the server answered 404 Not Found
hint: check the path (`Options.HTTPSPath`) and that the server takes this encoding over HTTPS (`Options.Encoding`).
```

The hint of the first names both the timeout and HTTPS: when the very
first request to a server times out, look at the port and the transport
before making the timeout longer. Find out from the server's documentation which
port takes what, and say it
([connecting](connecting.md#https-json-and-xml)).

## The KMIP version

A request the agreed version does not define is refused before it is sent
(kind `INVALID_REQUEST`, `NotInVersion` true):
`KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1`,
with its hint ([errors](errors.md#every-kind)).
[Operations](operations.md) marks the operations that are not in all
three; `client.Version()` says which one the connection speaks. A program
for servers of several versions asks first:

```go
func deactivateIfThere(ctx context.Context, client *kmipkit.Client, key kmipkit.ID) error {
	if client.Version() < kmipkit.Version30 {
		return nil // Deactivate is KMIP 3.0's
	}
	_, err := client.Deactivate(ctx, &kmipkit.DeactivateRequest{UniqueIdentifier: key})
	return err
}
```

A `Version` is a number (`0x0201` for 2.1), so versions compare with `<`.
A server that speaks none of the versions the client may use fails
`Connect` with the kind `NO_COMMON_VERSION`: it is a KMIP 1.x server, which
this library does not speak, or the client was limited with `Versions` to
versions the server lacks. A server that does not answer *Discover
Versions* is given one version, which asks nothing:
`Versions: []kmipkit.Version{kmipkit.Version21}`
([connecting](connecting.md#the-kmip-version)).

## The server refuses

The kind is `SERVER`: the request arrived, was understood and was refused.
In parentheses is KMIP's *Result Reason* (`failure.ResultReason`); after
it, the server's own message, in the server's words. Two of them as they
read are in [errors](errors.md#what-the-server-said). What each reason
usually means is in the
[Rust troubleshooting](../rust/troubleshooting.md#the-server-refuses),
which is the same for every language.

## The server does not read a form of JSON or XML

KMIP lets a client write a mask by the names of its bits or as a number, an
enumeration value by name or in hexadecimal, and so on; a server must read
both, and some read only one. The library writes the form of KMIP's own
examples, and when the server's refusal sounds like one of these, the hint
says which setting writes the other form and which profiles the library
has:

```text
error: KMIP server: Create refused (Invalid Message): "..."
hint: if this connection uses JSON or XML, the server may not read masks written with the names of their bits: `Options.MaskNames` or `CallOptions.MaskNames` set to `MaskNamesNumber` writes their numbers instead, which is KMIP too. If the server is a product this library has a profile for, its profile (`Options.Profile`) sets everything it needs: `FindProfile("Cosmian KMS", "5.30.0")`, `FindProfile("Utimaco ESKM", "8.54.9")`. `Client.DetectProfile` asks the server which product it is and names the profile there is for it, built in or loaded; if there is none, the command kmipkit-probe measures what the server needs and writes its profile, to be loaded (docs/probe.md).
```

The server's profile (`Options.Profile`) sets everything a known product
needs at once ([connecting](connecting.md#a-servers-profile)); for another
server, the settings are the fields of `Options`, or of `CallOptions` for
one request ([settings](settings.md#server-compatibility)). Which product
a server is, and which profile the library has for it, built in or
loaded, `client.DetectProfile()` asks it
([connecting](connecting.md#detecting-the-profile-of-a-server)); a server
the library has no profile for can be given one from a file
([loading a profile](connecting.md#loading-a-profile-at-run-time)).

A request refused as malformed on a connection in JSON or XML without a
profile, when nothing more precise is known, has a hint that says so:

```text
error: KMIP server: Create refused (Invalid Message): "..."
hint: the server refused the request as it was written in JSON. Servers differ in the forms of JSON they read where KMIP allows two, and this connection has no profile: `Client.DetectProfile` asks the server which product it is and names the profile there is for it, built in or loaded; if there is none, the command kmipkit-probe measures what the server needs and writes its profile, to be loaded (docs/probe.md).
```
A version the profile was not prepared for is refused when the profile is
asked for, with the versions it knows:
[connecting](connecting.md#a-servers-profile) shows the message.

## The server answers something the library does not read

The kind is `INVALID_RESPONSE`: the answer is not valid KMIP in the
version and the encoding of the connection, and the library does not
guess. The server may have done what was asked.

- An attribute that is not as KMIP defines it makes the whole response
  fail by default. `UnreadableAttributes: kmipkit.UnreadableAttributesKeep`
  (in `Options`, or in `CallOptions` for one request) reads the rest, and
  keeps those attributes, as they arrived, in the response's
  `UnreadAttributes` ([settings](settings.md#server-compatibility)).
- A JSON or XML answer that is not KMIP in that encoding reads
  `the server's answer is not KMIP in JSON: ...` (or `in XML`), with where in the
  message and what was found. A server that writes names of its own is
  read with its profile (`Options.Profile`,
  [connecting](connecting.md#a-servers-profile)). The same request over
  TTLV, which has no names, may be read, and there `client.SendRaw` shows
  what the server answered; in JSON or XML a raw send cannot read this
  answer either.
- `client.SendRaw` (and `SendRaw` and `GoRaw` of an `AsyncPool`) sends the
  request as always and gives the payload as the server wrote it, every
  attribute in it, whatever `UnreadableAttributes` says
  ([requests](requests.md#payloads-the-library-does-not-read)).
- A trace shows the whole message, when it is KMIP in its encoding; JSON
  or XML that is not has only the failure in it
  ([diagnostics](diagnostics.md#tracing-every-exchange)).
- An answer that cannot be read at all (TTLV that is not valid, JSON or
  XML that is not KMIP) is shown by nothing unless asked:
  `KeepUnreadAnswer` (in `Options`, or in `CallOptions` or a `Batch` for
  one request) keeps its start in the error, and
  `failure.UnreadAnswer().Text()` shows it
  ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)). It can
  hold secrets: turn it on while diagnosing only.

A JSON answer with a tag KMIP does not have reads:

<!-- go-error: not-kmip -->
```text
error: KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
hint: the server sent something that is not KMIP in this encoding, and it may have done what was asked; the error says where in the answer, and what was found. A server may write names KMIP does not define: if it is a product this library has a profile for, its profile (`Options.Profile`) reads its names and sets the rest it needs: `FindProfile("Cosmian KMS", "5.30.0")`, `FindProfile("Utimaco ESKM", "8.54.9")`. It may also answer in a KMIP version other than the one asked (`Options.Versions`), or not offer this encoding (`Options.Encoding`). To see what it answers, `Options.KeepUnreadAnswer` or `CallOptions.KeepUnreadAnswer` keeps the start of the answer in the error (`Error.UnreadAnswer`): only while diagnosing, since it can hold secrets. Or `Client.SendRaw` on a connection in TTLV, which has no names, gives the payload unread; in JSON or XML it cannot read this answer either. `Client.DetectProfile` asks the server which product it is and names the profile there is for it, built in or loaded; if there is none, the command kmipkit-probe measures what the server needs and writes its profile, to be loaded (docs/probe.md).
```

If it is the server that does not follow KMIP, tell its vendor; if it is
the library that reads it wrong, report it with the trace
([below](#what-to-send-in-a-report)).

## The response is about another object

The kind is `INVALID_RESPONSE`, and the message names both objects: KMIP
says the response to an operation on one object (*Get*, *Activate*,
*Destroy*, *Encrypt*...) names the object its request named, and this one
names another. The server may have mixed up two requests, and may have
done what was asked to either object: check that object before going on.

<!-- go-error-hint: other-object -->
```text
error: KMIPKit: the server's answer is about the object `fake-1-other`, not the one the request named (`fake-1`)
hint: KMIP says the response names the object its request named, and this one names another: the server may have mixed up two requests, and may have done what was asked to either object. Check that object before going on. For a server known to write identifiers in a form of its own, `Options.IdentifierCheck` or `CallOptions.IdentifierCheck` set to `IdentifierCheckOff` stops the comparison, for one call or for the connection.
```

A server known to write identifiers in a form of its own (the same object
under another spelling) is read with `IdentifierCheck:
kmipkit.IdentifierCheckOff`, in `Options` for the connection, or in
`CallOptions` or a `Batch` for one request
([settings](settings.md#a-response-about-another-object)).

## The pool has no free connection

<!-- go-error: pool -->
```text
error: KMIPKit: no connection of the pool was free after 200ms
hint: every connection was in use: make the pool larger, wait longer (`Options.PoolWait`), or give clients back sooner.
```

This happens only when `PoolWait` was set: by default `Pool.Acquire` waits
for as long as it takes. A client goes back to the pool when it is closed,
so the usual cause is a client held across work that does not use it, or
taken without `defer client.Close()`.

## A goroutine waits forever

| What is seen | Why | What to do |
|---|---|---|
| Cancelling the context does not stop a request of a `Client` or a `Pool` | The goroutine is in C ([what a context does](concurrency.md#what-a-context-does)). | Bound the wait with `Options.ExchangeTimeout` (a whole exchange) and `Options.Timeout` (each read and write), or use the `AsyncPool`. |
| `Pool.Acquire` ignores the context's deadline | It waits in C; only `PoolWait` bounds it. | Set `PoolWait`, or put a semaphore in front of the pool ([what blocks in C](concurrency.md#what-blocks-in-c)). |
| `Close` of a client does not return | It waits for the call another goroutine is making with it. | Bound that call with `Options.ExchangeTimeout` and `Options.Timeout`. A listener's `Close` does not wait for a server: it interrupts the `Accept` in a few milliseconds ([stopping](server-requests.md#stopping)). |
| Thousands of OS threads, `runtime: program exceeds 10000-thread limit` | Each goroutine waiting in C holds a thread. | A semaphore the size of the pool, or the `AsyncPool` ([what blocks in C](concurrency.md#what-blocks-in-c)). |
| `client.Serve(...)` returns with the kind `TIMEOUT` | The server sent nothing for as long as the timeout. | `Timeout: -1` on that client ([answering the server](server-requests.md#answering-on-the-clients-connection)). |

A goroutine dump (`SIGQUIT`, or `runtime/pprof`'s `goroutine` profile with
`debug=2`) shows a goroutine waiting in C as `[syscall]`, with a
`_Cfunc_kmip_...` function of the package on its stack.

## The program crashes

A fault in C ends the process: Go prints `fatal error: unexpected signal
during runtime execution` and `[signal SIGSEGV: segmentation violation
...]`, then the goroutines' stacks. `recover` cannot catch it
([C code in a Go program](safety.md#c-code-in-a-go-program)). None has
been seen with the binding. With `GOTRACEBACK=crash` the runtime also
prints its own frames and, where the system allows it (`ulimit -c
unlimited`), leaves a core dump for `gdb`.

A panic of the Rust library is not a crash: it becomes an error of the
kind `INTERNAL`.

## What to send in a report

The issue tracker of the repository is where to report. Say:

- The version and ABI of the native library, `kmipkit.LibraryVersion()`
  and `kmipkit.ABIVersion()`; where the library came from (the archive of
  a C release, with its platform, or the commit it was built from:
  `git rev-parse HEAD` in the clone); and the module's version as `go.mod`
  has it (`v1.4.0`, or a pseudo-version for a commit not released).
- `go version`, `go env CGO_ENABLED CC`, the system and processor, the
  OpenSSL the library runs with (`kmipkit.OpenSSLVersion()`; if it returns an
  error, how the library was built), and from 1.3.0 on the file that was
  loaded (`kmipkit.LibraryPath()`).
- The server, its version, and the KMIP version of the connection
  (`client.Version()`).
- The error with its kind, message, hint and detail (`failure.Kind`,
  `err.Error()`, `failure.Hint`, `failure.Detail()`).
- The library's logs, with `KMIPKIT_LOG=debug`
  ([diagnostics](diagnostics.md#the-librarys-logs)). Like a trace, they
  never show key material, but they do show hosts, names and identifiers:
  read them before posting them.
- A trace of the exchange ([diagnostics](diagnostics.md#tracing-every-exchange)).
  A trace never shows key material, but it has identifiers, names and the
  server's messages: read it before posting it.
- For a crash, what Go printed, all of it.
- For `INTERNAL` (`the library panicked: this is a defect, report it`), the
  request that caused it, as `client.PreviewRequest(request, nil)` prints
  it.

Security problems are not reported in the open: [SECURITY.md](../../SECURITY.md)
says how.
