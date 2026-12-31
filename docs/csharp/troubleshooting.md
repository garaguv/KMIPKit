# Troubleshooting

Part of the [C# guide](../csharp.md). Common problems when building, loading
`kmipkit_c`, connecting, and sending requests, in the order they usually appear.

Always print both `error.Message` and `error.Hint` (and `error.Detail` when
diagnosing TLS or OS errors), as [`Quickstart.cs`](../../bindings/csharp/examples/Quickstart.cs)
does. Messages starting with `KMIP server: ` are server refusals
(`KmipServerException`); messages starting with `KMIPKit: ` are library/transport
errors (`KmipLibraryException`). To inspect everything the library does, run
with `KMIPKIT_LOG=debug` ([the library's logs](diagnostics.md#the-librarys-logs)).

| What is seen | Go to |
|---|---|
| `Could not find directory of OpenSSL installation` while building `kmipkit-ffi` | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `DllNotFoundException: the KMIPKit C library (kmipkit_c) cannot be loaded` | [DllNotFoundException: the library is not found](#dllnotfoundexception-the-library-is-not-found) |
| `KMIPKIT_OPENSSL is "..."`, `KMIPKIT_OPENSSL=system: on this system ...` | [KMIPKIT_OPENSSL is refused](#kmipkit_openssl-is-refused) |
| `libkmipkit_c.so` exists but fails to load (`libssl.so.3`, `GLIBC_`, wrong arch, OpenSSL DLLs on Windows) | [The library is found but cannot be loaded](#the-library-is-found-but-cannot-be-loaded) |
| `InvalidOperationException: ... KMIPKit C library has ABI version ..., but this C# binding was generated for ABI version ...` | [The library has another ABI](#the-library-has-another-abi) |
| `NotSupportedException: the KMIPKit library was built without ...` | [Missing optional feature (`async` or `probe`)](#missing-optional-feature-async-or-probe) |
| `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted), [the name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `alert certificate required`, `alert unknown ca`, `the other end closed the connection` | [The server does not accept the client](#the-server-does-not-accept-the-client) |
| `cannot read the file ...`, `the private key cannot be read as PEM`, `encrypted and no passphrase` | [The certificate or key files cannot be read](#the-certificate-or-key-files-cannot-be-read) |
| `is not a host name` | [The host is refused](#the-host-is-refused) |
| `could not connect to ... (connection refused)` | [Nothing answers](#nothing-answers) |
| First request hangs or fails (`TIMEOUT`, `404 Not Found`, closed connection) | [The first request fails or hangs](#the-first-request-fails-or-hangs) |
| `... does not exist in KMIP 2.1`, `NoCommonVersion` | [The KMIP version](#the-kmip-version) |
| `Operation Not Supported`, `Item Not Found`, `Permission Denied` | [The server refuses](#the-server-refuses) |
| `InvalidResponse`: non-KMIP JSON/XML, unreadable attributes, or wrong object identifier | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read), [The response is about another object](#the-response-is-about-another-object) |
| JSON/XML request refused over mask or enumeration names | [The server does not read a form KMIP allows](#the-server-does-not-read-a-form-kmip-allows) |
| `InvalidArgument`: `the profile of ... was not prepared for ...` | [The server has no profile for that version](#the-server-has-no-profile-for-that-version) |
| `PoolTimeout`: `no connection of the pool was free` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| `InvalidOperationException: ... it has no kmip_abi_version` | [The library has another ABI](#the-library-has-another-abi) |
| `InvalidOperationException` on `Dispose` or callback re-entry | [Re-entry and pool-thread disposal](#re-entry-and-pool-thread-disposal) |
| Running in minimal containers with `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1` | [Globalization invariant mode](#globalization-invariant-mode) |

## The build does not find OpenSSL

When building `kmipkit-ffi` from source, Cargo needs OpenSSL 3 and its headers.
See the [Rust troubleshooting guide](../rust/troubleshooting.md#the-build-does-not-find-openssl)
for Linux, macOS, and Windows setup (on Windows, set `OPENSSL_LIB_DIR` and
`OPENSSL_INCLUDE_DIR`).

## DllNotFoundException: the library is not found

```text
System.DllNotFoundException: the KMIPKit C library (kmipkit_c) cannot be loaded; build it with `cargo build -p kmipkit-ffi` and set KMIPKIT_LIBRARY or call Kmip.LoadLibrary(path). Tried: ...
```

From 1.1.0 on the package carries `kmipkit_c` for `linux-x64`,
`linux-arm64`, `osx-arm64`, `osx-x64` and `win-x64`, and the list `Tried:`
ends with why each of its libraries could not be used: a package built
from source has none (`not in the program's directory`), and on Linux
`libssl.so.3: cannot open shared object file` with `KMIPKIT_OPENSSL=system`
means the system has no OpenSSL 3 (unset the variable to use the library
with OpenSSL inside). Up to 1.0.0, and for a platform the package does not
cover, provide `kmipkit_c` using any of the supported locations
([finding the native library](install.md#finding-the-native-library)):

1. Call `Kmip.LoadLibrary("/path/to/libkmipkit_c.so")` before any KMIP call.
2. Set `KMIPKIT_LIBRARY=/path/to/libkmipkit_c.so` (the **file** path, not the directory), also to
   run a program in a clone of the repository: its `target` folder is not searched. A program
   with more rights than who started it (setuid) does not read the variable.
3. Place the library next to your application binary or under
   `runtimes/<rid>/native/` (`linux-x64`, `linux-arm64`, `osx-arm64`, `osx-x64`,
   `win-x64`).
4. Install it on the system: on Linux where its loader looks, on macOS in
   `/usr/local/lib`. On Windows, `PATH` is not searched.

## KMIPKIT_OPENSSL is refused

```text
System.InvalidOperationException: the environment variable KMIPKIT_OPENSSL is "vendored": it must be system or bundled (docs/configuration.md)
```

It takes `system` or `bundled` only, and `system` only on Linux: macOS and
Windows have no OpenSSL to link to, so the package carries only the library
with OpenSSL built in. Unset it, or name a library of your own with
`KMIPKIT_LIBRARY` ([the library inside the package](install.md#the-library-inside-the-package)).

## The library is found but cannot be loaded

If the file exists at the configured path yet `NativeLibrary.TryLoad` fails, the
OS dynamic loader rejected it or one of its dependencies:

| Cause | How to check / fix |
|---|---|
| Missing OpenSSL 3 on Linux | Run `ldd libkmipkit_c.so` and check for `libssl.so.3 => not found`. Install OpenSSL 3 (`libssl3`). |
| Missing OpenSSL DLLs on Windows (source build) | Add OpenSSL's `bin` directory (`C:\Program Files\OpenSSL\bin`) to `PATH`, or use the Windows C release archive which bundles OpenSSL inside `kmipkit_c.dll`. |
| Architecture mismatch (e.g. `x64` library on `arm64` .NET) | Check `file libkmipkit_c.so` against `dotnet --info`. |
| Older glibc on Linux | `ldd libkmipkit_c.so` shows missing `GLIBC_2.34`. Linux release archives require glibc 2.34+; on older distributions build `kmipkit-ffi` from source on the target OS. |

## The library has another ABI

```text
System.InvalidOperationException: /opt/app/lib/libkmipkit_c.so: KMIPKit C library has ABI version 2, but this C# binding was generated for ABI version 3
```

The loaded `kmipkit_c` binary has a different `kmip_abi_version()` than
`Abi.AbiVersion` compiled into `KmipKit.dll`. Use a C release archive of the
matching ABI (or rebuild both from the same commit).

`not a KMIPKit C library this C# binding can use: it has no kmip_abi_version`
means that the file is another library, or a `kmipkit_c` from before it had an
ABI number: check the path given in `KMIPKIT_LIBRARY` or to `Kmip.LoadLibrary`.

## Missing optional feature (`async` or `probe`)

```text
System.NotSupportedException: the KMIPKit library was built without its asynchronous pool (feature async)
```

`AsyncPool` requires `kmipkit_c` built with feature `async`, and `Probe`
requires feature `probe`. All official C release archives include both; when
building from source, run `cargo build -p kmipkit-ffi --release`.
Check availability at run time via `Kmip.HasAsync` and `Kmip.HasProbe`.

## The server's certificate is not trusted

```text
error (Tls): KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `ClientOptions`: `ClientOptions.CaFile` must be the authority that signed the server's certificate, `ClientOptions.ServerName` the name in it if that is not the host, and `ClientOptions.CertificateFile` and `ClientOptions.KeyFile` the certificate the server expects from this client.
```

Private KMIP servers typically use an internal CA. Pass it via
`WithCaFile("ca.pem")` or `WithCaPem(bytes)`. Remember that TLS uses OpenSSL,
not .NET's `X509Store` ([why](connecting.md#openssl-not-nets-tls)). Inspect
the server's chain with:

```bash
openssl s_client -connect kms.example.com:5696 -showcerts </dev/null
```

## The name in the certificate is not the host

When connecting by IP address or through a tunnel, OpenSSL reports
`IP address mismatch` or `hostname mismatch`. Set `WithServerName("kms.example.com")`
to the hostname on the server's certificate.

## The server does not accept the client

Most KMIP servers require mutual TLS. If the server closes the connection on the
first request or sends `alert certificate required` / `alert unknown ca`, pass
your client identity via `WithCertificateFile`/`WithKeyFile`,
`WithCertificatePem`/`WithKeyPem`, or `WithPkcs12`. Note that with TLS 1.3,
client-certificate rejection arrives after the handshake and reports as
`ErrorKind.Connection` rather than `ErrorKind.Tls`.

## The certificate or key files cannot be read

Missing files, DER-encoded keys where PEM is expected, mismatched cert/key
pairs, or encrypted PEM keys without `WithKeyPassphrase(...)` all throw
`KmipLibraryException` with `ErrorKind.Configuration` during `Client.Connect`.
Convert DER keys with `openssl pkey -inform DER -in key.der -out key.pem`.

**`is protected with an algorithm that the OpenSSL in use does not have`**, of a
PKCS#12 archive or of an encrypted key. With OpenSSL's FIPS provider: an archive
without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive
or key, with RC2 or DES. [How to write them
again](../fips.md#keys-and-archives-that-cannot-be-read).

## The host is refused

`ClientOptions.Host` must be a hostname, IPv4 address, or bare IPv6 address
(`::1`, `fe80::1%eth0`) with no port and no brackets. Pass the port separately
via `WithPort(5696)`.

## Nothing answers

`ErrorKind.Connection` (`connection refused` or DNS failure) means nothing is
listening on that host/port; `NothingWasSent` is `true`. A silently dropping
firewall hits `ConnectTimeout` (`ErrorKind.Timeout`). .NET proxy settings do not
apply to native connections.

## The first request fails or hangs

| Client configuration | Server port expects | Symptom |
|---|---|---|
| Raw TLS (default) | HTTPS | Hangs until `ErrorKind.Timeout`. Set `.WithHttps(true)`. |
| HTTPS (`.WithHttps(true)`) | Raw TLS | Server closes connection (`ErrorKind.Connection`). |
| JSON or XML | TTLV only | Server closes connection (`ErrorKind.Connection`). |
| Wrong `HttpsPath` | HTTPS | `ErrorKind.Http` (`404 Not Found`). Set `.WithHttpsPath(...)`. |

## The KMIP version

Using a KMIP 3.0 operation (such as `Deactivate` or `Obliterate`) on a KMIP 2.1
connection throws `KmipLibraryException` with `ErrorKind.InvalidRequest` and
`IsNotInVersion == true` before sending. Check `client.Version` when supporting
multiple KMIP versions:

```csharp
if (client.Version >= KmipVersion.V3_0)
{
    client.Deactivate(new DeactivateRequest().WithUniqueIdentifier(key));
}
```

If `Client.Connect` throws `ErrorKind.NoCommonVersion`, the server speaks only
KMIP 1.x (unsupported) or none of the versions listed in `ClientOptions.Versions`.
If a server does not implement *Discover Versions*, pin a single version with
`.WithVersion(KmipVersion.V2_1)`.

## The server refuses

`KmipServerException` (`ErrorKind.Server`) carries `ResultReason`
(`KmipKit.Spec.ResultReason`) and `ResultMessage`. See
[Rust troubleshooting](../rust/troubleshooting.md#the-server-refuses) for the
meaning of common KMIP reasons and [errors](errors.md#what-the-server-said) for
handling them in C#.

## The server answers something the library does not read

`KmipLibraryException` (`ErrorKind.InvalidResponse`):

1. Enable tracing (`WithTrace`) or native debug logs (`KMIPKIT_LOG=debug`).
2. For malformed attributes, set `.WithUnreadableAttributes(UnreadableAttributes.Keep)`
   and inspect `response.UnreadAttributes`.
3. For non-standard JSON/XML names, attach the server's profile via
   `WithProfile(Profile.Find(...))` or run `client.DetectProfile()` / `Probe.Run`.
4. To inspect the raw unreadable bytes while diagnosing, set
   `WithKeepUnreadAnswer(4096)` and read `error.UnreadAnswer?.Text()`, then call
   `error.UnreadAnswer?.Erase()`. It can hold keys and passwords: do not write it
   to a log.
5. Over TTLV, use `client.SendRaw(request)` to view the payload as raw `Item`s.

## The response is about another object

If a server echoes a different Unique Identifier than requested, `KmipKit`
refuses the response with `ErrorKind.InvalidResponse`
([decision 0029](../decisions/0029-a-response-names-the-object-of-its-request.md)).
If a server deliberately normalizes identifier formatting (e.g. case or prefix),
disable the check with `.WithIdentifierCheck(IdentifierCheck.Off)` on
`ClientOptions`, `Call`, or `Batch`.

## The server does not read a form KMIP allows

Some JSON/XML servers accept only numeric bitmasks or hexadecimal enumerations.
Apply the server's profile (`WithProfile(Profile.Find("Cosmian KMS", "5.30.0"))`),
load a custom profile (`Profile.FromFile`), measure the server with
[`Probe.Run`](probe.md), or set `.WithMaskNames(MaskNames.Number)` /
`.WithEnumerationNames(EnumerationNames.Hexadecimal)` directly
([settings](settings.md#server-compatibility)).

## The server has no profile for that version

`Profile.Find` refuses unknown product versions with `ErrorKind.InvalidArgument`
and lists the versions it knows. Either pass a known version explicitly,
configure individual settings on `ClientOptions`, or create and load a YAML
profile file ([loading a profile](connecting.md#loading-a-profile-from-a-file)).

## The pool has no free connection

`ErrorKind.PoolTimeout` means all `Pool` connections stayed borrowed past
`ClientOptions.PoolWait`. Ensure every `pool.Acquire()` is inside a `using` block
and never held across unrelated I/O, increase pool size, or switch to
`AsyncPool` for `async`/`await` workloads.

## Re-entry and pool-thread disposal

- Calling a method on or disposing a `Client`, `Batch`, or `Connection` from
  inside its own callback (`Trace`, `RequestHook`, `ITransport`, `Handler`) throws
  `InvalidOperationException` (guarded by `HandleLock`). So does disposing a
  `Pool` from a callback of a client it lent.
- Calling `AsyncPool.Dispose()` or `DisposeAsync()` from the trace, the
  request hook or the transport of an `AsyncPool`, which run on the native pool
  thread, or from a `LogSink`, which may, throws `InvalidOperationException` to prevent self-deadlock. Use `await using` (`DisposeAsync()`) from regular
  application code.

## Globalization invariant mode

With `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1`, as minimal container images
set it, `KmipKit` works the same: it asks for no culture, and where it writes
or reads numbers, versions and dates as text (`Profile`, `ProbeOptions.Date`)
it uses `CultureInfo.InvariantCulture`, so it does not need the ICU libraries.
No job of CI runs in that mode. An Alpine image is another matter: the
package has no library for musl ([what to ship](install.md#what-to-ship)).

## What to send in a report

When opening an issue on GitHub, include:

- `KmipKit` package version, `Kmip.LibraryVersion`, `Kmip.LibraryPath` (from 1.3.0 on), `Kmip.AbiVersion`, and the
  commit SHA if built from source.
- `dotnet --info`, OS/architecture, and the OpenSSL the library runs with
  (`Kmip.OpenSslVersion`).
- Server product/version and `client.Version`.
- `error.ToString()`, `error.Hint`, `error.Detail`, and stack trace.
- A redacted trace (`WithTrace`) or `client.PreviewRequest(request)` output
  (review for hostnames/identifiers before posting).

Report security issues privately following [SECURITY.md](../../SECURITY.md).
