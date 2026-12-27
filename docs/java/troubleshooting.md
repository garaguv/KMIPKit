# Troubleshooting

Part of the [Java guide](../java.md). The things that go wrong first, in
the order they tend to: building, starting the JVM, connecting, the first
request, the requests after it, and the JVM itself. Each entry has what is
seen and what to do.

Every message shown here was printed when the case was reproduced, on
Linux with Java 25 and OpenSSL 3.5, against the test server of this
repository. In parentheses, a failure of TLS or of the network has
OpenSSL's or the system's reason, which can change with their versions;
their whole text is in `error.detail()`. The rest is the library's or the
JVM's. A test of the binding
(`GuideTest`) reproduces the cases whose blocks are marked in this page's
source, and fails if the library's hint (and, where nothing of the system is
in it, its message) is no longer the one shown.

Print both the error and its hint, as
[`Quickstart.java`](../../bindings/java/examples/Quickstart.java) does; the
hint is often the answer ([exceptions](errors.md#three-questions-three-methods)).
A message that starts with `KMIP server: ` is the server's refusal; one
that starts with `KMIPKit: ` had no KMIP answer behind it
([which is which](errors.md#the-servers-or-the-librarys)). To see what the
library did before it failed, **turn on the logs**: run the program again
with `KMIPKIT_LOG=debug`, or `-Dkmipkit.log=debug`
([the library's logs](diagnostics.md#the-librarys-logs)).

| What is seen | Go to |
|---|---|
| `Could not find directory of OpenSSL installation` while building | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `Detected JDK version ... is not in the allowed range [22,)`, `UnsupportedClassVersionError` | [The Java is too old](#the-java-is-too-old) |
| `UnsatisfiedLinkError: cannot find the KMIPKit library`, `... which is not a file` | [UnsatisfiedLinkError: the library is not found](#unsatisfiedlinkerror-the-library-is-not-found) |
| `the jar's own cannot be used either`, `KMIPKIT_OPENSSL is "..."`, `cannot copy /native/...` | [The library inside the jar cannot be used](#the-library-inside-the-jar-cannot-be-used) |
| `UnsatisfiedLinkError: ... which cannot be loaded as a library` | [The library is found but cannot be loaded](#the-library-is-found-but-cannot-be-loaded) |
| `UnsatisfiedLinkError: the KMIPKit library ... has ABI ...`, `... has no function kmip_abi_version` | [The library has another ABI](#the-library-has-another-abi) |
| `IllegalArgumentException: Cannot open library` | [The library is found but cannot be loaded](#the-library-is-found-but-cannot-be-loaded) |
| `WARNING: A restricted method in java.lang.foreign.SymbolLookup has been called`, `UnsatisfiedLinkError: native access is denied to KMIPKit` | [The native-access warning](#the-native-access-warning) |
| `UnsupportedOperationException: the KMIPKit library has no function ...` | [The library is older than the jar](#the-library-is-older-than-the-jar) |
| `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted), [the name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `alert certificate required`, `alert unknown ca`, `the other end closed the connection` when connecting | [The server does not accept the client](#the-server-does-not-accept-the-client) |
| `cannot read the file ...`, `the private key cannot be read as PEM`, a JKS key store | [The certificate or key files cannot be read](#the-certificate-or-key-files-cannot-be-read) |
| `is not a host name` | [The host is refused](#the-host-is-refused) |
| `could not connect to ... (connection refused)`, `could not find the address of` | [Nothing answers](#nothing-answers) |
| The first request waits and then fails, `the server did not answer in time`, `the other end closed the connection`, `404 Not Found` | [The first request fails or hangs](#the-first-request-fails-or-hangs) |
| `... does not exist in KMIP 2.1`, `the server speaks no KMIP version this client does` | [The KMIP version](#the-kmip-version) |
| `Operation Not Supported`, `Item Not Found`, `Permission Denied` | [The server refuses](#the-server-refuses) |
| `INVALID_RESPONSE`: `the server's answer is not KMIP in JSON`, `the server's answer has attributes that are not as KMIP defines them` | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `INVALID_RESPONSE`: `the server's answer is about the object ..., not the one the request named` | [The response is about another object](#the-response-is-about-another-object) |
| A JSON or XML request refused over a mask or an enumeration name (`invalid type: string "Encrypt\|Decrypt"`, `Unknown enumeration value`) | [The server does not read a form KMIP allows](#the-server-does-not-read-a-form-kmip-allows) |
| `INVALID_ARGUMENT`: `the profile of ... was not prepared for ...`, `this library has no profile for ...` | [The server has no profile for that version](#the-server-has-no-profile-for-that-version) |
| `INVALID_ARGUMENT`: `the profile ... was refused` | The file of a profile being loaded: the message says what is wrong, and where ([loading a profile](connecting.md#loading-a-profile-from-a-file), [the format](../profiles/format.md)) |
| `listener.accept()` throws `TIMEOUT` after five minutes; `LISTENER_CLOSED` | [A thread waits forever](#a-thread-waits-forever), [answering the server](server-requests.md#stopping) |
| `no connection of the pool was free` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| Threads that do not wake up, a program that stops moving | [A thread waits forever](#a-thread-waits-forever) |
| `# A fatal error has been detected by the Java Runtime Environment` | [The JVM crashes](#the-jvm-crashes) |

## The build does not find OpenSSL

The native library is built by cargo and links to the system's OpenSSL,
which it needs with its headers. The cure for each system is in the
[Rust troubleshooting](../rust/troubleshooting.md#the-build-does-not-find-openssl),
since it is the same build.

## The Java is too old

Maven, on a JDK older than 22:

```text
[ERROR] Rule 0: org.apache.maven.enforcer.rules.version.RequireJavaVersion failed with message:
[ERROR] Detected JDK version 17.0.21-1 (JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64) is not in the allowed range [22,).
```

A program run with a Java older than 22:

```text
Exception in thread "main" java.lang.UnsupportedClassVersionError: io/github/kmipkit/Kmip has been compiled by a more recent version of the Java Runtime (class file version 66.0), this version of the Java Runtime only recognizes class file versions up to 61.0
```

The binding uses the Foreign Function & Memory API, final from Java 22, and
is compiled for 22. There is no build for older Java. `java -version` says
which Java runs the program; `JAVA_HOME` is the one Maven uses
(`mvn -v` says).

## UnsatisfiedLinkError: the library is not found

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: cannot find the KMIPKit library (libkmipkit_c.so): name its file with -Dkmipkit.library.path=<path> or the environment variable KMIPKIT_LIBRARY, or put it where the system finds libraries (docs/java/install.md); the jar's own cannot be used either: /native/linux-x86_64/libkmipkit_c-system.so is not in the jar (one built without the libraries); /native/linux-x86_64/libkmipkit_c-bundled.so is not in the jar (one built without the libraries)
	at io.github.kmipkit.Library.failure(Library.java:252)
	...
	Suppressed: java.lang.UnsatisfiedLinkError: no kmipkit_c in java.library.path: /usr/java/packages/lib:/usr/lib64:/lib64:/lib:/usr/lib
```

Nothing named the file, neither the system's loader nor
`java.library.path` has it, and the jar has none: a jar built from source,
or one of 1.0.0 or older (from 1.1.0 on the released jar carries it; with a
jar that does and a platform it covers, see
[the next section](#the-library-inside-the-jar-cannot-be-used)). Name it:

```bash
java --enable-native-access=ALL-UNNAMED \
     -Dkmipkit.library.path=/opt/app/lib/libkmipkit_c.so \
     -cp kmipkit-1.4.0.jar:app.jar app.Main
```

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names /opt/nothing/libkmipkit_c.so, which is not a file
```

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: the environment variable KMIPKIT_LIBRARY names /home/you/KMIPKit/target/debug, which is not a file
```

The property and the variable name the **file**, not its directory, and a
relative path is relative to where the JVM was started. The file's name
differs by system: `libkmipkit_c.so`, `libkmipkit_c.dylib`,
`kmipkit_c.dll`. The order in which the places are tried is in
[installing](install.md#finding-the-native-library).

The library is looked for once per JVM. When it cannot be used, every use
of the binding in that JVM, the first and every later one, throws an
`UnsatisfiedLinkError` with the same message: which file, and why. What
is pure Java (`ClientOptions`, the requests) is built without it.

## The library inside the jar cannot be used

From 1.1.0 on, after the places a library is named or installed, the jar's
own is tried ([installing](install.md#the-library-inside-the-jar)). The
message then ends with why each of its libraries could not be used:

```text
... the jar's own cannot be used either: the jar (OpenSSL system) names /tmp/kmipkit-native-1771.../libkmipkit_c-system.so, which cannot be loaded as a library: libssl.so.3: cannot open shared object file: No such file or directory (...)
```

| The reason | What to do |
|---|---|
| `libssl.so.3: cannot open shared object file`, with `KMIPKIT_OPENSSL=system` | The system has no OpenSSL 3: install it, or leave `KMIPKIT_OPENSSL` unset (the jar then uses the library with OpenSSL inside). |
| `KMIPKIT_OPENSSL is "...": it must be system or bundled` | Correct the variable or `-Dkmipkit.openssl`. |
| `KMIPKIT_OPENSSL=system: on macos-arm64 the jar carries the library with OpenSSL built in only` | macOS and Windows have no OpenSSL to link to: unset it, or name a library of your own with `KMIPKIT_LIBRARY`. |
| `cannot copy /native/... out of the jar`, or `failed to map segment from shared object` | The temporary directory is not writable, or is mounted `noexec`: name another with `-Dkmipkit.library.extractDir=<directory>`. |
| `the jar carries no kmipkit_c for ...` | A platform the jar does not cover (Linux on another processor, FreeBSD): build the library and name it ([building from source](install.md#building-from-source)). |
| `GLIBC_2.34 not found` | A Linux older than RHEL 9, Debian 12, Ubuntu 22.04: build the library on it. |

## The library is found but cannot be loaded

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: the system property kmipkit.library.path names /opt/app/lib/libkmipkit_c.so, which cannot be loaded as a library: libssl.so.3: cannot open shared object file: No such file or directory (docs/java/troubleshooting.md#the-library-is-found-but-cannot-be-loaded)
	at io.github.kmipkit.Library.failure(Library.java:214)
	...
Caused by: java.lang.IllegalArgumentException: Cannot open library: /opt/app/lib/libkmipkit_c.so
```

The file exists, and the system's loader refused it. What follows the
second colon is the loader's reason (here OpenSSL 3 is not found; a file
that is not a library at all gives `file too short` or
`invalid ELF header`). The usual causes:

| Cause | How to see it |
|---|---|
| OpenSSL 3 is not where the system's loader looks. | Linux: `ldd libkmipkit_c.so` shows `libssl.so.3 => not found`. macOS: `otool -L libkmipkit_c.dylib`. Windows: the directory of OpenSSL's DLLs must be in `PATH`. |
| The library was built for another system or processor than the JVM's (an x86-64 build on an arm64 JVM). | `file libkmipkit_c.so`; `java -XshowSettings:properties -version` shows `os.arch`. |
| The file is not the library (a download that failed, a symbolic link to nothing). | `file`, `ls -l`. |
| On Linux, a glibc older than the one the library was built against. | `ldd libkmipkit_c.so` says which `GLIBC_` version is not found. Build on the oldest system it runs on ([what to ship](install.md#what-to-ship)); the Linux archives of a release need glibc 2.34 or newer ([releases](../releases.md#what-a-release-contains)). |

A 32-bit JVM is refused before any of this:
`UnsatisfiedLinkError: KMIPKit for Java needs a 64-bit system`.

The JVM may print a warning before the error, `You have loaded library
... which might have disabled stack guard`: HotSpot says it of any file
it cannot read as a library. The error after it is the one that says
why.

## The library has another ABI

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: the KMIPKit library /opt/app/lib/libkmipkit_c.so has ABI 2, and this jar needs ABI 1: use a release of kmipkit_c with ABI 1 (docs/releases.md), or -Dkmipkit.library.checkAbi=false to use it anyway (docs/java/troubleshooting.md#the-library-has-another-abi)
```

The jar is generated for one binary interface of the C library, its ABI
(`Abi.ABI_VERSION`). When it loads the library, it asks it its ABI
(`kmip_abi_version()`) and refuses one of another: a jar and a library of
two ABIs do not agree on the layout of some structure or function, which
would show as wrong values, not as an error. The message names the file
loaded and both numbers.

Use a library of the jar's ABI: a release of `kmipkit_c` with that ABI,
the one the jar was generated against or newer
([releases](../releases.md#the-abi-of-the-c-library)), or a library built
from the same commit as the jar. `-Dkmipkit.library.checkAbi=false` uses
the library anyway, for who knows that the two agree.

A library with no ABI at all is refused with another message:

```text
the library /opt/app/lib/libkmipkit_c.so has no function kmip_abi_version: it is not the KMIPKit library, or one older than this jar can use (it needs ABI 1)
```

The version of the library (`Kmip.libraryVersion()`) is not checked: it
is information. A library of the same ABI but older than the jar is seen
when the jar calls a function it does not have
([below](#the-library-is-older-than-the-jar)).

## The native-access warning

Without `--enable-native-access`, Java 22 to 25 run the program and print
this the first time the library is loaded:

```text
WARNING: A restricted method in java.lang.foreign.SymbolLookup has been called
WARNING: java.lang.foreign.SymbolLookup::libraryLookup has been called by io.github.kmipkit.Library in an unnamed module (file:/app/lib/kmipkit-1.4.0.jar)
WARNING: Use --enable-native-access=ALL-UNNAMED to avoid a warning for callers in this module
WARNING: Restricted methods will be blocked in a future release unless native access is enabled
```

With `--illegal-native-access=deny` (Java 24 and later), and in a future
Java by default, it is an error instead, at every use of the binding:

```text
Exception in thread "main" java.lang.UnsatisfiedLinkError: native access is denied to KMIPKit: start Java with --enable-native-access=ALL-UNNAMED, or =io.github.kmipkit for a jar on the module path (docs/java/install.md#native-access)
	at io.github.kmipkit.Library.failure(Library.java:214)
	...
Caused by: java.lang.IllegalCallerException: Illegal native access from an unnamed module (file:/app/lib/kmipkit-1.4.0.jar)
```

Give the flag wherever the JVM is started: `--enable-native-access=ALL-UNNAMED`
on the class path, `--enable-native-access=io.github.kmipkit` on the module
path. Where it goes when the command line is not yours (an IDE, a test
runner, `JDK_JAVA_OPTIONS`) is in [installing](install.md#native-access).

## The library is older than the jar

```text
java.lang.UnsupportedOperationException: the KMIPKit library has no function kmip_... (built without the feature it belongs to?)
```

The jar calls a function the loaded library does not export: the library
is of the jar's ABI but older than the jar (an older release, or an older
commit). Use the release of `kmipkit_c` the jar was generated against or a
newer one of the same ABI, or build both from the same commit.
`Kmip.libraryVersion()` says which version was loaded, and
`Kmip.libraryPath()` (from 1.3.0 on) from which file; between two
releases, two commits of the same version are not told apart. What goes
wrong when a library and a jar do not agree is in
[safety](safety.md#when-native-code-fails).

## The server's certificate is not trusted

<!-- error-hint: untrusted -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `ClientOptions`: `ClientOptions.caFile` must be the authority that signed the server's certificate, `ClientOptions.serverName` the name in it if that is not the host, and `ClientOptions.certificateFile` and `ClientOptions.keyFile` the certificate the server expects from this client.
```

The words in parentheses are OpenSSL's reason. `self-signed certificate in
certificate chain` and `unable to get local issuer certificate` mean that
the authority that signed the server's certificate is not one the client
trusts. Without `caFile` the client trusts the authorities OpenSSL finds on
the machine; a KMIP server's certificate is usually signed by a private
one. Give it:

```java
ClientOptions trusting = new ClientOptions().host("kms.example.com").caFile(Path.of("ca.pem"));
```

The JDK's `cacerts`, `javax.net.ssl.trustStore` and a `TrustManager` play no
part: TLS is OpenSSL's ([why](connecting.md#openssl-not-the-jdks-tls)). To see
the certificate the server presents:

```bash
openssl s_client -connect kms.example.com:5696 -showcerts </dev/null
```

`.insecureSkipVerification(true)` makes the error go away by not checking
who the server is. It is for a test with throwaway certificates.

## The name in the certificate is not the host

<!-- error-hint: mismatch -->
```text
error: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (IP address mismatch)
hint: check `ClientOptions`: `ClientOptions.caFile` must be the authority that signed the server's certificate, `ClientOptions.serverName` the name in it if that is not the host, and `ClientOptions.certificateFile` and `ClientOptions.keyFile` the certificate the server expects from this client.
```

`IP address mismatch` or `hostname mismatch`: the certificate is trusted but
was issued for another name than the one connected to, as happens when
connecting by address or through a tunnel. Say which name it has:

```java
ClientOptions byAddress = new ClientOptions().host("10.0.0.7")
    .caFile(Path.of("ca.pem"))
    .serverName("kms.example.com");
```

## The server does not accept the client

Against the test server of the repository, a client without a certificate
sees:

```text
error: KMIPKit: the other end closed the connection
```

Other servers send a TLS alert, which OpenSSL reports by name:
`tlsv13 alert certificate required`, `alert unknown ca`, `alert bad
certificate`, `alert certificate expired`
([as the Rust guide shows](../rust/troubleshooting.md#the-server-does-not-accept-the-client)).
The server asks every client for a certificate, and this one sent none or
one it does not trust. Most KMIP servers know the user by that certificate:

```java
ClientOptions identified = new ClientOptions().host("kms.example.com")
    .caFile(Path.of("ca.pem"))
    .certificateFile(Path.of("client.pem"))
    .keyFile(Path.of("client.key"));
```

With TLS 1.3 the refusal arrives after the handshake, with the first
message, so the kind is `CONNECTION` and not `TLS`. If the certificate is
right and the server still refuses, the server's log says why: the client
sees only the alert.

## The certificate or key files cannot be read

They are read when connecting, and the kind is `CONFIGURATION`: nothing was
sent.

<!-- error-hint: unreadable -->
```text
error: KMIPKit: a setting cannot be used: cannot read the file /nonexistent/ca.pem (it does not exist)
hint: check the files given to `ClientOptions`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

```text
error: KMIPKit: a setting cannot be used: the private key cannot be read as PEM
hint: check the files given to `ClientOptions`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

| Seen | Cause |
|---|---|
| `cannot read the file <path>` | The path is wrong, or the program may not read the file. A relative path is relative to where the JVM was started. |
| `the private key cannot be read as PEM` | The file is not a PEM private key: the certificate given twice, or a key in DER (`openssl pkey -inform DER -in key.der -out key.pem`). |
| `the private key is not the one of the certificate` | The two files are not a pair. |
| `the private key is encrypted and no passphrase was given for it` | The PEM key is encrypted: give its passphrase with `keyPassphrase` ([connecting](connecting.md)). Nothing is asked on the terminal. |
| `cannot decrypt the private key with the passphrase` | The passphrase is not the key's, or the key file is not the one meant. |
| `the PKCS#12 archive is protected with an algorithm that the OpenSSL in use does not have`, or `the encrypted private key is ...` | With OpenSSL's FIPS provider: an archive without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive or key, with RC2 or DES. [How to write them again](../fips.md#keys-and-archives-that-cannot-be-read). |
| The certificates are in a JKS or JCEKS key store | Not read. `keytool -importkeystore -srckeystore client.jks -destkeystore client.p12 -deststoretype PKCS12` makes a PKCS#12 archive, which `.pkcs12(...)` takes. |

## The host is refused

The host is a name or an address alone. A port in it, or an IPv6 address in
brackets, is refused before anything is looked up, with the kind
`CONFIGURATION`: nothing was sent.

```text
error: KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`ClientOptions.port`), and an IPv6 address is written without brackets.
```

Give the port apart (`ClientOptions.port`), and an IPv6 address as `::1` or
`fe80::1%eth0`.

## Nothing answers

<!-- error-hint: refused -->
```text
error: KMIPKit: could not connect to localhost:1 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

```text
error: KMIPKit: could not find the address of kms.example.invalid
hint: the name of the host has no address: check the host name, and that this machine's DNS (or hosts file) knows it.
```

The first is a wrong port, a server that is not running, or a firewall that
refuses. The second is a host name that does not resolve. In both, nothing
left the program: `nothingWasSent()` is true. A firewall that
drops packets without refusing gives neither: `Client.connect` waits for
the connection timeout (30 seconds unless told otherwise) and fails with
the kind `TIMEOUT`; `.connectTimeout(Duration.ofSeconds(2))` makes that
shorter. The JVM's proxy settings (`https.proxyHost`, `socksProxyHost`) do
not apply: the connection is made by the native library.

## The first request fails or hangs

The client and the server do not speak the same thing on that port. KMIP
travels straight over TLS or as HTTPS requests, each usually on its own
port, and in three encodings:

| The client | The port | What is seen |
|---|---|---|
| Sends straight over TLS (the default) | Is the server's HTTPS port | Nothing until the timeout, then `the server did not answer in time`, kind `TIMEOUT`. The server is waiting for an HTTP request. |
| Sends HTTPS (`.https(true)`) | Is the server's KMIP port | `the other end closed the connection`, kind `CONNECTION`. |
| Sends JSON or XML (`.encoding(...)`) | Reads only TTLV | `the other end closed the connection`, kind `CONNECTION`. |
| Sends HTTPS to a path the server does not have | Is HTTPS | `the HTTPS exchange failed: the server answered 404 Not Found`, kind `HTTP`. |

What each prints, with its hint:

<!-- error-hint: wrong-port -->
```text
error: KMIPKit: the server did not answer in time
hint: the server did not answer in time: `ClientOptions.timeout` sets how long to wait for each read and write (30 seconds unless told otherwise), and `ClientOptions.exchangeTimeout` how long a whole exchange may take (120 seconds). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `ClientOptions.https`.
```

<!-- error-hint: closed -->
```text
error: KMIPKit: the other end closed the connection
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`ClientOptions.certificateFile` and `ClientOptions.keyFile`) or not accept this one, or it may not speak this transport or encoding on this port (`ClientOptions.https`, `ClientOptions.encoding`).
```

<!-- error: not-found -->
```text
error: KMIPKit: the HTTPS exchange failed: the server answered 404 Not Found
hint: check the path (`ClientOptions.httpsPath`) and that the server takes this encoding over HTTPS (`ClientOptions.encoding`).
```

The hint of the first names both the timeout and HTTPS: when the very
first request to a server times out, look at the port and the transport
before making the timeout longer. Find out from the server's documentation which
port takes what, and say it
([connecting](connecting.md#https-json-and-xml)):

```java
ClientOptions overHttps = new ClientOptions().host("kms.example.com")
    .port(9998)
    .https(true)                  // and .httpsPath("/kmip") if it is not that
    .encoding(Encoding.JSON);
```

## The KMIP version

<!-- error: not-in-version -->
```text
error: KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client.version()` says, agreed with the server when connecting; what the request uses belongs to another.
```

Nothing was sent (kind `INVALID_REQUEST`, and `isNotInVersion()` is true).
The library knows what each KMIP version has, and refuses a request the
agreed version does not define instead of letting the server answer
something obscure. [operations](operations.md) marks the operations that
are not in all three; `client.version()` says which one the connection
speaks. A program for servers of several versions asks first:

```java
if (client.version().compareTo(KmipVersion.V3_0) >= 0) {
    client.deactivate(new DeactivateRequest().uniqueIdentifier(key));
}
```

A server that speaks none of the versions the client may use fails
`Client.connect` with the kind `NO_COMMON_VERSION`: it is a KMIP 1.x
server, which this library does not speak, or the client was limited with
`.versions(...)` to versions the server lacks. A server that does not
answer *Discover Versions* is given one version, which asks nothing:
`.versions(KmipVersion.V2_1)` ([connecting](connecting.md#the-kmip-version)).

## The server refuses

<!-- error: not-supported -->
```text
error: KMIP server: Check refused (Operation Not Supported): "Check is not supported"
hint: the server does not offer what the request asks. `Client.query` with `QueryFunction.QUERY_OPERATIONS` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

<!-- error: not-found-object -->
```text
error: KMIP server: Get refused (Item Not Found): "no object nothing"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

The kind is `SERVER`: the request arrived, was understood and was refused.
In parentheses is KMIP's *Result Reason* (`error.resultReason()`); after
it, the server's own message, in the server's words. What each reason
usually means is in the
[Rust troubleshooting](../rust/troubleshooting.md#the-server-refuses),
which is the same for every language; how to read it in code is in
[exceptions](errors.md#what-the-server-said).

## The server answers something the library does not read

The kind `INVALID_RESPONSE`: the answer is not what KMIP defines for that
request, and the server may have done what was asked. The message says
which: `the server's answer is not KMIP in JSON: ...` (or XML) for a message
that arrived whole but is not KMIP in its encoding, `the server's answer
has attributes that are not as KMIP defines them (...)` for a response that
would be valid without them.

1. Turn on [a trace](diagnostics.md#tracing-every-exchange) and look at
   the response: a message is traced before it is read, if it is KMIP in
   its encoding. TTLV that is not valid, and JSON or XML that is not KMIP
   (step 3), have only the failure in the trace, and the message of the
   error says where and what was found; `keepUnreadAnswer` (below) keeps
   the answer itself in the exception.
2. For attributes not as KMIP defines them, the hint names the setting:
   `.unreadableAttributes(UnreadableAttributes.KEEP)` on the options or on
   a `Call` reads the rest, and `response.unreadAttributes()` has those
   attributes as they arrived.
3. For JSON or XML that is not KMIP, a server that writes names of its own
   is read with its profile (`ClientOptions.profile`,
   [connecting](connecting.md#a-servers-profile)). The same request over
   TTLV, which has no names, may be read, and there `client.sendRaw`
   (below) shows what the server answered; in JSON or XML a raw send
   cannot read this answer either.
4. If the server is a product with items of its own, see
   [vendor extensions](vendors.md).

<!-- error: unread-answer -->
```text
error: KMIPKit: the server's answer is not KMIP in JSON: unknown tag "NoSuchTag"; tags this library does not know must be written in hexadecimal
hint: the server sent something that is not KMIP in this encoding, and it may have done what was asked; the error says where in the answer, and what was found. A server may write names KMIP does not define: if it is a product this library has a profile for, its profile (`ClientOptions.profile(Profile.find(product, version))`) reads its names and sets the rest it needs: `Profile.find("Cosmian KMS", "5.30.0")`, `Profile.find("Utimaco ESKM", "8.54.9")`. It may also answer in a KMIP version other than the one asked (`ClientOptions.versions`), or not offer this encoding (`ClientOptions.encoding`). To see what it answers, `ClientOptions.keepUnreadAnswer` or `Call.keepUnreadAnswer` keeps the start of the answer in the error (`KmipException.unreadAnswer()`): only while diagnosing, since it can hold secrets. Or `Client.sendRaw` on a connection in TTLV, which has no names, gives the payload unread; in JSON or XML it cannot read this answer either. `Client.detectProfile()` asks the server which product it is and names the profile there is for it, built in or loaded; if there is none, the command kmipkit-probe measures what the server needs and writes its profile, to be loaded (docs/probe.md).
```

To see the answer itself, as it arrived, tell the client to keep its
start: `keepUnreadAnswer(bytes)` on the options, on a `Call` or on a
`Batch`, and the exception has it in `unreadAnswer()`
([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)). It is off
by default, because the answer can hold keys and passwords: turn it on
while diagnosing, and do not log what it gives.

```java
try {
    client.send(new GetAttributesRequest().uniqueIdentifier(key), new Call().keepUnreadAnswer(4096));
} catch (KmipException error) {
    error.unreadAnswer().ifPresent(answer -> System.err.println(answer.text()));
}
```

To see what the server answered, as items, `client.sendRaw` sends the
request as always and gives the payload unread. Nothing is set apart or
rewritten, whatever `unreadableAttributes` says
([requests](requests.md#payloads-the-library-does-not-read)):

```java
Item payload = client.sendRaw(new GetAttributesRequest().uniqueIdentifier(key));
System.out.println(payload.describe());   // byte strings hidden
```

## The response is about another object

The kind `INVALID_RESPONSE`, with the message `the server's answer is about the
object ..., not the one the request named (...)`. KMIP says the response to
an operation on one object (*Get*, *Activate*, *Revoke*, *Destroy*,
*Encrypt*, *Decrypt*, *Sign*, *Get Attributes*...) carries the *Unique
Identifier* its request named, and the library checks it: a server that
answers with another may have mixed up two requests, and may have done what
was asked to either object. Check both objects before going on.

<!-- error-hint: other-identifier -->
```text
error: KMIPKit: the server's answer is about the object `...-other`, not the one the request named (`...`)
hint: KMIP says the response names the object its request named, and this one names another: the server may have mixed up two requests, and may have done what was asked to either object. Check that object before going on. For a server known to write identifiers in a form of its own, `ClientOptions.identifierCheck(IdentifierCheck.OFF)` or `Call.identifierCheck(IdentifierCheck.OFF)` stops the comparison, for one call or for the connection.
```

A server that writes the same identifier in a form of its own (another
case, a prefix) is not a mixed-up answer: for it,
`identifierCheck(IdentifierCheck.OFF)` on the options, a `Call` or a
`Batch` stops the comparison
([settings](settings.md#server-compatibility)). Nothing
changes on the wire either way.

## The server does not read a form KMIP allows

In JSON and XML, KMIP lets a mask be written by the names of its bits or as
its number, an enumeration value by name or in hexadecimal, and more
([profiles.md](../profiles.md#how-json-and-xml-are-written)). A server must
read both; some read only one, and refuse the other with a message of
their own. When that message sounds like it, the hint says which setting
writes the other form and which profiles the library has (the message after
the reason is the server's own words, left out here):

<!-- error-hint: mask-form -->
```text
error: KMIP server: Create refused (General Failure): "..."
hint: the server may not read masks written with the names of their bits: `ClientOptions.maskNames(MaskNames.NUMBER)` or `Call.maskNames(MaskNames.NUMBER)` writes their numbers instead, which is KMIP too. If the server is a product this library has a profile for, its profile (`ClientOptions.profile(Profile.find(product, version))`) sets everything it needs: `Profile.find("Cosmian KMS", "5.30.0")`, `Profile.find("Utimaco ESKM", "8.54.9")`. `Client.detectProfile()` asks the server which product it is and names the profile there is for it, built in or loaded; if there is none, the command kmipkit-probe measures what the server needs and writes its profile, to be loaded (docs/probe.md).
```

What to do, the first that applies:

- The server is a product the library has a profile for: give the
  connection its profile, `.profile(Profile.find("Cosmian KMS", "5.30.0"))`
  ([connecting](connecting.md#a-servers-profile)). A version the profile
  does not know is refused with the versions it knows; choose one
  explicitly. If which product the server is is not known,
  `client.detectProfile()` asks it, and names its profile if there is one
  ([detecting a server's profile](connecting.md#detecting-a-servers-profile)).
- The library has no profile for it: one can be written and loaded,
  `Profile.fromFile(path, version)`
  ([loading a profile](connecting.md#loading-a-profile-from-a-file)).
- Otherwise, the setting the hint names, on the options for every request
  (`.maskNames(MaskNames.NUMBER)`, `.enumerationNames(EnumerationNames.HEXADECIMAL)`),
  or on a `Call` or a batch for the requests that need it
  ([settings](settings.md#server-compatibility)).
- TTLV has one form of each: a server that offers TTLV avoids the question.

## The server has no profile for that version

A profile is prepared for the versions of the product it was measured
against, and `Profile.find` refuses any other, before anything connects:

<!-- error: unknown-profile -->
```text
error: KMIPKit: the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

It is a `KmipException` of the kind `INVALID_ARGUMENT`, with no hint: the
message says what to do.

A newer version may have fixed what the profile works around, or broken
something else: the library does not guess. If the server behaves as the
version named did, ask for that one; if not, set the settings it needs
([settings](settings.md#server-compatibility)), or write a profile for
that version and load it
([loading a profile](connecting.md#loading-a-profile-from-a-file)).
`client.detectProfile()` on such a server gives no profile, and in
`nearest()` the one of the nearest older version: only for the program to
decide to try.

## The pool has no free connection

<!-- error: pool -->
```text
error: KMIPKit: no connection of the pool was free after 200ms
hint: every connection was in use: make the pool larger, wait longer (`ClientOptions.poolWait`), or give clients back sooner.
```

This happens only when `poolWait` was set: by default `pool.get()` waits
for as long as it takes. A client goes back to the pool when it is closed,
so the usual cause is a client held across work that does not use it, or
taken without a try-with-resources. From virtual threads it can also happen
with connections free: [virtual threads](concurrency.md#virtual-threads).

## A thread waits forever

| What is seen | Why | What to do |
|---|---|---|
| `Thread.interrupt()` does not stop a request | The thread is in native code. | Bound the wait with `exchangeTimeout`, for a whole exchange, and `timeout`, for each read and write ([threads](concurrency.md#a-request-cannot-be-interrupted)). |
| `close()` of a client does not return | It waits for the call another thread is making with it. | Bound that call with `exchangeTimeout` and `timeout`. A listener's `close()` does not wait for a server: it interrupts the `accept` in a few milliseconds ([stopping](server-requests.md#stopping)). |
| Many virtual threads, and nothing moves | Virtual threads waiting in `pool.get()` pin every carrier thread. | Use the `AsyncPool`, or a `Semaphore` in front of the pool ([virtual threads](concurrency.md#virtual-threads)). |
| `listener.accept()` throws a `KmipException` of the kind `TIMEOUT` | No server connected in the accept timeout, 5 minutes unless `ListenerOptions.acceptTimeout` says otherwise. Nothing is wrong: the listener is still usable. | Accept again in the loop; stop it with `listener.close()` from another thread, after which `accept()` throws `LISTENER_CLOSED` ([stopping](server-requests.md#stopping)). |
| `client.serve(...)` returns with the kind `TIMEOUT` | The server sent nothing for as long as the timeout. | `.timeout(Duration.ofSeconds(-1))` on that client ([answering the server](server-requests.md#answering-on-the-clients-connection)). |

`jcmd <pid> Thread.print` shows where each thread is; a thread in a request
shows `io.github.kmipkit.Native.kmip_...` at the top of its Java frames.

## The JVM crashes

A memory fault in native code ends the process, without an exception
([when native code fails](safety.md#when-native-code-fails)). The JVM
prints:

```text
#
# A fatal error has been detected by the Java Runtime Environment:
#
#  SIGSEGV (0xb) at pc=0x0000742aad80a5d5, pid=8314, tid=8316
#
# JRE version: OpenJDK Runtime Environment Temurin-25.0.5.1+2 (25.0.5.1+2) (build 25.0.5.1+2-LTS)
# Problematic frame:
# C  [libkmipkit_c.so+0x80a5d5]  _RNvXs1_NtNtCs5SeityxpVkl_5alloc3ffi5c_str...
#
# An error report file with more information is saved as:
# /app/hs_err_pid8314.log
```

That one was made on purpose, by calling the C ABI by hand with a pointer
that is not one: the binding does not let a program do that. The
*problematic frame* says whose code it was: `libkmipkit_c` is this
project's, `libssl` or `libcrypto` is OpenSSL's, `libjvm` is the JVM's. The
name after it is the Rust function, mangled; with a debug build of the
library the report's native frames also give the file and line of the
source (`c_str.rs:572` in this one).

The report file is written in the working directory, or where
`-XX:ErrorFile=/var/log/app/hs_err_pid%p.log` says. Under its *Native
frames* and *Java frames* are the two halves of the stack: the Java frames
show which method of the binding was called (`io.github.kmipkit.Client...`).
A core dump is written only if the system allows it (`ulimit -c unlimited`).

### On Windows, without a report

A JVM that ends on Windows with the exit code -1073741819 (0xC0000005) and
prints nothing, with no `hs_err` file, may have met a defect of the JDK,
[JDK-8394484](https://bugs.openjdk.org/browse/JDK-8394484): a thread of Java
can be left with as little as 32 KB of stack for native functions, whatever
the size of its stack, and the process ends if one needs more.

This library is not affected from the version that has
[decision 0034](../decisions/0034-the-stack-of-the-callers-thread.md) on:
each of its functions makes the stack it needs ready before it uses it, with
nothing to set in the JVM. Answers as deep as [`maxDepth`](settings.md) allows
by default are read in threads the defect has reached, in a test that runs on
Windows with JDK 22 and 25 (`DeepAnswersTest`).

Another native library in the same process can still meet it. What is known,
and from where:

| | Source |
|---|---|
| It is repaired in JDK 28 (commit `eb4e83bddc`, first in the build 28+24). | [openjdk/jdk, pull request 33729](https://github.com/openjdk/jdk/pull/33729) |
| It is on Windows only, on x64 and ARM64. The repair for JDK 27 was proposed, and not integrated on 2026-12-11. | [openjdk/jdk27u, pull request 206](https://github.com/openjdk/jdk27u/pull/206) |
| JDK 22 and 25 have it, on Windows x64. No repair for a JDK between 22 and 26 was found on 2026-12-11. | Measured, and looked for in their repositories, by this project |
| The JVM's option `-XX:StackShadowPages=38` avoids it: the JVM then keeps 152 KB for native functions and not 32 KB. | Measured by this project with JDK 25; OpenJDK does not say it |

## What to send in a report

The issue tracker of the repository is where to report. Say:

- The version of the jar (that of the dependency, or of its file name) and of
  the native library (`Kmip.libraryVersion()` and `Kmip.abiVersion()`, which
  say nothing of the jar), and the releases they came from or the commit
  both were built from (`git rev-parse HEAD` in the clone).
- `java -version`, the system and processor, the OpenSSL the library runs with
  (`Kmip.openSslVersion()`; before 1.1.0, `openssl version` on the machine), and
  from 1.3.0 on the file that was loaded (`Kmip.libraryPath()`).
- The server, its version, and the KMIP version of the connection
  (`client.version()`).
- The exception with its kind, message and hint (`error.toString()` has the
  three), and its stack trace.
- A trace of the exchange ([diagnostics](diagnostics.md#tracing-every-exchange)).
  A trace never shows key material, but it has identifiers, names and the
  server's messages: read it before posting it.
- For a crash, the `hs_err_pid*.log` file. It has the command line, the
  environment variables the JVM reads, the paths of every library loaded
  and the memory near the fault: read it before posting it, as it may hold
  values of your program.
- For `INTERNAL` (`the library panicked: this is a defect, report it`), the
  request that caused it, as `client.previewRequest(request)` prints it.

Security problems are not reported in the open: [SECURITY.md](../../SECURITY.md)
says how.
