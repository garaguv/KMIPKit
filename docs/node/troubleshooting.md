# Troubleshooting

Part of the [Node.js guide](../node.md). The failures met first, by what is
seen. Start by printing the whole error: `String(error)` has the hint, and
`error.detail` what OpenSSL or the operating system said.

## The library is not found

The native library `kmipkit_c` is loaded the first time it is used. When none
of the places it is looked for in has it
([how it is found](install.md#how-the-library-is-found)):

<!-- node-output: guide#not-found -->
```text
LibraryError: the C library kmipkit_c cannot be loaded; build it with `cargo build -p kmipkit-ffi` and name it in KMIPKIT_LIBRARY, or give its path to loadLibrary(). Tried: lib/libkmipkit_c.so: lib/libkmipkit_c.so: cannot open shared object file: No such file or directory
```

The message says each file that was tried and why it failed.

- **After `npm install`**, the package has no library for the system: Alpine
  (musl), a glibc older than 2.34, another processor
  ([requirements](install.md#requirements)). Build it
  [from a clone](install.md#from-a-clone).
- **With `KMIPKIT_LIBRARY` set**, only that file is tried. Unset it to use
  the one in the package.
- **In a bundle**, the package cannot find its own folder
  ([bundlers](install.md#bundlers)).
- **`libssl.so.3: cannot open shared object file`**: the library is linked to
  the system's OpenSSL 3, which is not installed. The other one of the
  package has it built in (`KMIPKIT_OPENSSL=bundled`).
- **A library for another processor** may give `No such file or directory`
  on Linux, although it is there. Compare `file` of the library with
  `node -p process.arch`.
- **`it has ABI 2 of kmipkit_c, and this package needs ABI 3`**, or
  `it is not kmipkit_c`: use the library of the same release as the
  package ([releases](../releases.md#the-abi-of-the-c-library)).

`ERR_KMIP_LIBRARY_FEATURE` is another thing: the library works, and was built
without the asynchronous pool or the probe, which the program uses.

The build of the library that does not find OpenSSL is the same in every
language ([Rust](../rust/troubleshooting.md#the-build-does-not-find-openssl)).

## The server's certificate is not trusted

Without `caFile` the client trusts the authorities of the system, and the one
that signed the server's certificate may be a private one:

<!-- node-output: guide#untrusted -->
```text
TlsError: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `Options`: `caFile` must be the authority that signed the server's certificate, `serverName` the name in it if that is not the host, and `certificateFile` and `keyFile` the certificate the server expects from this client.
```

Give the authority that signed it: `caFile`, in PEM. `NODE_EXTRA_CA_CERTS`
does nothing here.

## The name in the certificate is not the host

The certificate is trusted, but is for another name. It is usual when
connecting by IP address or through a tunnel:

<!-- node-output: guide#name-mismatch -->
```text
TlsError: KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (hostname mismatch)
hint: check `Options`: `caFile` must be the authority that signed the server's certificate, `serverName` the name in it if that is not the host, and `certificateFile` and `keyFile` the certificate the server expects from this client.
```

Use the name in the certificate as `host`, or give it as `serverName`. To see
what a server presents:
`openssl s_client -connect host:5696 -showcerts </dev/null`.

## The server wants a client certificate

Under TLS 1.3 the server says so after the handshake, so it is a
`ConnectionFailure` and not a `TlsError`:

<!-- node-output: guide#no-client-certificate -->
```text
ConnectionFailure: KMIPKit: the other end closed the connection
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`certificateFile` and `keyFile` of `Options`) or not accept this one, or it may not speak this transport or encoding on this port (`Options.https`, `Options.encoding`).
```

If the server closed first, it reads `the other end closed the connection`.
Give `certificateFile` and `keyFile`. A server that does not know the
certificate given ends in the same way.

## The certificate or key cannot be read

A key that is not the certificate's:

<!-- node-output: guide#key-mismatch -->
```text
ConfigurationError: KMIPKit: a setting cannot be used: the private key is not the one of the certificate
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A certificate in DER where PEM is expected
(`openssl x509 -in ca.der -inform DER -out ca.pem` converts it):

<!-- node-output: guide#der -->
```text
ConfigurationError: KMIPKit: a setting cannot be used: the CA file has no certificate in PEM
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A path that is not there:

<!-- node-output: guide#missing-file -->
```text
ConfigurationError: KMIPKit: a setting cannot be used: cannot read the file /etc/kms/ca.pem (it does not exist)
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A private key encrypted with a passphrase needs `keyPassphrase`. Without it
the message says `the private key is encrypted and no passphrase was given
for it`.

**`is protected with an algorithm that the OpenSSL in use does not have`**, of a
PKCS#12 archive or of an encrypted key. With OpenSSL's FIPS provider: an archive
without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive
or key, with RC2 or DES. [How to write them
again](../fips.md#keys-and-archives-that-cannot-be-read).

## The host is refused

The host is a name or an address alone. `kms.example.com:5696`, or an IPv6
address in brackets, is a `ConfigurationError`:

<!-- node-output: guide#host -->
```text
ConfigurationError: KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`Options.port`), and an IPv6 address is written without brackets.
```

## Nothing answers, or the connection is closed

Nothing listens at that port:

<!-- node-output: guide#refused -->
```text
ConnectionFailure: KMIPKit: could not connect to localhost:1 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

TTLV over TLS sent to a port that expects HTTPS: both ends wait, until the
timeout (here half a second):

<!-- node-output: guide#tls-to-https -->
```text
TimeoutFailure: KMIPKit: the server did not answer in time
hint: the server did not answer in time: `Options.timeoutMs` sets how long to wait for each read and write (30 seconds unless told otherwise), and `Options.exchangeTimeoutMs` how long a whole exchange may take (120 seconds). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `Options.https`.
```

HTTPS sent to a port that expects TTLV:

<!-- node-output: guide#https-to-tls -->
```text
ConnectionFailure: KMIPKit: the other end closed the connection
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`certificateFile` and `keyFile` of `Options`) or not accept this one, or it may not speak this transport or encoding on this port (`Options.https`, `Options.encoding`).
```

5696 is KMIP's port. A server may have HTTPS on another (Eviden KMS 5.30.0, formerly Cosmian KMS,
has it on 9998), with `https: true` and perhaps another `httpsPath`. A name that cannot be found
reads `could not find the address of ...`: check the spelling, and the DNS.

## The KMIP version

A request that uses what the version of the connection does not have is
refused before it is sent. *Deactivate* is KMIP 3.0's, and the test server
speaks 2.1:

<!-- node-output: guide#not-in-version -->
```text
InvalidRequest: KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client.version` says, agreed with the server when connecting; what the request uses belongs to another.
```

[Every operation](operations.md) says which versions have it. A program for
servers of several versions looks at `client.version` first
(`client.version >= Version.V3_0`).

A KMIP 1.x server cannot be used: `NoCommonVersion`, whose message lists what
the server offers. A server that does not answer *Discover Versions* is given
the version, and is not asked: `version: Version.V2_1`.

## The server refuses

The request was understood and refused: a `ServerError`. The message has
KMIP's *Result Reason* and the server's own words. The test server has no
*Sign*:

<!-- node-output: guide#not-supported -->
```text
ServerError: KMIP server: Sign refused (Operation Not Supported): "Sign is not supported"
hint: the server does not offer what the request asks. `Client.query` with `QueryFunction.QUERY_OPERATIONS` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

| Reason | Usually |
|---|---|
| *Operation Not Supported* | None of the servers tested has every operation. `client.query` lists what it says it has ([connecting](connecting.md#what-the-server-supports)). |
| *Item Not Found*, *Object Not Found* | No such identifier, or the object belongs to another user: a server may answer the same to both |
| *Wrong Key Lifecycle State* | A key that is not Active does not encrypt; an Active one is not destroyed. `client.retire` does the right thing ([the life of a key](keys.md#the-life-of-a-key)). |
| *Permission Denied* | The user may not do that, or the server's policy denies it in that state: Eviden KMS 5.30.0 denies a *Get* of a Deactivated key ([keys](keys.md#the-life-of-a-key)) |
| *Invalid Field*, *Invalid Message*, *Feature Not Supported* | The server does not take something the request has. [A preview](diagnostics.md#checking-and-previewing-a-request) shows what is sent. |

## The server does not read a form KMIP allows

In JSON and XML, KMIP allows two forms of some values: a mask by the names of
its bits or as a number, an enumeration by name or in hexadecimal. A server
that reads only one refuses the other, and the hint of the error says which
setting writes it. The first of these that applies:

1. The library has a profile for the server: give it as `profile`. If the
   product is not known, `client.detectProfile()` asks
   ([connecting](connecting.md#detecting-a-servers-profile)).
2. Write a profile and [load it](connecting.md#loading-a-profile-from-a-file).
3. Set the field that the hint names, in the options or in one `call`
   ([settings](settings.md#server-compatibility)).

TTLV has one form: none of this happens there.

## The server answers something the library does not read

`InvalidResponse`: the answer is not what KMIP defines for that request. The
server may have done what was asked.

- **It names attributes** that are not as KMIP says: `unreadableAttributes:
  UnreadableAttributes.KEEP` reads the rest, and keeps those in
  `unreadAttributes`.
- **`the server's answer is not KMIP in JSON`** (or XML): a name KMIP does not
  have, or a document that is not JSON. A profile may read it; the same
  request in TTLV, which has no names, may too. `keepUnreadAnswer` shows the
  answer ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read)).
- **`the server's answer is about the object ...`**: look at that object
  before going on. For a server known to write identifiers in a form of its
  own, `identifierCheck: IdentifierCheck.OFF`
  ([settings](settings.md#a-response-about-another-object)).

`client.sendRaw(request)` gives the payload of an answer as items, without
reading it into a class.

## The server has no profile for that version

<!-- node-output: guide#unknown-profile -->
```text
InvalidArgument: KMIPKit: the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

A newer version may have fixed what the profile works around. If the server
behaves as the version named did, ask for that one; if not, set what it needs
in the options.

## The pool has no free connection

Every connection was lent for longer than `poolWaitMs`:

<!-- node-output: guide#pool-timeout -->
```text
PoolTimeout: KMIPKit: no connection of the pool was free after 100ms
hint: every connection was in use: make the pool larger, wait longer (`Options.poolWaitMs`), or give clients back sooner.
```

A client taken with `pool.acquire()` and not closed is never given back:
`pool.use(...)` gives it back always. If every client is in use for good
reason, the pool is too small ([pools](concurrency.md)).

## A call that hangs

Each wait has a limit: 30 seconds for a read, and without any connection
of a pool coming back (`poolWaitMs`), 120 for an exchange. What has none is a client used
from two places: a call waits for the one before it. A client used from a
function its own call is waiting for would hang for ever, and is a
`StateError` instead.

If the process does not end, a call is in progress, or a `Listener` waits in
`accept()`: close it.

## Still not working

1. Turn on the [trace](diagnostics.md#tracing-every-exchange) and the
   [logs](diagnostics.md#the-librarys-logs): `KMIPKIT_LOG=debug`.
2. Try [`examples/connect.ts`](../../bindings/node/examples/connect.ts)
   against the server, with nothing of the program around it.
3. Say in [an issue](https://github.com/garaguv/KMIPKit/issues) what
   `libraryVersion()`, `opensslVersion()`, `libraryPath()` and
   `process.version` are, the server and its version, and the error. The logs
   and the trace have no secrets; `keepUnreadAnswer` and a packet capture do.
