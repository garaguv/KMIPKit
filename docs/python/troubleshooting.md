# Troubleshooting

The failures people meet first, each with the message it really prints:
every block below is the output of
[`tests/guide.py`](../../bindings/python/tests/guide.py), compared with
this page by the tests on Linux (with durations and ports left out of the
comparison: they change from one run to the next). In parentheses, what a
failure of TLS or of the network says is OpenSSL's or the system's reason,
which can change with their version; their whole text is in `error.detail`.

A message that starts with `KMIP server: ` is the server's refusal; one
that starts with `KMIPKit: ` had no KMIP answer behind it
([which is which](errors.md#the-servers-or-the-librarys)). Read the hint
first: it names the setting to look at. To see what the library did before
it failed, **turn on the logs**: run the program again with
`KMIPKIT_LOG=debug` ([the library's logs](diagnostics.md#the-librarys-logs)).

| Symptom | Section |
|---|---|
| `Could not find directory of OpenSSL installation` while building the library | [The build does not find OpenSSL](#the-build-does-not-find-openssl) |
| `OSError` at the first use of the package, `... has ABI ...` | [The library is not found](#the-library-is-not-found) |
| `TlsError`: `the certificate of the other end was not accepted` | [The server's certificate is not trusted](#the-servers-certificate-is-not-trusted) |
| `TlsError`: `IP address mismatch`, `hostname mismatch` | [The name in the certificate is not the host](#the-name-in-the-certificate-is-not-the-host) |
| `TlsError` or `ConnectionFailure`: `certificate required` | [The server wants a client certificate](#the-server-wants-a-client-certificate) |
| `ConfigurationError`: `cannot read the file ...`, `the private key cannot be read as PEM` | [The certificate or key cannot be read](#the-certificate-or-key-cannot-be-read) |
| `ConfigurationError`: `... is not a host name` | [The host is refused](#the-host-is-refused) |
| `could not connect to ... (connection refused)`, `the server did not answer in time`, `the other end closed the connection` | [Nothing answers, or the connection is closed](#nothing-answers-or-the-connection-is-closed) |
| `InvalidRequest`: `... does not exist in KMIP 2.1`; `NoCommonVersion` | [The KMIP version](#the-kmip-version) |
| `KMIP server: ... refused`: `Operation Not Supported`, `Item Not Found`, another *Result Reason* | [The server refuses](#the-server-refuses) |
| `KMIP server: ... refused`, naming a mask or an enumeration value, over JSON or XML | [The server does not read a form KMIP allows](#the-server-does-not-read-a-form-kmip-allows) |
| `InvalidArgument`: `the profile of ... was not prepared for ...` | [The server has no profile for that version](#the-server-has-no-profile-for-that-version) |
| `InvalidArgument`: `the profile ... was refused: line ...` | The file of a profile being loaded: the line, the column and the key say what is wrong ([loading a profile](connecting.md#loading-a-profile-from-a-file), [the format](../profiles/format.md)) |
| `InvalidResponse`: `the server's answer ...` | [The server answers something the library does not read](#the-server-answers-something-the-library-does-not-read) |
| `PoolTimeout` | [The pool has no free connection](#the-pool-has-no-free-connection) |
| A call that never returns, Ctrl+C that does nothing | [A call that hangs](#a-call-that-hangs) |
| `InternalError`: `the library panicked: this is a defect, report it` | [Still not working](#still-not-working) |

## The build does not find OpenSSL

The native library is built by cargo
([building the library](install.md#building-the-library)) and links to
the system's OpenSSL, which it needs with its headers; without them the
build stops in the crate `openssl-sys` with `Could not find directory of
OpenSSL installation`. The cure for each system is in the
[Rust troubleshooting](../rust/troubleshooting.md#the-build-does-not-find-openssl),
since it is the same build. A wheel of a release has the library, with
OpenSSL inside it, and needs no build ([wheels](install.md#wheels)).

## The library is not found

The package is Python; the work is done by the native library `kmipkit_c`,
which it loads the first time it is used. When none of the places it looks
in has it ([how it is found](install.md#how-the-library-is-found)):

<!-- python-output: guide#not-found -->
```text
OSError: the KMIPKit C library (kmipkit_c) cannot be loaded; build it with `cargo build -p kmipkit-ffi` and name it in KMIPKIT_LIBRARY, or give its path to kmipkit.load_library(). Tried: lib/libkmipkit_c.so: lib/libkmipkit_c.so: cannot open shared object file: No such file or directory
```

The message ends with every path tried and why each failed. After
`pip install kmipkit`, it means pip took the sdist, which has no library,
because no wheel fits the system ([from PyPI](install.md#from-pypi)): the
installed package then has no `kmipkit/_lib/`. A `KMIPKIT_LIBRARY` that
names a file that does not load fails too, even with a wheel's library
there: when it is set, it is the only place looked at. Build the library and name it:

```bash
cargo build -p kmipkit-ffi --release
export KMIPKIT_LIBRARY="$PWD/target/release/libkmipkit_c.so"   # .dylib on macOS, kmipkit_c.dll on Windows
```

**A library for another processor or system** fails to load too. On Linux
glibc says the same as for a missing file, which misleads; this is a
library made for arm64 loaded by an x86-64 Python:

<!-- python-output: guide#wrong-machine -->
```text
OSError: the KMIPKit C library (kmipkit_c) cannot be loaded; build it with `cargo build -p kmipkit-ffi` and name it in KMIPKIT_LIBRARY, or give its path to kmipkit.load_library(). Tried: lib/libkmipkit_c.so: lib/libkmipkit_c.so: cannot open shared object file: No such file or directory
```

When the file is there and the message says it is not, compare
`file "$KMIPKIT_LIBRARY"` with `python -c "import platform;
print(platform.machine())"`: a library built on another machine, a 32-bit
Python, an arm64 Python under Rosetta on macOS. On Windows the message is
`[WinError 193] %1 is not a valid Win32 application`, and a missing
OpenSSL DLL beside it is `[WinError 126] The specified module could not be
found` ([install](install.md#building-the-library)).

**A library of another binary interface** is refused. The package is
generated for one ABI of the library (`1` today), and a library of another
gives `OSError: <file>: it has ABI 2 of the KMIPKit library, and this
package needs ABI 1: use a release of kmipkit_c with ABI 1
(docs/releases.md), or kmipkit.load_library(check_abi=False) to load it
anyway`. A file that is not the KMIPKit library, or one too old to have an
ABI, gives `OSError: <file>: it has no function kmip_abi_version: it is not
the KMIPKit library, or one older than this package can use (it needs ABI
1)`.

**A library of the package's ABI but older than it** (an older release)
works: what was added after it raises `NotImplementedError` when it is
called, and a setting that came after it (`Options.credentials`, of 1.4.0)
is refused by the library, never ignored: `InvalidArgument`, `the structure
sets a field this library does not know`. One that lacks a function of 1.0.0 is refused: `OSError: ... has no
function kmip_...: it is not the KMIPKit library this package was generated
for`.

Either way, use a library of the package's ABI, the release the package
was generated against or newer
([releases](../releases.md#the-abi-of-the-c-library)), or rebuild it from
the same checkout as the package. `kmipkit.abi_version()`,
`kmipkit.library_version()` and, from 1.3.0 on, `kmipkit.library_path()` say
what was loaded.

## The server's certificate is not trusted

Without `ca_file` (or `ca_pem`), the client trusts the system's
authorities, and a KMIP server's certificate is usually signed by a private
one:

<!-- python-output: guide#untrusted -->
```text
KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (self-signed certificate in certificate chain)
hint: check `Options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

Give the authority that signed the server's certificate: `ca_file`, in
PEM.

## The name in the certificate is not the host

`IP address mismatch` or `hostname mismatch`: the certificate is trusted,
but was issued for another name than the one the client connected to (here
an IP address). This is usual when connecting by IP address or through a
tunnel:

<!-- python-output: guide#name-mismatch -->
```text
KMIPKit: the TLS handshake failed: the certificate of the other end was not accepted (IP address mismatch)
hint: check `Options`: `ca_file` must be the authority that signed the server's certificate, `server_name` the name in it if that is not the host, and `certificate_file` and `key_file` the certificate the server expects from this client.
```

Use the name in the certificate as `host`, or give it as `server_name`
([connecting](connecting.md#the-servers-certificate)). To see what a server
presents: `openssl s_client -connect host:5696 -showcerts </dev/null`.

## The server wants a client certificate

Under TLS 1.3, a server that requires a client certificate says so after
the handshake, when the client first reads, so it is a `ConnectionFailure`
rather than a `TlsError`:

<!-- python-output: guide#no-client-certificate -->
```text
KMIPKit: the other end ended the TLS connection (tlsv13 alert certificate required)
hint: the server did not accept the client's certificate, or wants one: `certificate_file` and `key_file` of `Options`.
```

Which side ends first decides the wording: when the server has closed the
connection before the client reads, the same failure reads `the other end
closed the connection`, with a hint that names the certificate among the
causes.

Give `certificate_file` and `key_file` (or `certificate_pem` and
`key_pem`, or `pkcs12`). A server that rejects the certificate given (not
signed by an authority it trusts, or not the user it knows) ends the same
way, with another alert.

## The certificate or key cannot be read

Every file is read when the client is made, before connecting. A key that
is not the certificate's:

<!-- python-output: guide#key-mismatch -->
```text
KMIPKit: a setting cannot be used: the private key is not the one of the certificate
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A certificate in DER, where PEM is expected (`openssl x509 -in ca.der
-inform DER -out ca.pem` converts it):

<!-- python-output: guide#der -->
```text
KMIPKit: a setting cannot be used: the CA file has no certificate in PEM
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A path that is not there:

<!-- python-output: guide#missing-file -->
```text
KMIPKit: a setting cannot be used: cannot read the file /etc/kms/ca.pem (it does not exist)
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

A PKCS #12 archive with the wrong password:

<!-- python-output: guide#pkcs12-password -->
```text
KMIPKit: a setting cannot be used: the PKCS#12 archive cannot be read, or its password is not the right one
hint: check the files given to `Options`: PEM certificates and keys, or a PKCS#12 archive with its password.
```

**A private key encrypted with a passphrase** needs it in
`key_passphrase` ([connecting](connecting.md#client-certificates-mutual-tls)).
Without it, connecting fails at once, and nothing is asked on the terminal:
`KMIPKit: a setting cannot be used: the private key is encrypted and no
passphrase was given for it`, with a hint that names
`Options.key_passphrase`. A passphrase that is not the key's fails with
`cannot decrypt the private key with the passphrase`.

**`is protected with an algorithm that the OpenSSL in use does not have`**, of a
PKCS#12 archive or of an encrypted key. With OpenSSL's FIPS provider: an archive
without PBMAC1, or a key with `Proc-Type: 4,ENCRYPTED`. Without it: an old archive
or key, with RC2 or DES. [How to write them
again](../fips.md#keys-and-archives-that-cannot-be-read).

## The host is refused

The host is a name or an address alone. A port in it, or an IPv6 address in
brackets, is refused before anything is looked up, with
`ConfigurationError`: nothing was sent.

```text
KMIPKit: a setting cannot be used: "kms.example.com:5696" is not a host name: a host has a ':' only if it is an IPv6 address, written without brackets; the port is a setting of its own
hint: the host is a name or an address alone: the port is a setting of its own (`Options.port`), and an IPv6 address is written without brackets.
```

Give the port apart (`Options.port`), and an IPv6 address as `::1` or
`fe80::1%eth0`.

## Nothing answers, or the connection is closed

Nothing listens at that port:

<!-- python-output: guide#refused -->
```text
KMIPKit: could not connect to localhost:1 (connection refused)
hint: nothing listens there: check the host and the port (5696 is KMIP over TLS; HTTPS may be on another).
```

A name that cannot be resolved reads `KMIPKit: could not find the address
of kms.example.com`, and its hint says to check the name and the DNS. Check the spelling of `host`, and that the
machine can resolve it (`getent hosts kms.example.com`). In both cases
nothing left the program: `nothing_was_sent` is true.

TTLV over TLS sent to a port that expects HTTPS: the server waits for an
HTTP request that never comes, and the client for an answer, until the
timeout (here half a second):

<!-- python-output: guide#tls-to-https -->
```text
KMIPKit: the server did not answer in time
hint: the server did not answer in time: `Options.timeout_ms` sets how long to wait for each read and write (30 seconds unless told otherwise), and `Options.exchange_timeout_ms` how long a whole exchange may take (120 seconds). If the port is the server's HTTPS one, the server may be waiting for an HTTP request: `Options.https`.
```

HTTPS sent to a port that expects TTLV: the server cannot read the request
and closes the connection:

<!-- python-output: guide#https-to-tls -->
```text
KMIPKit: the other end closed the connection
hint: the server closed the connection. If it happens on the first request, it may want a client certificate (`certificate_file` and `key_file` of `Options`) or not accept this one, or it may not speak this transport or encoding on this port (`Options.https`, `Options.encoding`).
```

Ask the server's administrator which port speaks what: 5696 is KMIP's port
for TTLV over TLS; HTTPS may be on another, with `https=True` and
perhaps another `https_path`.

## The KMIP version

A request that uses what the KMIP version of the connection does not
have is refused before it is sent. *Deactivate* is KMIP 3.0's, and the
test server speaks 2.1:

<!-- python-output: guide#operation-not-in-version -->
```text
KMIPKit: the request cannot be sent: Operation Deactivate does not exist in KMIP 2.1
hint: the connection speaks the KMIP version `Client.version` says, agreed with the server when connecting; what the request uses belongs to another.
kind: INVALID_REQUEST is_not_in_version: True
```

Nothing was sent (`nothing_was_sent` is true). The library knows what each
KMIP version has, and refuses a request the agreed version does not define
instead of letting the server answer something obscure; the same goes for
a field or a value ([diagnostics](diagnostics.md#checking-and-previewing-a-request)).
[Every operation](operations.md) marks the operations that are not in all
three versions, and `client.version` says which one the connection
speaks. A program for servers of several versions asks first:

```python
from kmipkit.constants import RevocationReasonCode, Version
from kmipkit import RevocationReason

if client.version >= Version.V3_0:
    client.deactivate(unique_identifier=key)
else:
    client.revoke(key, RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item())
```

A server that speaks none of the versions the client may use fails
`Client(...)` with `NoCommonVersion`. Here a transport plays a KMIP 1.x
server, which this library does not speak:

<!-- python-output: guide#no-common-version -->
```text
KMIPKit: the server speaks no KMIP version this client does; it offers 1.4, 1.3, 1.2, 1.1, 1.0
hint: this library speaks KMIP 2.0, 2.1 and 3.0, or those of them the client was limited to (`Options.versions`); the server offers none of them.
```

A KMIP 1.x server cannot be used with this library. If `Options.versions`
was limited to versions the server lacks, widen it. A server that does not
answer *Discover Versions* is given one version, which asks nothing:
`Options(versions=[Version.V2_1])` ([connecting](connecting.md#the-kmip-version)).

## The server refuses

The request arrived, was understood and was refused: a `ServerError`
(`Status.SERVER`). The message names the operation and KMIP's *Result
Reason* (`error.result_reason`) and quotes the server's own message
(`error.result_message`). A server implements a
part of KMIP. The test server of the repository has *Create*, *Register*,
*Get*, *Activate*, *Revoke*, *Destroy*, the operations on attributes,
*Locate*, *Re-key*, *Encrypt*, *Decrypt* and a few more
([which](../testing.md#the-fake-server)), and no *Sign*:

<!-- python-output: guide#not-supported -->
```text
KMIP server: Sign refused (Operation Not Supported): "Sign is not supported"
hint: the server does not offer what the request asks. `Client.query` with `QueryFunction.QUERY_OPERATIONS` lists the operations it has; if Query is what it refused, its documentation is where to look.
```

An identifier the server does not know:

<!-- python-output: guide#item-not-found -->
```text
KMIP server: Get refused (Item Not Found): "no object nothing"
hint: no object has that identifier for this client: `Client.locate` finds objects by name or other attributes.
```

| Reason | Usually |
|---|---|
| *Operation Not Supported* | No server has every operation. `client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])` lists what a server says it does ([connecting](connecting.md#what-the-server-supports)); the [verification battery](../../verifications/python/README.md) tries it. |
| *Item Not Found*, *Object Not Found* | No such identifier, or the object belongs to another user: a server may answer the same to both. |
| *Wrong Key Lifecycle State* | The object's state does not allow it: a key that is not *Active* does not encrypt; an *Active* key is not destroyed before it is revoked. Revoke it first, or `client.retire(id, reason)`, which revokes it only if it is Active and then destroys it ([the life of a key](keys.md#the-life-of-a-key)). The hint says what each state allows. |
| *Permission Denied* | The user may not do that to that object (its certificate or credential), or the object belongs to another user; or the server's policy denies it in the object's state: Cosmian KMS 5.30.0 denies a *Get* of a Deactivated key, which every *Re-key* leaves behind, and gives it with `client.export(unique_identifier=key_id)` ([D17](../interop/cosmian-kms-5.30.0.md#d17-get-of-a-deactivated-key-is-denied)). The hint names both causes. Which of these two reasons a server gives for a state can differ. |
| *Invalid Field*, "Certify from Subject: the subject name is not found" | Cosmian KMS 5.30.0 reads the subject of *Certify* only from its own structure, `kmipkit.vendors.Cosmian.CertificateAttributes(...).to_item()`, given as an attribute ([vendors](vendors.md#cosmian-kms-the-subject-of-a-certificate)). The hint says so, and names the profile if the connection has none. |
| *Invalid Field*, *Invalid Message*, *Feature Not Supported* | The server does not take something the request has: an attribute, a parameter, a key format. [A preview](diagnostics.md#checking-and-previewing-a-request) shows what is sent. |

How to read the reason in code: [exceptions](errors.md#what-a-kmiperror-says).

## The server does not read a form KMIP allows

Over JSON and XML, KMIP allows two forms of some values, and a server must
read both: a mask by the names of its bits (`"Encrypt|Decrypt"`) or as its
number (`12`), an enumeration value by name or in hexadecimal. The client
writes the first, as KMIP's own test cases do. A server that reads only the
second refuses the request; when its message sounds like it, the hint says
which setting writes the other form and which profiles the library has:
`mask_names = MaskNames.NUMBER` in `Options` or `Call` writes their numbers
instead ... its profile (`Options.profile`) sets everything it needs:
`Profile.find("Cosmian KMS", "5.30.0")`, `Profile.find("Utimaco ESKM",
"8.54.9")`. `Client.detect_profile` asks the
server which product it is and names the profile there is for it, built in
or loaded .... A request refused as malformed in JSON or XML, on a
connection without a profile, when nothing more precise is known, has a
hint of its own: servers differ in the forms of JSON or XML they read.

What to do, the first that applies:

- If the server is one the library has a profile for, give it as
  `Options.profile`
  ([connecting](connecting.md#a-server-that-is-not-strict-its-profile)). A
  version the profile does not know is refused with the versions it knows;
  choose one explicitly. If which product the server is is not known,
  `client.detect_profile()` asks it, and names its profile if there is one
  ([detecting a server's profile](connecting.md#detecting-a-servers-profile)).
- The library has no profile for it: one can be written and loaded,
  `Profile.from_file(path, version)`
  ([loading a profile](connecting.md#loading-a-profile-from-a-file)).
- Otherwise, set the field the hint names in `Options`, or in the `Call` of
  the one request that needs it
  ([settings](settings.md#server-compatibility)).

Over TTLV none of this arises: TTLV has one form.

## The server answers something the library does not read

`InvalidResponse` (`Status.INVALID_RESPONSE`): the answer is not what KMIP
defines for that request. The server may have done what was asked.

1. Turn on [a trace](diagnostics.md#tracing-every-exchange) and look at
   the message. JSON or XML that is not KMIP, and TTLV that is not valid
   (step 3), are not in it: the trace has only the failure, and the
   message of the error says where and what was found. To see that answer,
   `keep_unread_answer` keeps its start in the error, as
   `error.unread_answer` ([diagnostics](diagnostics.md#an-answer-that-cannot-be-read));
   only while diagnosing, since it can hold secrets.
2. If the message names attributes that are not as KMIP defines them, the
   hint names the setting: `unreadable_attributes=UnreadableAttributes.KEEP`
   in `Options` (or in the `Call` of one request) reads the rest and keeps
   those attributes as they arrived, in the response's `unread_attributes`.
3. If the message says `the server's answer is not KMIP in JSON` (or `in XML`), the answer
   arrived whole but is not KMIP in that encoding: a name KMIP does not
   define, a document that is not JSON or XML. A server that writes names
   of its own is read with its profile (`Options.profile`,
   [connecting](connecting.md#a-server-that-is-not-strict-its-profile)).
   The same request over TTLV, which has no names, may be read, and there
   `client.send_raw` (below) shows what the server answered; in JSON or
   XML a raw send cannot read this answer either, and `keep_unread_answer`
   is what shows it. This is not a failure of the connection: the exchange
   worked.
4. If the message says `the server's answer is about the object ..., not
   the one the request named`, the server answered about another object than the
   request named, and may have done what was asked to either: check that
   object before going on. For a server known to write identifiers in a
   form of its own, the hint names the setting:
   `identifier_check=IdentifierCheck.OFF` in `Options` (or in the `Call` of
   one request) stops the comparison
   ([settings](settings.md#a-response-about-another-object)).
5. If the server is a product with items of its own, see
   [vendors](vendors.md).

To see what the server answered, as items, `client.send_raw(request)` sends
the request as always and gives the payload unread. Nothing is set apart or
rewritten, whatever `unreadable_attributes` says
([profiles](../profiles.md#what-a-raw-send-gives)):

```python
from kmipkit import operations

payload = client.send_raw(operations.GetAttributesRequest(unique_identifier=key))
print(payload.describe())  # Byte Strings hidden
```

`await async_pool.send_raw(request)` of an `AsyncPool` does the same, with
the same guarantee.

## The server has no profile for that version

A profile is prepared for the versions of the product it was measured
against, and `Profile.find` refuses any other:

<!-- python-output: guide#unknown-profile -->
```text
KMIPKit: the profile of Cosmian KMS was not prepared for 5.31.0; it knows 5.30.0. If Cosmian KMS 5.31.0 behaves as 5.30.0 did, ask for the profile of 5.30.0
```

A newer version may have fixed what the profile works around, or broken
something else: the library does not guess. If the server behaves as the
version named did, ask for that one; if not, set the fields of `Options`
it needs ([settings](settings.md#server-compatibility)), or write a profile
for that version and load it
([loading a profile](connecting.md#loading-a-profile-from-a-file)).
`client.detect_profile()` on such a server gives no profile, and in
`nearest` the one of the nearest older version: only for the program to
decide to try.

## The pool has no free connection

Every connection was lent for longer than `pool_wait_ms` (here 1 ms):

<!-- python-output: guide#pool-timeout -->
```text
KMIPKit: no connection of the pool was free after 1ms
hint: every connection was in use: make the pool larger, wait longer (`Options.pool_wait_ms`), or give clients back sooner.
```

Give clients back sooner (the end of their `with` block), make the pool
larger, or wait longer ([concurrency](concurrency.md#several-threads-a-pool)).
By default a pool waits forever, which looks like a call that hangs.

## A call that hangs

A call waits for the server for `timeout_ms` (30 seconds by default) for
each read and write; a server that answers a few bytes at a time can make
one exchange last longer, up to `exchange_timeout_ms` (120 seconds by
default, no bound if negative; [waiting](settings.md#timeouts)). Ctrl+C is not seen until it returns
([concurrency](concurrency.md#a-call-cannot-be-interrupted)). A `Pool.get`
waits forever unless `pool_wait_ms` says otherwise, and a listener's
`accept` 5 minutes unless `accept_timeout_ms` says otherwise (another
thread can end it within a few milliseconds with `listener.close()`:
[stopping](server-requests.md#more-than-one-server-and-stopping)). A trace
shows the last thing that happened ([diagnostics](diagnostics.md#tracing-every-exchange)); in a
program that is stuck, `py-spy dump --pid` shows where each thread is
(and a program started with `python -X faulthandler` prints it when sent
`SIGABRT`, which also ends it).

## Still not working

`InternalError` (kind `INTERNAL`, `the library panicked: this is a defect,
report it`) is a defect of the native library, not of the program: the
call failed and the process goes on. Close that client and make another,
and report it with the request that caused it, as
`client.preview_request(request)` prints it.

[Diagnostics](diagnostics.md) has the tools in the order that finds things
soonest. The project has one maintainer: when reporting what is wrong,
give the exception with its `detail`, the library's logs at `debug`
(`KMIPKIT_LOG=debug`; they show no key material, but they do show hosts
and names: read them first) and the versions: `python -c "import kmipkit;
print(kmipkit.__version__, kmipkit.library_version(), kmipkit.abi_version())"`.
