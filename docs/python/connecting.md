# Connecting

Everything about a connection is said once, in `Options`, and the
connection is made when the `Client` is: `Client(options)` opens it, does
the TLS handshake and agrees on a KMIP version with the server, or raises.
[`examples/connect.py`](../../bindings/python/examples/connect.py) does
each step and asks the server what it offers; it is the first thing to run
against a new server.

```python
from kmipkit import Client, Options, Profile

options = Options(
    host="kms.example.com",          # the only setting required
    ca_file="ca.pem",                # whom to trust: the authority that signed the server's certificate
    certificate_file="client.pem",   # who this client is
    key_file="client.key",
    # Only for a product the library has a profile for (here Cosmian KMS
    # 5.30.0): what that server needs where it reads only some of the forms
    # KMIP allows. A server that follows KMIP needs none.
    profile=Profile.find("Cosmian KMS", "5.30.0"),
)
with Client(options) as client:      # connected here; closed at the end of the block
    print(client.version)            # the KMIP version agreed, a Version: prints 2.1
```

Every setting, with its default, is in [settings.md](settings.md); this page
is how to use them. The TLS of the connection is OpenSSL's, inside the
native library: Python's `ssl` module, its default context and its
certificate store play no part.

| To | Read |
|---|---|
| Trust the server's certificate | [The server's certificate](#the-servers-certificate) |
| Present a client certificate | [Client certificates: mutual TLS](#client-certificates-mutual-tls) |
| Restrict TLS versions and suites | [TLS versions and cipher suites](#tls-versions-and-cipher-suites) |
| Use HTTPS, JSON or XML | [HTTPS, JSON and XML](#https-json-and-xml) |
| Talk to a server that reads only some forms; several servers at once | [A server that is not strict: its profile](#a-server-that-is-not-strict-its-profile) |
| Ask a server which profile it needs; load a profile from a file | [Detecting a server's profile](#detecting-a-servers-profile), [loading a profile from a file](#loading-a-profile-from-a-file) |
| Send a user name and password | [User names, passwords and other credentials](#user-names-passwords-and-other-credentials) |
| Choose the KMIP version | [The KMIP version](#the-kmip-version) |
| Know what the server supports | [What the server supports](#what-the-server-supports) |
| Bound the waits; survive a lost connection | [Timeouts, retries and reconnection](#timeouts-retries-and-reconnection) |
| Carry KMIP over something else | [Custom transports](#custom-transports) |

## The server's certificate

The client verifies the server's certificate against the authorities it is
given, and that the certificate is for the host:

| Option | Meaning |
|---|---|
| `ca_file` | A PEM file with the certificates of the authorities to trust. |
| `ca_pem` | The same, in memory (`bytes` of PEM). |
| neither | The authorities of the system, as OpenSSL finds them (`SSL_CERT_FILE`, `SSL_CERT_DIR`, its default directory). |
| `server_name` | The name the certificate must have, when it is not `host`: connecting by IP address, or through a tunnel. |
| `insecure_skip_verification=True` | No verification at all. Only for a test with throwaway certificates. |

Paths are `str` or any `os.PathLike` (`pathlib.Path`). A KMIP server
usually has a private authority: without `ca_file` the handshake fails with
`TlsError` ([what that looks like](troubleshooting.md#the-servers-certificate-is-not-trusted)).

<!-- python-example: bindings/python/tests/guide.py#server-name -->
```python
# Connected by address, the certificate is checked against the name.
by_address = dataclasses.replace(options, host="127.0.0.1", server_name="localhost")
with Client(by_address) as client:
    print("the certificate of localhost, at 127.0.0.1:", client.version == Version.V2_1)
```

<!-- python-output: guide#server-name -->
```text
the certificate of localhost, at 127.0.0.1: True
```

## Client certificates: mutual TLS

Most KMIP servers identify the user by the certificate the client presents.
Give it in one of three ways:

| Options | Format |
|---|---|
| `certificate_file` and `key_file` | PEM files: the certificate (followed by its chain, if the server needs it) and its private key. An encrypted key needs `key_passphrase`. |
| `certificate_pem` and `key_pem` | The same, in memory. |
| `pkcs12` and `pkcs12_password` | The bytes of a PKCS #12 archive (`.p12`, `.pfx`) with the certificate and key, and its password. |

From memory, for keys that come from a secret store or the environment
rather than from files:

<!-- python-example: bindings/python/tests/guide.py#in-memory -->
```python
# Certificates and key from memory (a secret store, an environment
# variable) instead of files: the PEM text, as bytes.
settings = Options(
    host="localhost",
    port=port,
    ca_pem=ca,
    certificate_pem=certificate,
    key_pem=key,
)
with Client(settings) as client:
    print("connected with certificates from memory:", client.version == Version.V2_1)
```

<!-- python-output: guide#in-memory -->
```text
connected with certificates from memory: True
```

A PKCS #12 archive is read as bytes:

<!-- python-example: bindings/python/tests/guide.py#pkcs12 -->
```python
settings = Options(
    host="localhost",
    port=port,
    ca_file=ca,
    pkcs12=archive,  # the bytes of the .p12 or .pfx file
    pkcs12_password="secret",
)
with Client(settings) as client:
    print("connected with a PKCS #12 archive:", client.version == Version.V2_1)
```

<!-- python-output: guide#pkcs12 -->
```text
connected with a PKCS #12 archive: True
```

A private key in PEM that is encrypted with a passphrase
(`BEGIN ENCRYPTED PRIVATE KEY`) needs it in `key_passphrase`:

```python
import os

from kmipkit import Options

encrypted = Options(
    host="kms.example.com",
    certificate_file="client.pem",
    key_file="client-encrypted.key",
    key_passphrase=os.environ["KMIP_KEY_PASSPHRASE"],
)
```

Without it, an encrypted key is a `ConfigurationError` when connecting,
with a hint that names the option: nothing asks for the passphrase on the
terminal. A key that is not encrypted ignores it. The key and certificate
formats that work, and the messages of those that do not, are in
[troubleshooting](troubleshooting.md#the-certificate-or-key-cannot-be-read).

`key_pem`, `pkcs12`, `pkcs12_password` and `key_passphrase` are left out of
the `repr` of `Options`. The copies of `key_pem` and `pkcs12` handed to the library are
erased once the client is made; the password, a `str`, cannot be
([secrets](safety.md#secrets)).

### When the files are read

A client reads the files of the authorities and of its certificate and key
once, when it opens its first connection, and makes OpenSSL's context from
them; the connections it opens after (again after one is lost, one for
each request, the others of a pool) use that context, without reading the
files or the system's authorities again
([performance](../performance.md#connections)). A certificate renewed on
disk is used by the clients and pools connected after.
With [`crl_file`](#revoked-certificates) they are read for each connection.

## TLS versions and cipher suites

| Option | Default | Meaning |
|---|---|---|
| `minimum_tls_version` | `0`: TLS 1.2 | `TlsVersion.TLS_1_2` or `TlsVersion.TLS_1_3`. KMIP allows nothing older than 1.2. |
| `maximum_tls_version` | `0`: the newest OpenSSL has | The newest TLS offered, to see whether a server accepts TLS 1.2 (`TlsVersion.TLS_1_2`). Older than `minimum_tls_version` is a `ConfigurationError`. |
| `cipher_list` | OpenSSL's | The TLS 1.2 suites, in OpenSSL's syntax (`"ECDHE-ECDSA-AES256-GCM-SHA384"`). |
| `cipher_suites` | OpenSSL's | The TLS 1.3 suites (`"TLS_AES_256_GCM_SHA384"`). |

```python
from kmipkit import Options
from kmipkit.constants import TlsVersion

strict = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    minimum_tls_version=TlsVersion.TLS_1_3,
    cipher_suites="TLS_AES_256_GCM_SHA384",
)
```

A list OpenSSL does not accept is a `ConfigurationError` when the client is
made.

### Key exchange groups and post-quantum TLS

The key exchange group decides how the two ends agree on the keys of the
connection. A hybrid post-quantum group, such as `X25519MLKEM768`, mixes a
classical curve with ML-KEM. A connection recorded today then stays safe
even if a quantum computer can later break the curve. The library offers
the groups OpenSSL offers by default (with OpenSSL 3.5 or later, that
includes `X25519MLKEM768`). Telling it which groups to offer, and checking
which one was agreed on, is a setting:

```python
from kmipkit import Client, Options

hybrid = Options(host="kms.example.com", ca_file="ca.pem", groups="X25519MLKEM768:x25519")


def agreed_group(client: Client) -> str | None:
    details = client.tls_details  # None: no connection open
    return details.group if details else None  # "X25519MLKEM768"
```

`client.tls_details` is a `TlsDetails`, with `version`, `cipher_suite` and
`group`, or `None` when no connection is open. (`kmipkit.constants.TlsDetail`
numbers the three as the C ABI asks for them; a program has no use for it.)

- **The names** are those of the IANA registry of TLS Supported Groups
  (`X25519MLKEM768`, `SecP256r1MLKEM768`, `x25519`, `secp256r1`), or
  OpenSSL's aliases (`P-256`), separated by colons, the first preferred.
- **A hybrid group needs OpenSSL 3.5 or later**, on this side, and a server
  whose TLS has the ML-KEM hybrids. A name this OpenSSL does not have is a
  `ConfigurationError` when connecting. With only hybrid groups, a server
  that has none of them refuses TLS 1.3; but TLS 1.2, allowed by default,
  can still agree on a key exchange without any group (RSA, finite-field
  Diffie-Hellman), which is not post-quantum. To require a hybrid group, set
  the minimum to TLS 1.3 as well (`minimum_tls_version=TlsVersion.TLS_1_3`),
  and check the group agreed on (`client.tls_details`).
- **The group agreed on** is read from the connection, with the version and
  the cipher suite. It has the same names, and a group with none is its
  number (`0x11ee`). There is no group when TLS 1.2 used RSA key transport
  or finite-field Diffie-Hellman. Over HTTPS, the details are those of the
  last connection opened.
  With a connection for each request, they are those of the last one
  closed after its request.

An `AsyncPool` has it too (`pool.tls_details`, from 1.4.0 on): what was agreed on for its
connection used last, which is known from the moment the pool is made. It is
`None` for a pool over a transport of the program's own that does not say its
`tls_details` ([custom transports](#custom-transports)).

### Signature algorithms

`signature_algorithms` says with which algorithms the server may sign the TLS handshake, and
this client if it has a certificate. By default, those of OpenSSL's list:

```python
options.signature_algorithms = "ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256"
```

The names are OpenSSL's, separated by colons, the first preferred (`mldsa87` needs OpenSSL 3.5
or later). A name it does not have is `ConfigurationError` when connecting, and the message says
which. A server whose certificate has a key of another kind is refused. TLS announces the
list for the signatures of the certificates too, so list those of the whole chain. The TLS
details do not say which one was used. From 1.5.0 on.

### Revoked certificates

By default nothing looks whether the server's certificate was revoked. `crl_file` is a PEM file
with the revocation lists (CRL) of the authorities, and turns that on:

```python
options.crl_file = "ca.crl"
```

The file needs the list of **every** authority of the chain, the root's included. A certificate that was
revoked does not connect (`TlsError`), and neither does one whose authority has no list
there, or one out of date or signed by somebody else. All the files of TLS are then read for each
connection that is opened, so a new list needs no restart; a connection already open is not
checked again. The library never downloads a list, and with `insecure_skip_verification`
nothing is checked: [how to keep the file](../tls-recipes.md#revoked-certificates). From 1.5.0 on.

`crl_pem` takes the same lists from memory, for a program that has no disk to keep them in. They do not
change while the client or the pool lives; with both settings, the lists of both count.

### Reusing TLS sessions

The first connection to a server makes a whole TLS handshake. The ones after it, of the same client or pool, offer
the server the TLS session of an earlier one, and the handshake is shorter: a connection opened again, those of a
pool, one for each request. A server that does not take it makes a whole handshake, and nobody notices.

The server's certificate is not checked again in the shorter one, so a session is offered for five minutes at
most, only with these same options, and never with `crl_file`: [what is kept, and for how
long](../tls-recipes.md#reusing-sessions). `disable_tls_session_reuse` makes a whole handshake for every connection:

```python
options.disable_tls_session_reuse = True
```

From 1.6.0 on.

### Check the settings before connecting

`Options.check_tls` reads the files and gives everything to OpenSSL, as connecting does, and keeps nothing.
Nothing is sent and no name is looked up, so a program can say at its start what is wrong in its
configuration. The host may be left out, from 1.6.0 on:

```python
from kmipkit import ConfigurationError

try:
    options.check_tls()
except ConfigurationError as error:
    # key_file: KMIPKit: a setting cannot be used: cannot read the file ...
    print(error.values and error.values.setting, error)
```

The error is the one that connecting would give. It says which setting by a word that is the same in every
language ([the list](../tls-recipes.md#which-setting-is-wrong)). What only the server can say, as whether it
accepts the certificate, is not checked. A private key in an HSM may be asked for: its
module is loaded and may log in. From 1.5.0 on.

## HTTPS, JSON and XML

By default the messages are TTLV, straight over TLS. A server may offer
KMIP in HTTPS requests too, and in JSON or XML. The port is 5696 if it is not said, as
over TLS; a server may have another for HTTPS (Eviden KMS, formerly Cosmian KMS: 9998):

| Option | Default | Meaning |
|---|---|---|
| `https` | `False` | Send each message in an HTTPS POST request. |
| `https_path` | `/kmip` | The path of those requests. It turns `https` on by itself. |
| `encoding` | `Encoding.TTLV` | `Encoding.JSON` or `Encoding.XML`. |

<!-- python-example: bindings/python/tests/guide.py#https-json -->
```python
settings = dataclasses.replace(options, port=https_port, https=True, encoding=Encoding.JSON)
with Client(settings) as client:
    print(f"HTTPS and JSON, KMIP {client.version}")
```

<!-- python-output: guide#https-json -->
```text
HTTPS and JSON, KMIP 3.0
```

The test server answers KMIP 3.0 over HTTPS; a real one answers what it
offers. TTLV is the encoding every KMIP server must have; JSON and XML are
optional, and a server may take them only over HTTPS. Talking TTLV over TLS
to an HTTPS port, or the reverse, fails in ways that do not say so at once
([troubleshooting](troubleshooting.md#nothing-answers-or-the-connection-is-closed)).

## A server that is not strict: its profile

By default the client writes and reads what KMIP says, which every server
that follows the standard understands. Where KMIP allows two forms (a mask
by the names of its bits or as a number, in JSON and XML), or a server does
not follow it, a setting of `Options` chooses
([settings](settings.md#server-compatibility)). What a
server the library knows needs is its **profile**: a product at a version,
`Profile.find("Cosmian KMS", "5.30.0")`, given as `Options.profile`.

Eviden KMS still identifies itself by its old name, `Cosmian KMS`, and its profile and its
vendor names keep it.

The profiles of keytend-kmip-server 0.10.0 and PyKMIP 0.11.0, from 1.6.1 on, set nothing: those servers were
measured and need nothing beyond KMIP. A connection with one is the same as without it.

A program that talks to several servers gives each client its own
options, and the code that uses them is the same; it never asks which
server it talks to:

<!-- python-example: bindings/python/tests/guide.py#two-servers -->
```python
# Two servers, each with what it needs; the code that uses them is the same.
servers = {
    "a server that follows KMIP": options,
    "Cosmian KMS 5.30.0": dataclasses.replace(
        options,
        port=port,  # the one where it speaks HTTPS
        https=True,
        encoding=Encoding.JSON,
        profile=Profile.find("Cosmian KMS", "5.30.0"),
    ),
}
for name, settings in servers.items():
    with Client(settings) as client:
        created = client.create_aes_key(256, KeyPurpose.ENCRYPT)
        client.destroy(created.unique_identifier)
        print(f"{name}: a key made and destroyed")
```

<!-- python-output: guide#two-servers -->
```text
a server that follows KMIP: a key made and destroyed
Cosmian KMS 5.30.0: a key made and destroyed
```

Four levels decide what a message uses, the most specific first: a
[`Call`](settings.md#call) (or the [`Batch`](settings.md#batch)), then
`Options`, then the profile, then the standard. A field of `Options` set
with a profile comes before what the profile says for it;
`call=Call(mask_names=MaskNames.BY_NAME)` changes one request only.

The whole program, `examples/profiles.py`: two servers, one as KMIP says
and one with the profile of Eviden KMS 5.30.0, the same code for both, and
one request with a setting of its own. It is the same program in every
language ([profiles.md](../profiles.md#in-each-language)), and runs against
the test server of the repository, its HTTPS port as the second server
([the examples](../../bindings/python/examples/README.md)):

<!-- python-example: bindings/python/examples/profiles.py -->
```python
"""Talk to two servers that need different things, with the same code.

Each server gets its own `Options`; one of them a server profile, the
settings the library keeps for a product at a version (masks written as
numbers, enumeration values in hexadecimal... for Cosmian KMS 5.30.0). The
code that uses them never asks which server it talks to. One request then
says something of its own, before what its connection says. Each server is
also asked which product it is, and which profile there is for it: only a
suggestion, which the program prints.

    KMIP_PROFILE_PORT=9998 KMIP_PROFILE_HTTPS=1 KMIP_PROFILE="Cosmian KMS 5.30.0" \\
        python profiles.py

The first server is the one KMIP_HOST, KMIP_PORT... name, taken as one
that follows KMIP. The second is on the same host, at KMIP_PROFILE_PORT
(the same port if not set; with KMIP_PROFILE_HTTPS set, in HTTPS and JSON),
with the profile KMIP_PROFILE names: the product and its version
(Cosmian KMS 5.30.0 if not set). KMIP_PROFILE_FILE is a profile to load
first (docs/profiles/format.md), which KMIP_PROFILE can then name.
"""

from __future__ import annotations

import dataclasses
import sys

from _common import create_aes_key, options, report, retire, unique_name, variable

from kmipkit import Call, Client, KmipError, Options, Profile
from kmipkit.constants import CryptographicUsageMask, Encoding, KeyFormatType, UnreadableAttributes


def servers() -> dict[str, Options]:
    """Each server, by what the program calls it, with its options."""
    # A profile the library does not have, from a file: loaded first, so
    # that KMIP_PROFILE can name it.
    file = variable("KMIP_PROFILE_FILE")
    if file is not None:
        Profile.load(file)
    # KMIP_PROFILE is the second server's here: the first has none.
    standard = dataclasses.replace(options(), profile=None)
    named = variable("KMIP_PROFILE") or "Cosmian KMS 5.30.0"
    product, version = named.rsplit(" ", 1) if " " in named else (named, "")
    # A profile the library does not have, or a version it was not prepared
    # for, is an error here, before anything is sent: its message names the
    # versions the library knows.
    profiled = dataclasses.replace(standard, profile=Profile.find(product, version))
    port = variable("KMIP_PROFILE_PORT")
    if port is not None:
        profiled.port = int(port)
    if variable("KMIP_PROFILE_HTTPS") is not None:
        profiled.https = True
        profiled.encoding = Encoding.JSON
    return {"the standard": standard, str(profiled.profile): profiled}


def use(client: Client) -> None:
    """The same work, whatever the server: create a key, read it back,
    destroy it."""
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = create_aes_key(client, unique_name("profiles"), usage)
    try:
        # One request may say more than its connection: this one keeps
        # apart the attributes of the answer it cannot read, instead of
        # failing (UnreadableAttributes.KEEP), whatever the server's profile
        # says.
        got = client.get(
            key,
            key_format_type=KeyFormatType.RAW,
            call=Call(unreadable_attributes=UnreadableAttributes.KEEP),
        )
        length = len(got.object.key_bytes(client.version)) if got.object is not None else 0
        print(f"  created a key of {8 * length} bits and read it back")
    finally:
        retire(client, key)


def main() -> int:
    try:
        for name, settings in servers().items():
            print(f"{name}:")
            with Client(settings) as client:
                # What the server says it is, and its profile: the program
                # decides whether to use it.
                detected = client.detect_profile()
                print(f"  {detected}")
                use(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

<!-- python-output: profiles -->
```text
the standard:
  the server does not say which product it is
  created a key of 256 bits and read it back
Cosmian KMS 5.30.0:
  the server does not say which product it is
  created a key of 256 bits and read it back
```

That is what the test server says (`kmipkit-test-server`), which does not
say which product it is. Eviden KMS 5.30.0 says it, and the line is
`the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0`
([detecting a server's profile](#detecting-a-servers-profile)).

`Profile.find` knows only the versions a profile was prepared for: another
is `InvalidArgument`, whose message names the ones it knows
([troubleshooting](troubleshooting.md#the-server-has-no-profile-for-that-version)).
Which profiles exist, what each sets and why, and the same names in the
other languages: [profiles.md](../profiles.md#in-each-language).

### Detecting a server's profile

A program that does not know which server it talks to can ask it.
`client.detect_profile()` sends one *Query* (*Query Server Information*)
and gives a `DetectedProfile`: what the server says it is, and the profile
there is for it, built in or [loaded](#loading-a-profile-from-a-file)
([profiles.md](../profiles.md#detecting-the-profile-of-a-server)).
**It only suggests**: the connection goes on exactly as it was, no setting
changes, and no connection ever asks this by itself. The program decides
whether to connect again with the profile:

```python
import dataclasses

from kmipkit import Client, Options


def with_its_profile(options: Options) -> Client:
    client = Client(options)
    detected = client.detect_profile()
    print(detected)  # the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0
    if detected.profile is None:
        return client  # as KMIP says
    client.close()
    return Client(dataclasses.replace(options, profile=detected.profile))
```

| `DetectedProfile` | |
|---|---|
| `vendor_identification`, `server_name`, `product_name`, `server_version` | What the server wrote, without the spaces around it; `None` for what it did not say. |
| `version` | The *Server Version*, when it is `major.minor.patch` (`"5.30.0"`); `None` otherwise. |
| `product` | The product a profile recognises in the answer (`"Cosmian KMS"`), or `None`. |
| `profiles`, `profile` | The profiles prepared for that product at that version, loaded ones first, as a tuple; `profile` is the first, or `None`. Mostly one. |
| `nearest` | When there is none for that version, the profile of the nearest **older** one, or `None`. Never a profile for this server: a newer server may have fixed what it works around, or broken something else. Only the program can decide to try it. |
| `str(detected)` | All of it in one sentence, for people. |

A frozen dataclass: a copy, with nothing to close. A refusal of *Query*,
or an answer that cannot be read, is a `KmipError`, as for any call.
`await async_pool.detect_profile()` does the same on an `AsyncPool`. With
an answer to *Query* the program already has (from a `Pool`, or a *Query*
of its own), `Profile.identify(answer)` gives the same: only *Vendor
Identification* and *Server Information* are read.

```python
from kmipkit import Profile
from kmipkit.constants import QueryFunction

answer = client.query(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
print(Profile.identify(answer))
```

How each profile recognises its product is `profile.identifies`: a
`ProfileIdentity` with the `vendor_identification` (`"cosmian"`), the
`server_name` and `product_name` it compares (`None` when it does not), and
where the version is read, `version_from` (`VersionFrom.SERVER_VERSION`, or
the number of a place this package does not name, from a newer library);
`None` for a profile that cannot be detected. Texts are compared whole,
without regard to ASCII case.

### Loading a profile from a file

A server the library has no profile for, or a version it has not
measured, gets a profile as a file, in the format of the built-in ones
([profiles/format.md](../profiles/format.md)), loaded at run time:

```python
import dataclasses

from kmipkit import Client, Options, Profile


def acme(options: Options) -> Client:
    profile = Profile.from_file("acme-kms.yaml", "2.4.1")
    return Client(dataclasses.replace(options, profile=profile))
```

| `Profile` | |
|---|---|
| `Profile.from_file(path, version)`, `Profile.from_text(text, version)` | Load the profile in the file (a `str` or a `pathlib.Path`), or in the text, and give it at that version. |
| `Profile.load(path)`, `Profile.load_text(text)` | Load it, every version, without giving one: `Profile.find` names it after. |
| `Profile.validate(text)` | Checks the text as loading would, without loading it, and without comparing it with the profiles the library has. |
| `built_in`, `source` | Whether a profile is built into the library (`False`: loaded), and where what it sets was measured (the `source` of its file). |

- **The file is checked as strictly as a built-in profile**: a file may
  come from anyone. A refusal is `InvalidArgument` whose message names the
  file and, for what is wrong in its text, the line, the column and the
  key (`the profile acme-kms.yaml was refused: line 14, column 12:
  settings[0].value: ...`); a file that cannot be read, or a version it
  does not have, is the same. A version the file does not have leaves the
  profile loaded, at the versions it has.
- **A loaded profile belongs to the library** for as long as the program
  runs: `Profile.find`, `Profile.all()` (after the built-in ones),
  `detect_profile()` and the hints of the errors see it as they see the
  built-in ones. It is never freed nor changed, and can be used from any
  thread.
- **Loading the same profile twice gives the first**, an equal `Profile`.
  A profile of a product and version the library already has is refused
  unless it says exactly the same: a loaded profile never replaces one, but
  for a built-in one that sets nothing (from 1.6.1 on).
  At most 256 profile files are loaded in one program.
- **A profile sets only the settings of
  [server compatibility](settings.md#server-compatibility)**: never TLS,
  credentials, the host, the port, `identifier_check` or
  `keep_unread_answer`.

## User names, passwords and other credentials

```python
from kmipkit import Client, Item, Options
from kmipkit.constants import CredentialType, Tag

# Any other credential (a device, an attestation, a one-time password) is a
# Credential structure.
device = Item.structure(
    Tag.CREDENTIAL,
    Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
    Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, "SN-0042")),
)
options = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    username="backup-job",
    password="...",
    credentials=[device],
)
with Client(options) as client:
    # Stop sending it: True if there was one.
    client.remove_credential(device)
    # Send it again, from now on.
    client.add_credential(device)
```

Every connection made with the options sends them: those of a `Pool` or an
`AsyncPool`, and those opened again after a failure. `credentials` is in
the options from 1.4.0 on. `add_credential` is for a credential the program
gets later, such as the ticket of a *Login*.

`remove_credential` removes every credential equal to the one given, added
this way or given in the options. A program does this with the ticket of a
*Login* after its *Logout*. An `AsyncPool` has both methods too, for every
task that shares it ([changing the pool](concurrency.md#changing-the-asynchronous-pool)).
With a `Pool`, a credential is added to each client it lends, where it lasts
until the client is given back.

`username` and `password` make a *Username and Password* credential sent in
the header of every request, besides the client certificate (most servers
want the certificate in any case). Neither the password nor `credentials`
is in the `repr` of `Options`, and a trace or a preview shows `(hidden)` in
the place of the password.

## The KMIP version

| `versions` | The client |
|---|---|
| empty (the default) | Asks the server (*Discover Versions*) and speaks the first of its list that the client has too (2.0, 2.1 or 3.0). |
| several (`[Version.V2_1, Version.V2_0]`) | Agrees on the first of the server's list that is one of those. |
| one (`[Version.V2_1]`) | Speaks that one, without asking: for a server that does not answer *Discover Versions*. |

`client.version` is the version agreed, a `Version`: `str()` and an
f-string write it as people do (`2.1`), and it is a number too,
`Version.V2_1` being `0x0201` (the major in the high byte, the minor in the
low). Every
request is then checked against that version before it is sent, and what
it does not have is refused as `InvalidRequest` with `is_not_in_version`
([versioning](../versioning.md)). A server that speaks none of them raises
`NoCommonVersion`.

## What the server supports

```python
from kmipkit import value_name
from kmipkit.constants import QueryFunction, Tag

answer = client.query(
    query_functions=[QueryFunction.QUERY_OPERATIONS, QueryFunction.QUERY_OBJECTS]
)
print([value_name(Tag.OPERATION, operation) for operation in answer.operations or ()])
spoken = client.discover_versions().protocol_versions or ()  # items: Protocol Version structures
print([str(item.get_protocol_version()) for item in spoken])  # ['2.1', '2.0']: each a Version
```

A server may list versions the library does not speak (1.4): each is a
`Version` too, named `V1_4`, written `1.4`. To ask for some versions only,
`client.discover_versions(protocol_versions=[Item.protocol_version(Version.V2_1)])`.

What a server says it supports and what it does are not always the same:
the [verification battery](../../verifications/runners/python/README.md) tries
everything and writes what it found.

## Timeouts, retries and reconnection

| Option | Default | Meaning |
|---|---|---|
| `timeout` | 30 | How long to wait for each read and write (a request, each read of its answer) and for the whole TLS handshake, in seconds (a number, or a `timedelta`, as every time of the package); also for the connection to open when `connect_timeout` is not set. Negative: forever. |
| `connect_timeout` | `timeout` | How long to wait for the connection to open (TCP, for each address of the host). When set, it is what opening waits, and `timeout` what everything after it waits ([which wins](settings.md#timeouts)). |
| `exchange_timeout` | `None`: 120 seconds | The longest a whole exchange may take (a request and its whole answer), against a server that answers a few bytes at a time; `TimeoutFailure` when it passes. Negative: no bound beyond `timeout`. |
| `retry` | one more try, at once, of what only reads | When to send a request again after the connection failed (`Retry`). |
| `connect_retry` | `None`: one attempt | How many more times `Client(options)` (and a pool, when it opens a connection) tries to open the first connection, and the waits (`Retry`; its `also` means nothing here): for a server that is starting or restarting ([connecting to a server that is not ready](../connections.md#connecting-to-a-server-that-is-not-ready)). |
| `connection` | `Connection.PERSISTENT` | One connection kept open, or one per request (`Connection.PER_REQUEST`). |

A connection the server closed while it was idle, or that failed in an
earlier request, is opened again by the next request, speaking the version
agreed the first time. A request
that may have reached the server is sent again only if it only reads, unless
`Retry.also` names its operation:

```python
from kmipkit import Options, Retry
from kmipkit.constants import Operation

options = Options(
    host="kms.example.com",
    ca_file="ca.pem",
    timeout=10,
    connect_timeout=2,
    retry=Retry(attempts=3, delay=0.1, also=[Operation.ENCRYPT, Operation.DECRYPT]),
)
```

What is sent again and why, and how waits add up, is the same in every
language: [connections.md](../connections.md). A blocking call cannot be
interrupted from Python, not even by Ctrl+C: the timeout is what bounds it
([concurrency](concurrency.md#a-call-cannot-be-interrupted)).

## Closing

A `Client` is closed by the end of its `with` block or by `close()`; a
closed client raises `ValueError` on the next call, and closing again does
nothing. A client nobody closed is closed when it is garbage collected.
What closing waits for, and what happens at the exit of the interpreter, is
in [safety](safety.md#closing).

## Custom transports

`Client.over(transport, version)` makes a client that hands each message,
as TTLV bytes, to an object of the program's, to carry KMIP over something
the library does not have (a tunnel, a message queue, a test double):

```python
from collections.abc import Callable

from kmipkit import Client
from kmipkit.constants import Version


class Tunnel:
    """Carries each message over a channel of the program's own."""

    def __init__(self, send: Callable[[bytes], bytes]) -> None:
        self.send = send

    def exchange(self, request: bytes) -> bytes:
        return self.send(request)  # the whole response message, in TTLV

    def close(self) -> None:  # optional: called once, at the end (below)
        pass


def through(send: Callable[[bytes], bytes]) -> Client:
    return Client.over(Tunnel(send), Version.V2_1)
```

- `exchange(request: bytes) -> bytes` is the `Transport` protocol. An
  exception it raises fails that request as a `ConnectionFailure` whose
  message is the exception's text. It runs on the thread of the call.
- `request` is an immutable `bytes` with the whole message, key material
  included, and nothing can erase it: it stays in memory until the
  collector takes it. The same holds for the `bytes` `exchange` returns
  ([what is erased](safety.md#what-is-erased)).
- `close()` is optional. It is called once: when the client is closed, or
  as soon as an exchange fails.
- `version` is the KMIP version to speak, or `None` to ask the server with a
  first exchange.
- Such a client reconnects nothing and sends nothing twice: the transport
  is what it was given. Once an exchange fails (`exchange` raises, or
  returns something that is not bytes), the transport is closed at
  once (its `close`, if it has one), since a late answer must not be read
  as the answer to the next request; every later call raises
  `ConnectionFailure` without sending anything. Make a new client over a
  new transport then. Bytes that come back keep the transport, even bytes
  that cannot be read as a response (the call raises `InvalidResponse`).
- `exchange` cannot use the client that called it (`RuntimeError`).
- A transport that finds, before it writes anything, that it cannot send (a
  message too large for the tunnel, a tunnel that is not up yet) says so with
  `raise kmipkit.ConfigurationError(why)`. The call raises one too, whose
  `nothing_was_sent` is true. The transport is not closed: the next call uses
  it. From 1.5.0 on.
- Whatever else `exchange` raises is a `ConnectionFailure` in the call, and the
  transport is closed. An error of the library of another kind that a connection
  fails with is that of the call too, from 1.6.0 on: `TimeoutFailure`,
  `TlsError` (the handshake failed, so that nothing was sent), `HttpError` and
  `InvalidResponse`. A `TimeoutError`, `socket.timeout` too, is a `TimeoutFailure`.

A transport may have more than `exchange` and `close`. From 1.4.0 on.

| Attribute or method | What it says | Without it |
|---|---|---|
| `encoding` | `Encoding.JSON` or `Encoding.XML`: `exchange` is given that text, and what it returns is read as it. The library translates, with the names and settings of the client. | TTLV |
| `tls_details` | A `TlsDetails`: what TLS agreed on for the connection the transport opened, for `client.tls_details`. Read each time that is. | None |
| `limit_exchange(seconds)` | Called before `exchange` for a call with `Call.exchange_timeout`, with what that exchange may take (negative: no limit). The transport keeps it, since the library cannot interrupt `exchange`, and returns True. | Such a call raises `ConfigurationError`, nothing sent |
| `receive()` and `reply(response)` | The next request of the server (None: it closed the connection) and the response to it, for [`client.serve`](server-requests.md). | `serve` raises `ConfigurationError`, nothing sent |
| `max_message_size` and `max_depth` | The largest request `receive` may give, and its deepest nesting. A larger one ends `serve`. Read once, by `over`. From 1.5.0 on. | 16 MiB and 64 levels |
| `max_message_items` | The most items of such a request, counting each structure and each field. Read once, by `over`. From 1.6.0 on. | 262,144, or one for each 64 bytes of `max_message_size` if that is more |

A transport over a stream reads the first 8 bytes of the answer, asks `kmipkit.message_length(header)`
how long the whole message is, and reads the rest. It fails if what arrived is
not the start of a KMIP message, or if the message is larger than the limit it is
given (16 MiB without one). From 1.4.0 on.

For an `AsyncPool` there is `AsyncTransport`, whose `exchange` is a
coroutine, with the same `encoding` and `tls_details`. The pool keeps the time
of each call itself, and tells it to `limit_exchange(seconds)`, which
returns nothing here: [over a transport of your own](concurrency.md#the-asynchronous-pool-over-a-transport-of-your-own).
