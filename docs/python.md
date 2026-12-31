# KMIPKit for Python

`kmipkit` is a client library for [KMIP](kmip.md), the OASIS protocol that
key management servers (KMS, HSM front ends) speak. A Python program uses it
to have a server create, store, hand out and use keys, certificates and
secrets, without knowing how the protocol is written.

```python
from kmipkit import Client, CryptographicParameters, Options
from kmipkit.constants import BlockCipherMode, CryptographicUsageMask, KeyPurpose

options = Options(host="kms.example.com", ca_file="ca.pem", certificate_file="client.pem", key_file="client.key")
with Client(options) as client:
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups", usage=usage).unique_identifier
    client.activate(key)  # a new key is Pre-Active: it encrypts nothing yet
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
    ).to_item()
    encrypted = client.encrypt(key, b"the data", cryptographic_parameters=gcm)
```

| | |
|---|---|
| **KMIP** | 2.0, 2.1 and 3.0 (3.0 is still a draft at OASIS). Not 1.x. The version is agreed with the server when connecting. |
| **Operations** | Every client-to-server operation of those versions is a method of `Client` ([the list](python/operations.md)); the server-to-client ones are answered ([guide](python/server-requests.md)). The shortcuts of the Rust client are there too, with the same names and arguments: `client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")` ([shortcuts](python/shortcuts.md)). |
| **On the wire** | TTLV, JSON or XML; straight over TLS (port 5696) or as HTTPS requests. TLS 1.2 and 1.3, by OpenSSL inside the native library, not by Python's `ssl` module. |
| **Servers that are not strict** | The default is what KMIP says. A server that reads only some of the forms KMIP allows gets them from a setting of its connection, of one call or of a batch, or from its **profile** (`Options(profile=Profile.find("Cosmian KMS", "5.30.0"))`); a program that talks to several servers gives each its own, and never asks which one it talks to ([connecting](python/connecting.md#a-server-that-is-not-strict-its-profile), [profiles.md](profiles.md)). `client.detect_profile()` asks a server which profile it needs, and only suggests it; a profile the library does not have is loaded from a file at run time (`Profile.from_file`). |
| **Shape** | A blocking `Client`, closed by a `with` block. A `Pool` for threads. An `AsyncPool` whose methods are coroutines, for `asyncio`. |
| **How it is made** | The Rust library of this project behind its [C ABI](c-abi.md), called through `ctypes`. The package is pure Python: no compiled extension, nothing to build at install time. |
| **Needs** | Python 3.11 or later. The native library `kmipkit_c`: the wheels on PyPI carry it, with OpenSSL built in, for Linux (x86-64 and arm64, glibc 2.34 or newer), macOS 11 or newer (arm64 and x86-64) and Windows (x86-64) ([from PyPI](python/install.md#from-pypi)). Elsewhere it is built from this repository (Rust 1.94, OpenSSL 3 with its headers, a C compiler: [platforms.md](platforms.md)) and links to the system's OpenSSL 3. |
| **Systems** | Linux, macOS and Windows: the tests run on the three, with Python 3.11 and 3.15, on every change ([where it is tested](python/install.md#where-it-is-tested)). |
| **Brings in** | No Python dependency (`dependencies = []`): the standard library's `ctypes`. One native library, which, built from source, links to the system's OpenSSL; in a wheel it has OpenSSL built in ([which OpenSSL](releases.md#openssl-in-the-prebuilt-libraries)). |
| **Typed** | Yes: the package ships `py.typed`, and CI checks it, its tests and its examples with `mypy --strict`. |
| **Is not** | A KMIP server or proxy. A cryptography library: the server computes. What is computed in the program is [envelope encryption and the blind index](python/envelope.md), the check of each signature made for a [token](python/jwt.md) or with a [private key of the KMS](python/platform-keys.md), and the hash of a long message to sign. Pure Python all the way down: the protocol runs in native code. |
| **State** | Version 1.6.1 (the first stable release was 1.0.0): on PyPI as `kmipkit` (`pip install kmipkit`), tagged `python-v1.6.1`, with a [changelog](../bindings/python/CHANGELOG.md) ([releases](releases.md)). Only a MAJOR version breaks a program, though [a MINOR may be stricter](releases.md#where-a-minor-may-be-stricter). Tested against five servers so far ([what was tested](interop.md)). See [stability](python/stability.md). |
| **License** | Apache-2.0. |

Using it from another language: [Rust](rust.md), [C](c-abi.md), [Java](java.md), [C#](csharp.md), [C++](cpp.md), [Go](go.md), [Node.js](node.md).

## Installation

Into the virtual environment of your project:

```bash
python -m pip install kmipkit              # or: uv add kmipkit
```

On Linux (x86-64 and arm64, glibc 2.34 or newer), macOS 11 or newer and
Windows x86-64, pip takes a wheel that carries the native library, with
OpenSSL built in: nothing else to install. Anywhere else it takes the
sdist, which has no library: build it with cargo and point
`KMIPKIT_LIBRARY` at it, as below ([from PyPI](python/install.md#from-pypi)).

**From a clone**, for a commit that is not released, or where no wheel
fits: with Rust, OpenSSL's headers and a C compiler installed
([what that is on each system](python/install.md#requirements)),

```bash
git clone https://github.com/garaguv/KMIPKit
cd KMIPKit
cargo build -p kmipkit-ffi --release       # target/release/libkmipkit_c.so (.dylib on macOS, kmipkit_c.dll on Windows)
python -m pip install ./bindings/python    # into the virtual environment of your project
export KMIPKIT_LIBRARY=$PWD/target/release/libkmipkit_c.so
```

The package is found by `import` like any other; the native library is
found through `KMIPKIT_LIBRARY`, a copy inside the package, or one installed on
the system ([in that order](python/install.md#how-the-library-is-found)). This
says whether both are there:

<!-- python-example: bindings/python/tests/guide.py#library-version -->
```python
import kmipkit

kmipkit.load_library()  # finds and loads the C library now, or raises OSError
print("package", kmipkit.__version__, "library", kmipkit.library_version())
```

<!-- python-output: guide#library-version -->
```text
package 1.6.1 library 1.6.1
```

The package alone can also be installed from the repository at a commit,
without a clone, with pip or uv:

```bash
python -m pip install "kmipkit @ git+https://github.com/garaguv/KMIPKit#subdirectory=bindings/python"
```

That brings only the Python package: `import kmipkit` works, and the first
call that needs the native library (a `Client`, `load_library()`) raises
`OSError` until the library is built with cargo and found, through
`KMIPKIT_LIBRARY` as above. [Installing and running](python/install.md) has the
rest: the wheels and the sdist, what works and what does not, Windows, a
build without the asynchronous pool, the systems tested.

## The first request

A whole program: connect, have the server make a key, read it back, destroy
it. It is
[`examples/quickstart.py`](../bindings/python/examples/quickstart.py); it
uses nothing of the other examples, so it can be copied as the first file
of a new project.

<!-- python-example: bindings/python/examples/quickstart.py -->
```python
"""The first request: connect, have the server make a key, read it back and
destroy it.

This file is a whole program and uses nothing of the other examples, so
that it can be copied as the first file of a new project.

    KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \\
        python quickstart.py

With a server the library has a profile for, say which it is, its product
and version: KMIP_PROFILE="Cosmian KMS 5.30.0".
"""

from __future__ import annotations

import os
import sys

from kmipkit import Client, KmipError, Options, Profile
from kmipkit.constants import KeyPurpose


def run() -> None:
    # Where the server is, from the environment.
    options = Options(host=os.environ.get("KMIP_HOST", "localhost"))
    options.port = int(os.environ.get("KMIP_PORT", "5696"))

    # Whom to trust (the authority that signed the server's certificate)
    # and who we are (a client certificate and its private key).
    options.ca_file = os.environ.get("KMIP_CA")
    if "KMIP_CERT" in os.environ and "KMIP_KEY" in os.environ:
        options.certificate_file = os.environ["KMIP_CERT"]
        options.key_file = os.environ["KMIP_KEY"]

    # Which server it is, if it is a product the library has a profile for
    # ("Cosmian KMS 5.30.0"): the profile sets what that server needs where
    # it reads only some of the forms KMIP allows. A server that follows
    # KMIP needs none.
    if "KMIP_PROFILE" in os.environ:
        named = os.environ["KMIP_PROFILE"]
        product, release = named.rsplit(" ", 1) if " " in named else (named, "")
        options.profile = Profile.find(product, release)

    # Connecting agrees on the KMIP version the server prefers of those both
    # ends speak. The connection is closed when the `with` block ends.
    with Client(options) as client:
        # A `Version`: printed as people write it, "2.1".
        version = client.version
        print(f"connected, speaking KMIP {version}")

        # The server makes a 256-bit AES key that may encrypt and decrypt,
        # and answers with its identifier. Rust's
        # `client.create_aes_key(256, KeyPurpose::Encrypt)`.
        created = client.create_aes_key(256, KeyPurpose.ENCRYPT)
        key = created.unique_identifier
        print(f"created {key}")

        try:
            # Get returns the object. The library's copy of the key is erased
            # when the call returns; `key_bytes` is a copy in Python's memory.
            got = client.get(key)
            material = got.object.key_bytes(version)
            print(f"read it back: {len(material)} bytes of key")
        finally:
            # Also if the Get failed.
            client.destroy(key)
            print(f"destroyed {key}")


def main() -> int:
    try:
        run()
    except KmipError as error:
        # An error says what happened; its hint, what may fix it.
        print(f"error: {error.message}", file=sys.stderr)
        if error.hint is not None:
            print(f"hint: {error.hint}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

Run it against your server:

```bash
export KMIP_HOST=kms.example.com
export KMIP_CA=ca.pem                                # who signed the server's certificate
export KMIP_CERT=client.pem KMIP_KEY=client.key      # who you are, if the server asks
export KMIP_PROFILE="Cosmian KMS 5.30.0"             # only if the server is Cosmian KMS 5.30.0
python quickstart.py
```

A server that follows KMIP needs nothing more. One whose **profile** sets
something (Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.50.0 and 8.54.9) reads
only some of the forms KMIP allows, or writes some of its own: the
program says which server it is (`Options(profile=Profile.find("Cosmian
KMS", "5.30.0"))`, what `KMIP_PROFILE` sets above) and the library writes
what that server reads
([connecting](python/connecting.md#a-server-that-is-not-strict-its-profile)).

<!-- python-output: quickstart -->
```text
connected, speaking KMIP 2.1
created fake-1
read it back: 32 bytes of key
destroyed fake-1
```

The identifier is whatever the server chose; `fake-1` is what the test
server of this repository answers.

### Without a KMIP server

The repository has the one its tests use. It answers *Create*, *Get*,
*Destroy* and *Discover Versions*, which is what this program needs, and
*Register*, *Get Attributes*, *Locate*, *Activate*, *Revoke*, *Deactivate*,
the four that change attributes, *Re-key*, *Re-key Key Pair*, *Query*,
*Encrypt* and *Decrypt* (a XOR with the key, not a cipher), keeping its
objects in memory
([which](testing.md#the-fake-server)). In the clone:

```bash
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs
```

It writes a certificate authority, a server certificate and a client
certificate into `/tmp/kmipkit-certs`, prints `ready` and two ports (the
first is KMIP over TLS, the second HTTPS), and serves until its standard
input is closed. In another terminal, with the first port:

```bash
cargo build -p kmipkit-ffi                         # the library, in target/debug
export KMIPKIT_LIBRARY=$PWD/target/debug/libkmipkit_c.so
export KMIP_PORT=38797                             # the first port it printed
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem KMIP_KEY=/tmp/kmipkit-certs/client.key
python bindings/python/examples/quickstart.py
```

**When it fails** the program prints the error and, when the library can
tell, a hint of what to check. With `KMIP_CA` left out, the server's
certificate is not trusted, and the hint names `ca_file`
([what that looks like](python/troubleshooting.md#the-servers-certificate-is-not-trusted)).
The failures met first are in [troubleshooting](python/troubleshooting.md).

## How calls work

There is one pattern, and the sixty-six operations follow it:

```python
from kmipkit import Attributes, operations
from kmipkit.constants import KeyPurpose, ObjectType

response = client.create(                         # one method per operation...
    ObjectType.SYMMETRIC_KEY,                     # ...what Rust's call takes, in its order...
    attributes=Attributes().add_name("backups"),  # ...and every field of the request by name
)
key = response.unique_identifier                  # a frozen dataclass per response
created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="backups")  # Rust's shortcuts, with their names

request = operations.GetRequest(unique_identifier=key)  # the same, as an object to keep, check or batch
got = client.send(request)                              # a GetResponse, and mypy knows it
```

- **`Client`** is one connection to one server, made from `Options`, where
  everything about the connection is said, once
  ([every setting](python/settings.md)). It is a context manager.
- **A method** per operation, named as the specification names it in snake
  case (`re_key`, `get_attributes`; *Import* is `import_`), takes the fields
  of the request as keyword arguments, and `call=`
  ([what a call adds](python/requests.md#more-than-the-fields-call)). The
  22 operations the Rust client has a shortcut for take the arguments of
  the Rust call first, in its order and required (`client.encrypt(key,
  data)`), and `name=` and `usage=` where Rust has `.name` and `.usage`;
  `create_symmetric_key` and `create_aes_key` are two more; and
  `operations.encrypt_request(key, data)`, one function per shortcut,
  gives the request without sending it ([shortcuts](python/shortcuts.md)).
- **A response** is a frozen dataclass with the fields the specification
  gives that operation: `response.unique_identifier`, `response.object`,
  `response.data`. It is a copy in Python's memory and outlives the client.
- **A failure** raises a `KmipError`: a `KmipServerError` if the server
  answered and refused, a `KmipLibraryError` if there was no answer to act
  on, with a subclass per kind under them (`ServerError`,
  `TlsError`, `TimeoutFailure`...). It says what happened, a hint of what may
  fix it and whether anything was sent ([exceptions](python/errors.md)). A
  mistake of the program (a value of the wrong type or out of range) is a
  `TypeError` or `ValueError` raised before anything reaches the library.
- **A structure of KMIP** that is not a plain field (*Cryptographic
  Parameters*, a key, a certificate) is an `Item`; the ones built most have
  a class with named fields whose `to_item()` gives it
  (`CryptographicParameters(block_cipher_mode=...)`); the attributes of an
  object are `Attributes`; tags, enumeration values and mask bits are the
  enumerations of `kmipkit.constants`
  ([how KMIP looks in Python](python/requests.md)).

## Guides

Each starts from a program of
[`bindings/python/examples/`](../bindings/python/examples/README.md) that
runs against any KMIP server; they are the Rust examples, written in
Python.

### Introduction

| To | Read | Program |
|---|---|---|
| Install the package and the library; how the library is found; wheels, Windows, the systems tested | [Installing and running](python/install.md) | |

### Basic

What almost every program needs.

| To | Read | Program |
|---|---|---|
| Connect: TLS, a client certificate, HTTPS, JSON or XML, a user name and password, a KMIP version | [Connecting](python/connecting.md) | [`connect.py`](../bindings/python/examples/connect.py) |
| Write a request and read a response: fields, identifiers, attributes, items, constants, `Call` | [How KMIP looks in Python](python/requests.md) | [`diagnostics.py`](../bindings/python/examples/diagnostics.py) (the request form) |
| Write what a Rust program writes: `create_aes_key(256, KeyPurpose.ENCRYPT, name=...)`, `encrypt(key, data)`; each Rust call and refinement in Python | [Shortcuts: the Rust calls in Python](python/shortcuts.md) | [`key_lifecycle.py`](../bindings/python/examples/key_lifecycle.py) |
| Build *Cryptographic Parameters*, a *Revocation Reason*, a key to register... from named fields | [Structures from named fields](python/requests.md#structures-from-named-fields) | [`encrypt.py`](../bindings/python/examples/encrypt.py) |
| Create a key, find it, activate it, rotate it, retire it; attributes and *Locate* | [Keys, certificates and attributes](python/keys.md) | [`key_lifecycle.py`](../bindings/python/examples/key_lifecycle.py) |
| Store a key you have; take one out, wrapped or in the clear | [Keys: getting keys in and out](python/keys.md#importing-and-exporting-keys) | [`wrap_export.py`](../bindings/python/examples/wrap_export.py) |
| Have the server issue a certificate | [Keys: certificates](python/keys.md#certificates) | [`certificate.py`](../bindings/python/examples/certificate.py) |
| Encrypt and decrypt with a key that stays on the server | [Cryptography](python/cryptography.md#encrypt-and-decrypt) | [`encrypt.py`](../bindings/python/examples/encrypt.py) |
| Sign and verify; MAC; hash; random bytes | [Cryptography](python/cryptography.md#sign-and-verify) | [`sign.py`](../bindings/python/examples/sign.py) |
| Find out why something fails; see an answer that cannot be read | [Diagnostics](python/diagnostics.md), [the library's logs](python/diagnostics.md#the-librarys-logs), [an answer that cannot be read](python/diagnostics.md#an-answer-that-cannot-be-read), [Troubleshooting](python/troubleshooting.md) | [`diagnostics.py`](../bindings/python/examples/diagnostics.py) |

### Operations

A page for each operation of KMIP, with a basic and an advanced example,
its fields and what can go wrong: the ones [the client
sends](python/operations.md), and the ones
[the server sends](python/operations.md#sent-by-the-server).

### Advanced

What a program needs when it grows, or when its server is particular. None
of it is needed to start.

| To | Read | Program |
|---|---|---|
| Talk to a server that reads only some forms of KMIP, or to several servers at once: profiles and the settings of a connection, a call, a batch | [Connecting: a server that is not strict](python/connecting.md#a-server-that-is-not-strict-its-profile), [every setting](python/settings.md#server-compatibility) | [`profiles.py`](../bindings/python/examples/profiles.py) |
| Ask a server which profile it needs; load a profile from a file | [Detecting a server's profile](python/connecting.md#detecting-a-servers-profile), [loading one](python/connecting.md#loading-a-profile-from-a-file) | [`profiles.py`](../bindings/python/examples/profiles.py) |
| Send several requests in one message; let the server answer later | [Batches and asynchronous operations](python/batches.md) | [`batch.py`](../bindings/python/examples/batch.py) |
| Use the server from several threads | [Threads and asyncio: a pool](python/concurrency.md#several-threads-a-pool) | [`pool.py`](../bindings/python/examples/pool.py) |
| Use it from `asyncio` | [Threads and asyncio: the asynchronous pool](python/concurrency.md#asyncio-the-asynchronous-pool) | [`async_pool.py`](../bindings/python/examples/async_pool.py) |
| Measure what a server needs beyond the standard, and write its profile: `kmipkit.probe` and the command `kmipkit-probe` | [The probe](python/probe.md) | [`probe.py`](../bindings/python/examples/probe.py) |
| Receive what a server sends: *Put*, *Notify*, *Query*; listen, serve several servers, stop a listener | [Answering the server](python/server-requests.md), [stopping](python/server-requests.md#more-than-one-server-and-stopping) | [`listener.py`](../bindings/python/examples/listener.py) |
| Change the key under encrypted data without the plaintext reaching the program | [Keeping an output on the server](python/batches.md#keeping-an-output-on-the-server-ephemeral) | [`reencrypt.py`](../bindings/python/examples/reencrypt.py) |
| Encrypt data, fields of a database or files here, with a key of their own that a KMS key protects; rotate the KMS key without encrypting the data again | [Envelope encryption](python/envelope.md) | [`envelope.py`](../bindings/python/examples/envelope.py) |
| Mark a column of a database with SQLAlchemy, so that it is sealed on write and opened on read; find a row by its exact value (from 1.3.0 on) | [Encrypted columns](python/field-encryption.md) | [`field_encryption.py`](../bindings/python/examples/field_encryption.py) |
| Offer a post-quantum key exchange (`X25519MLKEM768`) and see which one TLS agreed on | [Key exchange groups](python/connecting.md#key-exchange-groups-and-post-quantum-tls) | [`connect.py`](../bindings/python/examples/connect.py) |
| See calls, latency, failures and the pool's connections in Prometheus, Grafana or any OpenTelemetry backend | [Metrics and traces](python/telemetry.md) | [`telemetry.py`](../bindings/python/examples/telemetry.py) |
| Sign with ML-DSA; share a secret with ML-KEM (post-quantum keys, KMIP 3.0) | [Post-quantum keys](python/post-quantum.md) | [`post_quantum.py`](../bindings/python/examples/post_quantum.py) |
| Sign JSON Web Tokens with a key of the KMS, and publish its JWK Set (from 1.3.0 on) | [Signing JSON Web Tokens](python/jwt.md) | [`jwt_tokens.py`](../bindings/python/examples/jwt_tokens.py) |
| Give `cryptography` a private key that stays in the KMS (from 1.3.0 on) | [A key of the KMS as a private key](python/platform-keys.md) | [`signing_key.py`](../bindings/python/examples/signing_key.py) |
| Take a key of the KMS to AWS, Azure or Google, wrapped for their import (from 1.3.0 on) | [Taking a key to a cloud](python/byok.md) | [`byok_wrap.py`](../bindings/python/examples/byok_wrap.py) |
| Name the key of a tape, and find it by what the tape says, as the *Tape Library Client* profile asks (from 1.6.0 on) | [The keys of tapes](python/tape.md) | [`tape_key.py`](../bindings/python/examples/tape_key.py) |
| Move the keys of a server to another (from 1.3.0 on) | [Moving keys to another server](python/transfer.md) | [`transfer_keys.py`](../bindings/python/examples/transfer_keys.py) |
| Know which certificates of the KMS end soon, and have them issued again (from 1.3.0 on) | [Certificates that expire, and their renewal](python/agility.md#certificates-that-expire-and-their-renewal) | [`certificate_expiry.py`](../bindings/python-agility/examples/certificate_expiry.py) |
| Know which keys and certificates are in the KMS, without any policy, and write a CycloneDX CBOM of them (from 1.4.0 on) | [What is in the KMS, without policies](python/agility.md#what-is-in-the-kms-without-policies) | [`kms_cbom.py`](../bindings/python-agility/examples/kms_cbom.py) |
| Check every request before it leaves: refuse what a rule does not allow, add a field every request must have | [Checking requests before they leave](python/request-hook.md) | [`request_hook.py`](../bindings/python/examples/request_hook.py) |
| Change algorithms without changing the program: a policy file says how each key is made and what is refused; rotate and migrate keys; follow the policies of a folder, a KMS or a central server (a package of its own) | [Crypto-agility in Python](python/agility.md), [the format of a policy](agility/policy-format.md) | [`policy.py`](../bindings/python-agility/examples/policy.py) |
| Use what a product adds to KMIP | [Vendor extensions](python/vendors.md) | [`certificate.py`](../bindings/python/examples/certificate.py) |

## Reference

| What | Where |
|---|---|
| Every setting, its default and when to change it | [python/settings.md](python/settings.md); what each decides, in every language: [configuration.md](configuration.md) |
| Every exception, what causes it, what to do | [python/errors.md](python/errors.md); the kinds, in every language: [diagnostics.md](diagnostics.md#error-kinds) |
| Threads, the GIL, callbacks, `asyncio` and cancelling | [python/concurrency.md](python/concurrency.md) |
| Closing, values checked before they cross, secrets, tracebacks, native code | [python/safety.md](python/safety.md) |
| What happens when a connection is lost; what is sent again | [connections.md](connections.md) |
| Secrets in memory and in logs | [secrets.md](secrets.md), and [in Python](python/safety.md#secrets) |
| KMIP versions: how one is chosen, what differs | [versioning.md](versioning.md) |
| Every operation and its method | [python/operations.md](python/operations.md) |
| Every shortcut of the Rust client and its Python | [python/shortcuts.md](python/shortcuts.md); the list, in every language: [shortcuts.md](shortcuts.md) |
| What is stable, what may change, supported Pythons | [python/stability.md](python/stability.md) |
| How the package is made and tested | [python/internals.md](python/internals.md) |
| Every class, function and constant | The docstrings, below |

Every module, class and method has a docstring: `help(kmipkit)`,
`help(kmipkit.Client)`, `help(kmipkit.operations.EncryptRequest)` (which
says what each field is), or an editor's hover. Each request class says
what its fields are, from the same text as the Rust and C documentation.
Python's own `pydoc` renders them as pages, with nothing to install and
without the C library (the package loads it only when it is first used):

```bash
python -m pydoc -b kmipkit                    # in the browser, every module linked
python -m pydoc -w kmipkit kmipkit.client kmipkit.operations   # as HTML files
```

No rendered reference is published with a release: the docstrings are
the reference, and `pydoc` shows them as they are in the version
installed.

## Switching to another library

A program that wants to be able to change library keeps `kmipkit` behind a
few functions or a `Protocol` of its own (`encrypt`, `decrypt`, `new_key`...):
nothing in the package works against that. The identifiers are `str`, keys
and data come out as `bytes`, and there is no global state to unwind but
the loaded library. What stays on the other side of the server (the keys,
their names and attributes) is KMIP's, not this library's: any other KMIP
client reads it ([adoption](evaluating/adoption.md#keeping-it-behind-an-interface-of-your-own)).
