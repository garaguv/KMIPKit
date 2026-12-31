# KMIPKit for Python

A client of the Key Management Interoperability Protocol (KMIP 2.0, 2.1 and
3.0) for Python 3.11 and later: every operation of the specification, over
TLS or HTTPS, in TTLV, JSON or XML, with batches, a pool of connections for
threads, an asynchronous pool for `asyncio`, and answers to what a server
sends to the client. It writes what KMIP says by default; a server that
reads only some of the forms KMIP allows gets them from its **profile**
(`Options(profile=Profile.find("Cosmian KMS", "5.30.0"))`) or from a
setting of the connection, of one call or of a batch, so that one program
talks to several servers with the same code; `client.detect_profile()`
asks a server which profile it needs, and a profile the library does not
have is loaded from a file at run time. It is the native library of
KMIPKit (Rust, with a C interface) called through `ctypes`; the package
has no other dependency.

```python
from kmipkit import Client, CryptographicParameters, Options, Profile
from kmipkit.constants import BlockCipherMode, CryptographicUsageMask

options = Options(
    host="kms.example.com",
    ca_file="ca.pem",  # the authority that signed the server's certificate
    certificate_file="client.pem",  # who this client is
    key_file="client.key",
    # Only for a product the library has a profile for: here Cosmian KMS
    # 5.30.0, which reads only some of the forms KMIP allows. A server
    # that follows KMIP needs none.
    profile=Profile.find("Cosmian KMS", "5.30.0"),
)
with Client(options) as client:
    # The calls of the Rust client, with their names and arguments:
    # client.create_aes_key(256).name("backups").usage(ENCRYPT | DECRYPT)
    created = client.create_aes_key(
        256,
        name="backups",
        usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    client.activate(created.unique_identifier)
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
    ).to_item()
    encrypted = client.encrypt(created.unique_identifier, b"the data", cryptographic_parameters=gcm)
```

## Status

Version 1.6.1 (the first stable release was 1.0.0), with one
maintainer. Released as `python-v1.6.1` on GitHub, from where the release workflow publishes the
sdist and the wheels here ([releases](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/releases.md#pypi)); what
changes is in the [changelog](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/bindings/python/CHANGELOG.md). Only a
MAJOR version breaks a program, though a MINOR may be stricter
([stability](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python/stability.md)).

## Installing

```bash
python -m pip install kmipkit
```

A wheel carries the native library, with OpenSSL built in, for:

| System | Wheel tag |
|---|---|
| Linux x86-64 and arm64, glibc 2.34 or newer | `manylinux_2_34_x86_64`, `manylinux_2_34_aarch64` |
| macOS 11 or newer, Apple silicon and Intel | `macosx_11_0_arm64`, `macosx_11_0_x86_64` |
| Windows 10 or newer, x86-64 | `win_amd64` |

There `pip install kmipkit` is all a program needs. Anywhere else pip takes
the sdist, which has no library: build it from the repository (Rust 1.94,
OpenSSL 3 with its headers) and say where it is:

```bash
git clone --branch c-v1.6.1 https://github.com/garaguv/KMIPKit   # the C library 1.6.1
cd KMIPKit
cargo build -p kmipkit-ffi --release
export KMIPKIT_LIBRARY="$PWD/target/release/libkmipkit_c.so"   # .dylib on macOS
```

What each system needs, how the library is found, and installing a commit
that is not released, from a clone or from Git:
[install](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python/install.md).

## Documentation

- [The guide](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python.md): a first request in five minutes, then
  a page per task (connecting, server profiles, keys, cryptography,
  batches, threads and asyncio, what a server sends, vendors), every setting, every exception,
  every operation, every shortcut of the Rust client with its Python, and
  troubleshooting with the real messages.
- A failure raises a `KmipServerError` (the server answered, and refused)
  or a `KmipLibraryError` (no answer to act on), both `KmipError`, with a
  hint. `KMIPKIT_LOG=debug`, or `kmipkit.enable_logging()`, shows what the
  library does.
- [The probe](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python/probe.md):
  for a server the library has no profile for, the command `kmipkit-probe`,
  or `kmipkit.probe.run`, measures what it needs and writes its profile. It
  is in every release from 0.3.0 on.
- [Envelope encryption](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python/envelope.md):
  from 1.1.0 on, `kmipkit.Envelope` seals data in the program with a key of
  its own that a KMS key protects, and rotates the KMS key without
  encrypting the data again.
- [The examples](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/bindings/python/examples/README.md): one complete program per task.
- `help(kmipkit)` and the docstrings: every request and response class says
  what each field is.

## Developing

In a clone of the repository:

```bash
cd bindings/python
uv venv && uv pip install -r requirements-dev.txt -e .   # pytest, ruff, mypy: the versions CI uses
.venv/bin/pytest -q                                # builds the library and the test server with cargo if needed
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy
cargo xtask python --check                         # the generated modules are up to date
```

Five modules are generated by `cargo xtask python` and are not edited by
hand; how the package is made and tested, and how its guide is checked, is
in [internals](https://github.com/garaguv/KMIPKit/blob/python-v1.6.1/docs/python/internals.md).

## License

Apache-2.0, as the rest of KMIPKit.
