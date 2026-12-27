# A key of the KMS as a private key of cryptography, in Python

From 1.3.0 on. What it signs with, who hashes and what does not work are on the
[page for every language](../platform-keys.md).

## The key

```sh
pip install 'kmipkit[cryptography]'
```

That brings `cryptography` 46 or later.

`private_key` gives an `RSAPrivateKey`, an `EllipticCurvePrivateKey` or an
`Ed25519PrivateKey` of the package [cryptography](https://cryptography.io/), whichever the
key is, and its private half stays in the KMS:

```python
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from kmipkit import Options, Pool
from kmipkit.cryptography import private_key


def request(options: Options) -> bytes:
    """A PKCS#10 request, for your authority."""
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "web.example.com")])
    with Pool(options, 4) as pool:
        key = private_key(pool, "the-private-key-id", "the-public-key-id")
        builder = x509.CertificateSigningRequestBuilder().subject_name(name)
        return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
```

What takes a private key of `cryptography` to sign takes it: the builders of
certificates, requests and revocation lists, and PKCS#7.

| Key | What it does |
|---|---|
| RSA, 2048 bits or more | `sign` with `PKCS1v15` or `PSS`, and SHA-256, SHA-384 or SHA-512. With PSS, give `padding.PSS(padding.MGF1(hash), padding.PSS.DIGEST_LENGTH)`: the longest salt, `MAX_LENGTH`, is refused, and so is another hash in the mask |
| | `decrypt`, a *Decrypt* of the KMS, with `OAEP` only: SHA-1, SHA-256, SHA-384 or SHA-512, MGF1 and no label |
| P-256, P-384 or P-521 | `sign` with `ECDSA`, not deterministic, and SHA-256, SHA-384 or SHA-512. No `exchange` |
| Ed25519 | `sign` |

Anything else raises `ConfigurationError`, and nothing is sent. `Prehashed` works, but the
message is better: [some servers](../platform-keys.md#who-hashes) do not sign a digest well.
Each signature is checked with the public key before it is given: one that is not right
raises `InvalidResponse`. With a `kmipkit_c` older than 1.3.0, `private_key` raises
`NotImplementedError`.

`key.private_key_id` is the identifier of the private key, a `str` or an `Id`, as it was given.

A library that calls `private_bytes`, or that writes the key somewhere, cannot use it: it
raises `ConfigurationError`.

It is synchronous. In a program of `asyncio`, call `asyncio.to_thread(key.sign, ...)`.

[The example](../../bindings/python/examples/signing_key.py) makes a request and issues
its certificate, with an authority that is in the KMS too, and prints:

<!-- output: signing_key -->
```text
a request for CN=web.example.com
a certificate of CN=web.example.com, issued by CN=Example CA
```

## TLS

**The module `ssl` does not take this object**, and so neither do `http.server`, `asyncio`, uvicorn,
gunicorn, `requests` or `httpx`: `SSLContext.load_cert_chain` reads the key from a file, and
there is no other way in. pyOpenSSL copies the key, and cannot either.

The key stays in the KMS all the same with the PKCS#11 module of KMIPKit, on Linux, macOS and Windows.
`ssl` is OpenSSL, and the module is [a provider of OpenSSL](../pkcs11.md#as-a-provider-of-openssl) from
1.4.0 on. That page has the two files it needs: `openssl.cnf`, and the PEM file that has the address of
the key.

```python
import ssl

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("web.pem", "web.key")  # web.key has the address, not the key
```

Start Python with the variables `KMIP_CONFIG` and `OPENSSL_CONF`. Nothing of the package `kmipkit` is used.
It needs a Python with OpenSSL 3 or later: those of a Linux distribution, the official images of Docker,
and those of python.org from 3.11 on. **The Python 3.10 of python.org cannot**: it has OpenSSL 1.1.1.
`python -c "import ssl; print(ssl.OPENSSL_VERSION)"` says it. [A whole server](../../crates/kmipkit-pkcs11/tests/servers/server.py) is tried in every change of the module, with keys of RSA and of EC.

On Windows and macOS it is tried in every change too, with the Python of python.org
([`provider.rs`](../../crates/kmipkit-pkcs11/tests/provider.rs)). The other way is a proxy in front that
ends TLS.
