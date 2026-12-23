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
certificates, requests and revocation lists, and PKCS#7. With PSS, give
`padding.PSS(padding.MGF1(hash), padding.PSS.DIGEST_LENGTH)`: the longest salt,
`MAX_LENGTH`, is refused. `Prehashed` works, but the message is better:
[some servers](../platform-keys.md#who-hashes) do not sign a digest well. `decrypt` of an RSA
key is a *Decrypt* of the KMS, with OAEP only.

`key.private_key_id` is the identifier of the private key.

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

**The module `ssl` cannot use it**, and so neither can `http.server`, `asyncio`, uvicorn,
gunicorn, `requests` or `httpx`: `SSLContext.load_cert_chain` reads the key from a file, and
there is no other way in. pyOpenSSL copies the key, and cannot either.

`ssl` is OpenSSL, so the way is the PKCS#11 module of KMIPKit with
[the provider of OpenSSL](../platform-keys.md#openssl-and-what-uses-it): `keyfile` is then the
PEM file that has the address of the key. It needs a Python that uses the OpenSSL 3 of the
system, as that of a Linux distribution does. **The project has tried that file with nginx,
and not with Python.** The other way is a proxy in front that ends TLS.
