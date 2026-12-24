# Signing JSON Web Tokens in Python

From 1.3.0 on. The algorithms, how a key is changed, how long the JWKS may be
cached and what each token costs are on the
[page for every language](../jwt.md).

## The key

A `JwsKey` is the public key, read once with one *Get*. It gives what goes in the
header of the tokens, and it signs:

```python
from kmipkit import JwsKey

signer = JwsKey(client, "the-public-key-id")
header = {"alg": signer.algorithm, "typ": "JWT", "kid": signer.kid}
```

An RSA key signs with RS256; for another algorithm of RSA, say which:
`JwsKey(client, id, "PS256")`. A `JwsKey` has nothing to close, and many threads
use one at once, each with a client of the [pool](concurrency.md). With a
`kmipkit_c` older than 1.3.0, making one raises `NotImplementedError`.

## With PyJWT

PyJWT takes an algorithm of one's own, a subclass of `Algorithm` whose `sign` is one
line over `JwsKey.sign`: the class `KmsSigner` of
[`jwt_tokens.py`](../../bindings/python/examples/jwt_tokens.py), to copy. Then
`signer.token({"sub": "ana"})` is the token. KMIPKit does not depend on PyJWT.

It signs with a `jwt.PyJWS` of its own, and not with `jwt.encode`: registering it for
the whole process would change what `ES256` means to everything else there that
uses PyJWT. `PyJWS` takes the claims as bytes, so a date in them is a number:
`int(time.time()) + 600`.

## With another library, or none

`sign` takes what JWS signs, `base64url(header) + "." + base64url(claims)`, and
the *Unique Identifier* of the private key. The answer is the third part of the
token, before base64url:

```python
import base64
import json

from kmipkit import JwsKey


def base64url(part: bytes) -> str:
    return base64.urlsafe_b64encode(part).rstrip(b"=").decode()


signer = JwsKey(client, "the-public-key-id")
head = json.dumps({"alg": signer.algorithm, "typ": "JWT", "kid": signer.kid})
claims = json.dumps({"sub": "ana", "exp": 1798761600})
signing_input = f"{base64url(head.encode())}.{base64url(claims.encode())}"
signed = signer.sign(client, "the-private-key-id", signing_input.encode())
token = f"{signing_input}.{base64url(signed)}"
```

## The JWK Set

What the program answers at `/.well-known/jwks.json`: the key that signs, and the
others that are still, or already, published. `jwk_set` makes it, and `key.jwk` is
the JSON Web Key of one alone:

```python
from kmipkit import JwsKey, jwk_set

current = JwsKey(client, "the-public-key-id")
previous = JwsKey(client, "the-old-public-key-id")
jwks = jwk_set([current, previous])
```

## The whole of it

[`jwt_tokens.py`](../../bindings/python/examples/jwt_tokens.py) signs with PyJWT,
verifies with it and changes the key.

```sh
pip install 'pyjwt[crypto]'
python bindings/python/examples/jwt_tokens.py
```
