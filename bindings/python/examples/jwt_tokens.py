"""JSON Web Tokens signed with a private key that never leaves the KMS, and
the JWK Set with which others verify them, through the change of the key.

The tokens are of PyJWT (`pip install 'pyjwt[crypto]'`), whose signer is
`KmsSigner`. docs/jwt.md says how long to wait at each step of the change.
From 1.3.0 on.

    python jwt_tokens.py
"""

from __future__ import annotations

import json
import sys
from typing import Any, NoReturn

import jwt
from _common import retire, run
from jwt.algorithms import Algorithm

from kmipkit import Attributes, Client, CryptographicDomainParameters, Id, JwsKey, jwk_set
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve


# [signer]
class KmsSigner(Algorithm):
    """Signs the tokens of PyJWT with a private key of the KMS: one *Sign* for
    each."""

    def __init__(self, client: Client, private_key: str | Id, key: JwsKey) -> None:
        self.client, self.private_key, self.key = client, private_key, key
        self.jws = jwt.PyJWS(algorithms=[])
        self.jws.register_algorithm(key.algorithm, self)

    def token(self, claims: dict[str, Any]) -> str:
        payload = json.dumps(claims).encode()
        headers = {"kid": self.key.kid}
        return self.jws.encode(payload, "", algorithm=self.key.algorithm, headers=headers)

    def sign(self, msg: bytes, key: object) -> bytes:
        return self.key.sign(self.client, self.private_key, msg)

    # The rest of what PyJWT asks of an algorithm: it only signs here.
    def prepare_key(self, key: object) -> object:
        return key

    def verify(self, msg: bytes, key: object, sig: bytes) -> NoReturn:
        raise NotImplementedError("the receiver verifies, with the JWK Set")

    @staticmethod
    def to_jwk(key_obj: object, as_dict: bool = False) -> NoReturn:
        raise NotImplementedError("it is JwsKey.jwk")

    @staticmethod
    def from_jwk(jwk: object) -> NoReturn:
        raise NotImplementedError("it is JwsKey(client, public_key)")


# [/signer]


def new_signer(client: Client, made: list[str | Id]) -> KmsSigner:
    """A new P-256 pair. A real program has the identifiers of its keys in its
    settings."""
    curve = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256)
    pair = client.create_key_pair(
        CryptographicAlgorithm.EC,
        256,
        common_attributes=Attributes(curve.to_item()),
        usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
    )
    private_key = pair.private_key_unique_identifier
    public_key = pair.public_key_unique_identifier
    made += [private_key, public_key]
    client.activate(private_key)
    return KmsSigner(client, private_key, JwsKey(client, public_key))


def receive(jwks: str, token: str) -> str:
    """A receiver of tokens: it has read `jwks` from the program that signs
    them, and takes only ES256 and the keys that are there."""
    try:
        key = jwt.PyJWKSet.from_json(jwks)[jwt.get_unverified_header(token)["kid"]]
        return str(jwt.decode(token, key, algorithms=["ES256"])["sub"])
    except (KeyError, jwt.InvalidTokenError):
        return "refused"


def example(client: Client, made: list[str | Id]) -> None:
    current = new_signer(client, made)
    # What the program answers at /.well-known/jwks.json.
    jwks = jwk_set([current.key])
    print(f"signs with {current.key.algorithm}")

    token = current.token({"sub": "ana"})
    print(f"the receiver reads: {receive(jwks, token)}")
    header, _, signature = token.split(".")
    forged = jwt.utils.base64url_encode(b'{"sub":"eva"}').decode()
    print(f"an altered token: {receive(jwks, f'{header}.{forged}.{signature}')}")

    # Another key: first it is published, and it does not sign until every
    # receiver has read the set again.
    following = new_signer(client, made)
    jwks = jwk_set([current.key, following.key])
    print(f"both are published: {receive(jwks, token)}")
    # Then it signs, and the old key stays there until its last token expires.
    print(f"the new key signs: {receive(jwks, following.token({'sub': 'luis'}))}")
    jwks = jwk_set([following.key])
    print(f"without the old key, its token: {receive(jwks, token)}")


def main(client: Client) -> None:
    made: list[str | Id] = []
    try:
        example(client, made)
    finally:
        for id in reversed(made):
            retire(client, id)


if __name__ == "__main__":
    sys.exit(run(main))
