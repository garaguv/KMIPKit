"""Signing tokens (docs/jwt.md), verified by PyJWT from the JWK Set alone,
against the server of the tests whose signatures are real."""

from __future__ import annotations

import gc

import jwt
import pytest
from jwt.utils import base64url_encode

import kmipkit._library
from kmipkit import Attributes, Client, ConfigurationError, InvalidResponse, JwsKey, jwk_set
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, Tag
from kmipkit.operations import CreateKeyPairRequest

from .conftest import ROOT, Servers
from .test_docs import environment, run
from .test_envelope import options


def connected(servers: Servers) -> Client:
    given = options(servers)
    given.port = servers.signing()[0]
    return Client(given)


def pair(client: Client, algorithm: int, length: int = 0) -> tuple[str, str]:
    """An Active pair: its private and its public key."""
    common = Attributes().add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm)
    if length:
        common.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, length)
    made = client.send(
        CreateKeyPairRequest(
            common_attributes=common,
            private_key_attributes=Attributes().add_usage(CryptographicUsageMask.SIGN),
            public_key_attributes=Attributes().add_usage(CryptographicUsageMask.VERIFY),
        )
    )
    private_key = str(made.private_key_unique_identifier)
    client.activate(private_key)
    return private_key, str(made.public_key_unique_identifier)


def verified(jwks: str, token: str) -> bool:
    """What a receiver does: the key of the kid of the token, with the
    algorithm that key says."""
    key = jwt.PyJWKSet.from_json(jwks)[jwt.get_unverified_header(token)["kid"]]
    assert key.public_key_use == "sig"
    try:
        return bool(jwt.decode(token, key, algorithms=[key.algorithm_name])["sub"] == "ana")
    except jwt.InvalidSignatureError:
        return False


@pytest.mark.parametrize(
    ("algorithm", "length", "names"),
    [
        (CryptographicAlgorithm.EC, 256, ["ES256"]),
        (CryptographicAlgorithm.EC, 384, ["ES384"]),
        (CryptographicAlgorithm.EC, 521, ["ES512"]),
        (CryptographicAlgorithm.ED25519, 0, ["EdDSA"]),
        (CryptographicAlgorithm.ED448, 0, ["EdDSA"]),
        (
            CryptographicAlgorithm.RSA,
            2048,
            ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"],
        ),
    ],
)
def test_another_library_verifies(
    servers: Servers, algorithm: int, length: int, names: list[str]
) -> None:
    with connected(servers) as client:
        private_key, public_key = pair(client, algorithm, length)
        assert JwsKey(client, public_key).algorithm == names[0]
        for name in names:
            key = JwsKey(client, public_key, name)
            assert key.algorithm == name
            jwks = jwk_set([key, key])
            assert jwks == f'{{"keys":[{key.jwk}]}}'
            header = base64url_encode(f'{{"alg":"{name}","kid":"{key.kid}"}}'.encode())
            signed = header + b"." + base64url_encode(b'{"sub":"ana"}')
            signature = base64url_encode(key.sign(client, private_key, signed))
            assert verified(jwks, (signed + b"." + signature).decode())
            forged = header + b"." + base64url_encode(b'{"sub":"eva"}')
            assert not verified(jwks, (forged + b"." + signature).decode())


def test_what_would_not_verify_is_refused(servers: Servers) -> None:
    with connected(servers) as client:
        private_key, public_key = pair(client, CryptographicAlgorithm.EC, 256)
        other, _ = pair(client, CryptographicAlgorithm.EC, 256)
        _, weak = pair(client, CryptographicAlgorithm.RSA, 1024)
        with pytest.raises(ConfigurationError, match="is a Private Key"):
            JwsKey(client, private_key)
        with pytest.raises(ConfigurationError, match="1024 bits"):
            JwsKey(client, weak)
        with pytest.raises(ConfigurationError, match="HS256"):
            JwsKey(client, public_key, "HS256")
        key = JwsKey(client, public_key)
        with pytest.raises(InvalidResponse):
            key.sign(client, other, b"a.b")
        with pytest.raises(TypeError):
            key.sign(client, private_key, "a.b")  # type: ignore[arg-type]
    del key
    gc.collect()
    assert jwk_set([]) == '{"keys":[]}'


def test_an_older_library_says_so(servers: Servers, monkeypatch: pytest.MonkeyPatch) -> None:
    with connected(servers) as client:
        monkeypatch.setattr(kmipkit._library, "_missing", {"1.3.0"})
        with pytest.raises(NotImplementedError, match=r"1\.3\.0"):
            JwsKey(client, "id")


def test_the_example(servers: Servers) -> None:
    port, before = servers.signing()
    page = (ROOT / "docs" / "jwt.md").read_text(encoding="utf-8")
    shown = page.split("<!-- output: jwt -->\n```text\n")[1].split("```")[0]
    assert run(["examples/jwt_tokens.py"], environment(servers.ca.parent, port)) == shown
    assert servers.signing() == (port, before), "it leaves nothing"
