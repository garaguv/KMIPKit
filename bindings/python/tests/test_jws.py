"""Signing tokens (docs/jwt.md), verified by PyJWT from the JWK Set alone,
against the server of the tests whose signatures are real."""

from __future__ import annotations

import gc

import jwt
import pytest
from jwt.utils import base64url_encode

from kmipkit import (
    Attributes,
    Client,
    ConfigurationError,
    Envelope,
    InvalidResponse,
    Item,
    JwsKey,
    KeyBlock,
    PrivateKey,
    PublicKey,
    Refuse,
    Refused,
    RevocationReason,
    Send,
    Verdict,
    byok,
    jwk_set,
)
from kmipkit.constants import (
    Cloud,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    KeyFormatType,
    Operation,
    RevocationReasonCode,
    Tag,
)
from kmipkit.operations import CreateKeyPairRequest

from .conftest import ROOT, Servers
from .test_docs import environment, run
from .test_envelope import kms_key, options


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


def test_common_key_error_after_the_server_was_asked(servers: Servers) -> None:
    too_long = "a" * 1025
    with (
        connected(servers) as client,
        Envelope(kms_key(client)) as envelope,
        Envelope(too_long) as other,
    ):
        key = envelope.key
        sealed = envelope.seal(client, b"data", b"")
        with pytest.raises(ConfigurationError) as read:
            JwsKey(client, key)
        with pytest.raises(ConfigurationError) as rewrapped:
            envelope.rewrap(client, sealed, too_long)
        with pytest.raises(ConfigurationError) as unsealed:
            other.seal(client, b"data", b"")
        with pytest.raises(ConfigurationError) as wrapped:
            byok.wrap(client, key, Cloud.AWS, b"none")
    assert not read.value.nothing_was_sent
    assert not rewrapped.value.nothing_was_sent
    assert not wrapped.value.nothing_was_sent
    assert not unsealed.value.nothing_was_sent


def test_common_later_request_refused(servers: Servers) -> None:
    def hook(message: Item) -> Verdict:
        operation = message.find(Tag.OPERATION)
        assert operation is not None
        refused = operation.get_enumeration() in (Operation.DESTROY, Operation.ENCRYPT)
        return Refuse("not now") if refused else Send()

    reason = RevocationReason(RevocationReasonCode.SUPERSEDED).to_item()
    with connected(servers) as client, Envelope(kms_key(client)) as envelope:
        key = envelope.key
        sealed = envelope.seal(client, b"data", b"")
        client.set_request_hook(hook)
        with pytest.raises(Refused, match="not now") as rewrapped:
            envelope.rewrap(client, sealed, key)
        with pytest.raises(Refused, match="not now") as retired:
            client.retire(key, reason)
        with pytest.raises(Refused, match="not now") as destroyed:
            client.destroy(key)
    assert not rewrapped.value.nothing_was_sent
    assert not retired.value.nothing_was_sent
    assert destroyed.value.nothing_was_sent


def test_common_jwt_vectors(servers: Servers) -> None:
    kinds = {
        "RS": CryptographicAlgorithm.RSA,
        "ES": CryptographicAlgorithm.ECDSA,
        "Ed": CryptographicAlgorithm.ED25519,
    }
    signed = 0
    with connected(servers) as client:
        for line in (ROOT / "docs/jwt/vectors.txt").read_text(encoding="utf-8").splitlines():
            if not line or line.startswith("#"):
                continue
            _, algorithm, kid, private_key, public_key, given, signature = line.split(" ")
            if private_key == "-":
                continue

            def block(kind: int, key: str, algorithm: str = algorithm) -> KeyBlock:
                return KeyBlock(
                    key_format_type=kind,
                    key_material=bytes.fromhex(key),
                    cryptographic_algorithm=kinds[algorithm[:2]],
                    cryptographic_length=256,
                )

            def register(made: Item, use: int) -> str:
                attributes = Attributes().add_usage(use)
                identifier = client.register(made, attributes=attributes).unique_identifier
                client.activate(identifier)
                return str(identifier)

            shown = PublicKey(block(KeyFormatType.X_509, public_key)).to_item()
            kept = PrivateKey(block(KeyFormatType.PKCS_8, private_key)).to_item()
            key = JwsKey(client, register(shown, CryptographicUsageMask.VERIFY))
            assert (key.algorithm, key.kid) == (algorithm, kid)
            own = register(kept, CryptographicUsageMask.SIGN)
            made = base64url_encode(key.sign(client, own, given.encode())).decode()
            # ECDSA signs with a random number.
            assert (made == signature) == (not algorithm.startswith("ES")), line
            signed += 1
    assert signed == 4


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


def test_the_example(servers: Servers) -> None:
    port, before = servers.signing()
    page = (ROOT / "docs" / "jwt.md").read_text(encoding="utf-8")
    shown = page.split("<!-- output: jwt -->\n```text\n")[1].split("```")[0]
    assert run(["examples/jwt_tokens.py"], environment(servers.ca.parent, port)) == shown
    assert servers.signing() == (port, before), "it leaves nothing"
