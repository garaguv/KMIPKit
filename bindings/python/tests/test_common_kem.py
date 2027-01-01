"""The common tests (test_common_cases.py) of an AES key that two sides have from a KEM."""

from __future__ import annotations

import asyncio

import pytest

from kmipkit import AsyncPool, Attributes, Client, Id, KmipError, Options
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    ObjectType,
    Tag,
    Version,
)
from kmipkit.kem import SharedKey
from kmipkit.operations import CreateKeyPairRequest
from kmipkit.structures import CryptographicParameters

from .cases import rows
from .conftest import Servers
from .test_common_waiting import to as to_2_1

GCM = CryptographicParameters(
    cryptographic_algorithm=CryptographicAlgorithm.AES,
    block_cipher_mode=BlockCipherMode.GCM,
    tag_length=16,
)
IV = bytes([7] * 12)


def to(servers: Servers, script: str) -> Options:
    given = to_2_1(servers, script)
    if script.startswith("KEM"):
        given.version = Version.V3_0
    return given


def unhex(digits: str) -> bytes:
    return bytes.fromhex(digits.removeprefix("-"))


def pair(client: Client) -> tuple[str | Id, str | Id]:
    """An ML-KEM pair, active: the public key and the private one."""
    agrees = Attributes().add_usage(CryptographicUsageMask.KEY_AGREEMENT)
    algorithm = Attributes().add_enumeration(
        Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_KEM_768
    )
    made = client.send(
        CreateKeyPairRequest(
            common_attributes=algorithm,
            private_key_attributes=agrees,
            public_key_attributes=agrees,
        )
    )
    ids = made.public_key_unique_identifier, made.private_key_unique_identifier
    for each in ids:
        client.activate(each)
    return ids


def talk(client: Client, sent: SharedKey, got: SharedKey) -> None:
    """What one side encrypts the other opens."""
    assert sent.left == got.left == ()
    assert got.encapsulated == b""
    assert sent.key != got.key
    said = client.encrypt(sent.key, b"an order", cryptographic_parameters=GCM, iv_counter_nonce=IV)
    heard = client.decrypt(
        got.key,
        said.data,
        cryptographic_parameters=GCM,
        iv_counter_nonce=IV,
        authenticated_encryption_tag=said.authenticated_encryption_tag,
    )
    assert heard.data == b"an order"


def test_common_kem_key_the_same_on_both_sides(servers: Servers) -> None:
    async def both(
        given: Options, public: str | Id, private: str | Id, bits: int, information: bytes
    ) -> tuple[SharedKey, SharedKey]:
        async with AsyncPool(given, 1) as pool:
            sent = await pool.encapsulate_aes_key(public, bits, information)
            return sent, await pool.decapsulate_aes_key(
                private, sent.encapsulated, bits, information
            )

    for script, long, told in rows("kem_key_the_same_on_both_sides"):
        given, bits, information = to(servers, script), int(long), unhex(told)
        with Client(given) as client:
            public, private = pair(client)
            sent = client.encapsulate_aes_key(public, bits, information)
            assert sent.kem_key == public
            talk(
                client,
                sent,
                client.decapsulate_aes_key(private, sent.encapsulated, bits, information),
            )
            assert servers.sent(given.port or 0, "Destroy") == 2
            talk(client, *asyncio.run(both(given, public, private, bits, information)))
            assert servers.sent(given.port or 0, "Destroy") == 4


def test_common_kem_key_of_fixed_bytes(servers: Servers) -> None:
    for script, long, told, sealed in rows("kem_key_of_fixed_bytes"):
        with Client(to(servers, script)) as client:
            _, private = pair(client)
            got = client.decapsulate_aes_key(private, bytes([7] * 1088), int(long), unhex(told))
            said = client.encrypt(
                got.key, b"an order", cryptographic_parameters=GCM, iv_counter_nonce=IV
            )
            tag = said.authenticated_encryption_tag or b""
            assert (said.data or b"") + tag == unhex(sealed)


def test_common_kem_key_says_what_is_left(servers: Servers) -> None:
    for script, ends, types in rows("kem_key_says_what_is_left"):
        with Client(to(servers, script)) as client:
            public, _ = pair(client)
            if ends == "key":
                left = client.encapsulate_aes_key(public, 256, b"orders").left
            else:
                with pytest.raises(KmipError) as failed:
                    client.encapsulate_aes_key(public, 256, b"orders")
                values = failed.value.values
                assert values is not None and values.interrupted
                left = values.left
                assert values.may_repeat == (not left)
            for each in left:
                assert each.object is not None and each.sure and each.why
                assert (each.name or "").startswith("kmipkit-kem-")
            expected = [] if types == "-" else [ObjectType.SECRET_DATA]
            assert [each.object_type for each in left] == expected


def test_common_kem_key_refused_before_sending(servers: Servers) -> None:
    for script, long, told, zeros, who in rows("kem_key_refused_before_sending"):
        given = to(servers, script)
        with Client(given) as client:
            with pytest.raises(KmipError) as refused:
                client.decapsulate_aes_key("key", bytes(int(zeros)), int(long), unhex(told))
            assert refused.value.nothing_was_sent
            if who == "both":
                with pytest.raises(KmipError) as refused:
                    client.encapsulate_aes_key("key", int(long), unhex(told))
                assert refused.value.nothing_was_sent
            with pytest.raises(ValueError, match="usage"):
                client.encapsulate_aes_key("key", 256, b"orders", usage=0)
        for operation in ("Encapsulate", "Decapsulate"):
            assert servers.sent(given.port or 0, operation) == 0
