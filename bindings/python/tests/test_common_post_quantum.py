"""The common tests (test_common_cases.py) of post-quantum keys: those of the cases
`post_quantum_...` and `protected_...`."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

import pytest

from kmipkit import (
    Attributes,
    Client,
    CryptographicParameters,
    Id,
    InvalidRequest,
    InvalidResponse,
    Options,
    Protection,
    ServerError,
    parameters,
)
from kmipkit.constants import (
    CryptographicUsageMask,
    KeyFormatType,
    KeyPurpose,
    ProtectionLevel,
    Tag,
    ValidityIndicator,
)

from .cases import rows
from .conftest import Servers
from .test_common_shortcuts import both, on, to


@contextmanager
def post_quantum(servers: Servers) -> Iterator[tuple[Client, Options]]:
    """A new server of post-quantum keys. Without an OpenSSL that has them the test is
    skipped."""
    given = to(servers, "post-quantum")
    if given.port == 0:
        pytest.skip("openssl has no ML-DSA or ML-KEM")
    with Client(given) as client:
        yield client, given


def bytes_of(field: str) -> bytes:
    return bytes.fromhex(field.removeprefix("-"))


def changed(data: bytes) -> bytes:
    return bytes([data[0] ^ 1]) + data[1:]


def to_sign(algorithm: int, context: bytes) -> CryptographicParameters:
    if algorithm == 88:
        return parameters.hash_ml_dsa(algorithm, context)
    of = parameters.ml_dsa if algorithm < 63 else parameters.slh_dsa
    return of(algorithm, context)


def test_common_post_quantum_signatures(servers: Servers) -> None:
    for algorithm, of, given in rows("post_quantum_signatures"):
        with post_quantum(servers) as (client, _):
            pair = client.create_key_pair_of(int(algorithm), active=True)
            context = bytes_of(given)
            signature = client.sign(
                pair.private_key_unique_identifier,
                b"a text",
                cryptographic_parameters=to_sign(int(of), context),
            ).signature_data
            assert signature is not None
            for text, signed, with_, says in (
                (b"a text", signature, context, ValidityIndicator.VALID),
                (b"a test", signature, context, ValidityIndicator.INVALID),
                (b"a text", changed(signature), context, ValidityIndicator.INVALID),
                (b"a text", signature, b"other", ValidityIndicator.INVALID),
            ):
                said = client.signature_verify(
                    pair.public_key_unique_identifier,
                    text,
                    signed,
                    cryptographic_parameters=to_sign(int(of), with_),
                )
                assert said.validity_indicator == says, (algorithm, of, text)


def to_derive() -> Attributes:
    return Attributes().add_usage(CryptographicUsageMask.DERIVE_KEY).add_active()


def derived(client: Client, secret: str | Id) -> bytes:
    key = client.derive_aes_key_hkdf(secret, 256, KeyPurpose.ENCRYPT, info=b"for two", active=True)
    return key_in(client, key.unique_identifier)


def key_in(client: Client, identifier: str | Id, form: int = 0) -> bytes:
    found = client.get(identifier, key_format_type=form).object.key_bytes(client.version)
    assert found is not None
    return found


def test_common_post_quantum_secret_for_two(servers: Servers) -> None:
    for algorithm, size, *_ in rows("post_quantum_secret_for_two"):
        with post_quantum(servers) as (client, _):
            pair = client.create_key_pair_of(int(algorithm), active=True)
            made = client.encapsulate(
                unique_identifier=pair.public_key_unique_identifier, attributes=to_derive()
            )
            assert len(made.data) == int(size)
            ours = derived(client, made.unique_identifier)
            for data in (made.data, changed(made.data)):
                try:
                    opened = client.decapsulate(
                        unique_identifier=pair.private_key_unique_identifier,
                        data=data,
                        attributes=to_derive(),
                    )
                except ServerError:
                    assert data != made.data
                    continue
                theirs = derived(client, opened.unique_identifier)
                assert (theirs == ours) == (data == made.data), algorithm


def test_common_post_quantum_key_by_its_seed(servers: Servers) -> None:
    for number, digits, mask, end in rows("post_quantum_key_by_its_seed"):
        with post_quantum(servers) as (client, given):
            algorithm, seed, usage = int(number), bytes_of(digits), int(mask)
            pair = client.create_key_pair_of(algorithm, seed=seed, active=True)
            file = key_in(client, pair.public_key_unique_identifier, KeyFormatType.X_509)
            assert file.endswith(bytes_of(end)), number
            registered = client.register_private_key_seed(algorithm, seed, usage, active=True)
            imported = client.import_private_key_seed("seeded", algorithm, seed, usage, active=True)
            for key in (
                pair.private_key_unique_identifier,
                registered.unique_identifier,
                imported.unique_identifier,
            ):
                assert both(given, client, "get_private_key_seed", key) == [seed, seed]
    with post_quantum(servers) as (client, _):
        one, other = (client.create_key_pair_of(64, seed=bytes(range(48))) for _ in range(2))
        assert key_in(client, one.public_key_unique_identifier) == key_in(
            client, other.public_key_unique_identifier
        )
        assert client.get_private_key_seed(one.private_key_unique_identifier) is None


def is_refused(words: str, call: Callable[..., Any], *what: Any, **named: Any) -> None:
    """That nothing was sent, and that what is said has no seed."""
    with pytest.raises(InvalidRequest) as error:
        call(*what, **named)
    said = f"{error.value} {error.value!r}"
    assert words.replace("_", " ") in said
    assert "abab" not in said and "171, 171" not in said and "xab" not in said


def test_common_post_quantum_seed_refused(servers: Servers) -> None:
    with on(servers, "3.0") as client:
        for what, number, size, mask, words in rows("post_quantum_seed_refused"):
            algorithm, seed, usage = int(number), bytes([171]) * int(size), int(mask)
            if what != "key":
                is_refused(words, client.create_key_pair_of, algorithm, seed=seed)
            if what != "pair":
                key = (algorithm, seed, usage)
                is_refused(words, client.register_private_key_seed, *key)
                is_refused(words, client.import_private_key_seed, "a", *key)
    with on(servers, "plain") as client:
        given = (61, bytes([171]) * 32, CryptographicUsageMask.SIGN)
        is_refused("KMIP 2.1", client.create_key_pair_of, 61, seed=given[1])
        is_refused("KMIP 2.1", client.register_private_key_seed, *given)
        is_refused("KMIP 2.1", client.import_private_key_seed, "a", *given)
        is_refused("KMIP 2.1", client.get_private_key_seed, "a")
    with on(servers, "3.0,short-seed") as client:
        seeded = client.register_private_key_seed(*given).unique_identifier
        with pytest.raises(InvalidResponse, match="has 32 bytes"):
            client.get_private_key_seed(seeded)


def test_common_post_quantum_key_in_a_file(servers: Servers) -> None:
    for number, public_use, private_use in rows("post_quantum_key_in_a_file"):
        with post_quantum(servers) as (client, _):
            pair = client.create_key_pair_of(int(number))
            public = pair.public_key_unique_identifier
            whole = key_in(client, public, KeyFormatType.X_509)
            file = client.get(public, key_format_type=KeyFormatType.RAW).object.to_pem()
            assert file.startswith("-----BEGIN PUBLIC KEY-----\n")
            secret = key_in(client, pair.private_key_unique_identifier, KeyFormatType.PKCS_8)
            key = client.register_public_key(file.encode(), int(public_use)).unique_identifier
            other = client.register_private_key(secret, int(private_use)).unique_identifier
            asked = [Tag.CRYPTOGRAPHIC_ALGORITHM]
            for each in (key, other):
                says = client.get_attributes(each, attribute_references=asked).attributes
                own = [item.value for item in says if item.tag == Tag.CRYPTOGRAPHIC_ALGORITHM]
                assert own == [int(number)]
            assert key_in(client, key, KeyFormatType.X_509) == whole


def test_common_protected_for_years(servers: Servers) -> None:
    def made(client: Client, years: int, level: int) -> str | Id:
        given = Attributes().add_protection(years, level)
        key = client.create_aes_key(256, KeyPurpose.ENCRYPT, attributes=given, active=True)
        return key.unique_identifier

    given = to(servers, "plain")
    with Client(given) as client:
        for what, years, *rest in rows("protected_for_years"):
            if what == "not":
                words = f"1 to 136 years, and not for {years}"
                is_refused(words, made, client, int(years), ProtectionLevel.HIGH)
                continue
            level, seconds = map(int, rest)
            kept = Protection(period=seconds, level=level, quantum_safe=True)
            key = made(client, int(years), level)
            assert both(given, client, "get_protection", key) == [kept, kept]
        category = Attributes().add_integer(Tag.NIST_SECURITY_CATEGORY, 5)
        create = client.create_aes_key
        is_refused("KMIP 2.1", create, 256, KeyPurpose.ENCRYPT, attributes=category)
    with on(servers, "drops-protection") as client:
        kept = client.get_protection(made(client, 13, ProtectionLevel.HIGH))
        assert kept == Protection(period=None, level=None, quantum_safe=None)
    given = to(servers, "another-type")
    with Client(given) as client:
        key = made(client, 13, ProtectionLevel.HIGH)
        kept = Protection(None, ProtectionLevel.HIGH, True, unread=(Tag.PROTECTION_PERIOD,))
        assert both(given, client, "get_protection", key) == [kept, kept]
    with on(servers, "refuses-protection") as client, pytest.raises(ServerError) as refused:
        made(client, 13, ProtectionLevel.HIGH)
    assert "not so safe" in str(refused.value)
