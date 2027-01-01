"""The common tests (test_common_cases.py) of the calls that programs use most:
those of the cases `shortcut_...`."""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from typing import Any

import pytest

from kmipkit import (
    AsyncPool,
    Attributes,
    Client,
    ConfigurationError,
    EncryptedData,
    Id,
    InvalidRequest,
    InvalidResponse,
    KmipError,
    Options,
    ServerError,
    fips_state,
    parameters,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    KeyFormatType,
    KeyPurpose,
    ObjectType,
    RecommendedCurve,
    ResultReason,
    SecretDataType,
    Tag,
    Version,
    WrapMode,
)
from kmipkit.structures import KeyBlock, SecretData

from .cases import rows
from .conftest import Servers
from .test_envelope import options

AES = CryptographicAlgorithm.AES
ENCRYPT = CryptographicUsageMask.ENCRYPT
USES = ENCRYPT | CryptographicUsageMask.DECRYPT


def to(servers: Servers, words: str) -> Options:
    given = options(servers)
    given.port = servers.shortcuts(words)
    given.version = Version.V3_0 if "3.0" in words or words == "post-quantum" else Version.V2_1
    return given


@contextmanager
def on(servers: Servers, words: str) -> Iterator[Client]:
    with Client(to(servers, words)) as client:
        yield client


def both(given: Options, client: Client, call: str, *what: Any, **named: Any) -> list[Any]:
    """What the method `call` gives with the client and with an asynchronous pool: its
    answer, or its error."""

    async def pooled() -> Any:
        async with AsyncPool(given, 1) as pool:
            return await getattr(pool, call)(*what, **named)

    ends: list[Any] = []
    for later in (False, True):
        try:
            ends.append(asyncio.run(pooled()) if later else getattr(client, call)(*what, **named))
        except KmipError as error:
            ends.append(error)
    return ends


def said(error: object, kind: type[KmipError], words: str) -> None:
    assert isinstance(error, kind), error
    assert words.replace("_", " ") in str(error)


def unhex(text: str) -> bytes:
    return b"" if text == "-" else bytes.fromhex(text)


def not_here(algorithm: str) -> bool:
    """ChaCha20-Poly1305 is not of FIPS."""
    return algorithm != "AES" and fips_state().in_use


def test_common_shortcut_data_in_one_call(servers: Servers) -> None:
    for (algorithm,) in rows("shortcut_data_in_one_call"):
        if not_here(algorithm):
            continue
        given = to(servers, "plain")
        with Client(given) as client:
            aes = algorithm == "AES"
            of = AES if aes else CryptographicAlgorithm.CHACHA20POLY1305
            key, other = (
                client.create_symmetric_key(
                    of, 256, KeyPurpose.ENCRYPT, usage=USES, active=True
                ).unique_identifier
                for _ in range(2)
            )

            name = "aes_gcm" if aes else "chacha20_poly1305"
            with_it = {"additional_data": b"for 42"}
            decrypt = getattr(client, f"decrypt_{name}")
            for text in (b"a text", b""):
                for made in both(given, client, f"encrypt_{name}", key, text, **with_it):
                    assert isinstance(made, EncryptedData), made
                    assert made.key == key
                    assert (len(made.iv), len(made.data), len(made.tag)) == (12, len(text), 16)
                    kept = EncryptedData(made.key, made.iv, made.data, made.tag)
                    assert both(given, client, f"decrypt_{name}", kept, **with_it) == [text, text]
            made = getattr(client, f"encrypt_{name}")(key, b"a text", **with_it)
            changed = [
                replace(made, **{part: bytes([value[0] ^ 1]) + value[1:]})
                for part, value in (("data", made.data), ("iv", made.iv), ("tag", made.tag))
            ]
            wrong = [(made, None), (made, b"for 43")]
            wrong += [(each, b"for 42") for each in [*changed, replace(made, key=other)]]
            for each, more in wrong:
                with pytest.raises(ServerError) as refused:
                    decrypt(each, additional_data=more)
                assert refused.value.result_reason == ResultReason.CRYPTOGRAPHIC_FAILURE
                assert "have to be the same" in (refused.value.hint or "")


def test_common_shortcut_data_of_a_vector(servers: Servers) -> None:
    for algorithm, key, iv, more, data, tag, text in rows("shortcut_data_of_a_vector"):
        if not_here(algorithm):
            continue
        with on(servers, "plain") as client:
            aes = algorithm == "AES"
            of = AES if aes else CryptographicAlgorithm.CHACHA20POLY1305
            made = client.register_symmetric_key(
                of, unhex(key), CryptographicUsageMask.DECRYPT, active=True
            )
            given = EncryptedData(made.unique_identifier, unhex(iv), unhex(data), unhex(tag))
            decrypt = client.decrypt_aes_gcm if aes else client.decrypt_chacha20_poly1305
            assert decrypt(given, additional_data=unhex(more)) == unhex(text)


def test_common_shortcut_data_that_is_not_whole(servers: Servers) -> None:
    for what, *row in rows("shortcut_data_that_is_not_whole"):
        if what == "before":
            with on(servers, "plain") as client:
                given = EncryptedData("a-key", bytes(int(row[0])), b"abc", bytes(int(row[1])))
                with pytest.raises(InvalidRequest) as refused:
                    client.decrypt_aes_gcm(given)
                said(refused.value, InvalidRequest, row[2])
            continue
        with on(servers, row[0]) as client:
            key = client.create_aes_key(
                256, KeyPurpose.ENCRYPT, usage=USES, active=True
            ).unique_identifier
            with pytest.raises(InvalidResponse) as wrong:
                made = client.encrypt_aes_gcm(key, b"a text")
                assert what == "decrypt"
                client.decrypt_aes_gcm(made)
            said(wrong.value, InvalidResponse, row[1])


def test_common_shortcut_data_with_something_else_said(servers: Servers) -> None:
    # Only the additional data is taken besides: the rest is no argument of the calls.
    names = {
        "tag": "authenticated_encryption_tag",
        "nonce": "iv_counter_nonce",
        "parameters": "cryptographic_parameters",
        "parts": "init_indicator",
    }
    whole = EncryptedData("a-key", bytes(12), b"abc", bytes(16))
    with on(servers, "plain") as client:
        for what, named, _ in rows("shortcut_data_with_something_else_said"):
            given = (whole,) if what == "decrypt" else ("a-key", b"a text")
            with pytest.raises(TypeError, match=names[named]):
                getattr(client, f"{what}_aes_gcm")(*given, **{names[named]: b"1"})


def test_common_shortcut_object_by_its_name(servers: Servers) -> None:
    for words, count, one, all_ in rows("shortcut_object_by_its_name"):
        given = to(servers, words)
        with Client(given) as client:
            made = [
                client.create_aes_key(256, KeyPurpose.ENCRYPT, name="the name").unique_identifier
                for _ in range(int(count))
            ]
            for found in both(given, client, "find_by_name", "the name"):
                if one == "refused":
                    assert isinstance(found, InvalidResponse)
                    continue
                assert not isinstance(found, KmipError), found
                assert found.one == (made[0] if one == "yes" else None)
                assert len(found.all) == int(all_)


def hash_of(name: str) -> int | None:
    return None if name == "-" else HashingAlgorithm[name]


def secret(client: Client, kind: int, data: bytes) -> str | Id:
    """`data` in the server, to derive from."""
    stored = SecretData(kind, KeyBlock(KeyFormatType.OPAQUE, data)).to_item()
    usage = CryptographicUsageMask.DERIVE_KEY
    return client.register(stored, usage=usage, active=True).unique_identifier


def test_common_shortcut_key_derived(servers: Servers) -> None:
    for how, data, salt, more, length, hash_, wanted in rows("shortcut_key_derived"):
        with on(servers, "plain") as client:
            named: dict[str, Any] = {"hash": hash_of(hash_), "active": True}
            if how == "hkdf":
                key = secret(client, SecretDataType.SEED, unhex(data))
                made = client.derive_aes_key_hkdf(
                    key,
                    int(length),
                    KeyPurpose.ENCRYPT,
                    salt=unhex(salt),
                    info=unhex(more),
                    **named,
                )
            else:
                key = secret(client, SecretDataType.PASSWORD, unhex(data))
                rounds = None if more == "-" else int(more)
                made = client.derive_aes_key_pbkdf2(
                    key, int(length), KeyPurpose.ENCRYPT, unhex(salt), iterations=rounds, **named
                )
            derived = client.get(made.unique_identifier).object
            assert derived.key_bytes(client.version) == unhex(wanted)
            encrypted = client.encrypt_aes_gcm(made.unique_identifier, b"a text")
            assert client.decrypt_aes_gcm(encrypted) == b"a text"


def test_common_shortcut_attributes_said_twice(servers: Servers) -> None:
    def mask() -> Attributes:
        return Attributes().add_usage(CryptographicUsageMask.DECRYPT)

    with on(servers, "plain") as client:
        wrapping, key = two_keys(client)
        wrapped = client.get_wrapped_key(key, wrapping)
        from_ = client.create_aes_key(
            256, KeyPurpose.ENCRYPT, usage=CryptographicUsageMask.DERIVE_KEY, active=True
        ).unique_identifier
        derived = client.derive_aes_key_hkdf(
            from_, 256, KeyPurpose.ENCRYPT, info=b"a", attributes=mask(), active=True
        )
        imported = client.import_wrapped_key(
            "an", AES, 128, wrapped, wrapping, USES, attributes=mask(), active=True
        )
        date = Attributes().add_date_time(Tag.ACTIVATION_DATE, 1)
        pair = client.create_ec_key_pair(
            RecommendedCurve.P_256, KeyPurpose.SIGN, common_attributes=date, active=True
        )
        asked = [Tag.CRYPTOGRAPHIC_USAGE_MASK, Tag.ACTIVATION_DATE]
        for id_, wanted in (
            (derived.unique_identifier, 8),
            (imported.unique_identifier, 8),
            (pair.private_key_unique_identifier, None),
            (pair.public_key_unique_identifier, None),
        ):
            says = client.get_attributes(id_, attribute_references=asked).attributes
            masks = [item.value for item in says if item.tag == Tag.CRYPTOGRAPHIC_USAGE_MASK]
            assert len(masks) == 1 and wanted in (None, masks[0])
            assert len([item for item in says if item.tag == Tag.ACTIVATION_DATE]) == 1


def test_common_shortcut_key_derived_refused(servers: Servers) -> None:
    purposes = {"encrypt": KeyPurpose.ENCRYPT, "wrap": KeyPurpose.WRAP, "sign": KeyPurpose.SIGN}
    with on(servers, "plain") as client:
        for how, size, more, length, purpose, hash_, words in rows("shortcut_key_derived_refused"):
            salt, of = bytes(int(size)), hash_of(hash_)
            with pytest.raises(InvalidRequest) as refused:
                if how == "hkdf":
                    client.derive_aes_key_hkdf(
                        "a", int(length), purposes[purpose], salt=salt, hash=of
                    )
                else:
                    rounds = None if more == "-" else int(more)
                    client.derive_aes_key_pbkdf2(
                        "a", int(length), purposes[purpose], salt, iterations=rounds, hash=of
                    )
            said(refused.value, InvalidRequest, words)


def two_keys(client: Client, how: int | None = None) -> tuple[str | Id, str | Id]:
    """A key to wrap, without padding too if `how` says it, and one of the bytes 0 to 15
    to encrypt and decrypt."""
    given = Attributes()
    if how == WrapMode.UNPADDED:
        given.add_item(parameters.aes_key_wrap(False).to_item())
    wrapping = client.create_aes_key(256, KeyPurpose.WRAP, attributes=given, active=True)
    key = client.register_symmetric_key(AES, bytes(range(16)), USES, active=True)
    return wrapping.unique_identifier, key.unique_identifier


def test_common_shortcut_key_wrapped_with_another(servers: Servers) -> None:
    for (way,) in rows("shortcut_key_wrapped_with_another"):
        how = int(way) or None
        given = to(servers, "plain")
        with Client(given) as client:
            wrapping, key = two_keys(client, how)
            wrapped, again = both(given, client, "get_wrapped_key", key, wrapping, how=how)
            assert isinstance(wrapped, bytes), wrapped
            assert (len(wrapped), wrapped) == (24, again)
            assert bytes(range(16)) not in wrapped
            what = AES, 128, wrapped, wrapping, USES
            registered = client.register_wrapped_key(*what, how=how, active=True)
            imported = client.import_wrapped_key("imported", *what, how=how, active=True)
            assert imported.unique_identifier == "imported"
            for id_ in (registered.unique_identifier, imported.unique_identifier):
                object_ = client.get(id_).object
                assert object_.key_bytes(client.version) == bytes(range(16))
                block = object_.child(Tag.KEY_BLOCK)
                assert block is not None
                algorithm = block.child(Tag.CRYPTOGRAPHIC_ALGORITHM)
                length = block.child(Tag.CRYPTOGRAPHIC_LENGTH)
                assert algorithm is not None and length is not None
                assert (algorithm.value, length.value) == (AES, 128)
            encrypted = client.encrypt_aes_gcm(registered.unique_identifier, b"a text")
            assert client.decrypt_aes_gcm(replace(encrypted, key=key)) == b"a text"


def test_common_shortcut_key_that_is_not_wrapped(servers: Servers) -> None:
    for words, why in (
        ("in-clear", "without wrapping it"),
        ("another-key", "and not with"),
        ("another-way", "and not with AESKeyWrapPadding"),
        ("another-algorithm", "and not with AES"),
    ):
        given = to(servers, words)
        with Client(given) as client:
            wrapping, key = two_keys(client)
            for end in both(given, client, "get_wrapped_key", key, wrapping):
                said(end, InvalidResponse, why)
    kinds = {"Configuration": ConfigurationError, "InvalidRequest": InvalidRequest}
    with on(servers, "plain") as client:
        for _, size, usage, length, kind, words in rows("shortcut_key_that_is_not_wrapped"):
            what = (AES, int(length), bytes(int(size)), "a", int(usage))
            with pytest.raises(kinds[kind]) as refused:
                client.register_wrapped_key(*what)
            said(refused.value, kinds[kind], words)
            with pytest.raises(kinds[kind]) as refused:
                client.import_wrapped_key("an", *what)
            said(refused.value, kinds[kind], words)


def test_common_shortcut_certificate_of_a_request(servers: Servers) -> None:
    given = rows("shortcut_certificate_of_a_request")
    of = {word: [row[1] for row in given if row[0] == word] for word in ("csr", "label", "not")}
    text = of["csr"][0]
    der = base64.b64decode(text)

    def pem(label: str) -> bytes:
        label = label.replace("_", " ")
        body = "\n".join(text[at : at + 64] for at in range(0, len(text), 64))
        return f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode()

    good = [*map(pem, of["label"]), der]
    with on(servers, "plain") as client:
        for csr in good:
            made = client.certify_csr(csr)
            got = client.get(made.unique_identifier)
            assert got.object_type == ObjectType.CERTIFICATE
            assert got.object.to_der()[0] == 0x30
        for wrong in [*map(unhex, of["not"]), good[0] * 2, der + b"\0"]:
            with pytest.raises(ConfigurationError):
                client.certify_csr(wrong)


def test_common_shortcut_ready_for_post_quantum(servers: Servers) -> None:
    known = {"-": None, "yes": True, "no": False}
    for words, server, encapsulation, why in rows("shortcut_ready_for_post_quantum"):
        given = to(servers, words)
        given.groups = "secp256r1"
        with Client(given) as client:
            for ready in both(given, client, "post_quantum_readiness"):
                assert not isinstance(ready, KmipError), ready
                assert (ready.ready, ready.connection) == (False, False)
                assert (ready.server, ready.encapsulation) == (
                    known[server],
                    known[encapsulation],
                )
                assert str(ready).startswith("Not ready for post-quantum")
                assert why.replace("_", " ") in ready.explanation
