"""The common tests (test_common_cases.py) of data in parts."""

from __future__ import annotations

import asyncio
import gc
import hashlib
import time
from collections.abc import Callable
from functools import partial
from typing import Any

import pytest

from kmipkit import (
    AsyncPool,
    Client,
    ConfigurationError,
    InvalidArgument,
    KmipError,
    Options,
    Pool,
    Retry,
)
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    DigitalSignatureAlgorithm,
    HashingAlgorithm,
    KeyPurpose,
    Operation,
    PaddingMethod,
    ValidityIndicator,
)
from kmipkit.parts import Unverified
from kmipkit.structures import CryptographicParameters

from .cases import rows
from .conftest import Servers
from .test_common_waiting import to

GCM = CryptographicParameters(block_cipher_mode=BlockCipherMode.GCM, tag_length=16)
SHA256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
RSA = CryptographicParameters(
    padding_method=PaddingMethod.PKCS1_V1_5,
    hashing_algorithm=HashingAlgorithm.SHA_256,
    digital_signature_algorithm=DigitalSignatureAlgorithm.SHA_256_WITH_RSA_ENCRYPTION,
)
IV = bytes([7] * 12)


def cut(data: bytes, pieces: int) -> list[bytes]:
    size = -(-len(data) // pieces)
    return [data[at : at + size] for at in range(0, len(data), size)]


def blocking(client: Client, begin: Callable[[Any], Any], pieces: list[bytes]) -> Any:
    """What the parts gave piece by piece, and at the end."""
    with begin(client) as parts:
        out = [parts.add(piece) for piece in pieces]
        return out, parts.finish()


def awaited(given: Options, begin: Callable[[Any], Any], pieces: list[bytes]) -> Any:
    async def run() -> Any:
        async with (
            AsyncPool(given, 1) as pool,
            await pool.acquire() as client,
            begin(client) as parts,
        ):
            out = [await parts.add(piece) for piece in pieces]
            return out, await parts.finish()

    return asyncio.run(run())


def gives_what_one_request_gives(
    run: Callable[[Callable[[Any], Any], list[bytes]], Any],
    client: Client,
    data: bytes,
    count: int,
) -> None:
    pieces = cut(data, count)
    key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
    mac_key = client.create_hmac_key(HashingAlgorithm.SHA_256, 256).unique_identifier
    pair = client.create_key_pair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN)
    private, public = pair.private_key_unique_identifier, pair.public_key_unique_identifier
    for one in (key, mac_key, private, public):
        client.activate(one)
    once = client.encrypt(key, data, cryptographic_parameters=GCM, iv_counter_nonce=IV)
    mac = client.mac(mac_key, data).mac_data
    assert once.data and mac

    def encrypting(on: Any) -> Any:
        return on.encrypt_parts(key, cryptographic_parameters=GCM, iv_counter_nonce=IV)

    def decrypting(on: Any) -> Any:
        return on.decrypt_parts(
            key,
            cryptographic_parameters=GCM,
            iv_counter_nonce=IV,
            authenticated_encryption_tag=once.authenticated_encryption_tag,
        )

    out, end = run(encrypting, pieces)
    assert b"".join(out) + (end.data or b"") == once.data
    assert end.authenticated_encryption_tag == once.authenticated_encryption_tag
    out, end = run(decrypting, cut(once.data, count))
    assert b"".join(piece.unverified_bytes for piece in out) + (end.data or b"") == data
    digest = client.hash(cryptographic_parameters=SHA256, data=data).data
    assert run(lambda on: on.hash_parts(SHA256), pieces)[1].data == digest
    assert run(lambda on: on.mac_parts(mac_key), pieces)[1].mac_data == mac
    _, end = run(lambda on: on.mac_verify_parts(mac_key, mac), pieces)
    assert end.validity_indicator == ValidityIndicator.VALID
    _, end = run(lambda on: on.sign_parts(private, cryptographic_parameters=RSA), pieces)
    signature = end.signature_data
    _, end = run(
        lambda on: on.signature_verify_parts(public, signature, cryptographic_parameters=RSA),
        pieces,
    )
    assert end.validity_indicator == ValidityIndicator.VALID


def test_common_parts_give_what_one_request_gives(servers: Servers) -> None:
    for script, count, data in rows("parts_give_what_one_request_gives"):
        given = to(servers, script)
        with Client(given) as client:
            for run in (partial(blocking, client), partial(awaited, given)):
                gives_what_one_request_gives(run, client, bytes.fromhex(data), int(count))


def test_common_parts_of_nothing(servers: Servers) -> None:
    for script, digest in rows("parts_of_nothing"):
        for pieces in ([], [b""]):
            given = to(servers, script)
            with Client(given) as client:
                _, end = blocking(client, lambda c: c.hash_parts(SHA256), pieces)
            assert end.data == bytes.fromhex(digest)
            assert servers.sent(given.port or 0, "Hash") == 1


def test_common_parts_closed_by_an_error(servers: Servers) -> None:
    for script, sent in rows("parts_closed_by_an_error"):
        given = to(servers, script)
        given.retry = Retry(attempts=2, delay=0, also=[Operation.HASH])
        with Client(given) as client, client.hash_parts(SHA256) as parts:
            parts.add(b"one")
            with pytest.raises(KmipError) as failed:
                parts.add(b"two")
            assert failed.value.values is not None
            of = failed.value.values
            assert of.interrupted and of.during == Operation.HASH
            assert not of.left and of.may_repeat
            for more in (lambda: parts.add(b"three"), parts.finish):
                with pytest.raises(KmipError) as closed:
                    more()
                assert closed.value.nothing_was_sent
        assert servers.sent(given.port or 0, "Hash") == int(sent)


def test_common_parts_decrypted_are_unverified(servers: Servers) -> None:
    for script, data_hex in rows("parts_decrypted_are_unverified"):
        data = bytes.fromhex(data_hex)
        with Client(to(servers, script)) as client:
            key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
            client.activate(key)
            once = client.encrypt(key, data, cryptographic_parameters=GCM, iv_counter_nonce=IV)
            assert once.data
            with client.decrypt_parts(
                key,
                cryptographic_parameters=GCM,
                iv_counter_nonce=IV,
                authenticated_encryption_tag=bytes(16),
            ) as parts:
                for piece in cut(once.data, 2):
                    given = parts.add(piece)
                    assert isinstance(given, Unverified)
                    assert repr(given) == "<unverified>"
                with pytest.raises(KmipError):
                    parts.finish()


def test_common_parts_say_a_missing_result(servers: Servers) -> None:
    for script, says in rows("parts_say_a_missing_result"):
        with Client(to(servers, script)) as client:
            key = client.create_hmac_key(HashingAlgorithm.SHA_256, 256).unique_identifier
            client.activate(key)
            with client.mac_parts(key) as parts:
                parts.add(b"one")
                with pytest.raises(KmipError) as missing:
                    parts.finish()
        assert missing.value.values is not None and missing.value.values.interrupted
        assert bytes.fromhex(says).decode() in str(missing.value)


def test_common_parts_refuse_the_client_meanwhile(servers: Servers) -> None:
    for (script,) in rows("parts_refuse_the_client_meanwhile"):
        given = to(servers, script)
        client = Client(given)
        parts = client.hash_parts(SHA256)
        parts.add(b"one")
        with pytest.raises(InvalidArgument) as refused:
            client.query()
        assert refused.value.nothing_was_sent
        parts.close()
        client.query()
        parts = client.hash_parts(SHA256)
        client.close()
        with pytest.raises((KmipError, ValueError)):
            parts.add(b"one")
        parts.close()


def refuses_all(parts: Any) -> None:
    """They are closed: nothing is sent."""
    for more in (lambda: parts.add(b"more"), parts.finish):
        with pytest.raises(KmipError) as closed:
            more()
        assert closed.value.nothing_was_sent


async def refuses_all_later(parts: Any) -> None:
    for more in (lambda: parts.add(b"more"), parts.finish):
        with pytest.raises(KmipError) as closed:
            await more()
        assert closed.value.nothing_was_sent


def test_common_parts_closed_by_a_cancellation(servers: Servers) -> None:
    async def main(given: Options) -> None:
        async with (
            AsyncPool(given, 1) as pool,
            await pool.acquire() as client,
            client.hash_parts(SHA256) as parts,
        ):
            await parts.add(b"one")
            await parts.add(b"two")
            asked = asyncio.ensure_future(client.query())
            await asyncio.sleep(0.05)
            lost = asyncio.ensure_future(parts.add(b"LOST"))
            await asyncio.sleep(0.05)
            lost.cancel()
            with pytest.raises(asyncio.CancelledError) as raised:
                await lost
            error = raised.value.__cause__
            assert isinstance(error, KmipError) and error.values is not None
            assert error.values.interrupted
            await asked
            await refuses_all_later(parts)

    for script, sent in rows("parts_closed_by_a_cancellation"):
        given = to(servers, script)
        asyncio.run(main(given))
        assert servers.sent(given.port or 0, "Hash") == int(sent)


def test_common_async_pool_closed_with_parts_kept(servers: Servers) -> None:
    async def main(given: Options) -> None:
        pool = await AsyncPool.connect(given, 1)
        client = await pool.acquire()
        parts = client.hash_parts(SHA256)
        await parts.add(b"one")
        waiting = asyncio.create_task(pool.query())
        while pool.in_flight < 1:
            await asyncio.sleep(0)
        await asyncio.wait_for(pool.aclose(), 20)
        with pytest.raises(ConfigurationError) as refused:
            await waiting
        assert refused.value.nothing_was_sent
        parts.close()

    for (script,) in rows("async_pool_closed_with_parts_kept"):
        asyncio.run(main(to(servers, script)))


def test_common_parts_closed_by_what_was_not_added(servers: Servers) -> None:
    wrong: list[Callable[[Any], Any]] = [
        lambda parts: parts.file("there-is-none"),
        lambda parts: parts.add(None),
        lambda parts: parts.add("a text"),
        lambda parts: parts.file("there-is-none", -1),
    ]

    async def main(given: Options) -> None:
        async with AsyncPool(given, 1) as pool, await pool.acquire() as client:
            for what in wrong:
                async with client.hash_parts(SHA256) as parts:
                    await parts.add(b"one")
                    with pytest.raises((KmipError, TypeError, ValueError)):
                        await what(parts)
                    await refuses_all_later(parts)

    for script, sent in rows("parts_closed_by_what_was_not_added"):
        given = to(servers, script)
        with Client(given) as client:
            for what in wrong:
                with client.hash_parts(SHA256) as parts:
                    parts.add(b"one")
                    with pytest.raises((KmipError, TypeError, ValueError)):
                        what(parts)
                    refuses_all(parts)
        asyncio.run(main(given))
        assert servers.sent(given.port or 0, "Hash") == int(sent)


def test_a_part_whose_task_never_begins(servers: Servers) -> None:
    """A task that is cancelled before its first step never runs its coroutine."""

    async def cancelled(add: Any) -> None:
        lost = asyncio.create_task(add)
        lost.cancel()
        with pytest.raises(asyncio.CancelledError):
            await lost

    async def out_of_time(add: Any) -> None:
        # Before Python 3.11 it is not the one of Python.
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(add, 0)

    async def main(given: Options) -> None:
        async with AsyncPool(given, 1) as pool, await pool.acquire() as client:
            for ends in (cancelled, out_of_time):
                for before in range(3):
                    for adds in (True, False):
                        async with client.hash_parts(SHA256) as parts:
                            for _ in range(before):
                                await parts.add(b"one")
                            await ends(parts.add(b"LOST") if adds else parts.file(__file__))
                            await refuses_all_later(parts)
                # And to finish at once, with no piece between.
                async with client.hash_parts(SHA256) as parts:
                    await parts.add(b"one")
                    await ends(parts.add(b"LOST"))
                    with pytest.raises(KmipError) as closed:
                        await parts.finish()
                    assert closed.value.nothing_was_sent
            # Given both before the first begins, they go in one after another.
            async with client.hash_parts(SHA256) as parts:
                first, second = parts.add(b"one"), parts.add(b"two")
                await first
                await second
                assert (await parts.finish()).data == hashlib.sha256(b"onetwo").digest()

    asyncio.run(main(to(servers, "Streams")))


def test_a_part_cancelled_once_it_was_answered(servers: Servers) -> None:
    """The library had it, and the program is told that it was cancelled: adding it again
    would put it twice."""

    async def main(given: Options) -> None:
        async with (
            AsyncPool(given, 1) as pool,
            await pool.acquire() as client,
        ):
            for turn in range(40):
                async with client.hash_parts(SHA256) as parts:
                    await parts.add(b"one")
                    lost = asyncio.ensure_future(parts.add(b"LOST"))
                    for _ in range(turn % 4):
                        await asyncio.sleep(0)
                    await asyncio.sleep(turn / 10_000)
                    if not lost.cancel():
                        continue
                    with pytest.raises(asyncio.CancelledError):
                        await lost
                    await refuses_all_later(parts)

    asyncio.run(main(to(servers, "Streams")))


def test_parts_and_client_both_left_to_the_collector(servers: Servers) -> None:
    """Whichever goes first, the connection is back, and the next one can use it."""
    given = to(servers, "Streams")

    def lose(client: Any, parts: Any, cycle: bool) -> None:
        if cycle:  # The collector chooses the order.
            client.of_the_test = parts
            parts.of_the_test = client

    with Pool(given, 1) as pool:
        for turn in range(10):
            client = pool.acquire()
            parts = client.hash_parts(SHA256)
            parts.add(b"one")
            parts.add(b"two")
            lose(client, parts, turn % 2 == 0)
            del client, parts
            ends = time.monotonic() + 20
            while pool.idle < 1 and time.monotonic() < ends:
                gc.collect()
            assert pool.idle == 1

    async def main() -> None:
        async with AsyncPool(given, 1) as pool:
            for turn in range(10):
                client = await pool.acquire()
                parts = client.hash_parts(SHA256)
                await parts.add(b"one")
                await parts.add(b"two")
                lose(client, parts, turn % 2 == 0)
                del client, parts
                ends = time.monotonic() + 20
                while pool.idle < 1 and time.monotonic() < ends:
                    gc.collect()
                    await asyncio.sleep(0.001)
                assert pool.idle == 1

    asyncio.run(main())
