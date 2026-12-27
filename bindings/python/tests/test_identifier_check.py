"""`identifier_check`: a response must be about the object its request
named, against the server of the test program whose answers name another
object (`kmipkit-test-server --other-identifier`: a *Unique Identifier*
`id` the request named comes back as `id-other`; Create and Register are
answered as they are)."""

from __future__ import annotations

import asyncio
import dataclasses

import pytest

from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Client,
    ErrorValues,
    InvalidResponse,
    Options,
    Profile,
    Settings,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    IdentifierCheck,
    ObjectType,
    Tag,
    Version,
)

from .conftest import Servers

OFF = IdentifierCheck.OFF
MATCH = IdentifierCheck.MATCH


def other(servers: Servers, **changes: object) -> Options:
    """Options of the server whose answers name another object."""
    base = Options(
        host="localhost",
        port=servers.other_identifier_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout_ms=10_000,
        versions=(Version.V2_1,),
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


def create_key(client: Client) -> str:
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    )
    created = client.create(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    assert isinstance(created.unique_identifier, str)
    return created.unique_identifier


def test_a_response_about_another_object_is_refused(servers: Servers) -> None:
    with Client(other(servers)) as client:
        key = create_key(client)
        with pytest.raises(InvalidResponse) as refused:
            client.get(key)
    error = refused.value
    # The message names both objects; the hint, the setting in Python.
    assert f"`{key}-other`" in error.message
    assert f"(`{key}`)" in error.message
    assert error.values == ErrorValues(requested_identifier=key, answered_identifier=f"{key}-other")
    assert error.hint is not None
    assert "`identifier_check = IdentifierCheck.OFF` in `Options` or `Call`" in error.hint
    for leak in ("kmip_", "KMIP_", "::"):
        assert leak not in error.message
        assert leak not in error.hint


def test_a_call_turns_it_off(servers: Servers) -> None:
    with Client(other(servers)) as client:
        key = create_key(client)
        got = client.get(key, call=Call(identifier_check=OFF))
        assert got.unique_identifier == f"{key}-other"
        # Only for that call.
        with pytest.raises(InvalidResponse):
            client.get(key)


def test_the_connection_turns_it_off_and_a_call_turns_it_on(servers: Servers) -> None:
    with Client(other(servers, identifier_check=OFF)) as client:
        key = create_key(client)
        assert client.get(key).unique_identifier == f"{key}-other"
        assert client.settings().identifier_check == OFF
        with pytest.raises(InvalidResponse):
            client.get(key, call=Call(identifier_check=MATCH))


def test_the_settings_of_a_connected_client(servers: Servers) -> None:
    with Client(other(servers)) as client:
        key = create_key(client)
        assert client.settings().identifier_check == 0
        client.set_settings(Settings(identifier_check=OFF))
        read = client.settings().identifier_check
        assert read == OFF and isinstance(read, IdentifierCheck)
        assert client.get(key).unique_identifier == f"{key}-other"
        client.set_settings(Settings(identifier_check=MATCH))
        with pytest.raises(InvalidResponse):
            client.get(key)


def test_a_batch(servers: Servers) -> None:
    with Client(other(servers)) as client:
        key = create_key(client)
        # The answer about another object is the error of its request.
        batch = client.batch()
        got = batch.get(unique_identifier=key)
        results = client.send_batch(batch)
        assert isinstance(results.error(got), InvalidResponse)
        with pytest.raises(InvalidResponse, match=f"`{key}-other`"):
            results.get(got)
        batch = Batch(client, identifier_check=OFF)
        got = batch.get(unique_identifier=key)
        assert client.send_batch(batch).get(got).unique_identifier == f"{key}-other"
        # A batch's own setting comes before the connection's.
        client.set_settings(Settings(identifier_check=OFF))
        batch = client.batch()
        batch.set_settings(Settings(identifier_check=MATCH))
        got = batch.get(unique_identifier=key)
        assert isinstance(client.send_batch(batch).error(got), InvalidResponse)


def test_the_asynchronous_pool(servers: Servers) -> None:
    async def run() -> None:
        with Client(other(servers)) as client:
            key = create_key(client)
        async with await AsyncPool.connect(other(servers), 1) as pool:
            with pytest.raises(InvalidResponse):
                await pool.get(key)
            got = await pool.get(key, call=Call(identifier_check=OFF))
            assert got.unique_identifier == f"{key}-other"

    asyncio.run(run())


def test_the_settings_say_it_too() -> None:
    # No profile sets it.
    for profile in Profile.all():
        assert profile.settings().identifier_check == 0
        assert all(entry.setting != "identifier_check" for entry in profile.entries())
    assert Settings(identifier_check=OFF).or_(Settings(identifier_check=MATCH)) == Settings(
        identifier_check=OFF
    )
    assert Settings().or_(Settings(identifier_check=OFF)).identifier_check == OFF
    assert Call().with_settings(Settings(identifier_check=OFF)) == Call(identifier_check=OFF)
    options = Options(host="h").with_settings(Settings(identifier_check=OFF))
    assert options.identifier_check == OFF


def test_a_value_that_is_not_a_number_is_refused(servers: Servers) -> None:
    with pytest.raises(TypeError, match=r"Options\.identifier_check"):
        Client(other(servers, identifier_check="off"))
    with Client(other(servers)) as client:
        with pytest.raises(ValueError, match=r"Call\.identifier_check"):
            client.discover_versions(call=Call(identifier_check=-1))
        with pytest.raises(ValueError, match=r"Batch\.identifier_check"):
            batch = Batch(client, identifier_check=2**32)
            batch.discover_versions()
            client.send_batch(batch)
        with pytest.raises(ValueError, match=r"Settings\.identifier_check"):
            client.set_settings(Settings(identifier_check=-1))
