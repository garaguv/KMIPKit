"""A key wrapped for a cloud (docs/byok.md), by a server that wraps for real."""

from __future__ import annotations

import pytest

import kmipkit._library
from kmipkit import (
    Client,
    ConfigurationError,
    InvalidArgument,
    InvalidResponse,
    KmipError,
    ServerError,
    byok,
)
from kmipkit.constants import Cloud, ResultReason

from .conftest import Servers
from .test_docs import environment, run
from .test_envelope import options

KEK_ID = "https://v.vault.azure.net/keys/kek/1"


def connected(servers: Servers, port: int) -> tuple[Client, str, bytes]:
    """A client of the server of `port`, a key of it, and the public key of the
    cloud."""
    given = options(servers)
    given.port = port
    client = Client(given)
    key = str(client.create_aes_key(256).unique_identifier)
    return client, key, (servers.ca.parent / "wrapping-key.pem").read_bytes()


def test_each_cloud_opens_the_key(servers: Servers) -> None:
    port = servers.wraps("well")
    client, key, public = connected(servers, port)
    with client:
        for cloud in Cloud:
            kek_id = KEK_ID if cloud == Cloud.AZURE else None
            wrapped = byok.wrap(client, key, cloud, public, kek_id)
            assert servers.opens(port, cloud.name.lower(), key, wrapped) == "opens yes 1"
        with pytest.raises(InvalidArgument, match="kek_id"):
            byok.wrap(client, key, Cloud.AZURE, public)
        with pytest.raises(InvalidArgument, match="kek_id"):
            byok.wrap(client, key, Cloud.AWS, public, KEK_ID)
        with pytest.raises(ConfigurationError, match="not a public key"):
            byok.wrap(client, key, Cloud.GOOGLE, b"\x01")
        for number in (2**32 + Cloud.AWS, -1):
            with pytest.raises(ValueError, match="cloud"):
                byok.wrap(client, key, number, public)
        with pytest.raises(TypeError, match="cloud"):
            byok.wrap(client, key, True, public)


@pytest.mark.parametrize(
    ("how", "kind", "hint"),
    [
        ("only-with-aes", ServerError, "RSA public key"),
        ("in-clear", InvalidResponse, "the key is not given"),
    ],
)
def test_a_kms_that_does_not_wrap_says_what_it_lacks(
    servers: Servers, how: str, kind: type[KmipError], hint: str
) -> None:
    client, key, public = connected(servers, servers.wraps(how))
    with client, pytest.raises(kind) as raised:
        byok.wrap(client, key, Cloud.AWS, public)
    assert hint in (raised.value.hint or "")
    if kind is ServerError:
        assert raised.value.result_reason == ResultReason.CRYPTOGRAPHIC_FAILURE


def test_an_older_library_says_so(servers: Servers, monkeypatch: pytest.MonkeyPatch) -> None:
    with Client(options(servers)) as client:
        monkeypatch.setattr(kmipkit._library, "_missing", {"1.3.0"})
        with pytest.raises(NotImplementedError, match=r"1\.3\.0"):
            byok.wrap(client, "id", Cloud.AWS, b"")


def test_the_example(servers: Servers) -> None:
    directory = servers.ca.parent
    env = environment(directory, servers.wraps("well"))
    env["WRAPPING_KEY"] = str(directory / "wrapping-key.pem")
    assert run(["examples/byok_wrap.py"], env) == "wrote 384 bytes for AWS KMS\n"
    assert len((directory / "EncryptedKeyMaterial.bin").read_bytes()) == 384
