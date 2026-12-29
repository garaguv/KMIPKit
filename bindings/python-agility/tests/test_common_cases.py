"""The common tests of crypto-agility: one for each case of
tests/common/cases.txt, under the same name in every language
(docs/testing.md#the-common-tests). Those that were here before are in the other
files."""

from __future__ import annotations

import runpy
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from kmipkit import (
    Client,
    CryptographicParameters,
    Item,
    Refuse,
    Refused,
    Send,
    Verdict,
)
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, Operation, Status, Tag

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    CentralStatus,
    Encrypted,
    Guard,
    Inventory,
    Mode,
    OldKey,
    Policy,
    SigningKey,
    Source,
    Store,
    TrustedKey,
)

from .conftest import Server
from .test_agility import connection, keys, options, serial, version, write
from .test_migration import gcm, old_key
from .test_rotation import connected, make

CASES = runpy.run_path(str(Path(__file__).parents[2] / "python" / "tests" / "cases.py"))
rows, unhex = CASES["rows"], CASES["unhex"]


def test_common_agility_inventory_as_it_is_now(server: Server) -> None:
    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-common-inventory")
        key = guard.inventory(client).keys[0]
    for name, written in rows("agility_inventory_as_it_is_now"):
        one = Inventory([replace(key, names=[unhex(name).decode()])], complete=True)
        lines = one.csv().splitlines()
        assert len(lines) == 2
        assert unhex(written).decode() in lines[1]


def test_common_agility_status_that_needs_a_person() -> None:
    for said, json in rows("agility_status_that_needs_a_person"):
        if said == "refused":
            with pytest.raises(AgilityError) as refused:
                CentralStatus.of(unhex(json).decode())
            assert refused.value.status == agility.INVALID_ARGUMENT
        else:
            assert CentralStatus.of(unhex(json).decode()).has_trouble == (said == "true"), json


def test_common_agility_empty_list_of_signers(tmp_path: Path) -> None:
    (tmp_path / "orders.yaml").write_text("format: 1\nname: orders\n")
    with pytest.raises(ValueError, match="is empty"):
        Store(Source.folder(tmp_path), signed_by=[])
    with pytest.raises(ValueError, match="is empty"):
        CentralServer(tmp_path, "server.pem", "server.key", "ca.pem", signed_by=[])
    with pytest.raises(ValueError, match="is empty"):
        agility.validate(tmp_path, keys=[])

    with Store(Source.folder(tmp_path)) as store, store.guard(Mode.ENFORCE) as guard:
        assert [policy.name for policy in guard.policies()] == ["orders"]


def test_common_agility_values_of_a_rule() -> None:
    for said, yaml in rows("agility_values_of_a_rule"):
        if said == "taken":
            Policy.from_yaml(unhex(yaml).decode()).close()
        else:
            with pytest.raises(AgilityError) as refused:
                Policy.from_yaml(unhex(yaml).decode())
            assert refused.value.status == agility.INVALID_POLICY


def test_common_agility_interval_of_a_recipe() -> None:
    for days, seconds in rows("agility_interval_of_a_recipe"):
        text = (
            "format: 1\nname: orders\nrecipes:\n  dek:\n    object_type: Symmetric Key\n"
            f"    rotate_every: {days} days\n"
        )
        with Policy.from_yaml(text) as policy:
            recipe = policy.recipe("dek")
        assert recipe is not None
        assert recipe.rotate_every == timedelta(seconds=int(seconds))


def test_common_agility_page_of_size_zero(server: Server) -> None:
    with connected(server) as (guard, client):
        made = make(guard, client, "dek", "python-common-page")
        found = guard.inventory(client, page_size=0).keys
    assert made in [key.unique_identifier for key in found]


def test_common_agility_later_request_refused(server: Server) -> None:
    def refuses(only: Operation | None) -> Callable[[Item], Verdict]:
        def hook(message: Item) -> Verdict:
            asked = message.find(Tag.OPERATION)
            assert asked is not None
            refused = only is None or asked.get_enumeration() == only
            return Refuse("not now") if refused else Send()

        return hook

    with connected(server) as (guard, client):
        made = make(guard, client, "dek", "python-common-refused")
        for only in (Operation.RE_KEY, None):
            client.set_request_hook(refuses(only))
            with pytest.raises(Refused, match="not now") as refused:
                guard.rotate(client, "dek", "python-common-refused")
            assert refused.value.nothing_was_sent == (only is None)
        client.set_request_hook(guard.hook)
        assert guard.key(client, "python-common-refused") == made


def test_common_agility_listener_with_times_of_zero(tmp_path: Path, server: Server) -> None:
    write(tmp_path, version(1, "DES"))
    clients = "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
    (tmp_path / "clients.yaml").write_text(clients)
    zero = timedelta()
    with (
        CentralServer(
            tmp_path,
            server.file("server.pem"),
            server.file("server.key"),
            server.file("ca.pem"),
            address="127.0.0.1:0",
            timeout=zero,
            message_timeout=zero,
            accept_timeout=zero,
        ) as central,
        Store(Source.central(connection(server, central.port))) as store,
        store.guard(Mode.ENFORCE) as guard,
    ):
        assert serial(guard) == 1


def test_common_agility_inventory_ends_in_time(server: Server) -> None:
    limit = timedelta(milliseconds=100)
    with connected(server, server.another("endless")) as (guard, client):
        reads: list[Callable[[], object]] = [
            lambda: agility.inventory(client, time_limit=limit),
            lambda: guard.inventory(client, time_limit=limit),
            lambda: agility.certificates(client, timedelta(), time_limit=limit),
        ]
        for read in reads:
            with pytest.raises(AgilityError, match="the time limit of 100ms") as over:
                read()
            assert over.value.status == Status.INVALID_RESPONSE
    with connected(server) as (guard, client):
        for each in (None, timedelta(), timedelta(seconds=-1)):
            assert agility.inventory(client, time_limit=each).complete
            assert guard.inventory(client, time_limit=each).complete


@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
def test_common_agility_listener_that_throws(server: Server) -> None:
    told = []

    def listener(finding: object) -> None:
        told.append(finding)
        raise OSError("the listener fails")

    text = (
        "format: 1\nname: orders\nrules:\n"
        "  - {rule: only-aes-256, field: Cryptographic Length, allow: [256]}\n"
    )
    with Policy.from_yaml(text) as policy, Guard(policy, Mode.WARN) as guard:
        guard.on_finding(listener)
        with Client(options(server, request_hook=guard.hook)) as client:
            assert client.create_symmetric_key(CryptographicAlgorithm.AES, 128).unique_identifier
    assert len(told) == 1


def test_common_agility_serials_of_each_key(tmp_path: Path) -> None:
    pairs = {name: keys(tmp_path, name) for name in ("one", "two")}
    policies, serials = tmp_path / "policies", tmp_path / "serials.json"
    policies.mkdir()

    def taken(trusted: str, signer: str, serial: str) -> bool:
        with SigningKey(pairs[signer][0]) as signing:
            signed = signing.sign(f"format: 1\nname: orders\nserial: {serial}\n")
        (policies / "orders.yaml").write_bytes(signed.encode())
        names = ("one", "two") if trusted == "both" else (trusted,)
        signed_by = [TrustedKey(pairs[name][1]) for name in names]
        with Store(Source.folder(policies), signed_by=signed_by, remember_serials=serials) as store:
            try:
                store.guard(Mode.ENFORCE).close()
            except AgilityError as refused:
                assert "older than the version" in str(refused)
                return False
        return True

    assert taken("both", "two", "2") and taken("both", "one", "9")
    for trusted, signer, number, said in rows("agility_serials_of_each_key"):
        assert taken(trusted, signer, number) == (said == "taken"), (trusted, signer, number)


def test_common_agility_old_keys_of_a_reencryption(server: Server) -> None:
    ctr = CryptographicParameters(block_cipher_mode=BlockCipherMode.CTR, random_iv=True)
    with connected(server, server.pairs) as (guard, client):
        old = old_key(guard, client, "dek", "python-common-old-keys")
        answer = client.encrypt(old, b"a text", cryptographic_parameters=gcm())
        kept = Encrypted.of(answer, cryptographic_parameters=gcm())
        assert guard.migrate(client, "dek", "python-common-old-keys") is not None
        other = str(make(guard, client, "dek", "python-common-another"))
        lists = {"none": [], "its": [OldKey(str(old), gcm())], "other": [OldKey(other, gcm())]}
        for key, its, listed, said in rows("agility_old_keys_of_a_reencryption"):
            data = replace(kept, unique_identifier=other) if key == "other" else kept
            if its == "ctr":
                data = replace(
                    data, cryptographic_parameters=ctr.to_item(), authenticated_encryption_tag=None
                )
            elif its == "cut":
                assert data.authenticated_encryption_tag is not None
                data = replace(
                    data, authenticated_encryption_tag=data.authenticated_encryption_tag[:12]
                )
            try:
                moved = guard.reencrypt(
                    client,
                    "dek",
                    "python-common-old-keys",
                    data,
                    cryptographic_parameters=gcm(),
                    old_keys=lists[listed],
                )
            except AgilityError as refused:
                assert (refused.status, said) == (agility.REFUSED, "refused"), refused
            else:
                assert moved is not None and said == "done", (key, its, listed)
