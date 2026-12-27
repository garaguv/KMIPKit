"""The common tests of crypto-agility: one for each case of
tests/common/cases.txt, under the same name in every language
(docs/testing.md#the-common-tests). Those that were here before are in the other
files."""

from __future__ import annotations

import runpy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest
from kmipkit import Client
from kmipkit.constants import CryptographicAlgorithm

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    CentralStatus,
    Guard,
    Inventory,
    Mode,
    Policy,
    Source,
    Store,
)

from .conftest import Server
from .test_agility import connection, options, serial, version, write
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
