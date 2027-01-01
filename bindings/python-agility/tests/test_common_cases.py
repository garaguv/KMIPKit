"""The common tests of crypto-agility: one for each case of
tests/common/cases.txt, under the same name in every language
(docs/testing.md#the-common-tests). Those that were here before are in the other
files."""

from __future__ import annotations

import asyncio
import runpy
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import timedelta
from functools import partial
from json import loads
from pathlib import Path
from typing import Any

import kmipkit
import pytest
from kmipkit import (
    AsyncPool,
    Client,
    CryptographicParameters,
    Event,
    Item,
    KmipError,
    Options,
    Profile,
    Refuse,
    Refused,
    RequestHook,
    Retry,
    Send,
    Verdict,
)
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    KeyPurpose,
    ObjectType,
    Operation,
    ResultReason,
    State,
    Status,
    Tag,
    Version,
)
from kmipkit.operations import (
    CreateRequest,
    GetAttributesRequest,
    LocateRequest,
    ReKeyRequest,
    SignatureVerifyRequest,
    SignRequest,
)

import kmipkit_agility as agility
from kmipkit_agility import (
    AgilityError,
    CentralServer,
    CentralStatus,
    Encrypted,
    Guard,
    Inventory,
    KeyInUse,
    MigrationPlan,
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
from .test_migration import encrypted, failed, gcm, old_key
from .test_rotation import by_hand, connected, make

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


def test_common_agility_reports_as_json() -> None:
    for over, policy, payload, document in rows("agility_reports_as_json"):
        major, minor = over.split(".")
        with Policy.from_yaml(unhex(policy).decode()) as read:
            answer = Item.decode(unhex(payload))
            report = read.check_answer(answer, Version(int(major) << 8 | int(minor)))
        assert report.json is not None
        assert loads(report.json) == loads(unhex(document))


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
            assert client.create_symmetric_key(
                CryptographicAlgorithm.AES, 128, KeyPurpose.ENCRYPT
            ).unique_identifier
    assert len(told) == 1


def test_common_agility_policy_signed_by_an_older_version() -> None:
    for public, signed in rows("agility_policy_signed_by_an_older_version"):
        trusted = TrustedKey(unhex(public))
        assert Policy.from_signed_yaml(unhex(signed).decode(), [trusted]).name == "payments"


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


def test_common_agility_task_a_request_at_a_time(server: Server) -> None:
    name = "python-common-steps"
    with connected(server, server.pairs) as (guard, client):
        kept = encrypted(guard, client, name)
        steps = guard.rotate_steps(client.version, "dek", name)
        with pytest.raises(ValueError, match="no request to answer"):
            steps.answer(gcm())
        (first,) = steps.next()
        with pytest.raises(ValueError, match="as many answers"):
            steps.next()
        with pytest.raises(ValueError, match="has not ended"):
            steps.result()
        steps.answer(client.send_raw(first.request))
        rotated = by_hand(steps, client)
        newer = guard.key(client, name)
        assert rotated.problems == [] and rotated.created.unique_identifier == newer
        assert newer != kept.unique_identifier

        again = by_hand(
            guard.reencrypt_steps(
                client.version, "dek", name, kept, cryptographic_parameters=gcm()
            ),
            client,
        )
        assert again.unique_identifier == newer and len(again.data) == len(kept.data)

        listing = agility.inventory_steps(client.version)
        (asked,) = listing.next()
        while not isinstance(asked.request, GetAttributesRequest):
            listing.answer(client.send_raw(asked.request))
            (asked,) = listing.next()
        listing.fail(RuntimeError("not today"))
        listed = by_hand(listing, client)
        assert listed.complete
        assert [key.error for key in listed.keys if key.error] == ["not today"]

        failed = guard.rotate_steps(client.version, "dek", name)
        assert len(failed.next()) == 1
        why = RuntimeError("not today")
        failed.fail(why)
        assert failed.next() == []
        with pytest.raises(RuntimeError) as raised:
            failed.result()
        assert raised.value is why

        with guard.rotate_steps(client.version, "dek", name) as closed:
            closed.next()
        assert closed.next() == []
        with pytest.raises(asyncio.CancelledError):
            closed.result()
        assert guard.key(client, name) == newer

        # What needs no guard, and what a task gives when there is nothing to do.
        assert by_hand(agility.inventory_steps(client.version), client).complete
        nothing = agility.certificates_steps(client.version, timedelta(0))
        assert by_hand(nothing, client).complete
        assert by_hand(guard.migrate_steps(client.version, "dek", name), client) is None
        assert by_hand(guard.rotate_if_due_steps(client.version, "dek", name), client) is None
        assert by_hand(guard.key_steps(client.version, name), client) == newer
        judged = by_hand(guard.inventory_steps(client.version), client)
        assert {key.recipe for key in judged.keys if key.unique_identifier == newer} == {"dek"}

        with (
            Policy.from_yaml("format: 1\nname: orders\n") as policy,
            agility.Guard(policy, Mode.ENFORCE) as other,
        ):
            begun = other.key_steps(client.version, name)
        assert by_hand(begun, client) == newer
        with pytest.raises(ValueError, match="closed"):
            other.key_steps(client.version, name)


def test_common_agility_key_or_create_finds(server: Server) -> None:
    name = "python-common-finds"
    with connected(server) as (guard, client):
        key = make(guard, client, "dek", name)

        async def over_a_pool() -> KeyInUse:
            async with AsyncPool(options(server), 1) as pool:
                return await guard.key_or_create_async(pool, "dek", name)

        found = [
            guard.key_or_create(client, "dek", name),
            asyncio.run(over_a_pool()),
            by_hand(guard.key_or_create_steps(client.version, "dek", name), client),
        ]
        assert found == [KeyInUse(key, False, ())] * 3


def test_common_agility_key_or_create_makes(server: Server) -> None:
    name = "python-common-makes"
    with connected(server) as (guard, client):
        made = guard.key_or_create(client, "dek", name)
        assert (made.created, made.left) == (True, ())
        # By its name an Active one is found.
        assert guard.key(client, name) == made.key
        assert guard.key_or_create(client, "dek", name) == replace(made, created=False)


def test_common_agility_key_or_create_several(server: Server) -> None:
    name = "python-common-several"
    with connected(server, server.forgets) as (guard, client):
        both = {make(guard, client, "dek", name) for _ in range(2)}
        why = failed(lambda: guard.key_or_create(client, "dek", name), agility.SEVERAL)
        assert (set(why.several), len(why.several), why.left) == (both, 2, ())


def test_common_agility_key_or_create_during_a_migration(server: Server) -> None:
    name = "python-common-half"
    with connected(server) as (guard, client):
        waits = make(guard, client, "dek", name + agility.MIGRATING_SUFFIX)
        why = failed(lambda: guard.key_or_create(client, "dek", name), agility.UNFINISHED)
        assert why.unfinished is not None
        assert (why.unfinished.named, why.unfinished.waiting) == (None, [waits])
        failed(lambda: guard.key(client, name), agility.NOT_FOUND)


def test_common_agility_key_or_create_stopped(server: Server) -> None:
    name = "python-common-stopped"
    with connected(server) as (guard, client):
        steps = guard.key_or_create_steps(client.version, "dek", name)
        made = False
        while not made:
            (asked,) = steps.next()
            made = isinstance(asked.request, CreateRequest)
            assert asked.send_once == made
            steps.answer(client.send_raw(asked.request))
        assert len(steps.next()) == 1
        steps.close()
        with pytest.raises(asyncio.CancelledError) as stopped:
            steps.result()
        why = stopped.value.__cause__
        assert isinstance(why, AgilityError)
        assert (why.status, why.may_repeat) == (agility.INTERRUPTED, True)
        assert why.__cause__ is None  # not the CancelledError, whose cause it is
        (left,) = why.left
        assert (left.sure, left.name) == (True, name)
        assert guard.key_or_create(client, "dek", name) == KeyInUse(left.object or "", False)


def test_common_agility_key_or_create_at_once(server: Server) -> None:
    name = "python-common-at-once"

    def asks(steps: agility.Steps[KeyInUse], client: Client) -> bool:
        """Does one request, if there is one left."""
        asked = steps.next()
        if asked:
            try:
                steps.answer(client.send_raw(asked[0].request))
            except KmipError as why:
                steps.fail(why)  # The name that the other gave first.
        return bool(asked)

    for (names,) in rows("agility_key_or_create_at_once"):
        port = server.port if names == "once" else server.forgets
        with connected(server, port) as (guard, client):
            both = [guard.key_or_create_steps(client.version, "dek", name) for _ in range(2)]
            going = both
            while going:
                going = [steps for steps in going if asks(steps, client)]
            if names == "once":
                one, other = (steps.result() for steps in both)
                assert one == replace(other, created=not other.created)
                assert one.left == ()
                continue
            failures = [failed(steps.result, agility.SEVERAL) for steps in both]
            made = {why.left[0].object for why in failures}
            assert len(made) == 2
            for why in failures:
                assert (len(why.several), set(why.several), len(why.left)) == (2, made, 1)
                assert why.left[0].sure


def test_common_agility_key_or_create_after_a_lost_answer(server: Server) -> None:
    name = "python-common-lost"

    async def asked(script: str, said: str, *more: str) -> None:
        port = int(server.ask(f"script {script}", "script"))
        given = options(server, port=port, retry=Retry(attempts=2, also=(Operation.CREATE,)))
        with connected(server, port) as (guard, _):
            async with AsyncPool(given, 1) as pool:
                if said == "found":
                    found = await guard.key_or_create_async(pool, "dek", name)
                    assert not found.created
                    (left,) = found.left
                    assert (left.object, left.name, left.sure) == (None, name, False)
                elif said == "refused":
                    with pytest.raises(KmipError) as refused:
                        await guard.key_or_create_async(pool, "dek", name)
                    assert refused.value.result_reason == ResultReason.PERMISSION_DENIED
                else:
                    with pytest.raises(AgilityError) as raised:
                        await guard.key_or_create_async(pool, "dek", name)
                    why = raised.value
                    during, sure, again = more
                    assert (why.status, why.during) == (agility.INTERRUPTED, int(during))
                    assert why.may_repeat == (again == "yes")
                    (left,) = why.left
                    assert (left.sure, left.object is not None) == (sure == "yes", sure == "yes")
                    assert (left.name, left.object_type) == (name, ObjectType.SYMMETRIC_KEY)
                    assert isinstance(why.__cause__, KmipError)
                    assert why.__cause__.is_connection_failure
        assert server.ask(f"sent {port} Create", "sent") == "1"

    for row in rows("agility_key_or_create_after_a_lost_answer"):
        asyncio.run(asked(*row))


def test_common_agility_migration_plan_changes_nothing(server: Server) -> None:
    name = "python-common-plan"
    with connected(server, server.pairs) as (guard, client):
        old = old_key(guard, client, "signing", name)
        requests = 0

        def by_hand(fails: int) -> MigrationPlan:
            nonlocal requests
            requests = 0
            steps = guard.plan_migration_steps(client.version, "signing", name)
            while asked := steps.next():
                assert isinstance(asked[0].request, (LocateRequest, GetAttributesRequest))
                requests += 1
                try:
                    if requests == fails:
                        client.get_attributes("nobody")
                    steps.answer(client.send_raw(asked[0].request))
                except KmipError as why:
                    steps.fail(why)
            plan = steps.result()
            assert plan is not None
            return plan

        plan = by_hand(0)
        without = by_hand(requests)
        assert without == replace(plan, certificates=None, text=without.text)
        ecdsa, ed25519 = CryptographicAlgorithm.ECDSA, CryptographicAlgorithm.ED25519
        replaced, replacement = plan.replaced, plan.replacement
        assert (replaced.unique_identifier, replaced.state) == (old, State.ACTIVE)
        assert (replaced.algorithm, replaced.length) == (ecdsa, 256)
        assert plan.replaced_public is not None and plan.replacement_public is not None
        assert (replacement.unique_identifier, replacement.state) == (None, None)
        assert (replacement.algorithm, replacement.length) == (ed25519, 256)
        assert replacement.usage == CryptographicUsageMask.SIGN
        assert (plan.goes_on, plan.certificates, plan.other_operation) == (False, [], 0)
        assert (plan.recipe, plan.name, plan.trial) == ("signing", name, True)
        assert name in str(plan)
        assert guard.key(client, name) == old
        assert guard.migrate(client, "signing", name) is not None
        assert guard.plan_migration(client, "signing", name) is None


def test_common_agility_migration_tries_the_new_pair(server: Server) -> None:
    with connected(server, server.pairs) as (guard, client):
        for how, kind, count in rows("agility_migration_tries_the_new_pair"):
            name = f"python-common-trial-{how}"
            old = old_key(guard, client, "signing", name)
            steps = guard.migrate_steps(client.version, "signing", name, trial=how != "off")
            tried, first = 0, None
            while asked := steps.next():
                request = asked[0].request
                verifies = isinstance(request, SignatureVerifyRequest)
                tried += verifies or isinstance(request, SignRequest)
                if how == "fails" and isinstance(request, SignRequest):
                    steps.fail(Refused("not today"))
                    continue
                if verifies and first is not None and how == "same":
                    request = first
                first = request if verifies else first
                steps.answer(client.send_raw(request))
            migrated = steps.result()
            assert migrated is not None
            kinds = [problem.kind.value for problem in migrated.problems]
            assert kinds == ([] if kind == "none" else [kind.replace("-", " "), "name not moved"])
            assert tried == int(count)
            assert (guard.key(client, name) == old) == (kind != "none")


def test_common_agility_new_key_is_asked_for_once(server: Server) -> None:
    ctr = CryptographicParameters(block_cipher_mode=BlockCipherMode.CTR, random_iv=True)
    also = (Operation.RE_KEY, Operation.DECRYPT, Operation.ENCRYPT)
    name = "python-common-once"

    async def asked(script: str, operation: str) -> None:
        port = int(server.ask(f"script {script}", "script"))
        with connected(server, port) as (guard, client):
            old = make(guard, client, "dek", name)
            given = options(server, port=port, retry=Retry(attempts=2, also=also))
            async with AsyncPool(given, 1) as pool:
                try:
                    await guard.rotate_async(pool, "dek", name)
                except KmipError:
                    assert operation == "ReKey"
                else:
                    kept = Encrypted(
                        str(old), b"a text", bytes(16), cryptographic_parameters=ctr.to_item()
                    )
                    with pytest.raises(KmipError):
                        await guard.reencrypt_async(
                            pool,
                            "dek",
                            name,
                            kept,
                            cryptographic_parameters=ctr.to_item(),
                            old_keys=[OldKey(str(old), ctr.to_item())],
                        )
        assert server.ask(f"sent {port} {operation}", "sent") == "1"

    for script, operation in rows("agility_new_key_is_asked_for_once"):
        asyncio.run(asked(script, operation))


def test_common_agility_step_that_is_sent_once(server: Server) -> None:
    name = "python-common-sent-once"
    with connected(server) as (guard, client):
        make(guard, client, "dek", name)
        steps = guard.rotate_steps(client.version, "dek", name)
        once = []
        while asked := steps.next():
            request = asked[0].request
            if asked[0].send_once:
                once.append(type(request))
            else:
                assert isinstance(request, (LocateRequest, GetAttributesRequest))
            steps.answer(client.send_raw(request))
        assert once.count(ReKeyRequest) == 1
        assert LocateRequest not in once and GetAttributesRequest not in once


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


class Central:
    """A central server that gives the policy of its folder to `client`."""

    def __init__(self, folder: Path, server: Server) -> None:
        write(folder, version(1, "DES"))
        clients = "format: 1\nclients:\n  - cn: client\n    policies: [payments]\n"
        (folder / "clients.yaml").write_text(clients)
        self.folder, self.server = folder, server

    def start(self, **settings: Any) -> CentralServer:
        file = self.server.file
        return CentralServer(
            self.folder,
            file("server.pem"),
            file("server.key"),
            **{"ca_file": file("ca.pem"), "address": "127.0.0.1:0", **settings},
        )


def test_common_agility_central_that_looks_at_who_comes(tmp_path: Path, server: Server) -> None:
    central = Central(tmp_path, server)
    none, with_client = server.file("ca.crl"), server.file("revoked.crl")
    elsewhere = "kms.example.com"
    cases: list[tuple[dict[str, Any], bool]] = [
        (
            {
                "crl_file": none,
                "server_names": [elsewhere, "client"],
                "allow_common_name": True,
            },
            True,
        ),
        ({"server_names": ["client"]}, False),
        ({"server_names": [elsewhere]}, False),
        ({"crl_file": with_client}, False),
        ({"crl_pem": none.read_bytes()}, True),
        ({"crl_pem": with_client.read_bytes()}, False),
        ({"ca_file": None, "ca_files": [server.file("ca.pem")], "crl_files": [none]}, True),
        ({"ca_file": None, "ca_files": [server.file("ca.pem")], "crl_files": [with_client]}, False),
        ({"max_message_items": 2}, False),
    ]
    for settings, let_in in cases:
        with (
            central.start(**settings) as started,
            Store(Source.central(connection(server, started.port))) as store,
        ):
            if let_in:
                with store.guard(Mode.ENFORCE) as guard:
                    assert serial(guard) == 1
            else:
                with pytest.raises(AgilityError) as refused:
                    store.guard(Mode.ENFORCE)
                assert refused.value.status == agility.UNAVAILABLE


#: Loads a profile into the core once the library of crypto-agility is loaded, without
#: a connection of it, and says the product that a server is measured as.
MEASURED = """
from kmipkit import Item, Profile
from kmipkit.constants import Tag, Version
from kmipkit_agility import Policy
policy = Policy.from_yaml("format: 1\\nname: orders\\n")
Profile.load_text(
    "format: 1\\nproduct: Cosmian KMS\\nidentifies:\\n  vendor_identification: acme\\n"
    "  version_from: server_version\\n"
    "versions: [9.9.9]\\nsource: by hand\\nsettings: []\\n"
)
answer = Item.structure(Tag.RESPONSE_PAYLOAD, Item.text(Tag.VENDOR_IDENTIFICATION, "acme"))
measured = policy.check_answer(answer, Version.V2_1).measured
print(measured and measured.product)
"""


def test_common_agility_vendor_of_the_program() -> None:
    vendor = Options(host="kms.example.com", vendors=["Acme KMS"])
    profile = agility.Connection(
        "kms.example.com",
        certificate_file="client.pem",
        key_file="client.key",
        profile=("Common KMS", "1.0.0"),
    )
    for given, said in ((vendor, "Acme KMS"), (profile, "Common KMS")):
        with pytest.raises(AgilityError, match=said):
            Source.central(given)
    kmipkit.load_vendor(Path(__file__).parents[3] / "vendors" / "example.yaml")
    Profile.load_text(
        "format: 1\nproduct: Common KMS\nversions: [1.0.0]\nsource: by hand\nsettings: []\n"
    )
    Source.central(vendor).close()
    Source.central(profile).close()

    ran = subprocess.run(
        [sys.executable, "-c", MEASURED], capture_output=True, text=True, check=True
    )
    assert ran.stdout.strip() == "Cosmian KMS"


def test_common_agility_log_of_the_program(
    tmp_path: Path, server: Server, caplog: pytest.LogCaptureFixture
) -> None:
    central = Central(tmp_path, server)
    (tmp_path / "broken.yaml").write_text("format: 1\nname: broken\nrules: 7\n")
    kmipkit.enable_logging("warn")
    try:
        central.start().close()
    finally:
        kmipkit.disable_logging()
    told = [line for line in caplog.records if line.name == "kmipkit.agility"]
    assert any(line.levelname == "WARNING" and "broken.yaml" in line.message for line in told)
    caplog.clear()
    central.start().close()
    assert not caplog.records


class Through:
    """A transport of the program: another client carries its messages."""

    def __init__(self, client: Client) -> None:
        self.client = client

    def exchange(self, request: bytes) -> bytes:
        return self.client.exchange(request)

    def close(self) -> None:
        self.client.close()


def test_common_agility_store_with_a_client_of_the_program(tmp_path: Path, server: Server) -> None:
    told: list[Event] = []
    asked: list[Item] = []

    def hook(message: Item) -> Verdict:
        asked.append(message)
        return Send()

    def refuses(message: Item) -> Verdict:
        [item] = [field for field in message if field.tag == Tag.BATCH_ITEM]
        asked_for = item.child(Tag.OPERATION)
        is_get = asked_for is not None and asked_for.value == Operation.GET
        return Refuse("no Get today") if is_get else Send()

    def newer(guard: Guard, before: int) -> bool:
        return serial(guard) == before + 1

    def gets() -> int:
        return sum(1 for event in told if event.operation == "Get")

    central = Central(tmp_path, server)
    with central.start(every=timedelta(milliseconds=50)) as started:
        with_both = options(server, port=started.port, trace=told.append, request_hook=hook)
        plain = options(server, port=started.port)
        # The options themselves, and a function that gives a client of them.
        for given in (with_both, lambda: Client(with_both)):
            told.clear()
            asked.clear()
            with (
                Store(Source.central(given)) as store,
                store.guard(Mode.ENFORCE) as guard,
            ):
                before = serial(guard)
                assert gets() == 1
                assert len(asked) > 1
                until(lambda: any(each.listening for each in started.clients()))
                write(tmp_path, version(before + 1, "DES"))
                until(partial(newer, guard, before))

        def over(hook: RequestHook | None) -> Client:
            under = Client(plain)
            client = Client.over(Through(under), under.version)
            client.set_request_hook(hook)
            return client

        with (
            Store(Source.kmip(lambda: over(None), ["payments"])) as store,
            store.guard(Mode.ENFORCE) as guard,
        ):
            assert serial(guard) == 3
        with (
            Store(Source.kmip(lambda: over(refuses), ["payments"])) as store,
            pytest.raises(AgilityError, match="no Get today"),
        ):
            store.guard(Mode.ENFORCE)

        # To the program it is closed; and one that is closed is not taken.
        kept = Client(plain)
        with (
            Store(Source.kmip(lambda: kept, ["payments"])) as store,
            store.guard(Mode.ENFORCE) as guard,
        ):
            assert kept.closed and serial(guard) == 3
            kept.close()
            store.refresh()
        with (
            Store(Source.kmip(lambda: kept, ["payments"])) as store,
            pytest.raises(AgilityError, match="closed"),
        ):
            store.guard(Mode.ENFORCE)


def until(happened: Callable[[], bool]) -> None:
    for _ in range(1000):
        if happened():
            return
        time.sleep(0.01)
    raise AssertionError("it did not happen in 10 seconds")


def test_common_agility_defaults_by_name() -> None:
    values = {
        "every": agility.DEFAULT_EVERY,
        "ping": agility.DEFAULT_PING,
        "handshakes": agility.DEFAULT_HANDSHAKES,
        "handshakes_per_address": agility.DEFAULT_HANDSHAKES_PER_ADDRESS,
        "handshake_timeout": agility.DEFAULT_HANDSHAKE_TIMEOUT,
        "max_connections": agility.DEFAULT_MAX_CONNECTIONS,
        "max_connections_per_client": agility.DEFAULT_MAX_CONNECTIONS_PER_CLIENT,
        "max_message_size": agility.DEFAULT_MAX_MESSAGE_SIZE,
        "reconnect_shortest": agility.DEFAULT_RECONNECT[0],
        "reconnect_longest": agility.DEFAULT_RECONNECT[1],
        "shortest_interval": agility.SHORTEST_INTERVAL,
        "clients_file": agility.CLIENTS_FILE,
        "state_folder": agility.STATE_FOLDER,
        "status_file": agility.STATUS_FILE,
    }
    written = {
        name: str(value // timedelta(milliseconds=1) if isinstance(value, timedelta) else value)
        for name, value in values.items()
    }
    assert written == dict(rows("agility_defaults_by_name"))
