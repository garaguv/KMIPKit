"""The objects of a server moved to another (docs/transfer.md), between two of
the test server."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from kmipkit import Client, ConfigurationError, Handler, InvalidArgument, transfer
from kmipkit._life import Life
from kmipkit.constants import TransferMaterial, TransferOutcome, TransferWay, Version

from .conftest import Servers
from .test_docs import environment, run
from .test_envelope import options
from .test_server import LoopBack

KEK = ("kek-source", "kek-target")


def connected(servers: Servers, port: int) -> Client:
    given = options(servers)
    given.port = port
    return Client(given)


@pytest.mark.parametrize(
    ("how", "way"), [("import", TransferWay.IMPORT), ("register", TransferWay.REGISTER)]
)
def test_the_objects_are_moved(
    servers: Servers, tmp_path: Path, how: str, way: TransferWay
) -> None:
    from_port, to_port = servers.transfer(how)
    journal = tmp_path / "old.journal"
    with connected(servers, from_port) as source, connected(servers, to_port) as target:
        everything = partial(transfer.run, everything=True, wrapping_key=KEK)
        rehearsal = everything(source, target, "old", journal, dry_run=True)
        assert rehearsal.dry_run
        assert {o.source_id: o.outcome for o in rehearsal.objects}["aes"] == (
            TransferOutcome.WOULD_MOVE
        )
        assert servers.holds(to_port) == 1
        assert not journal.exists()

        report = everything(source, target, "old", journal)
        assert (report.source, report.stopped, report.complete) == ("old", None, False)
        objects = {o.source_id: o for o in report.objects}
        aes = objects["aes"]
        assert (aes.outcome, aes.way) == (TransferOutcome.MOVED, way)
        assert aes.material == TransferMaterial.WRAPPED
        assert aes.object_type == "Symmetric Key"
        assert len(aes.compared) > 3
        assert objects["rsa-public"].material == TransferMaterial.PUBLIC
        hsm = objects["hsm-only"]
        assert (hsm.outcome, hsm.target_id, hsm.way) == (TransferOutcome.NOT_MOVED, None, None)
        assert hsm.reason is not None
        assert hsm.reason in report.text
        assert f"\r\naes,{aes.target_id},Symmetric Key," in report.csv
        assert len(json.loads(report.json)["objects"]) == len(report.objects)

        held = servers.holds(to_port)
        again = transfer.run(source, target, "old", journal, wrapping_key=KEK, only=["aes"])
        assert again.complete
        assert [o.outcome for o in again.objects] == [TransferOutcome.ALREADY_THERE]
        assert servers.holds(to_port) == held
        assert transfer.run(source, target, "old", journal, only=[]).objects == ()


def test_what_no_object_can_go_without_is_an_error(servers: Servers, tmp_path: Path) -> None:
    from_port, to_port = servers.transfer("import")
    journal = tmp_path / "old.journal"
    with connected(servers, from_port) as source, connected(servers, to_port) as target:
        with pytest.raises(ConfigurationError):
            transfer.run(source, target, "a b", journal, everything=True)
        with pytest.raises(InvalidArgument):
            transfer.run(source, source, "old", journal, everything=True)
        with pytest.raises(ConfigurationError):
            wrong = ("aes", "kek-target")
            transfer.run(source, target, "old", journal, everything=True, wrapping_key=wrong)
        with pytest.raises(TypeError, match="only"):
            transfer.run(source, target, "old", journal, only="aes")


def test_both_directions_take_the_clients_in_the_same_order(
    servers: Servers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Or two threads, each in one direction, would wait for each other."""
    from_port, to_port = servers.transfer("import")
    taken: list[Life] = []
    call = Life.call

    def noted(life: Life) -> Any:
        taken.append(life)
        return call(life)

    with connected(servers, from_port) as a, connected(servers, to_port) as b:
        monkeypatch.setattr(Life, "call", noted)
        for source, target in ((a, b), (b, a)):
            with pytest.raises(ConfigurationError):
                transfer.run(source, target, "a b", tmp_path / "old.journal", everything=True)
        monkeypatch.undo()
    assert len(set(taken)) == 2
    assert taken[:2] == taken[2:]


def test_a_transfer_in_a_callback_does_not_wait_for_the_other_client(tmp_path: Path) -> None:
    """It is refused at once, whichever client is the first to be taken."""
    calls: list[Callable[[], None]] = [lambda: None, lambda: None]

    class Calling(LoopBack):
        def __init__(self, number: int) -> None:
            super().__init__(Handler())
            self.number = number

        def exchange(self, request: bytes) -> bytes:
            calls[self.number]()
            return super().exchange(request)

    with (
        Client.over(Calling(0), Version.V2_1) as a,
        Client.over(Calling(1), Version.V2_1) as b,
    ):
        clients = (a, b)
        for inside in (0, 1):
            held, done = threading.Event(), threading.Event()
            in_time: list[bool] = []
            refused: list[str] = []

            def hold(
                held: threading.Event = held,
                done: threading.Event = done,
                in_time: list[bool] = in_time,
            ) -> None:
                held.set()
                in_time.append(done.wait(10))

            def move(done: threading.Event = done, refused: list[str] = refused) -> None:
                for source, target in ((a, b), (b, a)):
                    with pytest.raises(RuntimeError) as error:
                        transfer.run(
                            source, target, "old", tmp_path / "old.journal", everything=True
                        )
                    refused.append(str(error.value))
                done.set()

            calls[1 - inside], calls[inside] = hold, move
            other = threading.Thread(target=clients[1 - inside].query)
            other.start()
            held.wait()
            clients[inside].query()
            other.join()
            assert in_time == [True]
            assert all("already in a call" in one for one in refused)
            assert len(refused) == 2


def test_the_example(servers: Servers) -> None:
    from_port, to_port = servers.transfer("import")
    env = environment(servers.ca.parent, from_port)
    env["KMIP_TARGET_PORT"] = str(to_port)
    env["KMIP_WRAPPING_KEY"], env["KMIP_TARGET_WRAPPING_KEY"] = KEK
    printed = run(["examples/transfer_keys.py"], env)
    assert "1 would move" in printed
    assert "1 moved" in printed
    assert servers.holds(to_port) == 1
