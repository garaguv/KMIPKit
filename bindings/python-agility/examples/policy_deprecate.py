"""Deprecating a policy, and restoring it: whoever administers the central
server writes a new version that says `deprecated: true` (`deprecate`, or
`kmipkit-agility-server deprecate`); the program stops applying it, its
recipes are gone, and the server's status says where the program stands.
Nothing is deleted: `restore` brings it back as it was.

The variables are those of central.py; the folder of the server is one of
the example's own.

    python policy_deprecate.py
"""

from __future__ import annotations

import sys
import tempfile
import time
from pathlib import Path
from queue import Queue

from _common import (
    central_folder,
    central_server,
    central_source,
    expect,
    options,
    retire,
    unique_name,
    wait_listening,
)
from kmipkit import Client, Id

from kmipkit_agility import (
    REFUSED,
    AgilityError,
    Change,
    ChangeKind,
    Guard,
    Mode,
    Store,
    deprecate,
    restore,
)


def make(client: Client, guard: Guard) -> str | Id:
    """A key as the recipe says, removed at once."""
    key = guard.create_key(client, "payments-dek", unique_name("dek")).unique_identifier
    retire(client, key)
    return key


def told(change: Change) -> None:
    print(f"the store: {change.policy} {ChangeKind(change.kind).name}")


def run(folder: Path) -> int:
    changes: Queue[Change] = Queue()
    with (
        central_server(folder) as central,
        Store(central_source(central)) as store,
        store.guard(Mode.ENFORCE) as guard,
        Client(options(guard.hook)) as client,
    ):
        store.on_change(changes.put)
        wait_listening(central)
        print(f"made {make(client, guard)} as the recipe payments-dek says")

        # [deprecate]
        # Deprecated: a new version of the file, serial raised, with
        # deprecated: true; its rules and recipes stay in it.
        print(f"{deprecate(folder, 'payments')}: deprecated")
        told(expect(changes, ChangeKind.DEPRECATED))
        try:
            make(client, guard)
            print("a recipe of a deprecated policy was used", file=sys.stderr)
            return 1
        except AgilityError as refused:
            if refused.status != REFUSED:
                raise
            print(f"refused: {refused}")
        # Where the program stands, once its answer is there.
        time.sleep(0.5)
        print("what the server knows:")
        print(central.status(), end="")

        # Restored: the next version, as it was.
        restore(folder, "payments")
        told(expect(changes, ChangeKind.APPLIED))
        print(f"made {make(client, guard)} again")
        # [/deprecate]
        return 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="kmipkit-example-deprecate") as made:
        return run(central_folder(Path(made)))


if __name__ == "__main__":
    sys.exit(main())
