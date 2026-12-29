"""The key of a tape (docs/tape.md), made and found by the example. What the
functions give is in test_common_cases.py."""

from __future__ import annotations

from .conftest import Servers
from .test_docs import environment, run


def test_the_example(servers: Servers) -> None:
    printed = run(["examples/tape_key.py"], environment(servers.ca.parent, servers.tls_port))
    assert "found the key of the tape: 256 bits" in printed
