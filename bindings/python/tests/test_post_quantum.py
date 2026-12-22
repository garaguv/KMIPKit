"""Post-quantum keys end to end (docs/post-quantum.md): the example, against the
server of the tests that does ML-DSA and ML-KEM for real."""

from __future__ import annotations

import pytest

from .conftest import ROOT, Servers
from .test_docs import environment, run


def test_the_example(servers: Servers) -> None:
    port, _ = servers.post_quantum()
    if port == 0:
        pytest.skip("the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)")
    page = (ROOT / "docs" / "post-quantum.md").read_text(encoding="utf-8")
    shown = page.split("<!-- output: post_quantum -->\n```text\n")[1].split("```")[0]
    env = environment(servers.ca.parent, port)
    assert run(["examples/post_quantum.py"], env) == shown
    assert servers.post_quantum() == (port, 0), "it leaves nothing"
