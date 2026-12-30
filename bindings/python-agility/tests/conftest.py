"""What the tests share: both C libraries, and the fake server of the core's
tests (`kmipkit-test-server`), started once.

The libraries are those `KMIPKIT_LIBRARY` and `KMIPKIT_AGILITY_LIBRARY`
name or, if they name none, those `cargo build` leaves in `target/debug`;
the server is the program `KMIPKIT_TEST_SERVER` names, or the one cargo
builds.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DEBUG = ROOT / "target" / "debug"


def _library(name: str) -> str:
    if sys.platform == "win32":
        return f"{name}.dll"
    return f"lib{name}.dylib" if sys.platform == "darwin" else f"lib{name}.so"


def pytest_configure(config: pytest.Config) -> None:
    """Points both packages at their libraries before any test imports them."""
    del config
    cargo = shutil.which("cargo")
    wanted = {"KMIPKIT_LIBRARY": "kmipkit_c", "KMIPKIT_AGILITY_LIBRARY": "kmipkit_agility_c"}
    if cargo is not None and not all(os.environ.get(variable) for variable in wanted):
        subprocess.run(
            [cargo, "build", "--quiet", "-p", "kmipkit-ffi", "-p", "kmipkit-agility-ffi"],
            cwd=ROOT,
            check=True,
        )
    for variable, name in wanted.items():
        if not os.environ.get(variable) and (DEBUG / _library(name)).exists():
            os.environ[variable] = str(DEBUG / _library(name))


@dataclass
class Server:
    """The fake server, and the files to connect to it with."""

    port: int
    folder: Path
    #: Another one, which makes key pairs, signs, and authenticates what it encrypts.
    pairs: int
    #: The same, but it does not keep the output of one request for another of
    #: its message, as Cosmian KMS.
    forgets: int
    process: subprocess.Popen[str]
    #: The port of another one, over HTTPS.
    https: int

    def file(self, name: str) -> Path:
        """One of its files: ca.pem, client.pem, client.key, server.pem, server.key."""
        return self.folder / name

    def certificates(self) -> int:
        """The port of a server that is an authority, a new one each time: two
        certificates it signed, the first of which ends in 10 days, and one
        that cannot be read."""
        return self.another("certificates")

    def another(self, kind: str) -> int:
        """The port of a new server of `kind`."""
        return int(self.ask(kind, kind))

    def ask(self, line: str, answer: str) -> str:
        """What the server answers to `line`, after the word `answer`."""
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        said = self.process.stdout.readline().rstrip("\n")
        assert said.startswith(answer + " "), said
        return said.removeprefix(answer + " ")


@pytest.fixture(scope="session")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Server]:
    given = os.environ.get("KMIPKIT_TEST_SERVER")
    if given:
        program = Path(given)
    else:
        cargo = shutil.which("cargo")
        if cargo is None:
            pytest.skip("cargo is needed to build the test server")
        subprocess.run(
            [cargo, "build", "--quiet", "--locked", "-p", "kmipkit-test-server"],
            cwd=ROOT,
            check=True,
        )
        program = DEBUG / ("kmipkit-test-server" + (".exe" if sys.platform == "win32" else ""))
    folder = tmp_path_factory.mktemp("server")
    process = subprocess.Popen(
        [str(program), str(folder), "--identity", "a vendor||", "--forgets-output"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    ready, tls, https = process.stdout.readline().split()
    assert ready == "ready"
    pairs = int(process.stdout.readline().removeprefix("identity "))
    forgets = int(process.stdout.readline().removeprefix("forgets-output "))
    try:
        yield Server(int(tls), folder, pairs, forgets, process, int(https))
    finally:
        assert process.stdin is not None
        process.stdin.close()
        process.wait(timeout=30)
        process.stdout.close()
