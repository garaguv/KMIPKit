"""What the tests share: the C library, and the servers of the Rust tests.

The library is the one `KMIPKIT_LIBRARY` names or, if it names none, the one
`cargo build -p kmipkit-ffi` leaves in `target/debug` of the repository; the
test server is the program `KMIPKIT_TEST_SERVER` names, or the one cargo
builds.
The servers are the fake KMIP servers of the Rust tests
(`crates/kmipkit/tests`) on loopback ports, run by the workspace program
`kmipkit-test-server` (`crates/kmipkit-test-server`), which the tests of every
binding share. Without cargo, the tests that need them are skipped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _library_name() -> str:
    if sys.platform == "win32":
        return "kmipkit_c.dll"
    if sys.platform == "darwin":
        return "libkmipkit_c.dylib"
    return "libkmipkit_c.so"


def _cargo() -> str | None:
    return shutil.which("cargo")


def pytest_configure(config: pytest.Config) -> None:
    """Points the binding at the library before any test imports it."""
    del config
    if os.environ.get("KMIPKIT_LIBRARY"):
        return
    cargo = _cargo()
    if cargo is not None:
        subprocess.run([cargo, "build", "-p", "kmipkit-ffi", "--quiet"], cwd=ROOT, check=True)
    library = ROOT / "target" / "debug" / _library_name()
    if library.exists():
        os.environ["KMIPKIT_LIBRARY"] = str(library)


@dataclass
class Servers:
    """The servers of a test run and the files to connect to them with."""

    tls_port: int
    https_port: int
    #: The server that answers each JSON or XML request straight over TLS
    #: with a failure whose message is the request as it arrived (KMIP 2.1
    #: only, Discover Versions included): what the tests of the settings
    #: read to see what the client wrote.
    echo_port: int
    #: The server that answers every request over TLS (KMIP 2.1), in the
    #: request's encoding, with a message that cannot be read: what the
    #: tests of `keep_unread_answer` read.
    unreadable_port: int
    #: The server over TLS (KMIP 2.1) whose answers name another object
    #: than their request did (`id` comes back as `id-other`; Create and
    #: Register are answered as they are): what the tests of
    #: `identifier_check` send to.
    other_identifier_port: int
    ca: Path
    certificate: Path
    key: Path
    server_certificate: Path
    server_key: Path
    process: subprocess.Popen[str]
    #: Servers like the TLS one whose answer to *Query Server Information*
    #: says which product they are, by what they say (`IDENTITIES`): what
    #: the tests of detecting a server's profile ask.
    identity_ports: dict[str, int] = field(default_factory=dict)

    def stored(self) -> int:
        """How many objects the TLS server holds."""
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write("stored\n")
        self.process.stdin.flush()
        stored, count = self.process.stdout.readline().split()
        assert stored == "stored"
        return int(count)

    def _ask(self, line: str) -> str:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(line + "\n")
        self.process.stdin.flush()
        return self.process.stdout.readline().rstrip("\n")

    def probe(self, words: str) -> tuple[int, int]:
        """Starts a server that departs from KMIP as `words` say (the line
        `server` of a scenario of the probe): its TLS and HTTPS ports."""
        started, tls, https = self._ask(f"probe {words}").split()
        assert started == "probe"
        return int(tls), int(https)

    def posts(self, port: int, what: str) -> str:
        """What the listener over HTTPS at `port` answers to what `what` says."""
        said, answers = self._ask(f"posts {port} {what}").split(" ", 1)
        assert said == "posts"
        return answers.strip()

    def state(self, tls_port: int) -> str:
        """What one of those servers holds: `untouched`, how many objects
        can be used, how many records of destroyed ones, what was asked."""
        answer = self._ask(f"state {tls_port}")
        assert answer.startswith("state ")
        return answer.removeprefix("state ")

    def post_quantum(self) -> tuple[int, int]:
        """The port of the server of KMIP 3.0 that does ML-DSA and ML-KEM for
        real, started if it was not, and how many objects it holds; the port
        is 0 if the program `openssl` of this machine cannot."""
        started, port, stored = self._ask("post-quantum").split()
        assert started == "post-quantum"
        return int(port), int(stored)

    def signing(self) -> tuple[int, int]:
        """The port of the server whose key pairs and signatures are real,
        started if it was not, and how many objects it holds."""
        started, port, stored = self._ask("signing").split()
        assert started == "signing"
        return int(port), int(stored)

    def another(self, kind: str) -> int:
        """The port of a new server of the kind of that command."""
        return int(self._ask(kind).removeprefix(f"{kind} "))

    def envelope(self) -> int:
        """The port of a new server that has the KMS key of
        docs/envelope/vectors/suite-2, and encrypts with it for real."""
        return int(self._ask("envelope").removeprefix("envelope "))

    def wraps(self, how: str) -> int:
        """The port of a new server that wraps keys as `how` says, and writes
        `wrapping-key.pem`, the public key of a cloud, beside the certificates."""
        return int(self._ask(f"wraps {how}").removeprefix("wraps "))

    def script(self, script: str) -> int:
        """The port of a new server that fails as `script` says, and writes
        `wrapping-key.pem` too."""
        return int(self._ask(f"script {script}").removeprefix("script "))

    def sent(self, port: int, operation: str) -> int:
        """How many requests of `operation` that server was sent."""
        return int(self._ask(f"sent {port} {operation}").removeprefix("sent "))

    def shortcuts(self, words: str) -> int:
        """The port of a new server with what the calls that programs use most need,
        done as `words` say."""
        return int(self._ask(f"shortcuts {words}").removeprefix("shortcuts "))

    def opens(self, port: int, cloud: str, key: str, wrapped: bytes) -> str:
        """Whether `cloud` finds the key `key` of that server in `wrapped`, and
        how many objects it holds: `opens yes 1`."""
        return self._ask(f"opens {port} {cloud} {key} {wrapped.hex()}")

    def transfer(self, how: str) -> tuple[int, int]:
        """The ports of a new source, with objects to move, and of a new
        target that has *Import* (`import`) or not (`register`)."""
        started, source, target = self._ask(f"transfer {how}").split()
        assert started == "transfer"
        return int(source), int(target)

    def holds(self, port: int) -> int:
        """How many objects one of those two holds."""
        return int(self._ask(f"holds {port}").removeprefix("holds "))

    def replay(self, directory: Path) -> None:
        """Writes in `directory` the `profile.yaml` and the `report.md` the
        Rust library gives for the transcript of Cosmian KMS."""
        assert self._ask(f"replay {directory}") == "replayed"


def test_server() -> Path:
    """The program of the test servers: the one `KMIPKIT_TEST_SERVER` names,
    or the one cargo builds. Skips the test without either."""
    given = os.environ.get("KMIPKIT_TEST_SERVER")
    if given:
        return Path(given)
    cargo = _cargo()
    if cargo is None:
        pytest.skip("cargo is needed to build the test servers")
    subprocess.run(
        [cargo, "build", "--quiet", "--locked", "-p", "kmipkit-test-server"], cwd=ROOT, check=True
    )
    name = "kmipkit-test-server" + (".exe" if sys.platform == "win32" else "")
    return ROOT / "target" / "debug" / name


#: What the servers of `Servers.identity_ports` say they are, as
#: `kmipkit-test-server --identity` takes it: a known product at a known
#: version, the same at a version no profile was prepared for, a product no
#: profile identifies, and the product of the example profile
#: (`PROFILE_FILE`), which the tests load.
IDENTITIES = (
    "cosmian|Cosmian KMS|5.30.0",
    "cosmian|Cosmian KMS|5.31.0",
    "acme|Acme KMS|1.0.0",
    "example|Example KMS|1.2.0",
)

#: The example profile of the Rust tests: Example KMS 1.2.0, which writes
#: masks as numbers and enumeration values in hexadecimal.
PROFILE_FILE = ROOT / "crates" / "kmipkit" / "tests" / "profile-files" / "example-kms.yaml"


@pytest.fixture(scope="session")
def servers(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Servers]:
    program = test_server()
    directory = tmp_path_factory.mktemp("servers")
    process = subprocess.Popen(
        [
            str(program),
            str(directory),
            "--echo",
            "--unreadable",
            "--other-identifier",
            *(argument for identity in IDENTITIES for argument in ("--identity", identity)),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdout is not None
    ready, tls_port, https_port = process.stdout.readline().split()
    assert ready == "ready"
    echo, echo_port = process.stdout.readline().split()
    assert echo == "echo"
    unreadable, unreadable_port = process.stdout.readline().split()
    assert unreadable == "unreadable"
    other, other_port = process.stdout.readline().split()
    assert other == "other-identifier"
    identity_ports = {}
    for identity in IDENTITIES:
        said, port = process.stdout.readline().split()
        assert said == "identity"
        identity_ports[identity] = int(port)
    try:
        yield Servers(
            int(tls_port),
            int(https_port),
            int(echo_port),
            int(unreadable_port),
            int(other_port),
            directory / "ca.pem",
            directory / "client.pem",
            directory / "client.key",
            directory / "server.pem",
            directory / "server.key",
            process,
            identity_ports,
        )
    finally:
        assert process.stdin is not None
        process.stdin.close()
        process.wait(timeout=30)
        assert process.stdout is not None
        process.stdout.close()
