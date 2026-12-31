"""The Python of the documentation is true: what the guide (docs/python.md,
the pages of docs/python/, with those of each operation) and the READMEs of
the package, its examples and the battery show is checked here, the
counterpart of `cargo xtask doc-examples` for Rust and of
crates/kmipkit-ffi/tests/c.rs for C.

A block of those documents is one of four things:

- **A fragment**: a ```` ```python ```` block with no marker. It must
  compile, and it is type-checked with mypy as a module of its own. The
  names it uses without making them (`client`, `key`...) are declared for it
  from the table `GIVEN`; any other is an error.
- **A program, or a part of one**: a block after the line
  `<!-- python-example: path/from/the/root.py -->` is that file, to the
  letter; with `#name` after the path, it is the lines of the file between
  `# [name]` and `# [/name]`, without their common indentation. The files
  are the examples and tests/guide.py, which mypy checks with the package.
- **What a program printed**: a ```` ```text ```` block after the line
  `<!-- python-output: name -->` is what `examples/name.py` printed when it
  ran against the test servers (the listener is sent a *Put* and a
  *Notify*; `profiles` is given the TLS server and the HTTPS one, as two
  servers); `guide#part` is what that part of tests/guide.py printed. Only
  on Linux: the messages of the system and of OpenSSL are its.
- **A command**: in a ```` ```bash ```` block, every path of the repository
  it names exists.

And the guide names every public name of the package, its list of operations
has every operation, and every operation has its page.

`KMIPKIT_WRITE_DOCS=1 pytest tests/test_docs.py` writes the programs and
their output into the documents instead of failing when they differ.
"""

from __future__ import annotations

import ast
import builtins
import dataclasses
import enum
import importlib
import inspect
import os
import re
import shutil
import subprocess
import sys
import textwrap
import types
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

import kmipkit
from kmipkit import (
    Client,
    KeyBlock,
    Options,
    SecretData,
    constants,
    errors,
    operations,
    vendors,
)
from kmipkit._attributes import StandardAttributes
from kmipkit._removed import Removed

from .conftest import ROOT, Servers
from .conftest import test_server as server_program

PYTHON = ROOT / "bindings" / "python"
# docs/python/agility.md is the page of another package, kmipkit-agility:
# its own tests read it.
GUIDE = [
    ROOT / "docs" / "python.md",
    *sorted(
        page
        for page in (ROOT / "docs" / "python").rglob("*.md")
        if page.name != "agility.md" or page.parent.name != "python"
    ),
]
READMES = [
    PYTHON / "README.md",
    PYTHON / "examples" / "README.md",
    ROOT / "verifications" / "python" / "README.md",
]
DOCUMENTS = GUIDE + READMES
WRITE = bool(os.environ.get("KMIPKIT_WRITE_DOCS"))

FENCE = re.compile(r"^(\s*)(```+|~~~+)\s*([\w+-]*)\s*$")
MARKER = re.compile(r"^\s*<!--\s*(python-example|python-output):\s*(\S+)\s*-->\s*$")

# The names a fragment may use without making them, and their types.
GIVEN = {
    "client": "kmipkit.Client",
    "pool": "kmipkit.Pool",
    "async_pool": "kmipkit.AsyncPool",
    "options": "kmipkit.Options",
    "key": "str",
    "public_key": "str",
    "private_key": "str",
    "wrapping_key": "str",
    "data": "bytes",
    "ciphertext": "bytes",
    "signature": "bytes",
    "certificate_request": "bytes",
    "handler": "kmipkit.Handler",
}


def read(path: Path) -> str:
    """A file's text, whatever its line endings."""
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


@dataclasses.dataclass
class Block:
    document: Path
    line: int  # of the opening fence, from 1
    language: str
    body: str
    marker: tuple[str, str] | None
    start: int  # the index of the first line of the body
    end: int  # the index of the closing fence

    @property
    def name(self) -> str:
        return f"{self.document.relative_to(ROOT).as_posix()}:{self.line}"


def blocks_of(text: str, document: Path = ROOT) -> list[Block]:
    """The fenced blocks of a Markdown text, each with the marker of the
    line before it, if it has one."""
    lines = text.split("\n")
    found = []
    index = 0
    while index < len(lines):
        opening = FENCE.match(lines[index])
        if opening is None:
            index += 1
            continue
        indent, fence, language = opening.groups()
        end = index + 1
        while end < len(lines) and lines[end].strip() != fence:
            end += 1
        body = "\n".join(line[len(indent) :] for line in lines[index + 1 : end])
        previous = lines[index - 1] if index else ""
        marked = MARKER.match(previous)
        found.append(
            Block(
                document,
                index + 1,
                language,
                body + "\n" if end > index + 1 else "",
                (marked.group(1), marked.group(2)) if marked else None,
                index + 1,
                end,
            )
        )
        index = end + 1
    return found


def all_blocks() -> list[Block]:
    return [block for document in DOCUMENTS for block in blocks_of(read(document), document)]


def fragments() -> list[Block]:
    return [b for b in all_blocks() if b.language == "python" and b.marker is None]


def part_of(text: str, name: str, open_: str = "# [{}]", close: str = "# [/{}]") -> str | None:
    """The lines of `text` between the markers of part `name`, dedented."""
    lines = text.split("\n")
    stripped = [line.strip() for line in lines]
    try:
        start = stripped.index(open_.format(name))
        end = stripped.index(close.format(name), start)
    except ValueError:
        return None
    return textwrap.dedent("\n".join(lines[start + 1 : end])).rstrip("\n") + "\n"


def printed_part(output: str, name: str) -> str | None:
    """What part `name` of the guide program printed: the lines after `[name]`
    up to the next part's."""
    lines = output.split("\n")
    if f"[{name}]" not in lines:
        return None
    start = lines.index(f"[{name}]") + 1
    end = start
    while end < len(lines) and not re.fullmatch(r"\[[a-z0-9-]+\]", lines[end]):
        end += 1
    return "\n".join(lines[start:end]).rstrip("\n") + "\n"


def normalized(text: str) -> str:
    """What differs from one run to the next made the same: a duration, and
    every number of four digits or more (a port, a process). OpenSSL's
    source file and line are not in the library's messages."""
    text = re.sub(r"\b(after|took) [\d.]+\s*[unm]?s\b", r"\1 #", text)
    text = re.sub(r"conn=\d+ call=\d+", "conn=# call=#", text)
    text = re.sub(r"conn=\d+", "conn=#", text)
    text = re.sub(r"\d{4,}", "#", text)
    return text.rstrip("\n")


def keep(kind: str, real: Callable[[str], str | None], same: Callable[[str, str], bool]) -> int:
    """Checks every block marked `kind` against what `real` gives for its
    marker; with KMIPKIT_WRITE_DOCS, writes it instead. How many there are."""
    count = 0
    problems = []
    for document in DOCUMENTS:
        text = read(document)
        lines = text.split("\n")
        changed = False
        for block in reversed(blocks_of(text, document)):
            if block.marker is None or block.marker[0] != kind:
                continue
            count += 1
            wanted = real(block.marker[1])
            if wanted is None:
                problems.append(f"{block.name}: nothing is {block.marker[1]}")
                continue
            if same(block.body, wanted):
                continue
            if WRITE:
                lines[block.start : block.end] = wanted.rstrip("\n").split("\n")
                changed = True
            else:
                problems.append(f"{block.name}: not what {block.marker[1]} is:\n{wanted}")
        if changed:
            document.write_text("\n".join(lines), encoding="utf-8")
    assert not problems, "\n".join(problems) + "\n(KMIPKIT_WRITE_DOCS=1 writes them)"
    return count


# ---------------------------------------------------------------------------
# Fragments
# ---------------------------------------------------------------------------


def test_the_parser_finds_blocks_and_markers() -> None:
    text = (
        "a\n<!-- python-example: x/y.py#part -->\n```python\nold()\n```\n"
        "b\n  ```python\n  a = 1\n  ```\n<!-- python-output: y -->\n```text\n1\n```\n"
    )
    found = blocks_of(text)
    assert [b.marker for b in found] == [
        ("python-example", "x/y.py#part"),
        None,
        ("python-output", "y"),
    ]
    assert (found[1].language, found[1].body) == ("python", "a = 1\n")
    assert part_of("x\n    # [a]\n    1\n      2\n    # [/a]\n", "a") == "1\n  2\n"
    assert part_of("# [a]\n1\n", "b") is None
    assert printed_part("[a]\n1\n[b]\n2\n3\n", "b") == "2\n3\n"
    assert normalized("port 40312, 32 bytes, after 1.5ms") == "port #, 32 bytes, after #"


def test_there_are_fragments() -> None:
    assert len(fragments()) >= 30


@pytest.mark.parametrize("block", fragments(), ids=[b.name for b in fragments()])
def test_fragment_compiles(block: Block) -> None:
    compile(block.body, block.name, "exec")


def given_names(code: str) -> list[str]:
    """The names a fragment uses and does not make."""
    tree = ast.parse(code)
    made = set(dir(builtins))
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            (used if isinstance(node.ctx, ast.Load) else made).add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            made.add(node.name)
        elif isinstance(node, ast.arg):
            made.add(node.arg)
        elif isinstance(node, ast.alias):
            made.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, ast.ExceptHandler) and node.name:
            made.add(node.name)
    return sorted(used - made)


def test_fragments_type_check(tmp_path: Path) -> None:
    mypy = shutil.which("mypy") or str(Path(sys.executable).parent / "mypy")
    if not Path(mypy).exists():
        pytest.skip("mypy is not installed")
    names = {}
    unknown = []
    for number, block in enumerate(fragments()):
        prelude = ["import kmipkit"]
        for name in given_names(block.body):
            if name not in GIVEN:
                unknown.append(f"{block.name}: `{name}` is used and not made")
                continue
            prelude.append(f"{name}: {GIVEN[name]}")
        module = f"fragment_{number}"
        names[module] = block.name
        (tmp_path / f"{module}.py").write_text(
            "\n".join(prelude) + "\n# ---\n" + block.body, encoding="utf-8"
        )
    assert not unknown, "\n".join(unknown)
    result = subprocess.run(
        [mypy, "--no-error-summary", "--check-untyped-defs", "--python-version", "3.11", "."],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    said = result.stdout + result.stderr
    for module, name in names.items():
        said = said.replace(f"{module}.py", name)
    assert result.returncode == 0, said


# ---------------------------------------------------------------------------
# Programs, and what they print
# ---------------------------------------------------------------------------


def shown_file(marker: str) -> str | None:
    path, _, name = marker.partition("#")
    file = ROOT / path
    if not file.is_file():
        return None
    text = read(file)
    return part_of(text, name) if name else text


def test_the_programs_shown_are_the_files() -> None:
    count = keep("python-example", shown_file, lambda said, real: said == real)
    assert count >= 20


@contextmanager
def own_servers(tmp_path: Path) -> Iterator[tuple[Path, int, int, int]]:
    """A test server of its own: the certificates, the TLS port, the HTTPS
    port, and the port of the server whose answers cannot be read."""
    process = subprocess.Popen(
        [str(server_program()), str(tmp_path), "--unreadable"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert process.stdin is not None and process.stdout is not None
    try:
        ready, tls, https = process.stdout.readline().split()
        assert ready == "ready"
        unreadable, unreadable_port = process.stdout.readline().split()
        assert unreadable == "unreadable"
        yield tmp_path, int(tls), int(https), int(unreadable_port)
        process.stdin.write("stored\n")
        process.stdin.flush()
        assert process.stdout.readline().split() == ["stored", "0"], "objects left behind"
    finally:
        process.stdin.close()
        process.wait(timeout=30)
        process.stdout.close()


def environment(certificates: Path, port: int) -> dict[str, str]:
    return dict(
        os.environ,
        KMIP_HOST="localhost",
        KMIP_PORT=str(port),
        KMIP_CA=str(certificates / "ca.pem"),
        KMIP_CERT=str(certificates / "client.pem"),
        KMIP_KEY=str(certificates / "client.key"),
        PYTHONIOENCODING="utf-8",
    )


def run(arguments: list[str], env: dict[str, str]) -> str:
    result = subprocess.run(
        [sys.executable, *arguments],
        cwd=PYTHON,
        # What it prints is read as UTF-8, whatever the console of the system is.
        env={**env, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.replace("\r\n", "\n")


def test_the_example_listener_refuses_an_empty_name(servers: Servers) -> None:
    folder = servers.ca.parent
    env = dict(
        os.environ,
        KMIP_LISTEN="127.0.0.1:0",
        KMIP_CERT=str(folder / "server.pem"),
        KMIP_KEY=str(folder / "server.key"),
        KMIP_CA=str(folder / "ca.pem"),
        KMIP_SERVER_NAME="",
    )
    result = subprocess.run(
        [sys.executable, "examples/listener.py"],
        cwd=PYTHON,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )
    assert result.returncode != 0
    assert "a server name of the listener is empty" in result.stdout + result.stderr


def run_listener(certificates: Path) -> str:
    """Runs examples/listener.py, sends it a *Put* and a *Notify* as a server
    would (with this package's own client), and gives what it printed."""
    from kmipkit import Attributes, Client, Item, Options
    from kmipkit.constants import CryptographicAlgorithm, KeyFormatType, PutFunction, Tag, Version

    env = dict(
        os.environ,
        KMIP_LISTEN="127.0.0.1:0",
        # The certificate of the tests that is for `localhost`.
        KMIP_CERT=str(certificates / "server.pem"),
        KMIP_KEY=str(certificates / "server.key"),
        KMIP_CA=str(certificates / "ca.pem"),
        PYTHONIOENCODING="utf-8",
    )
    listener = subprocess.Popen(
        [sys.executable, "examples/listener.py"],
        cwd=PYTHON,
        env={**env, "PYTHONIOENCODING": "utf-8"},
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert listener.stdout is not None
    printed = []
    try:
        printed.append(listener.stdout.readline())
        # The system gives it a port, which it says.
        said = re.search(r"\(port (\d+)\)", printed[0])
        assert said is not None, printed
        key = Item.structure(
            Tag.SYMMETRIC_KEY,
            Item.structure(
                Tag.KEY_BLOCK,
                Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
                Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, bytes([7] * 32))),
                Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
                Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
            ),
        )
        server = Options(
            host="localhost",
            port=int(said[1]),
            ca_file=certificates / "ca.pem",
            certificate_file=certificates / "client.pem",
            key_file=certificates / "client.key",
            version=Version.V2_1,
            timeout_ms=10_000,
        )
        with Client(server) as client:
            client.put(unique_identifier="key-1", put_function=PutFunction.NEW, object=key)
            client.notify(
                unique_identifier="key-1",
                attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
                deleted_attributes=[Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.NAME)],
            )
        while not printed[-1].startswith("the connection ended"):
            line = listener.stdout.readline()
            assert line, "".join(printed)
            printed.append(line)
    finally:
        # It listens until it is stopped.
        listener.kill()
        listener.wait(timeout=30)
        listener.stdout.close()
    return "".join(printed).replace("\r\n", "\n")


def test_the_secret_to_copy_refuses_an_empty_one(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.syspath_prepend(str(PYTHON / "examples"))
    secret = importlib.import_module("config_secret").secret
    options = Options(
        host="localhost",
        port=servers.tls_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        # The test server answers Get Attributes as Cosmian KMS does.
        profile=kmipkit.Profile.find("Cosmian KMS", "5.30.0"),
    )
    with Client(options) as client:
        for value, refused in ((b"", "it is empty"), (b"\xff", "it is not text in UTF-8")):
            block = KeyBlock(constants.KeyFormatType.OPAQUE, value)
            password = SecretData(constants.SecretDataType.PASSWORD, block).to_item()
            identifier = str(client.register(password).unique_identifier)
            with pytest.raises(ValueError, match=refused):
                secret(client, identifier)
            # Other tests count what the server has.
            client.destroy(identifier)
    # The first alone, and how many there are.
    located = types.SimpleNamespace(unique_identifiers=["one"], located_items=2)
    alone = types.SimpleNamespace(locate=lambda name: located)
    with pytest.raises(LookupError, match="the KMS has 2 objects with that name"):
        secret(alone, "name=two")


def test_the_programs_run_and_print_what_the_guide_shows(tmp_path: Path) -> None:
    printed: dict[str, str] = {}
    # A server of its own for each: the first object of each is `fake-1`.
    for name in ("quickstart", "batch", "reencrypt"):
        with own_servers(tmp_path / name) as (certificates, tls, _https, _unreadable):
            printed[name] = run([f"examples/{name}.py"], environment(certificates, tls))
    # The test server answers Get Attributes as Cosmian KMS does.
    with own_servers(tmp_path / "secret") as (certificates, tls, _https, _unreadable):
        cosmian = {**environment(certificates, tls), "KMIP_PROFILE": "Cosmian KMS 5.30.0"}
        said = run(["examples/config_secret.py"], cosmian)
        assert "a password of 13 characters" in said and "correct horse" not in said, said
        assert "the program would not start: the KMS has 0 objects" in said, said
    # Two servers, the second (HTTPS, JSON) with the profile of Cosmian KMS.
    with own_servers(tmp_path / "profiles") as (certificates, tls, https, _unreadable):
        two = {**environment(certificates, tls), "KMIP_PROFILE_PORT": str(https)}
        printed["profiles"] = run(["examples/profiles.py"], {**two, "KMIP_PROFILE_HTTPS": "1"})
    with own_servers(tmp_path / "listener") as (certificates, _tls, _https, _unreadable):
        printed["listener"] = run_listener(certificates)
    with own_servers(tmp_path / "guide") as (certificates, tls, https, unreadable):
        guide = run(
            ["tests/guide.py", str(certificates), str(tls), str(https)],
            {**os.environ, "KMIP_UNREADABLE_PORT": str(unreadable)},
        )

    def real(marker: str) -> str | None:
        program, _, name = marker.partition("#")
        if program == "guide":
            return printed_part(guide, name)
        return printed.get(program)

    if sys.platform != "linux":
        # The programs ran; what they print names what Linux and its OpenSSL say.
        return

    def same(said: str, now: str) -> bool:
        if normalized(said) == normalized(now):
            return True
        # Which of the two sides ends first decides what a client without a
        # certificate is told: the page shows one of the two and says so.
        return "certificate required" in said and now.startswith("KMIPKit: the ")

    count = keep("python-output", real, same)
    assert count >= 20


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

PATH = re.compile(r"(?<![\w$/.-])((?:\.\./)*[\w.-]+(?:/[\w.-]+)+\.(?:py|md|toml|rs|c|h|pem))\b")


def test_the_commands_name_files_that_exist() -> None:
    problems = []
    for block in all_blocks():
        if block.language not in ("bash", "sh", "console"):
            continue
        for path in PATH.findall(block.body):
            places = [ROOT, PYTHON, ROOT / "verifications" / "python", block.document.parent]
            if not any((place / path).exists() for place in places):
                problems.append(f"{block.name}: {path}")
    assert not problems, "\n".join(problems)


# ---------------------------------------------------------------------------
# What the guide names
# ---------------------------------------------------------------------------

# The enumerations of the library itself (kmipkit.h), whose every member the
# guide names as `Class.MEMBER`.
LIBRARY_ENUMERATIONS = [
    constants.Status,
    constants.Encoding,
    constants.Version,
    constants.EventKind,
    constants.ServeEnd,
    constants.ExtensionNames,
    constants.EnumerationNames,
    constants.UnreadableAttributes,
    constants.TagNames,
    constants.MaskNames,
    constants.JsonNumbers,
    constants.JsonDateTimes,
    constants.StructureTypes,
    constants.XmlNamespace,
    constants.TextReading,
    constants.Negotiation,
    constants.Connection,
    constants.TlsVersion,
    constants.IdKind,
    constants.DataKind,
    constants.VersionFrom,
    constants.ProbeTransport,
    constants.ProbeExit,
    constants.ProbeOutcome,
    constants.ProbeRemains,
]

# One section of the guide says how all of them are named.
GENERATED_METHODS = (
    operations.Operations,
    operations.AsyncOperations,
    operations.BatchOperations,
    StandardAttributes,
)


def public_names() -> set[str]:
    names = set(kmipkit.__all__) | {"in_python", "REQUESTS"} | set(vendors.__all__)
    names |= {"PRODUCT", "TAG_EXTENSION_FIRST", "TAG_EXTENSION_LAST", "ENUMERATION_EXTENSION_FIRST"}
    for name in kmipkit.__all__:
        value = getattr(kmipkit, name)
        if not inspect.isclass(value):
            continue
        for cls in value.__mro__:
            if not cls.__module__.startswith("kmipkit") or cls in GENERATED_METHODS:
                continue
            its = vars(cls).items()
            names |= {n for n, it in its if not n.startswith("_") and not isinstance(it, Removed)}
            names |= {n for n in getattr(cls, "__annotations__", {}) if not n.startswith("_")}
    for name in constants.__all__:
        value = getattr(constants, name)
        if inspect.isclass(value) and issubclass(value, enum.Enum):
            names.add(name)
    names -= {"OPERATION"}  # a class variable of every request, named by operations.md
    return names


def guide_text() -> str:
    return "\n".join(read(page) for page in GUIDE)


def test_the_guide_names_everything_the_package_has() -> None:
    text = guide_text()
    missing = sorted(name for name in public_names() if not re.search(rf"\b{name}\b", text))
    for enumeration in LIBRARY_ENUMERATIONS:
        for member in enumeration:
            if f"{enumeration.__name__}.{member.name}" not in text:
                missing.append(f"{enumeration.__name__}.{member.name}")
    assert not missing, "not in docs/python.md or docs/python/: " + ", ".join(missing)


def test_the_reference_names_every_operation() -> None:
    reference = ROOT / "docs" / "python" / "operations.md"
    pages = {page: read(page) for page in (ROOT / "docs" / "python" / "operations").rglob("*.md")}
    text = read(reference)
    linked = [
        pages[page]
        for page in pages
        if f"({page.relative_to(reference.parent).as_posix()})" in text
    ]
    assert len(linked) == len(pages), "docs/python/operations.md does not link every page"
    missing = []
    for request in operations.REQUESTS.values():
        stem = request.__name__.removesuffix("Request")
        method = next(
            name
            for name, function in vars(operations.Operations).items()
            if getattr(function, "__annotations__", {}).get("return") == f"{stem}Response"
        )
        names = (f"`{stem}Request`", f"`{stem}Response`")
        if not any(all(name in page for name in names) for page in linked):
            missing.append(stem)
        elif method not in ("put", "notify") and f"`client.{method}`" not in text:
            missing.append(f"client.{method}")  # those two are the server's
    assert not missing, "not in docs/python/operations.md: " + ", ".join(missing)


def test_errors_are_documented_with_their_kind() -> None:
    text = read(ROOT / "docs" / "python" / "errors.md")
    for kind, cls in errors._CLASSES.items():
        assert f"`{cls.__name__}`" in text and f"`Status.{kind.name}`" in text, cls
