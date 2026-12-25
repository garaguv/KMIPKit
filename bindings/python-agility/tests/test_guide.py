"""What the guide (docs/python/agility.md) shows is what the package has:
a block marked `<!-- python-example: path#part -->` is that part of the
example, to the letter (the lines between `# [part]` and `# [/part]`, less
their indent and the blank lines at their end); every other block of Python
compiles and its names are the package's; every relative link leads to a
file that exists. The core's tests do the same for its pages, and leave
this one to the package."""

from __future__ import annotations

import ast
import builtins
import re
import textwrap

import kmipkit_agility

from .conftest import ROOT

PAGE = ROOT / "docs" / "python" / "agility.md"
BLOCK = re.compile(r"(?:^<!-- (python-example): (\S+) -->\n)?^```(\w*)\n(.*?)^```$", re.M | re.S)


def blocks() -> list[tuple[str | None, str, str]]:
    """Each block of the page: its mark, its language, its text."""
    text = PAGE.read_text().replace("\r\n", "\n")
    return [(found[2] or None, found[3], found[4]) for found in BLOCK.finditer(text)]


def part(path: str, name: str) -> str:
    lines = (ROOT / path).read_text().splitlines()
    starts = [index for index, line in enumerate(lines) if line.strip() == f"# [{name}]"]
    ends = [index for index, line in enumerate(lines) if line.strip() == f"# [/{name}]"]
    assert len(starts) == 1 and len(ends) == 1, f"{path} has no part {name}"
    return textwrap.dedent("\n".join(lines[starts[0] + 1 : ends[0]])).rstrip("\n") + "\n"


def test_the_examples_shown_are_the_examples() -> None:
    shown = [(mark, text) for mark, _, text in blocks() if mark is not None]
    assert len(shown) >= 6
    for mark, text in shown:
        path, name = mark.split("#")
        assert text == part(path, name), f"{PAGE.name}: {mark} is not the example"


def test_the_python_of_the_page_compiles_and_names_the_package() -> None:
    fragments = [text for mark, language, text in blocks() if language == "python" and mark is None]
    assert len(fragments) >= 2
    for text in fragments:
        ast.parse(text)
    names = set(kmipkit_agility.__all__)
    page = PAGE.read_text()
    for name in re.findall(r"`([A-Z][A-Za-z]+)`", page):
        if name in {"Refused", "KmipError", "CreateRequest", "CreateKeyPairRequest"}:
            continue  # The core's.
        if name in {"Client", "Pool", "AsyncPool", "Item", "Options"} or hasattr(builtins, name):
            continue  # The core's too, and Python's.
        if name.isupper():
            continue
        assert name in names, f"{PAGE.name} names {name}, which the package does not have"


def test_every_link_leads_somewhere() -> None:
    for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", PAGE.read_text()):
        if "://" not in target:
            assert (PAGE.parent / target).resolve().exists(), f"{PAGE.name} links to {target}"


def test_the_page_names_everything_the_package_has() -> None:
    page = PAGE.read_text()
    missing = [name for name in kmipkit_agility.__all__ if name not in page and not name.isupper()]
    assert not missing, f"not in {PAGE.name}: {missing}"
