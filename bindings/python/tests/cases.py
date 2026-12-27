"""The data of the common tests (tests/common/cases.txt)."""

from __future__ import annotations

from pathlib import Path

LIST = Path(__file__).parents[3] / "tests" / "common" / "cases.txt"


def unhex(digits: str) -> bytes:
    """The bytes that a line has in hexadecimal; `-` is none."""
    return bytes.fromhex("" if digits == "-" else digits)


def rows(name: str) -> list[list[str]]:
    """The fields of each `data` line of the case `name`."""
    lines = LIST.read_text(encoding="utf-8").splitlines()
    found = []
    for line in lines[lines.index(f"case {name}") + 1 :]:
        if line.startswith("case "):
            break
        if line.startswith("data "):
            found.append(line.split(" ")[1:])
    assert found, f"no data of {name}"
    return found
