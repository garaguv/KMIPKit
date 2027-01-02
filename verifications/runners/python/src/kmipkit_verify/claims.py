"""What a server's documentation says it supports, read from a file, so that
the report can compare it with what the checks measure. The format is
described at the top of verifications/vendors/cosmian/claims/cosmian-kms-5.30.0.claims; it is
the same file the Rust and C verifiers read.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .catalogue import TABLES, Area, Table
from .harness import version_from_label


class Claim(Enum):
    """What the documentation says about one row, for one KMIP version."""

    YES = "yes"
    NO = "no"
    NOT_APPLICABLE = "n/a"
    UNLISTED = "-"
    NOT_COVERED = "not covered"
    """The file says nothing of that KMIP version, or has no section for the
    table: nothing is compared. Never written in a file."""


class ClaimsError(Exception):
    """A claims file that is not well formed: the message says the line."""


@dataclass
class _Row:
    claims: list[Claim]
    remark: str


@dataclass
class Claims:
    product: str = ""
    """The product and version the claims are about."""
    source: str = ""
    """Where they were read."""
    versions: list[int] = field(default_factory=list)
    sources: dict[Area, str] = field(default_factory=dict)
    tables: set[Area] = field(default_factory=set)
    """The tables the file has a section for."""
    rows: dict[tuple[Area, str], _Row] = field(default_factory=dict)

    @classmethod
    def parse(cls, text: str) -> Claims:
        claims = cls()
        current: Table | None = None
        for number, raw in enumerate(text.split("\n"), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                current = claims._read_line(current, line)
            except ClaimsError as wrong:
                raise ClaimsError(f"line {number}: {wrong}") from None
        if not claims.versions:
            raise ClaimsError('no "versions:" line')
        return claims

    def _read_line(self, current: Table | None, line: str) -> Table | None:
        if line.startswith("[") and line.endswith("]"):
            key = line[1:-1].strip()
            found = next((t for t in TABLES if t.key == key), None)
            if found is None:
                raise ClaimsError(f"no table is called {key}")
            self.tables.add(found.area)
            return found
        if " = " in line:
            if current is None:
                raise ClaimsError("a row before any [table]")
            name, _, rest = line.partition(" = ")
            self._read_row(current, name, rest)
            return current
        key, colon, value = line.partition(":")
        if not colon:
            key = ""
        if key == "source":
            if current is None:
                self.source = value.strip()
            else:
                self.sources[current.area] = value.strip()
            return current
        if key == "product" and current is None:
            self.product = value.strip()
            return current
        if key == "versions" and current is None:
            for label in value.split():
                version = version_from_label(label)
                if version == 0:
                    raise ClaimsError(f"{label} is not a KMIP version")
                if len(self.versions) == 3:
                    raise ClaimsError("more versions than KMIPKit speaks")
                self.versions.append(version)
            return current
        raise ClaimsError(f'cannot read "{line}"')

    def _read_row(self, table: Table, name: str, rest: str) -> None:
        if name not in table.rows:
            raise ClaimsError(f"the table {table.key} has no row {name}")
        values, bar, remark = rest.partition(" | ")
        read = []
        for word in values.split():
            try:
                read.append(Claim(word))
            except ValueError:
                raise ClaimsError(f"{word} is not yes, no, n/a or -") from None
        # One claim counts for every version.
        if len(read) == 1:
            read = read * len(self.versions)
        if len(read) != len(self.versions):
            raise ClaimsError(f"{len(read)} claims for {len(self.versions)} versions")
        self.rows[(table.area, name)] = _Row(read, remark.strip() if bar else "")

    def claim(self, area: Area, row: str, version: int) -> Claim:
        """What is claimed about a row in a KMIP version: NOT_COVERED if the
        file does not have the version or a section for the table, UNLISTED
        if it has both and not the row."""
        if version not in self.versions or area not in self.tables:
            return Claim.NOT_COVERED
        found = self.rows.get((area, row))
        if found is None:
            return Claim.UNLISTED
        return found.claims[self.versions.index(version)]

    def remark(self, area: Area, row: str) -> str:
        found = self.rows.get((area, row))
        return found.remark if found is not None else ""

    def source_of(self, area: Area) -> str | None:
        return self.sources.get(area)
