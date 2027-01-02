"""Writes the results file: the claims next to what was measured, table by
table, and the detail of every check that did not pass.

The document has the structure and the words of the one
verifications/runners/rust/src/report.rs and verifications/runners/c/report.c write, so that
the reports can be compared line by line. Only the lines that say which
program wrote it differ.
"""

from __future__ import annotations

import re
import sys
import time
from dataclasses import dataclass
from enum import Enum

from kmipkit import Profile, library_version

from .catalogue import SUITES, TABLES, Area, Suite, Table, table_of
from .claims import Claim, Claims
from .harness import Config, Kind, Record, Transport, version_label
from .options import PROGRAM, asks_in, asks_suite
from .settings import Told


@dataclass
class ServerIdentity:
    """What the server said about itself, for the header."""

    name: str = ""
    version: str = ""
    vendor: str = ""
    versions: str = ""


@dataclass
class Run:
    """A run, as the report tells it."""

    records: list[Record]
    configs: list[Config]  # the configurations the checks ran in
    server: ServerIdentity
    left_behind: list[str]  # objects the suite could not destroy
    settings: Told  # what was found of the constraints and the defaults of the server
    doubt: bool  # whether a failure may be of them
    claims: Claims | None  # None without --claims
    vendor: str | None  # the product --vendor named
    profile: Profile | None  # the profile --profile gave: what the flexible way was
    command: str  # the options that say what was verified


def _versions_of(configs: list[Config]) -> list[int]:
    """The versions of the configurations, in their order, each once."""
    found: list[int] = []
    for config in configs:
        if config.version not in found:
            found.append(config.version)
    return found


class Mark(Enum):
    """The mark of a table cell."""

    YES = "✅"
    FLEXIBLE = "🔧"  # every check passed, some of them only the flexible way
    NO = "❌"
    PARTIAL = "⚠️"
    NOT_APPLICABLE = "N/A"
    NOTHING = "·"  # no check ran, or none could: the report says why


_CLAIM_SYMBOL = {
    Claim.YES: "✅",
    Claim.NO: "❌",
    Claim.NOT_APPLICABLE: "N/A",
    Claim.UNLISTED: "—",
    Claim.NOT_COVERED: "",
}


def _disagrees(claim: Claim, mark: Mark) -> bool:
    """Whether what was measured is not what the documentation says.
    Something that works and is not documented counts: it is worth a marker."""
    if mark is Mark.NOTHING or claim is Claim.NOT_COVERED:
        return False
    if claim is Claim.YES:
        return mark is not Mark.YES
    if claim is Claim.NO:
        return mark is not Mark.NO
    if claim is Claim.NOT_APPLICABLE:
        return mark is not Mark.NOT_APPLICABLE
    return mark not in (Mark.NO, Mark.NOT_APPLICABLE)


_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_NAME = "kmipkit-interop-"


def _is_alnum(character: str) -> bool:
    return character.isascii() and character.isalnum()


def _stable(source: str) -> str:
    """Replaces what changes from run to run (identifiers, the names of this
    run's objects) so that equal outcomes compare equal and the file is
    stable."""
    out: list[str] = []
    i = 0
    length = len(source)
    while i < length:
        if _UUID.match(source, i):
            out.append("<id>")
            i += 36
            # Cosmian KMS names the public key of a pair after the private one.
            if source.startswith("_pk", i):
                i += 3
        elif (
            source.startswith(_NAME, i)
            and i + len(_NAME) < length
            and source[i + len(_NAME)].isascii()
            and source[i + len(_NAME)].isdigit()
        ):
            out.append("<name>")
            i += len(_NAME)
            while i < length and (_is_alnum(source[i]) or source[i] == "-"):
                i += 1
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


_ESCAPED = frozenset("|\\`*<>&")


def _cell(source: str) -> str:
    """A text the server or the library wrote, as a table cell or a list line.

    On one line, and shown as written: Markdown would take `<id>` for an HTML
    tag and hide it, `*` for emphasis, `&lt;` for a character, so each such
    character is escaped with a backslash.
    """
    return "".join(
        " " if c in "\r\n" else "\\" + c if c in _ESCAPED else c for c in _stable(source)
    )


def _markdown_cell(source: str) -> str:
    """Markdown the claims file wrote (its source has links): on one line, and
    only `|` escaped."""
    return source.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _code_span(source: str) -> str:
    """A text the server wrote, as a code span in a table cell.

    On one line, `|` escaped, and between fences of one backtick more than the
    longest run of backticks in it, with a space inside each when it starts or
    ends with a backtick or a space (CommonMark 6.1): no text ends the span
    early.
    """
    text = _markdown_cell(source)
    longest = run = 0
    for c in text:
        run = run + 1 if c == "`" else 0
        longest = max(longest, run)
    fence = "`" * (longest + 1)
    pad = " " if text and (text[0] in "` " or text[-1] in "` ") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


# ---- The records of one row ------------------------------------------------


def _collect(records: list[Record], area: Area, row: str) -> dict[str, list[Record]]:
    """The records of one row, by variant in the order they ran."""
    found: dict[str, list[Record]] = {}
    for record in records:
        if record.area is area and record.row == row:
            found.setdefault(record.variant, []).append(record)
    return found


@dataclass
class _Marks:
    run: int = 0  # checks there were
    not_run: int = 0  # of them, those that were not run
    applicable: int = 0  # of them, those the version has
    passed: int = 0
    standard: int = 0  # passed the standard way


def _count(
    found: dict[str, list[Record]], version: int, transport: Transport | None = None
) -> _Marks:
    """What the checks of a row say for a version, over one transport or
    (None) over all."""
    tally = _Marks()
    for records in found.values():
        for record in records:
            if record.config.version != version or (
                transport is not None and record.config.transport is not transport
            ):
                continue
            tally.run += 1
            tally.not_run += record.outcome.kind is Kind.NOT_RUN
            if not record.outcome.counts():
                continue
            tally.applicable += 1
            tally.passed += record.outcome.is_pass()
            tally.standard += record.outcome.is_standard_pass()
    return tally


def _mark_of(tally: _Marks) -> Mark:
    if tally.run == 0:
        return Mark.NOTHING
    if tally.applicable == 0:
        return Mark.NOTHING if tally.not_run else Mark.NOT_APPLICABLE
    if tally.standard == tally.applicable:
        return Mark.YES
    if tally.passed == tally.applicable:
        return Mark.FLEXIBLE
    return Mark.NO if tally.passed == 0 else Mark.PARTIAL


def _measured(
    found: dict[str, list[Record]], version: int, transports: list[Transport]
) -> tuple[Mark, str | None]:
    """The mark for a version, and the marks by transport when they differ."""
    overall = _mark_of(_count(found, version))
    marks = [_mark_of(_count(found, version, t)) for t in transports]
    if all(m is marks[0] for m in marks):
        return overall, None
    return overall, ", ".join(
        f"{t.label} {m.value}" for t, m in zip(transports, marks, strict=True)
    )


def _passed_of(found: dict[str, list[Record]], version: int) -> str:
    """ "3/3", or "3/3 (1 🔧)"."""
    tally = _count(found, version)
    if tally.applicable == 0:
        return "–"
    flexible = tally.passed - tally.standard
    if flexible == 0:
        return f"{tally.passed}/{tally.applicable}"
    return f"{tally.passed}/{tally.applicable} ({flexible} 🔧)"


def _configurations(some: list[Config], every: list[Config]) -> str:
    """Groups the configurations that had the same outcome: "KMIP 2.0, every
    transport; KMIP 2.1 over TTLV/TLS"."""
    if len(some) == len(every):
        return "every configuration"
    parts = []
    for version in _versions_of(every):
        total = sum(1 for c in every if c.version == version)
        have = [c.transport.label for c in some if c.version == version]
        if not have:
            continue
        if len(have) == total:
            parts.append(f"KMIP {version_label(version)}, every transport")
        else:
            parts.append(f"KMIP {version_label(version)} over {' and '.join(have)}")
    return "; ".join(parts)


def _detail(out: list[str], run: Run, area: Area, row: str, everything: bool) -> None:
    """The variants of one row. With `everything`, the ones that passed too."""
    found = _collect(run.records, area, row)
    if not found:
        if everything:
            out.append(f"- **{row}**: nothing tried.\n")
        return
    out.append(f"- **{row}**\n")
    for variant, records in found.items():
        all_pass = all(r.outcome.is_standard_pass() for r in records)
        if all_pass and not everything:
            continue
        sent = _cell(records[0].sent)
        if all_pass:
            out.append(f"    - *{variant}*: pass. Sent: {sent}.\n")
        else:
            out.append(f"    - *{variant}*. Sent: {sent}.\n")
            # The outcomes, grouped by equal outcome.
            done = [False] * len(records)
            for i, record in enumerate(records):
                if done[i]:
                    continue
                text = _stable(record.outcome.text)
                same = []
                for j in range(i, len(records)):
                    if not done[j] and _stable(records[j].outcome.text) == text:
                        done[j] = True
                        # Two checks of a row may have the same variant.
                        if records[j].config not in same:
                            same.append(records[j].config)
                where = _configurations(same, run.configs)
                out.append(f"        - {where}: {_cell(text)}\n")
        if everything:
            notes: list[str] = []
            for record in records:
                for note in record.notes:
                    steady = _stable(note)
                    if steady not in notes:
                        notes.append(steady)
            for note in notes:
                out.append(f"        - noted: {_cell(note)}\n")


def _row_fails(records: list[Record], area: Area, row: str) -> bool:
    """Whether some check of the row did not pass the standard way."""
    return any(
        r.area is area
        and r.row == row
        and r.outcome.kind is not Kind.NOT_RUN
        and not r.outcome.is_standard_pass()
        for r in records
    )


# What goes next to the result of a suite with failures, if the server has
# constraints or defaults of its own, or nobody knows.
MAY_BE_THEIRS = " (see the WARNING: a failure may be of the server's settings)"


@dataclass
class Tally:
    """What a suite came to: never added to that of another."""

    passed: int = 0  # with those that pass only the flexible way
    flexible: int = 0
    failed: int = 0
    not_run: int = 0

    @property
    def tried(self) -> int:
        return self.passed + self.failed


def tally_of(records: list[Record], suite: Suite, config: Config | None = None) -> Tally:
    """The records of a suite, in one configuration or in all."""
    tally = Tally()
    for record in _of_suite(records, suite, config):
        if not record.outcome.counts():
            tally.not_run += 1
        elif record.outcome.is_pass():
            tally.passed += 1
            tally.flexible += not record.outcome.is_standard_pass()
        else:
            tally.failed += 1
    return tally


def _of_suite(records: list[Record], suite: Suite, config: Config | None) -> list[Record]:
    """The records that count in a suite: `post-quantum` has those of others."""
    return [
        r
        for r in records
        if (config is None or r.config == config) and asks_in(suite.key, table_of(r.area), r.row)
    ]


def asked_suites() -> list[Suite]:
    """The suites the run was asked for, in their order."""
    return [suite for suite in SUITES if asks_suite(suite.key)]


def _asked_rows(table: Table) -> list[str]:
    """The rows of a table that count in a suite the run was asked for."""
    return [row for row in table.rows if any(asks_in(s.key, table, row) for s in SUITES)]


_SUMMARY_KINDS = (
    Kind.PASS,
    Kind.FLEXIBLE,
    Kind.REFUSED,
    Kind.LIBRARY,
    Kind.WRONG,
    Kind.TRANSPORT,
    Kind.NOT_IN_VERSION,
    Kind.NOT_RUN,
)


def _columns(name: str, versions: list[int]) -> str:
    """ " Claimed 2.0 | Claimed 2.1 |" """
    return "".join(f" {name} {version_label(v)} |" for v in versions)


def _flexible_way(run: Run) -> str:
    """What the flexible way was in this run."""
    if run.profile is not None:
        settings = ", ".join(
            # A value is written in a profile as its constant, in lower case.
            f"`{entry.setting}: {getattr(entry.value, 'name', str(entry.value)).lower()}`"
            for entry in run.profile.entries()
        )
        return (
            f"the settings of the profile of {run.profile.product} {run.profile.version} "
            f"({settings or 'none'})"
        )
    vendor = ""
    if run.vendor is not None:
        vendor = f", and the tags and values {run.vendor} adds to KMIP declared and written by name"
    return (
        "`EnumerationNames::Hexadecimal` (enumeration values "
        "written as numbers in JSON and XML, the other form the KMIP Profiles define), "
        "`MaskNames::Number` (masks written as their numbers instead of the names of their bits, "
        "the other form the Profiles define), `UnreadableAttributes::Keep` (a response is read "
        "without the attributes that are not as "
        f"KMIP defines them, which are kept apart){vendor}"
    )


def render(run: Run) -> str:
    """Builds the whole results document."""
    out: list[str] = []
    w = out.append
    records = run.records
    server = run.server
    claims = run.claims
    versions = _versions_of(run.configs)
    transports = [t for t in Transport if any(c.transport is t for c in run.configs)]

    if not server.name:
        title = "KMIP server"
    elif not server.version:
        title = server.name
    else:
        title = f"{server.name} {server.version}"
    w(f"# {_cell(title)}: KMIP interoperability results\n\n")

    now = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    w(
        f"> **Generated file.** Written by `{PROGRAM}` (`verifications/runners/python`), with "
        f"KMIPKit {library_version()}, on {now}. Do not edit it: run the verification again.\n\n"
    )
    if run.settings.warnings:
        w("> [!WARNING]\n> " + "\n>\n> ".join(map(_cell, run.settings.warnings)) + "\n\n")
    for note in run.settings.notes:
        w(f"{_cell(note)}\n\n")
    w("| | |\n|---|---|\n")
    w(
        f"| Server (from *Query*) | {_cell(server.name)} {_cell(server.version)}, "
        f"vendor identification {_code_span(server.vendor)} |\n"
    )
    w(f"| KMIP versions the server offers (*Discover Versions*) | {_cell(server.versions)} |\n")
    w(f"| Configurations run | {'; '.join(c.label for c in run.configs)} |\n")
    w(f"| Transports | {'; '.join(f'{t.label} ({t.address()})' for t in transports)} |\n")
    if claims is not None:
        w(
            f"| Claims compared against | {_markdown_cell(claims.product)}: {_markdown_cell(claims.source)} |\n"
        )
    else:
        w("| Claims compared against | None: the tables show only what was measured |\n")
    w(
        "\nTo run it again (plus the options that say how to authenticate: `--ca`, `--cert`, "
        "`--key`...):\n\n"
        "```bash\n"
        f"{PROGRAM} {run.command}\n"
        "```\n\n"
    )

    # --- Summary ----------------------------------------------------------------
    w("## Summary\n\n")
    w(
        "A *check* is one thing tried in one configuration (KMIP version, transport and encoding). "
        "Its outcome is one of: **pass** (the server did it and the result was verified, with "
        "KMIPKit as it is by default: strictly what KMIP says); **pass, flexible only** (it did not "
        "pass that way, and passed with KMIPKit's options to adapt to a server turned on); "
        "**server refuses** (a *Result Status* other than *Success*); **library error** (KMIPKit "
        "could not write the request or read the response); **wrong result** (everything was "
        "exchanged, and the result is not what it must be); **not in this version** (KMIPKit says "
        "the request does not exist in that KMIP version, so nothing was sent); "
        "**transport error**; **not run** (it needs an option of the run or an operation of the "
        "server that is not there, and the report says which).\n\n"
        "Each suite has its own result, of the checks that were tried: what was not run, or is "
        "not in a version of KMIP, is no failure and is in no total. The results of the suites "
        "are not added: each says something else.\n\n"
    )
    w(
        "Every check is tried **the standard way** first. If it does not pass, it is tried again, "
        f"from the start, **the flexible way**: {_flexible_way(run)}. Passing either way counts as "
        "compatible, and the outcome says which; a check fails only if both ways fail, and then "
        "the outcome shown is that of the flexible way, the furthest the check got, with the "
        'standard way\'s failure as a note ("the standard way: ...") when it was another.\n\n'
    )
    w(
        "| Suite | Result | Pass | Flexible only | Fail | Not run |\n|---|---:|---:|---:|---:|---:|\n"
    )
    for suite in asked_suites():
        tally = tally_of(records, suite)
        theirs = MAY_BE_THEIRS if run.doubt and tally.failed else ""
        w(
            f"| `{suite.key}` | {tally.passed} of {tally.tried}{theirs} "
            f"| {tally.passed - tally.flexible} | {tally.flexible} | {tally.failed} "
            f"| {tally.not_run} |\n"
        )
    for suite in asked_suites():
        w(
            f"\n### `{suite.key}` in each configuration\n\n{suite.tries}\n\n"
            "| Configuration | Pass | Pass, flexible only | Server refuses | Library error "
            "| Wrong result | Transport error | Not in this version | Not run |\n"
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|\n"
        )
        for config in run.configs:
            kinds = [r.outcome.kind for r in _of_suite(records, suite, config)]
            counts = " | ".join(str(kinds.count(kind)) for kind in _SUMMARY_KINDS)
            w(f"| {config.label} | {counts} |\n")
    w(
        "\nA check that is the evidence for two tables (for example, *Query Server Information* "
        "for the operation *Query* and for the base object *Server Information*) is counted in "
        "both, and one of `post-quantum` also in the suite it is of.\n\n"
    )
    if run.left_behind:
        w(f"**Objects the verification could not destroy:** {', '.join(run.left_behind)}\n\n")

    w("### How to read the tables\n\n")
    if claims is not None:
        w(
            "- **Claimed**: what the server's documentation says. ✅ supported, ❌ not "
            "implemented, N/A not defined in that KMIP version, — not mentioned. An empty "
            "cell: the documentation that was transcribed does not cover that KMIP version or "
            "that table, and nothing is compared.\n"
        )
    w(
        "- **Measured**: ✅ every check of the row passed the standard way; 🔧 every check passed, "
        "some of them only the flexible way; ❌ none passed either way; ⚠️ some passed and some "
        "did not; N/A KMIPKit does not send it in that version because the standard does not "
        "define it there; · nothing was tried, or it was not run and the list at the end says why. "
        "When the transports disagree the cell lists them.\n"
        "- **Passed**: checks passed / checks run for that version, over every transport; in "
        "brackets, how many of them only the flexible way.\n"
    )
    if claims is not None:
        w(
            "- **≠**: what was measured is not what is claimed (or works without being "
            "documented). Every ≠, 🔧 and ⚠️ is explained in the detail list at the end.\n"
        )
    else:
        w(
            "- **≠**: the transports disagree. Every ≠, 🔧, ❌ and ⚠️ is explained in the "
            "detail list at the end.\n"
        )
    w("\n")

    # --- Tables -----------------------------------------------------------------
    number = 0
    # The rows that get a ≠, as (table index, row).
    mismatches: list[tuple[int, str]] = []
    for index, table in enumerate(TABLES):
        rows = _asked_rows(table)
        if not rows:
            continue
        number += 1
        w(f"## {number}. {table.title}\n\n")
        source = claims.source_of(table.area) if claims is not None else None
        if source is not None:
            w(f"Claims from: {source}.\n\n")
        w(f"| {table.heading} |")
        if claims is not None:
            w(_columns("Claimed", versions))
        w(_columns("Measured", versions))
        w(_columns("Passed", versions))
        w(" |\n|---|")
        columns = len(versions) * (3 if claims is not None else 2) + 1
        w(":---:|" * columns)
        w("\n")
        any_remark = False
        for row in rows:
            found = _collect(records, table.area, row)
            differs = False
            w(f"| {row} |")
            if claims is not None:
                for version in versions:
                    w(f" {_CLAIM_SYMBOL[claims.claim(table.area, row, version)]} |")
            for version in versions:
                mark, breakdown = _measured(found, version, transports)
                if claims is not None and _disagrees(claims.claim(table.area, row, version), mark):
                    differs = True
                if breakdown is not None:
                    differs = differs or claims is None
                    w(f" {mark.value} ({breakdown}) |")
                else:
                    w(f" {mark.value} |")
            for version in versions:
                w(f" {_passed_of(found, version)} |")
            w(f" {'≠' if differs else ''} |\n")
            if differs:
                mismatches.append((index, row))
            if claims is not None and claims.remark(table.area, row):
                any_remark = True
        if any_remark and claims is not None:
            w("\n")
            for row in table.rows:
                remark = claims.remark(table.area, row)
                if remark:
                    w(f"- **{row}**: {remark}\n")
        w("\n")

    # --- Detail -----------------------------------------------------------------
    number += 1
    if claims is not None:
        w(f"## {number}. Rows where measured and claimed differ\n\n")
    else:
        w(f"## {number}. Rows where the transports disagree\n\n")
    if not mismatches:
        w("None.\n\n")
    for index, table in enumerate(TABLES):
        titled = False
        for m_index, row in mismatches:
            if m_index != index:
                continue
            if not titled:
                w(f"### {table.title}\n\n")
                titled = True
            # A row that works against the documentation has no failure to
            # show: its passing checks are the evidence.
            _detail(out, run, table.area, row, not _row_fails(records, table.area, row))

    number += 1
    w(f"## {number}. Other checks that did not pass the standard way\n\n")
    if claims is not None:
        w(
            "Rows where the outcome is what the documentation says (not implemented, or not "
            "mentioned and refused) or the documentation does not cover, for the record of "
            "what was sent and what came back.\n\n"
        )
    else:
        w("What was sent and what came back.\n\n")
    for index, table in enumerate(TABLES):
        titled = False
        for row in table.rows:
            if (index, row) in mismatches or not _row_fails(records, table.area, row):
                continue
            if not titled:
                w(f"### {table.title}\n\n")
                titled = True
            _detail(out, run, table.area, row, False)

    number += 1
    w(f"## {number}. Other checks: those not run, and why\n\n")
    reasons: dict[str, list[str]] = {}
    for record in records:
        if record.outcome.kind is Kind.NOT_RUN:
            why = reasons.setdefault(record.outcome.text.removeprefix("not run: "), [])
            if record.row not in why:
                why.append(record.row)
    for reason, of in reasons.items():
        w(f"- {_cell(reason)}: {'; '.join(of)}.\n")
    w("\n" if reasons else "None.\n\n")

    number += 1
    w(
        f"## {number}. Every check\n\n"
        "One line per check: what was sent and, when the check noted something, what the "
        'server answered. "pass" without more means every configuration passed the '
        "standard way.\n\n"
    )
    for table in TABLES:
        rows = _asked_rows(table)
        if not rows:
            continue
        w(f"### {table.title}\n\n")
        for row in rows:
            _detail(out, run, table.area, row, True)

    # Rows the checks name that no table has are a mistake in the suite.
    orphans = False
    for record in records:
        if not any(t.area is record.area and record.row in t.rows for t in TABLES):
            print(f"{PROGRAM}: a check for a row no table has: {record.row}", file=sys.stderr)
            orphans = True
    if orphans:
        sys.exit(1)
    return "".join(out)
