"""Verifies what a KMIP server does: tries everything KMIP defines against it
with KMIPKit, through its Python package, check by check, and writes what it
found as a report.

    kmipkit-verify-python --host kms.example.com \\
        --ca ca.crt --cert client.crt --key client.key

--help lists the options (in options.py); every one can be given in the
environment too. One run tries every check in each KMIP version
(--versions; those the server offers by default) over each transport
(--transports; TTLV over TLS by default).

Every check is tried two ways. First the standard way: the library as it is
by default, which is what KMIP says and nothing else. If that does not pass,
the flexible way: with the options the library has to adapt to a server
(enumerations in hexadecimal in JSON and XML, unreadable attributes kept
instead of failing, the items of the product --vendor names by name). A
check that passes either way passes, and the report says which; only one
that fails both ways fails.

A check never stops the run: its outcome is recorded (pass, the server
refuses, the library fails, the result is wrong) and the next one starts.
--suite says what is tried (--list-suites): what KMIP defines, by default.
Each suite has its own result. A check that needs an option or an operation
that is not there is not run, which is no failure.

Every object a check creates has a name starting with `kmipkit-interop-` and
is destroyed when the check ends.

The report is `<name>-results.md` in --output. With --claims, it compares
the outcomes with what the server's documentation says, which a file in
verifications/vendors holds as data. With --profile, the flexible way is the
settings of that profile.

The process ends with 0 when the verification was done, whatever the server
supports; with 1 when it could not be done (the server cannot be reached, an
option is wrong), left objects on the server, or the constraints or the
defaults of the server are not those of before.

This is the Python counterpart of verifications/runners/rust and verifications/runners/c:
the same options, the same checks and the same report, so that they can be
compared.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from kmipkit import KmipError, vendor_product, vendor_products
from kmipkit.constants import QueryFunction, Tag

from . import checks
from .claims import Claims, ClaimsError
from .harness import (
    ALL_VERSIONS,
    Config,
    Kind,
    Record,
    Session,
    Transport,
    Way,
    transport_connect,
    version_from_label,
    version_label,
)
from .options import (
    PROGRAM,
    OptionError,
    option,
    option_list,
    parse,
    profile,
    suites_text,
    usage,
)
from .report import MAY_BE_THEIRS, Run, ServerIdentity, Tally, asked_suites, render, tally_of
from .settings import Settings


class Problem(Exception):
    """Why the verification could not be done at all."""


def _selected_transports() -> list[Transport]:
    """The transports --transports names; TTLV over TLS, which every KMIP
    server has, when it is not set."""
    keys = option_list("transports")
    if keys is None:
        return [Transport.TTLV_TLS]
    selected: list[Transport] = []
    for key in keys:
        found = next((t for t in Transport if t.key == key), None)
        if found is None:
            raise Problem(
                f"--transports {key}: it is one of ttlv-tls, ttlv-https, json-https, xml-https"
            )
        if found not in selected:
            selected.append(found)
    return selected


def _asked_versions() -> list[int]:
    """The versions --versions names; empty if it is not set."""
    versions: list[int] = []
    for label in option_list("versions") or []:
        version = version_from_label(label)
        if version == 0:
            raise Problem(f"--versions {label}: KMIPKit speaks 2.0, 2.1 and 3.0")
        if version not in versions:
            versions.append(version)
    return versions


def _identify(transport: Transport, version: int) -> ServerIdentity:
    """Asks the server who it is and which versions it has."""
    server = ServerIdentity()
    try:
        client = transport_connect(transport, version, Way.STANDARD)
    except KmipError as error:
        problem = f"cannot connect over {transport.label}: {error.message or 'no details'}"
        if error.hint is not None:
            problem += f". {error.hint}"
        raise Problem(problem) from None
    with client:
        try:
            discovered = client.discover_versions()
            listed = []
            for item in discovered.protocol_versions or ():
                major = item.child(Tag.PROTOCOL_VERSION_MAJOR)
                minor = item.child(Tag.PROTOCOL_VERSION_MINOR)
                listed.append(
                    f"{(major.get_integer() if major else None) or 0}."
                    f"{(minor.get_integer() if minor else None) or 0}"
                )
            server.versions = ", ".join(listed)
        except KmipError:
            pass
        try:
            answer = client.query(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
            if answer.vendor_identification is not None:
                server.vendor = answer.vendor_identification
            information = answer.server_information
            if information is not None:
                name = information.child(Tag.SERVER_NAME)
                version_text = information.child(Tag.SERVER_VERSION)
                if name is not None and name.get_text() is not None:
                    server.name = name.get_text() or ""
                if version_text is not None and version_text.get_text() is not None:
                    server.version = version_text.get_text() or ""
        except KmipError:
            pass
    return server


def _file_name(server: ServerIdentity) -> str:
    """The name of the report file: letters, digits, dots and hyphens."""
    name = option("name") or f"{server.name} {server.version}"
    slug = ""
    for c in name:
        if (c.isascii() and c.isalnum()) or c == ".":
            slug += c.lower()
        elif slug and not slug.endswith("-"):
            slug += "-"
    slug = slug.rstrip("-")
    return slug or "kmip-server"


def _command() -> str:
    """The options that say what was verified, as a command line: no files and
    no secrets, so that the report can show it."""
    shown = (
        "host",
        "transports",
        "versions",
        "tls-port",
        "https-port",
        "https-path",
        "connection",
        "vendor",
        "name",
        "suite",
        "file-size",
        "concurrency",
    )
    parts = [f"--{name} {option(name)}" for name in shown if option(name) is not None]
    if option("server-settings") is not None:
        parts.append("--server-settings")
    for name in ("profile", "claims"):
        file = option(name)
        if file is not None:
            # An absolute path says where the files of whoever ran it are.
            path = Path(file)
            parts.append(f"--{name} {path.name if path.is_absolute() and path.name else file}")
    return " ".join(parts)


def _sentence(tally: Tally) -> str:
    """The result of a suite in a line."""
    return (
        f"{tally.passed} of {tally.tried} checks pass, {tally.flexible} of them only the "
        f"flexible way; {tally.not_run} not run"
    )


def _run() -> int:
    """The run. Returns 0 if the verification was done, 1 if it left
    something undone; raises Problem if it could not be done at all."""
    if option("help") is not None:
        sys.stdout.write(usage())
        return 0
    if option("list-suites") is not None:
        sys.stdout.write(suites_text())
        return 0
    if option("host") is None:
        raise Problem("--host is required (--help lists the options)")
    # The product --vendor names, among those KMIPKit has tables for.
    product = None
    vendor = option("vendor")
    if vendor is not None:
        product = vendor_product(vendor)
        if product is None:
            raise Problem(
                f"--vendor {vendor}: KMIPKit has tables for {', '.join(vendor_products())}"
            )
    adapted = profile()
    profile("to-profile")
    documented = None
    claims_path = option("claims")
    if claims_path is not None:
        try:
            text = Path(claims_path).read_text(encoding="utf-8")
        except OSError as error:
            raise Problem(f"{claims_path}: {error.strerror}") from None
        try:
            documented = Claims.parse(text)
        except ClaimsError as wrong:
            raise Problem(f"{claims_path}: {wrong}") from None

    transports = _selected_transports()
    versions = _asked_versions()
    server = _identify(transports[0], versions[0] if versions else 0)
    print(f"server: {server.name} {server.version}")
    if not versions:
        # Those of the versions KMIPKit speaks that the server offers.
        offered = f", {server.versions},"
        versions = [int(v) for v in ALL_VERSIONS if f", {version_label(v)}," in offered]
        if not versions:
            raise Problem(
                "the server offers no KMIP version KMIPKit speaks (Discover Versions: "
                f"{server.versions}); --versions says which to try anyway"
            )

    # Every version over every transport, in the order of the report.
    configs = [Config(v, t) for v in versions for t in transports]

    # Before anything else is asked, whatever the suites.
    had = Settings.look(configs)
    told = had.before()
    for text in told.notes:
        print(text)
    for text in told.warnings:
        print(f"WARNING: {text}")

    records: list[Record] = []
    left_behind: list[str] = []
    for config in configs:
        print(f"--- KMIP {config.label} ---", flush=True)
        session = Session(config)
        try:
            checks.operations.run(session)
            checks.messages.run(session)
            checks.connection.run(session)
            checks.objects.run(session)
            checks.algorithms.run(session)
            checks.attributes.run(session)
            checks.versions.run(session)
            checks.agility.run(session)
            checks.policies.run(session)
            checks.policy_places.run(session)
            checks.envelope.run(session)
            checks.data.run(session)
            checks.signing.run(session)
            checks.transfer.run(session)
            checks.client.run(session)
            checks.vendor.run(session)
        finally:
            session.close()
        for suite in asked_suites():
            tally = tally_of(session.records, suite, config)
            print(f"{suite.key}, {config.label}: {_sentence(tally)}")
        records.extend(session.records)
        left_behind.extend(session.left_behind)

    changed = had.changed(Settings.look(configs))
    told.warnings.extend(changed)
    doubt = bool(told.warnings)
    print("--- result of each suite ---")
    for suite in asked_suites():
        tally = tally_of(records, suite)
        theirs = MAY_BE_THEIRS if doubt and tally.failed else ""
        print(f"{suite.key}: {_sentence(tally)}{theirs}")
    for text in changed:
        print(f"WARNING: {text}")

    document = render(
        Run(
            records,
            configs,
            server,
            left_behind,
            told,
            doubt,
            documented,
            product,
            adapted,
            _command(),
        )
    )
    if option("only") is not None:
        print("partial run (--only): the report is not written")
    else:
        directory = option("output") or "."
        path = os.path.join(directory, f"{_file_name(server)}-results.md")
        try:
            os.makedirs(directory, exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as file:
                file.write(document)
        except OSError as error:
            raise Problem(f"{path}: {error.strerror}") from None
        print(f"report written to {path}")

    result = 1 if changed else 0
    if left_behind:
        print(f"objects left on the server: {', '.join(left_behind)}", file=sys.stderr)
        result = 1
    # A check that could not even reach the server says nothing about it.
    unreachable = sum(
        1 for r in records if r.outcome.kind is Kind.TRANSPORT and r.outcome.step == "connect"
    )
    if unreachable:
        print(f"{unreachable} checks could not connect", file=sys.stderr)
        result = 1
    return result


def main(arguments: list[str] | None = None) -> int:
    try:
        parse(sys.argv[1:] if arguments is None else arguments)
        return _run()
    except (OptionError, Problem) as problem:
        print(f"{PROGRAM}: {problem}", file=sys.stderr)
        return 1
