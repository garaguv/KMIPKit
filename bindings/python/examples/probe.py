"""Measure what a server needs beyond the standard, from a program's own
code: what the probe found for each setting, the profile it wrote and what
became of the objects it made. The command `kmipkit-probe`, which installing
the package brings, is the same as a program.

    KMIP_HTTPS_PORT=9998 python probe.py

The server is the one KMIP_HOST, KMIP_PORT... name, and the same over HTTPS
at KMIP_HTTPS_PORT (9998 if not set). KMIP_PROBE_VENDOR names the vendor
tables of the product (cosmian), KMIP_PROBE_READ_ONLY makes it send nothing
that creates an object. KMIP_PROBE_PRODUCT, KMIP_PROBE_PRODUCT_VERSION and
KMIP_PROBE_PRODUCT_VENDOR say what a server does not say of itself: without
them such a run fails. It writes profile.yaml and report.md here, and while
it runs the ledger kmipkit-probe.ledger, which it removes when nothing
is left; if the program is killed, `probe.cleanup` reads it.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

from _common import options, report, variable

from kmipkit import KmipError, ProbeInterrupted, ProbeOptions, ProbeResult, probe
from kmipkit.constants import ProbeExit, ProbeOutcome, ProbeRemains, ProbeVerdict

LEDGER = Path("kmipkit-probe.ledger")


def show(result: ProbeResult) -> None:
    """What the server needs, and what became of the objects."""
    print(result.server_name or "a server without a name", result.server_version or "")
    for found in result.findings:
        if found.outcome == ProbeOutcome.NEEDS:
            print(f"  {found.setting}: {found.value}")
    for seen in result.observations:
        if seen.verdict == ProbeVerdict.DEVIATES:
            print(f"  departs from KMIP: {seen.subject} (KMIP {seen.version}): {seen.text}")
    for made in result.objects:
        if made.remains == ProbeRemains.LEFT:
            print(f"  made {made.name}: IT MAY STILL BE USABLE: {made.remains_text}")
        else:
            print(f"  made {made.name} and destroyed it")
    for problem in result.problems:
        print(f"problem: {problem}", file=sys.stderr)


def main() -> int:
    # Where the server is and who the client is, as for a Client. The ports
    # are the probe's own: it uses both, and it tries every setting itself.
    server = options()
    asked = ProbeOptions(
        connection=dataclasses.replace(server, port=None, profile=None, trace=None),
        tls_port=server.port or 5696,
        https_port=int(variable("KMIP_HTTPS_PORT") or 0),
        vendor=variable("KMIP_PROBE_VENDOR"),
        product=variable("KMIP_PROBE_PRODUCT"),
        product_version=variable("KMIP_PROBE_PRODUCT_VERSION"),
        product_vendor=variable("KMIP_PROBE_PRODUCT_VENDOR"),
        read_only=variable("KMIP_PROBE_READ_ONLY") is not None,
        ledger=LEDGER,
    )
    try:
        result = probe.run(asked)
    except ProbeInterrupted as interrupted:
        # Ctrl-C: the probe has destroyed what it had made, and says so.
        result = interrupted.result
    except KmipError as error:
        return report(error)
    show(result)
    # The profile and the report are texts: the library writes neither. A
    # program can load the first with Profile.load_text.
    if result.profile is not None:
        Path("profile.yaml").write_text(result.profile, encoding="utf-8")
        print("wrote profile.yaml")
    Path("report.md").write_text(result.report, encoding="utf-8")
    print("wrote report.md")
    # A run that only reads writes no ledger: one that is there is of an
    # earlier run, and says what that one left on the server.
    if result.exit != ProbeExit.FAILED and not asked.read_only:
        LEDGER.unlink(missing_ok=True)
    return int(result.exit)


if __name__ == "__main__":
    sys.exit(main())
