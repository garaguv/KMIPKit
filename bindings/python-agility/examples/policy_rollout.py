"""Roll out a stricter policy without breaking a running program: first in
warn mode, where every request still goes out and what the policy would
refuse is reported; then enforced; then replaced while the program runs,
as a refresh from outside would. The server is named as for every example
(_common.py).

    python policy_rollout.py
"""

from __future__ import annotations

import sys

from _common import options, retire, symmetric_key
from kmipkit import Client, Id, Refused
from kmipkit.constants import CryptographicAlgorithm

from kmipkit_agility import Finding, FindingKind, Guard, Mode, Policy

# The stricter policy: symmetric keys of 256 bits only.
STRICT = """\
format: 1
name: strict
rules:
  - rule: aes-256
    operations: [Create]
    object_types: [Symmetric Key]
    field: Cryptographic Length
    allow: {at_least: 256}
    reason: 128-bit keys are being retired
"""

# What it is replaced with: 128 bits allowed again, and reported.
RELAXED = """\
format: 1
name: relaxed
rules:
  - rule: aes-128-reported
    operations: [Create]
    field: Cryptographic Length
    warn: 128
"""


# [report]
def report(finding: Finding) -> None:
    """What the policy found: on the thread that sends the request."""
    kinds: dict[int, str] = {
        FindingKind.REFUSED: "refused",
        FindingKind.WARNED: "warned",
        FindingKind.FILLED: "filled in",
    }
    what = kinds.get(finding.kind, "found")
    applied = "" if finding.enforced else " (would be, once enforced)"
    print(f"policy {finding.policy}, rule {finding.rule}: {what}{applied}: {finding.message}")


# [/report]


def short_key(client: Client) -> str | Id:
    """An AES key of 128 bits: what the stricter policy retires."""
    return client.send(symmetric_key(CryptographicAlgorithm.AES, 128)).unique_identifier


def example(client: Client, guard: Guard) -> int:
    # [rollout]
    # 1. Warn mode: the key is made, and the finding says what would be
    #    refused.
    guard.on_finding(report)
    first = short_key(client)
    print(f"warn mode: made {first}")
    retire(client, first)

    # 2. Enforced: the same request is refused, and nothing is sent.
    guard.mode = Mode.ENFORCE
    try:
        made = short_key(client)
        print("the enforced policy did not refuse a 128-bit key", file=sys.stderr)
        retire(client, made)
        return 1
    except Refused as refused:
        print(f"enforced: refused: {refused.message}")

    # 3. A new policy, put in force while the program runs: the requests
    #    sent from now on follow it.
    with Policy.from_yaml(RELAXED) as relaxed:
        guard.set_policy(relaxed)
    last = short_key(client)
    print(f"policy relaxed: made {last}")
    retire(client, last)
    return 0
    # [/rollout]


def main() -> int:
    with (
        Policy.from_yaml(STRICT) as strict,
        # Warn mode: nothing is refused yet, everything is reported.
        Guard(strict, Mode.WARN) as guard,
        Client(options(guard.hook)) as client,
    ):
        return example(client, guard)


if __name__ == "__main__":
    sys.exit(main())
