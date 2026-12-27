"""Make keys as a policy kept outside the program says, and see the policy
refuse what it forbids. The policy is docs/agility/samples/payments.yaml
(or the file given as the first argument): the program asks for a
"payments-dek" and names no algorithm; a DES key is refused before the
request leaves. The server is named as for every example (_common.py).

    python policy.py [policy.yaml]
"""

from __future__ import annotations

import sys

from _common import options, retire, symmetric_key, unique_name
from kmipkit import Client, Refused
from kmipkit.constants import CryptographicAlgorithm

from kmipkit_agility import Guard, Mode, Policy


# [example]
def example(client: Client, guard: Guard) -> int:
    # 1. A key made as the recipe "payments-dek" says: AES, 256 bits, to
    #    encrypt and decrypt. The program names no algorithm.
    key = guard.create_key(client, "payments-dek", unique_name("dek"))
    print(f"made {key.unique_identifier} as the recipe payments-dek says")
    try:
        # 2. A DES key: the rule "no-des" refuses it, and nothing is sent.
        made = client.send(symmetric_key(CryptographicAlgorithm.DES, 64)).unique_identifier
        print("the policy did not refuse a DES key", file=sys.stderr)
        retire(client, made)
        return 1
    except Refused as refused:
        print(f"refused, as the policy says: {refused.message}")
        return 0
    finally:
        retire(client, key.unique_identifier)


# [/example]


def main() -> int:
    # [guard]
    path = sys.argv[1] if len(sys.argv) > 1 else "docs/agility/samples/payments.yaml"
    with (
        Policy.from_file(path) as policy,
        Guard(policy, Mode.ENFORCE) as guard,
        # The guard is the hook of the client: every request goes through it.
        Client(options(guard.hook)) as client,
    ):
        return example(client, guard)
    # [/guard]


if __name__ == "__main__":
    sys.exit(main())
