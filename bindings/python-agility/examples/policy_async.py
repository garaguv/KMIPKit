"""One guard for an asynchronous pool: the hook is in the options of the
pool, so every request goes through the same policy on whatever connection
it leaves, and a key is made by recipe without blocking the event loop. The
policy is docs/agility/samples/payments.yaml.

    python policy_async.py
"""

from __future__ import annotations

import asyncio
import sys

from _common import SAMPLE, options, symmetric_key, unique_name
from kmipkit import AsyncPool, Id, Refused, RevocationReason
from kmipkit.constants import CryptographicAlgorithm, RevocationReasonCode
from kmipkit.operations import CreateRequest

from kmipkit_agility import Guard, Mode, Policy


# [create]
async def create_key(pool: AsyncPool, guard: Guard, recipe: str, name: str) -> str | Id:
    """Makes the key the recipe says, with the request the guard writes: what
    `guard.create_key` does on a client, without blocking."""
    request = guard.key_request(recipe, name, pool.version)
    if not isinstance(request, CreateRequest):
        raise ValueError(f"{recipe} is the recipe of a pair")
    created = await pool.send(request)
    return created.unique_identifier


# [/create]


async def run() -> int:
    # [pool]
    # Every connection the pool opens asks this guard.
    with Policy.from_file(SAMPLE) as policy, Guard(policy, Mode.ENFORCE) as guard:
        async with await AsyncPool.connect(options(guard.hook), 2) as pool:
            return await example(pool, guard)
    # [/pool]


# [async]
async def example(pool: AsyncPool, guard: Guard) -> int:
    key = await create_key(pool, guard, "payments-dek", unique_name("async-dek"))
    print(f"made {key} as the recipe payments-dek says")
    try:
        # Another request, on any connection of the pool: the same policy
        # refuses a DES key, and nothing is sent.
        made = await pool.send(symmetric_key(CryptographicAlgorithm.DES, 64))
        print(f"the policy did not refuse {made.unique_identifier}", file=sys.stderr)
        return 1
    except Refused as refused:
        print(f"refused: {refused.message}")
        return 0
    finally:
        reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, None).to_item()
        await pool.retire(key, reason)


# [/async]


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
