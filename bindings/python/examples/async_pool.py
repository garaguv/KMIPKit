"""Use the server from asyncio, without blocking the event loop while a
request is in flight.

The asynchronous pool takes the same options and the same requests as the
client of the other examples, and its methods are coroutines. The pool has a
thread of its own that sends the requests over its connections; the answers
come back to the event loop.

    python async_pool.py
"""

from __future__ import annotations

import asyncio
import sys
import time

from _common import options, report, revocation_reason, unique_name

from kmipkit import AsyncPool, CryptographicParameters, Id, Item, KmipError, Retry
from kmipkit.constants import BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask

TASKS = 8
CONNECTIONS = 3
MESSAGES = 10


async def task(pool: AsyncPool, key: str | Id, parameters: Item, number: int) -> None:
    """A task: MESSAGES messages to encrypt, one after the other."""
    for message in range(MESSAGES):
        data = f"message {message} of task {number}".encode()
        await pool.encrypt(key, data, cryptographic_parameters=parameters)


async def example() -> None:
    # The options are the ones of the synchronous client: what they say about
    # retries, connections per request, the trace or the encoding means the
    # same. The first connection is opened now, to agree with the server on
    # the version of KMIP; `connect` does it without blocking the loop.
    settings = options()
    settings.retry = Retry(attempts=3, delay_ms=100)
    async with await AsyncPool.connect(settings, CONNECTIONS) as pool:
        parameters = CryptographicParameters(
            block_cipher_mode=BlockCipherMode.GCM,
            iv_length=96,  # in bits
            tag_length=16,  # in bytes: GCM needs both
            random_iv=True,  # the server makes the IV
            cryptographic_algorithm=CryptographicAlgorithm.AES,
        ).to_item()
        # The methods of the pool are those of the client, as coroutines.
        created = await pool.create_aes_key(
            256,
            name=unique_name("async"),
            usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
        key = created.unique_identifier
        try:
            await pool.activate(key)

            # The tasks: all of them are in flight at once, over the
            # connections of the pool, and the event loop is free meanwhile.
            started = time.monotonic()
            outcomes = await asyncio.gather(
                *(task(pool, key, parameters, i) for i in range(TASKS)), return_exceptions=True
            )
            # Looked at once all have ended: none uses the key when it goes.
            for failure in filter(None, outcomes):
                raise failure
            print(
                f"{TASKS * MESSAGES} messages encrypted by {TASKS} tasks over "
                f"{pool.idle} connections in {(time.monotonic() - started) * 1000:.3f} ms"
            )
        finally:
            # Remove the key, whatever happened and whatever state it is in.
            await pool.retire(key, revocation_reason())
    # Closing the pool waits for everything in flight, then stops its thread.


def main() -> int:
    try:
        asyncio.run(example())
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
