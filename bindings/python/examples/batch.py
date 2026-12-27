"""Send several requests in one message: a batch.

The server performs the requests of a batch in order and answers them all in
one message. A request may leave out the object it acts on: the server then
uses the object of the request before it (the *ID Placeholder*), so a key
can be created and read, or created and activated, without a round trip in
between.

    python batch.py
"""

from __future__ import annotations

import sys
from typing import Any

from _common import retire, run, unique_name

from kmipkit import Batch, BatchResults, Client, Id, Receipt
from kmipkit.constants import BatchErrorContinuationOption, CryptographicUsageMask


def outcome(results: BatchResults, receipt: Receipt[Any]) -> str:
    """What happened to one request of a batch, in a few words."""
    error = results.error(receipt)
    return "done" if error is None else f"refused ({error.message})"


def example(client: Client) -> None:
    # 1. Two requests, one message. Each method of a batch adds the request
    #    of its operation and gives a receipt: the methods of the client, the
    #    shortcuts among them. The second names no object: it acts on the
    #    one the first made.
    batch = Batch()
    created = batch.create_aes_key(
        256,
        name=unique_name("batch"),
        usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    fetched = batch.get(Id.placeholder())
    results = client.send_batch(batch)

    # A receipt remembers the operation, so each answer has its own type.
    key = str(results.get(created).unique_identifier)
    try:
        material = results.get(fetched).object.key_bytes(client.version)
        print(f"one message created {key} and returned its {len(material)} bytes")
        destroy(client, key)
    except BaseException:
        # The key was made, whatever came after.
        retire(client, key)
        raise


def destroy(client: Client, key: str) -> None:
    # 2. Each request has its own outcome. `send_batch` fails if a
    #    request cannot be written or the message could not be exchanged; a request the server refuses is an
    #    error of that request alone. By default the server stops at the
    #    first failure; CONTINUE asks it to go on.
    batch = Batch(error_continuation=BatchErrorContinuationOption.CONTINUE)
    destroyed = batch.destroy(key)
    fetched_again = batch.get(key)
    results = client.send_batch(batch)

    print(f"destroy: {outcome(results, destroyed)}")
    print(f"get after destroy: {outcome(results, fetched_again)}")
    # The key must be gone whatever the second request said: `get` raises
    # the error of the request if it had one.
    results.get(destroyed)


if __name__ == "__main__":
    sys.exit(run(example))
