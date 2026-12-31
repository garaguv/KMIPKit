"""Use the server from several threads with a pool of connections.

A client is one connection and serves one request at a time. A pool opens
connections as they are needed, up to a limit, and lends them to whichever
thread asks. This is what a web service does: one pool for the process, a
client per request being handled.

    python pool.py
"""

from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor

from _common import create_aes_key, options, report, retire, unique_name

from kmipkit import CryptographicParameters, Id, KmipError, Pool, Retry
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
)
from kmipkit.operations import EncryptRequest

THREADS = 8
CONNECTIONS = 3
MESSAGES = 10


def work(pool: Pool, key: str | Id, number: int) -> None:
    parameters = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
        cryptographic_algorithm=CryptographicAlgorithm.AES,
    ).to_item()
    for message in range(MESSAGES):
        # The pool takes a connection for one request and has it back at the
        # end: `get` is for several in a row. Waits here if the three
        # connections are in use.
        data = f"message {message} of worker {number}".encode()
        pool.send(
            EncryptRequest(unique_identifier=key, cryptographic_parameters=parameters, data=data)
        )


def example() -> None:
    # Nothing is opened yet: connections are made when first needed.
    #
    # How the program reaches the server is said here, once, in the options:
    # retries, the pool, and `connection=Connection.PER_REQUEST` to open and
    # close a connection for each request instead of keeping them open.
    #
    # Every client of the pool opens a new connection by itself if its own is
    # lost, and sends again a request that only reads. `retry` says how many
    # times and how long to wait: here three, after 100, 200 and 400 ms.
    settings = options()
    settings.retry = Retry(attempts=3, delay_ms=100)
    with Pool(settings, CONNECTIONS) as pool:
        key: str | Id | None = None
        try:
            with pool.acquire() as client:
                key = create_aes_key(
                    client,
                    unique_name("pool"),
                    CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
                )
                client.activate(key)

            started = time.monotonic()
            # The pool is the one thing of the library threads may share. The
            # first failure of a thread is raised here.
            with ThreadPoolExecutor(THREADS) as threads:
                for done in [threads.submit(work, pool, key, i) for i in range(THREADS)]:
                    done.result()
            print(
                f"{THREADS * MESSAGES} messages encrypted by {THREADS} threads over "
                f"{pool.idle} connections in {(time.monotonic() - started) * 1000:.3f} ms"
            )
        finally:
            # Remove the key, whatever happened.
            if key is not None:
                with pool.acquire() as client:
                    retire(client, key)
    # The clients a pool lent are closed with it.


def main() -> int:
    try:
        example()
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
