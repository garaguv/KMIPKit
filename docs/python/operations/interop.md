# Interop (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For the interoperability tests of OASIS: the client says that a test
case begins or has ended, and *Reset* takes the server back to the state
it had when the tests began. A server in production must not have it.

> [!WARNING]
> ***Reset* may empty the server**: never send it to one with keys that matter.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.interop` |
| Request | `InteropRequest` |
| Response | `InteropResponse` |

<!-- /generated -->

## Basic example

Tells the server under test that a test case begins, and that it ends.

```python
from kmipkit.constants import InteropFunction, KeyPurpose

case = "SKLC-M-1-21"
client.interop(interop_function=InteropFunction.BEGIN, interop_identifier=case)
created = client.create_aes_key(256, KeyPurpose.ENCRYPT)
client.interop(interop_function=InteropFunction.END, interop_identifier=case)
print(case, "done with", created.unique_identifier)
```

## Advanced example

A small program that runs several cases. Before each one it puts the server
back as it was, and it sends the end of the case even if the case fails.

```python
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from kmipkit import Client, KmipError
from kmipkit.constants import InteropFunction, KeyPurpose


@contextmanager
def interop_case(server: Client, name: str) -> Iterator[None]:
    server.interop(interop_function=InteropFunction.RESET, interop_identifier=name)
    server.interop(interop_function=InteropFunction.BEGIN, interop_identifier=name)
    try:
        yield
    finally:
        server.interop(interop_function=InteropFunction.END, interop_identifier=name)


def run(server: Client, cases: dict[str, Callable[[Client], None]]) -> dict[str, str]:
    results = {}
    for name, case in cases.items():
        try:
            with interop_case(server, name):
                case(server)
            results[name] = "passed"
        except (KmipError, AssertionError) as error:
            results[name] = f"failed: {error}"
    return results


def create_and_destroy(server: Client) -> None:
    server.destroy(server.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier)


for name, result in run(client, {"SKLC-M-1-21": create_and_destroy}).items():
    print(name, result)
```

*Reset* puts the server as it was at the start of the test session, so it
may delete what the server has. Never send it to a server that is used for
anything but tests.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `interop_function` | `int` | **Required.** *Interop Function*: begin, end or reset. Values of `InteropFunction`. |
| `interop_identifier` | `str \| None` | **Required.** *Interop Identifier*: the name of the test case. |

## The response

No fields.

## What can go wrong

- **The server refuses it**: that is how it should be outside a test.

## Related

[Query](query.md), [Log](log.md).

<!-- /generated -->
