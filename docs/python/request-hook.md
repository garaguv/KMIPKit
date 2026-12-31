# Checking requests before they leave

What a request hook is, what it sees and its rules are the same in every
language and are explained once in [request-hook.md](../request-hook.md);
this page is how it is written and given in Python.

> **A building block, not where policies are written.** To allow only some
> algorithms, or to say how every key is made, write a policy file for
> [`kmipkit-agility`](../agility.md) ([in Python](agility.md)): it reads the
> file and gives the client its hook, `guard.hook`, with no code of
> yours. Write a hook yourself for what a policy does not cover: a
> rule of your own program, or a log of what it sends.

## The function

A request hook is a `kmipkit.RequestHook`: `Callable[[Item], Verdict]`. It
is given the request message as an `Item`, without the credentials of its
header, and returns a `Verdict` (`Send | Refuse | Fill`):

| It returns | What happens |
|---|---|
| `Send()` | The message is sent as it is. |
| `Refuse(reason)` | The call raises `kmipkit.Refused`, whose message carries `reason`; nothing is sent. |
| `Fill(message)` | This message is sent instead: the same one with fields added ([the rules](../request-hook.md#filling)). |

An exception raised in the hook, or anything else returned, refuses the
request too, with what went wrong as its reason: `None` as well, so a hook
that forgets its `return` sends nothing. A request the rule could not judge
is not sent. An order to stop raised in the hook (`KeyboardInterrupt`, with
Ctrl+C, or `SystemExit`) refuses it too, and the call raises it instead of
`Refused`. Not with an `AsyncPool`, whose hook runs on the pool's thread,
where Ctrl+C never arrives: one the hook raises itself is `Refused` like
any other exception.

## Refusing

This hook refuses every *Destroy*:

<!-- python-example: bindings/python/tests/guide.py#hook-refuse -->
```python
def no_destroy(message: Item) -> Verdict:
    """Refuses every Destroy: this program never destroys keys."""
    for item in message.children(Tag.BATCH_ITEM):
        operation = item.child(Tag.OPERATION)
        if operation is not None and operation.get_enumeration() == Operation.DESTROY:
            return Refuse("this program never destroys keys")
    return Send()  # sent as it is
```

The call raises `Refused` (a `KmipLibraryError`, kind `Status.REFUSED`,
`nothing_was_sent` true), and nothing is sent:

<!-- python-example: bindings/python/tests/guide.py#hook-change -->
```python
# From now on, every Destroy of this client is refused before it leaves.
client.set_request_hook(no_destroy)
try:
    client.destroy(key)
except Refused as error:
    # Nothing was sent: the hook's reason is in the message.
    print(error)
```

<!-- python-output: guide#hook-refused -->
```text
KMIPKit: the request was refused before it was sent: this program never destroys keys
hint: a function given to the client (`Options.request_hook`) decided not to send it; its reason is in the message. That request did not reach the server.
```

## Filling

The `Item` the hook is given, and every item read from it, is a copy:
changing it changes nothing. A hook that adds fields builds the message to
send, from copies of the parts it keeps, and returns it in `Fill`. This
one puts the key of every *Create* in a group, unless the program named one
(*Object Group*, which KMIP 3.0 does not have:
[a request with it fails](../request-hook.md#filling)):

<!-- python-example: bindings/python/tests/guide.py#hook-fill -->
```python
def with_group(item: Item, group: str) -> Item:
    """A copy of `item` with an Object Group in every Attributes that has none."""
    if item.type != ItemType.STRUCTURE:
        return item
    copy = Item.structure(item.tag, *(with_group(child, group) for child in item))
    if item.tag == Tag.ATTRIBUTES and item.child(Tag.OBJECT_GROUP) is None:
        copy.add(Item.text(Tag.OBJECT_GROUP, group))
    return copy


def grouped(message: Item) -> Verdict:
    """Puts the key of every Create in the group "by-policy", if the program named none."""
    filled = Item.structure(message.tag)
    for item in message:
        operation = item.child(Tag.OPERATION)
        creates = operation is not None and operation.get_enumeration() == Operation.CREATE
        filled.add(with_group(item, "by-policy") if creates else item)
    return Fill(filled)
```

A message that changes or takes away what the program wrote makes the
call raise `Refused` ([the rules](../request-hook.md#filling)).

## Giving it to a client

Where the client is made, in its `Options`; every client of a `Pool` made
with them, and an `AsyncPool`, asks it too:

<!-- python-example: bindings/python/tests/guide.py#hook-set -->
```python
policed = dataclasses.replace(options, request_hook=grouped)
```

On a client that exists, `client.set_request_hook(hook)` sets another from
its next request, and `client.set_request_hook(None)` stops asking. A
client lent by a pool gets the pool's back when it is given back.
`pool.set_request_hook(hook)` does it on an `AsyncPool`, while requests run
([changing the pool](concurrency.md#changing-the-asynchronous-pool)): it is
how one made with `AsyncPool.over`, without `Options`, gets a hook.

## The rules in Python

Those of [every hook](../request-hook.md#the-rules-of-a-hook), and:

- **It holds the GIL while it runs**, inside the call: a slow hook slows
  every thread that sends.
- **With an `AsyncPool` it runs on the pool's thread**, not in the event
  loop: it must not await anything nor use the pool.
- **The message holds the request's values**, key material included for a
  *Register*: like what a `Transport` is given, it stays in memory until it
  is collected.

## A whole program

A rule for the keys the program asks the server to create: *Create* only with
AES, and in a group; *Create Key Pair* never. **It is not a rule for every
key**: *Register*, *Import*, *Derive Key*, *Re-key*, *Re-key Key Pair*, *Create
Split Key* and *Join Split Key* also make keys, and this hook lets them
through. A rule that has to be complete looks at them too. It runs against any
server, and against the
[test server](../../bindings/python/examples/README.md):

<!-- python-example: bindings/python/examples/request_hook.py -->
```python
"""A rule for the keys the program asks the server to create, in one place: a
function that sees each request before it leaves (`Options.request_hook`).
This one refuses a *Create* of any algorithm but AES, or of none, and every
*Create Key Pair*, and puts the key of a *Create* in a group when the
program did not name one. *Register*, *Import*, *Derive Key*, *Re-key*,
*Re-key Key Pair*, *Create Split Key* and *Join Split Key* also make keys,
and it lets them through: a rule that has to be complete looks at them too.

    python request_hook.py
"""

from __future__ import annotations

import sys

from _common import name_of, options, report, retire

from kmipkit import Attributes, Client, Fill, Item, KmipError, Refuse, Refused, Verdict, operations
from kmipkit.constants import (
    CryptographicAlgorithm,
    ItemType,
    KeyPurpose,
    ObjectType,
    Operation,
    Tag,
)

# The group the rule puts new keys in.
GROUP = "kmipkit-example-by-policy"


def with_group(item: Item) -> Item:
    """A copy of `item` with the group in every Attributes that has none."""
    if item.type != ItemType.STRUCTURE:
        return item
    copy = Item.structure(item.tag, *(with_group(child) for child in item))
    if item.tag == Tag.ATTRIBUTES and item.child(Tag.OBJECT_GROUP) is None:
        copy.add(Item.text(Tag.OBJECT_GROUP, GROUP))
    return copy


def policy(message: Item) -> Verdict:
    """The rule: given every request message (without the credentials of
    its header), returns Send() to send it as it is, Refuse to refuse it, or
    Fill with the message to send instead. A batch is one message: every
    request in it is looked at. The message is a copy: changing it changes
    nothing, only what is returned counts."""
    filled = Item.structure(message.tag)
    for item in message:
        child = item.child(Tag.OPERATION)
        operation = None if child is None else child.get_enumeration()
        if operation == Operation.CREATE_KEY_PAIR:
            return Refuse("key pairs are not allowed, only AES keys")
        if operation != Operation.CREATE:
            filled.add(item)
            continue
        algorithm = item.find(Tag.CRYPTOGRAPHIC_ALGORITHM)
        if algorithm is None:
            return Refuse("the request does not say the algorithm: only AES is allowed")
        if algorithm.get_enumeration() != CryptographicAlgorithm.AES:
            # Refused, not changed: the program asked for this algorithm.
            named = name_of(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm.get_enumeration() or 0)
            return Refuse(f"{named} keys are not allowed, only AES")
        filled.add(with_group(item))
    return Fill(filled)


def example(client: Client) -> None:
    # 1. A key the rule lets through, filled with the group. What would be
    #    sent shows it, without sending anything.
    request = operations.CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    if GROUP in client.preview_request(request):
        print(f"the request carries the group {GROUP}, which the program did not write")
    key = client.send(request).unique_identifier
    print(f"created {key}")
    try:
        # 2. A key the rule refuses: nothing reaches the server.
        try:
            refused = client.create_symmetric_key(
                CryptographicAlgorithm.TRIPLE_DES, 192, KeyPurpose.ENCRYPT
            )
            print("the rule let a Triple DES key through", file=sys.stderr)
            retire(client, refused.unique_identifier)
        except Refused as error:
            print(f"refused: {error.message}")

        # 3. Without the rule, requests go as the program wrote them.
        client.set_request_hook(None)
    finally:
        retire(client, key)
    print(f"destroyed {key}")


def main() -> int:
    # Given where the client is made: every request of this client, and of
    # every client of a pool made with these options, passes through it.
    settings = options()
    settings.request_hook = policy
    try:
        with Client(settings) as client:
            example(client)
    except KmipError as error:
        return report(error)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
