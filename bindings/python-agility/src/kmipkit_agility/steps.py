"""A task of crypto-agility a request at a time, which the program sends
(docs/agility.md, "A task a request at a time")."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine, Generator
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Generic, TypeVar

from kmipkit import Item, Request
from kmipkit.constants import Version
from kmipkit.operations import DecryptResponse, EncryptResponse

_T = TypeVar("_T")


@dataclass(frozen=True)
class Step:
    """A `request` to send, which may have a plaintext: do not log it.
    `ephemeral`: whether its batch item says *Ephemeral*
    (`kmipkit.Batch.ephemeral`), so that the server does not return the data.
    `send_once`: whether not to send it again if its answer is lost: every one that
    is not a read (from 2.0.0 on)."""

    request: Request[Any]
    ephemeral: bool = False
    send_once: bool = False


class Asked:
    """What a task waits for: the answers of `steps`, in their order, or what
    was raised in place of one, or of all."""

    def __init__(self, steps: list[Step]) -> None:
        self.steps = steps

    def __await__(self) -> Generator[Asked, list[Any], list[Any]]:
        return (yield self)


class ByHand:
    """The client of a task whose requests the program sends."""

    def __init__(self, version: Version) -> None:
        self.version = version

    async def begun(self) -> None:
        """The library has what it was given: the first request waits for `Steps.next`."""
        await Asked([])


class Steps(Generic[_T]):
    """A task that asks for its requests, and sends none: the library says each
    one and what the answers mean, and the program sends it as it wants, with a
    client, in a queue of its own, or the next one tomorrow.
    `Guard.rotate_steps` and the other functions with that ending begin one:
    they take what they are given then, and raise what is wrong in it.
    From 1.6.0 on.

    Until `next` gives none: send what it gave, and give its answer
    (`answer`), or why there is none (`fail`). Then `result` is what the task
    gives. One thread at a time uses it.

    **Give it every failure**: once the server made a key it does not end the
    task, and the new key is told. One that is not run to its end is closed,
    with `close` or as a context manager."""

    def __init__(self, version: Version, begin: Callable[[Any], Coroutine[Any, Any, _T]]) -> None:
        self._task = begin(ByHand(version))
        self._task.send(None)  # until ByHand.begun
        self._asked: list[Step] = []
        self._given: list[Any] = []
        self._ended = False
        self._done: list[_T] = []
        self._failure: BaseException | None = None

    def next(self) -> list[Step]:
        """What to send now, once the last was answered. One step: send its
        request alone (`send_raw`), and give its answer. Several: send them in
        one message, a batch, since one names the output of another, and give
        the answer of each in order, or one failure for all. None if the task
        ended.

        `ValueError` if there are not as many answers as requests: those given
        are dropped, and nothing else changes."""
        given, self._given = self._given, []
        one_for_all = len(given) == 1 and isinstance(given[0], BaseException)
        if len(given) != len(self._asked) and not one_for_all:
            raise ValueError("as many answers have to be given as requests were to be sent")
        if not self._ended:
            self._go(given if self._asked else None)
        return list(self._asked)

    def answer(self, answer: Item | DecryptResponse | EncryptResponse) -> None:
        """Gives the answer of a request: of one sent alone its *Response
        Payload*, as `send_raw` gives it, and of one of a batch what
        `BatchResults.get` gives."""
        if not isinstance(answer, (Item, DecryptResponse, EncryptResponse)):
            raise TypeError(
                "an answer is an Item, a DecryptResponse or an EncryptResponse, "
                f"not {type(answer).__name__}"
            )
        self._give(answer)

    def fail(self, why: BaseException) -> None:
        """Says why a request has no answer or, given alone, why none of the
        message has: what was raised. The task may end with it."""
        if not isinstance(why, BaseException):
            raise TypeError(f"why is an exception, not {type(why).__name__}")
        self._give(why)

    def _give(self, answer: Any) -> None:
        if not self._asked:
            raise ValueError("there is no request to answer: next() gives it")
        self._given.append(answer)

    def result(self) -> _T:
        """What the task gave, once `next` gave none: what the function of the
        same name without `_steps` returns, or raises. `ValueError` if the task
        has not ended."""
        if not self._ended:
            raise ValueError("the task has not ended: next() gives its next request")
        if self._failure is not None:
            raise self._failure
        return self._done[0]

    def close(self) -> None:
        """Ends the task, which asks for nothing more; nothing if it ended.
        `result` then raises `asyncio.CancelledError`: if the server had made
        the new key or certificate, its attribute `rotated` or `renewed` has
        what was done, as when the asyncio task of `Guard.rotate_async` is
        cancelled."""
        if self._ended:
            return
        self._go(asyncio.CancelledError("the task was closed"))

    def __enter__(self) -> Steps[_T]:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _go(self, answers: list[Any] | BaseException | None) -> None:
        """Goes on with the task until it asks again, or ends."""
        self._asked, self._given = [], []
        try:
            if isinstance(answers, BaseException):
                asked = self._task.throw(answers)
            else:
                asked = self._task.send(answers)
        except StopIteration as ended:
            self._ended = True
            self._done.append(ended.value)
        except BaseException as why:  # noqa: BLE001 - `result` raises it
            self._ended, self._failure = True, why
        else:
            self._asked = asked.steps
