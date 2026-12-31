"""The names that a version took away: Python finds an old one only when it is
used, so its error says what to write now."""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, NoReturn, TypeVar

_T = TypeVar("_T")


class Removed:
    """A member of a class that is gone. It is not there for `hasattr`."""

    def __init__(self, now: str, version: str = "2.0.0") -> None:
        self._now = now
        self._version = version

    def __set_name__(self, owner: type, name: str) -> None:
        self._name = name

    def __get__(self, instance: Any, owner: type) -> NoReturn:
        raise AttributeError(f"{self._name} is gone from {self._version} on: write {self._now}")


def without(**gone: str) -> Callable[[type[_T]], type[_T]]:
    """A class whose constructor no longer has the keywords `gone`, each with
    what its error says to write now."""

    def change(of: type[_T]) -> type[_T]:
        init: Any = of.__init__

        @functools.wraps(init)
        def checked(*args: Any, **given: Any) -> None:
            for name in gone.keys() & given.keys():
                raise TypeError(f"{of.__name__}.{name} is gone from 2.0.0 on: {gone[name]}")
            init(*args, **given)

        of.__init__ = checked  # type: ignore[method-assign]
        return of

    return change
