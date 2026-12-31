"""The names that a version took away: Python finds an old one only when it is
used, so its error says what to write now."""

from __future__ import annotations

import functools
import math
from collections.abc import Callable
from decimal import Decimal
from typing import Any, NoReturn, TypeAlias, TypeVar

_T = TypeVar("_T")


#: What to write in place of a name that is gone, or what says it of the value it is
#: given (None, if it is only read).
_Now: TypeAlias = "str | Callable[[Any], str]"


class Removed:
    """A member of a class that is gone. It is not there for `hasattr`."""

    def __init__(self, now: _Now) -> None:
        self._now = now

    def __set_name__(self, owner: type, name: str) -> None:
        self._name = name

    def said(self, value: object = None) -> str:
        now = self._now(value) if callable(self._now) else self._now
        return f"{self._name} is gone from 2.0.0 on: {now}"

    def __get__(self, instance: Any, owner: type) -> NoReturn:
        raise AttributeError(self.said())

    def __set__(self, instance: Any, value: object) -> NoReturn:
        raise AttributeError(self.said(value))


def without(**gone: _Now) -> Callable[[type[_T]], type[_T]]:
    """A class whose constructor no longer has the keywords `gone`, nor its
    objects those attributes: each with what its error says to write now."""

    def change(of: type[_T]) -> type[_T]:
        init: Any = of.__init__
        members = {}
        for name, now in gone.items():
            members[name] = Removed(now)
            members[name].__set_name__(of, name)
            setattr(of, name, members[name])

        @functools.wraps(init)
        def checked(*args: Any, **given: Any) -> None:
            for name in gone.keys() & given.keys():
                raise TypeError(f"{of.__name__}.{members[name].said(given[name])}")
            init(*args, **given)

        of.__init__ = checked  # type: ignore[method-assign]
        return of

    return change


def seconds_of(name: str, value: object) -> str:
    """`name` with `value`, of milliseconds, in seconds: every digit of it."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return name
    if isinstance(value, float) and not math.isfinite(value):
        return f"{name}={value}"
    return f"{name}={Decimal(str(value)).scaleb(-3).normalize():f}"


def in_seconds(*names: str) -> dict[str, _Now]:
    """The times that were `<name>_ms`, in milliseconds."""

    def now(name: str) -> _Now:
        def said(value: object) -> str:
            return f"times are in seconds, so write {seconds_of(name, value)}"

        return said

    return {f"{name}_ms": now(name) for name in names}
