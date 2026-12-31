"""The names that a version took away: Python finds an old one only when it is
used, so its error says what to write now."""

from __future__ import annotations

from typing import Any, NoReturn


class Removed:
    """A member of a class that is gone. It is not there for `hasattr`."""

    def __init__(self, now: str, version: str = "2.0.0") -> None:
        self._now = now
        self._version = version

    def __set_name__(self, owner: type, name: str) -> None:
        self._name = name

    def __get__(self, instance: Any, owner: type) -> NoReturn:
        raise AttributeError(f"{self._name} is gone from {self._version} on: write {self._now}")
