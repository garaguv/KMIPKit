"""What `Client.rotate_key` did."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from . import _convert, _ffi
from .errors import _text

if TYPE_CHECKING:
    from ._core import Id

__all__ = ["KeyProblem", "RotatedKey"]


@dataclass(frozen=True, kw_only=True)
class KeyProblem:
    """Something that is not as it should be although the new key was made
    (`RotatedKey.problems`). `str(problem)` is its message. From 2.0.0 on.

    Attributes:
        kind: What it is, for a program to decide by (`KeyProblemKind`).
        message: The same in words, with the identifier of the key.
    """

    kind: int
    message: str

    def __str__(self) -> str:
        return self.message


@dataclass(frozen=True, kw_only=True)
class RotatedKey:
    """What `Client.rotate_key` did: the server has the new key, whatever
    `problems` says. From 2.0.0 on.

    Attributes:
        unique_identifier: The new key; of a pair, the private one.
        public_key: Of a pair, the new public key; else None.
        state: The state of the new key (`State`), or None if it could not be
            read.
        public_state: Of a pair, the state of the new public key, or None.
        replaced: The key it replaces, which the server keeps: what decrypts the
            data that was encrypted before.
        replaced_public_key: Of a pair, the public key that was replaced; else
            None.
        replaced_state: The state the server left the replaced key in, or None
            if it could not be read.
        replaced_public_state: Of a pair, the state of the replaced public key,
            or None.
        problems: What is not as it should be although the new key was made.
            Empty if nothing is.
    """

    unique_identifier: str | Id
    public_key: str | Id | None
    state: int | None
    public_state: int | None
    replaced: str | Id
    replaced_public_key: str | Id | None
    replaced_state: int | None
    replaced_public_state: int | None
    problems: tuple[KeyProblem, ...]

    # What `kmip_response_free` and a completion take for a response.
    _C = _ffi.kmip_rotated_key

    @classmethod
    def _read(cls, c: Any) -> RotatedKey:
        return cls(
            unique_identifier=_convert._read_id(c.unique_identifier) or "",
            public_key=_convert._read_id(c.public_key) if c.is_pair else None,
            state=c.state or None,
            public_state=c.public_state or None,
            replaced=_convert._read_id(c.replaced) or "",
            replaced_public_key=_convert._read_id(c.replaced_public_key) if c.is_pair else None,
            replaced_state=c.replaced_state or None,
            replaced_public_state=c.replaced_public_state or None,
            problems=tuple(
                KeyProblem(kind=problem.kind, message=_text(problem.message) or "")
                for problem in c.problems.items[: c.problems.count]
            ),
        )
