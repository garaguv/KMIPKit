"""What the server applies to every request without being asked: its Constraints
and its defaults. They change what a check gets, so they are looked at before
the first one, whatever the suites, and again at the end: a run must not leave
others, and whoever reads a failure must know that it may be theirs. It only
reads (docs/decisions/0082).

The counterpart of verifications/runners/rust/src/settings.rs.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from kmipkit import Client, Item, KmipError, Response, tag_name, value_name
from kmipkit.constants import QueryFunction, ResultReason, Status, Tag

from .harness import Config, Way, transport_connect


class Unread(Exception):
    """A part of an answer could not be read: the flexible way keeps it apart,
    and then the rest is not all there is."""


def _some(answer: Response, had: Item | None) -> Item | None:
    """What the answer has, if it is something and nothing was left unread."""
    if answer.unread_attributes:
        raise Unread("a part of the answer could not be read")
    return had if had is not None and len(had) else None


def constraints(client: Client) -> Item | None:
    """The constraints of the server; None if it has none."""
    answer = client.get_constraints()
    return _some(answer, answer.constraints)


def defaults(client: Client) -> Item | None:
    """The defaults of the server; None if it says none."""
    answer = client.query(query_functions=[QueryFunction.QUERY_DEFAULTS_INFORMATION])
    return _some(answer, answer.defaults_information)


@dataclass(frozen=True)
class _None:
    """The server says that it has none."""

    words = "none"


@dataclass(frozen=True)
class _Some:
    """In words, to be shown, and whole, to be compared and never shown."""

    words: str
    whole: bytes = field(repr=False)


@dataclass(frozen=True)
class _NoFunction:
    """The server has no such function, or no version of the run has it."""

    words = "the server no longer says"


@dataclass(frozen=True)
class _Unreadable:
    """Nobody knows, and why."""

    why: str

    @property
    def words(self) -> str:
        return f"they could not be read ({self.why})"


_Found = _None | _Some | _NoFunction | _Unreadable


@dataclass
class Told:
    """What the screen and the report say of them."""

    # What may change the results, or did change during the run.
    warnings: list[str] = field(default_factory=list)
    # That they were looked at, and there is nothing to warn of.
    notes: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Settings:
    """The constraints and the defaults, at one moment."""

    found: tuple[tuple[str, _Found], ...]

    @staticmethod
    def look(configs: list[Config]) -> Settings:
        """Asks the server, in the newest version of the run that has each."""
        return Settings(
            (
                ("constraints", _look(configs, constraints)),
                ("defaults", _look(configs, defaults)),
            )
        )

    def before(self) -> Told:
        """Before the checks."""
        told = Told()
        for what, found in self.found:
            if isinstance(found, _None):
                told.notes.append(
                    f"The server says that it has no {what} of its own: it was asked before the "
                    "checks."
                )
            elif isinstance(found, _NoFunction):
                told.notes.append(
                    f"The server has no way to say its {what}: it was asked before the checks. If "
                    "it has any, a failure may be theirs."
                )
            elif isinstance(found, _Some):
                told.warnings.append(
                    f"The server has {what} of its own: {found.words}. They apply to what this "
                    "program asks too: the server may refuse a request or fill it in, so a "
                    "failure may be theirs."
                )
            else:
                told.warnings.append(
                    f"Nobody knows whether the server has {what} of its own: they could not be "
                    f"read ({found.why}). If it has, a failure may be theirs."
                )
        return told

    def changed(self, now: Settings) -> list[str]:
        """After the checks: one warning for each that is not what it was. What
        was not known before cannot be compared."""
        return [
            f"The {what} of the server are not those of before the run. Before: {before.words}. "
            f"Now: {after.words}. If nobody else changed them, put them back by hand."
            for (what, before), (_, after) in zip(self.found, now.found, strict=True)
            if isinstance(before, _None | _Some) and before != after
        ]


def _look(configs: list[Config], read: Callable[[Client], Item | None]) -> _Found:
    # The first transport of each version, the newest first.
    newest = {config.version: config for config in reversed(configs)}
    for version in sorted(newest, reverse=True):
        why = ""
        for way in (Way.STANDARD, Way.FLEXIBLE):
            try:
                with transport_connect(newest[version].transport, version, way) as client:
                    had = read(client)
            except KmipError as error:
                if error.is_not_in_version:
                    break
                if error.kind == Status.SERVER and error.result_reason in (
                    ResultReason.OPERATION_NOT_SUPPORTED,
                    ResultReason.FEATURE_NOT_SUPPORTED,
                ):
                    return _NoFunction()
                why = error.message or "no details"
            except Unread as error:
                why = str(error)
            else:
                if had is None:
                    return _None()
                return _Some("; ".join(_words(one) for one in had), had.encode())
        else:
            return _Unreadable(why)
    return _NoFunction()


def _words(one: Item) -> str:
    """A constraint, or a default, in words: the types of object and the
    attributes. The names of the groups, and the values that may say something
    of somebody, are not in them."""
    several = one.child(Tag.OBJECT_TYPES)
    groups = one.child(Tag.OBJECT_GROUPS)
    attributes = one.child(Tag.ATTRIBUTES)
    types = one.children(Tag.OBJECT_TYPE)
    types += several.children(Tag.OBJECT_TYPE) if several is not None else []
    words = ", ".join(_name(each) for each in types) or "every type of object"
    if groups is not None:
        words += f" in {len(groups)} object groups"
    if attributes is not None and len(attributes):
        words += f" ({', '.join(_attribute(each) for each in attributes)})"
    return words


def _name(item: Item) -> str:
    """The name of the value of an enumeration."""
    value = item.get_enumeration() or 0
    return value_name(item.tag, value) or f"0x{value:08X}"


def _attribute(attribute: Item) -> str:
    """An attribute, with its value only if it says nothing of anybody."""
    name = tag_name(attribute.tag) or f"0x{attribute.tag:06X}"
    if attribute.tag == Tag.CRYPTOGRAPHIC_ALGORITHM:
        return f"{name} {_name(attribute)}"
    if attribute.tag == Tag.CRYPTOGRAPHIC_LENGTH:
        return f"{name} {attribute.get_integer()}"
    if attribute.tag in (Tag.SENSITIVE, Tag.EXTRACTABLE):
        return f"{name} {str(attribute.get_boolean()).lower()}"
    return f"{name}, whose value is not shown"
