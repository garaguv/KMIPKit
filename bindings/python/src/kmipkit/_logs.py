"""The library's logs, in Python's `logging`.

The C library gives each line to one function, kept here for as long as the
program runs; it gives the line to the logger of its part of the library:
`kmipkit.client` for `kmipkit::client`, and so on, all under `kmipkit`.
"""

from __future__ import annotations

import atexit
import contextlib
import logging
import threading
from collections.abc import Callable
from ctypes import c_void_p
from typing import Any

from . import _ffi, _library
from .constants import LogLevel
from .errors import check, in_python

#: The logger every logger of the library is under. Without a handler of the
#: program's, its lines go nowhere.
LOGGER = logging.getLogger("kmipkit")
LOGGER.addHandler(logging.NullHandler())

#: The level of `logging` for the most detailed lines, below `DEBUG`.
TRACE = 5

_TO_PYTHON: dict[int, int] = {
    LogLevel.ERROR: logging.ERROR,
    LogLevel.WARN: logging.WARNING,
    LogLevel.INFO: logging.INFO,
    LogLevel.DEBUG: logging.DEBUG,
    LogLevel.TRACE: TRACE,
}

_NAMES = {
    "off": LogLevel.OFF,
    "error": LogLevel.ERROR,
    "warn": LogLevel.WARN,
    "warning": LogLevel.WARN,
    "info": LogLevel.INFO,
    "debug": LogLevel.DEBUG,
    "trace": LogLevel.TRACE,
}

#: What comes before the hint in the line of a failure.
_HINT = "; hint: "

#: Held while the logs are turned on or off, but by a handler that does it
#: while it is given a line: whoever holds it may be waiting for that line.
_lock = threading.Lock()
#: `active` on a thread that is giving a line to its logger.
_in_a_line = threading.local()
_at_exit = False
#: Whether the interpreter is ending: the library is not to call it any more.
_ended = False
#: The level the logger `kmipkit` had before `enable_logging` changed it.
_level_before: int | None = None


def _line(context: Any, level: int, target: bytes, text: bytes) -> None:
    """Called by the library, from any thread, for each line."""
    del context
    before = in_a_line()
    _in_a_line.active = True
    try:
        logger = _logger(target.decode("utf-8", "replace"))
        of = _level(level)
        if logger.isEnabledFor(of):
            logger.log(of, "%s", _in_python(level, text.decode("utf-8", "replace")))
    except Exception:  # noqa: BLE001 - nothing may be raised into the library
        return
    finally:
        _in_a_line.active = before


def in_a_line() -> bool:
    """Whether this thread is giving a line to its logger."""
    return bool(getattr(_in_a_line, "active", False))


def _logger(target: str) -> logging.Logger:
    """`kmipkit.client` for `kmipkit::client`; `kmipkit` for what is not a
    part of the library that is known."""
    if not target.startswith("kmipkit::"):
        return LOGGER
    return logging.getLogger(target.replace("::", "."))


def _level(number: int) -> int:
    """The level of a line; what is more detailed than any known is `TRACE`."""
    return _TO_PYTHON.get(number, TRACE)


def _in_python(level: int, line: str) -> str:
    """The line of a failure with its hint, if it has one, in the names of
    Python; the rest as it is: it may be the server's words. The first
    `; hint: ` of such a line is the library's: it escapes those of the
    server."""
    if level != LogLevel.ERROR:
        return line
    failure, separator, hint = line.partition(_HINT)
    return failure + separator + in_python(hint)


# Kept for the life of the program: the library holds its address.
_FUNCTION = _ffi.kmip_log_function(_line)
_NO_FUNCTION = _ffi.kmip_log_function(0)

#: What the program said last, for a library that is loaded later; None if
#: nothing, and then it is the environment that says.
_said: tuple[LogLevel, Any] | None = None
#: The `kmip_log_set` of the other libraries of KMIPKit in the program.
_others: list[Callable[[int, Any], object]] = []


def also(log_set: Callable[[int, Any], object]) -> None:
    """The logs of another library of KMIPKit, `kmipkit_agility_c`, go where
    these do, from now on: `log_set` is given the level and the function."""
    with _setting():
        _others.append(log_set)
        if _said is not None:
            log_set(int(_said[0]), _said[1])


def _number(level: int | str) -> LogLevel:
    if isinstance(level, bool) or not isinstance(level, (int, str)):
        raise TypeError(f"a level is a number of `logging` or a name, not {type(level).__name__}")
    if isinstance(level, str):
        number = _NAMES.get(level.strip().lower())
        if number is None:
            raise ValueError(f"{level!r} is not a level: {', '.join(_NAMES)}")
        return number
    # The most detailed lines `logging` would let through at this level.
    for known, of in reversed(_TO_PYTHON.items()):
        if of >= level:
            return LogLevel(known)
    return LogLevel.ERROR if level <= logging.CRITICAL else LogLevel.OFF


def enable_logging(level: int | str = logging.DEBUG) -> None:
    """Turns the library's logs on: each line, from `level` up, goes to the
    logger of its part of the library (`kmipkit.client`,
    `kmipkit.transport`, `kmipkit.pool`, `kmipkit.profiles`,
    `kmipkit.listener`, `kmipkit.ffi`, and `kmipkit.agility` for those of
    `kmipkit-agility`, from 1.6.0 on), all under `kmipkit`.

        logging.basicConfig()                 # where the program's logs go
        kmipkit.enable_logging(logging.DEBUG)

    `level` is one of `logging` (`logging.ERROR` to `logging.DEBUG`, and
    `kmipkit.TRACE`, 5, for each message as text) or a name (`"debug"`,
    `"trace"`...). It is also given to the logger `kmipkit`, so that the
    lines pass it whatever the level of the program's other logs. Where they
    go is the program's `logging` configuration: without one, nowhere.

    The logs are off by default. Without changing the program,
    `KMIPKIT_LOG=debug` turns them on to the standard error, and
    `KMIPKIT_LOG_FILE` to a file; what this function sets wins over both. A
    line never carries a secret (keys, passwords, the data of cryptographic
    operations); it does carry host names and the identifiers and names of
    objects.

    When it returns, no line is being written any more for what was set
    before. A handler may call it, or `disable_logging`, while it is given a
    line: then it does not wait for the lines of other threads. Not to be
    called holding a lock that a handler needs. Once the interpreter is
    ending the logs are off, and this does nothing.
    """
    number = _number(level)
    if number is LogLevel.OFF:
        disable_logging()
        return
    global _at_exit, _level_before  # noqa: PLW0603 - the logs of the process
    with _setting():
        if _ended:
            return
        if not _at_exit:
            # Before the interpreter goes, the library stops calling Python.
            atexit.register(_quiet)
            _at_exit = True
        if _level_before is None:
            _level_before = LOGGER.level
        LOGGER.setLevel(_TO_PYTHON[number])
        if number is LogLevel.TRACE and logging.getLevelName(TRACE) == f"Level {TRACE}":
            logging.addLevelName(TRACE, "TRACE")
        _set(number, _FUNCTION)
        if _ended:
            # A handler does this without the lock: the interpreter may have
            # begun to end, and turned the logs off, just before.
            _set(LogLevel.OFF, _NO_FUNCTION)


def disable_logging() -> None:
    """Turns the library's logs off, whoever turned them on, and gives the
    logger `kmipkit` the level it had. When it returns, no line is being
    given to a logger any more (unless a handler calls it while it is given
    a line)."""
    global _level_before  # noqa: PLW0603 - the logs of the process
    with _setting():
        _set(LogLevel.OFF, _NO_FUNCTION)
        if _level_before is not None:
            LOGGER.setLevel(_level_before)
            _level_before = None


def logging_level() -> int | None:
    """The level the library's logs are at now, as a number of `logging`
    (`kmipkit.TRACE` for `trace`), or None if they are off, which they are
    unless the program or the environment turned them on."""
    number = _library.lib().kmip_log_level()
    return None if number == LogLevel.OFF else _level(number)


def _setting() -> contextlib.AbstractContextManager[Any]:
    """One at a time, but for a handler in the middle of a line."""
    return contextlib.nullcontext() if in_a_line() else _lock


def _set(level: LogLevel, function: Any) -> None:
    global _said  # noqa: PLW0603 - the logs of the process
    check(_library.lib().kmip_log_set(int(level), function, None), c_void_p())
    _said = (level, function)
    for log_set in _others:
        log_set(int(level), function)


def _quiet() -> None:
    """At the exit of the interpreter: off, for good."""
    global _ended  # noqa: PLW0603 - the logs of the process
    _ended = True
    library = _library.loaded()
    if library is not None:
        with _lock:
            library.kmip_log_set(int(LogLevel.OFF), _NO_FUNCTION, None)
            for log_set in _others:
                log_set(int(LogLevel.OFF), _NO_FUNCTION)
