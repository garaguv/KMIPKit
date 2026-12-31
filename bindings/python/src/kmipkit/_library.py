"""Finding and loading the C library, `kmipkit_c`.

Where it is looked for, in this order:

1. the path given to `load_library` before anything else is used;
2. the path in the environment variable `KMIPKIT_LIBRARY`;
3. a copy inside the package, in `kmipkit/_lib/` (what a wheel built for one
   platform carries);
4. one installed on the system, by its file name, the one of the package's
   ABI first: on Linux and the BSDs the loader looks for it where it always
   does (`LD_LIBRARY_PATH`, the system's directories); on Windows next to
   `python.exe` and in `System32`; on macOS in `/usr/local/lib`.

`ctypes.util.find_library` is not used: it runs `gcc`, `ld` or `objdump`
from `PATH` on Linux, reads `DYLD_*` and `HOME` on macOS, and searches
`PATH` on Windows, none of which a program with more rights than who started
it can trust, nor the loader of Windows searches.

The working directory and `PATH` are never searched, and a program with more
rights than who started it (setuid, setgid, capabilities) does not read 2,
nor, on macOS, `/usr/local/lib` if anybody but root may write in it.

Without a path (1 or 2), 3 and 4 are tried in turn, and the next is tried
when one does not load or is of another ABI; 4 is only looked at if 3 has
none that loads.

Once loaded, every function is declared with the types of the header
(`_ffi.FUNCTIONS`), so that ctypes converts the arguments as C expects, and
the binary interface of the library (`kmip_abi_version()`) must be the one
the package was generated for (`_ffi.KMIP_ABI_VERSION`). The version of the
library is only information: the package and the library are released
apart (docs/releases.md).
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from . import _ffi

ENVIRONMENT = "KMIPKIT_LIBRARY"

#: The binary interface of the C library this package was generated for.
ABI = _ffi.KMIP_ABI_VERSION

_lock = threading.Lock()
_library: ctypes.CDLL | None = None
#: What other libraries are given what is loaded into this one with, until it is.
_loaded_too: list[Any] = []
#: The features of the library that the loaded one was built without.
_missing: frozenset[str] = frozenset()


def _file_names() -> list[str]:
    if sys.platform == "win32":
        return ["kmipkit_c.dll"]
    # The name an installed library has for its ABI first: the development
    # link (libkmipkit_c.so) may be that of a newer ABI installed beside it.
    if sys.platform == "darwin":
        return [f"libkmipkit_c.{ABI}.dylib", "libkmipkit_c.dylib"]
    return [f"libkmipkit_c.so.{ABI}", "libkmipkit_c.so"]


def _privileged() -> bool:
    """Whether the program is setuid or setgid, or has capabilities of its own."""
    if sys.platform == "win32":
        return False
    program = ctypes.CDLL(None)
    if sys.platform == "linux":
        getauxval = program.getauxval
        getauxval.restype = ctypes.c_ulong
        getauxval.argtypes = [ctypes.c_ulong]
        return bool(getauxval(23))  # AT_SECURE of linux/auxvec.h
    return bool(program.issetugid())


def from_environment(name: str) -> str | None:
    """The environment variable `name`, which chooses a library: None in a
    program with more rights than who started it, who wrote its environment."""
    return None if _privileged() else os.environ.get(name)


#: Where a library installed on macOS is looked for: the loader would look
#: for a name alone in the working directory first.
_MACOS_DIRECTORY = "/usr/local/lib"


def _trusted(directory: str) -> bool:
    """Whether a program with more rights than who started it may load a
    library of `directory`: one of root's that nobody else may write in."""
    try:
        info = os.stat(directory)
    except OSError:
        return False
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == 0
        and info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) == 0
    )


def installed(name: str, files: list[str]) -> list[str]:
    """Where the library `name`, of one of these `files`, may be installed on
    the system: what to give `open_library`, in order.

    Not `ctypes.util.find_library`, which on Linux runs a compiler, `ld` or
    `objdump` found in `PATH` (with the rights of the program), on macOS
    reads `DYLD_LIBRARY_PATH` and `~/lib`, and on Windows searches `PATH`.
    The names alone go to the system's loader, which on Linux ignores
    `LD_LIBRARY_PATH` in a program with more rights than who started it,
    and on Windows looks next to `python.exe` and in `System32` only."""
    del name  # Kept: kmipkit-agility calls it so.
    if sys.platform == "darwin":
        if _privileged() and not _trusted(_MACOS_DIRECTORY):
            return []
        return [f"{_MACOS_DIRECTORY}/{file}" for file in files]
    return list(files)


def open_library(path: str) -> ctypes.CDLL:
    """The library in the file `path`. A name without a directory is one
    installed on the system, and never one of the working directory nor of
    `PATH`."""
    if sys.platform == "darwin" and "/" not in path:
        # Its loader would look there too.
        path = f"{_MACOS_DIRECTORY}/{path}"
    if sys.platform == "win32":
        # The DLLs it needs (OpenSSL's) are looked for next to it too, while
        # it is loaded only: the directory is not left in the search path of
        # the process, for every other DLL it loads. A bare name has no
        # directory: the working one is not searched for it.
        directory = os.path.dirname(path)
        if directory and os.path.isdir(directory):
            with os.add_dll_directory(os.path.abspath(directory)):
                return ctypes.CDLL(path)
    return ctypes.CDLL(path)


def candidates(
    explicit: str | os.PathLike[str] | None,
    environment: str,
    package: Path,
    name: str,
    files: list[str],
) -> Iterator[tuple[str, bool]]:
    """The files to try for the library `name`, and whether each was named
    (by `explicit` or the variable `environment`), as `(file, named)`: one
    that was named is the only one, and one of another ABI is an error. The
    system is only looked at once the copies in `package/_lib` are tried, and
    if none of them loaded."""
    if explicit is not None:
        yield os.fspath(explicit), True
        return
    named = from_environment(environment)
    if named:
        yield named, True
        return
    bundled = package / "_lib"
    for file in files:
        if (bundled / file).is_file():
            yield str(bundled / file), False
    yield from ((file, False) for file in installed(name, files))


def _iter_candidates(explicit: str | os.PathLike[str] | None) -> Iterator[tuple[str, bool]]:
    return candidates(explicit, ENVIRONMENT, Path(__file__).parent, "kmipkit_c", _file_names())


def _candidates(explicit: str | os.PathLike[str] | None) -> list[str]:
    """Every file that would be tried, in order."""
    return [candidate for candidate, _ in _iter_candidates(explicit)]


def _declare(library: ctypes.CDLL) -> frozenset[str]:
    """Declares every function; the features the library was built without."""
    missing: set[str] = set()
    for name, (returns, parameters) in _ffi.FUNCTIONS.items():
        try:
            function: Any = getattr(library, name)
        except AttributeError:
            if name in _ffi.OPTIONAL:
                missing.add(_ffi.OPTIONAL[name])
                continue
            raise OSError(
                f"{library._name} has no function {name}: it is not the KMIPKit "
                "library this package was generated for"
            ) from None
        function.restype = returns
        function.argtypes = list(parameters)
    return frozenset(missing)


def _abi_problem(library: ctypes.CDLL) -> str | None:
    """Why the library is not of the binary interface of the package, or None."""
    try:
        function: Any = library.kmip_abi_version
    except AttributeError:
        return (
            "it has no function kmip_abi_version: it is not the KMIPKit library, or one "
            f"older than this package can use (it needs ABI {ABI})"
        )
    function.restype = ctypes.c_uint32
    function.argtypes = []
    return abi_problem(int(function()), ABI)


def abi_problem(found: int, expected: int) -> str | None:
    """Why a library of ABI `found` cannot be used by a package generated for
    ABI `expected`, or None if it can."""
    if found == expected:
        return None
    return (
        f"it has ABI {found} of the KMIPKit library, and this package needs ABI {expected}: "
        f"use a release of kmipkit_c with ABI {expected} (docs/releases.md), or "
        "kmipkit.load_library(check_abi=False) to load it anyway"
    )


def load_library(path: str | os.PathLike[str] | None = None, *, check_abi: bool = True) -> None:
    """Loads the C library from `path`, or from where it is looked for.

    Not needed: the library is loaded the first time it is used. A program
    calls this first to say which file to use, or to find out at start that
    it cannot be found. Calling it again after the library is loaded fails,
    unless it names nothing.

    The library must have the binary interface the package was generated
    for (`abi_version()`): one of another ABI raises `OSError`, which names
    the file and both numbers, unless `check_abi` is False. When it was not
    named, the next place is tried first, and the error says each. Its
    version (`library_version()`) is only information.
    """
    if not isinstance(check_abi, bool):
        raise TypeError(f"check_abi is True or False, not {type(check_abi).__name__}")
    global _library, _missing  # noqa: PLW0603 - loaded once, for the process
    with _lock:
        if _library is not None:
            if path is None:
                return
            raise RuntimeError("the KMIPKit library is already loaded")
        problems: list[str] = []
        for candidate, named in _iter_candidates(path):
            try:
                library = open_library(candidate)
            except OSError as error:
                problems.append(f"{candidate}: {error}")
                continue
            # Before the functions are declared: a library of another ABI
            # may lack some, and the number says more than a missing name.
            problem = _abi_problem(library) if check_abi else None
            if problem is not None:
                if named:
                    raise OSError(f"{library._name}: {problem}")
                # Another, of the package's ABI, may be installed beside it.
                problems.append(f"{library._name}: {problem}")
                continue
            _missing = _declare(library)
            _library = library
            # The program loaded nothing yet: this calls none of them.
            for function in _loaded_too:
                library.kmip_loaded_also(function)
            return
        raise OSError(
            "the KMIPKit C library (kmipkit_c) cannot be loaded; build it with "
            f"`cargo build -p kmipkit-ffi` and name it in {ENVIRONMENT}, or give "
            "its path to kmipkit.load_library(). Tried: " + "; ".join(problems)
        )


def lib() -> Any:
    """The loaded library, loading it the first time."""
    if _library is None:
        load_library()
    return _library


def loaded() -> Any:
    """The library if it is loaded, without loading it: None if not."""
    return _library


def loaded_too(function: Any) -> None:
    """Gives another library of KMIPKit, by its `kmip_loaded_function`, the server
    profiles and the vendors that the program has loaded into this one, and from
    now on each that it loads."""
    with _lock:
        if _library is None:
            _loaded_too.append(function)
            return
    _library.kmip_loaded_also(function)


def has_async() -> bool:
    """Whether the library was built with its asynchronous pool."""
    lib()
    return "async" not in _missing


def has_probe() -> bool:
    """Whether the library was built with the probe."""
    lib()
    return "probe" not in _missing
