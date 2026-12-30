"""Finding and loading the C library, `kmipkit_c`.

Where it is looked for, in this order:

1. the path given to `load_library` before anything else is used;
2. the path in the environment variable `KMIPKIT_LIBRARY`;
3. a copy inside the package, in `kmipkit/_lib/` (what a wheel built for one
   platform carries);
4. one installed on the system: what `ctypes.util.find_library("kmipkit_c")`
   finds, then the file name, which the loader looks for where it always does
   (`LD_LIBRARY_PATH`...; on macOS, in `/usr/local/lib`).

The working directory is never one of them, and a program with more rights
than who started it (setuid) does not read 2.

Once loaded, every function is declared with the types of the header
(`_ffi.FUNCTIONS`), so that ctypes converts the arguments as C expects, and
the binary interface of the library (`kmip_abi_version()`) must be the one
the package was generated for (`_ffi.KMIP_ABI_VERSION`). The version of the
library is only information: the package and the library are released
apart (docs/releases.md).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading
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
    # The name an installed library has for its ABI, which the system
    # keeps when the development link (libkmipkit_c.so) is not installed.
    if sys.platform == "darwin":
        return ["libkmipkit_c.dylib", f"libkmipkit_c.{ABI}.dylib"]
    return ["libkmipkit_c.so", f"libkmipkit_c.so.{ABI}"]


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


def installed(name: str, files: list[str]) -> list[str]:
    """The library `name`, of one of these `files`, where it may be installed
    on the system."""
    found = ctypes.util.find_library(name)
    # On Windows and macOS it is a path, which may be one of the working
    # directory; on Linux a name, for the loader, which does not look there.
    if sys.platform in ("win32", "darwin") and found is not None and not os.path.isabs(found):
        found = None
    return files if found is None else [found, *files]


def open_library(path: str) -> ctypes.CDLL:
    """The library in the file `path`. A name without a directory is one
    installed on the system, and never one of the working directory."""
    if sys.platform == "darwin" and "/" not in path:
        # Its loader would look there too.
        path = f"/usr/local/lib/{path}"
    if sys.platform == "win32":
        # The DLLs it needs (OpenSSL's) are looked for next to it too. A bare
        # name has no directory: the working one is not searched for it.
        directory = os.path.dirname(path)
        if os.path.isdir(directory):
            os.add_dll_directory(os.path.abspath(directory))
    return ctypes.CDLL(path)


def _candidates(explicit: str | os.PathLike[str] | None) -> list[str]:
    if explicit is not None:
        return [os.fspath(explicit)]
    named = from_environment(ENVIRONMENT)
    if named:
        return [named]
    found: list[str] = []
    bundled = Path(__file__).parent / "_lib"
    for name in _file_names():
        if (bundled / name).is_file():
            found.append(str(bundled / name))
    return found + installed("kmipkit_c", _file_names())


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
    the file and both numbers, unless `check_abi` is False. Its version
    (`library_version()`) is only information.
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
        for candidate in _candidates(path):
            try:
                library = open_library(candidate)
            except OSError as error:
                problems.append(f"{candidate}: {error}")
                continue
            # Before the functions are declared: a library of another ABI
            # may lack some, and the number says more than a missing name.
            problem = _abi_problem(library) if check_abi else None
            if problem is not None:
                raise OSError(f"{library._name}: {problem}")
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
