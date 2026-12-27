"""The C library of crypto-agility, `kmipkit_agility_c`: finding it, and
its functions and structures with the types of `kmipkit_agility.h`.

Where it is looked for, in this order: the path given to `load_library`
before anything else is used; the path in the environment variable
`KMIPKIT_AGILITY_LIBRARY`; a copy inside the package, in
`kmipkit_agility/_lib/` (what a wheel carries); the system's loader
(`ctypes.util.find_library("kmipkit_agility_c")`, then the bare file name).
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import threading
from ctypes import (
    CFUNCTYPE,
    POINTER,
    Structure,
    c_bool,
    c_char_p,
    c_int32,
    c_int64,
    c_size_t,
    c_uint16,
    c_uint32,
    c_uint64,
    c_void_p,
)
from pathlib import Path
from typing import Any

from kmipkit import Id
from kmipkit.constants import IdKind

ENVIRONMENT = "KMIPKIT_AGILITY_LIBRARY"

#: The binary interface this package is written for: KMIP_AGILITY_ABI_VERSION.
ABI = 1


class Finding(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("policy", c_char_p),
        ("rule", c_char_p),
        ("kind", c_uint32),
        ("operation", c_uint32),
        ("message", c_char_p),
        ("enforced", c_bool),
    ]


class Decision(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("verdict", c_uint32),
        ("reason", c_void_p),
        ("message", c_void_p),
        ("message_len", c_size_t),
    ]


class KeyRequest(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("kind", c_uint32),
        ("object_type", c_uint32),
        ("attributes", c_void_p),
        ("attributes_len", c_size_t),
        ("private_key_attributes", c_void_p),
        ("private_key_attributes_len", c_size_t),
        ("public_key_attributes", c_void_p),
        ("public_key_attributes_len", c_size_t),
    ]


class Bytes(Structure):
    """The core's `kmip_bytes`."""

    _fields_ = [("data", c_void_p), ("len", c_size_t)]


class Encrypted(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("unique_identifier", c_char_p),
        ("data", Bytes),
        ("iv_counter_nonce", Bytes),
        ("authenticated_encryption_tag", Bytes),
        ("authenticated_encryption_additional_data", Bytes),
        ("cryptographic_parameters", Bytes),
        ("identifier_kind", c_uint32),
    ]


class SignWith(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("recipe", c_char_p),
        ("name", c_char_p),
        ("cryptographic_parameters", Bytes),
    ]


class Signature(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("public_key", c_char_p),
        ("signature", Bytes),
        ("cryptographic_parameters", Bytes),
        ("public_key_kind", c_uint32),
    ]


class Task(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("kind", c_uint32),
        ("page_size", c_uint32),
        ("recipe", c_char_p),
        ("name", c_char_p),
        ("offset", POINTER(c_uint32)),
        ("options", c_uint32),
        ("encrypted", POINTER(Encrypted)),
        ("cryptographic_parameters", Bytes),
        ("data", Bytes),
        ("keys", POINTER(SignWith) * 2),
        ("signatures", POINTER(Signature) * 2),
    ]


class Renewal(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("certificate", c_char_p),
        ("offset", POINTER(c_uint32)),
        ("public_key", c_char_p),
        ("certificate_request", Bytes),
        ("attributes", Bytes),
        ("certificate_kind", c_uint32),
        ("public_key_kind", c_uint32),
    ]


class Step(Structure):
    pass


Step._fields_ = [
    ("size", c_size_t),
    ("operation", c_uint32),
    ("maximum_items", c_int32),
    ("offset_items", c_int32),
    ("offset", c_uint32),
    ("has_offset", c_bool),
    ("problems", c_uint32),
    ("unique_identifier", c_void_p),
    ("public_key", c_void_p),
    ("items", c_void_p),
    ("items_len", c_size_t),
    ("json", c_void_p),
    ("fields", c_void_p),
    ("fields_len", c_size_t),
    ("ephemeral", c_bool),
    ("next", POINTER(Step)),
    ("encrypted", POINTER(Encrypted)),
    ("signatures", POINTER(Signature) * 2),
    ("checks", c_uint32 * 2),
    ("check_whys", c_char_p * 2),
    ("owner", c_void_p),
]


#: With `connect_user`, and the kmip_agility_connecting to answer.
ConnectFunction = CFUNCTYPE(None, c_void_p, c_void_p)


class Connection(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("host", c_char_p),
        ("port", c_uint16),
        ("ca_file", c_char_p),
        ("certificate_file", c_char_p),
        ("key_file", c_char_p),
        ("version", c_uint32),
        ("profile_product", c_char_p),
        ("profile_version", c_char_p),
        ("timeout_ms", c_uint64),
        ("options", c_void_p),
        ("credentials", Bytes),
        ("connect", ConnectFunction),
        ("connect_user", c_void_p),
    ]


class StoreOptions(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("every_ms", c_uint64),
        ("floor", c_void_p),
        ("signed_by", POINTER(c_void_p)),
        ("signed_by_count", c_size_t),
        ("reconnect_shortest_ms", c_uint64),
        ("reconnect_longest_ms", c_uint64),
        ("remember_serials", c_char_p),
        ("when_unavailable", c_uint32),
    ]


class Change(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("policy", c_char_p),
        ("kind", c_uint32),
        ("message", c_char_p),
    ]


class CentralOptions(Structure):
    _fields_ = [
        ("size", c_size_t),
        ("folder", c_char_p),
        ("certificate_file", c_char_p),
        ("key_file", c_char_p),
        ("ca_file", c_char_p),
        ("address", c_char_p),
        ("every_ms", c_uint64),
        ("ping_ms", c_uint64),
        ("signed_by", POINTER(c_void_p)),
        ("signed_by_count", c_size_t),
        ("clients_file", c_char_p),
        ("state_folder", c_char_p),
        ("handshakes", c_size_t),
        ("handshakes_per_address", c_size_t),
        ("handshake_timeout_ms", c_uint64),
        ("max_connections", c_size_t),
        ("cipher_list", c_char_p),
        ("cipher_suites", c_char_p),
        ("minimum_tls_version", c_uint32),
        ("message_timeout_ms", c_uint64),
        ("certificate_pem", Bytes),
        ("key_pem", Bytes),
        ("pkcs12", Bytes),
        ("pkcs12_password", c_char_p),
        ("key_passphrase", c_char_p),
        ("ca_pem", Bytes),
        ("timeout_ms", c_int64),
        ("accept_timeout_ms", c_int64),
        ("max_message_size", c_size_t),
        ("max_depth", c_size_t),
    ]


FindingListener = CFUNCTYPE(None, c_void_p, POINTER(Finding))
ChangeListener = CFUNCTYPE(None, c_void_p, POINTER(Change))

_P = c_void_p
_PP = POINTER(c_void_p)
_S = c_uint32

#: Every function: its result and its arguments.
FUNCTIONS: dict[str, tuple[Any, tuple[Any, ...]]] = {
    "kmip_agility_abi_version": (c_uint32, ()),
    "kmip_agility_error_status": (c_uint32, (_P,)),
    "kmip_agility_error_message": (c_char_p, (_P,)),
    "kmip_agility_error_line": (c_size_t, (_P,)),
    "kmip_agility_error_column": (c_size_t, (_P,)),
    "kmip_agility_error_key": (c_char_p, (_P,)),
    "kmip_agility_error_named": (c_char_p, (_P,)),
    "kmip_agility_error_replaced": (c_char_p, (_P, c_size_t)),
    "kmip_agility_error_waiting": (c_char_p, (_P, c_size_t)),
    "kmip_agility_error_named_kind": (c_uint32, (_P,)),
    "kmip_agility_error_replaced_kind": (c_uint32, (_P, c_size_t)),
    "kmip_agility_error_waiting_kind": (c_uint32, (_P, c_size_t)),
    "kmip_agility_error_check": (c_uint32, (_P, c_size_t)),
    "kmip_agility_error_check_why": (c_char_p, (_P, c_size_t)),
    "kmip_agility_error_free": (None, (_P,)),
    "kmip_agility_string_free": (None, (_P,)),
    "kmip_agility_policy_from_yaml": (_S, (c_char_p, _PP, _PP)),
    "kmip_agility_policy_from_file": (_S, (c_char_p, _PP, _PP)),
    "kmip_agility_policy_from_signed_yaml": (_S, (c_char_p, _PP, c_size_t, _PP, _PP)),
    "kmip_agility_policy_under": (_S, (_P, _P, _PP, _PP)),
    "kmip_agility_policy_recipe": (
        _S,
        (_P, c_char_p, POINTER(KeyRequest), POINTER(c_uint64), _PP),
    ),
    "kmip_agility_policy_clone": (_P, (_P,)),
    "kmip_agility_policy_name": (c_char_p, (_P,)),
    "kmip_agility_policy_version": (c_char_p, (_P,)),
    "kmip_agility_policy_serial": (c_uint64, (_P,)),
    "kmip_agility_policy_deprecated": (c_bool, (_P,)),
    "kmip_agility_policy_recipe_count": (c_size_t, (_P,)),
    "kmip_agility_policy_recipe_name": (c_char_p, (_P, c_size_t)),
    "kmip_agility_policy_free": (None, (_P,)),
    "kmip_agility_signing_key_from_pem": (_S, (_P, c_size_t, _PP, _PP)),
    "kmip_agility_signing_key_sign": (_S, (_P, c_char_p, _PP, _PP)),
    "kmip_agility_signing_key_sign_with": (_S, (_P, c_char_p, c_char_p, _PP, _PP)),
    "kmip_agility_inventory_export": (_S, (c_char_p, c_uint32, _PP, _PP)),
    "kmip_agility_inventory_cbom": (_S, (c_char_p, c_char_p, _PP, _PP)),
    "kmip_agility_inventory_start": (_S, (c_uint32, c_uint32, _PP, _PP)),
    "kmip_agility_certificates_start": (_S, (c_uint64, c_uint32, c_uint32, _PP, _PP)),
    "kmip_agility_renewal_start": (_S, (POINTER(Renewal), c_uint32, _PP, _PP)),
    "kmip_agility_signing_key_free": (None, (_P,)),
    "kmip_agility_trusted_key_from_pem": (_S, (_P, c_size_t, _PP, _PP)),
    "kmip_agility_trusted_key_free": (None, (_P,)),
    "kmip_agility_guard_new": (_S, (_P, c_uint32, _PP, _PP)),
    "kmip_agility_guard_free": (None, (_P,)),
    "kmip_agility_guard_set_policy": (_S, (_P, _P, _PP)),
    "kmip_agility_guard_set_mode": (_S, (_P, c_uint32, _PP)),
    "kmip_agility_guard_mode": (c_uint32, (_P,)),
    "kmip_agility_guard_set_tag": (_S, (_P, c_uint32, _PP)),
    "kmip_agility_guard_tag": (c_uint32, (_P,)),
    "kmip_agility_guard_policies": (_S, (_P, _PP, _PP)),
    "kmip_agility_guard_on_finding": (_S, (_P, FindingListener, _P, _PP)),
    "kmip_agility_guard_decide": (_S, (_P, c_char_p, c_size_t, POINTER(Decision), _PP)),
    "kmip_agility_decision_free": (None, (POINTER(Decision),)),
    "kmip_agility_guard_key_request": (
        _S,
        (_P, c_char_p, c_char_p, c_uint32, POINTER(KeyRequest), _PP),
    ),
    "kmip_agility_key_request_free": (None, (POINTER(KeyRequest),)),
    "kmip_agility_guard_start": (_S, (_P, POINTER(Task), c_uint32, _PP, _PP)),
    "kmip_agility_steps_answer": (None, (_P, c_char_p, c_size_t, c_char_p, c_bool)),
    "kmip_agility_steps_next": (_S, (_P, POINTER(Step), _PP)),
    "kmip_agility_step_free": (None, (POINTER(Step),)),
    "kmip_agility_steps_free": (None, (_P,)),
    "kmip_agility_profile_load_file": (_S, (c_char_p, _PP)),
    "kmip_agility_profile_load_text": (_S, (c_char_p, _PP)),
    "kmip_agility_connecting_use": (_S, (_P, POINTER(Connection), _PP)),
    "kmip_agility_connecting_fail": (_S, (_P, c_char_p, _PP)),
    "kmip_agility_source_folder": (_S, (c_char_p, _PP, _PP)),
    "kmip_agility_source_kmip": (_S, (POINTER(Connection), POINTER(c_char_p), c_size_t, _PP, _PP)),
    "kmip_agility_source_central": (_S, (POINTER(Connection), _PP, _PP)),
    "kmip_agility_source_free": (None, (_P,)),
    "kmip_agility_store_new": (_S, (_P, POINTER(StoreOptions), _PP, _PP)),
    "kmip_agility_store_free": (None, (_P,)),
    "kmip_agility_store_guard": (_S, (_P, c_uint32, _PP, _PP)),
    "kmip_agility_store_policies": (_S, (_P, _PP, _PP)),
    "kmip_agility_stored_count": (c_size_t, (_P,)),
    "kmip_agility_stored_policy": (_P, (_P, c_size_t)),
    "kmip_agility_stored_fingerprint": (c_char_p, (_P, c_size_t)),
    "kmip_agility_stored_free": (None, (_P,)),
    "kmip_agility_policy_report": (_S, (_P, c_uint32, c_char_p, c_size_t, _PP, _PP)),
    "kmip_agility_store_check_with": (_S, (_P, c_char_p, POINTER(Connection), _PP)),
    "kmip_agility_store_refresh": (_S, (_P, _PP, _PP)),
    "kmip_agility_changes_count": (c_size_t, (_P,)),
    "kmip_agility_changes_at": (POINTER(Change), (_P, c_size_t)),
    "kmip_agility_changes_free": (None, (_P,)),
    "kmip_agility_store_on_change": (_S, (_P, ChangeListener, _P, _PP)),
    "kmip_agility_strings_count": (c_size_t, (_P,)),
    "kmip_agility_strings_at": (c_char_p, (_P, c_size_t)),
    "kmip_agility_strings_free": (None, (_P,)),
    "kmip_agility_validate": (_S, (c_char_p, c_char_p, _PP, c_size_t, c_char_p, _PP, _PP)),
    "kmip_agility_deprecate": (_S, (c_char_p, c_char_p, _P, _PP, _PP)),
    "kmip_agility_restore": (_S, (c_char_p, c_char_p, _P, _PP, _PP)),
    "kmip_agility_central_start": (_S, (POINTER(CentralOptions), _PP, _PP)),
    "kmip_agility_central_address": (c_char_p, (_P,)),
    "kmip_agility_central_port": (c_uint16, (_P,)),
    "kmip_agility_central_refresh": (_S, (_P, _PP, _PP)),
    "kmip_agility_central_status": (_S, (_P, _PP, _PP)),
    "kmip_agility_status_has_trouble": (_S, (c_char_p, POINTER(c_bool), _PP)),
    "kmip_agility_central_clients": (_S, (_P, _PP, _PP)),
    "kmip_agility_central_policies": (_S, (_P, _PP, _PP, _PP)),
    "kmip_agility_step_identifier_kind": (c_uint32, (POINTER(Step),)),
    "kmip_agility_central_check": (_S, (_P, c_char_p, c_char_p, c_uint64, _PP, _PP)),
    "kmip_agility_check_with_server": (_S, (c_char_p, c_char_p, c_char_p, c_uint64, _PP, _PP)),
    "kmip_agility_central_free": (None, (_P,)),
}

_lock = threading.Lock()
_library: ctypes.CDLL | None = None


def _file_names() -> list[str]:
    if sys.platform == "win32":
        return ["kmipkit_agility_c.dll"]
    # And the name an installed library has for its ABI, as the core's.
    if sys.platform == "darwin":
        return ["libkmipkit_agility_c.dylib", f"libkmipkit_agility_c.{ABI}.dylib"]
    return ["libkmipkit_agility_c.so", f"libkmipkit_agility_c.so.{ABI}"]


#: The functions added after 1.0.0, from 1.1.0 of the library on: an older library
#: lacks them, and only their calls fail.
LATER = frozenset(
    {
        "kmip_agility_inventory_export",
        "kmip_agility_inventory_cbom",
        "kmip_agility_inventory_start",
        "kmip_agility_certificates_start",
        "kmip_agility_renewal_start",
        "kmip_agility_policy_recipe",
        "kmip_agility_central_clients",
        "kmip_agility_central_policies",
        "kmip_agility_policy_under",
        "kmip_agility_signing_key_sign_with",
        "kmip_agility_status_has_trouble",
        "kmip_agility_step_identifier_kind",
        "kmip_agility_error_named_kind",
        "kmip_agility_error_replaced_kind",
        "kmip_agility_error_waiting_kind",
        "kmip_agility_connecting_use",
        "kmip_agility_connecting_fail",
    }
)


def _check_abi(library: ctypes.CDLL) -> None:
    """Refuses a library of another binary interface than the package's."""
    try:
        function: Any = library.kmip_agility_abi_version
    except AttributeError:
        raise OSError(
            f"{library._name} has no function kmip_agility_abi_version: it is not the "
            f"kmipkit-agility library, or one older than this package can use (it needs ABI {ABI})"
        ) from None
    function.restype = c_uint32
    function.argtypes = []
    found = int(function())
    if found != ABI:
        raise OSError(
            f"{library._name} has ABI {found} of the kmipkit-agility library, and this package "
            f"needs ABI {ABI}: use a release of kmipkit_agility_c with ABI {ABI} (docs/releases.md)"
        )


def load_library(path: str | os.PathLike[str] | None = None) -> ctypes.CDLL:
    """Loads the library, from `path` if given, and declares its functions.
    Called by the first use of the package; call it first to name the file."""
    global _library  # noqa: PLW0603 - loaded once, for the process
    with _lock:
        if _library is not None:
            return _library
        if path is not None:
            candidates = [os.fspath(path)]
        elif os.environ.get(ENVIRONMENT):
            candidates = [os.environ[ENVIRONMENT]]
        else:
            bundled = Path(__file__).parent / "_lib"
            candidates = [str(bundled / n) for n in _file_names() if (bundled / n).is_file()]
            found = ctypes.util.find_library("kmipkit_agility_c")
            if found is not None:
                candidates.append(found)
            candidates.extend(_file_names())
        problems: list[str] = []
        for candidate in candidates:
            try:
                if sys.platform == "win32" and os.path.isdir(os.path.dirname(candidate)):
                    # The DLLs it needs (OpenSSL's) are looked for next to it too.
                    os.add_dll_directory(os.path.dirname(os.path.abspath(candidate)))
                library = ctypes.CDLL(candidate)
                break
            except OSError as why:
                problems.append(f"{candidate}: {why}")
        else:
            raise OSError(
                "cannot load the kmipkit-agility library (kmipkit_agility_c): name its file "
                f"with the environment variable {ENVIRONMENT} or load_library(path) "
                "(docs/python/agility.md); tried " + "; ".join(problems)
            )
        _check_abi(library)
        for name, (result, arguments) in FUNCTIONS.items():
            function = getattr(library, name, None)
            if function is None:
                if name in LATER:
                    continue
                raise OSError(
                    f"{library._name} has no function {name}: it is not the "
                    "kmipkit-agility library this package was made for"
                )
            function.restype = result
            function.argtypes = list(arguments)
        _library = library
        return library


def lib() -> Any:
    """The library, loaded on first use."""
    return _library if _library is not None else load_library()


def needs_130(function: str) -> None:
    """Refuses a library that does not have `function`, added in its 1.3.0."""
    if not hasattr(lib(), function):
        raise NotImplementedError("the kmipkit_agility_c library is older than 1.3.0")


def needs_150() -> None:
    """Refuses a library that does not ask for a connection, as its 1.5.0 does."""
    if not hasattr(lib(), "kmip_agility_connecting_use"):
        raise NotImplementedError("the kmipkit_agility_c library is older than 1.5.0")


def identifier(text: str, kind: int | None) -> str | Id:
    """The identifier `text`, of the kind of number `kind` (`KMIP_ID_*`): the
    text itself, or an `Id` if it is a *Reference* of KMIP 3.0."""
    return Id(IdKind(kind), text) if kind else text


def kind_of(function: str, *arguments: Any) -> int:
    """What `function` says of an identifier; an older library lacks it, and
    then it is a text."""
    said = getattr(lib(), function, None)
    return 0 if said is None else int(said(*arguments))
