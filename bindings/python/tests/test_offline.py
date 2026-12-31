"""What needs no server: names, items, attributes, codecs, the generated
modules, and that every function of the C library is used."""

from __future__ import annotations

import ctypes
import ctypes.util
import dataclasses
import gc
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

import kmipkit
from kmipkit import Attributes, Id, Item, Naming, Options, _ffi, _library, constants, operations
from kmipkit._convert import _STRUCTURES
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    ItemType,
    NameType,
    ObjectType,
    Operation,
    State,
    Status,
    Tag,
    Version,
)
from kmipkit.vendors import Cosmian

SOURCE = Path(kmipkit.__file__).parent

# Functions of the ABI the binding has no use for, and why.
NOT_WRAPPED = {
    "kmip_loaded_also": "kmipkit-agility calls it, with its own function",
    # kmip_send_with with no call is the same, and the binding always passes one.
    "kmip_send": "kmip_send_with with a null call",
    "kmip_pool_turn_new": "kmip_pool_acquire: a thread of the program may wait",
    "kmip_pool_turn_left_ms": "as kmip_pool_turn_new",
    "kmip_pool_turn_take": "as kmip_pool_turn_new",
    "kmip_pool_turn_free": "as kmip_pool_turn_new",
    "kmip_pool_send_with": "Pool.send takes a client and sends with it",
    "kmip_async_send": "kmip_async_send_with with a null call",
    # Pool.close waits by closing the clients it lent, and both pools know
    # whether they are closed.
    "kmip_pool_close_and_wait": "Pool.close",
    "kmip_pool_is_closed": "Pool.closed",
    "kmip_async_pool_is_closed": "AsyncPool.closed",
    "kmip_async_pool_new": "kmip_async_pool_open with a null opening",
    "kmip_respond": "kmip_respond_within with neither a time nor limits",
    "kmip_respond_with": "kmip_respond_within with 0 items",
    # An error is copied into the exception at once: nothing is lent to keep.
    "kmip_error_clone": "errors are copied into a KmipError",
    # The class of an error says it (test_origin_and_logs.py compares them).
    "kmip_error_origin": "KmipServerError and KmipLibraryError",
    # The most items are given too, 0 or not.
    "kmip_item_decode_with": "Item.decode calls kmip_item_decode_within",
    # kmip_item_get_text gives the same text without a copy to free.
    "kmip_item_copy_text": "Item.get_text reads it without a copy",
    # kmip_profile_find says the same and gives the profile found.
    "kmip_profile_check": "Profile.find calls kmip_profile_find",
    # str(Version) writes the same text (test_structures.py compares them).
    "kmip_version_name": "str(Version) writes it",
    # The key keeps the identifier it was read by.
    "kmip_signing_key_private_key": "private_key_id of the key",
    # The RSA key of cryptography.py sends the Decrypt itself.
    "kmip_signing_key_decrypt": "decrypt of the RSA key read by kmipkit.cryptography",
    # C's shortcuts fill a request struct of C; the shortcut methods build the
    # same request as a dataclass (_shortcuts.py, with kmip_item_object_type and
    # the kmip_attributes_add_* the setters use), and test_shortcuts.py
    # compares each with the request form.
    "kmip_create_request_set_symmetric_key": "Client.create_symmetric_key",
    "kmip_create_request_set_aes_key": "Client.create_aes_key",
    "kmip_create_key_pair_request_set_algorithm": "Client.create_key_pair",
    "kmip_register_request_set_object": "Client.register",
    "kmip_encrypt_request_set_aead": "Client.encrypt_aes_gcm",
    "kmip_decrypt_request_set_aead": "Client.decrypt_aes_gcm",
    "kmip_locate_request_set_name": "Client.find_by_name",
    "kmip_import_request_set_wrapped_key": "Client.import_wrapped_key",
    "kmip_import_request_set_private_key_seed": "Client.import_private_key_seed",
    "kmip_get_request_set_private_key_seed": "Client.get_private_key_seed",
    # An Item read from another is a copy (Item.find, Item.child): a change is
    # made by building the new item, so nothing is lent to be changed in place.
    "kmip_item_at_mut": "items read from an Item are copies",
    # What the binding knows without asking the library.
    "kmip_pool_close_now": "Pool.close closes its clients itself",
    "kmip_settings_naming": "Settings.naming makes a Naming of Python",
    "kmip_listener_is_closed": "Listener.closed says whether close was called",
    "kmip_envelope_key": "Envelope.key gives what it was made with",
    "kmip_listener_options_verifies_clients": "ListenerOptions.verifies_clients reads its field",
    "kmip_item_find_mut": "items read from an Item are copies",
    "kmip_client_copy_tls_detail": "Client.tls_details asks for the three at once",
    "kmip_error_set_later_request": "kmipkit-agility sets nothing_was_sent of the error",
    "kmip_item_memory": "Python frees an Item as soon as nothing refers to it",
}


def test_every_function_of_the_library_is_used() -> None:
    runtime = "".join(
        path.read_text()
        for path in SOURCE.glob("*.py")
        if path.name not in ("_ffi.py", "operations.py", "constants.py", "vendors.py")
    )
    unused = [
        name
        for name in _ffi.FUNCTIONS
        if name not in NOT_WRAPPED and not re.search(rf"\b{name}\b", runtime)
    ]
    assert unused == []


def test_the_state_of_the_fips_module(tmp_path: Path) -> None:
    state = kmipkit.fips_state()
    assert state.in_use == (state.fips_by_default and state.provider_loaded)
    assert state.provider_loaded == (state.provider_version is not None)
    # The properties alone are not the module. In a process of its own:
    # OpenSSL reads its configuration once.
    configuration = tmp_path / "openssl.cnf"
    configuration.write_text(
        "openssl_conf = init\n[init]\nalg_section = algorithms\n"
        "[algorithms]\ndefault_properties = fips=yes\n"
    )
    ran = subprocess.run(
        [sys.executable, "-c", "import kmipkit; print(kmipkit.fips_state())"],
        env={**os.environ, "OPENSSL_CONF": str(configuration)},
        capture_output=True,
        text=True,
        check=True,
    )
    expected = kmipkit.FipsState(False, kmipkit.openssl_version(), True, False, None, None)
    assert ran.stdout.strip() == repr(expected)


def test_a_library_without_the_asynchronous_pool_says_so() -> None:
    class Library:
        """A kmipkit_c of today that lacks some functions."""

        _name = "kmipkit_c"

        def __init__(self, lacks: str) -> None:
            for name in _ffi.FUNCTIONS:
                if not re.fullmatch(lacks, name):
                    setattr(self, name, SimpleNamespace())

    def missing(lacks: str) -> set[str]:
        return set(_library._declare(cast(ctypes.CDLL, Library(lacks))))

    assert missing("kmip_async_.*") == {"async"}
    # One that lacks what no build leaves out is another library.
    with pytest.raises(OSError, match="kmip_pool_in_use"):
        missing("kmip_pool_in_use")


def test_what_an_interruption_leaves_is_given_to_a_function_that_frees() -> None:
    source = Path(kmipkit.__file__).parent
    given = [
        name
        for file in source.glob("*.py")
        for name in re.findall(r"\breceived\(([\w.()]+)\) as", file.read_text("utf-8"))
    ]
    assert len(given) > 10
    assert [name for name in given if "free" not in name] == []


def test_the_library_is_loaded_with_every_function() -> None:
    assert _library.has_async()
    assert re.fullmatch(r"\d+\.\d+\.\d+", kmipkit.library_version())
    assert kmipkit.openssl_version().startswith("OpenSSL ")
    assert kmipkit.abi_version() == _library.ABI == _ffi.KMIP_ABI_VERSION
    # "/.../libkmipkit_c.so.1.2.0", "libkmipkit_c.1.dylib", "kmipkit_c-system.dll"
    assert "kmipkit_c" in Path(kmipkit.library_path()).name
    with pytest.raises(RuntimeError):
        kmipkit.load_library("/nowhere/libkmipkit_c.so")


def test_the_version_of_the_package_is_that_of_pyproject() -> None:
    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text()
    stated = re.search(r'^version = "(.*)"$', pyproject, re.MULTILINE)
    assert stated is not None
    assert kmipkit.__version__ == stated.group(1)


def test_a_library_of_another_abi_is_refused() -> None:
    """In a new interpreter whose package says it was generated for another
    ABI: the library is refused, with its file and both numbers."""
    import subprocess
    import sys

    code = (
        "import kmipkit, kmipkit._library as l; l.ABI = 99\n"
        "try:\n"
        "    kmipkit.load_library()\n"
        "except OSError as error:\n"
        "    print('refused:', error)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    refused = result.stdout.strip()
    abi = _ffi.KMIP_ABI_VERSION
    assert refused.startswith("refused: ")
    assert "libkmipkit_c" in refused or "kmipkit_c.dll" in refused, refused
    assert refused.endswith(
        f": it has ABI {abi} of the KMIPKit library, and this package needs ABI 99: "
        "use a release of kmipkit_c with ABI 99 (docs/releases.md)"
    )
    assert _library.abi_problem(abi, abi) is None
    with pytest.raises(TypeError, match="check_abi"):
        kmipkit.load_library(check_abi=False)  # type: ignore[call-arg]


def test_a_library_in_the_working_directory_is_not_loaded() -> None:
    library = Path(kmipkit.library_path())
    code = "import kmipkit\ntry: print(kmipkit.library_path())\nexcept OSError as none: print(none)"
    for named in ("", library.name):
        ran = subprocess.run(
            [sys.executable, "-c", code],
            env={**os.environ, "KMIPKIT_LIBRARY": named, "LD_LIBRARY_PATH": ""},
            cwd=library.parent,
            capture_output=True,
            text=True,
            check=True,
        )
        assert ran.stdout.startswith("the KMIPKit C library (kmipkit_c) cannot be loaded"), named


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32", "freebsd14"])
def test_find_library_is_never_called(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, platform: str
) -> None:
    """The names go to the system's loader as they are, and on macOS with their directory."""

    def forbidden(name: str) -> str | None:
        raise AssertionError(f"ctypes.util.find_library({name!r}) was called")

    monkeypatch.setattr(ctypes.util, "find_library", forbidden)
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(_library, "_privileged", lambda: False)
    monkeypatch.delenv("KMIPKIT_LIBRARY", raising=False)
    monkeypatch.setattr(_library, "__file__", str(tmp_path / "_library.py"))
    files = _library._file_names()
    expected = [f"/usr/local/lib/{file}" for file in files] if platform == "darwin" else files
    assert _library._candidates(None) == expected


def test_the_name_of_the_abi_is_tried_first() -> None:
    """The development link may be that of a newer ABI installed beside it."""
    abi = _library.ABI
    names = {
        "linux": [f"libkmipkit_c.so.{abi}", "libkmipkit_c.so"],
        "darwin": [f"libkmipkit_c.{abi}.dylib", "libkmipkit_c.dylib"],
        "win32": ["kmipkit_c.dll"],
    }
    for platform, expected in names.items():
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(sys, "platform", platform)
            assert _library._file_names() == expected


def test_on_macos_only_whole_paths_are_opened(monkeypatch: pytest.MonkeyPatch) -> None:
    """Its loader's search of a name alone begins in the working directory."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(_library, "_privileged", lambda: False)
    monkeypatch.setattr(ctypes, "CDLL", lambda path: path)
    files = ["libkmipkit_c.3.dylib", "libkmipkit_c.dylib"]
    opened = [_library.open_library(file) for file in _library.installed("kmipkit_c", files)]
    assert cast(list[str], opened) == [
        "/usr/local/lib/libkmipkit_c.3.dylib",
        "/usr/local/lib/libkmipkit_c.dylib",
    ]
    assert cast(str, _library.open_library("libkmipkit_c.dylib")) == (
        "/usr/local/lib/libkmipkit_c.dylib"
    )


@pytest.mark.parametrize(
    ("owner", "mode", "trusted"),
    [(0, 0o040755, True), (501, 0o040755, False), (0, 0o040775, False), (0, 0o040757, False)],
)
def test_on_macos_a_program_with_more_rights_loads_only_from_a_directory_of_root(
    monkeypatch: pytest.MonkeyPatch, owner: int, mode: int, trusted: bool
) -> None:
    """`/usr/local/lib` is that of an administrator where Homebrew is installed."""
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(_library, "_privileged", lambda: True)

    def status(path: str) -> os.stat_result:
        assert path == "/usr/local/lib"
        return os.stat_result((mode, 0, 0, 0, owner, 0, 0, 0, 0, 0))

    # In that module only: pytest needs the true one to say what fails.
    monkeypatch.setattr(_library, "os", SimpleNamespace(stat=status))
    files = ["libkmipkit_c.3.dylib"]
    expected = ["/usr/local/lib/libkmipkit_c.3.dylib"] if trusted else []
    assert _library.installed("kmipkit_c", files) == expected
    monkeypatch.setattr(_library, "_privileged", lambda: False)
    assert _library.installed("kmipkit_c", files) == ["/usr/local/lib/libkmipkit_c.3.dylib"]


def test_the_system_is_not_looked_at_when_the_copy_of_the_package_loads(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bundled = tmp_path / "_lib" / _library._file_names()[0]
    bundled.parent.mkdir()
    bundled.write_bytes(b"")
    monkeypatch.setattr(_library, "__file__", str(tmp_path / "_library.py"))
    monkeypatch.delenv("KMIPKIT_LIBRARY", raising=False)

    def installed(name: str, files: list[str]) -> list[str]:
        raise AssertionError("the system was looked at")

    monkeypatch.setattr(_library, "installed", installed)
    assert next(_library._iter_candidates(None)) == (str(bundled), False)


class _Library:
    """What `open_library` gives, of the ABI `abi`."""

    def __init__(self, name: str, abi: int) -> None:
        self._name = name
        self.kmip_abi_version = lambda: abi


def test_one_of_another_abi_that_was_not_named_is_passed_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`libkmipkit_c.so` of a newer ABI, beside the one of the package's."""
    abi = _library.ABI
    files = {"libkmipkit_c.so": abi + 1, f"libkmipkit_c.so.{abi}": abi}
    tried: list[str] = []

    def open_library(path: str) -> _Library:
        tried.append(path)
        return _Library(path, files[path])

    def found(explicit: object) -> Iterator[tuple[str, bool]]:
        if explicit is not None:
            yield "libkmipkit_c.so", True
            return
        yield from ((file, False) for file in files)

    monkeypatch.setattr(_library, "open_library", open_library)
    monkeypatch.setattr(_library, "_iter_candidates", found)
    monkeypatch.setattr(_library, "_declare", lambda library: frozenset())
    monkeypatch.setattr(_library, "_loaded_too", [])
    monkeypatch.setattr(_library, "_library", None)
    _library.load_library()
    assert tried == ["libkmipkit_c.so", f"libkmipkit_c.so.{abi}"]
    assert cast(_Library, _library.loaded())._name == f"libkmipkit_c.so.{abi}"
    # One that was named is the only one: its ABI is an error.
    monkeypatch.setattr(_library, "_library", None)
    with pytest.raises(OSError, match=rf"libkmipkit_c.so: it has ABI {abi + 1} "):
        _library.load_library("named")
    # When none is of its ABI, the error says each.
    monkeypatch.setattr(_library, "_library", None)
    files[f"libkmipkit_c.so.{abi}"] = abi + 2
    with pytest.raises(OSError, match="cannot be loaded") as error:
        _library.load_library()
    assert f"has ABI {abi + 1}" in str(error.value)
    assert f"has ABI {abi + 2}" in str(error.value)


def test_the_environment_does_not_choose_the_library_of_a_program_with_more_rights(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KMIPKIT_LIBRARY", "/named/libkmipkit_c.so")
    assert _library._candidates(None) == ["/named/libkmipkit_c.so"]
    monkeypatch.setattr(_library, "_privileged", lambda: True)
    assert "/named/libkmipkit_c.so" not in _library._candidates(None)
    assert _library._candidates("/given.so") == ["/given.so"]


def test_names_and_statuses() -> None:
    assert kmipkit.tag_name(Tag.UNIQUE_IDENTIFIER) == "Unique Identifier"
    assert kmipkit.tag_name(0x54FFFF) is None
    assert kmipkit.value_name(Tag.STATE, State.ACTIVE) == "Active"
    assert kmipkit.value_name(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY) == "Symmetric Key"
    assert kmipkit.value_name(Tag.STATE, 0x7777) is None
    assert kmipkit.status_name(Status.TIMEOUT) == "TIMEOUT"
    assert kmipkit.status_name(9999) is None
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    assert kmipkit.mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage) == "Encrypt | Decrypt"
    assert kmipkit.mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, 0) == "0"
    assert kmipkit.mask_describe(Tag.STATE, 1) is None
    assert kmipkit.tag_in_version(Tag.CERTIFICATE_LINK, Version.V3_0)
    assert not kmipkit.tag_in_version(Tag.CERTIFICATE_LINK, Version.V2_0)


def test_vendors() -> None:
    assert "Cosmian KMS" in kmipkit.vendor_products()
    [entry] = [e for e in kmipkit.vendor_tags("cosmian") if e.wire_name == "CertificateAttributes"]
    assert entry == kmipkit.VendorEntry(
        value=kmipkit.vendor_tag("Cosmian KMS", "CertificateAttributes"),
        name="Certificate Attributes",
        wire_name="CertificateAttributes",
        item_type=ItemType.STRUCTURE,
        enumeration=None,
        tags=(),
        since="5.30.0",
        introduced=False,
        until=None,
    )
    [entry] = [e for e in kmipkit.vendor_values("cosmian") if e.wire_name == "GCMSIV"]
    assert (entry.enumeration, entry.item_type) == ("Block Cipher Mode", None)
    assert entry.tags == (Tag.BLOCK_CIPHER_MODE,)
    assert kmipkit.vendor_tags("no such product") == []
    assert kmipkit.vendor_product("cosmian") == Cosmian.PRODUCT
    assert kmipkit.vendor_product("nobody") is None
    tag = kmipkit.vendor_tag(Cosmian.PRODUCT, "CertificateAttributes")
    assert tag == Cosmian.Tag.CERTIFICATE_ATTRIBUTES
    value = kmipkit.vendor_value(Cosmian.PRODUCT, Tag.BLOCK_CIPHER_MODE, "GCMSIV")
    assert value in (0, Cosmian.BlockCipherMode.GCM_SIV)


def test_items_are_built_and_read() -> None:
    parameters = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
        Item.integer(Tag.TAG_LENGTH, 16),
    )
    assert parameters.tag == Tag.CRYPTOGRAPHIC_PARAMETERS
    assert parameters.type == ItemType.STRUCTURE
    assert len(parameters) == 2
    mode = parameters.child(Tag.BLOCK_CIPHER_MODE)
    assert mode is not None and mode.get_enumeration() == BlockCipherMode.GCM
    assert mode.get_integer() is None
    assert parameters[-1].value == 16
    # Not a container to test for emptiness: an item is always true.
    assert Item.integer(Tag.TAG_LENGTH, 0) and Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS)
    assert parameters.find(Tag.TAG_LENGTH) == Item.integer(Tag.TAG_LENGTH, 16)
    assert "TagLength: 16" in parameters.describe()
    assert repr(parameters) == "<Item CryptographicParameters={BlockCipherMode=GCM, TagLength=16}>"

    # A child is a copy: changing it does not change its parent, and it
    # outlives it.
    child = parameters[0]
    outer = Item.structure(Tag.KEY_WRAPPING_SPECIFICATION, parameters)
    inner = outer[0]
    inner.add(Item.integer(Tag.IV_LENGTH, 96))
    assert len(inner) == len(parameters) + 1
    assert len(outer[0]) == len(parameters)
    del parameters, outer
    gc.collect()
    assert child.get_enumeration() == BlockCipherMode.GCM

    # Adding copies: what was added can still be used.
    length = Item.integer(Tag.TAG_LENGTH, 12)
    clone = child.clone().tag
    structure = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS, length, length)
    assert len(structure) == 2 and length.value == 12 and clone == Tag.BLOCK_CIPHER_MODE
    with pytest.raises(ValueError):
        length.add(Item.integer(Tag.TAG_LENGTH, 1))


def test_what_is_nested_too_deep_is_not_added() -> None:
    deepest = Item.structure(Tag.ATTRIBUTE_VALUE)
    for _ in range(63):
        deepest = Item.structure(Tag.ATTRIBUTE_VALUE, deepest)
    assert Item.decode(deepest.encode()) == deepest
    for _ in range(64):  # as deep as what is read; a message has less
        deepest = Item.structure(Tag.ATTRIBUTE_VALUE, deepest)
    with pytest.raises(kmipkit.KmipLibraryError, match="deeper than 64 levels"):
        deepest.encode()
    with pytest.raises(ValueError, match="nested too deep"):
        Item.structure(Tag.ATTRIBUTE_VALUE, deepest)


def test_every_type_of_item() -> None:
    assert Item.long_integer(Tag.USAGE_LIMITS_TOTAL, 1 << 40).get_long_integer() == 1 << 40
    assert Item.big_integer(Tag.MODULUS, 65537).get_bytes() == b"\x01\x00\x01"
    assert Item.big_integer(Tag.MODULUS, -1).get_bytes() == b"\xff"
    # The fewest bytes here; a multiple of eight, with its sign, when it is written.
    assert Item.big_integer(Tag.MODULUS, -128).get_bytes() == b"\x80"
    assert Item.big_integer(Tag.MODULUS, -128).encode()[7:] == b"\x08" + b"\xff" * 7 + b"\x80"
    assert Item.boolean(Tag.SENSITIVE, True).get_boolean() is True
    assert Item.text(Tag.OBJECT_GROUP, "group").get_text() == "group"
    assert Item.bytes(Tag.KEY_MATERIAL, b"\x00\x01").get_bytes() == b"\x00\x01"
    assert Item.date_time(Tag.ACTIVATION_DATE, 1798761600).get_date_time() == 1798761600
    assert Item.interval(Tag.LEASE_TIME, 60).get_interval() == 60
    extended = Item.date_time_extended(Tag.ACTIVATION_DATE, 5)
    assert extended.type == ItemType.DATE_TIME_EXTENDED and extended.value == 5
    assert Item.identifier(Tag.UNIQUE_IDENTIFIER, "k").type == ItemType.IDENTIFIER
    assert Item.reference(Tag.UNIQUE_IDENTIFIER, "k").get_text() == "k"
    assert Item.name_reference(Tag.UNIQUE_IDENTIFIER, "n").get_text() == "n"
    in_2 = Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, "k", Version.V2_1)
    in_3 = Item.unique_identifier(Tag.UNIQUE_IDENTIFIER, "k", Version.V3_0)
    assert (in_2.type, in_3.type) == (ItemType.TEXT_STRING, ItemType.IDENTIFIER)
    mask = Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN)
    assert mask.value == CryptographicUsageMask.SIGN
    with pytest.raises(ValueError):
        Item.structure(0x12345678)
    with pytest.raises(TypeError):
        Item()


def test_a_text_with_a_zero_byte_is_written_again() -> None:
    texts = (Item.text, Item.identifier, Item.reference, Item.name_reference)
    kinds = [make(Tag.COMMENT, "zero\0byte").type for make in texts]
    assert kinds == [
        ItemType.TEXT_STRING,
        ItemType.IDENTIFIER,
        ItemType.REFERENCE,
        ItemType.NAME_REFERENCE,
    ]
    for make in texts:
        item = make(Tag.COMMENT, "zero\0byte")
        for encoding in (Encoding.TTLV, Encoding.JSON):
            read = Item.decode(item.encode(encoding), encoding)
            assert read == item and read.get_text() == "zero\0byte"
            assert read.encode(encoding) == item.encode(encoding)


@pytest.mark.parametrize("encoding", [Encoding.TTLV, Encoding.JSON, Encoding.XML])
def test_items_are_encoded_and_decoded(encoding: Encoding) -> None:
    item = Item.structure(
        Tag.CRYPTOGRAPHIC_PARAMETERS,
        Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM),
        Item.integer(Tag.TAG_LENGTH, 16),
    )
    encoded = item.encode(encoding)
    assert Item.decode(encoded, encoding) == item


@pytest.mark.parametrize("encoding", [Encoding.TTLV, Encoding.JSON, Encoding.XML])
def test_an_item_is_read_within_limits(encoding: Encoding) -> None:
    item = Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))
    encoded = item.encode(encoding)
    assert Item.decode(encoded, encoding, max_message_size=len(encoded), max_depth=2) == item
    with pytest.raises(kmipkit.KmipError):
        Item.decode(encoded, encoding, max_message_size=len(encoded) - 1)
    with pytest.raises(kmipkit.KmipError):
        Item.decode(encoded, encoding, max_depth=1)
    with pytest.raises(ValueError):
        Item.decode(encoded, encoding, max_depth=-1)
    # Limits of 0 are the default ones, and no limits, none for TTLV.
    large = Item.bytes(Tag.DATA, bytes(2**24)).encode(encoding)
    with pytest.raises(kmipkit.KmipError):
        Item.decode(large, encoding, max_message_size=0)
    with pytest.raises(kmipkit.KmipError):
        Item.decode(large, encoding, max_depth=0)
    if encoding == Encoding.TTLV:
        assert len(Item.decode(large).get_bytes() or b"") == 2**24


def test_an_item_is_described_with_the_names_of_a_vendor() -> None:
    item = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)
    assert "Certificate Attributes" not in item.describe()
    named = item.describe(Naming(vendors=[Cosmian.PRODUCT]))
    assert named == "Certificate Attributes\n"
    with pytest.raises(ValueError, match="no product"):
        item.describe(Naming(vendors=["no such product"]))


def test_listener_options_say_whether_they_verify_clients() -> None:
    assert kmipkit.ListenerOptions(address="127.0.0.1:0").verifies_clients
    anyone = kmipkit.ListenerOptions(address="127.0.0.1:0", insecure_accept_anyone=True)
    assert not anyone.verifies_clients


def test_vendor_names_in_json() -> None:
    item = Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)
    assert b"0x540001" in item.encode(Encoding.JSON)
    naming = Naming(vendors=[Cosmian.PRODUCT], vendor_names=True)
    named = item.encode(Encoding.JSON, naming)
    assert b"CertificateAttributes" in named
    assert Item.decode(named, Encoding.JSON, naming) == item
    with pytest.raises(kmipkit.KmipError):
        Item.decode(named, Encoding.JSON)
    numbers = Naming(hexadecimal_enumerations=True)
    gcm = Item.enumeration(Tag.BLOCK_CIPHER_MODE, BlockCipherMode.GCM)
    assert b"GCM" not in gcm.encode(Encoding.JSON, numbers)


def test_attributes() -> None:
    attributes = (
        Attributes()
        .add_name("a-key")
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT)
        .add_long_integer(Tag.USAGE_LIMITS_TOTAL, 5)
        .add_boolean(Tag.SENSITIVE, True)
        .add_text(Tag.OBJECT_GROUP, "group")
        .add_bytes(Tag.DIGEST, b"\x01")
        .add_date_time(Tag.ACTIVATION_DATE, 1798761600)
        .add_interval(Tag.LEASE_TIME, 60)
        .add_item(Item.text(Tag.CONTACT_INFORMATION, "ops"))
        .add_raw(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 7))
    )
    assert len(attributes) == 12
    assert attributes.name == "a-key"
    length = attributes.get(Tag.CRYPTOGRAPHIC_LENGTH)
    assert length is not None and length.value == 256
    assert [a.value for a in attributes.get_all(Tag.CRYPTOGRAPHIC_LENGTH)] == [256, 7]
    assert Tag.SENSITIVE in attributes and Tag.STATE not in attributes
    assert attributes[-1].value == 7
    assert Attributes().name is None
    with pytest.raises(ValueError):
        Attributes().add_integer(0x12345678, 1)


def test_the_generated_operations_cover_the_abi() -> None:
    # Two are structures of KMIP: Asynchronous Request and Certificate Request.
    types = {each._C.__name__ for each in _STRUCTURES.values()}
    requests = {name for name in dir(_ffi) if name.endswith("_request")} - types
    assert len(operations.REQUESTS) == len(requests)
    for number, request in operations.REQUESTS.items():
        assert number == request.OPERATION
        assert Operation(number).name
        # Every field of the C structure, and nothing else.
        c_fields = [name for name, _ in request._C._fields_ if name != "size"]
        assert c_fields == [name for name, _ in request._FIELDS]
        response = request._RESPONSE
        common = {"size", "owner", "raw_ttlv", "raw_json", "raw_xml", "extensions"}
        common |= {"unread_attributes", "message_extensions"}
        c_fields = [name for name, _ in response._C._fields_ if name not in common]
        assert c_fields == [name for name, _ in response._FIELDS]
        assert {f.name for f in dataclasses.fields(response)} >= set(c_fields)


def test_secrets_are_not_printed() -> None:
    options = Options(host="h", password="hunter2", key_pem=b"KEY", pkcs12_password="p12")
    assert "hunter2" not in repr(options) and "KEY" not in repr(options)
    request = operations.EncryptRequest(unique_identifier="k", data=b"plaintext!")
    assert "plaintext!" not in repr(request)
    seed = operations.RngSeedRequest(data=b"seed-bytes")
    assert "seed-bytes" not in repr(seed)


def test_identifiers() -> None:
    placeholder = Id.placeholder()
    assert placeholder.number != 0
    assert Id.index(2).number == 2
    # Its text, as a str identifier is, not the repr of the dataclass.
    assert str(Id.reference("k1")) == "k1"
    assert str(Id.index(2)) == "INDEX:2"
    assert Id.name("n").text == "n"
    assert Id.reference("r").text == "r"


def test_errors_carry_their_kind() -> None:
    with pytest.raises(kmipkit.ConfigurationError) as configuration:
        kmipkit.Client(Options(host="localhost", ca_file="/nowhere/ca.pem"))
    assert configuration.value.kind == Status.CONFIGURATION
    assert str(configuration.value).startswith("KMIPKit: a setting cannot be used: ")


class _Nowhere:
    """A transport that is never used: what is tested fails before sending."""

    def exchange(self, request: bytes) -> bytes:
        raise AssertionError("nothing is to be sent")

    def close(self) -> None:
        pass


def test_hints_name_what_python_has() -> None:
    """The library's hints are written for C; the exception says the Python names."""
    with (
        kmipkit.Client.over(_Nowhere(), Version.V2_0) as client,
        pytest.raises(kmipkit.InvalidRequest) as refused,
    ):
        client.validate_request(operations.CreateGroupRequest())
    assert refused.value.is_not_in_version
    assert refused.value.hint is not None
    assert "`Client.version`" in refused.value.hint
    assert "kmip_" not in refused.value.hint


def test_c_names_become_python_names() -> None:
    from kmipkit.errors import in_python

    assert in_python(
        "`kmip_query` with `KMIP_QUERY_FUNCTION_QUERY_OPERATIONS`; "
        "`unreadable_attributes = KMIP_UNREADABLE_ATTRIBUTES_KEEP` in `kmip_options`; "
        "`kmip_options.timeout_ms`; send it with kmip_async_batch_send."
    ) == (
        "`Client.query` with `QueryFunction.QUERY_OPERATIONS`; "
        "`unreadable_attributes = UnreadableAttributes.KEEP` in `Options`; "
        "`Options.timeout_ms`; send it with AsyncPool.send_batch."
    )
    # KMIP_DATA_ is the prefix of two enumerations.
    assert in_python("not one of KMIP_DATA_*; `KMIP_DATA_OUTPUT_OF`, `KMIP_DATA_DECRYPT`") == (
        "not one of DataKind.*; `DataKind.OUTPUT_OF`, `Data.DECRYPT`"
    )
    # What Python has no name for stays as it is.
    assert in_python("kmip_error_free, KMIP_NO_ASYNC, kmip_options.size") == (
        "kmip_error_free, KMIP_NO_ASYNC, kmip_options.size"
    )
    # The hint of a server that refuses a form KMIP allows names the setting
    # and the profile as Python has them.
    assert in_python(
        "`mask_names = KMIP_MASK_NAMES_NUMBER` in `kmip_options` or `kmip_call` writes "
        "their numbers instead. If the server is a product this library has a profile "
        "for, `profile_product` and `profile_version` of `kmip_options` sets everything "
        'it needs: `"Cosmian KMS"` and `"5.30.0"`.'
    ) == (
        "`mask_names = MaskNames.NUMBER` in `Options` or `Call` writes their numbers "
        "instead. If the server is a product this library has a profile for, "
        "`Options.profile` sets everything it needs: "
        '`Profile.find("Cosmian KMS", "5.30.0")`.'
    )
    assert in_python(
        "`enumeration_names = KMIP_ENUMERATION_NAMES_HEXADECIMAL` in `kmip_options`"
    ) == ("`enumeration_names = EnumerationNames.HEXADECIMAL` in `Options`")
    # The hint of an answer that is not KMIP in JSON or XML: the profile, the
    # options and the raw send.
    assert in_python(
        "A server may write names KMIP does not define: if it is a product this library has a "
        "profile for, `profile_product` and `profile_version` of `kmip_options` reads its names "
        'and sets the rest it needs: `"Cosmian KMS"` and `"5.30.0"`. It may also answer in '
        "another KMIP version (`kmip_options.versions`), or not offer this encoding "
        "(`kmip_options.encoding`). To see what it answers, `kmip_send_raw` on a connection "
        "in TTLV gives the payload unread."
    ) == (
        "A server may write names KMIP does not define: if it is a product this library has a "
        "profile for, `Options.profile` reads its names and sets the rest it needs: "
        '`Profile.find("Cosmian KMS", "5.30.0")`. It may also answer in another KMIP version '
        "(`Options.versions`), or not offer this encoding (`Options.encoding`). To see what it "
        "answers, `Client.send_raw` on a connection in TTLV gives the payload unread."
    )
    # The hint of an answer that cannot be read: the setting that keeps it,
    # and what the error gives it with.
    assert in_python(
        "`keep_unread_answer` in `kmip_options` or `kmip_call` keeps its start in the "
        "error (`kmip_error_unread_answer`); `kmip_error_correlation_value`."
    ) == (
        "`keep_unread_answer` in `Options` or `Call` keeps its start in the "
        "error (`KmipError.unread_answer`); `KmipError.correlation_value`."
    )
    # A group of constants, as the library names any of them.
    assert in_python("not one of KMIP_ENCODING_*; not one of KMIP_VERSION_*; KMIP_NO_SUCH_*") == (
        "not one of Encoding.*; not one of Version.*; KMIP_NO_SUCH_*"
    )


def test_an_invalid_argument_names_the_python_enumeration() -> None:
    item = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
    with pytest.raises(kmipkit.InvalidArgument) as refused:
        item.encode(7)
    assert "not one of Encoding.*" in str(refused.value)
    assert "KMIP_" not in str(refused.value)


def test_every_python_name_of_the_table_exists() -> None:
    from kmipkit._names import CONSTANT_PREFIXES, NAMES

    for c, python in NAMES.items():
        owner: object = constants if c.startswith("KMIP_") else kmipkit
        # `DataKind.*` is any member of `DataKind`.
        parts = python.removeprefix("kmipkit.").removesuffix(".*").split(".")
        for part in parts:
            fields = getattr(owner, "__dataclass_fields__", {})
            assert hasattr(owner, part) or part in fields, f"{c}: {python}"
            owner = getattr(owner, part, None)
    for enumeration in CONSTANT_PREFIXES.values():
        assert hasattr(constants, enumeration), enumeration


def test_what_holds_a_native_object_is_not_pickled() -> None:
    import copy
    import pickle

    item = Item.text(Tag.NAME_VALUE, "a name")
    attributes = Attributes(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))
    for held in (item, attributes):
        with pytest.raises(TypeError, match="cannot be pickled"):
            pickle.dumps(held)
    # An item copies itself (a clone); a list has no copy of its own.
    assert copy.deepcopy(item).get_text() == "a name"
    with pytest.raises(TypeError, match="cannot be pickled"):
        copy.deepcopy(attributes)


def test_attributes_print_their_values() -> None:
    """`repr` of a list of attributes names each and shows its value, by
    the names KMIP gives them, and hides what may be secret."""
    attributes = Attributes()
    attributes.add_name("k")
    attributes.add_item(Item.enumeration(Tag.STATE, State.PRE_ACTIVE))
    attributes.add_item(Item.enumeration(Tag.STATE, 0x80000001))
    attributes.add_item(
        Item.integer(
            Tag.CRYPTOGRAPHIC_USAGE_MASK,
            CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
        )
    )
    attributes.add_item(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))
    attributes.add_item(Item.text(Tag.PASSWORD, "hunter2"))
    shown = repr(attributes)
    assert shown == (
        "<Attributes Name='k', State=PreActive, State=0x80000001, "
        "CryptographicUsageMask=Encrypt|Decrypt, CryptographicLength=256, Password=(hidden)>"
    ), shown
    assert repr(Attributes()) == "<Attributes>"


def test_an_item_prints_its_value() -> None:
    """`repr` of an item shows its value as `Attributes` shows each of its
    own: names for enumerations and masks, never a key or a password."""
    assert repr(Item.enumeration(Tag.STATE, State.PRE_ACTIVE)) == "<Item State=PreActive>"
    assert repr(Item.enumeration(Tag.STATE, 0x80000001)) == "<Item State=0x80000001>"
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    assert (
        repr(Item.integer(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage))
        == "<Item CryptographicUsageMask=Encrypt|Decrypt>"
    )
    # The highest bit makes the Integer negative.
    high = "CryptographicUsageMask=Sign|0x80000000"
    masked = Attributes().add_cryptographic_usage_mask(0x80000001)
    assert repr(masked) == f"<Attributes {high}>"
    assert [repr(item) for item in masked] == [f"<Item {high}>"]
    length = Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, -1)
    assert repr(length) == "<Attributes CryptographicLength=-1>"
    assert repr(Item.text(Tag.UNIQUE_IDENTIFIER, "k-1")) == "<Item UniqueIdentifier='k-1'>"
    assert repr(Item.text(Tag.PASSWORD, "hunter2")) == "<Item Password=(hidden)>"
    key = Item.bytes(Tag.KEY_MATERIAL, b"top secret")
    assert repr(key) == "<Item KeyMaterial=(10 bytes, hidden)>"
    assert repr(Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS)) == "<Item CryptographicParameters={}>"


def test_a_nested_item_is_printed_without_copies_of_it(monkeypatch: pytest.MonkeyPatch) -> None:
    empty = Item.structure(Tag.ATTRIBUTES)
    inner = Item.structure(
        Tag.KEY_VALUE,
        Item.structure(Tag.KEY_MATERIAL, Item.bytes(Tag.MODULUS, bytes(8))),
        empty,
        empty,
        Item.text(Tag.COMMENT, ""),
        Item.text(Tag.COMMENT, " a: {b}, c=d "),
    )
    item = Item.structure(Tag.KEY_BLOCK, inner, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 64))
    copied: list[object] = []
    monkeypatch.setattr(Item, "_copy_of", copied.append)
    assert repr(item) == (
        "<Item KeyBlock={KeyValue={KeyMaterial={Modulus=(8 bytes, hidden)}, Attributes={}, "
        "Attributes={}, Comment=, Comment= a: {b}, c=d }, CryptographicLength=64}>"
    )
    assert repr(Item.text(Tag.COMMENT, "")) == "<Item Comment=''>"
    assert copied == []


def test_a_description_that_was_cut_is_shown_up_to_there(monkeypatch: pytest.MonkeyPatch) -> None:
    cut = "... (cut at 1 MiB, 1234 items not shown whole)"
    secret = Item.text(Tag.PASSWORD, "hunter2")
    item = Item.structure(Tag.CREDENTIAL, Item.structure(Tag.CREDENTIAL_VALUE, secret))
    described = f"Credential\n  CredentialValue\n{cut}\n"
    monkeypatch.setattr(Item, "describe", lambda _: described)
    assert repr(item) == f"<Item Credential={{CredentialValue={{}}}} {cut}>"
    described = f"Comment: abc\n{cut}\n"
    assert repr(Item.text(Tag.COMMENT, "abcd")) == "<Item Comment='abcd'>"
    described = f"Password: (hidden)\n{cut}\n"
    assert repr(secret) == "<Item Password=(hidden)>"


def test_a_text_on_several_lines_is_a_text() -> None:
    """A line break in a text neither makes the item a structure nor cuts
    the text, alone, in a Name or deeper; `describe` keeps each item on its
    line."""
    text = Item.text(Tag.NAME_VALUE, "line1\nline2")
    assert repr(text) == "<Item NameValue='line1\\nline2'>"
    assert text.describe() == "NameValue: line1\\nline2\n"
    name = Item.structure(
        Tag.NAME, text, Item.enumeration(Tag.NAME_TYPE, NameType.UNINTERPRETED_TEXT_STRING)
    )
    assert repr(name) == "<Item Name='line1\\nline2'>"
    assert name.describe() == (
        "Name\n  NameValue: line1\\nline2\n  NameType: UninterpretedTextString\n"
    )
    deeper = Item.structure(Tag.ATTRIBUTES, name, Item.text(Tag.UNIQUE_IDENTIFIER, "a\r\nb"))
    assert repr(deeper) == (
        "<Item Attributes={Name={NameValue=line1\\nline2, NameType=UninterpretedTextString},"
        " UniqueIdentifier=a\\r\\nb}>"
    )
    attributes = Attributes().add_name("line1\nline2")
    assert repr(attributes) == "<Attributes Name='line1\\nline2'>"
    # Nor is what a credential the library does not know holds.
    assert repr(Item.text(Tag.CREDENTIAL_VALUE, "hunter2")) == "<Item CredentialValue=(hidden)>"
    unknown = Item.structure(
        Tag.CREDENTIAL_VALUE, Item.text(Tag.USERNAME, "ana"), Item.text(0x540001, "hunter2")
    )
    assert repr(unknown) == "<Item CredentialValue={Username=ana, 0x540001=(hidden)}>"
    # A password is hidden however many lines it has.
    assert repr(Item.text(Tag.PASSWORD, "hunter\n2")) == "<Item Password=(hidden)>"


def test_a_certificate_has_no_key_bytes_and_the_error_says_what_to_read() -> None:
    certificate = Item.structure(
        Tag.CERTIFICATE,
        Item.enumeration(Tag.CERTIFICATE_TYPE, constants.CertificateType.X_509),
        Item.bytes(Tag.CERTIFICATE_VALUE, b"\x30\x00"),
    )
    with pytest.raises(kmipkit.KmipError) as raised:
        certificate.key_bytes(constants.Version.V2_1)
    assert raised.value.kind == constants.Status.INVALID_ARGUMENT
    assert "Certificate" in str(raised.value)
    assert raised.value.hint is not None and "Certificate Value" in raised.value.hint
    value = certificate.child(Tag.CERTIFICATE_VALUE)
    assert value is not None and value.get_bytes() == b"\x30\x00"


def test_a_pool_checks_a_request_without_a_connection() -> None:
    asked = []

    def hook(message: Item) -> kmipkit.Verdict:
        asked.append(message)
        return kmipkit.Send()

    # Nobody listens there.
    given = Options(
        host="localhost",
        port=1,
        versions=[constants.Version.V2_0, constants.Version.V2_1],
        request_hook=hook,
    )
    ask = operations.GetRequest(unique_identifier="a-key")
    with kmipkit.Pool(given, 1) as pool:
        pool.validate_request(ask)
        assert "a-key" in pool.preview_request(ask)
        assert len(asked) == 2
        with pytest.raises(kmipkit.InvalidRequest) as not_in:
            pool.validate_request(operations.GetRequest(unique_identifier=Id.name("a-key")))
        assert not_in.value.is_not_in_version
        assert pool.idle == 0
    with pytest.raises(kmipkit.ClosedError):
        pool.preview_request(ask)


def test_the_fields_of_a_class_are_in_the_table_of_names() -> None:
    from kmipkit._names import NAMES

    seen = 0
    for c, name in NAMES.items():
        structure: Any = getattr(_ffi, c, None)
        python = getattr(kmipkit, name, None)
        if not hasattr(structure, "_fields_") or not dataclasses.is_dataclass(python):
            continue
        in_c = {field[0] for field in structure._fields_}
        for field in dataclasses.fields(python):
            if field.name in in_c:
                assert f"{c}.{field.name}" in NAMES, f"{name}.{field.name}"
                seen += 1
    assert NAMES["kmip_options.credentials"] == "Options.credentials"
    assert seen > 50
