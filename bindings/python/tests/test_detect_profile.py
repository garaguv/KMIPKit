"""Which profile a server needs, and profiles loaded at run time: what
crates/kmipkit/tests/profile_files.rs and the detection tests of
crates/kmipkit/tests/profiles.rs do in Rust, in Python.

The servers (`kmipkit-test-server --identity`, `conftest.IDENTITIES`) answer
*Query Server Information* as Cosmian KMS 5.30.0, Cosmian KMS 5.31.0, Acme
KMS 1.0.0 and Example KMS 1.2.0; the main server says nothing of itself. The
example profile (`conftest.PROFILE_FILE`) is loaded once, for the rest of
the run, as a program would: the tests that need it not loaded come first in
this file, and none of them depends on another product's absence after.
"""

from __future__ import annotations

import asyncio
import dataclasses
from pathlib import Path
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Client,
    DetectedProfile,
    Options,
    Profile,
    ProfileIdentity,
    Settings,
)
from kmipkit.constants import (
    Encoding,
    EnumerationNames,
    ItemType,
    MaskNames,
    QueryFunction,
    TtlvProblem,
    VersionFrom,
)

from .conftest import PROFILE_FILE, Servers

COSMIAN = "cosmian|Cosmian KMS|5.30.0"
COSMIAN_NEXT = "cosmian|Cosmian KMS|5.31.0"
ACME = "acme|Acme KMS|1.0.0"
EXAMPLE = "example|Example KMS|1.2.0"

#: A profile no library has, which sets what a profile never sets.
NEVER = """format: 1
product: Bad KMS
versions: ["1.0.0"]
source: a test
settings:
  - setting: identifier_check
    value: "off"
    since: "1.0.0"
    note: {date: 2026-12-10, change: c, reason: r, standard: s, evidence: e}
"""


def options(
    servers: Servers, identity: str | None = None, profile: Profile | None = None
) -> Options:
    port = servers.tls_port if identity is None else servers.identity_ports[identity]
    return Options(
        host="localhost",
        port=port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        profile=profile,
    )


def detect(servers: Servers, identity: str | None = None) -> DetectedProfile:
    with Client(options(servers, identity)) as client:
        return client.detect_profile()


def test_a_built_in_profile_says_where_it_comes_from_and_how_it_is_detected() -> None:
    cosmian = Profile.find("Cosmian KMS", "5.30.0")
    assert cosmian.built_in
    assert "docs/interop/cosmian-kms" in cosmian.source
    assert cosmian.identifies == ProfileIdentity(
        vendor_identification="cosmian",
        server_name="Cosmian KMS",
        product_name=None,
        version_from=VersionFrom.SERVER_VERSION,
    )
    with pytest.raises(kmipkit.InvalidArgument):
        _ = Profile("Cosmian KMS", "5.31.0").built_in


@pytest.mark.parametrize("number", [0, 2])
def test_a_version_from_this_package_does_not_know_is_its_number(
    monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    # A newer library of the same ABI may say a place this package does not
    # name (0: one it has no number for; 2: one added later).
    import kmipkit.client as module

    library = module._lib()

    class Newer:
        def __getattr__(self, name: str) -> Any:
            return getattr(library, name)

        def kmip_profile_identifies(self, profile: int, identity: Any) -> bool:
            found = bool(library.kmip_profile_identifies(profile, identity))
            identity._obj.version_from = number
            return found

    monkeypatch.setattr(module, "_lib", Newer)
    identity = Profile.find("Cosmian KMS", "5.30.0").identifies
    assert identity is not None
    assert identity.version_from == number
    assert not isinstance(identity.version_from, VersionFrom)


def test_a_known_product_at_a_known_version_is_given_its_profile(servers: Servers) -> None:
    with Client(options(servers, COSMIAN)) as client:
        before = client.settings()
        detected = client.detect_profile()
        # Only a suggestion: the connection goes on as it was.
        assert client.settings() == before == Settings()
    cosmian = Profile.find("Cosmian KMS", "5.30.0")
    assert detected.vendor_identification == "cosmian"
    assert detected.server_name == "Cosmian KMS"
    assert detected.product_name is None
    assert (detected.server_version, detected.version) == ("5.30.0", "5.30.0")
    assert detected.product == "Cosmian KMS"
    assert detected.profiles == (cosmian,)
    assert detected.profile == cosmian
    assert detected.nearest is None
    assert str(detected) == "the server is Cosmian KMS 5.30.0; its profile: Cosmian KMS 5.30.0"


def test_another_version_has_no_profile_only_the_nearest_older_one(servers: Servers) -> None:
    detected = detect(servers, COSMIAN_NEXT)
    assert detected.product == "Cosmian KMS"
    assert detected.version == "5.31.0"
    assert detected.profiles == ()
    assert detected.profile is None
    assert detected.nearest == Profile.find("Cosmian KMS", "5.30.0")
    assert "only the program" in str(detected)


def test_a_product_no_profile_identifies_is_said_as_it_said_itself(servers: Servers) -> None:
    detected = detect(servers, ACME)
    assert detected.product is None
    assert (detected.vendor_identification, detected.server_name) == ("acme", "Acme KMS")
    assert detected.profiles == () and detected.nearest is None
    assert str(detected).startswith("no profile identifies the server")


def test_a_server_that_says_nothing_of_itself(servers: Servers) -> None:
    detected = detect(servers)
    assert detected.vendor_identification is None and detected.server_version is None
    assert detected.product is None and detected.profile is None
    assert str(detected) == "the server does not say which product it is"


def test_an_answer_the_program_has_is_identified(servers: Servers) -> None:
    with Client(options(servers, COSMIAN)) as client:
        answer = client.query(query_functions=[QueryFunction.QUERY_SERVER_INFORMATION])
    detected = Profile.identify(answer)
    assert detected.profile == Profile.find("Cosmian KMS", "5.30.0")
    # Only Vendor Identification and Server Information are read.
    other = dataclasses.replace(answer, vendor_identification="acme")
    assert Profile.identify(other).product is None
    # What else the answer has is not read, nor converted: a value no C
    # structure could hold is no error.
    unread = dataclasses.replace(answer, application_namespaces=("a\0b",), operations=(1 << 40,))
    assert Profile.identify(unread).profile == Profile.find("Cosmian KMS", "5.30.0")
    with pytest.raises(TypeError, match="QueryResponse"):
        Profile.identify("cosmian")  # type: ignore[arg-type]


def test_the_asynchronous_pool_detects_too(servers: Servers) -> None:
    async def run() -> DetectedProfile:
        async with await AsyncPool.connect(options(servers, COSMIAN), 1) as pool:
            return await pool.detect_profile()

    detected = asyncio.run(run())
    assert detected.profile == Profile.find("Cosmian KMS", "5.30.0")


def test_what_is_wrong_is_said_as_values() -> None:
    with pytest.raises(kmipkit.InvalidArgument) as asked:
        Profile.find("Cosmian KMS", "5.0.0")
    values = asked.value.values
    assert values is not None
    assert (values.product, values.product_version) == ("Cosmian KMS", "5.0.0")
    assert "5.30.0" in values.product_versions
    # A BatchCount, an integer, of 3 bytes.
    ttlv = bytes([0x42, 0, 0x0D, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0])
    with pytest.raises(kmipkit.InvalidArgument) as wrong:
        kmipkit.Item.decode(ttlv)
    values = wrong.value.values
    assert values is not None
    assert (values.ttlv_problem, values.ttlv_value) == (TtlvProblem.INVALID_LENGTH, 3)
    assert values.found_type == ItemType.INTEGER and values.ttlv_offset is not None
    assert isinstance(values.ttlv_problem, TtlvProblem)
    # A type of zero is none of KMIP, and is what was found.
    with pytest.raises(kmipkit.InvalidArgument) as typeless:
        kmipkit.Item.decode(bytes([0x42, 0, 0x0D, 0, 0, 0, 0, 0]))
    values = typeless.value.values
    assert values is not None
    assert (values.ttlv_problem, values.found_type) == (TtlvProblem.UNKNOWN_ITEM_TYPE, 0)
    json = b'{"tag":"RequestMessage","value":[{"tag":"BatchCount","type":"Integer","value":"x"}]}'
    with pytest.raises(kmipkit.InvalidArgument) as text:
        kmipkit.Item.decode(json, Encoding.JSON)
    values = text.value.values
    assert values is not None
    assert values.item_path == "RequestMessage/BatchCount" and values.problem
    assert values.ttlv_offset is None and values.tag is None


def test_a_refused_profile_says_where_and_why(tmp_path: Path) -> None:
    for refuse in (Profile.validate, Profile.load_text):
        with pytest.raises(kmipkit.InvalidArgument) as refused:
            refuse(NEVER)
        message = refused.value.message
        assert "line 6" in message
        assert "settings[0].setting" in message and "identifier_check" in message
        values = refused.value.values
        assert values is not None
        assert (values.profile_line, values.profile_key) == (6, "settings[0].setting")
    with pytest.raises(kmipkit.InvalidArgument):
        Profile.from_text(NEVER, "1.0.0")
    with pytest.raises(kmipkit.InvalidArgument):
        Profile.find("Bad KMS", "1.0.0")
    file = tmp_path / "bad-kms.yaml"
    file.write_text(NEVER, encoding="utf-8")
    with pytest.raises(kmipkit.InvalidArgument) as refused:
        Profile.load(file)
    assert "bad-kms.yaml" in refused.value.message and "line 6" in refused.value.message
    missing = tmp_path / "no-such-profile.yaml"
    with pytest.raises(kmipkit.InvalidArgument) as refused:
        Profile.load(missing)
    assert str(missing) in refused.value.message
    with pytest.raises(TypeError, match="path"):
        Profile.load(7)  # type: ignore[arg-type]


def test_a_loaded_profile_is_the_librarys(servers: Servers) -> None:
    # Before: no profile identifies the product.
    assert detect(servers, EXAMPLE).product is None
    Profile.validate(PROFILE_FILE.read_text(encoding="utf-8"))

    example = Profile.from_file(PROFILE_FILE, "1.2.0")
    assert example == Profile("Example KMS", "1.2.0") == Profile.find("example kms", "1.2.0")
    assert not example.built_in
    assert example.name() == "example_kms"
    assert example.vendor() is None
    assert example.identifies is not None
    assert example.identifies.vendor_identification == "example"
    assert example.settings() == Settings(
        mask_names=MaskNames.NUMBER, enumeration_names=EnumerationNames.HEXADECIMAL
    )
    # Loaded again, in every way: the same profile; and the library lists it.
    Profile.load(PROFILE_FILE)
    Profile.load(str(PROFILE_FILE))
    Profile.load_text(PROFILE_FILE.read_text(encoding="utf-8"))
    assert Profile.from_text(PROFILE_FILE.read_text(encoding="utf-8"), "1.2.0") == example
    assert Profile.all().count(example) == 1
    assert Profile.all()[-1] == example
    assert Profile.find("Cosmian KMS", "5.30.0") in Profile.all()
    with pytest.raises(kmipkit.InvalidArgument) as unknown:
        Profile.from_file(PROFILE_FILE, "9.9.9")
    assert "1.2.0" in unknown.value.message

    # Detection names it now.
    detected = detect(servers, EXAMPLE)
    assert detected.product == "Example KMS"
    assert detected.profile == example
    assert str(detected) == "the server is Example KMS 1.2.0; its profile: Example KMS 1.2.0"

    # A connection with it, as with a built-in one.
    with Client(options(servers, EXAMPLE, profile=example)) as client:
        assert client.settings().mask_names == MaskNames.NUMBER
