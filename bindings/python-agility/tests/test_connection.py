"""Every setting of the connection of a store, by what the server sees of it: a
common test (docs/testing.md#the-common-tests). The library of crypto-agility
reads the options of a connection with code of its own."""

from __future__ import annotations

import runpy
import time
from collections.abc import Callable
from dataclasses import fields
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from kmipkit import Client, HeaderFields, Id, Item, KmipError, Options, Profile, Retry
from kmipkit.constants import (
    Connection,
    CredentialType,
    CryptographicAlgorithm,
    Encoding,
    EnumerationNames,
    IdentifierCheck,
    IdKind,
    JsonDateTimes,
    JsonNumbers,
    KeyPurpose,
    Negotiation,
    StructureTypes,
    Tag,
    TagNames,
    TextReading,
    TimeStamp,
    TlsVersion,
    UnreadableAttributes,
    Version,
    XmlNamespace,
)

from kmipkit_agility import (
    UNAVAILABLE,
    AgilityError,
    CentralServer,
    Mode,
    Policy,
    Source,
    Store,
    Unavailable,
    certificates,
    renew_certificate,
)

from .conftest import Server

CASES = runpy.run_path(str(Path(__file__).parents[2] / "python" / "tests" / "cases.py"))
rows = CASES["rows"]


def retry(value: str) -> Retry:
    attempts, delay, backoff, most = map(int, value.split(":"))
    more: dict[str, Any] = {"backoff": backoff} if backoff else {}
    if most:
        more["max_delay"] = most / 1000
    return Retry(attempts=attempts, delay=delay / 1000, **more)


def device(serial: str) -> Item:
    return Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.DEVICE),
        Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.DEVICE_SERIAL_NUMBER, serial)),
    )


def at(value: str) -> dict[str, int]:
    if value == "now":
        return {"time_stamp": TimeStamp.NOW}
    return {"time_stamp": TimeStamp.AT, "time_stamp_at": int(value)}


#: What each setting is, given its value in the line; the others are their text.
SETTINGS: dict[str, Callable[[str], Any]] = {
    "pkcs12_password": lambda _: "kmipkit test passphrase",
    "key_passphrase": lambda _: "kmipkit test passphrase",
    "minimum_tls_version": lambda _: TlsVersion.TLS_1_3,
    "maximum_tls_version": lambda _: TlsVersion.TLS_1_2,
    "connection": lambda _: Connection.PER_REQUEST,
    "encoding": lambda value: Encoding[value.upper()],
    "version": lambda _: Version.V2_0,
    "versions": lambda _: [Version.V2_0],
    "credentials": lambda value: [device(value)],
    "retry": retry,
    "connect_retry": retry,
    "vendors": lambda _: ["Cosmian KMS"],
    "profile": lambda value: Profile("Cosmian KMS", value),
    "negotiation": lambda _: Negotiation.ONLY_REFUSALS,
    "text_reading": lambda _: TextReading.STRICT,
    "unreadable_attributes": lambda _: UnreadableAttributes.KEEP,
    "identifier_check": lambda _: IdentifierCheck.OFF,
    "tag_names": lambda _: TagNames.HEXADECIMAL,
    "enumeration_names": lambda _: EnumerationNames.HEXADECIMAL,
    "json_numbers": lambda _: JsonNumbers.HEXADECIMAL,
    "json_date_times": lambda _: JsonDateTimes.HEXADECIMAL,
    "structure_types": lambda _: StructureTypes.WRITTEN,
    "xml_namespace": lambda _: XmlNamespace.WRITTEN,
}
HEADER: dict[str, Callable[[str], dict[str, Any]]] = {
    "maximum_response_size": lambda value: {"maximum_response_size": int(value)},
    "attestation_capable": lambda _: {"attestation_capable": True},
    "attestation_type": lambda value: {"attestation_types": [int(value)]},
    "server_correlation_value": lambda value: {"server_correlation_value": value},
    "time_stamp": at,
}


def setting(server: Server, name: str, value: str) -> tuple[str, Any]:
    if name in HEADER:
        return "header_fields", HeaderFields(**HEADER[name](value))
    if name in SETTINGS:
        return name, SETTINGS[name](value)
    if name in ("ca_files", "crl_files"):
        return name, [server.file(value)]
    if name.endswith("_file"):
        return name, None if value == "-" else server.file(value)
    if name.endswith("_pem") or name == "pkcs12":
        return name, server.file(value).read_bytes()
    if name.endswith("_ms"):
        return name.removesuffix("_ms"), int(value) / 1000
    if value.isdecimal():
        return name, int(value)
    return name, True if value == "yes" else value


def test_common_agility_settings_of_a_connection(server: Server) -> None:
    known = {field.name for field in fields(Options)}
    for settings, how, result, what, wanted in rows("agility_settings_of_a_connection"):
        port = int(server.ask(f"watch {how}", "watch"))
        given: dict[str, Any] = {
            "host": "localhost",
            "port": port,
            "ca_file": server.file("ca.pem"),
            "certificate_file": server.file("client.pem"),
            "key_file": server.file("client.key"),
        }
        given.update(setting(server, *each.split("=", 1)) for each in settings.split(","))
        assert given.keys() <= known
        options = Options(**given)
        source = Source.central(options) if how == "given" else Source.kmip(options, ["orders"])
        started = time.monotonic()
        with Store(source, when_unavailable=Unavailable.REFUSE) as store:
            if result == "taken":
                assert len(store.guard(Mode.ENFORCE).policies()) == 1, settings
            else:
                with pytest.raises(AgilityError) as refused:
                    store.guard(Mode.ENFORCE)
                assert refused.value.status == UNAVAILABLE, settings
        assert time.monotonic() - started < 20, settings
        if what != "-":
            seen = server.ask(f"seen {port} {what.replace(':', ' ')}", "seen")
            assert seen == wanted, settings


def test_common_agility_central_server_with_a_depth(tmp_path: Path, server: Server) -> None:
    (tmp_path / "orders.yaml").write_text("format: 1\nname: orders\n")
    clients = "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n"
    (tmp_path / "clients.yaml").write_text(clients)
    files = [server.file(name) for name in ("server.pem", "server.key", "ca.pem")]
    for depth, answers in ((1, False), (0, True)):
        with CentralServer(tmp_path, *files, address="127.0.0.1:0", max_depth=depth) as central:
            to = Options(
                host="localhost",
                port=central.port,
                ca_file=server.file("ca.pem"),
                certificate_file=server.file("client.pem"),
                key_file=server.file("client.key"),
            )
            if answers:
                Client(to).close()
            else:
                with pytest.raises(KmipError):
                    Client(to)


def test_common_agility_renewal_of_a_reference(server: Server) -> None:
    links = Options(
        host="localhost",
        port=server.another("links-by-name"),
        ca_file=server.file("ca.pem"),
        certificate_file=server.file("client.pem"),
        key_file=server.file("client.key"),
        version=Version.V3_0,
    )
    with Client(links) as client:
        found = certificates(client, timedelta(0)).certificates
        web = next(one for one in found if one.names == ["web"])
        key = client.create_key_pair(
            CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN
        ).public_key_unique_identifier
        client.activate(key)
        assert isinstance(key, Id) and key.kind == IdKind.REFERENCE
        with pytest.raises(KmipError, match="reference"):
            renew_certificate(client, web.unique_identifier, public_key=str(key))
        renewed = renew_certificate(client, web.unique_identifier, public_key=key)
        assert renewed.problems == []
        assert renewed.created.public_key == key


def test_what_is_made_by_a_method_of_its_own_says_which() -> None:
    for made, says in ((Policy, "from_yaml"), (Source, "folder")):
        with pytest.raises(TypeError, match=says):
            made()
