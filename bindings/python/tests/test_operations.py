"""Every operation, with every field: each request is built from
`crates/kmipkit-ffi/tests/operations.txt`, sent to a server that compares it
with the bytes Rust writes, and its answer read field by field."""

from __future__ import annotations

import asyncio
import inspect
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from kmipkit import AsyncBatch, AsyncPool, Batch, Client, Item, Options, Pool, operations
from kmipkit.constants import Encoding, Version
from kmipkit.errors import InvalidRequest, KmipServerError

from .cases import rows
from .conftest import Servers
from .test_common_cases import identifiers, in_memory
from .test_types import READ, _item, _plain

LIST = Path(__file__).parents[3] / "crates/kmipkit-ffi/tests/operations.txt"
VERSIONS = (Version.V2_0, Version.V2_1, Version.V3_0)
Line = tuple[str, str, str]

READ_HERE: dict[str, Callable[[str], Any]] = READ | {
    "data": bytes.fromhex,
    "attribute": _item,
    "object": _item,
}


@dataclass
class Sample:
    """The fields a version has, those it refuses with what the error says,
    and why it refuses the operation."""

    lines: list[Line] = field(default_factory=list)
    without: list[tuple[Line, str]] = field(default_factory=list)
    refused: str | None = None
    payload: str = ""


def _samples(version: Version) -> dict[str, dict[str, Sample]]:
    """The requests and the responses of a version, by operation."""
    number = version.name.removeprefix("V").replace("_", ".")
    samples: dict[str, dict[str, Sample]] = {"request": {}, "response": {}}
    last, without = Sample(), None
    for line in LIST.read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            operation, what, *versions = line[1:-1].split()
            last = Sample()
            if number in versions:
                samples[what][operation] = last
        elif line.startswith("refused: "):
            why = line.removeprefix("refused: ")
            if without:
                last.without.append((without, why))
            else:
                last.refused = why
            without = None
        elif line.startswith("= "):
            last.payload = line[2:]
        elif line and line[0] != "#":
            name, kind, value = line.removeprefix("without ").split(" ", 2)
            if line.startswith("without "):
                without = (name, kind, value)
            else:
                last.lines.append((name, kind, value))
    assert len(samples["request"]) == 66 and len(samples["response"]) >= 50
    return samples


def _fields(lines: list[Line]) -> dict[str, Any]:
    return {name: READ_HERE[kind](value) for name, kind, value in lines}


def _request(operation: str, lines: list[Line]) -> Any:
    return getattr(operations, f"{operation}Request")(**_fields(lines))


def _call(on: Any, operation: str, lines: list[Line]) -> Any:
    """Calls the method of the operation, with the fields as its arguments."""
    name = re.sub(r"(?<!^)([A-Z])", r"_\1", operation).lower()
    method = getattr(on, "import_" if name == "import" else name)
    if "purpose" in inspect.signature(method).parameters:
        # It says the usage of each key by itself, and these fields have their own.
        request = _request(operation, lines)
        return on.add(request) if isinstance(on, (Batch, AsyncBatch)) else on.send(request)
    return method(**_fields(lines))


def _check(operation: str, sample: Sample, response: Any) -> None:
    assert type(response).__name__ == f"{operation}Response"
    assert len(response._FIELDS) == len(sample.lines) + len(sample.without), operation
    for name, value in _fields(sample.lines).items():
        assert _plain(getattr(response, name)) == _plain(value), f"{operation}.{name}"
    for (name, _, _), _ in sample.without:
        assert getattr(response, name) in (None, 0, ()), f"{operation}.{name}"
    assert list(response.extensions) == [Item.integer(0x540001, 7)], operation


def _options(servers: Servers, version: Version, encoding: Encoding = Encoding.TTLV) -> Options:
    return Options(
        host="localhost",
        port=servers.another("operations"),
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        version=version,
        encoding=encoding,
        timeout=30,
    )


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_in_every_form(servers: Servers, version: Version) -> None:
    options, samples = _options(servers, version), _samples(version)
    with Client(options) as client, Pool(options, 1) as pool:
        for operation, sample in samples["response"].items():
            lines = samples["request"][operation].lines
            _check(operation, sample, _call(client, operation, lines))
            _check(operation, sample, pool.send(_request(operation, lines)))
            batch = client.batch()
            receipts = [_call(batch, operation, lines), batch.add(_request(operation, lines))]
            results = batch.send()
            for receipt in receipts:
                _check(operation, sample, results.get(receipt))

    async def without_waiting() -> None:
        async with AsyncPool(options, 4) as pool:
            names = list(samples["response"])
            calls = [_call(pool, name, samples["request"][name].lines) for name in names]
            for name, response in zip(names, await asyncio.gather(*calls), strict=True):
                _check(name, samples["response"][name], response)

    asyncio.run(asyncio.wait_for(without_waiting(), 60))


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_refused_by_a_version(servers: Servers, version: Version) -> None:
    refused = 0
    with Client(_options(servers, version)) as client:
        for operation, sample in _samples(version)["request"].items():
            wrong = [([*sample.lines, line], why) for line, why in sample.without]
            if sample.refused:
                wrong = [(sample.lines, sample.refused)]
            for lines, why in wrong:
                with pytest.raises(InvalidRequest, match=re.escape(why)):
                    _call(client, operation, lines)
                refused += 1
    assert refused >= (0 if version == Version.V3_0 else 3)


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_without_an_identifier(version: Version) -> None:
    samples = _samples(version)["request"]
    for (operation,) in rows("operations_without_an_identifier"):
        lines = [line for line in samples[operation].lines if line[0] != "unique_identifier"]
        assert len(lines) == len(samples[operation].lines) - 1, operation
        request = _request(operation, lines)
        client, sent = in_memory(version)
        with client:
            if version == Version.V3_0:
                with pytest.raises(InvalidRequest, match="Unique Identifier"):
                    client.send(request)
                assert sent == [], operation
            else:
                # The server in memory has none of them.
                with pytest.raises(KmipServerError):
                    client.send(request)
                assert identifiers(sent[0]) == [None], operation


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_in_json_and_xml(servers: Servers, version: Version) -> None:
    samples = _samples(version)
    for encoding in (Encoding.JSON, Encoding.XML):
        with Client(_options(servers, version, encoding)) as client:
            for operation, sample in samples["response"].items():
                _check(
                    operation,
                    sample,
                    client.send(_request(operation, samples["request"][operation].lines)),
                )


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_polled(servers: Servers, version: Version) -> None:
    with Client(_options(servers, version)) as client:
        for operation, sample in _samples(version)["response"].items():
            if operation == "Poll":
                continue
            polled = client.poll(asynchronous_correlation_value=operation.encode())
            response = getattr(operations, f"{operation}Response").from_poll(polled, version)
            _check(operation, sample, response)


@pytest.mark.parametrize("version", VERSIONS)
def test_common_operations_as_items(version: Version) -> None:
    for what, samples in _samples(version).items():
        for operation, sample in samples.items():
            if sample.refused:
                continue
            read = getattr(operations, operation + what.capitalize()).from_item(
                _item(sample.payload), version
            )
            made = [read]
            if what == "request":
                made.append(_request(operation, sample.lines))
            for each in made:
                encoded = each.to_item(version).encode(Encoding.TTLV)
                assert encoded.hex() == sample.payload.lower(), f"{operation} {what}"
