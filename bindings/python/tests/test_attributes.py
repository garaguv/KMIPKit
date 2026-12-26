"""The attributes of KMIP by their names (`Attributes.add_activation_date`,
`Attributes.activation_date`...): each is added from
`crates/kmipkit-ffi/tests/attributes.txt`, compared with the bytes Rust writes
and read back."""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest

from kmipkit import Attributes, Item, structures
from kmipkit.constants import Tag
from kmipkit.errors import InvalidArgument
from kmipkit.structures import Digest, Name, RngParameters

LIST = Path(__file__).parents[3] / "crates/kmipkit-ffi/tests/attributes.txt"
LINES = [
    line.split("\t")
    for line in LIST.read_text(encoding="utf-8").splitlines()
    if not line.startswith("#")
]


def _value(name: str, kind: str, value: str, ttlv: bytes) -> Any:
    if kind == "text":
        return value
    if kind == "boolean":
        return value == "true"
    if kind == "bytes":
        return bytes.fromhex(value)
    if kind == "structure":
        # The class the method says it takes.
        method = getattr(Attributes, f"add_{name}")
        of = inspect.signature(method).parameters["value"].annotation
        structure = {"CryptographicParameters": "kmipkit"}.get(of, "kmipkit.structures")
        module = __import__(structure, fromlist=[of])
        return getattr(module, of).from_item(Item.decode(ttlv))
    return int(value)


@pytest.mark.parametrize("line", LINES, ids=[line[0] for line in LINES])
def test_an_attribute_is_added_by_its_name_and_read_back(line: list[str]) -> None:
    _, name, kind, text, ttlv = line
    if name == "name":
        return  # What it reads is its text, and has tests of its own.
    attributes = Attributes()
    assert getattr(attributes, name) is None
    value = _value(name, kind, text, bytes.fromhex(ttlv))
    assert getattr(attributes, f"add_{name}")(value) is attributes
    assert [item.encode().hex().upper() for item in attributes] == [ttlv]
    assert getattr(attributes, name) == value


def test_every_attribute_has_a_line() -> None:
    assert len(LINES) == 122


def test_the_first_is_read_and_one_of_another_type_is_not() -> None:
    attributes = Attributes().add_comment("one").add_comment("two")
    assert attributes.comment == "one"
    assert len(attributes.get_all(Tag.COMMENT)) == 2
    attributes = Attributes().add_text(Tag.ACTIVATION_DATE, "soon")
    assert attributes.activation_date is None
    assert attributes.get(Tag.ACTIVATION_DATE) is not None


def test_a_structure_that_cannot_be_read_is_an_error_that_names_it() -> None:
    attributes = Attributes().add_item(Item.structure(Tag.DIGEST))
    with pytest.raises(InvalidArgument, match="Hashing Algorithm"):
        _ = attributes.digest
    with pytest.raises(ValueError, match="hashing_algorithm"):
        attributes.add_digest(Digest(hashing_algorithm=0))
    assert len(attributes) == 1


def test_the_generator_has_the_tag_of_its_attribute() -> None:
    attributes = Attributes().add_random_number_generator(RngParameters(rng_algorithm=1))
    assert attributes[0].tag == Tag.RANDOM_NUMBER_GENERATOR


@pytest.mark.parametrize("bits", [0, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xFFFFFFFF])
def test_a_mask_is_read_with_the_bits_it_was_given(bits: int) -> None:
    given = Attributes().add_cryptographic_usage_mask(bits).add_protection_storage_mask(bits)
    assert given.cryptographic_usage_mask == given.protection_storage_mask == bits
    again = Attributes().add_cryptographic_usage_mask(given.cryptographic_usage_mask)
    assert again.cryptographic_usage_mask == bits


def test_an_attribute_does_not_take_another_structure() -> None:
    attributes = Attributes()
    taken = 0
    for name, add in inspect.getmembers(Attributes, inspect.isfunction):
        value = inspect.signature(add).parameters.get("value")
        structure = getattr(structures, str(value.annotation), None) if value else None
        if not name.startswith("add_") or structure is None:
            continue
        taken += 1
        other = Digest(hashing_algorithm=6) if structure is Name else Name("unexpected")
        for wrong in (other, None, "a text"):
            with pytest.raises(TypeError):
                add(attributes, wrong)
        assert len(attributes) == 0, name
    assert taken >= 14
