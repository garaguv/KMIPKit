"""The structures of KMIP as classes (`kmipkit.structures`): every one is
built from `crates/kmipkit-ffi/tests/types.txt`, compared with the bytes Rust
writes and read back field by field."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from kmipkit import (
    Attributes,
    CryptographicDomainParameters,
    CryptographicParameters,
    Item,
    KeyBlock,
    Name,
    SymmetricKey,
    _library,
    structures,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    Encoding,
    KeyFormatType,
    Tag,
    UsageLimitsUnit,
    WrappingMethod,
)
from kmipkit.errors import InvalidArgument, InvalidRequest
from kmipkit.operations import CreateResponse, PollResponse
from kmipkit.structures import (
    CredentialUsernameAndPassword,
    KeyInformation,
    KeyWrappingSpecification,
    Structure,
    UsageLimits,
)

SAMPLES = Path(__file__).parents[3] / "crates/kmipkit-ffi/tests/types.txt"


def _read() -> Iterator[tuple[str, list[tuple[str, str, str]], bytes]]:
    name, fields = "", list[tuple[str, str, str]]()
    for line in SAMPLES.read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            name, fields = line[1:-1], []
        elif line.startswith("= "):
            yield name, fields, bytes.fromhex(line[2:])
        elif line and not line.startswith("#"):
            field, kind, value = (*line.split(" ", 2), "")[:3]
            fields.append((field, kind, value))


FIELDS = {name: (fields, ttlv) for name, fields, ttlv in _read()}


def _item(value: str) -> Item:
    return Item.decode(bytes.fromhex(value), Encoding.TTLV)


def _attributes(value: str) -> Attributes:
    attributes = Attributes()
    for each in value.split("|"):
        attributes.add_item(_item(each))
    return attributes


def _each(read: Callable[[str], Any]) -> Callable[[str], tuple[Any, ...]]:
    return lambda value: tuple(read(each) for each in value.split("|"))


def _python(name: str, field: str) -> str:
    """The name of a field: the one released with another is `value`."""
    return "value" if name.startswith("Certificate ") and field == "certificate_value" else field


def _build(name: str) -> Structure:
    fields, _ = FIELDS[name]
    given = {_python(name, field): READ[kind](value) for field, kind, value in fields}
    made: Structure = getattr(structures, name.split(maxsplit=1)[0])(**given)
    return made


READ: dict[str, Callable[[str], Any]] = {
    "text": str,
    "texts": _each(str),
    "bytes": bytes.fromhex,
    "bytes_list": _each(bytes.fromhex),
    "number": int,
    "numbers": _each(int),
    "boolean": lambda value: value == "true",
    "id": str,
    "ids": _each(str),
    "nested": _build,
    "nested_list": _each(_build),
    "item": _item,
    "items": _each(_item),
    "attributes": _attributes,
}


@pytest.mark.parametrize("name", FIELDS)
def test_a_structure_is_written_as_rust_does_and_read_back(name: str) -> None:
    fields, ttlv = FIELDS[name]
    if name.startswith("ProtocolVersion "):
        version = Item.decode(ttlv, Encoding.TTLV).get_protocol_version()
        assert version is not None and Item.protocol_version(version).encode(Encoding.TTLV) == ttlv
        return
    made = _build(name)
    item = made.to_item()
    assert item.encode(Encoding.TTLV) == ttlv
    read = type(made).from_item(item)
    for field, kind, value in fields:
        assert _plain(getattr(read, _python(name, field))) == _plain(READ[kind](value)), field
    assert _plain(read) == _plain(made)


def _plain(value: object) -> object:
    """A value to compare: attributes, which are not equal to others, by their items."""
    if isinstance(value, Attributes):
        return list(value)
    if isinstance(value, tuple):
        return [_plain(each) for each in value]
    if isinstance(value, Structure):
        return {name: _plain(each) for name, each in vars(value).items()}
    return value


def test_every_structure_has_a_sample() -> None:
    with_one = {name.split()[0] for name in FIELDS}
    assert with_one - {"ProtocolVersion"} == set(structures.__all__) - {"Structure"}


def test_a_wrapping_specification() -> None:
    wrapping = KeyWrappingSpecification(
        wrapping_method=WrappingMethod.ENCRYPT,
        encryption_key_information=KeyInformation(
            unique_identifier="wrapping",
            cryptographic_parameters=CryptographicParameters(block_cipher_mode=0xD),
        ),
        attribute_names=["Name"],
    )
    read = KeyWrappingSpecification.from_item(wrapping.to_item())
    assert read == wrapping
    assert read.encryption_key_information is not None
    assert read.encryption_key_information.unique_identifier == "wrapping"
    assert read.attribute_names == ("Name",)
    assert read.mac_signature_key_information is None


def test_a_key_is_read_from_its_item() -> None:
    block = KeyBlock(KeyFormatType.RAW, bytes(16), CryptographicAlgorithm.AES, 128)
    key = SymmetricKey.from_item(SymmetricKey(block).to_item())
    assert key.key_block.key_material == bytes(16)
    assert key.key_block.cryptographic_length == 128
    # As before 1.4.0, a length of 0 is none.
    assert (
        KeyBlock(KeyFormatType.RAW, b"k", 0, 0).to_item()
        == KeyBlock(KeyFormatType.RAW, b"k").to_item()
    )


def test_a_password_is_not_shown() -> None:
    credential = CredentialUsernameAndPassword(username="ana", password="secreto")
    assert "ana" in repr(credential) and "secreto" not in repr(credential)
    # A class of 1.3.0 is written as it was; what it has since, if set.
    assert repr(Name("k")) == "Name(value='k')"
    assert repr(Name("k", name_type=2)) == "Name(value='k', name_type=2)"


def test_what_has_no_place_is_an_error_that_names_it() -> None:
    limits = UsageLimits(total=100, unit=UsageLimitsUnit.BYTE).to_item()
    more = Item.structure(Tag.USAGE_LIMITS, *limits, Item.integer(0x540001, 7))
    with pytest.raises(InvalidArgument, match="540001") as extra:
        UsageLimits.from_item(more)
    assert extra.value.values is not None
    assert extra.value.values.unexpected and not extra.value.values.missing
    with pytest.raises(InvalidArgument, match="Usage Limits Total") as less:
        UsageLimits.from_item(Item.structure(Tag.USAGE_LIMITS))
    assert less.value.values is not None
    assert less.value.values.missing and not less.value.values.unexpected
    assert less.value.values.tag == Tag.USAGE_LIMITS_TOTAL
    with pytest.raises(InvalidArgument):
        UsageLimits.from_item(Item.structure(Tag.NAME))
    with pytest.raises(TypeError, match="expected an Item"):
        UsageLimits.from_item("limits")  # type: ignore[arg-type]
    # A value no version defines is its number.
    vendor = UsageLimits(total=1, unit=0x80000001).to_item()
    assert UsageLimits.from_item(vendor).unit == 0x80000001


def test_an_absent_length_reads_0() -> None:
    # As in the classes of 1.3.0.
    read = KeyBlock.from_item(KeyBlock(KeyFormatType.RAW, b"k").to_item())
    assert read.cryptographic_length == 0 and read.cryptographic_algorithm == 0
    assert CryptographicDomainParameters().qlength == 0
    empty = CryptographicDomainParameters.from_item(CryptographicDomainParameters().to_item())
    assert empty.qlength == 0


def test_what_the_library_refuses_is_a_value_error() -> None:
    both = KeyBlock(KeyFormatType.RAW, b"k", wrapped_key_value=b"w")
    with pytest.raises(ValueError, match="KeyBlock") as refused:
        both.to_item()
    assert isinstance(refused.value.__cause__, InvalidArgument | InvalidRequest)


def test_the_classes_of_1_3_0_do_without_the_library_of_1_4_0(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    block = KeyBlock(KeyFormatType.RAW, b"k" * 16, CryptographicAlgorithm.AES, 128)
    made: list[Structure] = [
        Name("a"),
        structures.RevocationReason(1, "why"),
        structures.RevocationReason(6),
        CryptographicDomainParameters(recommended_curve=6, qlength=256),
        CryptographicDomainParameters(),
        structures.CryptographicParameters(block_cipher_mode=9, tag_length=16),
        block,
        KeyBlock(KeyFormatType.RAW, b"k"),
        SymmetricKey(block),
        structures.PrivateKey(block),
        structures.PublicKey(block),
        structures.SecretData(1, block),
        structures.Certificate(1, b"der"),
    ]
    now = [each.to_item() for each in made]
    monkeypatch.setattr(_library, "_missing", frozenset({"1.4.0"}))
    assert [each.to_item() for each in made] == now
    later: list[Structure] = [
        UsageLimits(total=1, unit=1),
        Name("a", name_type=2),
        SymmetricKey(KeyBlock(KeyFormatType.RAW, wrapped_key_value=b"w")),
    ]
    for each in later:
        with pytest.raises(NotImplementedError, match=r"1\.4\.0"):
            each.to_item()
    with pytest.raises(NotImplementedError, match=r"1\.4\.0"):
        Name.from_item(now[0])
    with pytest.raises(NotImplementedError, match=r"1\.4\.0"):
        CreateResponse.from_poll(PollResponse(fields=()))


def test_the_fields_are_checked() -> None:
    with pytest.raises(ValueError, match=r"UsageLimits.unit is required"):
        UsageLimits(total=1, unit=0).to_item()
    with pytest.raises(ValueError, match=r"KeyInformation.unique_identifier"):
        KeyInformation(unique_identifier="a\0b").to_item()
    with pytest.raises(TypeError, match=r"encryption_key_information is KeyInformation"):
        KeyWrappingSpecification(
            wrapping_method=1,
            encryption_key_information="wrapping",  # type: ignore[arg-type]
        ).to_item()


def test_a_zero_is_told_from_absent() -> None:
    block = KeyBlock(KeyFormatType.RAW, b"k")
    assert block.to_item().find(Tag.CRYPTOGRAPHIC_LENGTH) is None
    zero = KeyBlock(KeyFormatType.RAW, b"k", cryptographic_length_is_zero=True)
    length = zero.to_item().find(Tag.CRYPTOGRAPHIC_LENGTH)
    assert length is not None and length.value == 0
    read = KeyBlock.from_item(zero.to_item())
    assert read.cryptographic_length_is_zero and read.cryptographic_length == 0
    assert not KeyBlock.from_item(block.to_item()).cryptographic_length_is_zero

    domain = CryptographicDomainParameters(qlength_is_zero=True)
    assert CryptographicDomainParameters.from_item(domain.to_item()) == domain
    assert domain != CryptographicDomainParameters()
    with pytest.raises(TypeError, match="qlength_is_zero"):
        CryptographicDomainParameters(qlength_is_zero=1).to_item()  # type: ignore[arg-type]
