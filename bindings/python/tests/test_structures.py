"""The structures built from named fields (`kmipkit.structures`, and a
vendor's: `Cosmian.CertificateAttributes`), the versions as people write
them, and `Item.bytes`: what each gives is the item built by hand."""

from __future__ import annotations

import pickle

import pytest

from kmipkit import (
    Certificate,
    Client,
    CryptographicDomainParameters,
    CryptographicParameters,
    Item,
    KeyBlock,
    Name,
    PrivateKey,
    PublicKey,
    RevocationReason,
    SecretData,
    SymmetricKey,
    _library,
)
from kmipkit.constants import (
    BlockCipherMode,
    CertificateType,
    CryptographicAlgorithm,
    HashingAlgorithm,
    ItemType,
    KeyFormatType,
    NameType,
    PaddingMethod,
    RecommendedCurve,
    RevocationReasonCode,
    SecretDataType,
    Tag,
    Version,
)
from kmipkit.vendors import Cosmian


def _key_block(material: bytes) -> Item:
    return Item.structure(
        Tag.KEY_BLOCK,
        Item.enumeration(Tag.KEY_FORMAT_TYPE, KeyFormatType.RAW),
        Item.structure(Tag.KEY_VALUE, Item.bytes(Tag.KEY_MATERIAL, material)),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 8 * len(material)),
    )


def test_a_name_is_the_structure_of_kmip_2() -> None:
    assert Name("backups").to_item() == Item.structure(
        Tag.NAME,
        Item.text(Tag.NAME_VALUE, "backups"),
        Item.enumeration(Tag.NAME_TYPE, NameType.UNINTERPRETED_TEXT_STRING),
    )


def test_a_revocation_reason() -> None:
    code = RevocationReasonCode.CESSATION_OF_OPERATION
    assert RevocationReason(code).to_item() == Item.structure(
        Tag.REVOCATION_REASON, Item.enumeration(Tag.REVOCATION_REASON_CODE, code)
    )
    with_message = RevocationReason(code, "retired").to_item()
    message = with_message.child(Tag.REVOCATION_MESSAGE)
    assert message is not None and message.get_text() == "retired"
    with pytest.raises(ValueError, match=r"RevocationReason.code"):
        RevocationReason(0).to_item()


def test_cryptographic_parameters() -> None:
    parameters = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        padding_method=PaddingMethod.NONE,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        random_iv=True,
        tag_length=16,
        p_source=b"label",
    ).to_item()
    assert parameters.tag == Tag.CRYPTOGRAPHIC_PARAMETERS
    found = {item.tag: item.value for item in parameters}
    assert found == {
        Tag.BLOCK_CIPHER_MODE: BlockCipherMode.GCM,
        Tag.PADDING_METHOD: PaddingMethod.NONE,
        Tag.HASHING_ALGORITHM: HashingAlgorithm.SHA_256,
        Tag.RANDOM_IV: True,
        Tag.TAG_LENGTH: 16,
        Tag.P_SOURCE: b"label",
    }
    # Nothing given is nothing written; 0 and False are values.
    assert len(CryptographicParameters().to_item()) == 0
    zero = CryptographicParameters(iv_length=0, random_iv=False).to_item()
    assert [item.value for item in zero] == [False, 0]
    # A vendor's value goes as it is.
    vendor = CryptographicParameters(block_cipher_mode=Cosmian.BlockCipherMode.GCM_SIV)
    mode = vendor.to_item().child(Tag.BLOCK_CIPHER_MODE)
    assert mode is not None and mode.get_enumeration() == Cosmian.BlockCipherMode.GCM_SIV


def test_cryptographic_parameters_are_checked() -> None:
    with pytest.raises(ValueError, match=r"CryptographicParameters.tag_length"):
        CryptographicParameters(tag_length=2**40).to_item()
    with pytest.raises(TypeError, match=r"CryptographicParameters.random_iv"):
        CryptographicParameters(random_iv=1).to_item()  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"CryptographicParameters.p_source"):
        CryptographicParameters(p_source="label").to_item()  # type: ignore[arg-type]
    # A field of KMIP 3.0 is built; a connection of 2.x refuses to send it.
    assert len(CryptographicParameters(deterministic=True).to_item()) == 1


def test_cryptographic_domain_parameters() -> None:
    curve = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256).to_item()
    assert curve == Item.structure(
        Tag.CRYPTOGRAPHIC_DOMAIN_PARAMETERS,
        Item.enumeration(Tag.RECOMMENDED_CURVE, RecommendedCurve.P_256),
    )
    both = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256, qlength=256)
    assert len(both.to_item()) == 2


def test_the_objects_of_register() -> None:
    material = bytes(range(16))
    block = KeyBlock(KeyFormatType.RAW, material, CryptographicAlgorithm.AES, 128)
    assert block.to_item() == _key_block(material)
    key = SymmetricKey(block).to_item()
    assert key == Item.structure(Tag.SYMMETRIC_KEY, _key_block(material))
    assert key.key_bytes(Version.V2_1) == material
    assert PrivateKey(block).to_item().tag == Tag.PRIVATE_KEY
    assert PublicKey(block).to_item().tag == Tag.PUBLIC_KEY
    secret = SecretData(
        SecretDataType.PASSWORD, KeyBlock(KeyFormatType.OPAQUE, b"hunter2")
    ).to_item()
    assert secret.tag == Tag.SECRET_DATA
    kind = secret.child(Tag.SECRET_DATA_TYPE)
    assert kind is not None and kind.get_enumeration() == SecretDataType.PASSWORD
    assert secret.key_bytes(Version.V2_1) == b"hunter2"
    certificate = Certificate(CertificateType.X_509, b"\x30\x00").to_item()
    assert certificate == Item.structure(
        Tag.CERTIFICATE,
        Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        Item.bytes(Tag.CERTIFICATE_VALUE, b"\x30\x00"),
    )


def test_the_objects_are_checked() -> None:
    with pytest.raises(ValueError, match=r"KeyBlock.key_format_type"):
        KeyBlock(0, b"k").to_item()
    with pytest.raises(TypeError, match=r"KeyBlock.key_material"):
        KeyBlock(KeyFormatType.RAW, "k").to_item()  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"SymmetricKey.key_block"):
        SymmetricKey(b"k").to_item()  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"SecretData.secret_data_type"):
        SecretData(0, KeyBlock(KeyFormatType.OPAQUE, b"k")).to_item()
    with pytest.raises(ValueError, match=r"Certificate.certificate_type"):
        Certificate(0, b"").to_item()


def test_a_key_is_not_shown() -> None:
    block = KeyBlock(KeyFormatType.RAW, b"top secret key!!")
    assert "top secret" not in repr(SymmetricKey(block))
    assert "input_key_material" not in repr(CryptographicParameters(input_key_material=b"x"))
    # No secret, but long, and not shown since the class exists.
    assert "DER" not in repr(Certificate(CertificateType.X_509, b"DER"))


def test_cosmian_certificate_attributes() -> None:
    subject = Cosmian.CertificateAttributes(subject_cn="backup-signer", subject_c="ES")
    item = subject.to_item()
    assert item.tag == Cosmian.Tag.CERTIFICATE_ATTRIBUTES
    assert len(item) == 24
    assert [child.tag for child in item][:2] == [
        Tag.CERTIFICATE_SUBJECT_CN,
        Tag.CERTIFICATE_SUBJECT_O,
    ]
    assert item[-1].tag == Tag.CERTIFICATE_ISSUER_DN_QUALIFIER
    values = {child.tag: child.get_text() for child in item}
    assert values[Tag.CERTIFICATE_SUBJECT_CN] == "backup-signer"
    assert values[Tag.CERTIFICATE_SUBJECT_C] == "ES"
    assert values[Tag.CERTIFICATE_ISSUER_CN] == ""
    with pytest.raises(TypeError, match=r"CertificateAttributes.subject_o"):
        Cosmian.CertificateAttributes(subject_o=None).to_item()  # type: ignore[arg-type]


def test_a_version_is_written_as_people_do() -> None:
    assert str(Version.V2_1) == "2.1"
    assert f"{Version.V3_0}" == "3.0"
    assert f"{Version.V2_1:#x}" == "0x201"
    assert int(Version.V2_1) == 0x201
    older = Version(0x104)
    assert str(older) == "1.4" and older.name == "V1_4" and older == 0x104
    assert pickle.loads(pickle.dumps(older)) == older
    with pytest.raises(ValueError):
        Version(0x10000)
    name = _library.lib().kmip_version_name
    for number in (0x200, 0x201, 0x300, 0x104, 0x10A):
        assert str(Version(number)) == bytes(name(number)).decode()


def test_a_protocol_version() -> None:
    item = Item.protocol_version(Version.V2_1)
    assert item == Item.structure(
        Tag.PROTOCOL_VERSION,
        Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2),
        Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1),
    )
    found = item.get_protocol_version()
    assert found is Version.V2_1 and str(found) == "2.1"
    assert str(Item.protocol_version(0x104).get_protocol_version()) == "1.4"
    assert Item.text(Tag.NAME_VALUE, "2.1").get_protocol_version() is None


class _Nowhere:
    def exchange(self, request: bytes) -> bytes:
        raise AssertionError("nothing is to be sent")


def test_the_client_says_its_version_as_a_version() -> None:
    with Client.over(_Nowhere(), Version.V2_1) as client:
        assert client.version is Version.V2_1
        assert str(client.version) == "2.1"


def test_a_byte_string() -> None:
    item = Item.bytes(Tag.KEY_MATERIAL, b"\x00\x01")
    assert item.type == ItemType.BYTE_STRING
    assert item.get_bytes() == b"\x00\x01"
    assert not hasattr(Item, "byte_string")


def test_a_link_is_written_as_each_version_has_it() -> None:
    from kmipkit.constants import LinkType

    assert Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, Version.V2_1) == Tag.LINK
    assert Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, Version.V3_0) == (
        Tag.REPLACEMENT_OBJECT_LINK
    )
    assert Item.link_tag(LinkType.DERIVED_KEY_LINK, Version.V3_0) == Tag.DERIVED_OBJECT_LINK
    for version in (Version.V2_0, Version.V2_1, Version.V3_0):
        link = Item.link(LinkType.REPLACEMENT_OBJECT_LINK, "new-key", version)
        assert link.tag == Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, version)
        assert link.as_link() == (LinkType.REPLACEMENT_OBJECT_LINK, "new-key")
    assert Item.text(Tag.NAME, "x").as_link() is None
