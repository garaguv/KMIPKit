"""The shortcuts of the Rust client in Python (docs/shortcuts.md,
docs/python/shortcuts.md): each start is a method of the client, of the
asynchronous pool and of the batch that takes Rust's arguments in Rust's
order, builds the request the request form builds, and sends it.

Each start is compared with the request form by the preview of both, on a
client of the test server, and so is the function of the module that
returns its request (`operations.create_aes_key_request`); then the round
trips. The test server carries out *Create*, *Register*, *Get*, *Get
Attributes*, *Locate*, *Activate*, *Revoke*, *Destroy*, *Add*, *Set*,
*Modify* and *Delete Attribute*, *Encrypt* and *Decrypt* (a XOR with the
key); the other operations go to a server in memory behind `Client.over`,
which answers as a server would and keeps what it received.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import time
from collections.abc import Callable, Iterator
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    Call,
    Certificate,
    Client,
    CryptographicParameters,
    Envelope,
    Id,
    Item,
    JwsKey,
    KeyBlock,
    Name,
    Options,
    Pool,
    Receipt,
    Request,
    RevocationReason,
    SymmetricKey,
    operations,
)
from kmipkit.constants import (
    AsynchronousIndicator,
    BlockCipherMode,
    CertificateType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    IdKind,
    KeyCompressionType,
    KeyFormatType,
    KeyPurpose,
    KeyWrapType,
    ObjectType,
    Operation,
    PaddingMethod,
    ResultStatus,
    RevocationReasonCode,
    State,
    Tag,
    UnreadableAttributes,
    ValidityIndicator,
    Version,
    WrappingMethod,
)
from kmipkit.cryptography import private_key
from kmipkit.operations import (
    ActivateRequest,
    AddAttributeRequest,
    CertifyRequest,
    CreateKeyPairRequest,
    CreateRequest,
    DecryptRequest,
    DeleteAttributeRequest,
    DestroyRequest,
    EncryptRequest,
    GetAttributesRequest,
    GetRequest,
    LocateRequest,
    MacRequest,
    MacVerifyRequest,
    ModifyAttributeRequest,
    RegisterRequest,
    ReKeyKeyPairRequest,
    ReKeyRequest,
    RevokeRequest,
    SetAttributeRequest,
    SignatureVerifyRequest,
    SignRequest,
)

from .conftest import Servers

ENCRYPT_DECRYPT = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT

# ---------------------------------------------------------------------------
# The starts, by their Rust name
# ---------------------------------------------------------------------------

#: Each start of docs/rust/shortcuts.md marked "all": its Rust name, the Python
#: method, and the parameters Rust's call takes, in its order.
STARTS: dict[str, tuple[str, list[str]]] = {
    "create": ("create", ["object_type"]),
    "create_symmetric_key": ("create_symmetric_key", ["algorithm", "length", "purpose"]),
    "create_key_pair": ("create_key_pair", ["algorithm", "length", "purpose"]),
    "create_aes_key": ("create_aes_key", ["length", "purpose"]),
    "create_hmac_key": ("create_hmac_key", ["hashing_algorithm", "length"]),
    "create_rsa_key_pair": ("create_rsa_key_pair", ["length", "purpose"]),
    "create_ec_key_pair": ("create_ec_key_pair", ["curve", "purpose"]),
    "create_key_pair_of": ("create_key_pair_of", ["algorithm"]),
    "register": ("register", ["object"]),
    "register_symmetric_key": ("register_symmetric_key", ["algorithm", "key", "usage"]),
    "register_private_key": ("register_private_key", ["key", "usage"]),
    "register_public_key": ("register_public_key", ["key", "usage"]),
    "register_certificate": ("register_certificate", ["certificate", "usage"]),
    "locate": ("locate", []),
    "get": ("get", ["unique_identifier"]),
    "get_attributes": ("get_attributes", ["unique_identifier"]),
    "activate": ("activate", ["unique_identifier"]),
    "revoke": ("revoke", ["unique_identifier", "revocation_reason"]),
    "destroy": ("destroy", ["unique_identifier"]),
    "add_attribute": ("add_attribute", ["unique_identifier", "new_attribute"]),
    "set_attribute": ("set_attribute", ["unique_identifier", "new_attribute"]),
    "modify_attribute": ("modify_attribute", ["unique_identifier", "new_attribute"]),
    "delete_attribute": ("delete_attribute", ["unique_identifier", "attribute_reference"]),
    "re_key": ("re_key", ["unique_identifier"]),
    "re_key_key_pair": ("re_key_key_pair", ["private_key_unique_identifier"]),
    "certify": ("certify", ["unique_identifier"]),
    "encrypt": ("encrypt", ["unique_identifier", "data"]),
    "decrypt": ("decrypt", ["unique_identifier", "data"]),
    "sign": ("sign", ["unique_identifier", "data"]),
    "signature_verify": ("signature_verify", ["unique_identifier", "data", "signature_data"]),
    "mac": ("mac", ["unique_identifier", "data"]),
    "mac_verify": ("mac_verify", ["unique_identifier", "data", "mac_data"]),
}

#: The starts that take `name=`, and those that take `usage=` (Rust's
#: `.name` and `.usage`).
NAMED = {"create", "create_symmetric_key", "create_aes_key", "create_key_pair", "register"}
KINDS = {"create_hmac_key", "create_rsa_key_pair"}
KINDS |= {"create_ec_key_pair", "create_key_pair_of"}
KINDS |= {"register_symmetric_key", "register_private_key", "register_public_key"}
KINDS |= {"register_certificate"}
NAMED |= {"locate", "re_key", "certify"} | KINDS
WITH_USAGE = {"create", "create_symmetric_key", "create_aes_key", "create_key_pair", "register"}
WITH_USAGE |= {"create_hmac_key", "create_rsa_key_pair", "create_ec_key_pair", "create_key_pair_of"}


def test_there_are_the_32_starts() -> None:
    assert len(STARTS) == 32


@pytest.mark.parametrize("sender", [Client, AsyncPool, Batch], ids=lambda c: c.__name__)
def test_every_start_takes_rusts_arguments_in_rusts_order(sender: type[Any]) -> None:
    for rust, (python, arguments) in STARTS.items():
        method = getattr(sender, python)
        parameters = list(inspect.signature(method).parameters.values())[1:]
        positional = [p.name for p in parameters if p.kind is p.POSITIONAL_OR_KEYWORD]
        assert positional == arguments, rust
        keywords = {p.name for p in parameters if p.kind is p.KEYWORD_ONLY}
        assert ("name" in keywords) == (rust in NAMED), rust
        assert ("usage" in keywords) == (rust in WITH_USAGE), rust
        assert ("active" in keywords) == (rust in WITH_USAGE | KINDS), rust
        assert ("call" in keywords) == (sender is not Batch), rust
        assert inspect.iscoroutinefunction(method) == (sender is AsyncPool), rust
        # The documentation names the Rust call.
        assert f"`client.{rust}(" in (method.__doc__ or ""), rust


# ---------------------------------------------------------------------------
# Each start builds the request of the request form
# ---------------------------------------------------------------------------


def options(servers: Servers, **changes: object) -> Options:
    base = Options(
        host="localhost",
        port=servers.tls_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout=10,
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


@pytest.fixture
def client(servers: Servers) -> Iterator[Client]:
    with Client(options(servers)) as client:
        yield client


def gcm() -> Item:
    return CryptographicParameters(block_cipher_mode=BlockCipherMode.GCM, tag_length=16).to_item()


def pss() -> Item:
    return CryptographicParameters(
        padding_method=PaddingMethod.PSS, hashing_algorithm=HashingAlgorithm.SHA_256
    ).to_item()


def aes_key_item() -> Item:
    block = KeyBlock(KeyFormatType.RAW, bytes(range(32)), CryptographicAlgorithm.AES, 256)
    return SymmetricKey(block).to_item()


def usage(bits: int) -> Attributes:
    return Attributes().add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, bits)


def wrapping() -> Item:
    return Item.structure(
        Tag.KEY_WRAPPING_SPECIFICATION,
        Item.enumeration(Tag.WRAPPING_METHOD, WrappingMethod.ENCRYPT),
        Item.structure(
            Tag.ENCRYPTION_KEY_INFORMATION, Item.text(Tag.UNIQUE_IDENTIFIER, "wrapping-key")
        ),
    )


Shortcut = Callable[[Batch], Receipt[Any]]

#: Each start, with every refinement of docs/rust/shortcuts.md marked "all", and
#: the same request in the request form.
SAME: list[tuple[str, Shortcut, Callable[[], Request[Any]]]] = [
    (
        "create",
        lambda b: b.create(
            ObjectType.SYMMETRIC_KEY,
            name="k",
            usage=ENCRYPT_DECRYPT,
            attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
        ),
        lambda: CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_name("k")
            .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, ENCRYPT_DECRYPT)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
        ),
    ),
    (
        "create_symmetric_key",
        lambda b: b.create_symmetric_key(
            CryptographicAlgorithm.HMAC_SHA256,
            256,
            KeyPurpose.ENCRYPT,
            name="m",
            usage=CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.MAC_VERIFY,
        ),
        lambda: CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.HMAC_SHA256)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_name("m")
            .add_mask(
                Tag.CRYPTOGRAPHIC_USAGE_MASK,
                CryptographicUsageMask.MAC_GENERATE | CryptographicUsageMask.MAC_VERIFY,
            ),
        ),
    ),
    (
        "create_aes_key",
        lambda b: b.create_aes_key(
            256,
            KeyPurpose.ENCRYPT,
            name="k",
            attributes=Attributes().add_text(Tag.CONTACT_INFORMATION, "security@example.com"),
        ),
        lambda: CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
            .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, ENCRYPT_DECRYPT)
            .add_name("k")
            .add_text(Tag.CONTACT_INFORMATION, "security@example.com"),
        ),
    ),
    (
        "create_aes_key, nothing else",
        lambda b: b.create_aes_key(128, KeyPurpose.ENCRYPT),
        lambda: CreateRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
            .add_usage(ENCRYPT_DECRYPT),
        ),
    ),
    (
        "create_key_pair",
        lambda b: b.create_key_pair(
            CryptographicAlgorithm.RSA,
            2048,
            KeyPurpose.SIGN,
            name=("signing", "verifying"),
            common_attributes=Attributes().add_text(Tag.CONTACT_INFORMATION, "c"),
            private_key_attributes=Attributes().add_boolean(Tag.SENSITIVE, True),
            public_key_attributes=Attributes().add_text(Tag.OBJECT_GROUP, "public"),
        ),
        lambda: CreateKeyPairRequest(
            common_attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
            .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
            .add_text(Tag.CONTACT_INFORMATION, "c"),
            private_key_attributes=Attributes()
            .add_usage(CryptographicUsageMask.SIGN)
            .add_name("signing")
            .add_boolean(Tag.SENSITIVE, True),
            public_key_attributes=Attributes()
            .add_usage(CryptographicUsageMask.VERIFY)
            .add_name("verifying")
            .add_text(Tag.OBJECT_GROUP, "public"),
        ),
    ),
    (
        "register",
        lambda b: b.register(aes_key_item(), name="r", usage=ENCRYPT_DECRYPT),
        lambda: RegisterRequest(
            object_type=ObjectType.SYMMETRIC_KEY,
            object=aes_key_item(),
            attributes=Attributes().add_name("r").add_usage(ENCRYPT_DECRYPT),
        ),
    ),
    (
        "register a certificate",
        lambda b: b.register(Certificate(CertificateType.X_509, b"DER").to_item()),
        lambda: RegisterRequest(
            object_type=ObjectType.CERTIFICATE,
            object=Certificate(CertificateType.X_509, b"DER").to_item(),
        ),
    ),
    (
        "locate",
        lambda b: b.locate(
            name="k",
            maximum_items=5,
            offset_items=1,
            attributes=Attributes().add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
        ),
        lambda: LocateRequest(
            maximum_items=5,
            offset_items=1,
            attributes=Attributes()
            .add_name("k")
            .add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
        ),
    ),
    (
        "get",
        lambda b: b.get(
            "key-1",
            key_format_type=KeyFormatType.RAW,
            key_wrap_type=KeyWrapType.AS_REGISTERED,
            key_compression_type=KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED,
            key_wrapping_specification=wrapping(),
        ),
        lambda: GetRequest(
            unique_identifier="key-1",
            key_format_type=KeyFormatType.RAW,
            key_wrap_type=KeyWrapType.AS_REGISTERED,
            key_compression_type=KeyCompressionType.EC_PUBLIC_KEY_TYPE_UNCOMPRESSED,
            key_wrapping_specification=wrapping(),
        ),
    ),
    (
        "get_attributes",
        lambda b: b.get_attributes(
            "key-1",
            attribute_references=[
                Tag.STATE,
                Tag.LINK,  # not an attribute of the latest version
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.NAME),
            ],
        ),
        lambda: GetAttributesRequest(
            unique_identifier="key-1",
            attribute_references=[
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.STATE),
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.LINK),
                Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.NAME),
            ],
        ),
    ),
    (
        "activate",
        lambda b: b.activate("key-1"),
        lambda: ActivateRequest(unique_identifier="key-1"),
    ),
    (
        "revoke",
        lambda b: b.revoke(
            "key-1",
            RevocationReason(RevocationReasonCode.KEY_COMPROMISE).to_item(),
            compromise_occurrence_date=1_700_000_000,
        ),
        lambda: RevokeRequest(
            unique_identifier="key-1",
            revocation_reason=RevocationReason(RevocationReasonCode.KEY_COMPROMISE).to_item(),
            compromise_occurrence_date=1_700_000_000,
        ),
    ),
    (
        "destroy",
        lambda b: b.destroy("key-1"),
        lambda: DestroyRequest(unique_identifier="key-1"),
    ),
    (
        "add_attribute",
        lambda b: b.add_attribute("key-1", Name("alias").to_item()),
        lambda: AddAttributeRequest(
            unique_identifier="key-1", new_attribute=Name("alias").to_item()
        ),
    ),
    (
        "set_attribute",
        lambda b: b.set_attribute("key-1", Item.text(Tag.CONTACT_INFORMATION, "a")),
        lambda: SetAttributeRequest(
            unique_identifier="key-1", new_attribute=Item.text(Tag.CONTACT_INFORMATION, "a")
        ),
    ),
    (
        "modify_attribute",
        lambda b: b.modify_attribute(
            "key-1",
            Item.text(Tag.CONTACT_INFORMATION, "b"),
            current_attribute=Item.text(Tag.CONTACT_INFORMATION, "a"),
        ),
        lambda: ModifyAttributeRequest(
            unique_identifier="key-1",
            current_attribute=Item.text(Tag.CONTACT_INFORMATION, "a"),
            new_attribute=Item.text(Tag.CONTACT_INFORMATION, "b"),
        ),
    ),
    (
        "delete_attribute",
        lambda b: b.delete_attribute("key-1", Tag.CONTACT_INFORMATION),
        lambda: DeleteAttributeRequest(
            unique_identifier="key-1",
            attribute_reference=Item.enumeration(Tag.ATTRIBUTE_REFERENCE, Tag.CONTACT_INFORMATION),
        ),
    ),
    (
        "re_key",
        lambda b: b.re_key("key-1", name="next", offset=3600),
        lambda: ReKeyRequest(
            unique_identifier="key-1", offset=3600, attributes=Attributes().add_name("next")
        ),
    ),
    (
        "re_key_key_pair",
        lambda b: b.re_key_key_pair("private-1", offset=60),
        lambda: ReKeyKeyPairRequest(private_key_unique_identifier="private-1", offset=60),
    ),
    (
        "certify",
        lambda b: b.certify(
            "public-1",
            name="certificate",
            attributes=Attributes().add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        ),
        lambda: CertifyRequest(
            unique_identifier="public-1",
            attributes=Attributes()
            .add_name("certificate")
            .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        ),
    ),
    (
        "encrypt",
        lambda b: b.encrypt(
            "key-1",
            b"data",
            cryptographic_parameters=gcm(),
            iv_counter_nonce=bytes(12),
            authenticated_encryption_additional_data=b"aad",
        ),
        lambda: EncryptRequest(
            unique_identifier="key-1",
            data=b"data",
            cryptographic_parameters=gcm(),
            iv_counter_nonce=bytes(12),
            authenticated_encryption_additional_data=b"aad",
        ),
    ),
    (
        "decrypt",
        lambda b: b.decrypt(
            "key-1",
            b"data",
            cryptographic_parameters=gcm(),
            iv_counter_nonce=bytes(12),
            authenticated_encryption_additional_data=b"aad",
            authenticated_encryption_tag=bytes(16),
        ),
        lambda: DecryptRequest(
            unique_identifier="key-1",
            data=b"data",
            cryptographic_parameters=gcm(),
            iv_counter_nonce=bytes(12),
            authenticated_encryption_additional_data=b"aad",
            authenticated_encryption_tag=bytes(16),
        ),
    ),
    (
        "sign, the first part",
        lambda b: b.sign("private-1", b"data", cryptographic_parameters=pss(), init_indicator=True),
        lambda: SignRequest(
            unique_identifier="private-1",
            data=b"data",
            cryptographic_parameters=pss(),
            init_indicator=True,
        ),
    ),
    (
        "sign, the next part",
        lambda b: b.sign("private-1", b"more", correlation_value=b"c-1"),
        lambda: SignRequest(unique_identifier="private-1", data=b"more", correlation_value=b"c-1"),
    ),
    (
        "sign, the last part",
        lambda b: b.sign("private-1", b"end", correlation_value=b"c-1", final_indicator=True),
        lambda: SignRequest(
            unique_identifier="private-1",
            data=b"end",
            correlation_value=b"c-1",
            final_indicator=True,
        ),
    ),
    (
        "signature_verify",
        lambda b: b.signature_verify(
            "public-1", b"data", b"signature", cryptographic_parameters=pss()
        ),
        lambda: SignatureVerifyRequest(
            unique_identifier="public-1",
            data=b"data",
            signature_data=b"signature",
            cryptographic_parameters=pss(),
        ),
    ),
    (
        "mac",
        lambda b: b.mac("hmac-1", b"data"),
        lambda: MacRequest(unique_identifier="hmac-1", data=b"data"),
    ),
    (
        "mac_verify",
        lambda b: b.mac_verify("hmac-1", b"data", b"mac"),
        lambda: MacVerifyRequest(unique_identifier="hmac-1", data=b"data", mac_data=b"mac"),
    ),
]


@pytest.mark.parametrize(
    ("shortcut", "form"), [(s, f) for _, s, f in SAME], ids=[name for name, _, _ in SAME]
)
def test_a_shortcut_builds_the_request_of_the_request_form(
    client: Client, shortcut: Shortcut, form: Callable[[], Request[Any]]
) -> None:
    built = shortcut(client.batch()).request
    assert type(built) is type(form())
    client.validate_request(built)
    assert client.preview_request(built) == client.preview_request(form())


class Requests:
    """What a shortcut of `SAME` is given instead of a batch: each method is
    the function of the module that returns its request
    (`operations.create_aes_key_request`)."""

    def __getattr__(self, method: str) -> Callable[..., Request[Any]]:
        function: Callable[..., Request[Any]] = getattr(operations, f"{method}_request")
        return function


@pytest.mark.parametrize(
    ("shortcut", "form"), [(s, f) for _, s, f in SAME], ids=[name for name, _, _ in SAME]
)
def test_the_request_of_a_shortcut_without_sending_it(
    client: Client, shortcut: Shortcut, form: Callable[[], Request[Any]]
) -> None:
    built: Any = shortcut(Requests())  # type: ignore[arg-type]
    assert isinstance(built, type(form()))
    client.validate_request(built)
    assert client.preview_request(built) == client.preview_request(form())


def test_every_start_has_the_function_of_its_request() -> None:
    for rust, (python, _) in STARTS.items():
        function = getattr(operations, f"{python}_request")
        method = getattr(Batch, python)
        # The same parameters as the batch's method, without self.
        wanted = list(inspect.signature(method).parameters.values())[1:]
        assert list(inspect.signature(function).parameters.values()) == wanted, rust
        assert f"`client.{rust}(" in (function.__doc__ or ""), rust
        assert f"{python}_request" in operations.__all__, rust


def test_rusts_arguments_are_required() -> None:
    # As in Rust, Java and Go: what the Rust call takes is not optional.
    for python, _ in STARTS.values():
        for function in (getattr(Batch, python), getattr(operations, f"{python}_request")):
            parameters = inspect.signature(function).parameters.values()
            positional = [p for p in parameters if p.kind is p.POSITIONAL_OR_KEYWORD]
            assert all(p.default is p.empty for p in positional if p.name != "self"), python
    with pytest.raises(TypeError):
        operations.create_key_pair_request()  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        operations.encrypt_request("key-1")  # type: ignore[call-arg]
    with pytest.raises(TypeError, match=r"Id\.placeholder\(\)"):
        operations.activate_request(None)  # type: ignore[arg-type]


def test_a_name_without_its_type_is_the_name_of_the_shortcuts(client: Client) -> None:
    # Rust's `.name(text)` and `name=` write an Uninterpreted Text String;
    # so does `add_name` without a type, or with 0.
    shortcut = client.preview_request(operations.create_request(ObjectType.SYMMETRIC_KEY, name="k"))
    assert "NameType: UninterpretedTextString" in shortcut
    for attributes in (Attributes().add_name("k"), Attributes().add_name("k", 0)):
        form = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
        assert client.preview_request(form) == shortcut


def test_every_start_is_compared_with_the_request_form() -> None:
    compared = {name.split(",")[0].split(" ")[0] for name, _, _ in SAME}
    # Those of the keys of one kind are in the common test keys_made_for_one_thing.
    assert compared == set(STARTS) - KINDS


def test_the_arguments_may_still_be_keywords(client: Client) -> None:
    by_position = client.batch().encrypt("key-1", b"data").request
    by_keyword = client.batch().encrypt(unique_identifier="key-1", data=b"data").request
    assert client.preview_request(by_position) == client.preview_request(by_keyword)
    old = (
        client.batch().create(object_type=ObjectType.SYMMETRIC_KEY, attributes=Attributes()).request
    )
    assert isinstance(old, CreateRequest) and len(old.attributes or Attributes()) == 0


def test_what_a_shortcut_is_given_stays_as_it_was(client: Client) -> None:
    given = Attributes().add_raw(Item.text(Tag.ROTATE_NAME, "next"))
    built = (
        client.batch().create_aes_key(256, KeyPurpose.ENCRYPT, name="k", attributes=given).request
    )
    assert isinstance(built, CreateRequest) and built.attributes is not None
    assert len(given) == 1 and len(built.attributes) == 5
    # Copied as it was given: sent as it is, not checked against KMIP 2.1.
    client.validate_request(built)


def test_a_shortcut_refuses_what_it_cannot_use(client: Client) -> None:
    batch = client.batch()
    with pytest.raises(TypeError, match=r"tuple \(private, public\)"):
        batch.create_key_pair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.ENCRYPT, usage=4)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="not a managed object"):
        batch.register(Item.text(Tag.CONTACT_INFORMATION, "not a key"))
    # With its object type given, any item is registered as it is.
    opaque = Item.text(Tag.CONTACT_INFORMATION, "x")
    request = operations.register_request(opaque, object_type=ObjectType.OPAQUE_OBJECT)
    assert getattr(request, "object", None) == opaque
    with pytest.raises(TypeError):
        batch.delete_attribute("key-1", "Name")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        batch.get_attributes("key-1", attribute_references=[None])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        batch.create_aes_key(256, KeyPurpose.ENCRYPT, name=3)  # type: ignore[arg-type]
    assert len(batch) == 0


# ---------------------------------------------------------------------------
# Round trips with the test server
# ---------------------------------------------------------------------------


def test_create_an_aes_key_with_name_and_usage_then_get_it(
    servers: Servers, client: Client
) -> None:
    created = client.create_aes_key(256, KeyPurpose.ENCRYPT, name="python-shortcut")
    key = created.unique_identifier
    assert created.object_type == ObjectType.SYMMETRIC_KEY
    got = client.get(key, key_format_type=KeyFormatType.RAW)
    assert got.unique_identifier == key
    assert len(got.object.key_bytes(client.version)) == 32
    # The test server writes one attribute against KMIP: kept apart.
    keep = Call(unreadable_attributes=UnreadableAttributes.KEEP)
    read = client.get_attributes(key, attribute_references=[Tag.CRYPTOGRAPHIC_LENGTH], call=keep)
    length = read.attributes.get(Tag.CRYPTOGRAPHIC_LENGTH)
    assert length is not None and length.get_integer() == 256
    # What the call is sent with: Call, as for any request.
    prohibited = Call(asynchronous=AsynchronousIndicator.PROHIBITED)
    other = client.create_symmetric_key(
        CryptographicAlgorithm.AES, 128, KeyPurpose.ENCRYPT, call=prohibited
    )
    assert client.destroy(other.unique_identifier).unique_identifier == other.unique_identifier
    assert client.destroy(key).unique_identifier == key
    assert servers.stored() == 0


def test_a_batch_of_shortcuts(servers: Servers, client: Client) -> None:
    batch = client.batch()
    created = batch.create_aes_key(256, KeyPurpose.ENCRYPT, name="python-shortcut-batch")
    got = batch.get(Id.placeholder())
    destroyed = batch.destroy(Id.placeholder())
    results = batch.send()
    key = results.get(created).unique_identifier
    assert results.get(got).unique_identifier == key
    assert results.get(destroyed).unique_identifier == key
    assert servers.stored() == 0


def test_the_shortcuts_of_the_asynchronous_pool(servers: Servers) -> None:
    async def run() -> None:
        async with await AsyncPool.connect(options(servers), 2) as pool:
            created = await asyncio.gather(
                pool.create_aes_key(256, KeyPurpose.ENCRYPT, name="python-async-1"),
                pool.create_symmetric_key(
                    CryptographicAlgorithm.AES, 192, KeyPurpose.ENCRYPT, name="python-async-2"
                ),
                pool.create(
                    ObjectType.SYMMETRIC_KEY,
                    attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 128),
                ),
            )
            got = await pool.get(created[1].unique_identifier)
            assert len(got.object.key_bytes(pool.version)) == 24
            # Validated and previewed as any request: the one of a batch.
            request = (
                pool.batch()
                .create_aes_key(256, KeyPurpose.ENCRYPT, name="python-async-preview")
                .request
            )
            await pool.validate_request(request)
            assert "python-async-preview" in await pool.preview_request(request)
            for each in created:
                await pool.destroy(each.unique_identifier)

    asyncio.run(run())
    assert servers.stored() == 0


def keep() -> Call:
    """The test server answers Get Attributes with one attribute written
    against KMIP: kept apart."""
    return Call(unreadable_attributes=UnreadableAttributes.KEEP)


def state_of(client: Client, key: str | Id) -> int | None:
    read = client.get_attributes(key, attribute_references=[Tag.STATE], call=keep())
    state = read.attributes.get(Tag.STATE)
    return None if state is None else state.get_enumeration()


def contacts_of(client: Client, key: str | Id) -> list[str | None]:
    read = client.get_attributes(key, attribute_references=[Tag.CONTACT_INFORMATION], call=keep())
    return [item.get_text() for item in read.attributes.get_all(Tag.CONTACT_INFORMATION)]


def contact(text: str) -> Item:
    return Item.text(Tag.CONTACT_INFORMATION, text)


@pytest.fixture
def registered(servers: Servers, client: Client) -> Iterator[str | Id]:
    """A key registered with `register(object, name=...)`: destroyed after
    the test."""
    key = client.register(aes_key_item(), name="python-registered", usage=ENCRYPT_DECRYPT)
    yield key.unique_identifier
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()
    client.retire(str(key.unique_identifier), reason)
    assert servers.stored() == 0


def test_register_then_locate_by_name(client: Client, registered: str | Id) -> None:
    found = client.locate(name="python-registered", maximum_items=5)
    assert found.unique_identifiers == (registered,)
    assert not client.locate(name="python-nothing").unique_identifiers


def test_activate(client: Client, registered: str | Id) -> None:
    assert state_of(client, registered) == State.PRE_ACTIVE
    assert client.activate(registered).unique_identifier == registered
    assert state_of(client, registered) == State.ACTIVE


def test_revoke(client: Client, registered: str | Id) -> None:
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()
    assert client.revoke(registered, reason).unique_identifier == registered
    assert state_of(client, registered) == State.DEACTIVATED


def test_retire_revokes_only_an_active_object_then_destroys_it(
    servers: Servers, client: Client
) -> None:
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()
    active = str(client.create_aes_key(128, KeyPurpose.ENCRYPT).unique_identifier)
    client.activate(active)
    assert client.retire(active, reason).unique_identifier == active
    revoked = str(client.create_aes_key(128, KeyPurpose.ENCRYPT).unique_identifier)
    client.activate(revoked)
    client.revoke(revoked, reason)
    # A state the program knows: Destroy only.
    retired = client.retire(revoked, reason, state=State.DEACTIVATED)
    assert retired.unique_identifier == revoked
    assert servers.stored() == 0
    # The first request that fails is the error: the object is gone.
    with pytest.raises(kmipkit.KmipError):
        client.retire(active, reason)
    with pytest.raises(TypeError):
        client.retire(active, None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        client.retire(active, reason, state=0)


def test_retire_without_blocking(servers: Servers) -> None:
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()

    async def run() -> None:
        async with await AsyncPool.connect(options(servers), 2) as pool:
            active = str((await pool.create_aes_key(128, KeyPurpose.ENCRYPT)).unique_identifier)
            await pool.activate(active)
            assert (await pool.retire(active, reason)).unique_identifier == active
            # The first request that fails is the error: the object is gone.
            with pytest.raises(kmipkit.KmipError):
                await pool.retire(active, reason, state=State.DEACTIVATED)
            with pytest.raises(TypeError):
                await pool.retire(active, None)  # type: ignore[arg-type]

    asyncio.run(run())
    assert servers.stored() == 0


def test_a_reference_the_server_gave_is_taken_back(servers: Servers) -> None:
    """A server of KMIP 3.0 that names its objects by references, and takes nothing else back."""
    given = options(servers)
    given.port, given.versions = servers.another("references"), [Version.V3_0]
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()

    async def retired(key: str | Id) -> str | Id:
        async with await AsyncPool.connect(given, 1) as pool:
            return (await pool.retire(key, reason)).unique_identifier

    with Pool(given, 2) as pool, pool.acquire() as client:
        pair = client.create_key_pair(CryptographicAlgorithm.EC, 256, KeyPurpose.SIGN)
        private, public = pair.private_key_unique_identifier, pair.public_key_unique_identifier
        assert isinstance(private, Id) and private.kind == IdKind.REFERENCE
        client.activate(private)
        key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
        client.activate(key)
        JwsKey(client, public).sign(client, private, b"a.b")
        signing: Any = private_key(pool, private, public)
        assert signing.private_key_id == private
        with Envelope(key) as envelope:
            assert envelope.key == key
            sealed = envelope.seal(client, b"a", b"")
            assert envelope.accept(key).open(client, sealed, b"") == b"a"
        with pytest.raises(kmipkit.InvalidRequest, match="a message of its own"):
            client.retire(Id.placeholder(), reason)
        assert client.retire(key, reason).unique_identifier == key
    assert asyncio.run(retired(private)) == private


def test_encrypt_then_decrypt(client: Client, registered: str | Id) -> None:
    # A new key is Pre-Active, and KMIP refuses to encrypt with it. The test
    # server's cipher (a XOR with the key) ignores the parameters, which are
    # sent all the same.
    client.activate(registered)
    encrypted = client.encrypt(
        registered,
        b"pay 100",
        cryptographic_parameters=gcm(),
        iv_counter_nonce=bytes(12),
        authenticated_encryption_additional_data=b"customer 42",
    )
    assert encrypted.data is not None and bytes(encrypted.data) != b"pay 100"
    decrypted = client.decrypt(
        registered,
        encrypted.data,
        cryptographic_parameters=gcm(),
        iv_counter_nonce=bytes(12),
        authenticated_encryption_tag=bytes(16),
        authenticated_encryption_additional_data=b"customer 42",
    )
    assert decrypted.data is not None and bytes(decrypted.data) == b"pay 100"


def test_add_modify_set_and_delete_an_attribute(client: Client, registered: str | Id) -> None:
    client.add_attribute(registered, contact("a@example.com"))
    assert contacts_of(client, registered) == ["a@example.com"]
    client.modify_attribute(
        registered, contact("b@example.com"), current_attribute=contact("a@example.com")
    )
    assert contacts_of(client, registered) == ["b@example.com"]
    client.set_attribute(registered, contact("c@example.com"))
    assert contacts_of(client, registered) == ["c@example.com"]
    client.delete_attribute(registered, Tag.CONTACT_INFORMATION)
    assert contacts_of(client, registered) == []


def tier_reference() -> Item:
    """A vendor's *Attribute Reference*: the vendor and the name of the
    attribute."""
    return Item.structure(
        Tag.ATTRIBUTE_REFERENCE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
        Item.text(Tag.ATTRIBUTE_NAME, "tier"),
    )


def test_a_vendor_attribute_by_its_reference(client: Client, registered: str | Id) -> None:
    def tiers() -> list[str | None]:
        read = client.get_attributes(
            registered, attribute_references=[tier_reference()], call=keep()
        )
        return [
            value.get_text()
            for attribute in read.attributes.get_all(Tag.ATTRIBUTE)
            if (value := attribute.child(Tag.ATTRIBUTE_VALUE)) is not None
        ]

    tier = Item.structure(
        Tag.ATTRIBUTE,
        Item.text(Tag.VENDOR_IDENTIFICATION, "example"),
        Item.text(Tag.ATTRIBUTE_NAME, "tier"),
        Item.text(Tag.ATTRIBUTE_VALUE, "gold"),
    )
    client.add_attribute(registered, tier)
    assert tiers() == ["gold"]
    client.delete_attribute(registered, tier_reference())
    assert tiers() == []


# ---------------------------------------------------------------------------
# Round trips with a server in memory
# ---------------------------------------------------------------------------


class Memory:
    """A KMIP 2.1 server in memory for `Client.over`, for the operations the
    test server does not have. It keeps the payload of every request it
    received, names the objects `memory-1`, `memory-2`..., and computes
    what anybody can check: encrypting reverses the bytes, the signature
    and the MAC of `data` are `b"signed " + data` and `b"mac " + data`."""

    def __init__(self) -> None:
        self.received: list[Item] = []
        self.names: dict[str, str | None] = {}

    def exchange(self, request: bytes) -> bytes:
        answers = []
        for item in Item.decode(request).children(Tag.BATCH_ITEM):
            operation = _child(item, Tag.OPERATION).get_enumeration() or 0
            payload = _child(item, Tag.REQUEST_PAYLOAD)
            self.received.append(payload)
            answers.append(
                Item.structure(
                    Tag.BATCH_ITEM,
                    Item.enumeration(Tag.OPERATION, operation),
                    Item.enumeration(Tag.RESULT_STATUS, ResultStatus.SUCCESS),
                    Item.structure(Tag.RESPONSE_PAYLOAD, *self.answer(operation, payload)),
                )
            )
        return Item.structure(
            Tag.RESPONSE_MESSAGE,
            Item.structure(
                Tag.RESPONSE_HEADER,
                Item.protocol_version(Version.V2_1),
                Item.date_time(Tag.TIME_STAMP, int(time.time())),
                Item.integer(Tag.BATCH_COUNT, len(answers)),
            ),
            *answers,
        ).encode()

    def new(self, attributes: Item | None) -> str:
        identifier = f"memory-{len(self.names) + 1}"
        name = None if attributes is None else attributes.find(Tag.NAME_VALUE)
        self.names[identifier] = None if name is None else name.get_text()
        return identifier

    def answer(self, operation: int, payload: Item) -> list[Item]:
        def given(tag: int) -> bytes:
            found = payload.child(tag)
            return b"" if found is None else found.get_bytes() or b""

        identifier = payload.child(Tag.UNIQUE_IDENTIFIER)
        same = [] if identifier is None else [identifier]
        data = given(Tag.DATA)
        valid = ValidityIndicator.VALID
        if operation == Operation.CREATE_KEY_PAIR:
            common = payload.child(Tag.COMMON_ATTRIBUTES)
            private, public = self.new(common), self.new(common)
            return [
                Item.text(Tag.PRIVATE_KEY_UNIQUE_IDENTIFIER, private),
                Item.text(Tag.PUBLIC_KEY_UNIQUE_IDENTIFIER, public),
            ]
        if operation == Operation.REGISTER:
            return [Item.text(Tag.UNIQUE_IDENTIFIER, self.new(payload.child(Tag.ATTRIBUTES)))]
        if operation == Operation.LOCATE:
            asked = payload.find(Tag.NAME_VALUE)
            name = None if asked is None else asked.get_text()
            found = [i for i, n in self.names.items() if n == name]
            ids = [Item.text(Tag.UNIQUE_IDENTIFIER, i) for i in found]
            return [Item.integer(Tag.LOCATED_ITEMS, len(found)), *ids]
        if operation == Operation.ENCRYPT:
            iv = given(Tag.IV_COUNTER_NONCE) or b"server's iv"
            return [
                *same,
                Item.bytes(Tag.DATA, data[::-1]),
                Item.bytes(Tag.IV_COUNTER_NONCE, iv),
                Item.bytes(Tag.AUTHENTICATED_ENCRYPTION_TAG, b"tag"),
            ]
        if operation == Operation.DECRYPT:
            return [*same, Item.bytes(Tag.DATA, data[::-1])]
        if operation == Operation.SIGN:
            return [*same, Item.bytes(Tag.SIGNATURE_DATA, b"signed " + data)]
        if operation == Operation.SIGNATURE_VERIFY:
            if given(Tag.SIGNATURE_DATA) != b"signed " + data:
                valid = ValidityIndicator.INVALID
            return [*same, Item.enumeration(Tag.VALIDITY_INDICATOR, valid)]
        if operation == Operation.MAC:
            return [*same, Item.bytes(Tag.MAC_DATA, b"mac " + data)]
        if operation == Operation.MAC_VERIFY:
            if given(Tag.MAC_DATA) != b"mac " + data:
                valid = ValidityIndicator.INVALID
            return [*same, Item.enumeration(Tag.VALIDITY_INDICATOR, valid)]
        # Revoke, Delete Attribute...: the object they acted on.
        return same


def _child(item: Item, tag: int) -> Item:
    found = item.child(tag)
    assert found is not None, tag
    return found


@pytest.fixture
def memory() -> Iterator[tuple[Memory, Client]]:
    server = Memory()
    with Client.over(server, Version.V2_1) as client:
        yield server, client


def test_a_key_pair_has_no_name_for_both(memory: tuple[Memory, Client]) -> None:
    server, client = memory
    with pytest.raises(TypeError, match=r'name=\("signing", "verifying"\)'):
        client.create_key_pair(CryptographicAlgorithm.RSA, 2048, KeyPurpose.SIGN, name="pair")  # type: ignore[arg-type]
    assert not server.received


def test_a_key_pair_with_a_usage_for_each_key(memory: tuple[Memory, Client]) -> None:
    server, client = memory
    pair = client.create_key_pair(
        CryptographicAlgorithm.RSA,
        2048,
        KeyPurpose.SIGN,
        name=("python-signing", "python-verifying"),
    )
    assert (pair.private_key_unique_identifier, pair.public_key_unique_identifier) == (
        "memory-1",
        "memory-2",
    )
    sent = server.received[-1]
    for tag, bits in [
        (Tag.PRIVATE_KEY_ATTRIBUTES, CryptographicUsageMask.SIGN),
        (Tag.PUBLIC_KEY_ATTRIBUTES, CryptographicUsageMask.VERIFY),
    ]:
        mask = _child(_child(sent, tag), Tag.CRYPTOGRAPHIC_USAGE_MASK)
        assert mask.get_integer() == bits
    common = [item.tag for item in _child(sent, Tag.COMMON_ATTRIBUTES)]
    assert common == [Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.CRYPTOGRAPHIC_LENGTH]


def test_register_a_key_then_locate_it_by_name(memory: tuple[Memory, Client]) -> None:
    server, client = memory
    registered = client.register(aes_key_item(), name="python-registered", usage=ENCRYPT_DECRYPT)
    assert registered.unique_identifier == "memory-1"
    object_type = _child(server.received[-1], Tag.OBJECT_TYPE)
    assert object_type.get_enumeration() == ObjectType.SYMMETRIC_KEY
    found = client.locate(name="python-registered", maximum_items=10)
    assert found.unique_identifiers == ("memory-1",)
    assert client.locate(name="nothing of that name").unique_identifiers in (None, ())


def test_encrypt_and_decrypt_with_parameters_iv_and_additional_data(
    memory: tuple[Memory, Client],
) -> None:
    server, client = memory
    encrypted = client.encrypt(
        "key-1",
        b"the invoice",
        cryptographic_parameters=gcm(),
        authenticated_encryption_additional_data=b"customer 42",
    )
    assert encrypted.iv_counter_nonce == b"server's iv"
    decrypted = client.decrypt(
        "key-1",
        encrypted.data or b"",
        cryptographic_parameters=gcm(),
        iv_counter_nonce=encrypted.iv_counter_nonce,
        authenticated_encryption_additional_data=b"customer 42",
        authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    )
    assert decrypted.data == b"the invoice"
    sent = server.received[-1]
    assert _child(sent, Tag.AUTHENTICATED_ENCRYPTION_TAG).get_bytes() == b"tag"
    assert _child(sent, Tag.AUTHENTICATED_ENCRYPTION_ADDITIONAL_DATA).get_bytes() == b"customer 42"
    assert _child(sent, Tag.CRYPTOGRAPHIC_PARAMETERS) == gcm()
    client.encrypt("key-1", b"data", iv_counter_nonce=bytes(12))
    assert _child(server.received[-1], Tag.IV_COUNTER_NONCE).get_bytes() == bytes(12)


def test_sign_and_verify(memory: tuple[Memory, Client]) -> None:
    _, client = memory
    signed = client.sign("private-1", b"pay 100", cryptographic_parameters=pss())
    assert signed.signature_data == b"signed pay 100"
    verified = client.signature_verify(
        "public-1", b"pay 100", signed.signature_data, cryptographic_parameters=pss()
    )
    assert verified.validity_indicator == ValidityIndicator.VALID
    forged = client.signature_verify("public-1", b"pay 900", signed.signature_data)
    assert forged.validity_indicator == ValidityIndicator.INVALID


def test_mac_and_verify(memory: tuple[Memory, Client]) -> None:
    _, client = memory
    mac = client.mac("hmac-1", b"a message")
    assert client.mac_verify("hmac-1", b"a message", mac.mac_data).validity_indicator == (
        ValidityIndicator.VALID
    )


def test_delete_an_attribute_by_its_tag_then_revoke(memory: tuple[Memory, Client]) -> None:
    server, client = memory
    deleted = client.delete_attribute("key-1", Tag.CONTACT_INFORMATION)
    assert deleted.unique_identifier == "key-1"
    reference = _child(server.received[-1], Tag.ATTRIBUTE_REFERENCE)
    assert reference.get_enumeration() == Tag.CONTACT_INFORMATION
    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "retired")
    assert client.revoke("key-1", reason.to_item()).unique_identifier == "key-1"
    sent = _child(server.received[-1], Tag.REVOCATION_REASON)
    assert sent == reason.to_item()
