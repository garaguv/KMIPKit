"""Keys that go to another place: wrapped for a cloud (docs/byok.md), and moved
to a second server (docs/transfer.md). What moves is only what the check made,
and its copies are destroyed in both servers.

The counterpart of verifications/runners/rust/src/checks/transfer.rs: the same checks,
in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import base64
import json
import os
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import cache, partial
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from kmipkit import Attributes, Client, KmipError, Options, byok, transfer
from kmipkit.constants import (
    BlockCipherMode,
    Cloud,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    KeyFormatType,
    ObjectType,
    Operation,
    QueryFunction,
    Tag,
    TransferMaterial,
    TransferOutcome,
)
from kmipkit.operations import CreateRequest, LocateRequest, RegisterRequest

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, Way, destroy_all
from ..kit import CIPHER_USAGE
from ..options import option, profile
from .envelope import Stop, checked, ensure, need, step
from .objects import password_object
from .signing import named, pair, platform_key

AES = CryptographicAlgorithm.AES
# A key identifier as those of Azure. It is only written in the file.
KEK_ID = "https://kmipkit.vault.azure.net/keys/wrap/0123456789abcdef0123456789abcdef"

TO_ANOTHER = ("--to-host", "Get", "Register")


def _wrong(s: Session, what: str) -> Stop:
    s.fail_wrong(what)
    return Stop()


def _same(s: Session, got: bytes, expected: bytes) -> None:
    ensure(s, got == expected, "it is not the same key")


# ---- For a cloud -------------------------------------------------------------------


def _symmetric(cloud: Cloud) -> Callable[[Session], None]:
    def body(s: Session) -> None:
        material = os.urandom(32)
        key = need(kit.register_symmetric(s, AES, material, CIPHER_USAGE))
        opened = _for_cloud(s, key, cloud, direct=True)
        if opened is not None:
            _same(s, opened, material)

    return body


def _private(cloud: Cloud, algorithm: int, bits: int) -> Callable[[Session], None]:
    def body(s: Session) -> None:
        with platform_key(s, algorithm, bits) as key:
            public = key.public_key()
            private = key.private_key_id
        opened = _for_cloud(s, private, cloud, direct=False)
        if opened is None:
            return
        try:
            read = serialization.load_der_private_key(opened, None)
        except (ValueError, TypeError):
            raise _wrong(s, "what was wrapped is not a key in PKCS#8") from None
        same = read.public_key() == public
        ensure(s, same, "what was wrapped is not the private key of the pair")

    return body


def _for_cloud(s: Session, key: str, cloud: Cloud, direct: bool) -> bytes | None:
    """Has the server wrap a key for a cloud, and opens it as that cloud does; None
    with the key of a real one (--cloud-key), that nobody here opens."""
    theirs = option("cloud-key")
    public: Any = _of_the_cloud().public_key()
    if theirs is not None:
        try:
            public = _read_public(s, Path(theirs).read_bytes())
        except OSError as error:
            raise _wrong(s, f"a file of this program: {error}") from None
        if cloud is Cloud.GOOGLE and getattr(public, "key_size", 0) < 3072:
            s.fail_not_run(
                "Google wraps with an RSA key of 3072 or 4096 bits, and that of --cloud-key "
                "has fewer"
            )
            raise Stop
    der = need(local.ok(s, local.public_key_to_der(public)))
    kek_id = KEK_ID if cloud is Cloud.AZURE else None
    wrapped = step(
        s, "Wrap the key for the cloud", lambda client: byok.wrap(client, key, cloud, der, kek_id)
    )
    hashing = HashingAlgorithm.SHA_256
    if cloud is Cloud.AZURE:
        wrapped, hashing = _ciphertext(s, wrapped), HashingAlgorithm.SHA_1
    first = (public.key_size + 7) // 8
    ensure(
        s,
        len(wrapped) == first if direct else len(wrapped) > first,
        f"{len(wrapped)} bytes, with a wrapping key of {first}: not that form",
    )
    if theirs is not None:
        s.note("wrapped with the key of --cloud-key: only its form was looked at")
        return None
    middle = local.rsa_decrypt(_of_the_cloud(), hashing, wrapped[:first])
    if middle is None:
        raise _wrong(s, "the private key of the cloud does not open it")
    if direct:
        return middle
    ensure(s, len(middle) == 32, f"the key in the middle has {len(middle)} bytes, not 32")
    opened = local.aes_unwrap(middle, wrapped[first:], True)
    if opened is None:
        raise _wrong(s, "the key in the middle does not open the private key")
    return opened


def _read_public(s: Session, data: bytes) -> Any:
    try:
        return serialization.load_pem_public_key(data)
    except ValueError:
        return need(local.ok(s, local.public_key_from_der(data)))


@cache
def _of_the_cloud() -> rsa.RSAPrivateKey:
    """The pair of a cloud, made here once for the whole run."""
    return rsa.generate_private_key(65537, 3072)


def _ciphertext(s: Session, blob: bytes) -> bytes:
    """What the file of Azure has wrapped."""
    try:
        text = json.loads(blob)["ciphertext"]
    except (ValueError, KeyError, TypeError):
        raise _wrong(s, "the file for Azure has no ciphertext") from None
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4), altchars="-_", validate=True)
    except (ValueError, TypeError):
        what = "the ciphertext of the file for Azure is not base64url"
        raise _wrong(s, what) from None


# ---- To a server -------------------------------------------------------------------


@contextmanager
def _journal(s: Session) -> Iterator[Path]:
    """The file of a transfer, whose name no other check of any run has: it is also
    the name of the source, since a target may remember what other runs had by it."""
    with tempfile.TemporaryDirectory() as folder:
        yield Path(folder, s.new_name())


def _moved(
    s: Session, target: Client, made: list[str], journal: Path, ids: Sequence[str], **options: Any
) -> transfer.TransferReport:
    """Moves `ids` from the server of the run to the one of `target`, and notes in
    `made` what that one has of them, whatever happens after."""
    # As docs/transfer.md says: with a Digest that is not of the key, only its use
    # says that it is the same.
    check = _encrypts(need(s.client())) and _encrypts(target)
    report = step(
        s,
        "Move the objects",
        lambda source: transfer.run(
            source, target, journal.name, journal, only=ids, check_use=check, **options
        ),
    )
    for one in report.objects:
        if one.outcome != TransferOutcome.ALREADY_THERE and one.target_id is not None:
            made.append(one.target_id)
    for one in report.objects:
        for what in one.not_compared:
            if what.startswith("Digest: it is another"):
                s.note(what)
    if report.stopped is not None:
        raise _wrong(s, f"the transfer stopped: {report.stopped}")
    for one in report.objects:
        if one.outcome in (TransferOutcome.NOT_MOVED, TransferOutcome.DIFFERS):
            why = one.reason or "it does not say why"
            raise _wrong(s, f"the {one.object_type or 'object'} is {_outcome(one)}: {why}")
    ensure(s, len(report.objects) == len(ids), f"{len(report.objects)} objects, of {len(ids)}")
    return report


def _outcome(moved: transfer.TransferredObject) -> str:
    """The outcome as the report of a transfer writes it."""
    return TransferOutcome(moved.outcome).name.lower()


def _encrypts(client: Client) -> bool:
    """Whether the server encrypts and decrypts, for its keys to be used; if it does
    not say what it does, it is tried."""
    try:
        says = client.query(query_functions=[QueryFunction.QUERY_OPERATIONS])
    except KmipError:
        return True
    return {Operation.ENCRYPT, Operation.DECRYPT} <= set(says.operations or ())


def _in_target(s: Session, report: transfer.TransferReport, key: str) -> str:
    """The identifier in the target of what was moved, by that of the source."""
    for one in report.objects:
        if one.source_id == key and one.target_id is not None:
            return one.target_id
    raise _wrong(s, "the report does not say where the key is")


def _active_aes(s: Session, name: str | None) -> str:
    """An AES key ready to use, with this name or with none."""
    attributes = kit.key_attributes(AES, 256, CIPHER_USAGE)
    if name is not None:
        attributes.add_name(name)
    request = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    key = need(s.go("Create", request)).unique_identifier
    s.track(key)
    need(kit.activate(s, str(key)) or None)
    return str(key)


@contextmanager
def _again(s: Session, made: list[str]) -> Iterator[Client]:
    """Another connection to the server of the run, where `made` is of the run."""
    with named(s, "Connect again"):
        client = s.another_client(s.way)
    try:
        with client:
            yield client
    finally:
        for identifier in made:
            s.track(identifier)


def _within(s: Session) -> None:
    # Without a name: the copy would have it too, and in a server no two objects
    # have the same one.
    key = _active_aes(s, None)
    made: list[str] = []
    with _journal(s) as journal, _again(s, made) as target:
        report = _moved(
            s, target, made, journal, [key], allow_clear_material=True, register_only=True
        )
    copy = _in_target(s, report, key)
    material = need(kit.get_bytes(s, key))
    _same(s, need(kit.get_bytes(s, copy)), material)


def _rehearsal(s: Session) -> None:
    name = s.new_name()
    key = _active_aes(s, name)

    def located() -> list[str]:
        request = LocateRequest(attributes=Attributes().add_name(name))
        found = need(s.go("Locate", request)).unique_identifiers
        return [str(one) for one in found or ()]

    made: list[str] = []
    with _journal(s) as journal:
        before = located()
        with _again(s, made) as target:
            report = _moved(
                s, target, made, journal, [key], allow_clear_material=True, dry_run=True
            )
        one = report.objects[0]
        would = one.outcome == TransferOutcome.WOULD_MOVE and not made
        ensure(s, would, f"the key is {_outcome(one)}")
        ensure(s, not journal.exists(), "the rehearsal wrote the journal")
    after = located()
    ensure(
        s,
        before == [key] and after == before,
        f"{len(before)} objects with that name before the rehearsal, and {len(after)} after it",
    )


# ---- To another server -------------------------------------------------------------


@dataclass
class _Second:
    """The server of --to-host, and what the check made there."""

    client: Client
    made: list[str] = field(default_factory=list)


def _connected(s: Session) -> Client:
    """Connects to the second server, in the newest version it speaks."""
    settings = Options(host=option("to-host") or "")
    settings.ca_file = option("to-ca")
    settings.certificate_file = option("to-cert")
    settings.key_file = option("to-key")
    port = option("to-port")
    settings.port = int(port) if port else None
    if s.way is Way.FLEXIBLE:
        settings.profile = profile("to-profile")
    return Client(settings)


def _with_second(body: Callable[[Session, _Second], None]) -> Callable[[Session], None]:
    """Does `body` with the second server, and destroys there what was made, also
    after a failure."""

    def run(s: Session) -> None:
        with named(s, "Connect to --to-host"):
            second = _Second(_connected(s))
        try:
            body(s, second)
        finally:
            with second.client:
                left, lost = destroy_all(second.client, second.made)
            if lost:
                # Once more, on a new connection.
                try:
                    with _connected(s) as client:
                        left, _ = destroy_all(client, second.made)
                except KmipError:
                    pass
            s.left_behind.extend(f"{one} (in the server of --to-host)" for one in left)

    return run


def _in_clear(s: Session) -> dict[str, bool]:
    # The flexible way, with Register: for an Import that is not that of KMIP.
    return {"allow_clear_material": True, "register_only": s.way is Way.FLEXIBLE}


def _material_there(s: Session, client: Client, key: str) -> bytes:
    """The bytes of a key of the second server."""
    with named(s, "Get in --to-host"):
        got = client.get(unique_identifier=key).object
    block = kit.key_block(got)
    if block is None or block.child(Tag.KEY_WRAPPING_DATA) is not None:
        raise _wrong(s, f"Get in --to-host returned {kit.describe(s, got)}")
    return need(kit.block_bytes(s, block))


@_with_second
def _all_kinds(s: Session, second: _Second) -> None:
    key = need(kit.active_aes(s, 256, CIPHER_USAGE))
    private, public = pair(s, CryptographicAlgorithm.EC, 256)
    usage = Attributes().add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
    password = password_object(KeyFormatType.RAW, b"a secret that is not a key")
    secret = need(kit.register(s, password, usage))
    with _journal(s) as journal:
        ids = [key, private, public, secret]
        report = _moved(s, second.client, second.made, journal, ids, **_in_clear(s))
    for one, kind in ((key, ObjectType.SYMMETRIC_KEY), (secret, ObjectType.SECRET_DATA)):
        material = need(kit.bytes_of(s, one, kind))
        _same(s, _material_there(s, second.client, _in_target(s, report, one)), material)


@_with_second
def _twice(s: Session, second: _Second) -> None:
    key = need(kit.active_aes(s, 256, CIPHER_USAGE))
    with _journal(s) as journal:
        move = partial(_moved, s, second.client, second.made, journal, [key], **_in_clear(s))
        first, again = move(), move()
    one = again.objects[0]
    ensure(
        s,
        one.outcome == TransferOutcome.ALREADY_THERE
        and _in_target(s, again, key) == _in_target(s, first, key),
        f"the second time the key is {_outcome(one)}",
    )


@_with_second
def _wrapped(s: Session, second: _Second) -> None:
    wrapping = kit.symmetric_key(os.urandom(32), AES, 256)

    def attributes() -> Attributes:
        with_padding = kit.mode(AES, BlockCipherMode.AESKEYWRAPPADDING)
        return kit.key_attributes(AES, 256, kit.WRAP_USAGE).add_item(with_padding)

    here = need(kit.register(s, wrapping, attributes()))
    need(kit.activate(s, here) or None)
    request = RegisterRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=attributes().add_name(s.new_name()),
        object=wrapping,
    )
    with named(s, "Register in --to-host"):
        there = str(second.client.send(request).unique_identifier)
    second.made.append(there)
    with named(s, "Activate in --to-host"):
        second.client.activate(unique_identifier=there)

    key = need(kit.active_aes(s, 256, CIPHER_USAGE))
    with _journal(s) as journal:
        report = _moved(
            s,
            second.client,
            second.made,
            journal,
            [key],
            wrapping_key=(here, there),
            register_only=s.way is Way.FLEXIBLE,
        )
    one = report.objects[0]
    how = "not told" if one.material is None else TransferMaterial(one.material).name.lower()
    wrapped = one.material == TransferMaterial.WRAPPED
    ensure(s, wrapped, f"the key went {how}, not wrapped")
    # Not with Get: a server may keep it wrapped, and give it so.
    told = not {"Digest", "Use"}.isdisjoint(one.compared)
    ensure(s, told, "nothing says that it is the same key")


def run(s: Session) -> None:
    for row, cloud in (
        ("Cloud: an AES key for AWS", Cloud.AWS),
        ("Cloud: an AES key for Google", Cloud.GOOGLE),
    ):
        # [transfer-cloud/aes]
        # The key goes wrapped as that cloud asks for: OpenSSL opens it with the key of the cloud,
        # and has the same bytes. No cloud is called.
        # It makes 2 checks: Cloud: an AES key for AWS | Cloud: an AES key for Google.
        # It sends, in KMIP 2.1, for Cloud: an AES key for AWS:
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyWrappingSpecification>
        #       <WrappingMethod type="Enumeration" value="Encrypt"/>
        #       <EncryptionKeyInformation>
        #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #         <CryptographicParameters>
        #           <PaddingMethod type="Enumeration" value="OAEP"/>
        #           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
        #           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
        #           <MaskGenerator type="Enumeration" value="MGF1"/>
        #           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
        #         </CryptographicParameters>
        #       </EncryptionKeyInformation>
        #       <EncodingOption type="Enumeration" value="NoEncoding"/>
        #     </KeyWrappingSpecification>
        #   </RequestPayload>
        s.check(
            Area.CLOUD,
            row,
            "AES-256, RSA-OAEP with SHA-256",
            "Register; Activate; Register the key of the cloud; Get (wrapped with it)",
            checked(_symmetric(cloud)),
            needs=("Get", "Register"),
        )
    for row, cloud, hashing in (
        ("Cloud: a private key for AWS", Cloud.AWS, "SHA-256"),
        ("Cloud: a private key for Azure", Cloud.AZURE, "SHA-1"),
        ("Cloud: a private key for Google", Cloud.GOOGLE, "SHA-256"),
    ):
        for kind, algorithm, bits in (
            ("RSA-2048", CryptographicAlgorithm.RSA, 2048),
            ("EC P-256", CryptographicAlgorithm.EC, 256),
        ):
            # [transfer-cloud/private]
            # The private key goes wrapped by an AES key, and that one by the key of the cloud:
            # OpenSSL opens both, and has the key. No cloud is called.
            # It makes 6 checks: Cloud: a private key for AWS: RSA-2048, RSA AES key wrap with
            # SHA-256 | Cloud: a private key for AWS: EC P-256, RSA AES key wrap with SHA-256 |
            # Cloud: a private key for Azure: RSA-2048, RSA AES key wrap with SHA-1 | Cloud: a
            # private key for Azure: EC P-256, RSA AES key wrap with SHA-1 | and more.
            # It sends, in KMIP 2.1, for Cloud: a private key for AWS: RSA-2048, RSA AES key wrap
            # with SHA-256 (in the others change HashingAlgorithm, MaskGeneratorHashingAlgorithm):
            #   <Operation type="Enumeration" value="Get"/>
            #   <RequestPayload>
            #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            #     <KeyWrappingSpecification>
            #       <WrappingMethod type="Enumeration" value="Encrypt"/>
            #       <EncryptionKeyInformation>
            #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
            #         <CryptographicParameters>
            #           <PaddingMethod type="Enumeration" value="OAEP"/>
            #           <HashingAlgorithm type="Enumeration" value="SHA_256"/>
            #           <CryptographicAlgorithm type="Enumeration" value="RSA"/>
            #           <MaskGenerator type="Enumeration" value="MGF1"/>
            #           <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
            #         </CryptographicParameters>
            #       </EncryptionKeyInformation>
            #       <EncodingOption type="Enumeration" value="NoEncoding"/>
            #     </KeyWrappingSpecification>
            #   </RequestPayload>
            s.check(
                Area.CLOUD,
                row,
                f"{kind}, RSA AES key wrap with {hashing}",
                "Create Key Pair; Activate; Register the key of the cloud; Create an AES key; Get "
                "(the pair's private key wrapped with the AES key, and that one with the cloud's)",
                checked(_private(cloud, algorithm, bits)),
                needs=("Create Key Pair", "Get", "Register"),
            )
    # [transfer-servers/a-key-within-the-server]
    # A key is copied in the same server, and the copy has the same bytes.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        Area.SERVERS,
        "Transfer: a key, within the server",
        "AES-256, in clear, with Register",
        "Create; Activate; Get; Register; Get of the copy",
        checked(_within),
        needs=("Get", "Register"),
    )
    # [transfer-servers/a-rehearsal-writes-nothing]
    # A rehearsal says that the key would be moved, and writes nothing in the server or on the disk.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.SERVERS,
        "Transfer: a rehearsal writes nothing",
        "AES-256, within the server",
        "Create; Activate; Locate by its name; the rehearsal; Locate again",
        checked(_rehearsal),
        needs=("Get", "Locate", "Register"),
    )
    # [transfer-servers/a-key-a-pair-and-a-secret]
    # In the other server the key decrypts what it encrypted here, the pair signs what is verified
    # here, and the secret is the same.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Export"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        Area.SERVERS,
        "Transfer: a key, a pair and a secret to another server",
        "AES-256, a pair of P-256 and a password, in clear, and used in both",
        "Create; Create Key Pair; Register; Get; in the other: Import or Register, Encrypt, Sign; "
        "here: Decrypt, Signature Verify",
        checked(_all_kinds),
        needs=("--to-host", "Create Key Pair", "Get", "Register"),
    )
    # [transfer-servers/a-second-run-makes-nothing-again]
    # A second run, with the journal of the first, makes no object again.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Export"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        Area.SERVERS,
        "Transfer: a second run makes nothing again",
        "AES-256, in clear, with the same journal",
        "Create; Activate; Get; in the other: Import or Register; and all of it again",
        checked(_twice),
        needs=TO_ANOTHER,
    )
    # [transfer-servers/a-key-that-goes-wrapped]
    # The key leaves this server wrapped with a key that both have, and never in clear.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Export"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <KeyWrappingSpecification>
    #       <WrappingMethod type="Enumeration" value="Encrypt"/>
    #       <EncryptionKeyInformation>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="AESKeyWrapPadding"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         </CryptographicParameters>
    #       </EncryptionKeyInformation>
    #       <EncodingOption type="Enumeration" value="NoEncoding"/>
    #     </KeyWrappingSpecification>
    #   </RequestPayload>
    s.check(
        Area.SERVERS,
        "Transfer: a key that goes wrapped",
        "AES-256, with an AES-256 key that both servers have",
        "Register the wrapping key in both; Create; Activate; Get (wrapped); in the other: Import "
        "or Register (wrapped)",
        checked(_wrapped),
        needs=TO_ANOTHER,
    )
