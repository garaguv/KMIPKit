"""What changing keys and algorithms over time needs of a server: where the
Name of a key goes when it is re-keyed, whether the old key still opens what
it encrypted, how the key in use is found again, whether a batch can
re-encrypt without the plaintext leaving the server, and the attributes
that say how safe a key must be. Each row measures something a later choice
of the library depends on
(docs/decisions/0036-crypto-agility-a-package-of-its-own.md).

The counterpart of verifications/rust/src/checks/agility.rs: the same
checks, in the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from kmipkit import Attributes, DataSource, Item, KmipError
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Data,
    LinkType,
    ObjectType,
    ProtectionLevel,
    RotateNameType,
    State,
    Status,
    Tag,
    Version,
)
from kmipkit.operations import (
    CreateKeyPairRequest,
    CreateRequest,
    DecryptRequest,
    EncryptRequest,
    EncryptResponse,
    LocateRequest,
)

from .. import kit
from ..catalogue import Area
from ..harness import Session, is_transport_failure
from ..kit import CIPHER_USAGE
from .attributes import OPAQUE_DATA_TYPE
from .operations import (
    OF_THE_SERVER,
    add_attribute,
    create_aes,
    expect_link,
    gcm_random_iv,
    ids_line,
    keeping_constraints,
    only_id,
    quoted,
    set_constraints,
)
from .versions import since

AREA = Area.ROTATION

# The plaintext the checks encrypt.
PLAINTEXT = b"kmipkit crypto-agility"


@dataclass(frozen=True)
class Sealed:
    """What Encrypt returns that Decrypt needs back: the ciphertext, and the
    IV and the tag the server chose (the server's default mode may be GCM)."""

    data: bytes
    iv: bytes | None
    tag: bytes | None

    def decrypt(self, identifier: str) -> DecryptRequest:
        """A Decrypt of it with `identifier`."""
        return DecryptRequest(
            unique_identifier=identifier,
            cryptographic_parameters=gcm_random_iv(),
            data=self.data,
            iv_counter_nonce=self.iv,
            authenticated_encryption_tag=self.tag,
        )


def _sealed(s: Session, encrypted: EncryptResponse) -> Sealed | None:
    if encrypted.data is None:
        s.fail_wrong("Encrypt returned no data")
        return None
    return Sealed(
        bytes(encrypted.data),
        encrypted.iv_counter_nonce,
        encrypted.authenticated_encryption_tag,
    )


def _encrypt(identifier: str) -> EncryptRequest:
    return EncryptRequest(
        unique_identifier=identifier, cryptographic_parameters=gcm_random_iv(), data=PLAINTEXT
    )


def _key_with_ciphertext(s: Session, bits: int) -> tuple[str, Sealed] | None:
    """An Active AES key and what it encrypted."""
    identifier = kit.active_aes(s, bits, CIPHER_USAGE)
    if identifier is None:
        return None
    encrypted = s.go("Encrypt", _encrypt(identifier))
    if encrypted is None:
        return None
    sealed = _sealed(s, encrypted)
    if sealed is None:
        return None
    return identifier, sealed


def _decrypt(s: Session, step: str, identifier: str, sealed: Sealed) -> bytes | None:
    decrypted = s.go(step, sealed.decrypt(identifier))
    if decrypted is None:
        return None
    if decrypted.data is None:
        s.fail_wrong(f"{step} returned no data")
        return None
    return bytes(decrypted.data)


def _names(s: Session, identifier: str) -> list[str] | None:
    """The names of an object, as text."""
    found = kit.attributes(s, identifier, [Tag.NAME])
    if found is None:
        return None
    return [name for name in map(kit.name_text, found) if name is not None]


# ---- Re-key -------------------------------------------------------------------


def _name_moves(s: Session, argument: Any) -> bool:
    old = kit.active_aes(s, 256, CIPHER_USAGE)
    if old is None:
        return False
    names = _names(s, old)
    if names is None:
        return False
    if not names:
        return s.fail_wrong("the key has no Name before Re-key")
    name = names[0]
    new = kit.re_key(s, old)
    if new is None:
        return False
    on_new = _names(s, new)
    on_old = _names(s, old) if on_new is not None else None
    if on_new is None or on_old is None:
        return False
    s.note(f"Names of the new key: {quoted(on_new)}; of the old key: {quoted(on_old)}")
    # 2.1 §6.1.46, Re-key Attribute Requirements: "Set to the name(s) of the
    # existing key; all name attributes are removed from the existing key".
    return s.ensure(name in on_new, f"the new key does not have the Name {name}") and s.ensure(
        not on_old, f"the old key still has the Name: {quoted(on_old)}"
    )


def _old_key_decrypts(s: Session, argument: Any) -> bool:
    found = _key_with_ciphertext(s, 256)
    if found is None:
        return False
    old, ciphertext = found
    if kit.re_key(s, old) is None:
        return False
    state = kit.state(s, old)
    if state is None:
        return False
    s.note(f"State of the old key after Re-key: {s.enum_name(Tag.STATE, state)}")
    opened = _decrypt(s, "Decrypt with the old key", old, ciphertext)
    if opened is None:
        return False
    return s.ensure(opened == PLAINTEXT, "the old key decrypted to something else")


def _new_length(s: Session, argument: Any) -> bool:
    old = kit.active_aes(s, 128, CIPHER_USAGE)
    if old is None:
        return False
    new = kit.re_key(s, old, attributes=Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256))
    if new is None:
        return False
    key = kit.get_bytes(s, new)
    if key is None:
        return False
    return s.ensure(len(key) == 32, f"the new key has {len(key) * 8} bits")


def re_key(s: Session) -> None:
    # [rotation/re-key-the-name-moves-to-the-new-key]
    # After a Re-key the new key has the Name, and the old one has none.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Re-key: the Name moves to the new key",
        "an Active AES key with a Name",
        "Create (with a Name); Activate; Re-key; Get Attributes (Name) of both",
        _name_moves,
    )
    # [rotation/re-key-the-old-key-still-decrypts]
    # What the old key encrypted before the Re-key can still be decrypted with it.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Decrypt (6.1.11 in 2.0 and 2.1,
    # 6.1.16 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <RandomIV type="Boolean" value="true"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(22 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Re-key: the old key still decrypts",
        "what it encrypted before",
        "Create; Activate; Encrypt; Re-key; Get Attributes (State) of the old key; Decrypt with it",
        _old_key_decrypts,
    )
    # [rotation/re-key-a-new-cryptographic-length]
    # A Re-key that asks for another length gives a key of that length: 32 bytes in place of 16.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Cryptographic Length (4.15 in 2.0
    # and 2.1, 4.17 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Attributes>
    #       <CryptographicLength type="Integer" value="256"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Re-key: a new Cryptographic Length",
        "AES-128 to AES-256",
        "Create (AES-128); Activate; Re-key (Attributes: Cryptographic Length 256); Get the "
        "new key",
        _new_length,
    )


# ---- Finding the key in use -------------------------------------------------------


def _rotate_name(s: Session, value: str) -> Item:
    """A Rotate Name: a structure with a value and a type in KMIP 2.x, like
    Name; KMIP 3.0 made it a Text String."""
    if s.version >= Version.V3_0:
        return Item.text(Tag.ROTATE_NAME, value)
    return Item.structure(
        Tag.ROTATE_NAME,
        Item.text(Tag.ROTATE_NAME_VALUE, value),
        Item.enumeration(Tag.ROTATE_NAME_TYPE, RotateNameType.UNINTERPRETED_TEXT_STRING),
    )


def _locate_the_one(s: Session, attributes: Attributes, new: str, what: str) -> bool:
    found = s.go("Locate", LocateRequest(attributes=attributes))
    if found is None:
        return False
    return s.ensure(
        only_id(found.unique_identifiers, new),
        f"Locate found {ids_line(found.unique_identifiers)}; {what} is {new}",
    )


def _by_name_and_state(s: Session, argument: Any) -> bool:
    name = s.new_name()
    old = create_aes(s, 256, name, None)
    if old is None or not kit.activate(s, old):
        return False
    new = kit.re_key(s, old)
    if new is None:
        return False
    wanted = Attributes().add_name(name, 0).add_enumeration(Tag.STATE, State.ACTIVE)
    return _locate_the_one(s, wanted, new, "the key in use")


def _by_rotate_name(s: Session, argument: Any) -> bool:
    # The library refuses it too, in other words: the check says it as the
    # Rust one does.
    if not since(s, Version.V2_1, "Rotate Name"):
        return False
    # As the test case TC-REKEY-4: Rotate Latest is the server's to keep for a
    # key that rotates (2.1 Table 134), and with no interval the server
    # rotates nothing itself.
    rotate_name = s.new_name()
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
        .add_item(_rotate_name(s, rotate_name))
        .add_boolean(Tag.ROTATE_AUTOMATIC, True)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return False
    old = str(created.unique_identifier)
    s.track(old)
    if not kit.activate(s, old):
        return False
    new = kit.re_key(s, old)
    if new is None:
        return False
    wanted = (
        Attributes().add_item(_rotate_name(s, rotate_name)).add_boolean(Tag.ROTATE_LATEST, True)
    )
    return _locate_the_one(s, wanted, new, "the latest key")


def finding_the_key_in_use(s: Session) -> None:
    # [rotation/locate-by-name-and-state-the-key-in-use]
    # After a Re-key, the Name and the State Active find the new key and nothing else.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Locate (6.1.27 in 2.0, 6.1.28 in
    # 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <State type="Enumeration" value="Active"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Locate by Name and State: the key in use after Re-key",
        "Name and State Active",
        "Create (with a Name); Activate; Re-key; Locate (Name, State Active)",
        _by_name_and_state,
    )
    # [rotation/locate-by-rotate-name-and-rotate-latest]
    # After a Re-key, the Rotate Name and Rotate Latest find the new key and nothing else.
    # KMIP: Rotate Name (4.53 in 2.1, 4.59 in 3.0); Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Locate
    # (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <RotateName>
    #         <RotateNameValue type="TextString" value="$NAME_0"/>
    #         <RotateNameType type="Enumeration" value="UninterpretedTextString"/>
    #       </RotateName>
    #       <RotateLatest type="Boolean" value="true"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Locate by Rotate Name and Rotate Latest",
        "after Re-key",
        "Create (Rotate Name, Rotate Automatic true, no Rotate Interval); Activate; Re-key; "
        "Locate (Rotate Name, Rotate Latest true)",
        _by_rotate_name,
    )


# ---- Re-encrypting ------------------------------------------------------------------


def _ephemeral_batch(s: Session, argument: Any) -> bool:
    found = _key_with_ciphertext(s, 256)
    if found is None:
        return False
    old, ciphertext = found
    new = kit.active_aes(s, 256, CIPHER_USAGE)
    if new is None:
        return False
    client = s.client()
    if client is None:
        return False
    batch = client.batch()
    decrypted = batch.add(ciphertext.decrypt(old))
    encrypted = batch.add(
        EncryptRequest(
            unique_identifier=new,
            cryptographic_parameters=gcm_random_iv(),
            data=DataSource.output_of(Data.DECRYPT),
        )
    )
    batch.ephemeral(decrypted)
    try:
        results = client.send_batch(batch)
    except KmipError as error:
        # As s.go() settles a request: a failure of the transport makes the
        # next request open another connection.
        if is_transport_failure(error.kind):
            s.reconnect()
        return s.fail_step("Batch", error)
    try:
        came_back = results.get(decrypted).data
    except KmipError as error:
        return s.fail_step("Decrypt (Ephemeral)", error)
    try:
        rewrapped = _sealed(s, results.get(encrypted))
    except KmipError as error:
        return s.fail_step("Encrypt (the output of the Decrypt)", error)
    if rewrapped is None:
        return False
    if not s.ensure(
        came_back is None, "the server returned the plaintext of the ephemeral Decrypt"
    ):
        return False
    opened = _decrypt(s, "Decrypt with the new key", new, rewrapped)
    if opened is None:
        return False
    return s.ensure(
        opened == PLAINTEXT,
        f"the new key decrypted to {len(opened)} bytes, not the {len(PLAINTEXT)} of the "
        f"plaintext: {kit.hex_of(opened[:32])}",
    )


def re_encrypting(s: Session) -> None:
    # [rotation/batch-decrypt-with-ephemeral-then]
    # Data go from one key to another without leaving the server: the Decrypt, which is Ephemeral,
    # does not give them, and the Encrypt of the same message takes them.
    # KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23
    # in 3.0); Request Batch Item (8.3 in 2.0 and 2.1, 8.1.3 in 3.0); Data Enumeration (11.13).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="2"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Decrypt"/>
    #       <Ephemeral type="Boolean" value="true"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="GCM"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <RandomIV type="Boolean" value="true"/>
    #           <TagLength type="Integer" value="16"/>
    #         </CryptographicParameters>
    #         <Data type="ByteString" value="(22 bytes)"/>
    #         <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #         <AuthenticatedEncryptionTag type="ByteString" value="(16 bytes)"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Encrypt"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #         <CryptographicParameters>
    #           <BlockCipherMode type="Enumeration" value="GCM"/>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <RandomIV type="Boolean" value="true"/>
    #           <TagLength type="Integer" value="16"/>
    #         </CryptographicParameters>
    #         <Data type="Enumeration" value="Decrypt"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch: Decrypt with Ephemeral, then Encrypt of its output",
        "from one AES key to another",
        "Encrypt with a key; one message with Decrypt (Ephemeral) and Encrypt (Data: the "
        "output of the Decrypt) with another; Decrypt with that one",
        _ephemeral_batch,
    )


# ---- Replacing --------------------------------------------------------------------


def _replacement_links(s: Session, argument: Any) -> bool:
    old = kit.create_aes(s, 256, CIPHER_USAGE)
    if old is None:
        return False
    new = kit.create_aes(s, 256, CIPHER_USAGE)
    if new is None:
        return False
    for source, link_type, target in (
        (old, LinkType.REPLACEMENT_OBJECT_LINK, new),
        (new, LinkType.REPLACED_OBJECT_LINK, old),
    ):
        if not add_attribute(s, source, kit.make_link_attribute(s, link_type, target)):
            return False
    return expect_link(s, old, LinkType.REPLACEMENT_OBJECT_LINK, new) and expect_link(
        s, new, LinkType.REPLACED_OBJECT_LINK, old
    )


def _links(s: Session, identifier: str, kind: int) -> list[str] | None:
    """The objects `identifier` links to as its replacement, or as the one it
    replaced."""
    tag = kit.link_tag(s, kind)
    found = kit.attributes(s, identifier, [tag])
    if found is None:
        return None
    linked: list[str] = []
    for item in found:
        if item.tag == Tag.LINK:
            if kit.child_enumeration(item, Tag.LINK_TYPE) == kind:
                text = kit.child_text(item, Tag.LINKED_OBJECT_IDENTIFIER)
                if text is not None:
                    linked.append(text)
        elif item.tag == tag and item.get_text() is not None:
            linked.append(str(item.get_text()))
    return linked


def _rotate_automatic(s: Session, argument: Any) -> bool:
    if not since(s, Version.V2_1, "Rotate Automatic"):
        return False
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
        .add_boolean(Tag.ROTATE_AUTOMATIC, True)
        .add_interval(Tag.ROTATE_INTERVAL, 3)
    )
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)
    if not kit.activate(s, identifier):
        return False
    time.sleep(4)
    # A key the server rotated links to its replacement (2.1 §4.48: Rotate
    # Automatic). The replacement rotates in turn (Re-key copies Rotate
    # Automatic and Rotate Interval), so every generation is followed and
    # destroyed with the rest; with an interval of 3 seconds the next is not
    # due before the cleanup.
    # A server that has rotated a key links both ways, and only then is it of this check.
    replacements = _links(s, identifier, LinkType.REPLACEMENT_OBJECT_LINK)
    if replacements is None:
        return False
    pending = [(identifier, one) for one in replacements]
    seen = [identifier]
    while pending:
        before, following = pending.pop()
        if following in seen:
            continue
        replaced = _links(s, following, LinkType.REPLACED_OBJECT_LINK)
        if replaced is None:
            return False
        if before not in replaced:
            s.note(
                f"{following} has no Link to {before}, which it would replace: it is left as it was"
            )
            continue
        s.track(following)
        more = _links(s, following, LinkType.REPLACEMENT_OBJECT_LINK)
        if more is None:
            return False
        pending.extend((following, one) for one in more)
        seen.append(following)
    generation = kit.attribute(s, identifier, Tag.ROTATE_GENERATION)
    if isinstance(generation, kit.Failed):
        return False
    s.note(
        f"Rotate Generation of the key: {kit.item_line(generation)}; its replacements: "
        f"{quoted(replacements)}"
    )
    # More than the key itself, which it may link to.
    return s.ensure(len(seen) > 1, "the key has no replacement 4 seconds later")


def replacing(s: Session) -> None:
    # [rotation/replacement-links-written-by-the-client]
    # The server keeps the links that a client writes between a key and the one that takes its
    # place.
    # KMIP: Link (4.31 in 2.0 and 2.1); Add Attribute (6.1.2).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="AddAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Link>
    #         <LinkType type="Enumeration" value="ReplacementObjectLink"/>
    #         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
    #       </Link>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        AREA,
        "Replacement links written by the client",
        "Replacement Object and Replaced Object",
        "Create two AES keys; Add Attribute (Link: Replacement Object) to the first and "
        "(Link: Replaced Object) to the second; Get Attributes (Link)",
        _replacement_links,
    )
    # [rotation/rotate-automatic-a-short-interval]
    # The server makes a new key by itself when the interval has passed, and links it to the old
    # one.
    # KMIP: Rotate Automatic (4.48 in 2.1, 4.54 in 3.0); Rotate Interval (4.51 in 2.1, 4.57 in 3.0);
    # Rotate Generation (4.50 in 2.1, 4.56 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <RotateAutomatic type="Boolean" value="true"/>
    #       <RotateInterval type="Interval" value="3"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Rotate Automatic: a short interval rotates the key",
        "Rotate Interval of 3 seconds, 4 seconds later",
        "Create (Rotate Automatic true, Rotate Interval 3); Activate; wait 4 seconds; Get "
        "Attributes (Link: Replacement Object, Rotate Generation) of it and of each "
        "replacement",
        _rotate_automatic,
    )


# ---- Protection ---------------------------------------------------------------------


def _protected(quantum_safe: bool) -> CreateRequest:
    """Create: an AES-128 key that must stay safe for 13 years at Protection
    Level High, with Quantum Safe true or without it."""
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
        .add_enumeration(Tag.PROTECTION_LEVEL, ProtectionLevel.HIGH)
        .add_interval(Tag.PROTECTION_PERIOD, 409_968_000)
    )
    if quantum_safe:
        attributes.add_boolean(Tag.QUANTUM_SAFE, True)
    return CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)


def _quantum_safe(s: Session, argument: Any) -> bool:
    # The same request without Quantum Safe first: a refusal of the second is
    # then about Quantum Safe, not about how it was written.
    control = s.go("Create without Quantum Safe", _protected(False))
    if control is None:
        return False
    s.track(str(control.unique_identifier))
    client = s.client()
    if client is None:
        return False
    try:
        created = client.send(_protected(True))
    except KmipError as error:
        if error.kind != Status.SERVER:
            if is_transport_failure(error.kind):
                s.reconnect()
            return s.fail_step("Create", error)
        reason = s.enum_name(Tag.RESULT_REASON, error.result_reason)
        s.note(f"refused: {reason} {error.result_message!r}")
        return True
    s.track(str(created.unique_identifier))
    return s.fail_wrong(
        "the server created a 128-bit key that must stay safe for 13 years against a quantum "
        "computer"
    )


def protection(s: Session) -> None:
    # [rotation/quantum-safe-aes-128-for-13-years]
    # Asked for a key that a quantum computer must not break in 13 years, the server refuses one of
    # 128 bits, as the test case QS-M-2 of the KMIP Profiles expects. Without that, it makes it.
    # KMIP: Quantum Safe (4.45 in 2.0 and 2.1, 4.51 in 3.0); Protection Level (4.42 in 2.0 and 2.1,
    # 4.48 in 3.0); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="128"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ProtectionLevel type="Enumeration" value="High"/>
    #       <ProtectionPeriod type="Interval" value="409968000"/>
    #       <QuantumSafe type="Boolean" value="true"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Quantum Safe: AES-128 for 13 years is refused (QS-M-2)",
        "Protection Level High, Protection Period 409968000 seconds, Quantum Safe true",
        "Create (AES-128, Protection Level High, Protection Period 13 years), which must "
        "work; the same with Quantum Safe true: the test case QS-M-2 expects Operation Failed",
        _quantum_safe,
    )


# ---- Policy objects -----------------------------------------------------------------


def _last_change(s: Session, identifier: str) -> int | kit.Failed | None:
    found = kit.attribute(s, identifier, Tag.LAST_CHANGE_DATE)
    if found is None or isinstance(found, kit.Failed):
        return found
    return found.get_date_time()


def _opaque_last_change(s: Session, argument: Any) -> bool:
    value = kit.kit_bytes(42, 64)
    opaque = Item.structure(
        Tag.OPAQUE_OBJECT,
        Item.enumeration(Tag.OPAQUE_DATA_TYPE, OPAQUE_DATA_TYPE),
        Item.bytes(Tag.OPAQUE_DATA_VALUE, value),
    )
    identifier = kit.register(s, opaque)
    if identifier is None:
        return False
    got = kit.get(s, identifier)
    if got is None:
        return False
    if got.tag != Tag.OPAQUE_OBJECT:
        return s.fail_wrong(f"Get returned {kit.describe(s, got)}")
    if not s.ensure(
        kit.child_bytes(got, Tag.OPAQUE_DATA_VALUE) == value, "Get returned other bytes"
    ):
        return False
    digest = kit.attribute(s, identifier, Tag.DIGEST)
    if isinstance(digest, kit.Failed):
        return False
    s.note(f"Digest: {'absent' if digest is None else 'present'}")
    before = _last_change(s, identifier)
    if isinstance(before, kit.Failed):
        return False
    # 2.1 Table 87: it "SHALL always have a value", set at Register.
    if before is None:
        return s.fail_wrong("Register left no Last Change Date")
    time.sleep(1.1)
    if not add_attribute(s, identifier, kit.make_name(s.new_name())):
        return False
    after = _last_change(s, identifier)
    if isinstance(after, kit.Failed):
        return False
    s.note(f"Last Change Date before: {before}; after: {_maybe(after)}")
    return s.ensure(
        after is not None and after > before, "Last Change Date did not move after the change"
    )


def _maybe(value: int | None) -> str:
    """A number that may be absent, as Rust prints an Option: Some(1) or None."""
    return "None" if value is None else f"Some({value})"


def policy_objects(s: Session) -> None:
    # [rotation/opaque-object-last-change-date-follows]
    # An object has a later Last Change Date after a Name is added to it.
    # KMIP: Last Change Date (4.29 in 2.0 and 2.1, 4.33 in 3.0); Opaque Object (2.3 in 2.0 and 2.1,
    # 2.2.3 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="OpaqueObject"/>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <OpaqueObject>
    #       <OpaqueDataType type="Enumeration" value="0x80000001"/>
    #       <OpaqueDataValue type="ByteString" value="(64 bytes)"/>
    #     </OpaqueObject>
    #   </RequestPayload>
    s.check(
        AREA,
        "Opaque Object: Last Change Date follows a change",
        "a Name added",
        "Register (Opaque Object); Get; Get Attributes (Digest, Last Change Date); Add "
        "Attribute (Name); Get Attributes (Last Change Date)",
        _opaque_last_change,
    )


# ---- Enforcing ----------------------------------------------------------------------


def _aes(bits: int, protect_stop_date: int | None = None) -> CreateRequest:
    """Create: an AES key that Encrypts and Decrypts, with a Protect Stop Date
    (None: none)."""
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    )
    if protect_stop_date is not None:
        attributes.add_date_time(Tag.PROTECT_STOP_DATE, protect_stop_date)
    return CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)


def _refused(s: Session, step: str, error: KmipError) -> bool:
    """Passes the check if the server refused; otherwise records the failure."""
    if error.kind != Status.SERVER:
        if is_transport_failure(error.kind):
            s.reconnect()
        return s.fail_step(step, error)
    reason = s.enum_name(Tag.RESULT_REASON, error.result_reason)
    s.note(f"refused: {reason} {error.result_message!r}")
    return True


def _protect_stop_date(s: Session, argument: Any) -> bool:
    created = s.go("Create", _aes(256, int(time.time()) + 5))
    if created is None:
        return False
    identifier = str(created.unique_identifier)
    s.track(identifier)
    if not kit.activate(s, identifier):
        return False
    encrypt = _encrypt(identifier)
    if s.go("Encrypt before the date", encrypt) is None:
        return False
    # The margins allow the clocks of the two sides to differ by a second or
    # two.
    time.sleep(7)
    client = s.client()
    if client is None:
        return False
    # 2.1 §4.41: after it the key "SHALL NOT be used for applying
    # cryptographic protection (e.g., encryption or wrapping)".
    try:
        client.send(encrypt)
    except KmipError as error:
        return _refused(s, "Encrypt after the date", error)
    return s.fail_wrong("the server encrypted after the Protect Stop Date")


def _send_create(s: Session, bits: int) -> str | KmipError | None:
    """Create sent as it is: the identifier, the error, or None if there is
    no connection."""
    client = s.client()
    if client is None:
        return None
    try:
        created = client.send(_aes(bits))
    except KmipError as error:
        if is_transport_failure(error.kind):
            s.reconnect()
        return error
    s.track(created.unique_identifier)
    return str(created.unique_identifier)


def _create_outside_constraints(s: Session, argument: Any) -> bool:
    # Without the constraints first: the refusal is then theirs.
    if kit.create_aes(s, 128, CIPHER_USAGE) is None:
        return False
    constraints = Item.structure(
        Tag.CONSTRAINTS,
        Item.structure(
            Tag.CONSTRAINT,
            Item.structure(
                Tag.OBJECT_TYPES, Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
            ),
            Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
        ),
    )

    def body() -> tuple[str | KmipError | None, str | KmipError | None] | None:
        if not set_constraints(s, "Set Constraints", constraints):
            return None
        # 2.1 §6.1.52 says what the constraints are, not how a server applies
        # them: this row measures whether it refuses a Create that does not meet
        # them.
        return _send_create(s, 128), _send_create(s, 256)

    sent = keeping_constraints(s, body)
    if sent is None:
        return False
    outside, inside = sent
    if outside is None or inside is None:
        return False
    if isinstance(inside, KmipError):
        return s.fail_step("Create (AES-256)", inside)
    if isinstance(outside, KmipError):
        return _refused(s, "Create (AES-128)", outside)
    return s.fail_wrong("the server created an AES-128 key under a constraint of 256 bits")


def enforcing(s: Session) -> None:
    # [rotation/protect-stop-date-past-it-encrypt]
    # A key encrypts before its Protect Stop Date, and is refused after it.
    # KMIP: Protect Stop Date (4.41 in 2.0 and 2.1, 4.47 in 3.0); Encrypt (6.1.17 in 2.0 and 2.1,
    # 6.1.23 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ProtectStopDate type="DateTime" value="$NOW+10"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Protect Stop Date: past it, Encrypt is refused",
        "5 seconds after Create, 7 seconds later",
        "Create (Protect Stop Date: 5 seconds later); Activate; Encrypt; wait 7 seconds; Encrypt",
        _protect_stop_date,
    )
    # [rotation/set-constraints-a-create-outside-them]
    # With a constraint of 256 bits, a Create of 128 is refused and one of 256 is done. Only with
    # --server-settings: it changes what every client gets.
    # KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Constraints (7.7 in 2.1 and 3.0); Create
    # (6.1.8).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SetConstraints"/>
    #   <RequestPayload>
    #     <Constraints>
    #       <Constraint>
    #         <ObjectTypes>
    #           <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         </ObjectTypes>
    #         <Attributes>
    #           <CryptographicLength type="Integer" value="256"/>
    #         </Attributes>
    #       </Constraint>
    #     </Constraints>
    #   </RequestPayload>
    s.check(
        AREA,
        "Set Constraints: a Create outside them is refused",
        "symmetric keys of 256 bits only",
        "Create (AES-128), which must work; Get Constraints; Set Constraints (Object Types: "
        "Symmetric Key; Attributes: Cryptographic Length 256); Create (AES-128); Create "
        "(AES-256); Set Constraints (those of before, none or else empty); Get Constraints",
        _create_outside_constraints,
        needs=OF_THE_SERVER,
    )


# ---- Marks --------------------------------------------------------------------------

# The namespace of the marks the checks write: the one of the package
# `kmipkit-agility`, which writes in each object the policies it was made
# under (docs/agility.md).
NAMESPACE = "kmipkit-agility"


def _information(namespace: str, data: str) -> Item:
    return Item.structure(
        Tag.APPLICATION_SPECIFIC_INFORMATION,
        Item.text(Tag.APPLICATION_NAMESPACE, namespace),
        Item.text(Tag.APPLICATION_DATA, data),
    )


def _mark(data: str) -> Item:
    return _information(NAMESPACE, data)


def _marks_of(s: Session, identifier: str) -> list[str] | None:
    """The Application Data of each Application Specific Information of the
    object, of any namespace, as Get Attributes returns them."""
    found = kit.attributes(s, identifier, [Tag.APPLICATION_SPECIFIC_INFORMATION])
    if found is None:
        return None
    return [
        f"{kit.child_text(item, Tag.APPLICATION_NAMESPACE) or ''}: "
        f"{kit.child_text(item, Tag.APPLICATION_DATA) or ''}"
        for item in found
        if item.tag == Tag.APPLICATION_SPECIFIC_INFORMATION
    ]


def _has_mark(s: Session, identifier: str, data: str, which: str) -> bool:
    found = _marks_of(s, identifier)
    if found is None:
        return False
    s.note(f"{which}: {quoted(found)}")
    return s.ensure(
        f"{NAMESPACE}: {data}" in found,
        f"{which} does not have the Application Specific Information written",
    )


def _create_marked(s: Session, *marks: Item) -> str | None:
    """Create: an AES-256 key that Encrypts and Decrypts, with `marks`."""
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    )
    for mark in marks:
        attributes.add_item(mark)
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return None
    identifier = str(created.unique_identifier)
    s.track(identifier)
    return identifier


def _two_instances(s: Session, argument: Any) -> bool:
    identifier = _create_marked(s, _mark("one"), _information("kmipkit-verify", "the program's"))
    if identifier is None:
        return False
    found = _marks_of(s, identifier)
    if found is None:
        return False
    s.note(quoted(found))
    return s.ensure(
        f"{NAMESPACE}: one" in found and "kmipkit-verify: the program's" in found,
        "the key does not have both instances",
    )


def _long_data(s: Session, argument: Any) -> bool:
    data = '{"policies":[],"pad":"' + "x" * (1024 - 24) + '"}'
    identifier = _create_marked(s, _mark(data))
    if identifier is None:
        return False
    found = _marks_of(s, identifier)
    if found is None:
        return False
    return s.ensure(
        f"{NAMESPACE}: {data}" in found,
        f"the Application Data read back is not the one written: {[len(one) for one in found]}",
    )


def _in_key_pair(s: Session, argument: Any) -> bool:
    name = s.new_name()
    common = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.RSA)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2048)
        .add_item(_mark("pair"))
    )
    private_attributes = (
        Attributes()
        .add_name(f"{name}-private")
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.SIGN)
    )
    public_attributes = (
        Attributes()
        .add_name(f"{name}-public")
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.VERIFY)
    )
    pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest(
            common_attributes=common,
            private_key_attributes=private_attributes,
            public_key_attributes=public_attributes,
        ),
    )
    if pair is None:
        return False
    s.track(pair.public_key_unique_identifier)
    s.track(pair.private_key_unique_identifier)
    return _has_mark(
        s, str(pair.private_key_unique_identifier), "pair", "the private key"
    ) and _has_mark(s, str(pair.public_key_unique_identifier), "pair", "the public key")


def _kept_by_register(s: Session, argument: Any) -> bool:
    key = kit.symmetric_key(kit.kit_bytes(7, 32), CryptographicAlgorithm.AES, 256)
    attributes = kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE).add_item(
        _mark("registered")
    )
    identifier = kit.register(s, key, attributes)
    if identifier is None:
        return False
    return _has_mark(s, identifier, "registered", "the key")


def _re_key_marks(s: Session, argument: Any) -> bool:
    identifier = _create_marked(s, _mark("rotated"))
    if identifier is None or not kit.activate(s, identifier):
        return False
    new = kit.re_key(s, identifier)
    if new is None:
        return False
    # 3.0 Table 57 (and 2.1 §4.4): set implicitly by Re-key, Re-key Key Pair
    # and Re-certify.
    return _has_mark(s, new, "rotated", "the new key")


def marks(s: Session) -> None:
    """Where the mark of the policies can go, past the one instance in a
    Create the table of attributes measures: what the package
    `kmipkit-agility` writes, and where a server may lose it."""
    # [rotation/application-specific-information-two]
    # A key keeps two of them, of two namespaces, given in one Create.
    # KMIP: Application Specific Information (4.4); Create (6.1.8).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString" value="one"/>
    #       </ApplicationSpecificInformation>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-verify"/>
    #         <ApplicationData type="TextString" value="the program's"/>
    #       </ApplicationSpecificInformation>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Application Specific Information: two instances in one Create",
        "two namespaces",
        "Create (AES-256, two Application Specific Information); Get Attributes",
        _two_instances,
    )
    # [rotation/application-specific-information-1024]
    # The server keeps 1024 characters of Application Data, whole.
    # KMIP: Application Specific Information (4.4); Create (6.1.8).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString"
    #             value="{&quot;policies&quot;:[],&quot;pad&quot;:&quot;xxx... (1054 characters)"/>
    #       </ApplicationSpecificInformation>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Application Specific Information: 1024 characters of Application Data",
        "a JSON text of 1024 characters",
        "Create (AES-256, Application Specific Information); Get Attributes",
        _long_data,
    )
    # [rotation/application-specific-information]
    # Given in the attributes that both keys share, both keys have it.
    # KMIP: Application Specific Information (4.4); Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString" value="pair"/>
    #       </ApplicationSpecificInformation>
    #     </CommonAttributes>
    #     <PrivateKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-private"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #     </PrivateKeyAttributes>
    #     <PublicKeyAttributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0-public"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #     </PublicKeyAttributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Application Specific Information: in the common attributes of Create Key Pair",
        "RSA-2048",
        "Create Key Pair (Application Specific Information in the common attributes); Get "
        "Attributes of both keys",
        _in_key_pair,
    )
    # [rotation/application-specific-information-kept]
    # A key that is registered with one keeps it.
    # KMIP: Application Specific Information (4.4); Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString" value="registered"/>
    #       </ApplicationSpecificInformation>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #     <SymmetricKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="(32 bytes)"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="256"/>
    #       </KeyBlock>
    #     </SymmetricKey>
    #   </RequestPayload>
    s.check(
        AREA,
        "Application Specific Information: kept by Register",
        "an AES-256 key",
        "Register (Symmetric Key, Application Specific Information); Get Attributes",
        _kept_by_register,
    )
    # [rotation/application-specific-information-re-key]
    # The key that takes the place of another has the one of the old key.
    # KMIP: Application Specific Information (4.4); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="kmipkit-agility"/>
    #         <ApplicationData type="TextString" value="rotated"/>
    #       </ApplicationSpecificInformation>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Application Specific Information: Re-key gives it to the new key",
        "an Active AES key with one",
        "Create (Application Specific Information); Activate; Re-key; Get Attributes of the "
        "new key",
        _re_key_marks,
    )


def run(s: Session) -> None:
    re_key(s)
    finding_the_key_in_use(s)
    re_encrypting(s)
    replacing(s)
    protection(s)
    policy_objects(s)
    enforcing(s)
    marks(s)
