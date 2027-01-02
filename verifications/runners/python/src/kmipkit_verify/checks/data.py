"""What a program does with the envelope besides sealing: the columns of a
database, the index to find them by (docs/field-encryption.md,
docs/blind-index.md), and a secret of its configuration read from the server
(docs/config-secrets.md).

The counterpart of verifications/runners/rust/src/checks/data.rs: the same checks, in
the same order, with the same rows, variants and texts.
"""

from __future__ import annotations

from kmipkit import Attributes, BlindIndex, Client, Envelope
from kmipkit.constants import (
    CryptographicUsageMask,
    KeyFormatType,
    ObjectType,
    RevocationReasonCode,
    State,
    Tag,
)
from kmipkit.operations import LocateRequest, RegisterRequest

from .. import kit
from ..catalogue import Area
from ..harness import Session
from .envelope import NEEDS, Stop, checked, ensure, kms_key, need, refused, step
from .objects import password_object

COLUMN = b"users.iban"
IBAN = b"ES9121000418450200051332"


# ---- Columns -------------------------------------------------------------------

# The type of the column of docs/python/field-encryption.md needs SQLAlchemy,
# which this program does not: what it seals is a value with its column as the
# context.


def _one_column(s: Session) -> None:
    with Envelope(kms_key(s)) as envelope:
        sealed = step(s, "Seal", lambda c: envelope.seal(c, IBAN, COLUMN))
        opened = step(s, "Open", lambda c: envelope.open(c, sealed, COLUMN))
        ensure(s, bytes(opened) == IBAN, "the value read is not the one written")
        refused(s, "Open in another column", lambda c: envelope.open(c, sealed, b"users.phone"))


def _column_moved(s: Session) -> None:
    old, new = kms_key(s), kms_key(s)
    # While they are moved, the program reads both and writes the new.
    with (
        Envelope(old) as before,
        Envelope(new).accept(old) as during,
        Envelope(new) as after,
    ):
        sealed = step(s, "Seal", lambda c: before.seal(c, IBAN, COLUMN))
        opened = step(s, "Open with either key", lambda c: during.open(c, sealed, COLUMN))
        ensure(s, bytes(opened) == IBAN, "the value read is not the one written")
        moved = step(s, "Rewrap", lambda c: before.rewrap(c, sealed, new))
        opened = step(s, "Open with the new key", lambda c: after.open(c, moved, COLUMN))
        ensure(s, bytes(opened) == IBAN, "the value moved is not the one written")


# ---- The blind index -------------------------------------------------------------


def _open_index(s: Session, envelope: Envelope, sealed: bytes) -> BlindIndex:
    return step(s, "Open the key of the index", lambda c: BlindIndex(envelope, c, sealed, COLUMN))


def _index_twice(s: Session) -> None:
    with Envelope(kms_key(s)) as envelope:
        sealed = step(
            s, "Make the key of the index", lambda c: BlindIndex.new_key_for_any_column(envelope, c)
        )
        with (
            _open_index(s, envelope, sealed) as one,
            _open_index(s, envelope, sealed) as again,
        ):
            value = one.fingerprint(b"a\0\xff")
            ensure(s, len(value) == 64, f"a fingerprint of {len(value)} characters, not 64")
            ensure(s, again.fingerprint(b"a\0\xff") == value, "the same value has two fingerprints")
            ensure(s, one.fingerprint(b"a") != value, "two values have the same fingerprint")


def _index_moved(s: Session) -> None:
    old_key, new_key = kms_key(s), kms_key(s)
    with Envelope(old_key) as old, Envelope(new_key) as new:
        sealed = step(
            s, "Make the key of the index", lambda c: BlindIndex.new_key_for_any_column(old, c)
        )
        moved = step(s, "Rewrap", lambda c: old.rewrap(c, sealed, new_key))
        with _open_index(s, old, sealed) as before, _open_index(s, new, moved) as after:
            ensure(
                s,
                before.fingerprint(IBAN) == after.fingerprint(IBAN),
                "the fingerprint is another with the key moved",
            )


# ---- Secrets -----------------------------------------------------------------------

PASSWORD = "contraseña de la base de datos".encode()


def _secret(s: Session) -> tuple[str, str]:
    """A password in the server, and its name."""
    name = s.new_name()
    registered = need(
        s.go(
            "Register",
            RegisterRequest(
                object_type=ObjectType.SECRET_DATA,
                attributes=Attributes()
                .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY)
                .add_name(name),
                object=password_object(KeyFormatType.RAW, PASSWORD),
            ),
        )
    )
    s.track(registered.unique_identifier)
    return str(registered.unique_identifier), name


def _is_the_password(s: Session, identifier: str) -> None:
    read = need(kit.bytes_of(s, identifier, ObjectType.SECRET_DATA))
    ensure(s, read == PASSWORD, "the secret read is not the one registered")


def _by_name(s: Session) -> None:
    _, name = _secret(s)
    located = need(s.go("Locate", LocateRequest(attributes=Attributes().add_name(name))))
    found = located.unique_identifiers or ()
    ensure(s, len(found) == 1, f"Locate found {len(found)} objects of a name that one has")
    # There is one: the line above. SonarCloud S6466.
    _is_the_password(s, str(found[0]))  # NOSONAR


def _by_identifier(s: Session) -> None:
    identifier, _ = _secret(s)
    _is_the_password(s, identifier)


def _read_as_the_guide(client: Client, reference: str) -> bytes:
    """What docs/python/keys.md gives to copy, but for what is of the text."""
    found = client.locate(name=reference).unique_identifiers or ()
    if len(found) != 1:
        raise LookupError(f"the KMS has {len(found)} objects with that name")
    read = client.get_attributes(str(found[0]), attribute_references=[Tag.STATE])
    if any(item.tag == Tag.STATE for item in read.unread_attributes):
        raise LookupError("its state cannot be read")
    state = read.attributes.get(Tag.STATE)
    if state is not None and state.get_enumeration() not in (State.PRE_ACTIVE, State.ACTIVE):
        raise LookupError("it was revoked or destroyed")
    return client.get(str(found[0])).object.key_bytes(client.version)


def _revoked(s: Session) -> None:
    identifier, name = _secret(s)
    if not kit.activate(s, identifier) or not kit.revoke(
        s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION
    ):
        raise Stop
    try:
        step(s, "read the secret", lambda c: _read_as_the_guide(c, name))
    except LookupError as refusal:
        ensure(s, "revoked" in str(refusal), f"it is refused, and not for being revoked: {refusal}")
        return
    s.fail_wrong("the secret that was revoked was read")
    raise Stop


def run(s: Session) -> None:
    # [data-field-encryption/a-value-opens-in-its-column-and-in-no]
    # A value that is encrypted for a column is decrypted for it, and is refused if it is moved to
    # another one.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        Area.FIELDS,
        "Columns: a value opens in its column and in no other",
        "a text in users.iban",
        "Create; Activate; Encrypt; Decrypt (twice)",
        checked(_one_column),
        needs=NEEDS,
    )
    # [data-field-encryption/values-moved-to-another-kms-key]
    # Values of the old key and of the new one are decrypted after the column moves to another key
    # of the KMS.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        Area.FIELDS,
        "Columns: values moved to another KMS key",
        "a value of the old key, and one of the new",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt",
        checked(_column_moved),
        needs=NEEDS,
    )
    # [data-blind-index/a-new-key-opened-twice]
    # The same value has the same fingerprint when the key of the index is opened again, and another
    # value has another.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        Area.BLIND_INDEX,
        "Blind index: a new key, opened twice",
        "the bytes 61 00 ff, and 61",
        "Create; Activate; Encrypt; Decrypt (twice)",
        checked(_index_twice),
        needs=NEEDS,
    )
    # [data-blind-index/its-key-moved-to-another-kms-key]
    # The fingerprints do not change when the key of the index is protected by another key of the
    # KMS.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <IVLength type="Integer" value="96"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="(12 bytes)"/>
    #     <AuthenticatedEncryptionAdditionalData type="ByteString"
    #         value="4B4B45560101000000010000"/>
    #   </RequestPayload>
    s.check(
        Area.BLIND_INDEX,
        "Blind index: its key moved to another KMS key",
        "the fingerprints do not change",
        "Create; Activate (two keys); Encrypt; Decrypt; Encrypt (with the second key); Decrypt "
        "(twice)",
        checked(_index_moved),
        needs=NEEDS,
    )
    # [data-secrets/one-by-its-name]
    # A setting that names a secret by its Name has the value of the KMS.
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
        Area.SECRETS,
        "Secrets: one by its Name",
        "a password",
        "Register (Secret Data, Name); Locate (Name); Get",
        checked(_by_name),
        needs=("Register", "Locate", "Get"),
    )
    # [data-secrets/one-by-its-identifier]
    # A setting that names a secret by its identifier has the value of the KMS.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        Area.SECRETS,
        "Secrets: one by its identifier",
        "a password",
        "Register (Secret Data, Name); Get",
        checked(_by_identifier),
        needs=("Register", "Get"),
    )
    # [data-secrets/a-revoked-one-is-refused]
    # A secret that was revoked is not given, and the error says why.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="State"/>
    #   </RequestPayload>
    s.check(
        Area.SECRETS,
        "Secrets: a revoked one is refused",
        "a password",
        "Register (Secret Data, Name); Activate; Revoke; Locate; Get Attributes (State)",
        checked(_revoked),
        needs=("Register", "Activate", "Revoke", "Locate", "Get Attributes"),
    )
