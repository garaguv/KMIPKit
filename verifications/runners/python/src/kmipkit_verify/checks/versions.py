"""What each KMIP version defines of its own.

The counterpart of verifications/runners/rust/src/checks/versions.rs: the same
checks, in the same order, with the same rows, variants and texts.

Every other check runs in each version too, in the forms of that version (a
Name is a structure in 2.x and a Text String in 3.0; the library writes the
one that is due). Here is what those do not say:

- every version: that what the server says in a version is of that version,
  and the two things KMIP does with other means since 3.0, the links and the
  groups;
- since 2.1: the requests a client leaves pending, the defaults read back and
  what a rotation does to the key it replaces. The other additions of 2.1
  (Ping, Set Constraints, the Rotate attributes) are with their operation or
  attribute;
- 3.0: the seven operations it adds, users, groups and credentials, its
  attributes, references by name and key encapsulation.

In a version that does not have a thing the check sends nothing, and its
outcome is "not in this version".
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from kmipkit import Attributes, Call, Id, Item, KmipError
from kmipkit.constants import (
    AsynchronousIndicator,
    CertificateType,
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DeactivationReasonCode,
    HashingAlgorithm,
    ItemType,
    KemAlgorithm,
    KeyFormatType,
    LinkType,
    ObjectClass,
    ObjectType,
    Operation,
    OtpAlgorithm,
    PaddingMethod,
    QueryFunction,
    State,
    Status,
    Tag,
    ValidityIndicator,
    Version,
)
from kmipkit.operations import (
    CreateCredentialRequest,
    CreateGroupRequest,
    CreateKeyPairRequest,
    CreateRequest,
    CreateUserRequest,
    DeactivateRequest,
    DecapsulateRequest,
    EncapsulateRequest,
    EncryptRequest,
    GetAttributesRequest,
    GetRequest,
    LocateRequest,
    ObliterateRequest,
    PollRequest,
    ProcessRequest,
    QueryAsynchronousRequestsRequest,
    SignatureVerifyRequest,
    SignRequest,
)

from .. import kit, local
from ..catalogue import Area
from ..harness import Session, version_label
from ..kit import CIPHER_USAGE
from .algorithms import SPKI, server_signature, validity_text
from .operations import (
    OF_THE_SERVER,
    create_aes,
    expect_invalid,
    expect_link,
    gcm,
    keeping_defaults,
    query,
    set_defaults,
)

AREA = Area.VERSION
OP = Area.OPERATION
SIGN = CryptographicUsageMask.SIGN
VERIFY = CryptographicUsageMask.VERIFY


def since(s: Session, first: int, what: str) -> bool:
    """Ends the check in a version before `first`, which does not have
    `what`."""
    if s.version < first:
        return s.fail_not_in_version(f"{what} does not exist in KMIP {version_label(s.version)}")
    return True


# ---- Every version --------------------------------------------------------------

SINCE_2_1 = (
    Operation.PING,
    Operation.PROCESS,
    Operation.QUERY_ASYNCHRONOUS_REQUESTS,
    Operation.SET_CONSTRAINTS,
    Operation.GET_CONSTRAINTS,
    Operation.SET_DEFAULTS,
)
SINCE_3_0 = (
    Operation.CREATE_CREDENTIAL,
    Operation.CREATE_GROUP,
    Operation.CREATE_USER,
    Operation.DEACTIVATE,
    Operation.DECAPSULATE,
    Operation.ENCAPSULATE,
    Operation.OBLITERATE,
)
OBJECT_TYPES_SINCE_3_0 = (
    ObjectType.USER,
    ObjectType.GROUP,
    ObjectType.PASSWORD_CREDENTIAL,
    ObjectType.DEVICE_CREDENTIAL,
    ObjectType.ONE_TIME_PASSWORD_CREDENTIAL,
    ObjectType.HASHED_PASSWORD_CREDENTIAL,
)


def operations_of_the_version(s: Session, argument: Any) -> bool:
    answer = query(s, "Query", [QueryFunction.QUERY_OPERATIONS])
    if answer is None:
        return False
    later: list[Operation] = []
    if s.version < Version.V2_1:
        later.extend(SINCE_2_1)
    if s.version < Version.V3_0:
        later.extend(SINCE_3_0)
    listed = answer.operations or ()
    wrong = [s.enum_name(Tag.OPERATION, one) for one in listed if one in later]
    s.note(f"{len(listed)} operations listed")
    return s.ensure(len(listed) > 0, "no operations") and s.ensure(
        not wrong,
        f"lists operations KMIP {version_label(s.version)} does not have: {', '.join(wrong)}",
    )


def object_types_of_the_version(s: Session, argument: Any) -> bool:
    answer = query(s, "Query", [QueryFunction.QUERY_OBJECTS])
    if answer is None:
        return False
    later = OBJECT_TYPES_SINCE_3_0 if s.version < Version.V3_0 else ()
    listed = answer.object_types or ()
    wrong = [s.enum_name(Tag.OBJECT_TYPE, one) for one in listed if one in later]
    s.note(f"{len(listed)} object types listed")
    return s.ensure(len(listed) > 0, "no object types") and s.ensure(
        not wrong,
        f"lists object types KMIP {version_label(s.version)} does not have: {', '.join(wrong)}",
    )


def attributes_of_the_version(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    answer = s.go("Get Attributes", GetAttributesRequest(unique_identifier=identifier))
    if answer is None:
        return False
    if answer.unread_attributes:
        unread = ", ".join(s.tag_label(item.tag) for item in answer.unread_attributes)
        s.note(f"could not be read: {unread}")
    count = len(answer.attributes)
    s.note(f"{count} attributes read")
    return s.ensure(count > 0, "Get Attributes returns no attribute")


def links_of_a_pair(s: Session, argument: Any) -> bool:
    pair = kit.create_key_pair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY)
    if pair is None:
        return False
    private, public = pair
    return expect_link(s, private, LinkType.PUBLIC_KEY_LINK, public) and expect_link(
        s, public, LinkType.PRIVATE_KEY_LINK, private
    )


def objects_of_a_group(s: Session, argument: Any) -> bool:
    if s.version >= Version.V3_0:
        created = create_group(s)
        if created is None:
            return False
        group = Item.reference(Tag.GROUP_LINK, created)
    else:
        group = Item.text(Tag.OBJECT_GROUP, s.new_name())
    members = []
    for _ in range(2):
        member = create_aes(s, 256, None, group)
        if member is None:
            return False
        members.append(member)
    outside = kit.create_aes(s, 256, CIPHER_USAGE)
    if outside is None:
        return False
    located = s.go("Locate", LocateRequest(attributes=Attributes(group)))
    if located is None:
        return False
    found = [str(one) for one in located.unique_identifiers or ()]
    return s.ensure(
        len(found) == 2 and all(one in found for one in members) and outside not in found,
        f"Locate (the group) found {len(found)} objects, not the 2 in it",
    )


def get_by_name(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Name Reference"):
        return False
    name = s.new_name()
    identifier = create_aes(s, 256, name, None)
    if identifier is None:
        return False
    got = s.go("Get", GetRequest(unique_identifier=Id.name(name)))
    if got is None:
        return False
    return s.ensure(
        got.unique_identifier == identifier,
        f"Get returned {got.unique_identifier} for the Name of {identifier}",
    )


def every_version(s: Session) -> None:
    # [versions/query-operations-only-operations]
    # The server says only operations that exist in the version of KMIP of the request.
    # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryOperations"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Query Operations: only operations of the version",
        "the answer in this version",
        "Query (Query Operations)",
        operations_of_the_version,
    )
    # [versions/query-objects-only-object-types]
    # The server says only types of object that exist in the version of KMIP of the request.
    # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryObjects"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Query Objects: only object types of the version",
        "the answer in this version",
        "Query (Query Objects)",
        object_types_of_the_version,
    )
    # The standard way, the library refuses an answer with an attribute the
    # version does not have, or has otherwise; the flexible way, it keeps
    # those apart and the check says which they are.
    # [versions/get-attributes-every-attribute-as]
    # Every attribute that the server gives of a key exists in the version of KMIP of the request,
    # and has the type that KMIP says.
    # KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Get Attributes: every attribute as the version defines it",
        "all those of a symmetric key",
        "Create (AES-256); Get Attributes with no Attribute Reference",
        attributes_of_the_version,
    )
    # [versions/links-link-2-0-2-1-an-attribute]
    # Each key of a pair says which is the other: with a Link in KMIP 2.x, and in 3.0 with an
    # attribute for each type of link.
    # KMIP: Link (4.31 in 2.0 and 2.1); Private Key Link (4.35.15 in 3.0); Public Key Link (4.35.16
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="Link"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Links: Link (2.0, 2.1), an attribute for each type (3.0)",
        "between the keys of a pair",
        "Create Key Pair (RSA-2048); Get Attributes of each key (its link to the other)",
        links_of_a_pair,
    )
    # [versions/groups-object-group-2-0-2-1-group-link-3]
    # Locate finds the two keys of a group and not the third: by an Object Group in KMIP 2.x, and in
    # 3.0 by a Group Link to a group that exists.
    # KMIP: Object Group (4.35 in 2.0 and 2.1); Group Link (4.35.7 in 3.0); Locate (6.1.27 in 2.0,
    # 6.1.28 in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <ObjectGroup type="TextString" value="$NAME_0"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        AREA,
        "Groups: Object Group (2.0, 2.1), Group Link (3.0)",
        "Locate finds the objects of a group",
        "Create two keys in a group and another outside (in 3.0, Create Group first); Locate "
        "(the group)",
        objects_of_a_group,
    )
    # [versions/unique-identifier-a-name-reference-3-0]
    # In KMIP 3.0 an object can be asked for by its Name in the place of its identifier: Get gives
    # that object.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="NameReference" value="$NAME_0"/>
    #   </RequestPayload>
    s.check(
        AREA,
        "Unique Identifier: a Name Reference (3.0)",
        "Get of an object by its Name",
        "Create (AES-256, Name); Get (Unique Identifier: a Name Reference)",
        get_by_name,
    )


# ---- Since KMIP 2.1 -------------------------------------------------------------


def pending_create(s: Session) -> tuple[str, bytes] | None:
    """Create with the Asynchronous Indicator Mandatory: the name of the key
    and the Asynchronous Correlation Value of the pending request."""
    client = s.client()
    if client is None:
        return None
    name = s.new_name()
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(name)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    )
    request = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    # An answer Operation Pending is what the check wants: it does not go
    # through Session.go().
    try:
        created = client.send(request, Call(asynchronous=AsynchronousIndicator.MANDATORY))
    except KmipError as error:
        if error.kind == Status.PENDING:
            return name, error.correlation_value
        if error.is_connection_failure:
            s.reconnect()
        s.fail_step("Create (asynchronous)", error)
        return None
    s.track(created.unique_identifier)
    s.fail_wrong(
        "the server performed the request synchronously, with no Asynchronous Correlation Value"
    )
    return None


def finish(s: Session, name: str, correlation: bytes) -> int | None:
    """Waits for a pending Create with Poll and tracks its key, found by its
    name, whatever Poll says. The last answer must be that of the Create
    (KMIP 2.1 §6.1.38), with the same key. Gives how many times Poll said it
    was still pending."""
    pending = 0
    unfinished = False
    created: tuple[int, str] | None = None
    while (client := s.client()) is not None:
        try:
            fields = (
                client.send(PollRequest(asynchronous_correlation_value=correlation)).fields or ()
            )
            made = kit.items_get(fields, Tag.OBJECT_TYPE)
            object_type = made.get_enumeration() if made is not None else None
            identifier = kit.item_text(kit.items_get(fields, Tag.UNIQUE_IDENTIFIER))
            if object_type is not None and identifier is not None:
                created = object_type, identifier
            else:
                s.fail_library(
                    "Poll",
                    "the response is not that of the Create: it has no Object Type or no "
                    "Unique Identifier",
                )
            break
        except KmipError as error:
            if error.kind != Status.PENDING or pending >= 20:
                unfinished = error.kind == Status.PENDING
                if error.is_connection_failure:
                    s.reconnect()
                s.fail_step("Poll", error)
                break
        pending += 1
        time.sleep(0.25)
    found = s.go("Locate", LocateRequest(attributes=Attributes().add_name(name)))
    if unfinished or found is None:
        # The key may be there, or be made later: it is reported as left
        # behind, by its name.
        s.leave(name)
    if found is None:
        return None
    identifiers = found.unique_identifiers or ()
    own = kit.track_named(s, [str(one) for one in identifiers], name)
    if created is None or not s.ensure(
        len(identifiers) == 1,
        f"Poll ended, and Locate finds {len(identifiers)} keys with the Name",
    ):
        return None
    object_type, identifier = created
    if not s.ensure(
        object_type == ObjectType.SYMMETRIC_KEY and identifier == identifiers[0],
        f"Poll answers with the {s.enum_name(Tag.OBJECT_TYPE, object_type)} {identifier}, and "
        f"the key created is {identifiers[0]}",
    ):
        return None
    if not s.ensure(
        identifier in own,
        "Get Attributes does not give the key that Poll answers with the Name it was created with",
    ):
        return None
    return pending


def pending_create_is_listed(s: Session, argument: Any) -> bool:
    if not since(s, Version.V2_1, "Query Asynchronous Requests"):
        return False
    made = pending_create(s)
    if made is None:
        return False
    name, correlation = made
    wanted = Item.structure(
        Tag.ASYNCHRONOUS_CORRELATION_VALUES,
        Item.bytes(Tag.ASYNCHRONOUS_CORRELATION_VALUE, correlation),
    )
    listed = s.go(
        "Query Asynchronous Requests",
        QueryAsynchronousRequestsRequest(asynchronous_correlation_values=wanted),
    )
    # The Create is finished whatever happened, and a failure there counts
    # before that of the query.
    failure = s.set_aside()
    if finish(s, name, correlation) is None:
        return False
    if not s.put_back(failure) or listed is None:
        return False
    requests = listed.asynchronous_requests or ()
    found = next(
        (
            one
            for one in requests
            if kit.child_bytes(one, Tag.ASYNCHRONOUS_CORRELATION_VALUE) == correlation
        ),
        None,
    )
    return s.ensure(
        kit.child_enumeration(found, Tag.OPERATION) == Operation.CREATE,
        f"{len(requests)} requests are listed, none of them the pending Create",
    )


def process_pending_create(s: Session, argument: Any) -> bool:
    if not since(s, Version.V2_1, "Process"):
        return False
    made = pending_create(s)
    if made is None:
        return False
    name, correlation = made
    s.go("Process", ProcessRequest(asynchronous_correlation_value=correlation))
    # As above: a failure to finish counts first.
    failure = s.set_aside()
    pending = finish(s, name, correlation)
    if pending is None or not s.put_back(failure):
        return False
    return s.ensure(pending == 0, "Poll answers Operation Pending after Process")


def defaults_are_returned(s: Session, argument: Any) -> bool:
    length = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
    defaults = Item.structure(
        Tag.DEFAULTS_INFORMATION,
        Item.structure(
            Tag.OBJECT_DEFAULTS,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
            Item.structure(Tag.ATTRIBUTES, length),
        ),
    )
    answer = keeping_defaults(
        s,
        lambda: (
            query(s, "Query", [QueryFunction.QUERY_DEFAULTS_INFORMATION])
            if set_defaults(s, "Set Defaults", defaults)
            else None
        ),
    )
    if answer is None:
        return False
    information = answer.defaults_information
    found = False
    for one in information.children(Tag.OBJECT_DEFAULTS) if information is not None else ():
        attributes = one.child(Tag.ATTRIBUTES)
        several = one.child(Tag.OBJECT_TYPES)
        types = one.children(Tag.OBJECT_TYPE)
        types += several.children(Tag.OBJECT_TYPE) if several is not None else []
        found = found or (
            any(of.get_enumeration() == ObjectType.SYMMETRIC_KEY for of in types)
            and attributes is not None
            and kit.items_contain(list(attributes), length)
        )
    return s.ensure(found, "Query Defaults Information does not return the default that was set")


def replaced_key_is_not_the_latest(s: Session, argument: Any) -> bool:
    if not since(s, Version.V2_1, "Rotate Latest"):
        return False
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    replacement = kit.re_key(s, identifier)
    if replacement is None:
        return False
    found = kit.attribute(s, identifier, Tag.ROTATE_LATEST)
    if isinstance(found, kit.Failed):
        return False
    if found is not None:
        s.note("the replaced key has the attribute")
    else:
        s.note("the replaced key has no Rotate Latest")
    if not s.ensure(
        found is None or found.get_boolean() is not True,
        "Rotate Latest is true on a key that has a replacement",
    ):
        return False
    # A server without the attribute does not say which is the latest.
    latest = kit.attribute(s, replacement, Tag.ROTATE_LATEST)
    if isinstance(latest, kit.Failed):
        return False
    return s.ensure(
        latest is not None and latest.get_boolean() is True,
        "Rotate Latest is not true on the replacement either",
    )


def since_2_1(s: Session) -> None:
    # [operations/query-asynchronous-requests/a-pending-create-is-listed]
    # A Create that the server left for later is in its list, by the value it gave, and Poll gives
    # its answer.
    # KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0); Poll (6.1.36 in 2.0, 6.1.38
    # in 2.1, 6.1.45 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        OP,
        "Query Asynchronous Requests",
        "a pending Create is listed",
        "Create (Asynchronous Indicator Mandatory); Query Asynchronous Requests (its "
        "Asynchronous Correlation Value); Poll, whose answer must be that of the Create",
        pending_create_is_listed,
    )
    # [operations/process/a-pending-create]
    # A Create that the server left for later is done when Process asks for it: Poll gives its
    # answer at once.
    # KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <AsynchronousIndicator type="Enumeration" value="Mandatory"/>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        OP,
        "Process",
        "a pending Create",
        "Create (Asynchronous Indicator Mandatory); Process; Poll, whose answer must be "
        "that of the Create, and not Operation Pending",
        process_pending_create,
    )
    # [operations/set-defaults/query-defaults-information-returns]
    # Query says the default that was set, and after the check those of before. Only with
    # --server-settings: it changes what every client gets.
    # KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47
    # in 3.0); Defaults Information (7.7 in 2.0, 7.11 in 2.1, 7.12 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SetDefaults"/>
    #   <RequestPayload>
    #     <DefaultsInformation>
    #       <ObjectDefaults>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicLength type="Integer" value="256"/>
    #         </Attributes>
    #       </ObjectDefaults>
    #     </DefaultsInformation>
    #   </RequestPayload>
    s.check(
        OP,
        "Set Defaults",
        "Query Defaults Information returns them",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
        "Cryptographic Length 256); Query (Query Defaults Information); Set Defaults (those of "
        "before, or none); Query (Query Defaults Information)",
        defaults_are_returned,
        needs=OF_THE_SERVER,
    )
    # [attributes/rotate-latest]
    # After a Re-key, Rotate Latest is true on the new key and not on the one it takes the place of.
    # KMIP: Rotate Latest (4.52 in 2.1, 4.58 in 3.0); Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="RotateLatest"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Rotate Latest",
        "not true on the key that was replaced",
        "Create (AES-256); Activate; Re-key; Get Attributes (Rotate Latest) of each key",
        replaced_key_is_not_the_latest,
    )


# ---- KMIP 3.0: Deactivate, Obliterate -------------------------------------------


def query_credential_information(s: Session, argument: Any) -> bool:
    return (
        since(s, Version.V3_0, "Query Credential Information")
        and query(s, "Query", [QueryFunction.QUERY_CREDENTIAL_INFORMATION]) is not None
    )


def deactivate_active(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Deactivate"):
        return False
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    if s.go("Deactivate", DeactivateRequest(unique_identifier=identifier)) is None:
        return False
    return kit.expect_state(s, identifier, State.DEACTIVATED)


def deactivation_reason_is_kept(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Deactivation Reason"):
        return False
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    reason = Item.structure(
        Tag.DEACTIVATION_REASON,
        Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.USAGE_LIMIT),
        Item.text(Tag.DEACTIVATION_MESSAGE, "kmipkit interoperability test"),
    )
    request = DeactivateRequest(unique_identifier=identifier, deactivation_reason=reason)
    if s.go("Deactivate", request) is None:
        return False
    found = kit.attribute(s, identifier, Tag.DEACTIVATION_REASON)
    if isinstance(found, kit.Failed):
        return False
    code = kit.child_enumeration(found, Tag.DEACTIVATION_REASON_CODE)
    return s.ensure(
        code == DeactivationReasonCode.USAGE_LIMIT,
        "Get Attributes does not return the Deactivation Reason that was given",
    )


def obliterate_pre_active(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Obliterate"):
        return False
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    if s.go("Obliterate", ObliterateRequest(unique_identifier=identifier)) is None:
        return False
    if not isinstance(kit.attribute(s, identifier, Tag.STATE), kit.Failed):
        return s.fail_wrong("Get Attributes still answers for the object after Obliterate")
    if not s.was_refused():
        return False
    # The refusal is what the check expects.
    reason = s.refusal_reason()
    s.forgive()
    s.note(f"Get Attributes after Obliterate: {reason}")
    return s.ensure(
        reason in ("Object Not Found", "Item Not Found"),
        f"the object is refused with {reason}, not as one that is not there",
    )


def retirement(s: Session) -> None:
    # [operations/query/query-credential-information]
    # The server says which credentials it takes.
    # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Credential Information (7.9 in
    # 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryCredentialInformation"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Query",
        "Query Credential Information",
        "Query with Query Credential Information",
        query_credential_information,
    )
    # [operations/deactivate/an-active-key]
    # An Active key is Deactivated after it, with no reason given.
    # KMIP: Deactivate (6.1.14 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Deactivate"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Deactivate",
        "an Active key",
        "Create; Activate; Deactivate with no Deactivation Reason; Get Attributes (State)",
        deactivate_active,
    )
    # [attributes/deactivation-reason]
    # The key keeps the reason that the Deactivate gave.
    # KMIP: Deactivation Reason (4.21 in 3.0); Deactivate (6.1.14 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Deactivate"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <DeactivationReason>
    #       <DeactivationReasonCode type="Enumeration" value="UsageLimit"/>
    #       <DeactivationMessage type="TextString" value="kmipkit interoperability test"/>
    #     </DeactivationReason>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Deactivation Reason",
        "set by the server: the one Deactivate gave",
        "Create; Activate; Deactivate (Deactivation Reason: Usage Limit); Get Attributes "
        "(Deactivation Reason)",
        deactivation_reason_is_kept,
    )
    # [operations/obliterate/a-pre-active-key]
    # After it nothing is left of the key: Get Attributes does not find it, as it finds the record
    # of one that was destroyed.
    # KMIP: Obliterate (6.1.41 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Obliterate"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Obliterate",
        "a Pre-Active key",
        "Create; Obliterate; Get Attributes (State), which must not find the object",
        obliterate_pre_active,
    )


# ---- KMIP 3.0: credentials, users, groups ---------------------------------------


def create_credential(s: Session, credential_type: int, credential: Item) -> str | None:
    """Create Credential."""
    created = s.go(
        "Create Credential",
        CreateCredentialRequest(credential_type=credential_type, credential=credential),
    )
    if created is None:
        return None
    s.track_system(created.unique_identifier)
    return str(created.unique_identifier)


def create_password(s: Session) -> str | None:
    """Create Credential: a password nobody else has, of no use after the
    check."""
    return create_credential(
        s,
        CredentialType.PASSWORD,
        Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, s.new_name())),
    )


def create_group(s: Session) -> str | None:
    """Create Group, with a name."""
    attributes = Attributes().add_name(s.new_name())
    created = s.go("Create Group", CreateGroupRequest(attributes=attributes))
    if created is None:
        return None
    s.track_system(created.unique_identifier)
    return str(created.unique_identifier)


def create_user(s: Session, credential: str) -> str | None:
    """Create User, with a name and this credential."""
    link = Item.reference(Tag.CREDENTIAL_LINK, credential)
    attributes = Attributes().add_name(s.new_name()).add_item(link)
    created = s.go("Create User", CreateUserRequest(attributes=attributes))
    if created is None:
        return None
    s.track_system(created.unique_identifier)
    return str(created.unique_identifier)


def expect_type(s: Session, identifier: str, expected: int) -> bool:
    """Fails unless the Object Type of `identifier` is `expected`."""
    found = kit.attribute(s, identifier, Tag.OBJECT_TYPE)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(
        found is not None and found.get_enumeration() == expected,
        f"the Object Type is not {s.enum_name(Tag.OBJECT_TYPE, expected)}",
    )


@dataclass(frozen=True)
class Credential:
    """One kind of credential, and how to build one."""

    row: str
    variant: str
    credential_type: int
    object_type: int
    build: Callable[[], Item]


def password_credential() -> Item:
    # Not a credential of anybody: the server destroys it with the check.
    return Item.structure(
        Tag.PASSWORD_CREDENTIAL,
        Item.text(Tag.PASSWORD, "kmipkit-interop-password"),  # NOSONAR
    )


def device_credential() -> Item:
    return Item.structure(
        Tag.DEVICE_CREDENTIAL,
        Item.text(Tag.DEVICE_SERIAL_NUMBER, "kmipkit-interop-serial"),
        Item.text(Tag.DEVICE_IDENTIFIER, "kmipkit-interop-device"),
        Item.text(Tag.NETWORK_IDENTIFIER, "kmipkit-interop-network"),
        Item.text(Tag.MACHINE_IDENTIFIER, "kmipkit-interop-machine"),
        Item.text(Tag.MEDIA_IDENTIFIER, "kmipkit-interop-media"),
    )


def otp_credential() -> Item:
    return Item.structure(
        Tag.OTP_CREDENTIAL,
        Item.enumeration(Tag.OTP_ALGORITHM, OtpAlgorithm.TOTP),
        Item.enumeration(Tag.OTP_DIGEST, CryptographicAlgorithm.HMAC_SHA1),
        Item.text(Tag.OTP_SERIAL, "kmipkit-interop-otp"),
        Item.bytes(Tag.OTP_SEED, kit.kit_bytes(40, 20)),
        Item.interval(Tag.OTP_INTERVAL, 30),
        Item.integer(Tag.OTP_DIGITS, 6),
    )


def hashed_password_credential() -> Item:
    return Item.structure(
        Tag.HASHED_PASSWORD_CREDENTIAL,
        Item.enumeration(Tag.HASHING_ALGORITHM, HashingAlgorithm.SHA_256),
        Item.bytes(Tag.HASHED_USERNAME_PASSWORD, kit.kit_bytes(41, 32)),
        Item.bytes(Tag.HASHED_PASSWORD_USERNAME, kit.kit_bytes(42, 32)),
    )


CREDENTIALS = (
    Credential(
        "Password Credential",
        "a password",
        CredentialType.PASSWORD,
        ObjectType.PASSWORD_CREDENTIAL,
        password_credential,
    ),
    Credential(
        "Device Credential",
        "a device",
        CredentialType.DEVICE,
        ObjectType.DEVICE_CREDENTIAL,
        device_credential,
    ),
    Credential(
        "One Time Password Credential",
        "a one time password (TOTP)",
        CredentialType.ONE_TIME_PASSWORD,
        ObjectType.ONE_TIME_PASSWORD_CREDENTIAL,
        otp_credential,
    ),
    Credential(
        "Hashed Password Credential",
        "a hashed password",
        CredentialType.HASHED_PASSWORD,
        ObjectType.HASHED_PASSWORD_CREDENTIAL,
        hashed_password_credential,
    ),
)


def create_one_credential(s: Session, credential: Credential) -> bool:
    if not since(s, Version.V3_0, "Create Credential"):
        return False
    identifier = create_credential(s, credential.credential_type, credential.build())
    return identifier is not None and expect_type(s, identifier, credential.object_type)


def create_certificate_credential(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Create Credential"):
        return False
    der = local.ok(s, local.certificate(local.rsa_key(), "kmipkit-interop-user"))
    if der is None:
        return False
    certificate = Item.structure(
        Tag.CERTIFICATE,
        Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        Item.bytes(Tag.CERTIFICATE_VALUE, der),
    )
    identifier = create_credential(s, CredentialType.CERTIFICATE, certificate)
    return identifier is not None and expect_type(s, identifier, ObjectType.CERTIFICATE)


def credentials(s: Session) -> None:
    for credential in CREDENTIALS:
        # [operations/create-credential/a-value]
        # The server makes the credential, which is an object of that type.
        # It makes 8 checks: Create Credential: a password | Password Credential: a password |
        # Create Credential: a device | Device Credential: a device | and more.
        # KMIP: Create Credential (6.1.9 in 3.0).
        # It sends, in KMIP 3.0, for Create Credential: a password (in the others change
        # CredentialType, DeviceCredential, DeviceIdentifier, DeviceSerialNumber,
        # HashedPasswordCredential and more):
        #   <Operation type="Enumeration" value="CreateCredential"/>
        #   <RequestPayload>
        #     <CredentialType type="Enumeration" value="Password"/>
        #     <Attributes/>
        #     <PasswordCredential>
        #       <Password type="TextString" value="kmipkit-interop-password"/>
        #     </PasswordCredential>
        #   </RequestPayload>
        s.check(
            OP,
            "Create Credential",
            credential.variant,
            f"Create Credential ({credential.row}); Get Attributes (Object Type)",
            create_one_credential,
            credential,
        )
        s.also(Area.OBJECT_TYPE, credential.row)
    # [operations/create-credential/a-certificate]
    # The server makes a credential of a certificate, which is an object.
    # KMIP: Create Credential (6.1.9 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="CreateCredential"/>
    #   <RequestPayload>
    #     <CredentialType type="Enumeration" value="Certificate"/>
    #     <Attributes/>
    #     <Certificate>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <CertificateValue type="ByteString" value="(bytes)"/>
    #     </Certificate>
    #   </RequestPayload>
    s.check(
        OP,
        "Create Credential",
        "a certificate",
        "Create Credential (Certificate: X.509); Get Attributes (Object Type)",
        create_certificate_credential,
    )


def user_with_password(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Create User"):
        return False
    credential = create_password(s)
    user = create_user(s, credential) if credential is not None else None
    return user is not None and expect_type(s, user, ObjectType.USER)


def credential_link_is_kept(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Credential Link"):
        return False
    credential = create_password(s)
    user = create_user(s, credential) if credential is not None else None
    if user is None:
        return False
    found = kit.attribute(s, user, Tag.CREDENTIAL_LINK)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(
        found is not None and found.get_text() == credential,
        "Get Attributes does not return the link to the credential",
    )


def group_with_name(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Create Group"):
        return False
    group = create_group(s)
    return group is not None and expect_type(s, group, ObjectType.GROUP)


def group_link_is_kept(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Group Link"):
        return False
    group = create_group(s)
    if group is None:
        return False
    key = create_aes(s, 256, None, Item.reference(Tag.GROUP_LINK, group))
    if key is None:
        return False
    found = kit.attribute(s, key, Tag.GROUP_LINK)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(
        found is not None and found.get_text() == group,
        "Get Attributes does not return the link to the group",
    )


def users_and_groups(s: Session) -> None:
    # [operations/create-user/with-a-password]
    # The server makes a user with that credential, which is an object of the type User.
    # It makes 2 checks: Create User | User.
    # KMIP: Create User (6.1.13 in 3.0).
    # It sends, in KMIP 3.0, for Create User:
    #   <Operation type="Enumeration" value="CreateUser"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name type="TextString" value="$NAME_0"/>
    #       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Create User",
        "with a password",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
        "Attributes (Object Type)",
        user_with_password,
    )
    s.also(Area.OBJECT_TYPE, "User")
    # [attributes/credential-link]
    # A user has the link to the credential it was made with.
    # KMIP: Create User (6.1.13 in 3.0); Credential Link (4.35.4 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="CreateUser"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name type="TextString" value="$NAME_0"/>
    #       <CredentialLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Credential Link",
        "set by the client when a user is created",
        "Create Credential (Password Credential); Create User (Name, Credential Link); Get "
        "Attributes (Credential Link)",
        credential_link_is_kept,
    )
    # [operations/create-group/with-a-name]
    # The server makes a group, which is an object of the type Group.
    # It makes 2 checks: Create Group | Group.
    # KMIP: Create Group (6.1.10 in 3.0).
    # It sends, in KMIP 3.0, for Create Group:
    #   <Operation type="Enumeration" value="CreateGroup"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name type="TextString" value="$NAME_0"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Create Group",
        "with a Name",
        "Create Group (Name); Get Attributes (Object Type)",
        group_with_name,
    )
    s.also(Area.OBJECT_TYPE, "Group")
    # [attributes/group-link]
    # A key has the link to the group it was made in.
    # KMIP: Group Link (4.35.7 in 3.0); Create Group (6.1.10 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <GroupLink type="Reference" value="$UNIQUE_IDENTIFIER_0"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Group Link",
        "set by the client when a key is created",
        "Create Group (Name); Create (AES-256, Group Link); Get Attributes (Group Link)",
        group_link_is_kept,
    )


# ---- KMIP 3.0: attributes -------------------------------------------------------


def expect_count(s: Session, identifier: str, tag: int, expected: int) -> bool:
    """Fails unless the counter `tag` of `identifier` is `expected`."""
    found = kit.attribute(s, identifier, tag)
    if isinstance(found, kit.Failed):
        return False
    count = found.get_long_integer() if found is not None else None
    if count is None:
        return s.fail_wrong("Get Attributes does not return the attribute, which a key always has")
    return s.ensure(count == expected, f"the count is {count}, expected {expected}")


def pkcs1() -> Item:
    """The parameters of RSA PKCS#1 v1.5 with SHA-256."""
    return kit.padded(
        CryptographicAlgorithm.RSA, PaddingMethod.PKCS1_V1_5, HashingAlgorithm.SHA_256
    )


def rsa_pair(s: Session) -> tuple[str, str] | None:
    """An RSA-2048 key pair, active."""
    return kit.key_pair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY)


def sign(s: Session, private: str, data: bytes, parameters: Item) -> bytes | None:
    """Sign: the signature."""
    answer = s.go(
        "Sign",
        SignRequest(unique_identifier=private, cryptographic_parameters=parameters, data=data),
    )
    if answer is None:
        return None
    if answer.signature_data is None:
        s.fail_wrong("no Signature Data")
    return answer.signature_data


def signature_verify(
    s: Session, step: str, public: str, data: bytes, signature: bytes, parameters: Item
) -> int | None:
    """Signature Verify: the Validity Indicator."""
    request = SignatureVerifyRequest(
        unique_identifier=public,
        cryptographic_parameters=parameters,
        data=data,
        signature_data=signature,
    )
    answer = s.go(step, request)
    return answer.validity_indicator if answer is not None else None


def object_class_is_user(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Object Class"):
        return False
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    found = kit.attribute(s, identifier, Tag.OBJECT_CLASS)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(
        found is not None and found.get_enumeration() == ObjectClass.USER,
        "the Object Class is not User",
    )


def encrypt_is_counted(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Encrypt Counter"):
        return False
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None or not expect_count(s, identifier, Tag.ENCRYPT_COUNTER, 0):
        return False
    for nonce, count in ((46, 1), (47, 2)):
        request = EncryptRequest(
            unique_identifier=identifier,
            cryptographic_parameters=gcm(),
            data=kit.kit_bytes(43, 16),
            iv_counter_nonce=kit.kit_bytes(nonce, 12),
        )
        if s.go("Encrypt", request) is None or not expect_count(
            s, identifier, Tag.ENCRYPT_COUNTER, count
        ):
            return False
    return True


def decrypt_counter_starts_at_0(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Decrypt Counter"):
        return False
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    return identifier is not None and expect_count(s, identifier, Tag.DECRYPT_COUNTER, 0)


def sign_is_counted(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Sign Counter"):
        return False
    pair = rsa_pair(s)
    if pair is None or not expect_count(s, pair[0], Tag.SIGN_COUNTER, 0):
        return False
    if sign(s, pair[0], kit.kit_bytes(44, 32), pkcs1()) is None:
        return False
    return expect_count(s, pair[0], Tag.SIGN_COUNTER, 1)


def signature_verify_is_counted(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Signature Verify Counter"):
        return False
    pair = rsa_pair(s)
    if pair is None:
        return False
    private, public = pair
    data = kit.kit_bytes(44, 32)
    signature = sign(s, private, data, pkcs1())
    if signature is None or not expect_count(s, public, Tag.SIGNATURE_VERIFY_COUNTER, 0):
        return False
    validity = signature_verify(s, "Signature Verify", public, data, signature, pkcs1())
    if validity is None or not s.ensure(
        validity == ValidityIndicator.VALID, f"the signature is {validity_text(validity)}"
    ):
        return False
    return expect_count(s, public, Tag.SIGNATURE_VERIFY_COUNTER, 1)


def certify_counter_starts_at_0(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Certify Counter"):
        return False
    # KMIP 3.0, 4.13.1: of a Public Key or a Certificate Request.
    pair = kit.create_key_pair(s, CryptographicAlgorithm.RSA, 2048, 0, SIGN, VERIFY)
    return pair is not None and expect_count(s, pair[1], Tag.CERTIFY_COUNTER, 0)


def security_category_of_ml_dsa(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "NIST Security Category"):
        return False
    # The client says it: KMIP 3.0, 4.39 lets a server that was not told have
    # none.
    pair = s.go(
        "Create Key Pair",
        CreateKeyPairRequest(
            common_attributes=Attributes().add_enumeration(
                Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.ML_DSA_65
            ),
            private_key_attributes=Attributes()
            .add_name(s.new_name())
            .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, SIGN)
            .add_integer(Tag.NIST_SECURITY_CATEGORY, 3),
            public_key_attributes=Attributes()
            .add_name(s.new_name())
            .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, VERIFY),
        ),
    )
    if pair is None:
        return False
    s.track(pair.public_key_unique_identifier)
    s.track(pair.private_key_unique_identifier)
    private = str(pair.private_key_unique_identifier)
    found = kit.attribute(s, private, Tag.NIST_SECURITY_CATEGORY)
    if isinstance(found, kit.Failed):
        return False
    category = found.get_integer() if found is not None else None
    came = "None" if category is None else f"Some(NistSecurityCategory({category}))"
    return s.ensure(category == 3, f"Get Attributes returns {came}, not the category 3")


def attributes(s: Session) -> None:
    # [attributes/object-class]
    # A key made without an Object Class is of the class User.
    # KMIP: Object Class (4.40 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="ObjectClass"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Object Class",
        "User, for a key created without it",
        "Create (AES-256); Get Attributes (Object Class)",
        object_class_is_user,
    )
    # [attributes/encrypt-counter]
    # The count is 0 for a new key, and goes up by one with each Encrypt.
    # KMIP: Encrypt Counter (4.13.3 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="EncryptCounter"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Encrypt Counter",
        "goes up with each Encrypt",
        "Create (AES-256); Activate; Encrypt (AES, GCM, IV/Counter/Nonce: 12 bytes) twice; Get "
        "Attributes (Encrypt Counter) before and after each: 0, 1, 2",
        encrypt_is_counted,
    )
    # [attributes/decrypt-counter]
    # The count is 0 for a key that decrypted nothing.
    # KMIP: Decrypt Counter (4.13.2 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="DecryptCounter"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Decrypt Counter",
        "0 for a key never used",
        "Create (AES-256); Get Attributes (Decrypt Counter)",
        decrypt_counter_starts_at_0,
    )
    # [attributes/sign-counter]
    # The count is 0 for a new key, and 1 after a Sign.
    # KMIP: Sign Counter (4.13.4 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="SignCounter"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Sign Counter",
        "goes up with each Sign",
        "Create Key Pair (RSA-2048); Activate; Sign once; Get Attributes (Sign Counter) before "
        "and after: 0, 1",
        sign_is_counted,
    )
    # [attributes/signature-verify-counter]
    # The count is 0 for a new key, and 1 after a Signature Verify.
    # KMIP: Signature Verify Counter (4.13.5 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="SignatureVerifyCounter"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Signature Verify Counter",
        "goes up with each Signature Verify",
        "Create Key Pair (RSA-2048); Activate; Sign; Signature Verify once (Valid); Get "
        "Attributes (Signature Verify Counter) before and after: 0, 1",
        signature_verify_is_counted,
    )
    # [attributes/certify-counter]
    # The count is 0 for a key that certified nothing.
    # KMIP: Certify Counter (4.13.1 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="CertifyCounter"/>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "Certify Counter",
        "0 for a key never used",
        "Create Key Pair (RSA-2048); Get Attributes (Certify Counter) of the public key",
        certify_counter_starts_at_0,
    )
    # [attributes/nist-security-category]
    # An ML-DSA-65 key says that it is of category 3, as it was made.
    # KMIP: NIST Security Category (4.39 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    #     </CommonAttributes>
    #     <PrivateKeyAttributes>
    #       <Name type="TextString" value="$NAME_0"/>
    #       <CryptographicUsageMask type="Integer" value="Sign"/>
    #       <NISTSecurityCategory type="Integer" value="3"/>
    #     </PrivateKeyAttributes>
    #     <PublicKeyAttributes>
    #       <Name type="TextString" value="$NAME_1"/>
    #       <CryptographicUsageMask type="Integer" value="Verify"/>
    #     </PublicKeyAttributes>
    #   </RequestPayload>
    s.check(
        Area.ATTRIBUTE,
        "NIST Security Category",
        "3, for ML-DSA-65",
        "Create Key Pair (ML-DSA-65, NIST Security Category 3 for the private key); Get Attributes "
        "(NIST Security Category) of the private key",
        security_category_of_ml_dsa,
    )


# ---- KMIP 3.0: key encapsulation and post-quantum keys --------------------------


@dataclass(frozen=True)
class Mechanism:
    """One way of encapsulating a key: the key pair, the KEM Algorithm and the
    bytes sent to the peer."""

    variant: str
    algorithm: int
    bits: int
    kem: int
    length: int


# The bytes each mechanism sends are fixed: FIPS 203, table 3, and the RSA
# modulus (SP 800-56B, 7.2.1.2).
MECHANISMS = (
    Mechanism("ML-KEM-768", CryptographicAlgorithm.ML_KEM_768, 0, KemAlgorithm.MLKEM, 1088),
    Mechanism("RSA-2048, RSASVE", CryptographicAlgorithm.RSA, 2048, KemAlgorithm.RSASVE, 256),
)


def shared_secret(s: Session, identifier: str, kem: int) -> bytes | None:
    """The secret an encapsulation made: 32 bytes for ML-KEM (FIPS 203); what
    RSASVE gives, KMIP does not say how long."""
    secret = kit.bytes_of(s, identifier, ObjectType.SECRET_DATA)
    if secret is None:
        return None
    right = len(secret) == 32 if kem == KemAlgorithm.MLKEM else len(secret) > 0
    return secret if s.ensure(right, f"a secret of {len(secret)} bytes") else None


def kem_pair(s: Session, algorithm: int, bits: int) -> tuple[str, str] | None:
    """Create Key Pair and Activate, for key encapsulation."""
    return kit.key_pair(s, algorithm, bits, 0, *kit.KEM_USAGE)


def kem_parameters(kem: int) -> Item:
    return kit.make_parameters(kit.CryptoParameters(kem_algorithm=kem))


def encapsulate(s: Session, public: str, kem: int) -> tuple[str, bytes] | None:
    """Encapsulate: the new secret and what is sent to the peer."""
    answer = s.go(
        "Encapsulate",
        EncapsulateRequest(unique_identifier=public, cryptographic_parameters=kem_parameters(kem)),
    )
    if answer is None:
        return None
    s.track(answer.unique_identifier)
    return str(answer.unique_identifier), answer.data


def encapsulate_new_secret(s: Session, mechanism: Mechanism) -> bool:
    if not since(s, Version.V3_0, "Encapsulate"):
        return False
    pair = kem_pair(s, mechanism.algorithm, mechanism.bits)
    if pair is None:
        return False
    made = encapsulate(s, pair[1], mechanism.kem)
    if made is None:
        return False
    identifier, data = made
    s.note(f"{len(data)} bytes encapsulated")
    if not s.ensure(
        len(data) == mechanism.length,
        f"{len(data)} bytes of Data, expected {mechanism.length}",
    ):
        return False
    return shared_secret(s, identifier, mechanism.kem) is not None


def decapsulate_the_same_secret(s: Session, mechanism: Mechanism) -> bool:
    if not since(s, Version.V3_0, "Decapsulate"):
        return False
    pair = kem_pair(s, mechanism.algorithm, mechanism.bits)
    if pair is None:
        return False
    return decapsulates(s, *pair, mechanism.kem)


def decapsulates(s: Session, private: str, public: str, kem: int) -> bool:
    """Encapsulate and Decapsulate with the keys of a pair: the same secret."""
    made = encapsulate(s, public, kem)
    if made is None:
        return False
    identifier, data = made
    answer = s.go(
        "Decapsulate",
        DecapsulateRequest(
            unique_identifier=private,
            cryptographic_parameters=kem_parameters(kem),
            data=data,
        ),
    )
    if answer is None:
        return False
    s.track(answer.unique_identifier)
    recovered = str(answer.unique_identifier)
    if not s.ensure(
        identifier != recovered, "Decapsulate answers with the object Encapsulate made"
    ):
        return False
    sent = shared_secret(s, identifier, kem)
    if sent is None:
        return False
    received = shared_secret(s, recovered, kem)
    return received is not None and s.ensure(
        sent == received, "Decapsulate recovers another secret than Encapsulate made"
    )


# The bytes of a SubjectPublicKeyInfo of these before the key.
PUBLIC_HEADER = 22


@dataclass(frozen=True)
class Known:
    """A key pair that everybody has, for Register
    (verifications/fixtures/post-quantum/README.md). FIPS 203 and 204 say how long the
    seed is."""

    name: str
    algorithm: CryptographicAlgorithm
    seed_length: int
    usage: tuple[int, int]

    def info(self, private: bool) -> bytes:
        """PKCS#8, with the seed and the key; or SubjectPublicKeyInfo."""
        return local.post_quantum(f"{self.name.lower()}.{'key' if private else 'pub'}.der")

    def seed(self) -> bytes:
        return self.info(True)[30 : 30 + self.seed_length]

    def key(self) -> bytes:
        return self.info(True)[30 + self.seed_length + 4 :]

    def bits(self, private: bool) -> int:
        """The sizes of FIPS 203 and 204, in bits."""
        return 8 * (len(self.key()) if private else len(self.info(False)) - PUBLIC_HEADER)

    def block(self, format_type: int, private: bool) -> Item:
        if format_type == KeyFormatType.SEED_PRIVATE_KEY:
            # KMIP 3.0, 3.4: with both, more servers take it.
            material = Item.structure(
                Tag.KEY_MATERIAL,
                Item.bytes(Tag.SEED, self.seed()),
                Item.bytes(Tag.KEY, self.key()),
            )
            return kit.make_transparent_block(
                format_type, material, self.algorithm, self.bits(private)
            )
        data = self.info(private)
        if format_type == KeyFormatType.RAW:
            data = data[PUBLIC_HEADER:]
        return kit.make_key_block(format_type, data, self.algorithm, self.bits(private))

    def is_in(self, block: Item, private: bool) -> bool:
        """Whether what came back is this key: a server may write it in another
        of the ways its format has, with the seed, the key or both."""
        material = kit.key_material(block)
        if material is None:
            return False
        if material.type == ItemType.BYTE_STRING:
            der = material.get_bytes() or b""
            if not private:
                return der == self.info(False)
            return self.seed() in der or self.key() in der
        seed, key = kit.child_bytes(material, Tag.SEED), kit.child_bytes(material, Tag.KEY)
        return seed in (None, self.seed()) and key in (None, self.key())


@dataclass(frozen=True)
class PostQuantumFormat:
    """A key of a post-quantum pair in a format of KMIP 3.0."""

    row: str
    known: Known
    private: bool
    format_type: int
    title: str


_KEM = Known("ML-KEM-768", CryptographicAlgorithm.ML_KEM_768, 64, kit.KEM_USAGE)
_DSA = Known("ML-DSA-65", CryptographicAlgorithm.ML_DSA_65, 32, (SIGN, VERIFY))
_F = KeyFormatType

POST_QUANTUM_FORMATS = (
    PostQuantumFormat(
        "ML-KEM Private Key: Seed Private Key", _KEM, True, _F.SEED_PRIVATE_KEY, "Seed Private Key"
    ),
    PostQuantumFormat("ML-KEM Private Key: PKCS#8", _KEM, True, _F.PKCS_8, "PKCS#8"),
    PostQuantumFormat("ML-KEM Public Key: X.509", _KEM, False, _F.X_509, "X.509"),
    PostQuantumFormat(
        "ML-DSA Private Key: Seed Private Key", _DSA, True, _F.SEED_PRIVATE_KEY, "Seed Private Key"
    ),
    PostQuantumFormat("ML-DSA Private Key: PKCS#8", _DSA, True, _F.PKCS_8, "PKCS#8"),
    PostQuantumFormat("ML-DSA Public Key: X.509", _DSA, False, _F.X_509, "X.509"),
)


def _expect_format(s: Session, block: Item, format_type: int) -> bool:
    came = kit.child_enumeration(block, Tag.KEY_FORMAT_TYPE)
    return s.ensure(
        came == format_type, f"the key came as {s.enum_name(Tag.KEY_FORMAT_TYPE, came)}"
    )


def _is_that_key(s: Session, block: Item, wanted: PostQuantumFormat) -> bool:
    """Whether a key block has a key of this kind: the Seed or the Key of a Seed
    Private Key, a PrivateKeyInfo of the algorithm, or its SubjectPublicKeyInfo."""
    material = kit.key_material(block)
    seeded = wanted.format_type == KeyFormatType.SEED_PRIVATE_KEY
    if seeded and material is not None and material.type == ItemType.STRUCTURE:
        seed = kit.child_bytes(material, Tag.SEED)
        return s.ensure(
            bool(kit.child_bytes(material, Tag.KEY))
            if seed is None
            else len(seed) == wanted.known.seed_length,
            "the Seed Private Key has neither a Seed as long as the standard says nor a Key",
        )
    der = kit.block_bytes(s, block)
    if der is None:
        return False
    start, length = SPKI[wanted.known.algorithm]
    if not wanted.private:
        return s.ensure(
            der.startswith(start) and len(der) == len(start) + length,
            "it is not a SubjectPublicKeyInfo of the algorithm",
        )
    # SEQUENCE, its length, the version, and the same AlgorithmIdentifier as in
    # the public key.
    return s.ensure(
        der.startswith(b"0") and start[4:17] in der[:28],
        "it is not a PrivateKeyInfo of the algorithm",
    )


def key_in_format(s: Session, wanted: PostQuantumFormat) -> bool:
    known = wanted.known
    if not since(s, Version.V3_0, known.name):
        return False
    pair = kit.key_pair(s, known.algorithm, 0, 0, *known.usage)
    if pair is None:
        return False
    block = kit.get_block(s, pair[0 if wanted.private else 1], wanted.format_type)
    return (
        block is not None
        and _expect_format(s, block, wanted.format_type)
        and _is_that_key(s, block, wanted)
    )


def register_known(s: Session, known: Known, format_type: int, private: bool) -> str | None:
    """Registers one key of a known pair, for what it is for."""
    tag = Tag.PRIVATE_KEY if private else Tag.PUBLIC_KEY
    return kit.register(
        s,
        kit.make_key(tag, known.block(format_type, private)),
        kit.key_attributes(known.algorithm, known.bits(private), known.usage[0 if private else 1]),
    )


def used(s: Session, known: Known, private: str) -> bool:
    """Uses a registered private key of a known pair with its public key, which
    is registered apart: only the right one fits."""
    public = register_known(s, known, KeyFormatType.X_509, False)
    if public is None and s.was_refused():
        s.forgive()
        public = register_known(s, known, KeyFormatType.RAW, False)
    if public is None or not kit.activate(s, private) or not kit.activate(s, public):
        return False
    if known is _KEM:
        return decapsulates(s, private, public, KemAlgorithm.MLKEM)
    return server_signature(s, private, public, None, False)


def registered_in_format(s: Session, wanted: PostQuantumFormat) -> bool:
    known = wanted.known
    if not since(s, Version.V3_0, known.name):
        return False
    identifier = register_known(s, known, wanted.format_type, wanted.private)
    if identifier is None:
        return False
    block = kit.get_block(s, identifier, wanted.format_type)
    if block is None:
        # What a server may do, and says nothing of the format: that it read
        # the key is told by using it.
        if not wanted.private or s.refusal_reason() != "Not Extractable":
            return False
        s.forgive()
        if not used(s, known, identifier):
            return False
        s.note("the key does not leave the server: proved by its use")
        return True
    return _expect_format(s, block, wanted.format_type) and s.ensure(
        known.is_in(block, wanted.private),
        "Get returned another key than the one registered",
    )


def sign_with_context(s: Session, argument: Any) -> bool:
    if not since(s, Version.V3_0, "Context String"):
        return False
    pair = kit.key_pair(s, CryptographicAlgorithm.ML_DSA_65, 0, 0, SIGN, VERIFY)
    if pair is None:
        return False
    private, public = pair

    def parameters(context: bytes) -> Item:
        return kit.make_parameters(
            kit.CryptoParameters(
                cryptographic_algorithm=CryptographicAlgorithm.ML_DSA_65, context_string=context
            )
        )

    data = kit.kit_bytes(45, 32)
    signature = sign(s, private, data, parameters(b"kmipkit"))
    if signature is None:
        return False
    same = signature_verify(s, "Signature Verify", public, data, signature, parameters(b"kmipkit"))
    if same is None:
        return False
    if not s.ensure(same == ValidityIndicator.VALID, f"the signature is {validity_text(same)}"):
        return False
    what = "Signature Verify (another Context String)"
    other = signature_verify(s, what, public, data, signature, parameters(b"another"))
    return expect_invalid(s, what, other is not None, other or 0)


def encapsulation(s: Session) -> None:
    for mechanism in MECHANISMS:
        # [operations/encapsulate/each-algorithm]
        # With a public key the server makes a new secret, which it keeps, and the data that give it
        # to who has the private one, with the length of that algorithm.
        # It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
        # KMIP: Encapsulate (6.1.22 in 3.0).
        # It sends, in KMIP 3.0, for RSA-2048, RSASVE:
        #   <Operation type="Enumeration" value="Encapsulate"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
        #     </CryptographicParameters>
        #   </RequestPayload>
        s.check(
            OP,
            "Encapsulate",
            mechanism.variant,
            f"Create Key Pair ({mechanism.variant}); Activate; Encapsulate with the public key "
            f"({mechanism.length} bytes of Data); Get the new Secret Data",
            encapsulate_new_secret,
            mechanism,
        )
        # [operations/decapsulate/each-algorithm]
        # From the data of an Encapsulate, the private key gives the same secret, in another object.
        # It makes 2 checks: ML-KEM-768 | RSA-2048, RSASVE.
        # KMIP: Decapsulate (6.1.15 in 3.0); Encapsulate (6.1.22 in 3.0).
        # It sends, in KMIP 3.0, for RSA-2048, RSASVE:
        #   <Operation type="Enumeration" value="Decapsulate"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        #     <CryptographicParameters>
        #       <KEMAlgorithm type="Enumeration" value="RSASVE"/>
        #     </CryptographicParameters>
        #     <Data type="ByteString" value="(32 bytes)"/>
        #   </RequestPayload>
        s.check(
            OP,
            "Decapsulate",
            mechanism.variant,
            f"Create Key Pair ({mechanism.variant}); Activate; Encapsulate; Decapsulate with the "
            "private key; Get both Secret Data, which must be two objects with the same secret",
            decapsulate_the_same_secret,
            mechanism,
        )
    for wanted in POST_QUANTUM_FORMATS:
        name, of = wanted.known.name, "private" if wanted.private else "public"
        # [key-formats/post-quantum/generated]
        # Get gives a key of a pair that the server made in that format, and its bytes are those of
        # a key of that algorithm.
        # It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
        # ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
        # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); Key Format Type (4.26 in 2.0 and 2.1,
        # 4.29 in 3.0).
        # It sends, in KMIP 3.0, for ML-DSA Private Key: Seed Private Key (in the others change
        # KeyFormatType):
        #   <Operation type="Enumeration" value="Get"/>
        #   <RequestPayload>
        #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
        #     <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
        #   </RequestPayload>
        s.check(
            Area.KEY_FORMAT,
            wanted.row,
            "generated by the server",
            f"Create Key Pair ({name}); Get the {of} key (Key Format Type: {wanted.title})",
            key_in_format,
            wanted,
        )
        proof = (
            "Encapsulate with its public key and Decapsulate with it"
            if wanted.known is _KEM
            else "Sign with it and Signature Verify with its public key"
        )
        otherwise = f"; if it does not leave the server, {proof}" if wanted.private else ""
        # [key-formats/post-quantum/registered]
        # The server takes a key made elsewhere in that format, and gives it back the same, or uses
        # it as that key if it does not let it out.
        # It makes 6 checks: ML-KEM Private Key: Seed Private Key | ML-KEM Private Key: PKCS#8 |
        # ML-KEM Public Key: X.509 | ML-DSA Private Key: Seed Private Key | and more.
        # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Key Format Type (4.26 in 2.0
        # and 2.1, 4.29 in 3.0).
        # It sends, in KMIP 3.0, for ML-KEM Private Key: Seed Private Key (in the others change
        # CryptographicAlgorithm, CryptographicLength, CryptographicUsageMask, Key, KeyFormatType
        # and more):
        #   <Operation type="Enumeration" value="Register"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="PrivateKey"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
        #       <CryptographicLength type="Integer" value="19200"/>
        #       <CryptographicUsageMask type="Integer" value="Decrypt UnwrapKey"/>
        #       <Name type="TextString" value="$NAME_0"/>
        #     </Attributes>
        #     <PrivateKey>
        #       <KeyBlock>
        #         <KeyFormatType type="Enumeration" value="SeedPrivateKey"/>
        #         <KeyValue>
        #           <KeyMaterial>
        #             <Seed type="ByteString" value="(64 bytes)"/>
        #             <Key type="ByteString" value="(2400 bytes)"/>
        #           </KeyMaterial>
        #         </KeyValue>
        #         <CryptographicAlgorithm type="Enumeration" value="ML_KEM_768"/>
        #         <CryptographicLength type="Integer" value="19200"/>
        #       </KeyBlock>
        #     </PrivateKey>
        #   </RequestPayload>
        s.check(
            Area.KEY_FORMAT,
            wanted.row,
            "registered",
            f"Register (a {of} key of {name}, {wanted.title}); Get (the same){otherwise}",
            registered_in_format,
            wanted,
        )
    # [signatures/ml-dsa-65]
    # A signature made with a Context String is Valid with the same one, and is not with another.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Signature Verify (6.1.50 in 2.0,
    # 6.1.56 in 2.1, 6.1.63 in 3.0); Cryptographic Parameters (4.16 in 2.0 and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 3.0:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="Identifier" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="ML_DSA_65"/>
    #       <ContextString type="ByteString" value="6B6D69706B6974"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        Area.SIGNATURE,
        "ML-DSA-65",
        "with a Context String",
        "Create Key Pair (ML-DSA-65); Activate; Sign (Context String); Signature Verify with the "
        "same Context String (valid), then with another",
        sign_with_context,
    )


def run(s: Session) -> None:
    every_version(s)
    since_2_1(s)
    retirement(s)
    credentials(s)
    users_and_groups(s)
    attributes(s)
    encapsulation(s)
