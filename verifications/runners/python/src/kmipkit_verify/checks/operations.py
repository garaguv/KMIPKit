"""One or more checks for every operation of KMIP 2.0 and 2.1, the ones the
server says it does not support included. Those KMIP 3.0 adds are in
versions.py.

The counterpart of verifications/runners/c/checks_operations.c and
verifications/runners/rust/src/checks/operations.rs: the same checks, in the same
order, with the same rows, variants and texts.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import Any, TypeVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from kmipkit import Attributes, Client, Id, Item, KmipError, mask_describe, tag_name
from kmipkit.constants import (
    AdjustmentType,
    AlternativeNameType,
    BlockCipherMode,
    CertificateRequestType,
    CertificateType,
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    EndpointRole,
    HashingAlgorithm,
    InteropFunction,
    KeyFormatType,
    LinkType,
    ObjectType,
    Operation,
    PaddingMethod,
    Pkcs11Function,
    PutFunction,
    QueryFunction,
    RevocationReasonCode,
    SecretDataType,
    SplitKeyMethod,
    State,
    Tag,
    UsageLimitsUnit,
    ValidityIndicator,
    Version,
)
from kmipkit.operations import (
    AddAttributeRequest,
    AdjustAttributeRequest,
    ArchiveRequest,
    CancelRequest,
    CertifyRequest,
    CheckRequest,
    CreateRequest,
    CreateSplitKeyRequest,
    DeactivateRequest,
    DecryptRequest,
    DelegatedLoginRequest,
    DeleteAttributeRequest,
    DeriveKeyRequest,
    DestroyRequest,
    DiscoverVersionsRequest,
    EncryptRequest,
    ExportRequest,
    GetAttributeListRequest,
    GetConstraintsRequest,
    GetUsageAllocationRequest,
    HashRequest,
    ImportRequest,
    ImportResponse,
    InteropRequest,
    JoinSplitKeyRequest,
    LocateRequest,
    LocateResponse,
    LoginRequest,
    LogoutRequest,
    LogRequest,
    MacRequest,
    MacVerifyRequest,
    ModifyAttributeRequest,
    NotifyRequest,
    ObtainLeaseRequest,
    PingRequest,
    Pkcs11Request,
    PollRequest,
    ProcessRequest,
    PutRequest,
    QueryAsynchronousRequestsRequest,
    QueryRequest,
    QueryResponse,
    ReCertifyRequest,
    RecoverRequest,
    ReKeyKeyPairRequest,
    RevokeRequest,
    RngRetrieveRequest,
    RngSeedRequest,
    SetAttributeRequest,
    SetConstraintsRequest,
    SetDefaultsRequest,
    SetEndpointRoleRequest,
    SignatureVerifyRequest,
    SignRequest,
    ValidateRequest,
)
from kmipkit.vendors import Cosmian

from .. import kit, local, settings
from ..catalogue import Area
from ..harness import ALL_VERSIONS, Kind, Reach, Session, Way, classify, version_label
from ..kit import CIPHER_USAGE, MAC_USAGE

OP = Area.OPERATION

_T = TypeVar("_T")

# ---- What the checks of this file share ------------------------------------


def _text(identifier: str | Id | None) -> str | None:
    """The text of an identifier a server gave; None if it has none."""
    if identifier is None or isinstance(identifier, str):
        return identifier
    return identifier.text


def _texts(ids: Sequence[str | Id] | None) -> list[str | None]:
    """The texts of the identifiers of a response."""
    return [_text(one) for one in ids or ()]


def _child_integer(parent: Item | None, tag: int) -> int:
    """The value of the Integer `tag` directly inside `parent`; 0 if none."""
    child = parent.child(tag) if parent is not None else None
    value = child.get_integer() if child is not None else None
    return value or 0


def quoted(names: Sequence[str]) -> str:
    """A list of texts as Rust prints one for debugging: ["a", "b"]."""
    return "[" + ", ".join(f'"{name}"' for name in names) + "]"


def ids_line(ids: Sequence[str | Id] | None) -> str:
    """The identifiers of a response as the Rust verifier prints them:
    [Id("a"), Id("b")]."""
    return "[" + ", ".join(f'Id("{one or ""}")' for one in _texts(ids)) + "]"


def only_id(ids: Sequence[str | Id] | None, identifier: str) -> bool:
    """Whether the identifiers are this one and no other."""
    texts = _texts(ids)
    return len(texts) == 1 and texts[0] is not None and texts[0] == identifier


def maybe_line(item: Item | None) -> str:
    """An item that may be absent, as Rust prints an Option: Some(...) or None."""
    return "None" if item is None else f"Some({kit.item_line(item)})"


def maybe_enum(s: Session, tag: int, value: int) -> str:
    """An enumeration value that may be absent (0), the same way."""
    return "None" if value == 0 else f"Some({s.enum_name(tag, value)})"


def only_item(items: Sequence[Item], item: Item) -> bool:
    """Whether the items are this one and no other."""
    return len(items) == 1 and kit.item_equal(items[0], item)


def gcm() -> Item:
    """The parameters of AES in GCM."""
    return kit.mode(CryptographicAlgorithm.AES, BlockCipherMode.GCM, 0)


def gcm_random_iv() -> Item:
    """AES-GCM with an IV the server chooses: some servers refuse to choose
    the parameters, or the IV, without being asked."""
    return kit.make_parameters(
        replace(kit.mode_fields(CryptographicAlgorithm.AES, BlockCipherMode.GCM), random_iv=True)
    )


def create_aes(s: Session, bits: int, name: str | None, extra: Item | None) -> str | None:
    """Create: an AES key that Encrypts and Decrypts, with `name` (None: none)
    and one more attribute (None: none). The attributes go in the order the
    Rust verifier sends them."""
    attributes = Attributes()
    attributes.add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    attributes.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
    if name is not None:
        attributes.add_name(name, 0)
    attributes.add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE)
    if extra is not None:
        attributes.add_item(extra)
    created = s.go(
        "Create", CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)
    )
    if created is None:
        return None
    s.track(_text(created.unique_identifier))
    return _text(created.unique_identifier)


def query(s: Session, step: str, functions: Sequence[int]) -> QueryResponse | None:
    """Query with these functions."""
    return s.go(step, QueryRequest(query_functions=list(functions)))


# ---- Discover Versions, Query, Ping, Log ----------------------------------------


def protocol_version_label(version: Item) -> str:
    """ "2.1" for a Protocol Version structure."""
    major = _child_integer(version, Tag.PROTOCOL_VERSION_MAJOR)
    minor = _child_integer(version, Tag.PROTOCOL_VERSION_MINOR)
    return f"{major}.{minor}"


def version_pairs(versions: Sequence[Item] | None) -> list[tuple[int, int]]:
    """The major and minor numbers of the Protocol Versions of a response."""
    return [
        (
            _child_integer(one, Tag.PROTOCOL_VERSION_MAJOR),
            _child_integer(one, Tag.PROTOCOL_VERSION_MINOR),
        )
        for one in versions or ()
    ]


def discover_without_list(s: Session, argument: Any) -> bool:
    answer = s.go("Discover Versions", DiscoverVersionsRequest())
    if answer is None:
        return False
    version = version_label(s.version)
    listed = [protocol_version_label(one) for one in answer.protocol_versions or ()]
    among = version in listed
    s.note(f"versions: {', '.join(listed)}")
    return s.ensure(among, f"{version} is not among {quoted(listed)}")


def discover_with_list(s: Session, argument: Any) -> bool:
    # Every version the library speaks, the newest first.
    versions = []
    for one in reversed(ALL_VERSIONS):
        major, minor = (int(part) for part in version_label(one).split("."))
        versions.append(
            Item.structure(
                Tag.PROTOCOL_VERSION,
                Item.integer(Tag.PROTOCOL_VERSION_MAJOR, major),
                Item.integer(Tag.PROTOCOL_VERSION_MINOR, minor),
            )
        )
    answer = s.go("Discover Versions", DiscoverVersionsRequest(protocol_versions=versions))
    if answer is None:
        return False
    listed = version_pairs(answer.protocol_versions)
    # Those of the list the server also says it has without one.
    everything = s.go("Discover Versions", DiscoverVersionsRequest())
    if everything is None:
        return False
    asked = version_pairs(versions)
    shared = [one for one in version_pairs(everything.protocol_versions) if one in asked]
    return s.ensure(
        bool(listed) and listed == shared,
        f"the server answered {listed}, expected the versions shared: {shared}",
    )


def query_main(s: Session, argument: Any) -> bool:
    functions = (
        QueryFunction.QUERY_OPERATIONS,
        QueryFunction.QUERY_OBJECTS,
        QueryFunction.QUERY_SERVER_INFORMATION,
    )
    answer = query(s, "Query", functions)
    if answer is None:
        return False
    operations = answer.operations or ()
    object_types = answer.object_types or ()
    s.note(f"operations: {', '.join(s.enum_name(Tag.OPERATION, one) for one in operations)}")
    s.note(f"object types: {', '.join(s.enum_name(Tag.OBJECT_TYPE, one) for one in object_types)}")
    if answer.vendor_identification is not None:
        s.note(f'vendor: Some("{answer.vendor_identification}")')
    else:
        s.note("vendor: None")
    return (
        s.ensure(len(operations) > 0, "no operations")
        and s.ensure(len(object_types) > 0, "no object types")
        and s.ensure(answer.server_information is not None, "no Server Information")
    )


@dataclass(frozen=True)
class QueryFunctionAsked:
    """One of the other things Query can be asked, and the base object its
    answer carries (None: none of the catalogue)."""

    function: int
    label: str
    base_object: str | None


OTHER_QUERIES = (
    QueryFunctionAsked(
        QueryFunction.QUERY_APPLICATION_NAMESPACES, "Query Application Namespaces", None
    ),
    QueryFunctionAsked(
        QueryFunction.QUERY_EXTENSION_LIST, "Query Extension List", "Extension Information"
    ),
    QueryFunctionAsked(
        QueryFunction.QUERY_EXTENSION_MAP, "Query Extension Map", "Extension Information"
    ),
    QueryFunctionAsked(QueryFunction.QUERY_ATTESTATION_TYPES, "Query Attestation Types", None),
    QueryFunctionAsked(QueryFunction.QUERY_RNGS, "Query RNGs", "RNG Parameters"),
    QueryFunctionAsked(
        QueryFunction.QUERY_VALIDATIONS, "Query Validations", "Validation Information"
    ),
    QueryFunctionAsked(QueryFunction.QUERY_PROFILES, "Query Profiles", "Profile Information"),
    QueryFunctionAsked(
        QueryFunction.QUERY_CAPABILITIES, "Query Capabilities", "Capability Information"
    ),
    QueryFunctionAsked(
        QueryFunction.QUERY_CLIENT_REGISTRATION_METHODS, "Query Client Registration Methods", None
    ),
    QueryFunctionAsked(
        QueryFunction.QUERY_DEFAULTS_INFORMATION, "Query Defaults Information", None
    ),
    QueryFunctionAsked(
        QueryFunction.QUERY_STORAGE_PROTECTION_MASKS, "Query Storage Protection Masks", None
    ),
)


def query_other(s: Session, asked: QueryFunctionAsked) -> bool:
    return query(s, "Query", [asked.function]) is not None


def query_base_object(s: Session, asked: QueryFunctionAsked) -> bool:
    answer = query(s, "Query", [asked.function])
    if answer is None:
        return False
    found: Sequence[Item] | None
    if asked.function in (
        QueryFunction.QUERY_EXTENSION_LIST,
        QueryFunction.QUERY_EXTENSION_MAP,
    ):
        found = answer.extension_information
    elif asked.function == QueryFunction.QUERY_RNGS:
        found = answer.rng_parameters
    elif asked.function == QueryFunction.QUERY_VALIDATIONS:
        found = answer.validation_information
    elif asked.function == QueryFunction.QUERY_PROFILES:
        found = answer.profile_information
    else:
        found = answer.capability_information
    if not found:
        # It has none to tell of, which is an answer.
        return s.fail_not_run(f"the server offers no {asked.base_object}")
    return True


def ping_plain(s: Session, argument: Any) -> bool:
    return s.go("Ping", PingRequest()) is not None


def log_message(s: Session, argument: Any) -> bool:
    request = LogRequest(log_message="kmipkit-interop: a line for the server's log")
    return s.go("Log", request) is not None


def discovery(s: Session) -> None:
    # [operations/discover-versions/without-a-list]
    # The server says every version it has, and that of this connection is one of them.
    # KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DiscoverVersions"/>
    #   <RequestPayload/>
    s.check(
        OP,
        "Discover Versions",
        "without a list",
        "Discover Versions with no Protocol Version",
        discover_without_list,
    )
    # [operations/discover-versions/with-the-client-s-list]
    # Asked for three versions, the server answers with those of the three that it has, in its order
    # of preference, and no other.
    # KMIP: Discover Versions (6.1.16 in 2.0 and 2.1, 6.1.21 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DiscoverVersions"/>
    #   <RequestPayload>
    #     <ProtocolVersion>
    #       <ProtocolVersionMajor type="Integer" value="3"/>
    #       <ProtocolVersionMinor type="Integer" value="0"/>
    #     </ProtocolVersion>
    #     <ProtocolVersion>
    #       <ProtocolVersionMajor type="Integer" value="2"/>
    #       <ProtocolVersionMinor type="Integer" value="1"/>
    #     </ProtocolVersion>
    #     <ProtocolVersion>
    #       <ProtocolVersionMajor type="Integer" value="2"/>
    #       <ProtocolVersionMinor type="Integer" value="0"/>
    #     </ProtocolVersion>
    #   </RequestPayload>
    s.check(
        OP,
        "Discover Versions",
        "with the client's list",
        "Discover Versions with Protocol Version 3.0, 2.1, 2.0",
        discover_with_list,
    )

    # [operations/query/operations-objects-server]
    # The server says its operations, its types of object and who it is: none of the three may be
    # missing.
    # It makes 2 checks: Query | Server Information.
    # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0); Server Information (7.31 in 2.0,
    # 7.37 in 2.1, 7.38 in 3.0).
    # It sends, in KMIP 2.1, for Query:
    #   <Operation type="Enumeration" value="Query"/>
    #   <RequestPayload>
    #     <QueryFunction type="Enumeration" value="QueryOperations"/>
    #     <QueryFunction type="Enumeration" value="QueryObjects"/>
    #     <QueryFunction type="Enumeration" value="QueryServerInformation"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Query",
        "operations, objects, server information",
        "Query with Query Operations, Query Objects, Query Server Information",
        query_main,
    )
    s.also(Area.BASE_OBJECT, "Server Information")

    for asked in OTHER_QUERIES:
        sent = f"Query with {asked.label}"
        # The operation works when the server answers; the base object
        # counts as supported only if the answer carries it.
        # [operations/query/other-functions]
        # The server answers each of the other functions of Query. What it answers is looked at in
        # the base objects.
        # It makes 11 checks: Query Application Namespaces | Query Extension List | Query Extension
        # Map | Query Attestation Types | and more.
        # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
        # It sends, in KMIP 2.1, for Query Application Namespaces (in the others change
        # QueryFunction):
        #   <Operation type="Enumeration" value="Query"/>
        #   <RequestPayload>
        #     <QueryFunction type="Enumeration" value="QueryApplicationNamespaces"/>
        #   </RequestPayload>
        s.check(OP, "Query", asked.label, sent, query_other, asked)
        if asked.base_object is not None:
            # [base-objects/of-query]
            # The answer to that function has the structure it asks for. One of a server that has
            # nothing to tell of is not run, and is no failure.
            # It makes 6 checks: Extension Information: returned by Query Extension List | Extension
            # Information: returned by Query Extension Map | RNG Parameters: returned by Query RNGs
            # | Validation Information: returned by Query Validations | and more.
            # KMIP: Query (6.1.37 in 2.0, 6.1.40 in 2.1, 6.1.47 in 3.0).
            # It sends, in KMIP 2.1, for RNG Parameters: returned by Query RNGs:
            #   <Operation type="Enumeration" value="Query"/>
            #   <RequestPayload>
            #     <QueryFunction type="Enumeration" value="QueryRNGs"/>
            #   </RequestPayload>
            s.check(
                Area.BASE_OBJECT,
                asked.base_object,
                f"returned by {asked.label}",
                sent,
                query_base_object,
                asked,
            )

    # [operations/ping/plain]
    # The server answers a request that has nothing in it.
    # KMIP: Ping (6.1.36 in 2.1, 6.1.43 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Ping"/>
    #   <RequestPayload/>
    s.check(OP, "Ping", "plain", "Ping", ping_plain)
    # [operations/log/a-message]
    # The server takes a line for its log.
    # KMIP: Log (6.1.28 in 2.0, 6.1.29 in 2.1, 6.1.35 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Log"/>
    #   <RequestPayload>
    #     <LogMessage type="TextString" value="kmipkit-interop: a line for the server's log"/>
    #   </RequestPayload>
    s.check(OP, "Log", "a message", "Log with a Log Message", log_message)


# ---- Create, Activate, Revoke, Destroy, Locate, Check ----------------------------


def create_aes_256(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    key = kit.get_bytes(s, identifier)
    if key is None:
        return False
    if not s.ensure(len(key) == 32, f"the key has {len(key)} bytes"):
        return False
    return kit.expect_state(s, identifier, State.PRE_ACTIVE)


@dataclass(frozen=True)
class RevokedGet:
    """Get of a key that was revoked: with which reason, and the State it
    leaves."""

    reason: int
    state: int


GET_DEACTIVATED = RevokedGet(RevocationReasonCode.CESSATION_OF_OPERATION, State.DEACTIVATED)
GET_COMPROMISED = RevokedGet(RevocationReasonCode.KEY_COMPROMISE, State.COMPROMISED)


def get_revoked(s: Session, how: RevokedGet) -> bool:
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is not None and how.state == State.DEACTIVATED and s.version >= Version.V3_0:
        stopped = s.go("Deactivate", DeactivateRequest(unique_identifier=identifier)) is not None
    else:
        stopped = identifier is not None and kit.revoke(s, identifier, how.reason)
    if identifier is None or not stopped or not kit.expect_state(s, identifier, how.state):
        return False
    key = kit.get_bytes(s, identifier)
    if key is None:
        return False
    return s.ensure(len(key) == 32, f"the key has {len(key)} bytes")


def activate_pre_active(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    return (
        identifier is not None
        and kit.activate(s, identifier)
        and kit.expect_state(s, identifier, State.ACTIVE)
    )


def revoke_cessation(s: Session, argument: Any) -> bool:
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    # KMIP 3.0 (6.1.51): Compromised, whatever the reason is.
    state = State.COMPROMISED if s.version >= Version.V3_0 else State.DEACTIVATED
    return (
        identifier is not None
        and kit.revoke(s, identifier, RevocationReasonCode.CESSATION_OF_OPERATION)
        and kit.expect_state(s, identifier, state)
    )


def revoke_compromise_date(s: Session, argument: Any) -> bool:
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    # The reason alone, with no message.
    reason = Item.structure(
        Tag.REVOCATION_REASON,
        Item.enumeration(Tag.REVOCATION_REASON_CODE, RevocationReasonCode.KEY_COMPROMISE),
    )
    request = RevokeRequest(
        unique_identifier=identifier,
        revocation_reason=reason,
        compromise_occurrence_date=1700000000,
    )
    if s.go("Revoke", request) is None:
        return False
    return kit.expect_state(s, identifier, State.COMPROMISED)


def destroy(s: Session, identifier: str) -> bool:
    """Destroy."""
    return s.go("Destroy", DestroyRequest(unique_identifier=identifier)) is not None


def destroy_pre_active(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    # Without this, a server that refuses every Get would pass.
    if kit.get_bytes(s, identifier) is None or not destroy(s, identifier):
        return False
    if kit.get(s, identifier) is not None:
        return s.fail_wrong("Get returns the key after Destroy")
    if not s.was_refused():
        return False
    s.note(f"Get after Destroy: {s.refusal_reason()}")
    s.forgive()

    state = kit.state(s, identifier)
    if state is not None:
        return s.ensure(
            state == State.DESTROYED,
            f"the State after Destroy is {s.enum_name(Tag.STATE, state)}",
        )
    # A server may forget a destroyed object altogether, and says so.
    if not kit.was_gone(s):
        return False
    s.note(f"Get Attributes after Destroy: {s.refusal_reason()}")
    s.forgive()
    return True


def destroy_active(s: Session, argument: Any) -> bool:
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    if destroy(s, identifier):
        return s.fail_wrong("an Active key was destroyed")
    if not s.was_refused():
        return False
    s.note(f"refused with {s.refusal_reason()}")
    s.forgive()
    return True


def locate(
    s: Session,
    attributes: Attributes,
    maximum_items: int | None = None,
    offset_items: int | None = None,
) -> LocateResponse | None:
    """Locate the objects that have these attributes."""
    request = LocateRequest(
        maximum_items=maximum_items, offset_items=offset_items, attributes=attributes
    )
    return s.go("Locate", request)


def named(name: str) -> Attributes:
    """A list of attributes that starts with this Name."""
    return Attributes().add_name(name, 0)


def locate_by_name(s: Session, argument: Any) -> bool:
    name = s.new_name()
    identifier = create_aes(s, 128, name, None)
    if identifier is None:
        return False
    found = locate(s, named(name))
    if found is None:
        return False
    return s.ensure(
        only_id(found.unique_identifiers, identifier),
        f"Locate found {ids_line(found.unique_identifiers)}, expected [{identifier}]",
    )


def locate_by_several(s: Session, argument: Any) -> bool:
    name = s.new_name()
    identifier = create_aes(s, 192, name, None)
    if identifier is None:
        return False
    every = named(name)
    every.add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    every.add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
    every.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 192)
    found = locate(s, every)
    if found is None:
        return False
    if not s.ensure(
        only_id(found.unique_identifiers, identifier),
        f"Locate found {ids_line(found.unique_identifiers)}, expected [{identifier}]",
    ):
        return False
    for other in (
        Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SECRET_DATA),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.TRIPLE_DES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    ):
        none = locate(s, named(name).add_item(other))
        if none is None or not s.ensure(
            len(none.unique_identifiers or ()) == 0,
            f"Locate with {kit.item_line(other)} still found {ids_line(none.unique_identifiers)}",
        ):
            return False
    return True


def same_ids(found: Sequence[str | None], expected: Sequence[str]) -> bool:
    """Whether the two lists have the same identifiers, in any order."""
    return len(found) == len(expected) and all(one in found for one in expected)


def locate_pages(s: Session, argument: Any) -> bool:
    # What marks the three keys is an attribute a client makes up and every
    # version has. An Object Group, which this used, is on some servers a
    # group somebody has to create first.
    namespace = s.new_name()

    def group() -> Item:
        return Item.structure(
            Tag.APPLICATION_SPECIFIC_INFORMATION,
            Item.text(Tag.APPLICATION_NAMESPACE, namespace),
            Item.text(Tag.APPLICATION_DATA, "paging"),
        )

    ids: list[str] = []
    for _ in range(3):
        made = create_aes(s, 128, None, group())
        if made is None:
            return False
        ids.append(made)

    def by_group() -> Attributes:
        return Attributes().add_item(group())

    every = locate(s, by_group())
    if every is None:
        return False
    if not s.ensure(
        same_ids(_texts(every.unique_identifiers), ids),
        f"Locate (the attribute) found {ids_line(every.unique_identifiers)}, "
        f"expected {ids_line(ids)}",
    ):
        return False
    first = locate(s, by_group(), 2)
    if first is None:
        return False
    first_ids = _texts(first.unique_identifiers)
    if not s.ensure(len(first_ids) == 2, f"Maximum Items 2 returned {len(first_ids)}"):
        return False
    if first.located_items is not None:
        s.note(f"Located Items: Some({first.located_items})")
    else:
        s.note("Located Items: None")
    rest = locate(s, by_group(), 2, 2)
    if rest is None:
        return False
    rest_ids = _texts(rest.unique_identifiers)
    if not s.ensure(len(rest_ids) == 1, f"Offset Items 2 returned {len(rest_ids)}"):
        return False
    pages = [one or "" for one in first_ids + rest_ids]
    return s.ensure(
        same_ids(pages, ids), f"the two pages are {ids_line(pages)}, expected {ids_line(ids)}"
    )


def locate_server_limit(s: Session, argument: Any) -> bool:
    every = locate(s, Attributes())
    if every is None:
        return False
    first_ids = _texts(every.unique_identifiers)
    returned = len(first_ids)
    if every.located_items is None:
        s.note(
            f"{returned} identifiers, without Located Items: a limit of the server cannot be seen"
        )
        return True
    located = every.located_items
    if not s.ensure(located >= 0, f"Located Items is {located}") or not s.ensure(
        located >= returned,
        f"Located Items is {located}, and {returned} identifiers came back",
    ):
        return False
    if located == returned:
        s.note(f"every object came back: {returned}")
        return True
    s.note(f"without Maximum Items the server returns {returned} of {located} (Located Items)")
    following = locate(s, Attributes(), None, returned)
    if following is None:
        return False
    next_ids = _texts(following.unique_identifiers)
    if not s.ensure(len(next_ids) > 0, f"Offset Items {returned} returned nothing, of {located}"):
        return False
    first = {one for one in first_ids if one is not None}
    repeated = any(one is not None and one in first for one in next_ids)
    return s.ensure(not repeated, "Offset Items returned identifiers of the first answer")


def locate_by_state(s: Session, argument: Any) -> bool:
    name = s.new_name()
    identifier = create_aes(s, 128, name, None)
    if identifier is None or not kit.activate(s, identifier):
        return False
    in_active = named(name)
    in_active.add_enumeration(Tag.STATE, State.ACTIVE)
    active = locate(s, in_active)
    if active is None:
        return False
    if not s.ensure(
        only_id(active.unique_identifiers, identifier),
        f"Locate (Active) found {ids_line(active.unique_identifiers)}",
    ):
        return False
    in_pre_active = named(name)
    in_pre_active.add_enumeration(Tag.STATE, State.PRE_ACTIVE)
    pre = locate(s, in_pre_active)
    if pre is None:
        return False
    return s.ensure(
        len(pre.unique_identifiers or ()) == 0,
        f"Locate (Pre-Active) found {ids_line(pre.unique_identifiers)}",
    )


def check_usage_mask(s: Session, argument: Any) -> bool:
    identifier = kit.active_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    allowed = s.go(
        "Check",
        CheckRequest(
            unique_identifier=identifier,
            cryptographic_usage_mask=CryptographicUsageMask.ENCRYPT,
        ),
    )
    if allowed is None:
        return False
    answered = _text(allowed.unique_identifier)
    if not s.ensure(
        answered is not None and answered == identifier,
        f"Check answered for {answered if answered is not None else ''}",
    ):
        return False
    # KMIP 2.1 §6.1.8: if the client may not use the object so, the server
    # does not return the Unique Identifier, and returns the attribute that
    # caused the denial.
    answer = s.go(
        "Check",
        CheckRequest(
            unique_identifier=identifier,
            cryptographic_usage_mask=CryptographicUsageMask.SIGN,
        ),
    )
    if answer is not None:
        if answer.cryptographic_usage_mask is not None:
            bits = mask_describe(Tag.CRYPTOGRAPHIC_USAGE_MASK, answer.cryptographic_usage_mask)
            s.note(
                "Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask "
                f"Some({bits if bits is not None else ''})"
            )
        else:
            s.note("Check (Sign) on an Encrypt|Decrypt key succeeded, returning mask None")
        return s.ensure(
            answer.unique_identifier is None and answer.cryptographic_usage_mask is not None,
            "Check allows Sign on a key that cannot sign",
        )
    if not s.was_refused():
        return False
    s.note(f"Check (Sign) refused with {s.refusal_reason()}")
    s.forgive()
    return True


def life_cycle(s: Session) -> None:
    # [operations/create/aes-256-symmetric-key]
    # The server makes an AES key: Get gives 32 bytes, and its State is Pre-Active because no
    # Activation Date was asked for.
    # KMIP: Create (6.1.8); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Create"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Create",
        "AES-256 symmetric key",
        "Create (Symmetric Key, AES, 256, Encrypt|Decrypt, Name); Get; Get Attributes (State)",
        create_aes_256,
    )

    # [operations/get/a-deactivated-key]
    # The server still gives a key that is Deactivated: somebody may have to decrypt what it
    # encrypted.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get",
        "a Deactivated key",
        "Create; Activate; Revoke (Cessation of Operation), or Deactivate in KMIP 3.0; Get",
        get_revoked,
        GET_DEACTIVATED,
    )
    # [operations/get/a-compromised-key]
    # The server still gives a key that is Compromised: somebody may have to decrypt what it
    # encrypted.
    # KMIP: Get (6.1.19 in 2.0 and 2.1, 6.1.25 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Get"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get",
        "a Compromised key",
        "Create; Activate; Revoke (Key Compromise); Get",
        get_revoked,
        GET_COMPROMISED,
    )

    # [operations/activate/a-pre-active-key]
    # A key that is Pre-Active is Active after it.
    # KMIP: Activate (6.1.1); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Activate"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Activate",
        "a Pre-Active key",
        "Create; Activate; Get Attributes (State)",
        activate_pre_active,
    )

    # [operations/revoke/cessation-of-operation]
    # An Active key that is revoked because it is no longer used stops being Active: it is
    # Deactivated in KMIP 2.x, and Compromised in 3.0, which has Deactivate for the other.
    # KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Revocation Reason (4.47 in 2.0 and
    # 2.1, 4.53 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Revoke"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <RevocationReason>
    #       <RevocationReasonCode type="Enumeration" value="CessationOfOperation"/>
    #       <RevocationMessage type="TextString" value="kmipkit interoperability test"/>
    #     </RevocationReason>
    #   </RequestPayload>
    s.check(
        OP,
        "Revoke",
        "Cessation of Operation",
        "Create; Activate; Revoke (Cessation of Operation); Get Attributes (State)",
        revoke_cessation,
    )
    # [operations/revoke/key-compromise-with-a-compromise]
    # An Active key that is revoked because somebody else may have it is Compromised, and the server
    # takes the date since when.
    # KMIP: Revoke (6.1.40 in 2.0, 6.1.44 in 2.1, 6.1.51 in 3.0); Compromise Occurrence Date (4.11);
    # State (4.50 in 2.0, 4.57 in 2.1, 4.67 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Revoke"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <RevocationReason>
    #       <RevocationReasonCode type="Enumeration" value="KeyCompromise"/>
    #     </RevocationReason>
    #     <CompromiseOccurrenceDate type="DateTime" value="2023-11-14T22:13:20+00:00"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Revoke",
        "Key Compromise with a Compromise Occurrence Date",
        "Create; Activate; Revoke (Key Compromise, Compromise Occurrence Date); Get Attributes "
        "(State)",
        revoke_compromise_date,
    )

    # [operations/destroy/a-pre-active-key]
    # After it, Get of the key fails; if the server still has its record, the State is Destroyed.
    # KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0); State (4.50 in 2.0, 4.57 in 2.1, 4.67 in
    # 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Destroy"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Destroy",
        "a Pre-Active key",
        "Create; Get; Destroy; Get (must fail); Get Attributes (State)",
        destroy_pre_active,
    )
    # [operations/destroy/an-active-key-is-refused]
    # An Active key cannot be destroyed: the server refuses. That is what passes.
    # KMIP: Destroy (6.1.15 in 2.0 and 2.1, 6.1.20 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Destroy"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Destroy",
        "an Active key is refused",
        "Create; Activate; Destroy (must fail)",
        destroy_active,
    )

    # [operations/locate/by-name]
    # Locate by a Name gives the one object that has it.
    # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36 in
    # 3.0).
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
    s.check(OP, "Locate", "by Name", "Create with a Name; Locate (Name)", locate_by_name)
    # [operations/locate/by-several-attributes]
    # Every attribute has to match: Locate finds the key by four of them, and nothing when any of
    # the last three has another value.
    # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #       <ObjectType type="Enumeration" value="SymmetricKey"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="192"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "by several attributes",
        "Create; Locate (Name, Object Type, Cryptographic Algorithm, Cryptographic Length); "
        "Locate (Name and another value of each of the other three in turn, which must find "
        "nothing)",
        locate_by_several,
    )
    # [operations/locate/maximum-items-and-offset-items]
    # Of three keys, Maximum Items 2 gives two, and Offset Items 2 the one that is left: together,
    # the three.
    # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <MaximumItems type="Integer" value="2"/>
    #     <Attributes>
    #       <ApplicationSpecificInformation>
    #         <ApplicationNamespace type="TextString" value="$NAME_0"/>
    #         <ApplicationData type="TextString" value="paging"/>
    #       </ApplicationSpecificInformation>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "Maximum Items and Offset Items",
        "Create three keys with one Application Specific Information; Locate (the attribute) "
        "with Maximum Items 2, then Offset Items 2",
        locate_pages,
    )
    # [operations/locate/without-maximum-items-the-server-s]
    # A server that gives fewer objects than it says it found gives others from the Offset Items on.
    # Located Items is never less than what it gave.
    # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Locate"/>
    #   <RequestPayload>
    #     <Attributes/>
    #   </RequestPayload>
    s.check(
        OP,
        "Locate",
        "without Maximum Items: the server's own limit, and Offset Items past it",
        "Locate (no attributes, no Maximum Items); if fewer than Located Items came back, Locate "
        "again with Offset Items",
        locate_server_limit,
    )
    # [operations/locate/by-state]
    # An Active key is found by its Name and the State Active, and not by the State Pre-Active.
    # KMIP: Locate (6.1.27 in 2.0, 6.1.28 in 2.1, 6.1.34 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    # 4.67 in 3.0).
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
        OP,
        "Locate",
        "by State",
        "Create; Activate; Locate (Name, State Active), then (Name, State Pre-Active)",
        locate_by_state,
    )

    # [operations/check/cryptographic-usage-mask]
    # A key that may encrypt passes a Check for Encrypt. For Sign the server refuses, or gives the
    # mask that is not met and no identifier.
    # KMIP: Check (6.1.7); Cryptographic Usage Mask (4.17 in 2.0 and 2.1, 4.19 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Check"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicUsageMask type="Integer" value="Encrypt"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Check",
        "Cryptographic Usage Mask",
        "Create (Encrypt|Decrypt); Activate; Check (Encrypt); Check (Sign, must fail, or "
        "return a mask and no Unique Identifier)",
        check_usage_mask,
    )


# ---- Register, Get, Export, Import ------------------------------------------------


def register_aes_256(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(1, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if identifier is None:
        return False
    got = kit.get_bytes(s, identifier)
    if got is None:
        return False
    return s.ensure(got == material, "Get returned other key material")


# Export of a symmetric key with its attributes: the argument says whether
# the response is read tolerantly.
AS_THE_LIBRARY_READS = False
TOLERANT = True


def export_symmetric(s: Session, tolerant: bool) -> bool:
    material = kit.kit_bytes(2, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if identifier is None:
        return False
    request = ExportRequest(unique_identifier=identifier)
    if tolerant:
        out = kit.export(s, request)
        if out is None:
            return False
        exported_object = out.object
        attributes: list[Item] = out.attributes
    else:
        answer = s.go("Export", request)
        if answer is None:
            return False
        exported_object = answer.object
        attributes = list(answer.attributes)
    key = kit.key_bytes(s, exported_object)
    if not s.ensure(
        key is not None and key == material,
        f"Export returned {kit.describe(s, exported_object)}",
    ):
        return False
    expected = (
        Tag.STATE,
        Tag.CRYPTOGRAPHIC_ALGORITHM,
        Tag.CRYPTOGRAPHIC_LENGTH,
        Tag.CRYPTOGRAPHIC_USAGE_MASK,
        Tag.NAME,
    )
    missing = [s.tag_label(tag) for tag in expected if kit.items_get(attributes, tag) is None]
    return s.ensure(not missing, f"the exported attributes lack {', '.join(missing)}")


def import_object(
    s: Session,
    step: str,
    identifier: str,
    item: Item,
    attributes: Attributes,
    replace_existing: bool | None,
) -> ImportResponse | None:
    """Import: stores `item` under the identifier `identifier`."""
    request = ImportRequest(
        unique_identifier=identifier,
        object_type=kit.object_type(item),
        replace_existing=replace_existing,
        attributes=attributes,
        object=item,
    )
    return s.go(step, request)


def import_exported(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(3, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if identifier is None:
        return False
    out = kit.export(s, ExportRequest(unique_identifier=identifier))
    if out is None:
        return False
    new_id = s.new_name()
    # The attributes that describe the object, not the ones that
    # identify the original.
    attributes = Attributes()
    for one in out.attributes:
        if one.tag in (
            Tag.CRYPTOGRAPHIC_ALGORITHM,
            Tag.CRYPTOGRAPHIC_LENGTH,
            Tag.CRYPTOGRAPHIC_USAGE_MASK,
            Tag.STATE,
            Tag.ACTIVATION_DATE,
        ):
            attributes.add_item(one.clone())
    imported = import_object(s, "Import", new_id, out.object, attributes, None)
    if imported is None:
        return False
    stored = _text(imported.unique_identifier)
    s.track(stored)
    if not s.ensure(
        stored is not None and stored == new_id,
        f"Import stored the object as {stored if stored is not None else ''} instead of {new_id}",
    ):
        return False
    got = kit.get_bytes(s, new_id)
    if got is None:
        return False
    if not s.ensure(got == material, "Get returned other key material"):
        return False
    return kit.expect_state(s, new_id, State.ACTIVE)


def seeded_key(seed: int) -> Item:
    """An AES-256 key whose bytes come from `seed`."""
    return kit.symmetric_key(kit.kit_bytes(seed, 32), CryptographicAlgorithm.AES, 256)


def aes_256_attributes() -> Attributes:
    """The attributes to import an AES-256 key with."""
    return kit.key_attributes(CryptographicAlgorithm.AES, 256, CIPHER_USAGE)


def alternative_name(value: str) -> Item:
    """What marks an object as that of another server (docs/transfer.md)."""
    return Item.structure(
        Tag.ALTERNATIVE_NAME,
        Item.text(Tag.ALTERNATIVE_NAME_VALUE, value),
        Item.enumeration(Tag.ALTERNATIVE_NAME_TYPE, AlternativeNameType.UNINTERPRETED_TEXT_STRING),
    )


def aes_256_with(given: Sequence[Item]) -> Attributes:
    attributes = aes_256_attributes()
    for item in given:
        attributes.add_item(item)
    return attributes


def kept(s: Session, step: str, identifier: str, given: Sequence[Item]) -> bool:
    """Whether the object has these attributes as they were given."""
    found = kit.attributes(s, identifier, [item.tag for item in given])
    if found is None:
        return False
    lost = [s.tag_label(item.tag) for item in given if not kit.items_contain(found, item)]
    return s.ensure(not lost, f"{step} did not keep {', '.join(lost)}")


def import_of_another_server(s: Session, argument: Any) -> bool:
    new_id = s.new_name()
    given = (
        Item.enumeration(Tag.STATE, State.DEACTIVATED),
        Item.date_time(Tag.INITIAL_DATE, 1_500_000_000),
        Item.date_time(Tag.ACTIVATION_DATE, 1_500_000_100),
        Item.date_time(Tag.DEACTIVATION_DATE, 1_600_000_000),
        alternative_name(s.new_name()),
    )
    imported = import_object(s, "Import", new_id, seeded_key(6), aes_256_with(given), None)
    if imported is None:
        return False
    stored = _text(imported.unique_identifier)
    s.track(stored)
    return kept(s, "Import", stored or "", given)


def register_of_another_server(s: Session, argument: Any) -> bool:
    mark = alternative_name(s.new_name())
    given = (
        Item.date_time(Tag.ACTIVATION_DATE, 1_500_000_100),
        Item.date_time(Tag.ORIGINAL_CREATION_DATE, 1_500_000_000),
        mark,
    )
    identifier = kit.register(s, seeded_key(7), aes_256_with(given))
    if identifier is None or not kept(s, "Register", identifier, given):
        return False
    found = locate(s, Attributes().add_item(mark))
    if found is None:
        return False
    # Others found with it are the fault of Locate, whose own checks say so.
    return s.ensure(
        identifier in _texts(found.unique_identifiers),
        f"Locate did not find [{identifier}]",
    )


def import_replace_existing(s: Session, argument: Any) -> bool:
    new_id = s.new_name()
    first = import_object(s, "Import", new_id, seeded_key(4), aes_256_attributes(), None)
    if first is None:
        return False
    s.track(_text(first.unique_identifier))
    again = import_object(
        s,
        "Import again without Replace Existing",
        new_id,
        seeded_key(5),
        aes_256_attributes(),
        None,
    )
    if again is not None:
        return s.fail_wrong("Import over an existing identifier without Replace Existing succeeded")
    if not s.was_refused():
        return False
    s.note(f"a second Import without Replace Existing: {s.refusal_reason()}")
    s.forgive()

    replaced = import_object(
        s, "Import with Replace Existing", new_id, seeded_key(5), aes_256_attributes(), True
    )
    if replaced is None:
        return False
    got = kit.get_bytes(s, _text(first.unique_identifier) or "")
    if got is None:
        return False
    return s.ensure(got == kit.kit_bytes(5, 32), "Get returned the material of the first Import")


def storing(s: Session) -> None:
    # [operations/register/aes-256-symmetric-key]
    # Get gives the same bytes that were registered.
    # It makes 4 checks: Register | Get | Key Block | Key Value.
    # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0).
    # It sends, in KMIP 2.1, for Register:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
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
        OP,
        "Register",
        "AES-256 symmetric key",
        "Register (Symmetric Key, Raw key block); Get",
        register_aes_256,
    )
    s.also(OP, "Get")
    s.also(Area.BASE_OBJECT, "Key Block")
    s.also(Area.BASE_OBJECT, "Key Value")

    # Cosmian KMS sends Short Unique Identifier as a Text String, which the
    # library rejects; the second variant reads the response accepting it,
    # to check the rest.
    # [operations/export/attributes]
    # Export gives the bytes of the key and its attributes. The second check takes a Short Unique
    # Identifier that comes as text, which KMIP does not say, so that the rest can be read.
    # It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
    # key with its attributes, accepting a Text String as Short Unique Identifier.
    # KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
    # 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
    #   <Operation type="Enumeration" value="Export"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Export",
        "a symmetric key with its attributes, as the library reads it",
        "Register (AES-256); Activate; Export",
        export_symmetric,
        AS_THE_LIBRARY_READS,
    )
    # [operations/export/attributes]
    # Export gives the bytes of the key and its attributes. The second check takes a Short Unique
    # Identifier that comes as text, which KMIP does not say, so that the rest can be read.
    # It makes 2 checks: a symmetric key with its attributes, as the library reads it | a symmetric
    # key with its attributes, accepting a Text String as Short Unique Identifier.
    # KMIP: Export (6.1.18 in 2.0 and 2.1, 6.1.24 in 3.0); Short Unique Identifier (4.49 in 2.0,
    # 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1, for a symmetric key with its attributes, as the library reads it:
    #   <Operation type="Enumeration" value="Export"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Export",
        "a symmetric key with its attributes, accepting a Text String as Short Unique Identifier",
        "Register (AES-256); Activate; Export",
        export_symmetric,
        TOLERANT,
    )

    # [operations/import/what-export-returned-under-a-new]
    # What Export gave can be imported under an identifier that the client chooses: the new object
    # has the same bytes, and is Active as the first.
    # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); Export (6.1.18 in 2.0 and 2.1,
    # 6.1.24 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Import"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <State type="Enumeration" value="Active"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ActivationDate type="DateTime" value="$NOW"/>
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
        OP,
        "Import",
        "what Export returned, under a new identifier",
        "Register; Export (read accepting a Text String as Short Unique Identifier); Import "
        "(new Unique Identifier, the exported object and attributes); Get; Get Attributes",
        import_exported,
    )
    # [operations/import/replace-existing]
    # A second Import over the same identifier is refused without Replace Existing, and with it the
    # object has the new bytes.
    # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Import"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <ReplaceExisting type="Boolean" value="true"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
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
        OP,
        "Import",
        "Replace Existing",
        "Import (new identifier); Import again with Replace Existing and other material; Get",
        import_replace_existing,
    )
    # What moving the keys of a server to another needs (docs/transfer.md).
    # [operations/import/a-deactivated-key-of-another-server]
    # The server keeps the State and the dates that the key had in the server it comes from, and its
    # Alternative Name.
    # KMIP: Import (6.1.24 in 2.0, 6.1.25 in 2.1, 6.1.31 in 3.0); State (4.50 in 2.0, 4.57 in 2.1,
    # 4.67 in 3.0); Alternative Name (4.2).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Import"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$NAME_0"/>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <State type="Enumeration" value="Deactivated"/>
    #       <InitialDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    #       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    #       <DeactivationDate type="DateTime" value="2020-09-13T12:26:40+00:00"/>
    #       <AlternativeName>
    #         <AlternativeNameValue type="TextString" value="$NAME_1"/>
    #         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    #       </AlternativeName>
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
        OP,
        "Import",
        "a Deactivated key of another server, with its dates",
        "Import (new Unique Identifier; State Deactivated; Initial, Activation and Deactivation "
        "Date; Alternative Name); Get Attributes",
        import_of_another_server,
    )
    # [operations/register/a-key-of-another-server-with-its]
    # The server keeps an Activation Date in the past, the Original Creation Date and the
    # Alternative Name, and Locate finds the key by the last one.
    # KMIP: Register (6.1.39 in 2.0, 6.1.43 in 2.1, 6.1.50 in 3.0); Original Creation Date (4.38 in
    # 2.0 and 2.1, 4.43 in 3.0); Alternative Name (4.2).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Register"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #       <ActivationDate type="DateTime" value="2017-07-14T02:41:40+00:00"/>
    #       <OriginalCreationDate type="DateTime" value="2017-07-14T02:40:00+00:00"/>
    #       <AlternativeName>
    #         <AlternativeNameValue type="TextString" value="$NAME_0"/>
    #         <AlternativeNameType type="Enumeration" value="UninterpretedTextString"/>
    #       </AlternativeName>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_1"/>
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
        OP,
        "Register",
        "a key of another server, with its dates and an Alternative Name",
        "Register (AES-256; Activation Date in the past, Original Creation Date, Alternative "
        "Name); Get Attributes; Locate (Alternative Name)",
        register_of_another_server,
    )


# ---- Attribute operations -----------------------------------------------------------


def get_named_attributes(s: Session, argument: Any) -> bool:
    name = s.new_name()
    identifier = create_aes(s, 256, name, None)
    if identifier is None:
        return False
    wanted = (
        Tag.STATE,
        Tag.CRYPTOGRAPHIC_ALGORITHM,
        Tag.CRYPTOGRAPHIC_LENGTH,
        Tag.CRYPTOGRAPHIC_USAGE_MASK,
        Tag.NAME,
        Tag.OBJECT_TYPE,
    )
    found = kit.attributes(s, identifier, wanted)
    if found is None:
        return False
    expected = (
        Item.enumeration(Tag.STATE, State.PRE_ACTIVE),
        Item.enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES),
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
        Item.mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CIPHER_USAGE),
        kit.make_name(name),
        Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
    )
    for one in expected:
        if not s.ensure(
            kit.items_contain(found, one),
            f"{kit.item_line(one)} is not among {kit.items_line(found)}",
        ):
            return False
    return s.ensure(
        len(found) == len(wanted),
        f"asked for {len(wanted)} attributes, received {len(found)}: {kit.items_line(found)}",
    )


def get_all_attributes(s: Session, tolerant: bool) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    found = kit.all_attributes(s, identifier) if tolerant else kit.attributes(s, identifier)
    if found is None:
        return False
    # What is not an attribute of KMIP is, here, what has no name in the
    # specification: the ABI gives every attribute as an item, the ones the
    # Rust library keeps as Attribute::Other included.
    names = [s.tag_label(one.tag) for one in found]
    others = [s.tag_label(one.tag) for one in found if tag_name(one.tag) is None]
    s.note(f"attributes: {', '.join(names)}")
    if others:
        s.note(f"not KMIP attributes: {', '.join(others)}")
    return s.ensure(kit.items_get(found, Tag.STATE) is not None, f"no State among {quoted(names)}")


def get_attribute_list(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    listed = s.go("Get Attribute List", GetAttributeListRequest(unique_identifier=identifier))
    if listed is None:
        return False
    references = listed.attribute_references or ()
    # An Attribute Reference is the tag of a standard attribute, or a
    # structure naming a vendor's.
    names = []
    for reference in references:
        tag = reference.get_enumeration()
        if tag is not None:
            names.append(s.tag_label(tag))
        else:
            vendor = kit.child_text(reference, Tag.VENDOR_IDENTIFICATION)
            attribute = kit.child_text(reference, Tag.ATTRIBUTE_NAME)
            names.append(f"{vendor or ''}:{attribute or ''}")
    s.note(f"attributes: {', '.join(names)}")
    for expected in (Tag.STATE, Tag.CRYPTOGRAPHIC_ALGORITHM, Tag.NAME):
        is_listed = any(reference.get_enumeration() == expected for reference in references)
        if not s.ensure(is_listed, f"{s.tag_label(expected)} is not in the list {quoted(names)}"):
            return False
    return True


def add_attribute(s: Session, identifier: str, attribute: Item) -> bool:
    """Add Attribute."""
    request = AddAttributeRequest(unique_identifier=identifier, new_attribute=attribute)
    return s.go("Add Attribute", request) is not None


def set_attribute(s: Session, identifier: str, attribute: Item) -> bool:
    """Set Attribute."""
    request = SetAttributeRequest(unique_identifier=identifier, new_attribute=attribute)
    return s.go("Set Attribute", request) is not None


def modify_attribute(s: Session, identifier: str, current: Item | None, new_value: Item) -> bool:
    """Modify Attribute; `current` is None when the attribute has one value."""
    request = ModifyAttributeRequest(
        unique_identifier=identifier, current_attribute=current, new_attribute=new_value
    )
    return s.go("Modify Attribute", request) is not None


def delete_attribute(
    s: Session, identifier: str, current: Item | None, reference: Item | None
) -> bool:
    """Delete Attribute, by one of the two ways of naming it."""
    request = DeleteAttributeRequest(
        unique_identifier=identifier, current_attribute=current, attribute_reference=reference
    )
    return s.go("Delete Attribute", request) is not None


def add_single_valued(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    comment = Item.text(Tag.COMMENT, "added by kmipkit")
    if not add_attribute(s, identifier, comment):
        return False
    found = kit.attribute(s, identifier, Tag.COMMENT)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(kit.item_equal(found, comment), f"Get Attributes returned {maybe_line(found)}")


def with_two_names(s: Session) -> tuple[str, Item, Item] | None:
    """Create with a Name and Add Attribute of a second one, read back: the
    key and both names."""
    name = s.new_name()
    identifier = create_aes(s, 256, name, None)
    if identifier is None:
        return None
    first, second = kit.make_name(name), kit.make_name(s.new_name())
    if not add_attribute(s, identifier, second):
        return None
    names = kit.attributes(s, identifier, [Tag.NAME])
    if names is None:
        return None
    for one in (first, second):
        if not s.ensure(
            kit.items_contain(names, one),
            f"{kit.item_line(one)} is not among {kit.items_line(names)}",
        ):
            return None
    return identifier, first, second


def add_multi_valued(s: Session, argument: Any) -> bool:
    return with_two_names(s) is not None


def set_attribute_twice(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None or not set_attribute(s, identifier, Item.text(Tag.DESCRIPTION, "first")):
        return False
    second = Item.text(Tag.DESCRIPTION, "second")
    if not set_attribute(s, identifier, second):
        return False
    found = kit.attributes(s, identifier, [Tag.DESCRIPTION])
    if found is None:
        return False
    return s.ensure(only_item(found, second), f"Get Attributes returned {kit.items_line(found)}")


def modify_single_valued(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None or not add_attribute(s, identifier, Item.text(Tag.COMMENT, "before")):
        return False
    after = Item.text(Tag.COMMENT, "after")
    if not modify_attribute(s, identifier, None, after):
        return False
    found = kit.attributes(s, identifier, [Tag.COMMENT])
    if found is None:
        return False
    return s.ensure(only_item(found, after), f"Get Attributes returned {kit.items_line(found)}")


def modify_multi_valued(s: Session, argument: Any) -> bool:
    made = with_two_names(s)
    if made is None:
        return False
    identifier, first, second = made
    third = kit.make_name(s.new_name())
    if not modify_attribute(s, identifier, first, third):
        return False
    found = kit.attributes(s, identifier, [Tag.NAME])
    if found is None:
        return False
    return s.ensure(
        len(found) == 2 and kit.items_contain(found, second) and kit.items_contain(found, third),
        f"Get Attributes returned {kit.items_line(found)}, expected {kit.item_line(second)} "
        f"and {kit.item_line(third)}",
    )


def delete_by_reference(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    comment = Item.text(Tag.COMMENT, "to delete")
    if identifier is None or not add_attribute(s, identifier, comment):
        return False
    added = kit.attribute(s, identifier, Tag.COMMENT)
    if isinstance(added, kit.Failed) or not s.ensure(
        kit.item_equal(added, comment),
        f"after Add Attribute, Get Attributes returned {maybe_line(added)}",
    ):
        return False
    if not delete_attribute(s, identifier, None, kit.make_reference(Tag.COMMENT)):
        return False
    found = kit.attribute(s, identifier, Tag.COMMENT)
    if isinstance(found, kit.Failed):
        return False
    return s.ensure(found is None, f"the Comment is still there: {maybe_line(found)}")


def delete_by_current(s: Session, argument: Any) -> bool:
    made = with_two_names(s)
    if made is None:
        return False
    identifier, first, second = made
    if not delete_attribute(s, identifier, second, None):
        return False
    found = kit.attributes(s, identifier, [Tag.NAME])
    if found is None:
        return False
    return s.ensure(
        only_item(found, first),
        f"Get Attributes returned {kit.items_line(found)}",
    )


def adjust_interval(s: Session, argument: Any) -> bool:
    identifier = create_aes(s, 256, None, Item.interval(Tag.PROTECTION_PERIOD, 100))
    if identifier is None:
        return False
    request = AdjustAttributeRequest(
        unique_identifier=identifier,
        attribute_reference=kit.make_reference(Tag.PROTECTION_PERIOD),
        adjustment_type=AdjustmentType.INCREMENT,
        adjustment_value=Item.interval(Tag.ADJUSTMENT_VALUE, 5),
    )
    if s.go("Adjust Attribute", request) is None:
        return False
    found = kit.attribute(s, identifier, Tag.PROTECTION_PERIOD)
    if isinstance(found, kit.Failed):
        return False
    expected = Item.interval(Tag.PROTECTION_PERIOD, 105)
    return s.ensure(kit.item_equal(found, expected), f"Get Attributes returned {maybe_line(found)}")


def attributes(s: Session) -> None:
    # [operations/get-attributes/named-attributes]
    # The server gives the six attributes that were asked for, with the values of the Create, and no
    # other.
    # KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="State"/>
    #     <AttributeReference type="Enumeration" value="CryptographicAlgorithm"/>
    #     <AttributeReference type="Enumeration" value="CryptographicLength"/>
    #     <AttributeReference type="Enumeration" value="CryptographicUsageMask"/>
    #     <AttributeReference type="Enumeration" value="Name"/>
    #     <AttributeReference type="Enumeration" value="ObjectType"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get Attributes",
        "named attributes",
        "Create; Get Attributes (State, Cryptographic Algorithm, Cryptographic Length, "
        "Cryptographic Usage Mask, Name, Object Type)",
        get_named_attributes,
    )
    # [operations/get-attributes/all]
    # Asked for no attribute in particular, the server gives them all: the State at least. The
    # second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
    # that the rest can be read.
    # It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
    # Text String as Short Unique Identifier.
    # KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
    # 2.0, 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1, for all attributes, as the library reads them:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get Attributes",
        "all attributes, as the library reads them",
        "Create; Get Attributes with no Attribute Reference",
        get_all_attributes,
        AS_THE_LIBRARY_READS,
    )
    # [operations/get-attributes/all]
    # Asked for no attribute in particular, the server gives them all: the State at least. The
    # second check takes a Short Unique Identifier that comes as text, which KMIP does not say, so
    # that the rest can be read.
    # It makes 2 checks: all attributes, as the library reads them | all attributes, accepting a
    # Text String as Short Unique Identifier.
    # KMIP: Get Attributes (6.1.20 in 2.0 and 2.1, 6.1.26 in 3.0); Short Unique Identifier (4.49 in
    # 2.0, 4.56 in 2.1, 4.62 in 3.0).
    # It sends, in KMIP 2.1, for all attributes, as the library reads them:
    #   <Operation type="Enumeration" value="GetAttributes"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get Attributes",
        "all attributes, accepting a Text String as Short Unique Identifier",
        "Create; Get Attributes with no Attribute Reference",
        get_all_attributes,
        TOLERANT,
    )

    # [operations/get-attribute-list/a-symmetric-key]
    # The server says which attributes the key has: those it always has are in the list.
    # KMIP: Get Attribute List (6.1.21 in 2.0 and 2.1, 6.1.27 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetAttributeList"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get Attribute List",
        "a symmetric key",
        "Create; Get Attribute List",
        get_attribute_list,
    )

    # [operations/add-attribute/a-single-valued-attribute-not-yet]
    # A Comment that the key did not have is there afterwards.
    # KMIP: Add Attribute (6.1.2); Comment (4.9).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="AddAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Comment type="TextString" value="added by kmipkit"/>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Add Attribute",
        "a single-valued attribute not yet set",
        "Create; Add Attribute (Comment); Get Attributes (Comment)",
        add_single_valued,
    )
    # [operations/add-attribute/another-instance-of-a-multi-valued]
    # A second Name is there afterwards, beside the first.
    # KMIP: Add Attribute (6.1.2); Name (4.32 in 2.0 and 2.1, 4.36 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="AddAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Add Attribute",
        "another instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes (Name)",
        add_multi_valued,
    )

    # [operations/set-attribute/replace-the-value-of-an-attribute]
    # The second value takes the place of the first: the key has one Description.
    # KMIP: Set Attribute (6.1.47 in 2.0, 6.1.51 in 2.1, 6.1.58 in 3.0); Description (4.19 in 2.0
    # and 2.1, 4.22 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SetAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Description type="TextString" value="first"/>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Set Attribute",
        "replace the value of an attribute",
        "Create; Set Attribute (Description) twice; Get Attributes (Description)",
        set_attribute_twice,
    )

    # [operations/modify-attribute/a-single-valued-attribute]
    # The new Comment takes the place of the one there was.
    # KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Comment (4.9).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ModifyAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <NewAttribute>
    #       <Comment type="TextString" value="after"/>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Modify Attribute",
        "a single-valued attribute",
        "Create; Add Attribute (Comment); Modify Attribute (New Attribute: Comment); Get "
        "Attributes",
        modify_single_valued,
    )
    # [operations/modify-attribute/one-instance-of-a-multi-valued]
    # Of two Names, the one given as Current Attribute changes, and the other stays.
    # KMIP: Modify Attribute (6.1.33 in 2.0, 6.1.34 in 2.1, 6.1.40 in 3.0); Name (4.32 in 2.0 and
    # 2.1, 4.36 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ModifyAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CurrentAttribute>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </CurrentAttribute>
    #     <NewAttribute>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_1"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </NewAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Modify Attribute",
        "one instance of a multi-valued attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Modify Attribute "
        "(Current Attribute: the first Name, New Attribute: a third Name); Get Attributes",
        modify_multi_valued,
    )

    # [operations/delete-attribute/by-attribute-reference]
    # The Comment, named by its tag, is no longer there.
    # KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Comment (4.9).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeleteAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="Comment"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Delete Attribute",
        "by Attribute Reference",
        "Create; Add Attribute (Comment); Get Attributes; Delete Attribute (Attribute "
        "Reference: Comment); Get Attributes",
        delete_by_reference,
    )
    # [operations/delete-attribute/by-current-attribute]
    # Of two Names, the one given with its value is no longer there, and the other stays.
    # KMIP: Delete Attribute (6.1.13 in 2.0 and 2.1, 6.1.18 in 3.0); Name (4.32 in 2.0 and 2.1, 4.36
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeleteAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CurrentAttribute>
    #       <Name>
    #         <NameValue type="TextString" value="$NAME_0"/>
    #         <NameType type="Enumeration" value="UninterpretedTextString"/>
    #       </Name>
    #     </CurrentAttribute>
    #   </RequestPayload>
    s.check(
        OP,
        "Delete Attribute",
        "by Current Attribute",
        "Create with a Name; Add Attribute (a second Name); Get Attributes; Delete Attribute "
        "(Current Attribute: the second Name); Get Attributes",
        delete_by_current,
    )

    # [operations/adjust-attribute/increment-an-interval]
    # A Protection Period of 100 seconds that is incremented by 5 is of 105.
    # KMIP: Adjust Attribute (6.1.3); Protection Period (4.43 in 2.0 and 2.1, 4.49 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="AdjustAttribute"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <AttributeReference type="Enumeration" value="ProtectionPeriod"/>
    #     <AdjustmentType type="Enumeration" value="Increment"/>
    #     <AdjustmentValue type="Interval" value="5"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Adjust Attribute",
        "increment an Interval",
        "Create (Protection Period 100); Adjust Attribute (Protection Period, Increment, 5); "
        "Get Attributes",
        adjust_interval,
    )


# ---- Encrypt, Decrypt, Sign, Signature Verify, MAC, MAC Verify, Hash, RNG --------


def encrypt_gcm(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(6, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if identifier is None:
        return False
    plaintext = b"a message for one reader"
    # Random IV is how a client asks the server for the IV (KMIP 2.1, section
    # 4.16): without it a server may refuse.
    request = EncryptRequest(
        unique_identifier=identifier, cryptographic_parameters=gcm_random_iv(), data=plaintext
    )
    encrypted = s.go("Encrypt", request)
    if encrypted is None:
        return False
    if encrypted.data is None:
        return s.fail_wrong("no Data")
    if encrypted.iv_counter_nonce is None:
        return s.fail_wrong("no IV/Counter/Nonce in the response")
    if encrypted.authenticated_encryption_tag is None:
        return s.fail_wrong("no Authenticated Encryption Tag in the response")
    if not kit.is_sealed(s, encrypted.iv_counter_nonce, encrypted.authenticated_encryption_tag):
        return False
    opened = local.open_aead(
        local.aes_gcm(material),
        material,
        encrypted.iv_counter_nonce,
        b"",
        encrypted.data,
        encrypted.authenticated_encryption_tag,
    )
    same = opened is not None and opened == plaintext
    return s.ensure(same, "OpenSSL cannot decrypt what the server encrypted")


def decrypt_gcm(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(7, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if identifier is None:
        return False
    plaintext = b"a message for one reader"
    iv = kit.kit_bytes(8, 12)
    sealed = local.ok(s, local.seal(local.aes_gcm(material), material, iv, b"", plaintext))
    if sealed is None:
        return False
    ciphertext, tag = sealed
    request = DecryptRequest(
        unique_identifier=identifier,
        cryptographic_parameters=gcm(),
        data=ciphertext,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
    )
    decrypted = s.go("Decrypt", request)
    if decrypted is None:
        return False
    return s.ensure(
        decrypted.data is not None and decrypted.data == plaintext,
        "Decrypt returned other data",
    )


def pss_sha256() -> Item:
    """The parameters of RSASSA-PSS with SHA-256."""
    return kit.padded(CryptographicAlgorithm.RSA, PaddingMethod.PSS, HashingAlgorithm.SHA_256)


def sign_pss(s: Session, argument: Any) -> bool:
    pair = kit.key_pair(
        s,
        CryptographicAlgorithm.RSA,
        2048,
        0,
        CryptographicUsageMask.SIGN,
        CryptographicUsageMask.VERIFY,
    )
    if pair is None:
        return False
    private_id, public_id = pair
    data = b"signed by the server"
    request = SignRequest(
        unique_identifier=private_id, cryptographic_parameters=pss_sha256(), data=data
    )
    signed_data = s.go("Sign", request)
    if signed_data is None:
        return False
    if signed_data.signature_data is None:
        return s.fail_wrong("no Signature Data")
    spki = kit.public_key_info(s, public_id)
    if spki is None:
        return False
    key = local.ok(s, local.public_key_from_der(spki))
    if key is None:
        return False
    valid = local.ok(
        s,
        local.verify(
            key,
            HashingAlgorithm.SHA_256,
            local.RsaScheme.PSS,
            data,
            signed_data.signature_data,
        ),
    )
    if valid is None:
        return False
    return s.ensure(valid, "OpenSSL does not accept the server's signature")


def expect_invalid(s: Session, what: str, answered: bool, indicator: int) -> bool:
    """Settles a verification that must not say Valid: the server may answer
    Invalid or refuse. `answered` is whether the request succeeded, and
    `indicator` the Validity Indicator of its response (0: none)."""
    if answered:
        return s.ensure(
            indicator == ValidityIndicator.INVALID,
            f"{what} gives {maybe_enum(s, Tag.VALIDITY_INDICATOR, indicator)}, expected Invalid",
        )
    if not s.was_refused():
        return False
    s.note(f"{what}: refused with {s.refusal_reason()} instead of answering Invalid")
    s.forgive()
    return True


def signature_verify_pss(s: Session, argument: Any) -> bool:
    key = local.rsa_key()
    spki = local.ok(s, local.public_key_to_der(key))
    if spki is None:
        return False
    item = kit.make_key(
        Tag.PUBLIC_KEY,
        kit.make_key_block(KeyFormatType.X_509, spki, CryptographicAlgorithm.RSA, 2048),
    )
    public_id = kit.register(
        s,
        item,
        kit.key_attributes(CryptographicAlgorithm.RSA, 2048, CryptographicUsageMask.VERIFY),
    )
    if public_id is None or not kit.activate(s, public_id):
        return False
    data = b"signed by the client"
    signature = local.ok(s, local.sign(key, HashingAlgorithm.SHA_256, local.RsaScheme.PSS, data))
    if signature is None:
        return False
    verified = s.go(
        "Signature Verify",
        SignatureVerifyRequest(
            unique_identifier=public_id,
            cryptographic_parameters=pss_sha256(),
            data=data,
            signature_data=signature,
        ),
    )
    if verified is None:
        return False
    if not s.ensure(
        verified.validity_indicator == ValidityIndicator.VALID,
        f"a valid signature gives "
        f"{maybe_enum(s, Tag.VALIDITY_INDICATOR, verified.validity_indicator)}",
    ):
        return False
    altered = s.go(
        "Signature Verify of altered data",
        SignatureVerifyRequest(
            unique_identifier=public_id,
            cryptographic_parameters=pss_sha256(),
            data=b"signed by someone else",
            signature_data=signature,
        ),
    )
    return expect_invalid(
        s,
        "Signature Verify of altered data",
        altered is not None,
        altered.validity_indicator if altered is not None else 0,
    )


def hmac_sha256() -> Item:
    """The parameters that name HMAC-SHA256 and nothing else."""
    return kit.padded(CryptographicAlgorithm.HMAC_SHA256, 0, 0)


def mac_hmac(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(9, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.HMAC_SHA256, material, MAC_USAGE)
    if identifier is None:
        return False
    data = b"authenticated by the server"
    request = MacRequest(
        unique_identifier=identifier, cryptographic_parameters=hmac_sha256(), data=data
    )
    mac = s.go("MAC", request)
    if mac is None:
        return False
    # Absent on one side and present on the other is different too.
    expected = local.hmac(HashingAlgorithm.SHA_256, material, data)
    return s.ensure(
        mac.mac_data == expected,
        f"MAC Data is {kit.hex_of(mac.mac_data or b'')}, "
        f"OpenSSL computes {kit.hex_of(expected or b'')}",
    )


def mac_verify_hmac(s: Session, argument: Any) -> bool:
    material = kit.kit_bytes(10, 32)
    identifier = kit.register_symmetric(s, CryptographicAlgorithm.HMAC_SHA256, material, MAC_USAGE)
    if identifier is None:
        return False
    data = b"authenticated by the client"
    mac = local.ok(s, local.hmac(HashingAlgorithm.SHA_256, material, data))
    if mac is None:
        return False
    verified = s.go(
        "MAC Verify",
        MacVerifyRequest(
            unique_identifier=identifier,
            cryptographic_parameters=hmac_sha256(),
            data=data,
            mac_data=mac,
        ),
    )
    if verified is None:
        return False
    if not s.ensure(
        verified.validity_indicator == ValidityIndicator.VALID,
        f"a valid MAC gives {maybe_enum(s, Tag.VALIDITY_INDICATOR, verified.validity_indicator)}",
    ):
        return False
    altered = s.go(
        "MAC Verify of altered data",
        MacVerifyRequest(
            unique_identifier=identifier,
            cryptographic_parameters=hmac_sha256(),
            data=b"something else",
            mac_data=mac,
        ),
    )
    return expect_invalid(
        s,
        "MAC Verify of altered data",
        altered is not None,
        altered.validity_indicator if altered is not None else 0,
    )


def hash_sha256(s: Session, argument: Any) -> bool:
    data = b"abc"
    parameters = kit.make_parameters(
        kit.CryptoParameters(hashing_algorithm=HashingAlgorithm.SHA_256)
    )
    hashed = s.go("Hash", HashRequest(cryptographic_parameters=parameters, data=data))
    if hashed is None:
        return False
    expected = local.ok(s, local.hashed(HashingAlgorithm.SHA_256, data))
    if expected is None:
        return False
    return s.ensure(
        hashed.data is not None and hashed.data == expected,
        "the digest is not SHA-256 of the data",
    )


def rng_retrieve_twice(s: Session, argument: Any) -> bool:
    first = s.go("RNG Retrieve", RngRetrieveRequest(data_length=32))
    if first is None:
        return False
    second = s.go("RNG Retrieve", RngRetrieveRequest(data_length=32))
    if second is None:
        return False
    if not s.ensure(
        len(first.data) == 32 and len(second.data) == 32,
        f"the server returned {len(first.data)} and {len(second.data)} bytes",
    ):
        return False
    return s.ensure(first.data != second.data, "two requests returned the same bytes")


def rng_seed_32(s: Session, argument: Any) -> bool:
    seeded = s.go("RNG Seed", RngSeedRequest(data=kit.kit_bytes(11, 32)))
    if seeded is None:
        return False
    s.note(f"Data Length in the response: {seeded.data_length}")
    return s.ensure(
        0 <= seeded.data_length <= 32,
        f"the server says it used {seeded.data_length} of 32 bytes",
    )


def cryptography(s: Session) -> None:
    # [operations/encrypt/aes-256-gcm-iv-from-the-server]
    # The server makes the IV, because it is asked for a Random IV, and gives it with the tag:
    # OpenSSL opens the result with the key that was registered.
    # It makes 3 checks: Encrypt | Data | Authenticated Encryption Tag.
    # KMIP: Encrypt (6.1.17 in 2.0 and 2.1, 6.1.23 in 3.0); Cryptographic Parameters (4.16 in 2.0
    # and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1, for Encrypt:
    #   <Operation type="Enumeration" value="Encrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <RandomIV type="Boolean" value="true"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(24 bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Encrypt",
        "AES-256-GCM, IV from the server",
        "Register; Encrypt (AES, GCM, Random IV, no IV/Counter/Nonce); decrypt here with OpenSSL",
        encrypt_gcm,
    )
    s.also(Area.BASE_OBJECT, "Data")
    s.also(Area.BASE_OBJECT, "Authenticated Encryption Tag")
    # [operations/decrypt/aes-256-gcm-encrypted-here]
    # What OpenSSL encrypted with the key that was registered, the server decrypts, with the IV and
    # the tag it is given.
    # KMIP: Decrypt (6.1.11 in 2.0 and 2.1, 6.1.16 in 3.0); Cryptographic Parameters (4.16 in 2.0
    # and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Decrypt"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <BlockCipherMode type="Enumeration" value="GCM"/>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <TagLength type="Integer" value="16"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(24 bytes)"/>
    #     <IVCounterNonce type="ByteString" value="0827466584A3C2E1001F3E5D"/>
    #     <AuthenticatedEncryptionTag type="ByteString" value="BD6AFF6A56C9BBC5008A06C45B9A0E86"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Decrypt",
        "AES-256-GCM, encrypted here",
        "Register; Activate; encrypt here with OpenSSL; Decrypt (AES, GCM, IV, tag)",
        decrypt_gcm,
    )

    # [operations/sign/rsa-2048-rsassa-pss-with-sha-256]
    # OpenSSL verifies the signature with the public key of the pair that the server made.
    # It makes 2 checks: Sign | Signature Data.
    # KMIP: Sign (6.1.49 in 2.0, 6.1.55 in 2.1, 6.1.62 in 3.0); Cryptographic Parameters (4.16 in
    # 2.0 and 2.1, 4.18 in 3.0).
    # It sends, in KMIP 2.1, for Sign:
    #   <Operation type="Enumeration" value="Sign"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PSS"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <SaltLength type="Integer" value="32"/>
    #       <MaskGenerator type="Enumeration" value="MGF1"/>
    #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(20 bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Sign",
        "RSA-2048, RSASSA-PSS with SHA-256",
        "Create Key Pair (RSA 2048); Activate; Sign (RSA, PSS, SHA-256); Get the public key; "
        "verify here with OpenSSL",
        sign_pss,
    )
    s.also(Area.BASE_OBJECT, "Signature Data")
    # [operations/signature-verify/rsa-2048-rsassa-pss-with-sha-256]
    # A signature made by OpenSSL is Valid for its data, and is not for other data.
    # KMIP: Signature Verify (6.1.50 in 2.0, 6.1.56 in 2.1, 6.1.63 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SignatureVerify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <PaddingMethod type="Enumeration" value="PSS"/>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <SaltLength type="Integer" value="32"/>
    #       <MaskGenerator type="Enumeration" value="MGF1"/>
    #       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(20 bytes)"/>
    #     <SignatureData type="ByteString" value="(bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Signature Verify",
        "RSA-2048, RSASSA-PSS with SHA-256, signed here",
        "Register an RSA public key (X.509); Activate; sign here with OpenSSL; Signature "
        "Verify (valid, then altered data)",
        signature_verify_pss,
    )

    # [operations/mac/hmac-sha256]
    # The MAC is the one that OpenSSL computes with the same key.
    # It makes 2 checks: MAC | MAC Data.
    # KMIP: MAC (6.1.31 in 2.0, 6.1.32 in 2.1, 6.1.38 in 3.0).
    # It sends, in KMIP 2.1, for MAC:
    #   <Operation type="Enumeration" value="MAC"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(27 bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "MAC",
        "HMAC-SHA256",
        "Register (HMAC-SHA256 key); Activate; MAC; compare with OpenSSL",
        mac_hmac,
    )
    s.also(Area.BASE_OBJECT, "MAC Data")
    # [operations/mac-verify/hmac-sha256-computed-here]
    # A MAC computed by OpenSSL is Valid for its data, and is not for other data.
    # KMIP: MAC Verify (6.1.32 in 2.0, 6.1.33 in 2.1, 6.1.39 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="MACVerify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <CryptographicParameters>
    #       <CryptographicAlgorithm type="Enumeration" value="HMAC_SHA256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="(27 bytes)"/>
    #     <MACData type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "MAC Verify",
        "HMAC-SHA256, computed here",
        "Register (HMAC-SHA256 key); Activate; MAC Verify (valid, then altered data)",
        mac_verify_hmac,
    )

    # [operations/hash/sha-256]
    # The hash is the one that OpenSSL computes.
    # KMIP: Hash (6.1.23 in 2.0, 6.1.24 in 2.1, 6.1.30 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Hash"/>
    #   <RequestPayload>
    #     <CryptographicParameters>
    #       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #     </CryptographicParameters>
    #     <Data type="ByteString" value="616263"/>
    #   </RequestPayload>
    s.check(OP, "Hash", "SHA-256", "Hash (SHA-256); compare with OpenSSL", hash_sha256)

    # [operations/rng-retrieve/32-bytes]
    # The server gives 32 random bytes, and others the second time.
    # It makes 2 checks: RNG Retrieve | Data Length.
    # KMIP: RNG Retrieve (6.1.45 in 2.0, 6.1.49 in 2.1, 6.1.56 in 3.0).
    # It sends, in KMIP 2.1, for RNG Retrieve:
    #   <Operation type="Enumeration" value="RNGRetrieve"/>
    #   <RequestPayload>
    #     <DataLength type="Integer" value="32"/>
    #   </RequestPayload>
    s.check(
        OP,
        "RNG Retrieve",
        "32 bytes",
        "RNG Retrieve (Data Length 32), twice",
        rng_retrieve_twice,
    )
    s.also(Area.BASE_OBJECT, "Data Length")
    # [operations/rng-seed/32-bytes]
    # The server takes a seed, and says how many of its 32 bytes it used.
    # KMIP: RNG Seed (6.1.46 in 2.0, 6.1.50 in 2.1, 6.1.57 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="RNGSeed"/>
    #   <RequestPayload>
    #     <Data type="ByteString" value="(32 bytes)"/>
    #   </RequestPayload>
    s.check(OP, "RNG Seed", "32 bytes", "RNG Seed (Data: 32 bytes)", rng_seed_32)


# ---- Derive Key, Re-key, Re-key Key Pair, Create Key Pair -------------------------


def create_key_pair_rsa(s: Session, argument: Any) -> bool:
    pair = kit.create_key_pair(
        s,
        CryptographicAlgorithm.RSA,
        2048,
        0,
        CryptographicUsageMask.SIGN,
        CryptographicUsageMask.VERIFY,
    )
    if pair is None:
        return False
    private_id, public_id = pair
    private_object = kit.get(s, private_id)
    if private_object is None:
        return False
    if not s.ensure(
        kit.object_type(private_object) == ObjectType.PRIVATE_KEY,
        f"the private key is a {kit.describe(s, private_object)}",
    ):
        return False
    public_object = kit.get(s, public_id)
    if public_object is None:
        return False
    if not s.ensure(
        kit.object_type(public_object) == ObjectType.PUBLIC_KEY,
        f"the public key is a {kit.describe(s, public_object)}",
    ):
        return False
    return expect_link(s, private_id, LinkType.PUBLIC_KEY_LINK, public_id) and expect_link(
        s, public_id, LinkType.PRIVATE_KEY_LINK, private_id
    )


def derive_key_pbkdf2(s: Session, argument: Any) -> bool:
    # Not a credential: the input of the PBKDF2 check, known on both sides
    # so that the key the server derives can be compared. SonarCloud S2068.
    password = b"correct horse battery staple"  # NOSONAR
    base = register_password(s, password)
    if base is None:
        return False
    salt = kit.kit_bytes(12, 16)
    parameters = Item.structure(
        Tag.DERIVATION_PARAMETERS,
        kit.make_parameters(kit.CryptoParameters(hashing_algorithm=HashingAlgorithm.SHA_256)),
        Item.bytes(Tag.SALT, salt),
        Item.integer(Tag.ITERATION_COUNT, 1000),
    )
    request = DeriveKeyRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=[base],
        derivation_method=DerivationMethod.PBKDF2,
        derivation_parameters=parameters,
        attributes=aes_256_attributes(),
    )
    derived = s.go("Derive Key", request)
    if derived is None:
        return False
    derived_id = _text(derived.unique_identifier)
    s.track(derived_id)
    key = kit.get_bytes(s, derived_id or "")
    if key is None:
        return False
    expected = local.pbkdf2(HashingAlgorithm.SHA_256, password, salt, 1000, 32)
    same = expected is not None and key == expected
    return s.ensure(same, "the derived key is not PBKDF2-HMAC-SHA256 of the password")


def re_key_active(s: Session, argument: Any) -> bool:
    old = kit.active_aes(s, 256, CIPHER_USAGE)
    if old is None:
        return False
    # Before Re-key: after it a server may have deactivated the old key, and
    # not let Get read it.
    old_key = kit.get_bytes(s, old)
    if old_key is None:
        return False
    new_id = kit.re_key(s, old)
    if new_id is None:
        return False
    new_key = kit.get_bytes(s, new_id)
    if new_key is None:
        return False
    state = kit.state(s, old)
    if state is None:
        return False
    s.note(f"State of the old key: {s.enum_name(Tag.STATE, state)}")
    different = new_key != old_key
    if not s.ensure(len(new_key) == 32 and different, "the new key is not a different 256-bit key"):
        return False
    return expect_link(s, new_id, LinkType.REPLACED_OBJECT_LINK, old) and expect_link(
        s, old, LinkType.REPLACEMENT_OBJECT_LINK, new_id
    )


def re_key_with_offset(s: Session, argument: Any) -> bool:
    old = kit.active_aes(s, 256, CIPHER_USAGE)
    if old is None:
        return False
    new_id = kit.re_key(s, old, 3600)
    if new_id is None:
        return False
    state = kit.state(s, new_id)
    if state is None:
        return False
    state_name = s.enum_name(Tag.STATE, state)
    s.note(f"State of the new key: {state_name}")
    # Activation Date = Initial Date + Offset, so the key is not
    # active yet (2.1 §6.1.40).
    if not s.ensure(
        state == State.PRE_ACTIVE,
        f"the new key is {state_name}; with an Offset in the future it must be Pre-Active",
    ):
        return False
    dates = kit.attributes(s, new_id, [Tag.INITIAL_DATE, Tag.ACTIVATION_DATE])
    if dates is None:
        return False
    initial, activation = (
        found.get_date_time() if found is not None else None
        for found in (kit.items_get(dates, tag) for tag in (Tag.INITIAL_DATE, Tag.ACTIVATION_DATE))
    )
    # A few seconds: the server may read its clock twice.
    return s.ensure(
        initial is not None and activation is not None and abs(activation - initial - 3600) <= 5,
        f"Initial Date {_maybe_number(initial)} and Activation Date "
        f"{_maybe_number(activation)} are not 3600 seconds apart",
    )


def _maybe_number(number: int | None) -> str:
    """A number that may be absent, as Rust prints an Option."""
    return "None" if number is None else f"Some({number})"


def re_key_key_pair_rsa(s: Session, argument: Any) -> bool:
    pair = kit.key_pair(
        s,
        CryptographicAlgorithm.RSA,
        2048,
        0,
        CryptographicUsageMask.SIGN,
        CryptographicUsageMask.VERIFY,
    )
    if pair is None:
        return False
    private_id, public_id = pair
    answer = s.go("Re-key Key Pair", ReKeyKeyPairRequest(private_key_unique_identifier=private_id))
    if answer is None:
        return False
    new_private = _text(answer.private_key_unique_identifier) or ""
    new_public = _text(answer.public_key_unique_identifier) or ""
    s.track(new_public)
    s.track(new_private)
    if not s.ensure(new_private != private_id, "Re-key Key Pair returned the same private key"):
        return False
    if not s.ensure(new_public != public_id, "Re-key Key Pair returned the same public key"):
        return False
    return (
        expect_link(s, new_private, LinkType.PUBLIC_KEY_LINK, new_public)
        and expect_link(s, new_private, LinkType.REPLACED_OBJECT_LINK, private_id)
        and expect_link(s, private_id, LinkType.REPLACEMENT_OBJECT_LINK, new_private)
    )


def key_derivation_and_rotation(s: Session) -> None:
    # [operations/create-key-pair/rsa-2048]
    # Get gives a private and a public key, and each has a Link to the other.
    # KMIP: Create Key Pair (6.1.9 in 2.0 and 2.1, 6.1.11 in 3.0); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="CreateKeyPair"/>
    #   <RequestPayload>
    #     <CommonAttributes>
    #       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
    #       <CryptographicLength type="Integer" value="2048"/>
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
        OP,
        "Create Key Pair",
        "RSA-2048",
        "Create Key Pair (RSA, 2048, Sign / Verify); Get both; Get Attributes (Link)",
        create_key_pair_rsa,
    )

    # [operations/derive-key/pbkdf2-with-hmac-sha256]
    # The key derived from a password is the one that OpenSSL derives with the same salt and
    # iterations.
    # KMIP: Derive Key (6.1.14 in 2.0 and 2.1, 6.1.19 in 3.0); Derivation Parameters (7.8 in 2.0,
    # 7.12 in 2.1, 7.13 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DeriveKey"/>
    #   <RequestPayload>
    #     <ObjectType type="Enumeration" value="SymmetricKey"/>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <DerivationMethod type="Enumeration" value="PBKDF2"/>
    #     <DerivationParameters>
    #       <CryptographicParameters>
    #         <HashingAlgorithm type="Enumeration" value="SHA_256"/>
    #       </CryptographicParameters>
    #       <Salt type="ByteString" value="0C2B4A6988A7C6E504234261809FBEDD"/>
    #       <IterationCount type="Integer" value="1000"/>
    #     </DerivationParameters>
    #     <Attributes>
    #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #       <CryptographicLength type="Integer" value="256"/>
    #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Derive Key",
        "PBKDF2 with HMAC-SHA256",
        "Register (Secret Data, Password, Derive Key); Activate; Derive Key (PBKDF2, SHA-256, "
        "salt, 1000 iterations, AES-256); Get; compare with OpenSSL",
        derive_key_pbkdf2,
    )

    # [operations/re-key/an-active-aes-key]
    # The new key is another object with other bytes, and is linked to the old one, which stays.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Re-key",
        "an Active AES key",
        "Create; Activate; Get; Re-key; Get the new key; Get Attributes (Link) of both",
        re_key_active,
    )
    # [operations/re-key/with-an-offset]
    # With an Offset of an hour the new key is Pre-Active, and its Activation Date is an hour after
    # its Initial Date.
    # KMIP: Re-key (6.1.42 in 2.0, 6.1.46 in 2.1, 6.1.53 in 3.0); Activation Date (4.1); Initial
    # Date (4.25 in 2.0 and 2.1, 4.28 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKey"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Offset type="Interval" value="3600"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Re-key",
        "with an Offset",
        "Create; Activate; Re-key (Offset 3600); Get Attributes (State, Initial Date, "
        "Activation Date)",
        re_key_with_offset,
    )

    # [operations/re-key-key-pair/an-active-rsa-2048-pair]
    # Both keys of the new pair are other objects, linked to the old ones.
    # KMIP: Re-key Key Pair (6.1.43 in 2.0, 6.1.47 in 2.1, 6.1.54 in 3.0); Link (4.31 in 2.0 and
    # 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReKeyKeyPair"/>
    #   <RequestPayload>
    #     <PrivateKeyUniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Re-key Key Pair",
        "an Active RSA-2048 pair",
        "Create Key Pair; Activate; Re-key Key Pair; Get Attributes (Link) of the new and old "
        "private keys",
        re_key_key_pair_rsa,
    )


def register_password(s: Session, password: bytes) -> str | None:
    """Registers and activates a password as Secret Data to derive keys from."""
    # A Raw key block with its length and no algorithm.
    bits = len(password) * 8
    secret = Item.structure(
        Tag.SECRET_DATA,
        Item.enumeration(Tag.SECRET_DATA_TYPE, SecretDataType.PASSWORD),
        kit.make_key_block(KeyFormatType.RAW, password, 0, bits),
    )
    attributes = Attributes().add_mask(
        Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.DERIVE_KEY
    )
    identifier = kit.register(s, secret, attributes)
    if identifier is None or not kit.activate(s, identifier):
        return None
    return identifier


def expect_link(s: Session, source: str, link_type: int, target: str) -> bool:
    """Fails unless `source` has a Link of `link_type` to `target`."""
    links = kit.attributes(s, source, [kit.link_tag(s, link_type)])
    if links is None:
        return False
    wanted = kit.make_link_attribute(s, link_type, target)
    return s.ensure(
        kit.items_contain(links, wanted),
        f"{source} has no {s.enum_name(Tag.LINK_TYPE, link_type)} to {target}; "
        f"its links: {kit.items_line(links)}",
    )


# ---- Certify, Re-certify, Validate --------------------------------------------------


def add_subject_attributes(attributes: Attributes, common_name: str) -> None:
    """Adds the attributes of a certificate subject, as KMIP 2.x defines them:
    one attribute each."""
    attributes.add_text(Tag.CERTIFICATE_SUBJECT_CN, common_name)
    attributes.add_text(Tag.CERTIFICATE_SUBJECT_O, "KMIPKit interoperability")
    attributes.add_text(Tag.CERTIFICATE_SUBJECT_C, "ES")


def cosmian_subject(common_name: str) -> Item:
    """The same subject inside the structure Cosmian KMS reads, Certificate
    Attributes."""
    return Cosmian.CertificateAttributes(
        subject_cn=common_name, subject_o="KMIPKit interoperability", subject_c="ES"
    ).to_item()


def certifying_pair(s: Session) -> tuple[str, str] | None:
    """An RSA-2048 pair that can sign certificates, both keys Active."""
    return kit.key_pair(
        s,
        CryptographicAlgorithm.RSA,
        2048,
        0,
        CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
        CryptographicUsageMask.VERIFY,
    )


# What a refusal of Certify or Re-certify often means: the server signs with a
# certificate authority of its own, and has none, or the user may not use it.
CERTIFY_NEEDS = (
    "Certify and Re-certify sign with a certificate authority of the server: a refusal can "
    "mean it has none, or this user may not use it"
)


def certifying(s: Session) -> None:
    """Adds CERTIFY_NEEDS as a note if the server refused Certify or
    Re-certify as not allowed or not supported."""
    reason = s.refusal_reason()
    if reason == "Permission Denied" or reason.endswith("Not Supported"):
        s.note(CERTIFY_NEEDS)


def certify(
    s: Session,
    step: str,
    public_id: str | None,
    certificate_request_type: int,
    certificate_request: bytes | None,
    attributes: Attributes | None,
) -> str | None:
    """Certify the public key `public_id` (None: the request says which) with
    these attributes."""
    request = CertifyRequest(
        unique_identifier=public_id,
        certificate_request_type=certificate_request_type,
        certificate_request_value=certificate_request,
        attributes=attributes,
    )
    certified = s.go(step, request)
    if certified is None:
        certifying(s)
        return None
    certificate = _text(certified.unique_identifier)
    s.track(certificate)
    return certificate or ""


def self_signed(s: Session, common_name: str) -> tuple[str, str, str] | None:
    """Certify a new RSA public key, self-signed: (certificate, private key,
    public key)."""
    # INTEROP (2026-12-27, Cosmian KMS 5.31.0)
    # Change: the subject in the structure of the product, only the flexible way.
    # Reason: it does not read the subject from the attributes of KMIP.
    # Standard: KMIP 2.1, 4.9 (Certificate Attributes).
    if s.way is Way.FLEXIBLE and s.server_is("cosmian"):
        s.note("the subject is in the structure of the vendor")
        return certified_with(s, common_name, True)
    return certified_with(s, common_name, False)


def certified_with(s: Session, common_name: str, of_cosmian: bool) -> tuple[str, str, str] | None:
    """The same, with the subject as KMIP says or as Cosmian KMS does."""
    pair = certifying_pair(s)
    if pair is None:
        return None
    private_id, public_id = pair
    attributes = Attributes().add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    if of_cosmian:
        attributes.add_item(cosmian_subject(common_name))
    else:
        add_subject_attributes(attributes, common_name)
    certificate = certify(s, "Certify", public_id, 0, None, attributes)
    if certificate is None:
        return None
    return certificate, private_id, public_id


def issued(s: Session, common_name: str) -> str | None:
    """A certificate the server issued, for a check that needs one and does
    not care how it was asked for: `self_signed`, and if the server refuses to
    certify a public key from attributes, a PKCS#10 request made here, which
    the server signs with an authority of its own."""
    made = self_signed(s, common_name)
    if made is not None:
        return made[0]
    if not s.was_refused():
        return None
    s.forgive()
    certificate = certify_a_request(s, common_name)
    if certificate is None:
        return None
    s.note(
        "the server did not certify a public key from attributes: the certificate "
        "is of a PKCS#10 request, signed by an authority of the server"
    )
    return certificate


def certify_a_request(s: Session, common_name: str) -> str | None:
    """Certify of a PKCS#10 request made here, with nothing else: the server
    chooses who signs. The certificate."""
    request = local.ok(s, local.certificate_request(local.rsa_key(), common_name))
    if request is None:
        return None
    return certify(
        s, "Certify a certificate request", None, CertificateRequestType.PKCS_10, request, None
    )


def get_certificate(s: Session, identifier: str) -> x509.Certificate | None:
    """Get of a certificate."""
    item = kit.get(s, identifier)
    if item is None or not s.ensure(
        item.tag == Tag.CERTIFICATE, f"Get returned a {kit.describe(s, item)}"
    ):
        return None
    return local.ok(s, local.x509_from_der(kit.child_bytes(item, Tag.CERTIFICATE_VALUE)))


def certificate_der(certificate: x509.Certificate) -> bytes:
    """A certificate, in DER."""
    return certificate.public_bytes(serialization.Encoding.DER)


def expect_certificate(
    s: Session, identifier: str, common_name: str, key: Any
) -> x509.Certificate | None:
    """Get of a certificate, which must have the subject the checks ask for
    with this common name, and this public key (or that of this private key)."""
    certificate = get_certificate(s, identifier)
    if certificate is None:
        return None
    subject = local.subject_of(certificate)
    s.note(f"subject: {subject}")
    for oid, label, expected in (
        (NameOID.COMMON_NAME, "CN", common_name),
        (NameOID.ORGANIZATION_NAME, "O", "KMIPKit interoperability"),
        (NameOID.COUNTRY_NAME, "C", "ES"),
    ):
        found = [one.value for one in certificate.subject.get_attributes_for_oid(oid)]
        if not s.ensure(
            found == [expected], f"the {label} of the subject {subject} is not {expected}"
        ):
            return None
    theirs = local.ok(s, local.public_key_to_der(certificate))
    if theirs is None or not s.ensure(
        theirs == local.public_key_to_der(key), "the certificate has another public key"
    ):
        return None
    return certificate


def expect_certificate_of(s: Session, identifier: str, common_name: str, public_id: str) -> bool:
    """The same, with the key of a public key of the server."""
    from .objects import public_of

    block = kit.get_block(s, public_id)
    key = public_of(s, block) if block is not None else None
    return key is not None and expect_certificate(s, identifier, common_name, key) is not None


def certify_kmip_subject(s: Session, argument: Any) -> bool:
    pair = certifying_pair(s)
    if pair is None:
        return False
    _private_id, public_id = pair
    common_name = s.new_name()
    attributes = Attributes().add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    add_subject_attributes(attributes, common_name)
    certificate = certify(s, "Certify", public_id, 0, None, attributes)
    if certificate is None:
        return False
    return (
        expect_certificate_of(s, certificate, common_name, public_id)
        and expect_link(s, certificate, LinkType.PUBLIC_KEY_LINK, public_id)
        and expect_link(s, public_id, LinkType.CERTIFICATE_LINK, certificate)
    )


def certify_cosmian_subject(s: Session, argument: Any) -> bool:
    common_name = s.new_name()
    made = certified_with(s, common_name, True)
    if made is None:
        return False
    certificate, _private_id, public_id = made
    return (
        expect_certificate_of(s, certificate, common_name, public_id)
        and expect_link(s, certificate, LinkType.PUBLIC_KEY_LINK, public_id)
        and expect_link(s, public_id, LinkType.CERTIFICATE_LINK, certificate)
    )


def certified_by_vendor(
    s: Session, name: tuple[str, str], value: int | bytes
) -> x509.Certificate | None:
    """The certificate that Certify of a new public key makes with one of
    Cosmian's vendor attributes."""
    pair = certifying_pair(s)
    if pair is None:
        return None
    attributes = (
        Attributes()
        .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
        .add_item(cosmian_subject(s.new_name()))
        .add_vendor_attribute(name, value)
    )
    certificate = certify(s, "Certify", pair[1], 0, None, attributes)
    return None if certificate is None else get_certificate(s, certificate)


def certify_for_days(s: Session, argument: Any) -> bool:
    made = certified_by_vendor(s, Cosmian.Attribute.REQUESTED_VALIDITY_DAYS, 7)
    if made is None:
        return False
    days = (made.not_valid_after_utc - made.not_valid_before_utc).days
    return s.ensure(days == 7, f"the certificate lasts {days} days")


def certify_with_extension(s: Session, argument: Any) -> bool:
    asked = b"[v3_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
    # Basic Constraints in DER: critical, an authority, with a path length of 0.
    wanted = bytes.fromhex("30120603551D130101FF040830060101FF020100")
    made = certified_by_vendor(s, Cosmian.Attribute.X509_EXTENSION, asked)
    return made is not None and s.ensure(
        wanted in made.public_bytes(serialization.Encoding.DER),
        "the certificate does not have the Basic Constraints asked for",
    )


def signed_by(issued: x509.Certificate, issuer: x509.Certificate) -> bool | None:
    """What X509_verify says: True if the signature of `issued` is the
    issuer's; False if it is not; None if it could not be checked."""
    try:
        key = issuer.public_key()
        hash_algorithm = issued.signature_hash_algorithm
        if isinstance(key, rsa.RSAPublicKey):
            padding: Any = issued.signature_algorithm_parameters
            if hash_algorithm is None:
                return None
            key.verify(issued.signature, issued.tbs_certificate_bytes, padding, hash_algorithm)
        elif isinstance(key, ec.EllipticCurvePublicKey):
            if hash_algorithm is None:
                return None
            key.verify(issued.signature, issued.tbs_certificate_bytes, ec.ECDSA(hash_algorithm))
        else:
            return None
    except InvalidSignature:
        return False
    except (ValueError, TypeError):
        return None
    return True


def certify_request(s: Session, argument: Any) -> bool:
    issuer_name = s.new_name()
    issuer_made = self_signed(s, issuer_name)
    if issuer_made is None:
        return False
    issuer_certificate, issuer_private, _issuer_public = issuer_made
    common_name = s.new_name()
    request = local.ok(s, local.certificate_request(local.rsa_key(), common_name))
    if request is None:
        return False
    attributes = Attributes().add_item(
        kit.make_link_attribute(s, LinkType.PRIVATE_KEY_LINK, issuer_private)
    )
    certificate = certify(
        s,
        "Certify a certificate request",
        None,
        CertificateRequestType.PKCS_10,
        request,
        attributes,
    )
    if certificate is None:
        return False
    issued = expect_certificate(s, certificate, common_name, local.rsa_key())
    if issued is None:
        return False
    issuer = get_certificate(s, issuer_certificate)
    if issuer is None:
        return False
    # True: the signature is the issuer's; False: it is not; None: it could
    # not be checked.
    verified = local.ok(s, signed_by(issued, issuer))
    if verified is None:
        return False
    return s.ensure(verified, "the certificate is not signed by the issuer")


def certify_request_alone(s: Session, argument: Any) -> bool:
    common_name = s.new_name()
    certificate = certify_a_request(s, common_name)
    if certificate is None:
        return False
    issued = expect_certificate(s, certificate, common_name, local.rsa_key())
    if issued is None:
        return False
    s.note(f"issuer: {local.issuer_of(issued)}")
    return True


def re_certify_issued(s: Session, argument: Any) -> bool:
    common_name = s.new_name()
    certificate = issued(s, common_name)
    if certificate is None:
        return False
    original = get_certificate(s, certificate)
    if original is None:
        return False
    key: Any = original
    # Whether the server activates certificates or not does not matter.
    if not kit.activate(s, certificate):
        s.forgive()
    answer = s.go("Re-certify", ReCertifyRequest(unique_identifier=certificate))
    # A server that does not keep the request a certificate came from has
    # nothing to renew it with: the request goes again.
    if answer is None and s.was_refused():
        refusal = s.set_aside()
        request = local.ok(s, local.certificate_request(local.rsa_key(), common_name))
        if request is None:
            return False
        answer = s.go(
            "Re-certify with a certificate request",
            ReCertifyRequest(
                unique_identifier=certificate,
                certificate_request_type=CertificateRequestType.PKCS_10,
                certificate_request_value=request,
            ),
        )
        if answer is not None:
            s.note("the server renews the certificate with its request sent again")
            key = local.rsa_key()
        else:
            s.forgive()
            s.put_back(refusal)
    if answer is None:
        certifying(s)
        return False
    renewed = _text(answer.unique_identifier) or ""
    s.track(renewed)
    if not s.ensure(renewed != certificate, "Re-certify returned the same Unique Identifier"):
        return False
    new = expect_certificate(s, renewed, common_name, key)
    if new is None:
        return False
    return (
        s.ensure(
            certificate_der(new) != certificate_der(original),
            "Re-certify returned the same certificate",
        )
        and expect_link(s, renewed, LinkType.REPLACED_OBJECT_LINK, certificate)
        and expect_link(s, certificate, LinkType.REPLACEMENT_OBJECT_LINK, renewed)
    )


def validate(s: Session, step: str, request: ValidateRequest) -> int | None:
    """Validate of one certificate: what the server says of it."""
    answer = s.go(step, request)
    if answer is None:
        return None
    indicator = s.enum_name(Tag.VALIDITY_INDICATOR, answer.validity_indicator)
    s.note(f"Validity Indicator: {indicator}")
    return int(answer.validity_indicator)


def x509_object(der: bytes) -> Item:
    """The Certificate object with this X.509 certificate."""
    return Item.structure(
        Tag.CERTIFICATE,
        Item.enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509),
        Item.bytes(Tag.CERTIFICATE_VALUE, der),
    )


def validate_value(s: Session, step: str, der: bytes) -> int | None:
    """Validate of one X.509 certificate sent in the request."""
    return validate(s, step, ValidateRequest(certificates=[x509_object(der)]))


def validate_stored(s: Session, identifier: str) -> int | None:
    """Validate of one certificate of the server."""
    return validate(s, "Validate", ValidateRequest(unique_identifiers=[identifier]))


def altered(der: bytes) -> bytes:
    """A certificate with the last byte of its signature changed."""
    return der[:-1] + bytes([der[-1] ^ 1])


def expect_not_valid(s: Session, indicator: int | None) -> bool:
    """Settles a validation that must not say Valid: the server may say
    anything else, or refuse the certificate. `indicator` is what it said;
    None if a step failed."""
    # INTEROP 2026-12-16, Cosmian KMS 5.30.0: over HTTPS it closes the
    # connection after it answers Invalid, without saying so. HTTP allows
    # it; what comes next is not what this looks at.
    s.reconnect()
    if indicator is not None:
        return s.ensure(
            indicator != ValidityIndicator.VALID,
            "a certificate with its signature altered is Valid",
        )
    if not s.was_refused():
        return False
    s.note(f"the altered certificate: {s.refusal_step()} refused with {s.refusal_reason()}")
    s.forgive()
    return True


def validate_in_request(s: Session, argument: Any) -> bool:
    der = local.ok(s, local.certificate(local.ec_key(local.Curve.P256), "kmipkit-interop-validate"))
    if der is None:
        return False
    indicator = validate_value(s, "Validate", der)
    if indicator is None:
        return False
    if indicator == ValidityIndicator.VALID:
        return expect_not_valid(
            s, validate_value(s, "Validate of an altered certificate", altered(der))
        )
    # Whom a server trusts is its policy (6.1.57 of KMIP 2.1), and nothing
    # makes it trust a certificate no authority it knows signed: one it
    # issued, sent back by value, it has to.
    s.note(
        "the server does not hold valid a self-signed certificate it does not know, "
        "which KMIP leaves to its policy: the certificate sent is one the server "
        "issued, read with Get"
    )
    common_name = s.new_name()
    certificate = issued(s, common_name)
    if certificate is None:
        return False
    read = get_certificate(s, certificate)
    if read is None:
        return False
    der = certificate_der(read)
    indicator = validate_value(s, "Validate a certificate the server issued", der)
    if indicator is None:
        return False
    name = s.enum_name(Tag.VALIDITY_INDICATOR, indicator)
    if not s.ensure(
        indicator == ValidityIndicator.VALID,
        f"a certificate the server issued, sent in the request, is {name}",
    ):
        return False
    return expect_not_valid(
        s, validate_value(s, "Validate of an altered certificate", altered(der))
    )


def validate_on_server(s: Session, argument: Any) -> bool:
    common_name = s.new_name()
    certificate = issued(s, common_name)
    if certificate is None:
        return False
    indicator = validate_stored(s, certificate)
    if indicator is None or not s.ensure(
        indicator == ValidityIndicator.VALID,
        f"a certificate the server issued is {s.enum_name(Tag.VALIDITY_INDICATOR, indicator)}",
    ):
        return False
    read = get_certificate(s, certificate)
    if read is None:
        return False
    changed = kit.register(s, x509_object(altered(certificate_der(read))))
    return expect_not_valid(s, validate_stored(s, changed) if changed is not None else None)


def certificates(s: Session) -> None:
    # [operations/certify/a-public-key-subject-as-kmip]
    # The certificate has the subject that was asked for in the Certificate Attributes and the
    # public key of the pair, and a Link to it.
    # KMIP: Certify (6.1.6); Certificate Attributes (4.6).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Attributes>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    #       <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    #       <CertificateSubjectC type="TextString" value="ES"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a public key, subject as KMIP attributes",
        "Create Key Pair (RSA 2048); Certify (public key; Certificate Type X.509; Certificate "
        "Subject CN, O, C); Get of the certificate and of the public key; compare the subject "
        "and the key",
        certify_kmip_subject,
    )
    # [vendor-cosmian/certify-the-subject-in-its-certificate]
    # Cosmian KMS takes the subject of a certificate in a structure of its own: the certificate has
    # that subject and the public key of the pair.
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Attributes>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <TTLV tag="0x540001">
    #         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    #         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    #         <CertificateSubjectOU type="TextString" value=""/>
    #         <CertificateSubjectEmail type="TextString" value=""/>
    #         <CertificateSubjectC type="TextString" value="ES"/>
    #         <CertificateSubjectST type="TextString" value=""/>
    #         <CertificateSubjectL type="TextString" value=""/>
    #         <CertificateSubjectUID type="TextString" value=""/>
    #         <CertificateSubjectSerialNumber type="TextString" value=""/>
    #         <CertificateSubjectTitle type="TextString" value=""/>
    #         <CertificateSubjectDC type="TextString" value=""/>
    #         <CertificateSubjectDNQualifier type="TextString" value=""/>
    #         <CertificateIssuerCN type="TextString" value=""/>
    #         <CertificateIssuerO type="TextString" value=""/>
    #         <CertificateIssuerOU type="TextString" value=""/>
    #         <CertificateIssuerEmail type="TextString" value=""/>
    #         <CertificateIssuerC type="TextString" value=""/>
    #         <CertificateIssuerST type="TextString" value=""/>
    #         <CertificateIssuerL type="TextString" value=""/>
    #         <CertificateIssuerUID type="TextString" value=""/>
    #         <CertificateIssuerSerialNumber type="TextString" value=""/>
    #         <CertificateIssuerTitle type="TextString" value=""/>
    #         <CertificateIssuerDC type="TextString" value=""/>
    #         <CertificateIssuerDNQualifier type="TextString" value=""/>
    #       </TTLV>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Certify: the subject in its Certificate Attributes",
        "a public key",
        "Create Key Pair (RSA 2048); Certify (public key; subject inside a structure with "
        "Cosmian's extension tag); Get of the certificate and of the public key; compare "
        "the subject and the key",
        certify_cosmian_subject,
    )
    # [vendor-cosmian/vendor-attribute-requested-validity-days]
    # A Vendor Attribute of Cosmian KMS says how many days a certificate lasts: it lasts seven.
    # KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Attributes>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <TTLV tag="0x540001">
    #         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    #         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    #         <CertificateSubjectOU type="TextString" value=""/>
    #         <CertificateSubjectEmail type="TextString" value=""/>
    #         <CertificateSubjectC type="TextString" value="ES"/>
    #         <CertificateSubjectST type="TextString" value=""/>
    #         <CertificateSubjectL type="TextString" value=""/>
    #         <CertificateSubjectUID type="TextString" value=""/>
    #         <CertificateSubjectSerialNumber type="TextString" value=""/>
    #         <CertificateSubjectTitle type="TextString" value=""/>
    #         <CertificateSubjectDC type="TextString" value=""/>
    #         <CertificateSubjectDNQualifier type="TextString" value=""/>
    #         <CertificateIssuerCN type="TextString" value=""/>
    #         <CertificateIssuerO type="TextString" value=""/>
    #         <CertificateIssuerOU type="TextString" value=""/>
    #         <CertificateIssuerEmail type="TextString" value=""/>
    #         <CertificateIssuerC type="TextString" value=""/>
    #         <CertificateIssuerST type="TextString" value=""/>
    #         <CertificateIssuerL type="TextString" value=""/>
    #         <CertificateIssuerUID type="TextString" value=""/>
    #         <CertificateIssuerSerialNumber type="TextString" value=""/>
    #         <CertificateIssuerTitle type="TextString" value=""/>
    #         <CertificateIssuerDC type="TextString" value=""/>
    #         <CertificateIssuerDNQualifier type="TextString" value=""/>
    #       </TTLV>
    #       <Attribute>
    #         <VendorIdentification type="TextString" value="cosmian"/>
    #         <AttributeName type="TextString" value="requested_validity_days"/>
    #         <AttributeValue type="Integer" value="7"/>
    #       </Attribute>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Vendor Attribute: requested_validity_days",
        "7 days",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute); Get "
        "of the certificate, which must last 7 days",
        certify_for_days,
    )
    # [vendor-cosmian/vendor-attribute-x509-extension]
    # A Vendor Attribute of Cosmian KMS says the extensions of a certificate: it has the Basic
    # Constraints that were asked for.
    # KMIP: Vendor Attribute (4.53 in 2.0, 4.60 in 2.1, 4.70 in 3.0); Certify (6.1.6).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <Attributes>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <TTLV tag="0x540001">
    #         <CertificateSubjectCN type="TextString" value="$NAME_0"/>
    #         <CertificateSubjectO type="TextString" value="KMIPKit interoperability"/>
    #         <CertificateSubjectOU type="TextString" value=""/>
    #         <CertificateSubjectEmail type="TextString" value=""/>
    #         <CertificateSubjectC type="TextString" value="ES"/>
    #         <CertificateSubjectST type="TextString" value=""/>
    #         <CertificateSubjectL type="TextString" value=""/>
    #         <CertificateSubjectUID type="TextString" value=""/>
    #         <CertificateSubjectSerialNumber type="TextString" value=""/>
    #         <CertificateSubjectTitle type="TextString" value=""/>
    #         <CertificateSubjectDC type="TextString" value=""/>
    #         <CertificateSubjectDNQualifier type="TextString" value=""/>
    #         <CertificateIssuerCN type="TextString" value=""/>
    #         <CertificateIssuerO type="TextString" value=""/>
    #         <CertificateIssuerOU type="TextString" value=""/>
    #         <CertificateIssuerEmail type="TextString" value=""/>
    #         <CertificateIssuerC type="TextString" value=""/>
    #         <CertificateIssuerST type="TextString" value=""/>
    #         <CertificateIssuerL type="TextString" value=""/>
    #         <CertificateIssuerUID type="TextString" value=""/>
    #         <CertificateIssuerSerialNumber type="TextString" value=""/>
    #         <CertificateIssuerTitle type="TextString" value=""/>
    #         <CertificateIssuerDC type="TextString" value=""/>
    #         <CertificateIssuerDNQualifier type="TextString" value=""/>
    #       </TTLV>
    #       <Attribute>
    #         <VendorIdentification type="TextString" value="cosmian"/>
    #         <AttributeName type="TextString" value="x509-extension"/>
    #         <AttributeValue type="ByteString" value="(52 bytes)"/>
    #       </Attribute>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        Area.VENDOR_COSMIAN,
        "Vendor Attribute: x509-extension",
        "Basic Constraints",
        "Create Key Pair (RSA 2048); Certify (public key; the Vendor Attribute, with "
        "a Basic Constraints that is critical and has a path length of 0); Get of "
        "the certificate, which must have it",
        certify_with_extension,
    )
    # [operations/certify/a-pkcs-10-certificate-request-signed]
    # The certificate has the subject and the public key of a request made here, and the issuer
    # named by the Link signed it.
    # KMIP: Certify (6.1.6); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    #     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    #     <Attributes>
    #       <Link>
    #         <LinkType type="Enumeration" value="PrivateKeyLink"/>
    #         <LinkedObjectIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #       </Link>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a PKCS#10 certificate request, signed by an issuer on the server",
        "Certify a self-signed issuer; Certify (Certificate Request Type PKCS#10, Certificate "
        "Request Value; Link to the issuer's private key); Get; the subject and the public key "
        "are those of the request; verify the signature with the issuer's certificate",
        certify_request,
    )

    # [operations/certify/a-pkcs-10-certificate-request-signed-2]
    # The certificate has the subject and the public key of a request made here. The server chooses
    # the authority: one that has none refuses.
    # KMIP: Certify (6.1.6).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Certify"/>
    #   <RequestPayload>
    #     <CertificateRequestType type="Enumeration" value="PKCS_10"/>
    #     <CertificateRequestValue type="ByteString" value="(bytes)"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Certify",
        "a PKCS#10 certificate request, signed by an authority of the server",
        "Certify (Certificate Request Type PKCS#10, Certificate Request Value, nothing else); "
        "Get; the subject and the public key are those of the request",
        certify_request_alone,
    )

    # [operations/re-certify/a-certificate-the-server-issued]
    # The new certificate is another one, of the same subject and public key, and is linked to the
    # old one. A server that refuses is asked again with a certificate request.
    # KMIP: Re-certify (6.1.41 in 2.0, 6.1.45 in 2.1, 6.1.52 in 3.0); Link (4.31 in 2.0 and 2.1).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ReCertify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Re-certify",
        "a certificate the server issued",
        "Certify; Get; Activate; Re-certify, with a PKCS#10 request if the server refuses "
        "without one; Get (another certificate with the same subject and public key, or the "
        "request's); Get Attributes (Link)",
        re_certify_issued,
    )

    # [operations/validate/a-certificate-in-the-request]
    # A good certificate is Valid. The same with its signature altered is not.
    # KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Validate"/>
    #   <RequestPayload>
    #     <Certificate>
    #       <CertificateType type="Enumeration" value="X_509"/>
    #       <CertificateValue type="ByteString" value="(bytes)"/>
    #     </Certificate>
    #   </RequestPayload>
    s.check(
        OP,
        "Validate",
        "a certificate in the request",
        "Validate (Certificate: self-signed, made here, or else one the server issued); "
        "Validate of the same with its signature altered (must not be Valid)",
        validate_in_request,
    )
    # [operations/validate/a-certificate-on-the-server]
    # A certificate that the server issued is Valid by its identifier. The same with its signature
    # altered, registered, is not.
    # KMIP: Validate (6.1.51 in 2.0, 6.1.57 in 2.1, 6.1.64 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Validate"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Validate",
        "a certificate on the server",
        "Certify; Validate (Unique Identifier); Get; Register the certificate with its "
        "signature altered; Validate (its Unique Identifier; must not be Valid)",
        validate_on_server,
    )


# ---- Create Split Key, Join Split Key ------------------------------------------------


@dataclass(frozen=True)
class SplitMethod:
    """A way of splitting a key, and into how many parts the checks split."""

    method: int
    label: str
    parts: int
    threshold: int


# XOR needs every part.
SPLIT_METHODS = (
    SplitMethod(SplitKeyMethod.XOR, "XOR", 3, 3),
    SplitMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_8, "Polynomial Sharing GF(2^8)", 5, 3),
    SplitMethod(SplitKeyMethod.POLYNOMIAL_SHARING_GF_2_16, "Polynomial Sharing GF(2^16)", 5, 3),
    SplitMethod(
        SplitKeyMethod.POLYNOMIAL_SHARING_PRIME_FIELD, "Polynomial Sharing Prime Field", 5, 3
    ),
)


def create_split_key(s: Session, how: SplitMethod, of: str | None) -> list[str] | None:
    """Create Split Key: AES-256 parts of a new key, or of the key `of`."""
    # No Name: it would be one Name on every part, which a server may refuse
    # as not unique.
    attributes = aes_256_attributes()
    request = CreateSplitKeyRequest(
        object_type=ObjectType.SPLIT_KEY,
        unique_identifier=of,
        split_key_parts=how.parts,
        split_key_threshold=how.threshold,
        split_key_method=how.method,
        attributes=attributes,
    )
    created = s.go("Create Split Key", request)
    if created is None:
        return None
    ids = [one or "" for one in _texts(created.unique_identifiers)]
    for one in ids:
        s.track(one)
    if not s.ensure(
        len(ids) == how.parts and len(set(ids)) == len(ids),
        f"the server returned {ids_line(ids)} for {how.parts} parts",
    ):
        return None
    return ids


def create_split_key_new(s: Session, how: SplitMethod) -> bool:
    return expect_split_parts(s, create_split_key(s, how, None))


def create_split_key_existing(s: Session, how: SplitMethod) -> bool:
    original = kit.create_aes(s, 256, CIPHER_USAGE)
    if original is None:
        return False
    return expect_split_parts(s, create_split_key(s, how, original))


def expect_split_parts(s: Session, ids: list[str] | None) -> bool:
    """Each part is a Split Key."""
    if ids is None:
        return False
    split_key = Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SPLIT_KEY)
    for i, one in enumerate(ids):
        found = kit.attribute(s, one, Tag.OBJECT_TYPE)
        if isinstance(found, kit.Failed):
            return False
        if not s.ensure(
            kit.item_equal(found, split_key),
            f"the Object Type of part {i + 1} is {maybe_line(found)}",
        ):
            return False
    return True


def get_split_key_parts(s: Session, how: SplitMethod) -> bool:
    original = kit.create_aes(s, 256, CIPHER_USAGE)
    if original is None:
        return False
    ids = create_split_key(s, how, original)
    if ids is None:
        return False
    numbers = []
    for i, one in enumerate(ids):
        item = kit.get(s, one)
        if item is None:
            return False
        if item.tag != Tag.SPLIT_KEY:
            return s.fail_wrong(f"part {i + 1} is a {kit.describe(s, item)}")
        parts = _child_integer(item, Tag.SPLIT_KEY_PARTS)
        threshold = _child_integer(item, Tag.SPLIT_KEY_THRESHOLD)
        method = kit.child_enumeration(item, Tag.SPLIT_KEY_METHOD)
        if not s.ensure(
            parts == how.parts and threshold == how.threshold and method == how.method,
            f"part {i + 1} says {parts} parts, threshold {threshold}, "
            f"{s.enum_name(Tag.SPLIT_KEY_METHOD, method)}",
        ):
            return False
        numbers.append(_child_integer(item, Tag.KEY_PART_IDENTIFIER))
    numbers.sort()
    return s.ensure(numbers == [1, 2, 3], f"the Key Part Identifiers are {numbers}")


def join_split_key(s: Session, how: SplitMethod) -> bool:
    material = kit.kit_bytes(13, 32)
    original = kit.register_symmetric(s, CryptographicAlgorithm.AES, material, CIPHER_USAGE)
    if original is None:
        return False
    ids = create_split_key(s, how, original)
    if ids is None:
        return False
    # The last parts, the last one first: as many as the threshold.
    count = min(how.threshold, len(ids))
    chosen: list[str | Id] = [ids[len(ids) - 1 - i] for i in range(count)]
    request = JoinSplitKeyRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=chosen,
        attributes=aes_256_attributes(),
    )
    joined_key = s.go("Join Split Key", request)
    if joined_key is None:
        return False
    joined_id = _text(joined_key.unique_identifier)
    s.track(joined_id)
    key = kit.get_bytes(s, joined_id or "")
    if key is None:
        return False
    return s.ensure(key == material, "the joined key is not the key that was split")


def split_keys(s: Session) -> None:
    for how in SPLIT_METHODS:
        # [operations/create-split-key/new-key]
        # The server makes a key and gives an identifier for each part: every one is a Split Key.
        # It makes 4 checks: a new key, XOR | a new key, Polynomial Sharing GF(2^8) | a new key,
        # Polynomial Sharing GF(2^16) | a new key, Polynomial Sharing Prime Field.
        # KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0 and
        # 2.1, 2.2.8 in 3.0).
        # It sends, in KMIP 2.1, for a new key, XOR (in the others change SplitKeyMethod,
        # SplitKeyParts):
        #   <Operation type="Enumeration" value="CreateSplitKey"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SplitKey"/>
        #     <SplitKeyParts type="Integer" value="3"/>
        #     <SplitKeyThreshold type="Integer" value="3"/>
        #     <SplitKeyMethod type="Enumeration" value="XOR"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            OP,
            "Create Split Key",
            f"a new key, {how.label}",
            f"Create Split Key ({how.parts} parts, threshold {how.threshold}, {how.label}, "
            "AES-256); Get Attributes (Object Type) of each part",
            create_split_key_new,
            how,
        )
        if how.method == SplitKeyMethod.XOR:
            # [operations/create-split-key/an-existing-key-xor]
            # The server splits a key that it has, and gives an identifier for each part: every one
            # is a Split Key.
            # KMIP: Create Split Key (6.1.10 in 2.0 and 2.1, 6.1.12 in 3.0); Split Key (2.8 in 2.0
            # and 2.1, 2.2.8 in 3.0).
            # It sends, in KMIP 2.1:
            #   <Operation type="Enumeration" value="CreateSplitKey"/>
            #   <RequestPayload>
            #     <ObjectType type="Enumeration" value="SplitKey"/>
            #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            #     <SplitKeyParts type="Integer" value="3"/>
            #     <SplitKeyThreshold type="Integer" value="3"/>
            #     <SplitKeyMethod type="Enumeration" value="XOR"/>
            #     <Attributes>
            #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
            #       <CryptographicLength type="Integer" value="256"/>
            #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
            #     </Attributes>
            #   </RequestPayload>
            s.check(
                OP,
                "Create Split Key",
                "an existing key, XOR",
                "Create (AES-256); Create Split Key (Unique Identifier, 3 parts, threshold 3, "
                "XOR); Get Attributes of each part (Object Type)",
                create_split_key_existing,
                how,
            )
            # [managed-objects/split-key/get-a-part-that-create-split-key]
            # Get of each part gives a Split Key, and their Key Part Identifiers are 1, 2 and 3.
            # KMIP: Split Key (2.8 in 2.0 and 2.1, 2.2.8 in 3.0); Get (6.1.19 in 2.0 and 2.1, 6.1.25
            # in 3.0).
            # It sends, in KMIP 2.1:
            #   <Operation type="Enumeration" value="Get"/>
            #   <RequestPayload>
            #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
            #   </RequestPayload>
            s.check(
                Area.OBJECT_TYPE,
                "Split Key",
                "Get a part that Create Split Key made",
                "Create (AES-256); Create Split Key (of that key, 3 parts, XOR); Get each part",
                get_split_key_parts,
                how,
            )
        # [operations/join-split-key/threshold]
        # As many parts as the threshold says make the key that was split, with the same bytes.
        # It makes 4 checks: the threshold of the parts of an existing key, XOR | the threshold of
        # the parts of an existing key, Polynomial Sharing GF(2^8) | the threshold of the parts of
        # an existing key, Polynomial Sharing GF(2^16) | the threshold of the parts of an existing
        # key, Polynomial Sharing Prime Field.
        # KMIP: Join Split Key (6.1.26 in 2.0, 6.1.27 in 2.1, 6.1.33 in 3.0).
        # It sends, in KMIP 2.1, for the threshold of the parts of an existing key, XOR:
        #   <Operation type="Enumeration" value="JoinSplitKey"/>
        #   <RequestPayload>
        #     <ObjectType type="Enumeration" value="SymmetricKey"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_1"/>
        #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_2"/>
        #     <Attributes>
        #       <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #       <CryptographicLength type="Integer" value="256"/>
        #       <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #     </Attributes>
        #   </RequestPayload>
        s.check(
            OP,
            "Join Split Key",
            f"the threshold of the parts of an existing key, {how.label}",
            f"Register (AES-256); Create Split Key (of that key, {how.parts} parts, "
            f"threshold {how.threshold}, {how.label}); Join Split Key ({how.threshold} parts); "
            "Get; compare",
            join_split_key,
            how,
        )


# ---- Login, Logout, constraints, defaults -------------------------------------------


def ticket_credential(ticket: Item) -> Item:
    """The Credential that is a Ticket."""
    return Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.TICKET),
        Item.structure(Tag.CREDENTIAL_VALUE, ticket.clone()),
    )


def create_with_ticket(s: Session, ticket: Item | None) -> bool:
    """Create on a new connection whose requests carry `ticket` and not the
    credential of the run, if it has one."""
    s.reach(Reach(no_credential=True))
    worked = (ticket is None or s.with_credential(ticket_credential(ticket))) and kit.create_aes(
        s, 256, CIPHER_USAGE
    ) is not None
    s.reach(Reach())
    return worked


def logout(s: Session, ticket: Item) -> bool:
    """Logout."""
    return s.go("Logout", LogoutRequest(ticket=ticket)) is not None


def login_ticket(s: Session, argument: Any) -> bool:
    if create_with_ticket(s, None):
        s.note(
            "the server also does it without a Credential (it knows the client by its "
            "TLS certificate, or asks for none): that it reads the ticket is not proved"
        )
    s.forgive()
    request = LoginRequest(lease_time=Item.interval(Tag.LEASE_TIME, 60), request_count=5)
    answer = s.go("Login", request)
    if answer is None:
        return False
    # A copy: the ticket outlives the connection it came on.
    ticket = answer.ticket.clone()
    s.note(f"ticket of {len(kit.child_bytes(ticket, Tag.TICKET_VALUE) or b'')} bytes")
    worked = create_with_ticket(s, ticket)
    # Whether Logout works is another check's business.
    if not logout(s, ticket) and worked:
        s.forgive()
    return worked


def logout_ticket(s: Session, argument: Any) -> bool:
    answer = s.go("Login", LoginRequest())
    if answer is None:
        return False
    ticket = answer.ticket.clone()
    if not create_with_ticket(s, ticket) or not logout(s, ticket):
        return False
    if create_with_ticket(s, ticket):
        return s.fail_wrong("the ticket still works after Logout")
    if not s.was_refused():
        return False
    s.note(f"after Logout the ticket is refused with {s.refusal_reason()}")
    s.forgive()
    return True


def delegated_login(s: Session, argument: Any) -> bool:
    # Rights: one Right, over the operation Get.
    rights = Item.structure(
        Tag.RIGHTS,
        Item.structure(
            Tag.RIGHT,
            Item.structure(Tag.OPERATIONS, Item.enumeration(Tag.OPERATION, Operation.GET)),
        ),
    )
    return s.go("Delegated Login", DelegatedLoginRequest(rights=rights)) is not None


def set_constraints(s: Session, step: str, constraints: Item | None) -> bool:
    """Set Constraints; None clears them."""
    return s.go(step, SetConstraintsRequest(constraints=constraints)) is not None


# What a check that changes the settings of the whole server needs: nobody runs it
# by accident where there are other clients.
OF_THE_SERVER = ("--server-settings",)


def _keeping(
    s: Session,
    what: str,
    read: Callable[[Client], Item | None],
    write: Callable[[Client, Item | None], object],
    body: Callable[[], _T],
) -> _T | None:
    """Runs `body`, which changes a setting of the whole server, and leaves the
    server with the one it had, whatever happened in between. What `body`
    gives, or None if the check failed.

    It is read and compared the standard way, always: the flexible one reads an
    answer without what it does not understand, and that would be put back
    without it. What cannot be read cannot be put back, and then nothing is
    changed. It is put back on a connection of its own, since the one of the
    check may be what failed."""

    def now() -> Item | None:
        with s.another_client(Way.STANDARD) as client:
            return read(client)

    try:
        had = now()
    except (KmipError, settings.Unread) as error:
        if isinstance(error, KmipError):
            outcome = classify(f"read the {what}", error)
            if outcome.kind is Kind.NOT_IN_VERSION:
                s.fail_step(f"read the {what}", error)
                return None
            why = outcome.text
        else:
            why = str(error)
        s.fail_not_run(
            f"the {what} of the server cannot be read, so they could not be put back ({why})"
        )
        return None
    left = ""
    try:
        done = body()
    finally:
        # The second time, in case the server takes only that.
        for way in (Way.STANDARD, Way.FLEXIBLE):
            left = ""
            try:
                with s.another_client(way) as client:
                    write(client, had)
            except KmipError as error:
                left = error.message or "no details"
            try:
                if kit.item_equal(now(), had):
                    left = ""
                    break
                left = left or "the server says others"
            except (KmipError, settings.Unread) as error:
                left = left or str(error)
        if left:
            # Said even if the body failed: somebody has to look at the server.
            s.left_behind.append(f"the {what} of before, not put back ({left})")
            s.fail_wrong(f"the {what} of before were not put back: {left}")
    return None if s.failed else done


def keeping_constraints(s: Session, body: Callable[[], _T]) -> _T | None:
    """Runs `body` and puts the constraints back. With none, they are taken away
    as the test cases TC-MD-22 to 24 do (no Constraints) and, if a server
    refuses that, with an empty Constraints (2.1 Table 325 has the field
    REQUIRED)."""

    def write(client: Client, had: Item | None) -> None:
        try:
            client.set_constraints(constraints=had)
        except KmipError:
            if had is not None:
                raise
            client.set_constraints(constraints=Item.structure(Tag.CONSTRAINTS))

    return _keeping(s, "constraints", settings.constraints, write, body)


def keeping_defaults(s: Session, body: Callable[[], _T]) -> _T | None:
    """The same with the defaults, which Query says."""
    return _keeping(
        s,
        "defaults",
        settings.defaults,
        lambda client, had: client.set_defaults(defaults_information=had),
        body,
    )


class _Failed:
    """What get_constraints() gives when the step failed."""


_FAILED = _Failed()


def get_constraints(s: Session) -> Item | _Failed | None:
    """Get Constraints: the Constraints (None: none); _FAILED if it failed."""
    answer = s.go("Get Constraints", GetConstraintsRequest())
    if answer is None:
        return _FAILED
    return answer.constraints


def set_constraints_of_before(s: Session, argument: Any) -> bool:
    object_types = (
        ObjectType.CERTIFICATE,
        ObjectType.SYMMETRIC_KEY,
        ObjectType.PUBLIC_KEY,
        ObjectType.PRIVATE_KEY,
        ObjectType.SPLIT_KEY,
        ObjectType.SECRET_DATA,
        ObjectType.OPAQUE_OBJECT,
        ObjectType.PGP_KEY,
        ObjectType.CERTIFICATE_REQUEST,
    )
    types = Item.structure(Tag.OBJECT_TYPES)
    for one in object_types:
        types.add(Item.enumeration(Tag.OBJECT_TYPE, one))
    constraints = Item.structure(Tag.CONSTRAINTS, Item.structure(Tag.CONSTRAINT, types))

    def body() -> Item | _Failed | None:
        if not set_constraints(s, "Set Constraints", constraints):
            return _FAILED
        return get_constraints(s)

    were_set = keeping_constraints(s, body)
    if s.failed or isinstance(were_set, _Failed):
        return False
    return s.ensure(
        kit.item_equal(were_set, constraints), f"Get Constraints returned {maybe_line(were_set)}"
    )


def get_no_constraints(s: Session, argument: Any) -> bool:
    # KMIP 3.0, 6.1.28: the constraints being applied, which may be the
    # server's own: any it says.
    answer = get_constraints(s)
    if isinstance(answer, _Failed):
        return False
    if answer is not None:
        s.note(f"{len(answer)} constraints of the server")
    return True


def set_defaults(s: Session, step: str, defaults: Item | None) -> bool:
    """Set Defaults; None returns the server to its own."""
    return s.go(step, SetDefaultsRequest(defaults_information=defaults)) is not None


def set_default_length(s: Session, argument: Any) -> bool:
    defaults = Item.structure(
        Tag.DEFAULTS_INFORMATION,
        Item.structure(
            Tag.OBJECT_DEFAULTS,
            Item.enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY),
            Item.structure(Tag.ATTRIBUTES, Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)),
        ),
    )
    return keeping_defaults(s, lambda: set_defaults(s, "Set Defaults", defaults)) is True


def sessions(s: Session) -> None:
    # [operations/login/a-ticket-that-authenticates-later]
    # A Create with the Ticket of the Login as its only Credential is done.
    # It makes 2 checks: Login | Credential.
    # KMIP: Login (6.1.29 in 2.0, 6.1.30 in 2.1, 6.1.36 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    # 7.40 in 3.0).
    # It sends, in KMIP 2.1, for Login:
    #   <Operation type="Enumeration" value="Login"/>
    #   <RequestPayload>
    #     <LeaseTime type="Interval" value="60"/>
    #     <RequestCount type="Integer" value="5"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Login",
        "a ticket that authenticates later requests",
        "Create without a Credential, to see if the server needs one; Login (Lease Time 60 s, "
        "Request Count 5); Create with the Ticket as the only Credential",
        login_ticket,
    )
    s.also(Area.BASE_OBJECT, "Credential")
    # [operations/logout/the-ticket-stops-working]
    # After the Logout, a Create with the same Ticket is refused.
    # KMIP: Logout (6.1.30 in 2.0, 6.1.31 in 2.1, 6.1.37 in 3.0); Ticket (7.33 in 2.0, 7.39 in 2.1,
    # 7.40 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Logout"/>
    #   <RequestPayload>
    #     <Ticket>
    #       <TicketType type="Enumeration" value="Login"/>
    #       <TicketValue type="ByteString" value="(32 bytes)"/>
    #     </Ticket>
    #   </RequestPayload>
    s.check(
        OP,
        "Logout",
        "the ticket stops working",
        "Login; Create with the Ticket as the only Credential; Logout (Ticket); the same "
        "Create (must fail)",
        logout_ticket,
    )
    # [operations/delegated-login/rights-over-one-operation]
    # The server gives a Ticket for somebody else, with the right to one operation.
    # KMIP: Delegated Login (6.1.12 in 2.0 and 2.1, 6.1.17 in 3.0); Rights (7.29 in 2.0, 7.35 in
    # 2.1, 7.36 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="DelegatedLogin"/>
    #   <RequestPayload>
    #     <Rights>
    #       <Right>
    #         <Operations>
    #           <Operation type="Enumeration" value="Get"/>
    #         </Operations>
    #       </Right>
    #     </Rights>
    #   </RequestPayload>
    s.check(
        OP,
        "Delegated Login",
        "rights over one operation",
        "Delegated Login (Rights: Operations [Get])",
        delegated_login,
    )

    # [operations/set-constraints/a-constraint-every-object-of-this]
    # The server gives back the constraint that was set, and after the check has those of before.
    # Only with --server-settings: it changes what every client gets.
    # KMIP: Set Constraints (6.1.52 in 2.1, 6.1.59 in 3.0); Get Constraints (6.1.22 in 2.1, 6.1.28
    # in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SetConstraints"/>
    #   <RequestPayload>
    #     <Constraints>
    #       <Constraint>
    #         <ObjectTypes>
    #           <ObjectType type="Enumeration" value="Certificate"/>
    #           <ObjectType type="Enumeration" value="SymmetricKey"/>
    #           <ObjectType type="Enumeration" value="PublicKey"/>
    #           <ObjectType type="Enumeration" value="PrivateKey"/>
    #           <ObjectType type="Enumeration" value="SplitKey"/>
    #           <ObjectType type="Enumeration" value="SecretData"/>
    #           <ObjectType type="Enumeration" value="OpaqueObject"/>
    #           <ObjectType type="Enumeration" value="PGPKey"/>
    #           <ObjectType type="Enumeration" value="CertificateRequest"/>
    #         </ObjectTypes>
    #       </Constraint>
    #     </Constraints>
    #   </RequestPayload>
    s.check(
        OP,
        "Set Constraints",
        "a constraint every object of this suite satisfies, then those of before",
        "Get Constraints; Set Constraints (Object Types: the nine of KMIP 2.1); Get Constraints; "
        "Set Constraints (those of before, none or else empty); Get Constraints",
        set_constraints_of_before,
        needs=OF_THE_SERVER,
    )
    # [operations/get-constraints/with-no-constraints-set]
    # The server answers, with its constraints or with none.
    # KMIP: Get Constraints (6.1.22 in 2.1, 6.1.28 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetConstraints"/>
    #   <RequestPayload/>
    s.check(
        OP,
        "Get Constraints",
        "with no constraints set by the client",
        "Get Constraints",
        get_no_constraints,
    )

    # [operations/set-defaults/a-default-cryptographic-length]
    # The server takes a default length for the symmetric keys, and after the check has the defaults
    # of before. Only with --server-settings: it changes what every client gets.
    # KMIP: Set Defaults (6.1.53 in 2.1, 6.1.60 in 3.0); Defaults Information (7.7 in 2.0, 7.11 in
    # 2.1, 7.12 in 3.0).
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
        "a default Cryptographic Length for symmetric keys",
        "Query (Query Defaults Information); Set Defaults (Object Defaults: Symmetric Key, "
        "Cryptographic Length 256); Set Defaults (those of before, or none); Query (Query "
        "Defaults Information)",
        set_default_length,
        needs=OF_THE_SERVER,
    )


# ---- Operations the server is expected to refuse --------------------------------------


def archive(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    return s.go("Archive", ArchiveRequest(unique_identifier=identifier)) is not None


def recover_key(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    # Recover is for an object that is archived (KMIP 2.1, section 6.1.42):
    # of one that is not, a server may say it has nothing to recover.
    if s.go("Archive", ArchiveRequest(unique_identifier=identifier)) is None:
        return False
    if s.go("Recover", RecoverRequest(unique_identifier=identifier)) is None:
        return False
    return kit.get(s, identifier) is not None


def obtain_lease(s: Session, argument: Any) -> bool:
    identifier = kit.create_aes(s, 256, CIPHER_USAGE)
    if identifier is None:
        return False
    return s.go("Obtain Lease", ObtainLeaseRequest(unique_identifier=identifier)) is not None


def get_usage_allocation(s: Session, argument: Any) -> bool:
    # Usage Limits: 1000 objects in total, no count.
    limits = Item.structure(
        Tag.USAGE_LIMITS,
        Item.long_integer(Tag.USAGE_LIMITS_TOTAL, 1000),
        Item.enumeration(Tag.USAGE_LIMITS_UNIT, UsageLimitsUnit.OBJECT),
    )
    identifier = create_aes(s, 256, None, limits)
    if identifier is None:
        return False
    # An allocation is of the use of the key, and a key is used once it is
    # Active: a server may refuse it before.
    if not kit.activate(s, identifier):
        return False
    request = GetUsageAllocationRequest(unique_identifier=identifier, usage_limits_count=10)
    return s.go("Get Usage Allocation", request) is not None


def unknown_value(s: Session, answered: bool) -> bool:
    """The answer to a request about an asynchronous request nobody made. A
    server that has the operation either answers or says the value is not one
    of its own (Invalid Asynchronous Correlation Value, the reason KMIP gives
    the operation for that): both pass. Any other refusal does not."""
    if answered:
        return True
    if s.refusal_reason() == "Invalid Asynchronous Correlation Value":
        s.forgive()
        s.note("the server says the value is not one of its own, as KMIP has it say")
        return True
    return False


def cancel_unknown(s: Session, argument: Any) -> bool:
    request = CancelRequest(asynchronous_correlation_value=kit.kit_bytes(14, 8))
    return unknown_value(s, s.go("Cancel", request) is not None)


def poll_unknown(s: Session, argument: Any) -> bool:
    request = PollRequest(asynchronous_correlation_value=kit.kit_bytes(14, 8))
    return unknown_value(s, s.go("Poll", request) is not None)


def process_unknown(s: Session, argument: Any) -> bool:
    request = ProcessRequest(asynchronous_correlation_value=kit.kit_bytes(14, 8))
    return unknown_value(s, s.go("Process", request) is not None)


def query_asynchronous_requests(s: Session, argument: Any) -> bool:
    request = QueryAsynchronousRequestsRequest()
    return s.go("Query Asynchronous Requests", request) is not None


def notify_from_client(s: Session, argument: Any) -> bool:
    attributes = Attributes().add_enumeration(Tag.STATE, State.ACTIVE)
    request = NotifyRequest(unique_identifier="kmipkit-interop-notify", attributes=attributes)
    return s.go("Notify", request) is not None


def put_from_client(s: Session, argument: Any) -> bool:
    request = PutRequest(
        unique_identifier="kmipkit-interop-put",
        put_function=PutFunction.NEW,
        object=kit.symmetric_key(kit.kit_bytes(15, 16), CryptographicAlgorithm.AES, 128),
    )
    return s.go("Put", request) is not None


def set_endpoint_role(s: Session, argument: Any) -> bool:
    request = SetEndpointRoleRequest(endpoint_role=EndpointRole.SERVER)
    agreed = s.go("Set Endpoint Role", request) is not None
    # If the server agreed, the connection is now the other way
    # round.
    s.reconnect()
    return agreed


def pkcs11_initialize(s: Session, argument: Any) -> bool:
    # C_Initialize is 1: its place in CK_FUNCTION_LIST_3_0 (KMIP 2.1
    # section 11.38). The input is the version of the interface: what the
    # profile sends (PKCS11-M-1).
    request = Pkcs11Request(function=Pkcs11Function.C_INITIALIZE, input_parameters=b"\x01")
    return s.go("PKCS#11", request) is not None


def interop_begin(s: Session, argument: Any) -> bool:
    request = InteropRequest(
        interop_function=InteropFunction.BEGIN, interop_identifier="kmipkit-interop"
    )
    return s.go("Interop", request) is not None


def unsupported(s: Session) -> None:
    # [operations/archive/a-key]
    # The server takes a key to its archive.
    # KMIP: Archive (6.1.4).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Archive"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(OP, "Archive", "a key", "Create; Archive", archive)
    # [operations/recover/a-key]
    # A key that was archived can be read again after it.
    # KMIP: Recover (6.1.38 in 2.0, 6.1.42 in 2.1, 6.1.49 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Recover"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(OP, "Recover", "a key", "Create; Archive; Recover; Get", recover_key)
    # [operations/obtain-lease/a-key]
    # The server says for how long the client may keep the key.
    # KMIP: Obtain Lease (6.1.34 in 2.0, 6.1.35 in 2.1, 6.1.42 in 3.0); Lease Time (4.30 in 2.0 and
    # 2.1, 4.34 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="ObtainLease"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #   </RequestPayload>
    s.check(OP, "Obtain Lease", "a key", "Create; Obtain Lease", obtain_lease)
    # [operations/get-usage-allocation/a-key-with-usage-limits]
    # The server lets the client use ten of the thousand objects that the key may protect.
    # KMIP: Get Usage Allocation (6.1.22 in 2.0, 6.1.23 in 2.1, 6.1.29 in 3.0); Usage Limits (4.52
    # in 2.0, 4.59 in 2.1, 4.69 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="GetUsageAllocation"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
    #     <UsageLimitsCount type="LongInteger" value="10"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Get Usage Allocation",
        "a key with Usage Limits",
        "Create (Usage Limits: 1000 objects); Activate; Get Usage Allocation (10)",
        get_usage_allocation,
    )
    # [operations/cancel/an-unknown-asynchronous-correlation]
    # The server answers, or says that the value is not one of its own: both pass, because nobody
    # made that request.
    # KMIP: Cancel (6.1.5).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Cancel"/>
    #   <RequestPayload>
    #     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Cancel",
        "an unknown Asynchronous Correlation Value",
        "Cancel (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value "
        "is not one of its own",
        cancel_unknown,
    )
    # [operations/poll/an-unknown-asynchronous-correlation]
    # The server answers, or says that the value is not one of its own: both pass, because nobody
    # made that request.
    # KMIP: Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Poll"/>
    #   <RequestPayload>
    #     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Poll",
        "an unknown Asynchronous Correlation Value",
        "Poll (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value "
        "is not one of its own",
        poll_unknown,
    )
    # [operations/process/an-unknown-asynchronous-correlation]
    # The server answers, or says that the value is not one of its own: both pass, because nobody
    # made that request.
    # KMIP: Process (6.1.39 in 2.1, 6.1.46 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Process"/>
    #   <RequestPayload>
    #     <AsynchronousCorrelationValue type="ByteString" value="0E2D4C6B8AA9C8E7"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Process",
        "an unknown Asynchronous Correlation Value",
        "Process (Asynchronous Correlation Value: 8 bytes); the server answers, or says the value "
        "is not one of its own",
        process_unknown,
    )
    # [operations/query-asynchronous-requests/all-requests]
    # The server says which asynchronous requests it has, or that it has none.
    # KMIP: Query Asynchronous Requests (6.1.41 in 2.1, 6.1.48 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="QueryAsynchronousRequests"/>
    #   <RequestPayload/>
    s.check(
        OP,
        "Query Asynchronous Requests",
        "all requests",
        "Query Asynchronous Requests with no filter",
        query_asynchronous_requests,
    )
    # [operations/notify/sent-by-the-client]
    # Notify is a request of a server. The check says what this one does when a client sends it.
    # KMIP: Notify (6.2.2).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Notify"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="kmipkit-interop-notify"/>
    #     <Attributes>
    #       <State type="Enumeration" value="Active"/>
    #     </Attributes>
    #   </RequestPayload>
    s.check(
        OP,
        "Notify",
        "sent by the client",
        "Notify (Unique Identifier, Attributes: State) as a client request",
        notify_from_client,
    )
    # [operations/put/sent-by-the-client]
    # Put is a request of a server. The check says what this one does when a client sends it.
    # KMIP: Put (6.2.3).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Put"/>
    #   <RequestPayload>
    #     <UniqueIdentifier type="TextString" value="kmipkit-interop-put"/>
    #     <PutFunction type="Enumeration" value="New"/>
    #     <SymmetricKey>
    #       <KeyBlock>
    #         <KeyFormatType type="Enumeration" value="Raw"/>
    #         <KeyValue>
    #           <KeyMaterial type="ByteString" value="0F2E4D6C8BAAC9E80726456483A2C1E0"/>
    #         </KeyValue>
    #         <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #         <CryptographicLength type="Integer" value="128"/>
    #       </KeyBlock>
    #     </SymmetricKey>
    #   </RequestPayload>
    s.check(
        OP,
        "Put",
        "sent by the client",
        "Put (Unique Identifier, Put Function New, a Symmetric Key) as a client request",
        put_from_client,
    )
    # [operations/set-endpoint-role/the-client-asks-to-be-the-server]
    # The server agrees to change places with the client in this connection, so that it can send
    # requests.
    # KMIP: Set Endpoint Role (6.1.48 in 2.0, 6.1.54 in 2.1, 6.1.61 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="SetEndpointRole"/>
    #   <RequestPayload>
    #     <EndpointRole type="Enumeration" value="Server"/>
    #   </RequestPayload>
    s.check(
        OP,
        "Set Endpoint Role",
        "the client asks to be the server",
        "Set Endpoint Role (Server)",
        set_endpoint_role,
    )
    # [operations/pkcs-11/c-initialize]
    # The server does a function of PKCS#11 that it is sent, C_Initialize, and gives its return
    # code.
    # KMIP: PKCS#11 (6.1.35 in 2.0, 6.1.37 in 2.1, 6.1.44 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="PKCS_11"/>
    #   <RequestPayload>
    #     <PKCS_11Function type="Enumeration" value="0x00000001"/>
    #     <PKCS_11InputParameters type="ByteString" value="01"/>
    #   </RequestPayload>
    s.check(OP, "PKCS#11", "C_Initialize", "PKCS#11 (Function 1, C_Initialize)", pkcs11_initialize)
    # [operations/interop/begin]
    # The server takes the mark of the beginning of an interoperability test.
    # KMIP: Interop (6.1.25 in 2.0, 6.1.26 in 2.1, 6.1.32 in 3.0).
    # It sends, in KMIP 2.1:
    #   <Operation type="Enumeration" value="Interop"/>
    #   <RequestPayload>
    #     <InteropFunction type="Enumeration" value="Begin"/>
    #     <InteropIdentifier type="TextString" value="kmipkit-interop"/>
    #   </RequestPayload>
    s.check(OP, "Interop", "Begin", "Interop (Begin, an identifier)", interop_begin)
    # Never sent, whatever the options: the server that does it makes invalid the
    # credential of whoever asks (KMIP 2.1, section 6.1.48; 3.0 the same).
    # [operations/re-provision/never-sent]
    # Never sent, with any option: a server that does it takes away the credential of whoever asks.
    # KMIP: Re-Provision (6.1.44 in 2.0, 6.1.48 in 2.1, 6.1.55 in 3.0).
    # No message here: it is not sent.
    s.not_run(
        OP,
        "Re-Provision",
        "never sent",
        "nothing",
        "it would make the credential of this run invalid",
    )


def run(s: Session) -> None:
    discovery(s)
    life_cycle(s)
    storing(s)
    attributes(s)
    cryptography(s)
    key_derivation_and_rotation(s)
    certificates(s)
    split_keys(s)
    sessions(s)
    unsupported(s)
