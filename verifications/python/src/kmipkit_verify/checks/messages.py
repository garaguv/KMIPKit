"""What a message can ask for beyond one operation: batches, the ID
Placeholder, what to do when a request of a batch fails, and the
Asynchronous Indicator.

The counterpart of verifications/c/checks_messages.c and
verifications/rust/src/checks/messages.rs.

These checks talk to batches themselves, so they do not use `Session.go()`:
each request of a batch has its own answer, and a check often wants to look
at an answer that is a failure without failing.
"""

from __future__ import annotations

from typing import Any

from kmipkit import (
    Attributes,
    Batch,
    BatchResults,
    Call,
    HeaderFields,
    Id,
    Item,
    KmipError,
    Receipt,
)
from kmipkit.constants import (
    AsynchronousIndicator,
    BatchErrorContinuationOption,
    CryptographicAlgorithm,
    Encoding,
    ObjectType,
    QueryFunction,
    ResultReason,
    ResultStatus,
    State,
    Status,
    Tag,
    Version,
)
from kmipkit.operations import (
    ActivateRequest,
    CreateRequest,
    CreateResponse,
    GetRequest,
    GetResponse,
    LocateRequest,
    QueryRequest,
)
from kmipkit.structures import MessageExtension

from .. import kit
from ..catalogue import Area
from ..harness import Session
from .versions import finish

AREA = Area.MESSAGE

# An identifier no object has.
NO_SUCH_OBJECT = "kmipkit-interop-no-such-object"

# ---- The answer to one request of a batch -------------------------------------

# How one request of a batch ended: the response, or the error it had.
Answer = Any


def _answer(results: BatchResults, receipt: Receipt[Any]) -> Answer:
    error = results.error(receipt)
    return error if error is not None else results.get(receipt)


def answered(answer: Answer) -> bool:
    return not isinstance(answer, KmipError)


def fail_answer(s: Session, step: str, answer: KmipError) -> bool:
    """Fails the check with what the answer to `step` means, classified as
    the harness does. Always returns False."""
    return s.fail_step(step, answer)


def describe(s: Session, answer: Answer) -> str:
    """An answer in a few words, for notes and messages."""
    if not isinstance(answer, KmipError):
        return "Success"
    if answer.kind == Status.SERVER:
        line = s.enum_name(Tag.RESULT_STATUS, answer.result_status)
        if answer.result_reason != 0:
            line += f", {s.enum_name(Tag.RESULT_REASON, answer.result_reason)}"
        if answer.result_message is not None:
            line += f": {answer.result_message}"
        return line
    if answer.kind == Status.NOT_PERFORMED:
        return "no answer (not performed)"
    if answer.kind == Status.PENDING:
        return "Operation Pending"
    return answer.message or "no details"


def refused(answer: Answer) -> bool:
    """Whether the server answered the request with a failure of its own."""
    return isinstance(answer, KmipError) and answer.kind == Status.SERVER


# ---- Building and sending a batch ----------------------------------------------


def add_create(batch: Batch, bits: int, name: str, usage: int) -> Receipt[CreateResponse]:
    """Adds Create of an AES key with a Name and a Cryptographic Usage Mask."""
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, bits)
        .add_name(name, 0)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, usage)
    )
    return batch.add(CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes))


def send_batch(s: Session, step: str, batch: Batch) -> BatchResults | None:
    """Sends the batch. `step` names the exchange if it fails (a request the
    library cannot add fails as "Batch", as in C)."""
    client = s.client()
    if client is None:
        return None
    try:
        return client.send_batch(batch)
    except KmipError as error:
        if error.is_connection_failure:
            s.reconnect()
        s.fail_step(step, error)
        return None


def exists(s: Session, identifier: str) -> bool:
    """Whether the object exists, by asking for its attributes. Only a server
    that says that it does not have it tells that it does not: another failure
    says nothing of the object, and is that of the check."""
    if kit.attributes(s, identifier) is not None:
        return True
    # The library may not be able to read them: by hand, then.
    s.forgive()
    if kit.all_attributes(s, identifier) is not None:
        return True
    if kit.was_gone(s):
        s.forgive()
    return False


# ---- Batches ---------------------------------------------------------------------


def several_operations(s: Session, argument: object) -> bool:
    first_name = s.new_name()
    second_name = s.new_name()
    client = s.client()
    if client is None:
        return False
    batch = client.batch()
    first_receipt = add_create(batch, 256, first_name, kit.CIPHER_USAGE)
    second_receipt = add_create(batch, 128, second_name, kit.CIPHER_USAGE)
    query_receipt = batch.add(QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS]))
    results = send_batch(s, "Batch", batch)
    if results is None:
        return False
    count = len(results)
    if not s.ensure(count == 3, f"{count} answers for 3 requests"):
        return False
    first = _answer(results, first_receipt)
    second = _answer(results, second_receipt)
    for created in (first, second):
        if answered(created):
            s.track(created.unique_identifier)
    if not answered(first):
        return fail_answer(s, "Create (1st)", first)
    if not answered(second):
        return fail_answer(s, "Create (2nd)", second)
    queried = _answer(results, query_receipt)
    if not answered(queried):
        return s.fail_step("Query", queried)
    if not s.ensure(len(queried.operations or ()) > 0, "Query returned no operations"):
        return False
    key = kit.get_bytes(s, str(first.unique_identifier))
    if key is None or not s.ensure(len(key) == 32, f"the first key has {len(key)} bytes"):
        return False
    key = kit.get_bytes(s, str(second.unique_identifier))
    return key is not None and s.ensure(len(key) == 16, f"the second key has {len(key)} bytes")


def response_as_json(results: BatchResults) -> str | None:
    """The whole response message of a batch as JSON; None if it cannot be had."""
    if results.raw_json:
        return results.raw_json.decode("utf-8", "replace")
    raw, encoding = (
        (results.raw_xml, Encoding.XML) if results.raw_xml else (results.raw_ttlv, Encoding.TTLV)
    )
    if raw is None:
        return None
    try:
        message = Item.decode(raw, encoding)
        return message.encode(Encoding.JSON).decode("utf-8", "replace")
    except KmipError:
        return None


def id_placeholder(s: Session, argument: object) -> bool:
    """`argument`: whether the ID Placeholder is meant by leaving the Unique
    Identifier out, or written as the enumeration value."""
    omitted = bool(argument)
    # 2.x reads a request without it as the ID Placeholder; in 3.0 the
    # placeholder is always written.
    if omitted and s.version >= Version.V3_0:
        return s.fail_not_in_version("KMIP 3.0 requires the Unique Identifier")
    name = s.new_name()
    client = s.client()
    if client is None:
        return False
    placeholder: Id | None = None if omitted else Id.placeholder()
    batch = client.batch()
    created_receipt = add_create(batch, 256, name, kit.CIPHER_USAGE)
    activated_receipt = batch.add(ActivateRequest(unique_identifier=placeholder))
    got_receipt = batch.add(GetRequest(unique_identifier=placeholder))
    results = send_batch(s, "Batch", batch)
    if results is None:
        return False
    created = _answer(results, created_receipt)
    if not answered(created):
        return fail_answer(s, "Create", created)
    identifier = str(created.unique_identifier)
    s.track(identifier)

    activated = results.error(activated_receipt)
    if activated is not None:
        message = response_as_json(results)
        if message is not None:
            s.note(f"the response message: `{message}`")
        return s.fail_step("Activate", activated)

    key: GetResponse | KmipError = _answer(results, got_receipt)
    if isinstance(key, KmipError):
        return fail_answer(s, "Get", key)
    returned = key.unique_identifier if isinstance(key.unique_identifier, str) else ""
    if not s.ensure(returned == identifier, f"Get returned {returned} after creating {identifier}"):
        return False
    found = kit.key_bytes(s, key.object)
    return s.ensure(
        found is not None and len(found) == 32, f"Get returned {kit.describe(s, key.object)}"
    ) and kit.expect_state(s, identifier, State.ACTIVE)


class WithAFailure:
    """The three answers of the checks of the Batch Error Continuation
    Option: Create, Get of an object that does not exist, and Create; and the
    Name of the last key."""

    def __init__(self, first: Answer, failed: Answer, last: Answer, last_name: str) -> None:
        self.last_name = last_name
        self.first = first
        self.failed = failed
        self.last = last


def send_with_a_failure(s: Session, option: int) -> WithAFailure | None:
    """Sends them, with `option` (0: none) in the header."""
    first_name = s.new_name()
    second_name = s.new_name()
    client = s.client()
    if client is None:
        return None
    batch = Batch(client, error_continuation=option)
    first_receipt = add_create(batch, 256, first_name, kit.CIPHER_USAGE)
    missing_receipt = batch.add(GetRequest(unique_identifier=NO_SUCH_OBJECT))
    last_receipt = add_create(batch, 256, second_name, kit.CIPHER_USAGE)
    results = send_batch(s, "Batch", batch)
    if results is None:
        return None
    return WithAFailure(
        _answer(results, first_receipt),
        _answer(results, missing_receipt),
        _answer(results, last_receipt),
        second_name,
    )


def stop(s: Session, argument: object) -> bool:
    """`argument`: the Batch Error Continuation Option (0 for none, which
    means Stop too)."""
    assert isinstance(argument, int)
    sent = send_with_a_failure(s, argument)
    if sent is None:
        return False
    if not answered(sent.first):
        return fail_answer(s, "Create (1st)", sent.first)
    s.track(sent.first.unique_identifier)
    if answered(sent.last):
        s.track(sent.last.unique_identifier)
    if not s.ensure(
        refused(sent.failed),
        f"Get of an object that does not exist: {describe(s, sent.failed)}",
    ):
        return False
    s.note(f"the request after the failure: {describe(s, sent.last)}")
    if not s.ensure(
        refused(sent.last)
        or (isinstance(sent.last, KmipError) and sent.last.kind == Status.NOT_PERFORMED),
        "the server did not stop at the request that failed",
    ):
        return False
    found = s.go("Locate", LocateRequest(attributes=Attributes().add_name(sent.last_name, 0)))
    if found is None:
        return False
    kit.track_named(s, [str(one) for one in found.unique_identifiers or ()], sent.last_name)
    if not s.ensure(
        not found.unique_identifiers,
        "the server performed the request after the one that failed",
    ):
        return False
    return s.ensure(
        exists(s, str(sent.first.unique_identifier)),
        "the object created before the failure does not exist",
    )


def continue_after_a_failure(s: Session, argument: object) -> bool:
    sent = send_with_a_failure(s, BatchErrorContinuationOption.CONTINUE)
    if sent is None:
        return False
    if answered(sent.first):
        s.track(sent.first.unique_identifier)
    if answered(sent.last):
        s.track(sent.last.unique_identifier)
    if not s.ensure(
        refused(sent.failed),
        f"Get of an object that does not exist: {describe(s, sent.failed)}",
    ):
        return False
    if not answered(sent.first):
        return fail_answer(s, "Create (1st)", sent.first)
    if not answered(sent.last):
        return fail_answer(s, "Create (after the failure)", sent.last)
    first, last = str(sent.first.unique_identifier), str(sent.last.unique_identifier)
    return s.ensure(first != last, "both Create answer with the same Unique Identifier") and all(
        s.ensure(exists(s, created), f"{created} was created and does not exist")
        for created in (first, last)
    )


def undo(s: Session, argument: object) -> bool:
    name = s.new_name()
    client = s.client()
    if client is None:
        return False
    batch = Batch(client, error_continuation=BatchErrorContinuationOption.UNDO)
    created_receipt = add_create(batch, 256, name, kit.CIPHER_USAGE)
    missing_receipt = batch.add(GetRequest(unique_identifier=NO_SUCH_OBJECT))
    results = send_batch(s, "Batch", batch)
    if results is None:
        return False
    created = _answer(results, created_receipt)
    if answered(created):
        s.track(created.unique_identifier)
    s.note(f"the Create that was undone: {describe(s, created)}")
    failed = _answer(results, missing_receipt)
    if not s.ensure(
        refused(failed), f"Get of an object that does not exist: {describe(s, failed)}"
    ):
        return False
    undone = refused(created) and created.result_status == ResultStatus.OPERATION_UNDONE
    if not s.ensure(
        undone, f"the Create before the failure is answered with {describe(s, created)}"
    ):
        return False
    found = s.go("Locate", LocateRequest(attributes=Attributes().add_name(name, 0)))
    if found is None:
        return False
    return s.ensure(
        len(found.unique_identifiers or ()) == 0, "the object of the undone Create still exists"
    )


def batches(s: Session) -> None:
    # [messages/batch-several-operations-in-one-message]
    # Three requests in one message have three answers, in their order: two keys, of 32 and of 16
    # bytes, and the operations that the server has.
    # KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0 and
    # 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="128"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_1"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryOperations"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch: several operations in one message",
        "Create, Create and Query",
        "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); "
        "then Get of each key",
        several_operations,
    )

    # [messages/id-placeholder]
    # The requests after a Create, in the same message, are about the key it made though they do not
    # have its identifier: the Get gives that key, and it is Active at the end.
    # It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
    # leaving the Unique Identifier out.
    # KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58 in
    # 2.1, 11.60 in 3.0).
    # It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
    # (in the others change UniqueIdentifier):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Activate"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch: ID Placeholder",
        "written as the Unique Identifier Enumeration value ID Placeholder",
        "One message with Create (AES-256), Activate and Get, the last two on the ID "
        "Placeholder; then Get Attributes (State)",
        id_placeholder,
        False,
    )
    # [messages/id-placeholder]
    # The requests after a Create, in the same message, are about the key it made though they do not
    # have its identifier: the Get gives that key, and it is Active at the end.
    # It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
    # leaving the Unique Identifier out.
    # KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58 in
    # 2.1, 11.60 in 3.0).
    # It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
    # (in the others change UniqueIdentifier):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Activate"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch: ID Placeholder",
        "by leaving the Unique Identifier out",
        "One message with Create (AES-256), Activate and Get, the last two on the ID "
        "Placeholder; then Get Attributes (State)",
        id_placeholder,
        True,
    )

    # [messages/batch-stop]
    # When the second of three requests fails, the third is not done: the first key exists, and
    # nobody finds one with the name of the third.
    # It makes 2 checks: no Batch Error Continuation Option | Stop.
    # KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    # It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
    # BatchErrorContinuationOption):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_1"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch Error Continuation Option: Stop (and the default)",
        "no Batch Error Continuation Option",
        "One message with Create, Get of an object that does not exist, and Create; then Get "
        "Attributes of the first key and Locate (the Name of the second, which must find nothing)",
        stop,
        0,
    )
    # [messages/batch-stop]
    # When the second of three requests fails, the third is not done: the first key exists, and
    # nobody finds one with the name of the third.
    # It makes 2 checks: no Batch Error Continuation Option | Stop.
    # KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    # It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
    # BatchErrorContinuationOption):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_1"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch Error Continuation Option: Stop (and the default)",
        "Stop",
        "One message with Create, Get of an object that does not exist, and Create; then Get "
        "Attributes of the first key and Locate (the Name of the second, which must find nothing)",
        stop,
        int(BatchErrorContinuationOption.STOP),
    )

    # [messages/batch-error-continuation-option-continue]
    # With Continue, the request after the one that failed is done too: both keys exist.
    # KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
    #       <BatchCount type="Integer" value="3"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_1"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch Error Continuation Option: Continue",
        "a failure in the middle",
        "One message (Continue) with Create, Get of an object that does not exist, and Create; "
        "then Get Attributes of both keys",
        continue_after_a_failure,
    )

    # [messages/batch-error-continuation-option-undo]
    # With Undo, what was done before the failure is undone: the Create is not a Success, and nobody
    # finds a key with its name.
    # KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchErrorContinuationOption type="Enumeration" value="Undo"/>
    #       <BatchCount type="Integer" value="2"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Create"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    #       <RequestPayload>
    #         <ObjectType type="Enumeration" value="SymmetricKey"/>
    #         <Attributes>
    #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    #           <CryptographicLength type="Integer" value="256"/>
    #           <Name>
    #             <NameValue type="TextString" value="$NAME_0"/>
    #             <NameType type="Enumeration" value="UninterpretedTextString"/>
    #           </Name>
    #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    #         </Attributes>
    #       </RequestPayload>
    #     </BatchItem>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Get"/>
    #       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    #       <RequestPayload>
    #         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Batch Error Continuation Option: Undo",
        "a failure after a Create",
        "One message (Undo) with Create and Get of an object that does not exist; then Locate "
        "(the Name of the key)",
        undo,
    )


# ---- The size of the answer ------------------------------------------------------


def maximum_response_size(s: Session, argument: object) -> bool:
    client = s.client()
    if client is None:
        return False
    request = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    try:
        client.send(request, call=Call(header_fields=HeaderFields(maximum_response_size=64)))
    except KmipError as error:
        if error.result_reason == ResultReason.RESPONSE_TOO_LARGE:
            return True
        if error.is_connection_failure:
            s.reconnect()
        return fail_answer(s, "Query", error)
    return s.fail_wrong(
        "the server answered with more bytes than the Maximum Response Size of the request"
    )


def client_correlation_value(s: Session, argument: object) -> bool:
    """The server logs it, which nobody sees from here: what is tried is that it
    is no obstacle."""
    answer = s.go(
        "Query",
        QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS]),
        Call(client_correlation_value="kmipkit-interop"),
    )
    return answer is not None and s.ensure(bool(answer.operations), "the answer has no operations")


def message_extension(s: Session, critical: object) -> bool:
    """A Message Extension of a vendor that no server knows. If it is critical
    the server has to reject the whole message; if it is not, KMIP says that it
    may go on as if it were not there, and does not oblige it (2.1, 9.13)."""
    client = s.client()
    if client is None:
        return False
    extension = MessageExtension(
        vendor_identification="kmipkit.interop",
        criticality_indicator=bool(critical),
        vendor_extension=[Item.text(0x54F001, "kmipkit-interop")],
    )
    request = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])
    try:
        client.send(request, call=Call(message_extensions=[extension]))
    except KmipError as error:
        if error.kind == Status.SERVER:
            reason = error.result_reason
            named = s.enum_name(Tag.RESULT_REASON, reason) if reason else "no Result Reason"
            s.note(f"the server refused the message: {named}")
            return True
        if error.is_connection_failure:
            s.reconnect()
        return fail_answer(s, "Query", error)
    if critical:
        return s.fail_wrong(
            "the server did what was asked, and did not refuse a critical extension that it "
            "does not know"
        )
    s.note("the server passed over the extension")
    return True


# ---- The Asynchronous Indicator --------------------------------------------------


def asynchronous_create(s: Session, argument: object) -> bool:
    """`argument`: the Asynchronous Indicator."""
    assert isinstance(argument, int)
    indicator = argument
    client = s.client()
    if client is None:
        return False
    name = s.new_name()
    attributes = (
        Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_name(name, 0)
        .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, kit.CIPHER_USAGE)
    )
    request = CreateRequest(object_type=ObjectType.SYMMETRIC_KEY, attributes=attributes)

    # Whatever goes wrong here is the answer to the Create, which the check
    # looks at itself: it does not go through Session.go().
    answer: Answer
    try:
        answer = client.send(request, Call(asynchronous=indicator))
    except KmipError as error:
        if error.is_connection_failure:
            s.reconnect()
        answer = error
    if answered(answer):
        s.track(answer.unique_identifier)
    s.note(f"the server's answer: {describe(s, answer)}")
    if answered(answer):
        if indicator == AsynchronousIndicator.MANDATORY:
            return s.fail_wrong(
                "the server performed the request synchronously, with no "
                "Asynchronous Correlation Value"
            )
        return True
    if answer.kind == Status.PENDING:
        if indicator == AsynchronousIndicator.PROHIBITED:
            s.fail_wrong("the server answered Operation Pending to a request that prohibits it")
        # The key must not be left behind; the first failure counts.
        finished = finish(s, name, answer.correlation_value) is not None
        return finished and indicator != AsynchronousIndicator.PROHIBITED
    return fail_answer(s, "Create", answer)


def asynchronous(s: Session) -> None:
    indicators = (
        ("Asynchronous Indicator: Prohibited", AsynchronousIndicator.PROHIBITED),
        ("Asynchronous Indicator: Optional", AsynchronousIndicator.OPTIONAL),
        ("Asynchronous Indicator: Mandatory", AsynchronousIndicator.MANDATORY),
    )
    for row, indicator in indicators:
        # [messages/asynchronous-indicator]
        # Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
        # either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
        # gives the answer of the Create.
        # It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator: Optional |
        # Asynchronous Indicator: Mandatory.
        # KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
        # It sends, in KMIP 2.1, for Asynchronous Indicator: Prohibited (in the others change
        # AsynchronousIndicator):
        #   <RequestMessage>
        #     <RequestHeader>
        #       <ProtocolVersion>
        #         <ProtocolVersionMajor type="Integer" value="2"/>
        #         <ProtocolVersionMinor type="Integer" value="1"/>
        #       </ProtocolVersion>
        #       <AsynchronousIndicator type="Enumeration" value="Prohibited"/>
        #       <BatchCount type="Integer" value="1"/>
        #     </RequestHeader>
        #     <BatchItem>
        #       <Operation type="Enumeration" value="Create"/>
        #       <RequestPayload>
        #         <ObjectType type="Enumeration" value="SymmetricKey"/>
        #         <Attributes>
        #           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        #           <CryptographicLength type="Integer" value="256"/>
        #           <Name>
        #             <NameValue type="TextString" value="$NAME_0"/>
        #             <NameType type="Enumeration" value="UninterpretedTextString"/>
        #           </Name>
        #           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        #         </Attributes>
        #       </RequestPayload>
        #     </BatchItem>
        #   </RequestMessage>
        s.check(
            AREA,
            row,
            "on a Create",
            "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is "
            "Operation Pending, Poll, whose answer must be that of the Create, and Locate (the "
            "Name)",
            asynchronous_create,
            int(indicator),
        )


def run(s: Session) -> None:
    batches(s)
    asynchronous(s)
    # [messages/maximum-response-size]
    # An answer that does not fit in 64 bytes is refused with Response Too Large, and is not sent.
    # KMIP: Maximum Response Size (9.12 in 2.0 and 2.1, 9.10 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <MaximumResponseSize type="Integer" value="64"/>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryOperations"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Maximum Response Size",
        "on a Query",
        "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "
        "it must be refused with Response Too Large",
        maximum_response_size,
    )
    # [messages/client-correlation-value]
    # A request with a Client Correlation Value, which the server may write in its log, is answered
    # as one without it.
    # KMIP: Correlation Value (Client) (9.9 in 2.0 and 2.1, 9.7 in 3.0).
    # It sends, in KMIP 2.1:
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <ClientCorrelationValue type="TextString" value="kmipkit-interop"/>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryOperations"/>
    #       </RequestPayload>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Client Correlation Value",
        "on a Query",
        "Query (Query Operations) with a Client Correlation Value",
        client_correlation_value,
    )
    # [messages/message-extension]
    # An extension that no server knows: if it is critical the message has to be refused; if it is
    # not, the Query is answered, and the report says what the server did.
    # It makes 2 checks: not critical | critical.
    # KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
    # It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryOperations"/>
    #       </RequestPayload>
    #       <MessageExtension>
    #         <VendorIdentification type="TextString" value="kmipkit.interop"/>
    #         <CriticalityIndicator type="Boolean" value="false"/>
    #         <VendorExtension>
    #           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
    #         </VendorExtension>
    #       </MessageExtension>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Message Extension",
        "not critical",
        "Query (Query Operations) with a Message Extension of an unknown vendor, "
        "which is not critical: the server may pass over it",
        message_extension,
        False,
    )
    # [messages/message-extension]
    # An extension that no server knows: if it is critical the message has to be refused; if it is
    # not, the Query is answered, and the report says what the server did.
    # It makes 2 checks: not critical | critical.
    # KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
    # It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
    #   <RequestMessage>
    #     <RequestHeader>
    #       <ProtocolVersion>
    #         <ProtocolVersionMajor type="Integer" value="2"/>
    #         <ProtocolVersionMinor type="Integer" value="1"/>
    #       </ProtocolVersion>
    #       <BatchCount type="Integer" value="1"/>
    #     </RequestHeader>
    #     <BatchItem>
    #       <Operation type="Enumeration" value="Query"/>
    #       <RequestPayload>
    #         <QueryFunction type="Enumeration" value="QueryOperations"/>
    #       </RequestPayload>
    #       <MessageExtension>
    #         <VendorIdentification type="TextString" value="kmipkit.interop"/>
    #         <CriticalityIndicator type="Boolean" value="false"/>
    #         <VendorExtension>
    #           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
    #         </VendorExtension>
    #       </MessageExtension>
    #     </BatchItem>
    #   </RequestMessage>
    s.check(
        AREA,
        "Message Extension",
        "critical",
        "Query (Query Operations) with a Message Extension of an unknown vendor, "
        "which is critical: the server must refuse the message",
        message_extension,
        True,
    )
