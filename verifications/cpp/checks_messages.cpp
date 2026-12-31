/*
 * What a message can ask for beyond one operation: batches, the ID
 * Placeholder, what to do when a request of a batch fails, and the
 * Asynchronous Indicator. The counterpart of ../c/checks_messages.c: the
 * same checks, in the same order.
 *
 * Each request of a batch has its own answer, and a check often wants to
 * look at an answer that is a failure without failing: an Answer keeps it.
 */

#include "checks.hpp"

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_MESSAGE;

/// An identifier no object has.
constexpr const char* NO_SUCH_OBJECT = "kmipkit-interop-no-such-object";

// ---- The answer to one request

/// How one request ended: with a response or with an error.
template <typename Response>
struct Answer {
    std::optional<Response> response;
    std::optional<Error> error;

    /// Whether the server answered the request with a failure of its own.
    [[nodiscard]] bool refused() const { return error && error->kind() == ErrorKind::Server; }
};

/// The answer `call` gives.
template <std::invocable Call>
auto answer_of(const Call& call) {
    Answer<decltype(call())> answer;
    try {
        answer.response = call();
    } catch (const Error& error) {
        answer.error = error;
    }
    return answer;
}

/// The response to `step`; fails the check with what the error means if there is none.
template <typename Response>
Response response_of(Session& s, const std::string& step, const Answer<Response>& answer) {
    if (answer.error) {
        throw s.failed(step, *answer.error);
    }
    return *answer.response;
}

/// An answer in a few words, for notes and messages.
template <typename Response>
std::string describe(const Answer<Response>& answer) {
    if (!answer.error) {
        return "Success";
    }
    const Error& error = *answer.error;
    switch (error.kind()) {
    case ErrorKind::Server: {
        std::string line = to_string(error.result_status().value_or(ResultStatus{}));
        if (error.result_reason()) {
            line += ", " + to_string(*error.result_reason());
        }
        if (!error.result_message().empty()) {
            line += ": " + error.result_message();
        }
        return line;
    }
    case ErrorKind::NotPerformed:
        return "no answer (not performed)";
    case ErrorKind::Pending:
        return "Operation Pending";
    default:
        return error.message();
    }
}

// ---- Building and sending a batch

/// Adds a request to the batch.
template <typename Request>
auto add(Session& s, Batch& batch, const Request& request) {
    return s.settle("Batch", [&] { return batch.add(request); });
}

/// The request to Create an AES key with a Name and a Cryptographic Usage Mask.
CreateRequest create_request(
    std::int32_t bits, const std::string& name, CryptographicUsageMask usage) {
    const auto attributes = Attributes{}
                                .cryptographic_algorithm(CryptographicAlgorithm::AES)
                                .cryptographic_length(bits)
                                .name(name)
                                .usage(usage);
    return {.object_type = ObjectType::SymmetricKey, .attributes = attributes};
}

BatchResults send(Session& s, Batch& batch) {
    return s.settle("Batch", [&] { return batch.send(); });
}

/// Whether the object exists, by asking for its attributes. Only a server that says that it does
/// not have it tells that it does not: another failure says nothing of the object, and is that of
/// the check.
bool exists(Session& s, const std::string& id) {
    try {
        kit::attributes(s, id);
        return true;
    } catch (const Fail&) {
        // The library may not be able to read them: by hand, then.
    }
    try {
        kit::all_attributes(s, id);
        return true;
    } catch (const Fail& f) {
        if (!kit::is_gone(f)) {
            throw;
        }
        return false;
    }
}

// ---- Batches

void several_operations(Session& s) {
    const std::string first_name = s.name();
    const std::string second_name = s.name();
    Batch batch = s.client().batch();
    const auto first_receipt = add(s, batch, create_request(256, first_name, kit::cipher_usage));
    const auto second_receipt = add(s, batch, create_request(128, second_name, kit::cipher_usage));
    const auto query_receipt =
        add(s, batch, QueryRequest{.query_functions = {QueryFunction::QueryOperations}});
    const BatchResults results = send(s, batch);
    ensure(results.count() == 3, [&] {
        return std::format("{} answers for 3 requests", results.count());
    });
    const auto first_answer = answer_of([&] { return results.get(first_receipt); });
    const auto second_answer = answer_of([&] { return results.get(second_receipt); });
    for (const auto* created : {&first_answer, &second_answer}) {
        if (created->response) {
            s.track(created->response->unique_identifier);
        }
    }
    const CreateResponse first = response_of(s, "Create (1st)", first_answer);
    const CreateResponse second = response_of(s, "Create (2nd)", second_answer);
    const QueryResponse queried = s.settle("Query", [&] { return results.get(query_receipt); });
    ensure(!queried.operations.empty(), "Query returned no operations");
    const Bytes first_key = kit::get_bytes(s, first.unique_identifier.text);
    ensure(first_key.size() == 32, [&] {
        return std::format("the first key has {} bytes", first_key.size());
    });
    const Bytes second_key = kit::get_bytes(s, second.unique_identifier.text);
    ensure(second_key.size() == 16, [&] {
        return std::format("the second key has {} bytes", second_key.size());
    });
}

/// The whole response message of a batch as JSON.
std::string response_as_json(const BatchResults& results) {
    const Secret json = results.raw(Encoding::Json);
    const Encoding other = results.raw(Encoding::Xml).size() > 0 ? Encoding::Xml : Encoding::Ttlv;
    const Bytes bytes = json.size() > 0
        ? Bytes(json.span().begin(), json.span().end())
        : Item::decode(other, results.raw(other).span()).encode(Encoding::Json);
    return std::string(bytes.begin(), bytes.end());
}

/// `omitted`: whether the ID Placeholder is meant by leaving the Unique Identifier out, or written
/// as the enumeration value.
void id_placeholder(Session& s, bool omitted) {
    // 2.x reads a request without it as the ID Placeholder; in 3.0 the
    // placeholder is always written.
    if (omitted && s.version() >= Version::V3_0) {
        throw Fail::not_in_version("KMIP 3.0 requires the Unique Identifier");
    }
    const std::string name = s.name();
    Batch batch = s.client().batch();
    const std::optional<Id> placeholder = omitted ? std::nullopt : std::optional(Id::placeholder());
    const auto created_receipt = add(s, batch, create_request(256, name, kit::cipher_usage));
    const auto activated_receipt = add(s, batch, ActivateRequest{.unique_identifier = placeholder});
    const auto got_receipt = add(s, batch, GetRequest{.unique_identifier = placeholder});
    const BatchResults results = send(s, batch);
    const std::string id =
        s.settle("Create", [&] { return results.get(created_receipt); }).unique_identifier.text;
    s.track(id);
    s.settle("Activate", [&] {
        try {
            return results.get(activated_receipt);
        } catch (const Error&) {
            s.note(std::format("the response message: `{}`", response_as_json(results)));
            throw;
        }
    });
    const GetResponse key = s.settle("Get", [&] { return results.get(got_receipt); });
    ensure(key.unique_identifier.text == id, [&] {
        return std::format("Get returned {} after creating {}", key.unique_identifier.text, id);
    });
    const auto bytes = kit::key_bytes(s, key.object);
    ensure(
        bytes && bytes->size() == 32, [&] { return "Get returned " + kit::describe(key.object); });
    kit::expect_state(s, id, State::Active);
}

/// The answers to the three requests of the checks of the Batch Error Continuation Option:
/// Create, Get of an object that does not exist, and Create.
struct WithAFailure {
    Answer<CreateResponse> first;
    Answer<GetResponse> failed;
    Answer<CreateResponse> last;
    std::string last_name;
};

/// Sends them, with `option` in the header, if there is one. Remembers the objects they make.
WithAFailure send_with_a_failure(Session& s, std::optional<BatchErrorContinuationOption> option) {
    const std::string first_name = s.name();
    const std::string second_name = s.name();
    Batch batch = s.client().batch();
    if (option) {
        batch.error_continuation(*option);
    }
    const auto first = add(s, batch, create_request(256, first_name, kit::cipher_usage));
    const auto missing = add(s, batch, GetRequest{.unique_identifier = Id::of(NO_SUCH_OBJECT)});
    const auto last = add(s, batch, create_request(256, second_name, kit::cipher_usage));
    const BatchResults results = send(s, batch);
    WithAFailure sent{
        answer_of([&] { return results.get(first); }),
        answer_of([&] { return results.get(missing); }),
        answer_of([&] { return results.get(last); }), second_name};
    for (const auto* created : {&sent.first, &sent.last}) {
        if (created->response) {
            s.track(created->response->unique_identifier);
        }
    }
    return sent;
}

void expect_refused(const Answer<GetResponse>& failed) {
    ensure(failed.refused(), [&] {
        return "Get of an object that does not exist: " + describe(failed);
    });
}

/// No Batch Error Continuation Option means Stop too.
void stop(Session& s, std::optional<BatchErrorContinuationOption> option) {
    const WithAFailure sent = send_with_a_failure(s, option);
    const CreateResponse first = response_of(s, "Create (1st)", sent.first);
    expect_refused(sent.failed);
    s.note("the request after the failure: " + describe(sent.last));
    ensure(
        sent.last.refused() ||
            (sent.last.error && sent.last.error->kind() == ErrorKind::NotPerformed),
        "the server did not stop at the request that failed");
    const std::vector<Id> found =
        locate(s, Attributes{}.name(sent.last_name)).unique_identifiers;
    kit::track_named(s, found, sent.last_name);
    ensure(found.empty(), "the server performed the request after the one that failed");
    ensure(
        exists(s, first.unique_identifier.text),
        "the object created before the failure does not exist");
}

void continue_after_a_failure(Session& s) {
    const WithAFailure sent = send_with_a_failure(s, BatchErrorContinuationOption::Continue);
    expect_refused(sent.failed);
    const std::string first = response_of(s, "Create (1st)", sent.first).unique_identifier.text;
    const std::string last =
        response_of(s, "Create (after the failure)", sent.last).unique_identifier.text;
    ensure(first != last, "both Create answer with the same Unique Identifier");
    for (const std::string& id : {first, last}) {
        ensure(
            exists(s, id), [&] { return std::format("{} was created and does not exist", id); });
    }
}

void undo(Session& s) {
    const std::string name = s.name();
    Batch batch = s.client().batch();
    batch.error_continuation(BatchErrorContinuationOption::Undo);
    const auto created_receipt = add(s, batch, create_request(256, name, kit::cipher_usage));
    const auto missing_receipt =
        add(s, batch, GetRequest{.unique_identifier = Id::of(NO_SUCH_OBJECT)});
    const BatchResults results = send(s, batch);
    const auto created = answer_of([&] { return results.get(created_receipt); });
    if (created.response) {
        s.track(created.response->unique_identifier);
    }
    s.note("the Create that was undone: " + describe(created));
    expect_refused(answer_of([&] { return results.get(missing_receipt); }));
    ensure(
        created.refused() && created.error->result_status() == ResultStatus::OperationUndone,
        [&] { return "the Create before the failure is answered with " + describe(created); });
    ensure(
        locate(s, Attributes{}.name(name)).unique_identifiers.empty(),
        "the object of the undone Create still exists");
}

void batches(Session& s) {
    // [messages/batch-several-operations-in-one-message]
    // Three requests in one message have three answers, in their order: two keys, of 32 and of 16
    // bytes, and the operations that the server has.
    // KMIP: Request Message (8.1 in 2.0 and 2.1, 8.1.1 in 3.0); Request Batch Item (8.3 in 2.0 and
    // 2.1, 8.1.3 in 3.0); Batch Item (9.7 in 2.0 and 2.1, 9.6 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="128"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_1"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryOperations"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch: several operations in one message", "Create, Create and Query",
        "One message with Create (AES-256), Create (AES-128) and Query (Query Operations); then "
        "Get of each key",
        several_operations);

    const std::string placeholders =
        "One message with Create (AES-256), Activate and Get, the last two on the ID Placeholder; "
        "then Get Attributes (State)";
    // [messages/id-placeholder]
    // The requests after a Create, in the same message, are about the key it made though they do
    // not have its identifier: the Get gives that key, and it is Active at the end.
    // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
    // leaving the Unique Identifier out.
    // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
    // in 2.1, 11.60 in 3.0).
    // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
    // (in the others change UniqueIdentifier):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Activate"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch: ID Placeholder",
        "written as the Unique Identifier Enumeration value ID Placeholder", placeholders,
        [](Session& x) { id_placeholder(x, false); });
    // [messages/id-placeholder]
    // The requests after a Create, in the same message, are about the key it made though they do
    // not have its identifier: the Get gives that key, and it is Active at the end.
    // It makes 2 checks: written as the Unique Identifier Enumeration value ID Placeholder | by
    // leaving the Unique Identifier out.
    // KMIP: Client-to-Server Operations (6.1); Unique Identifier Enumeration (11.56 in 2.0, 11.58
    // in 2.1, 11.60 in 3.0).
    // It sends, in KMIP 2.1, for written as the Unique Identifier Enumeration value ID Placeholder
    // (in the others change UniqueIdentifier):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Activate"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="Enumeration" value="IDPlaceholder"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch: ID Placeholder", "by leaving the Unique Identifier out", placeholders,
        [](Session& x) { id_placeholder(x, true); });

    const std::string a_failure =
        "One message with Create, Get of an object that does not exist, and Create; then Get "
        "Attributes of the first key and Locate (the Name of the second, which must find nothing)";
    // [messages/batch-stop]
    // When the second of three requests fails, the third is not done: the first key exists, and
    // nobody finds one with the name of the third.
    // It makes 2 checks: no Batch Error Continuation Option | Stop.
    // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
    // BatchErrorContinuationOption):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_1"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch Error Continuation Option: Stop (and the default)",
        "no Batch Error Continuation Option", a_failure, [](Session& x) { stop(x, {}); });
    // [messages/batch-stop]
    // When the second of three requests fails, the third is not done: the first key exists, and
    // nobody finds one with the name of the third.
    // It makes 2 checks: no Batch Error Continuation Option | Stop.
    // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1, for no Batch Error Continuation Option (in the others change
    // BatchErrorContinuationOption):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_1"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch Error Continuation Option: Stop (and the default)", "Stop", a_failure,
        [](Session& x) { stop(x, BatchErrorContinuationOption::Stop); });

    // [messages/batch-error-continuation-option-continue]
    // With Continue, the request after the one that failed is done too: both keys exist.
    // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchErrorContinuationOption type="Enumeration" value="Continue"/>
    //       <BatchCount type="Integer" value="3"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000002"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_1"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch Error Continuation Option: Continue", "a failure in the middle",
        "One message (Continue) with Create, Get of an object that does not exist, and Create; "
        "then Get Attributes of both keys",
        continue_after_a_failure);

    // [messages/batch-error-continuation-option-undo]
    // With Undo, what was done before the failure is undone: the Create is not a Success, and
    // nobody finds a key with its name.
    // KMIP: Batch Error Continuation Option (9.6 in 2.0 and 2.1, 9.5 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchErrorContinuationOption type="Enumeration" value="Undo"/>
    //       <BatchCount type="Integer" value="2"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Create"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000000"/>
    //       <RequestPayload>
    //         <ObjectType type="Enumeration" value="SymmetricKey"/>
    //         <Attributes>
    //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
    //           <CryptographicLength type="Integer" value="256"/>
    //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
    //           <Name>
    //             <NameValue type="TextString" value="$NAME_0"/>
    //             <NameType type="Enumeration" value="UninterpretedTextString"/>
    //           </Name>
    //         </Attributes>
    //       </RequestPayload>
    //     </BatchItem>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Get"/>
    //       <UniqueBatchItemID type="ByteString" value="0000000000000001"/>
    //       <RequestPayload>
    //         <UniqueIdentifier type="TextString" value="kmipkit-interop-no-such-object"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Batch Error Continuation Option: Undo", "a failure after a Create",
        "One message (Undo) with Create and Get of an object that does not exist; then Locate "
        "(the Name of the key)",
        undo);
}

// ---- The size of the answer

void maximum_response_size(Session& s) {
    QueryRequest request{};
    request.query_functions = {QueryFunction::QueryOperations};
    CallOptions call{};
    call.header_fields.emplace().maximum_response_size = 64;
    Client& client = s.client();
    const auto found = answer_of([&] { return client.send(request, call); });
    if (found.error && found.error->result_reason() == ResultReason::ResponseTooLarge) {
        return;
    }
    response_of(s, "Query", found);
    ensure(false, "the server answered with more bytes than the Maximum Response Size of the request");
}

/// The server logs it, which nobody sees from here: what is tried is that it is no obstacle.
void client_correlation_value(Session& s) {
    CallOptions call{};
    call.client_correlation_value = "kmipkit-interop";
    const QueryResponse answer =
        s.go("Query", QueryRequest{.query_functions = {QueryFunction::QueryOperations}}, call);
    ensure(!answer.operations.empty(), "the answer has no operations");
}

/// A Message Extension of a vendor that no server knows. If it is critical the server has to
/// reject the whole message; if it is not, KMIP says that it may go on as if it were not there,
/// and does not oblige it (2.1, 9.13).
void message_extension(Session& s, bool critical) {
    CallOptions call{};
    call.message_extensions = {
        {.vendor_identification = "kmipkit.interop",
         .criticality_indicator = critical,
         .vendor_extension = {Item::text(static_cast<Tag>(0x54F001), "kmipkit-interop")}}};
    const QueryRequest request{.query_functions = {QueryFunction::QueryOperations}};
    Client& client = s.client();
    const auto found = answer_of([&] { return client.send(request, call); });
    if (found.refused()) {
        const auto reason = found.error->result_reason();
        s.note(
            "the server refused the message: " +
            (reason ? to_string(*reason) : std::string("no Result Reason")));
        return;
    }
    response_of(s, "Query", found);
    ensure(
        !critical,
        "the server did what was asked, and did not refuse a critical extension that it does not "
        "know");
    s.note("the server passed over the extension");
}

// ---- The Asynchronous Indicator

void asynchronous_create(Session& s, AsynchronousIndicator indicator) {
    Client& client = s.client();
    const std::string name = s.name();
    const CreateRequest request = create_request(256, name, kit::cipher_usage);
    const auto created =
        answer_of([&] { return client.send(request, CallOptions{.asynchronous = indicator}); });
    if (created.response) {
        s.track(created.response->unique_identifier);
    }
    s.note("the server's answer: " + describe(created));
    if (created.error && created.error->kind() == ErrorKind::Pending) {
        // The key must not be left behind.
        std::optional<Fail> failure;
        try {
            finish(s, {name, created.error->correlation_value()});
        } catch (const Fail& f) {
            failure = f;
        }
        ensure(
            indicator != AsynchronousIndicator::Prohibited,
            "the server answered Operation Pending to a request that prohibits it");
        if (failure) {
            throw Fail(*failure);
        }
        return;
    }
    response_of(s, "Create", created);
    ensure(
        indicator != AsynchronousIndicator::Mandatory,
        "the server performed the request synchronously, with no Asynchronous Correlation Value");
}

void asynchronous(Session& s) {
    for (const auto indicator :
         {AsynchronousIndicator::Prohibited, AsynchronousIndicator::Optional,
          AsynchronousIndicator::Mandatory}) {
        // [messages/asynchronous-indicator]
        // Prohibited: the answer is that of the Create, and never Operation Pending. Optional:
        // either. Mandatory: Operation Pending with an Asynchronous Correlation Value, and Poll
        // gives the answer of the Create.
        // It makes 3 checks: Asynchronous Indicator: Prohibited | Asynchronous Indicator: Optional
        // | Asynchronous Indicator: Mandatory.
        // KMIP: Asynchronous Indicator (9.2); Poll (6.1.36 in 2.0, 6.1.38 in 2.1, 6.1.45 in 3.0).
        // It sends, in KMIP 2.1, for Asynchronous Indicator: Prohibited (in the others change
        // AsynchronousIndicator):
        //   <RequestMessage>
        //     <RequestHeader>
        //       <ProtocolVersion>
        //         <ProtocolVersionMajor type="Integer" value="2"/>
        //         <ProtocolVersionMinor type="Integer" value="1"/>
        //       </ProtocolVersion>
        //       <AsynchronousIndicator type="Enumeration" value="Prohibited"/>
        //       <BatchCount type="Integer" value="1"/>
        //     </RequestHeader>
        //     <BatchItem>
        //       <Operation type="Enumeration" value="Create"/>
        //       <RequestPayload>
        //         <ObjectType type="Enumeration" value="SymmetricKey"/>
        //         <Attributes>
        //           <CryptographicAlgorithm type="Enumeration" value="AES"/>
        //           <CryptographicLength type="Integer" value="256"/>
        //           <CryptographicUsageMask type="Integer" value="Encrypt Decrypt"/>
        //           <Name>
        //             <NameValue type="TextString" value="$NAME_0"/>
        //             <NameType type="Enumeration" value="UninterpretedTextString"/>
        //           </Name>
        //         </Attributes>
        //       </RequestPayload>
        //     </BatchItem>
        //   </RequestMessage>
        s.check(
            AREA, "Asynchronous Indicator: " + to_string(indicator), "on a Create",
            "Create (AES-256) with the Asynchronous Indicator in the header; if the answer is "
            "Operation Pending, Poll, whose answer must be that of the Create, and Locate (the "
            "Name)",
            [&](Session& x) { asynchronous_create(x, indicator); });
    }
}

} // namespace

} // namespace kmipkit::verify

void checks_messages(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    batches(s);
    asynchronous(s);
    // [messages/maximum-response-size]
    // An answer that does not fit in 64 bytes is refused with Response Too Large, and is not sent.
    // KMIP: Maximum Response Size (9.12 in 2.0 and 2.1, 9.10 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <MaximumResponseSize type="Integer" value="64"/>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryOperations"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Maximum Response Size", "on a Query",
        "Query (Query Operations) with a Maximum Response Size of 64 bytes, which no answer fits: "
        "it must be refused with Response Too Large",
        maximum_response_size);
    // [messages/client-correlation-value]
    // A request with a Client Correlation Value, which the server may write in its log, is answered
    // as one without it.
    // KMIP: Correlation Value (Client) (9.9 in 2.0 and 2.1, 9.7 in 3.0).
    // It sends, in KMIP 2.1:
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <ClientCorrelationValue type="TextString" value="kmipkit-interop"/>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryOperations"/>
    //       </RequestPayload>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Client Correlation Value", "on a Query",
        "Query (Query Operations) with a Client Correlation Value", client_correlation_value);
    // [messages/message-extension]
    // An extension that no server knows: if it is critical the message has to be refused; if it is
    // not, the Query is answered, and the report says what the server did.
    // It makes 2 checks: not critical | critical.
    // KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
    // It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryOperations"/>
    //       </RequestPayload>
    //       <MessageExtension>
    //         <VendorIdentification type="TextString" value="kmipkit.interop"/>
    //         <CriticalityIndicator type="Boolean" value="false"/>
    //         <VendorExtension>
    //           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
    //         </VendorExtension>
    //       </MessageExtension>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Message Extension", "not critical",
        "Query (Query Operations) with a Message Extension of an unknown vendor, which "
        "is not critical: the server may pass over it",
        [](Session& x) { message_extension(x, false); });
    // [messages/message-extension]
    // An extension that no server knows: if it is critical the message has to be refused; if it is
    // not, the Query is answered, and the report says what the server did.
    // It makes 2 checks: not critical | critical.
    // KMIP: Message Extension (9.13 in 2.0 and 2.1, 9.11 in 3.0).
    // It sends, in KMIP 2.1, for not critical (in the others change CriticalityIndicator):
    //   <RequestMessage>
    //     <RequestHeader>
    //       <ProtocolVersion>
    //         <ProtocolVersionMajor type="Integer" value="2"/>
    //         <ProtocolVersionMinor type="Integer" value="1"/>
    //       </ProtocolVersion>
    //       <BatchCount type="Integer" value="1"/>
    //     </RequestHeader>
    //     <BatchItem>
    //       <Operation type="Enumeration" value="Query"/>
    //       <RequestPayload>
    //         <QueryFunction type="Enumeration" value="QueryOperations"/>
    //       </RequestPayload>
    //       <MessageExtension>
    //         <VendorIdentification type="TextString" value="kmipkit.interop"/>
    //         <CriticalityIndicator type="Boolean" value="false"/>
    //         <VendorExtension>
    //           <TTLV tag="0x54F001" type="TextString" value="kmipkit-interop"/>
    //         </VendorExtension>
    //       </MessageExtension>
    //     </BatchItem>
    //   </RequestMessage>
    s.check(
        AREA, "Message Extension", "critical",
        "Query (Query Operations) with a Message Extension of an unknown vendor, which "
        "is critical: the server must refuse the message",
        [](Session& x) { message_extension(x, true); });
}
