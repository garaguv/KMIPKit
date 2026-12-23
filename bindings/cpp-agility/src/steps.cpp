#include "detail/steps.hpp"

#include <algorithm>
#include <exception>
#include <map>
#include <new>
#include <type_traits>
#include <utility>

#include <kmipkit/errors.hpp>

#include "detail/read.hpp"
#include "detail/state.hpp"

namespace kmipkit::agility::detail {

namespace {

using Step = Filled<kmip_agility_step, kmip_agility_step_free>;

/// What a request threw instead of its answer.
struct Failure {
    std::exception_ptr thrown{};
    std::string message{};
    bool connection_lost{false};
    /// Of the machine, or not a std::exception: what makes no key ends with it at once, and the
    /// library does not take it for a key that cannot be read.
    bool serious{false};
};

/// That of the exception being handled.
Failure current_failure() {
    Failure failure{std::current_exception()};
    try {
        throw;
    } catch (const kmipkit::Error& why) {
        failure.message = why.what();
        failure.connection_lost = why.is_connection_failure();
    } catch (const std::bad_alloc& why) {
        failure.message = why.what();
        failure.serious = true;
    } catch (const std::exception& why) {
        failure.message = why.what();
    } catch (...) {
        failure.message = "a request threw what is not a std::exception";
        failure.serious = true;
    }
    std::erase(failure.message, '\0');
    return failure;
}

/// The answer of a request, or why there is none.
using Answer = std::variant<Secret, Failure>;

void tell(kmip_agility_steps* steps, const Answer& answer) noexcept {
    if (const Secret* payload = std::get_if<Secret>(&answer)) {
        kmip_agility_steps_answer(steps, payload->data(), payload->size(), nullptr, false);
    } else {
        const Failure& failure = std::get<Failure>(answer);
        kmip_agility_steps_answer(
            steps, nullptr, 0, failure.message.c_str(), failure.connection_lost);
    }
}

[[noreturn]] void unknown(std::uint32_t operation) {
    fail(Status::Internal,
         "a request this package does not know (" + std::to_string(operation) + ")");
}

/// The answer to a request of a batch as a payload: what the library reads of it, which is all
/// but the identifier it asked with.
template <typename Response>
Secret payload_of(const Response& response) {
    Item payload = Item::structure(Tag::ResponsePayload);
    if constexpr (
        std::is_same_v<Response, DecryptResponse> || std::is_same_v<Response, EncryptResponse>) {
        if (response.data) {
            payload.add(Item::bytes(Tag::Data, *response.data));
        }
    }
    if constexpr (std::is_same_v<Response, EncryptResponse>) {
        if (response.iv_counter_nonce) {
            payload.add(Item::bytes(Tag::IVCounterNonce, *response.iv_counter_nonce));
        }
        if (response.authenticated_encryption_tag) {
            payload.add(Item::bytes(
                Tag::AuthenticatedEncryptionTag, *response.authenticated_encryption_tag));
        }
    }
    return Secret(payload.encode(Encoding::Ttlv));
}

/// Sends `step` and those that follow it in one message: the answer of each.
std::vector<Answer> together(const kmip_agility_step& step, const Sender& sender) {
    Batch batch = sender.batch();
    std::vector<std::function<Secret(const BatchResults&)>> readers;
    for (const kmip_agility_step* part = &step; part != nullptr; part = part->next) {
        std::visit(
            [&]<typename Request>(const Request& request) {
                if constexpr (
                    std::is_same_v<Request, DecryptRequest> ||
                    std::is_same_v<Request, EncryptRequest>) {
                    const auto receipt = batch.add(request);
                    if (part->ephemeral) {
                        batch.ephemeral(receipt);
                    }
                    readers.emplace_back([receipt](const BatchResults& results) {
                        return payload_of(results.get(receipt));
                    });
                } else {
                    unknown(part->operation); // `payload_of` would lose its answer.
                }
            },
            request_of(*part));
    }
    const BatchResults results = batch.send();
    std::vector<Answer> answers;
    for (const auto& read : readers) {
        try {
            answers.emplace_back(read(results));
        } catch (const kmipkit::Error&) {
            answers.emplace_back(current_failure());
        }
    }
    return answers;
}

/// Sends the request of `step`, or all in one message if there are several, and tells the library
/// their answers, or what was thrown instead: the first of these is returned.
Failure exchange(kmip_agility_steps* steps, const kmip_agility_step& step, const Sender& sender) {
    std::vector<Answer> answers;
    try {
        if (step.next == nullptr && !step.ephemeral) {
            answers.emplace_back(Secret(sender.send(request_of(step)).encode(Encoding::Ttlv)));
        } else {
            answers = together(step, sender);
        }
    } catch (...) {
        Failure failure = current_failure();
        answers.clear();
        answers.emplace_back(failure);
    }
    Failure first{};
    for (const Answer& answer : answers) {
        tell(steps, answer);
        if (const Failure* failure = std::get_if<Failure>(&answer);
            failure != nullptr && first.thrown == nullptr) {
            first = *failure;
        }
    }
    return first;
}

// ---- what a step has

std::optional<std::vector<std::uint8_t>> bytes_of(const kmip_bytes& bytes) {
    return bytes.data == nullptr
        ? std::nullopt
        : std::optional<std::vector<std::uint8_t>>(std::in_place, bytes.data, bytes.data + bytes.len);
}

std::optional<Item> item_of(const kmip_bytes& bytes) {
    return bytes.data == nullptr
        ? std::nullopt
        : std::optional(Item::decode(Encoding::Ttlv, std::span(bytes.data, bytes.len)));
}

/// What a task gave, copied: the step is freed.
Done done_of(const kmip_agility_step& step) {
    Done done{};
    done.key = text(step.unique_identifier);
    done.json = text(step.json);
    if (const kmip_agility_encrypted* data = step.encrypted) {
        done.encrypted = Encrypted{
            text(data->unique_identifier),
            bytes_of(data->data).value_or(std::vector<std::uint8_t>{}),
            bytes_of(data->iv_counter_nonce),
            bytes_of(data->authenticated_encryption_tag),
            bytes_of(data->authenticated_encryption_additional_data),
            item_of(data->cryptographic_parameters)};
    }
    for (std::size_t index = 0; index < 2; ++index) {
        if (const kmip_agility_signature* signature = step.signatures[index]) {
            done.signatures[index] = KeySignature{
                text(signature->public_key),
                bytes_of(signature->signature).value_or(std::vector<std::uint8_t>{}),
                item_of(signature->cryptographic_parameters)};
        }
        done.checks[index] = signature_check_of(step.checks[index], step.check_whys[index]);
    }
    return done;
}

/// The fields of a request, each taken once; one of a type not known is left.
class Fields {
public:
    explicit Fields(std::vector<Item> items) {
        for (Item& item : items) {
            const Tag tag = item.tag();
            fields_.insert_or_assign(tag, std::move(item));
        }
    }

    [[nodiscard]] bool empty() const noexcept { return fields_.empty(); }

    std::optional<Item> take(Tag tag) {
        auto node = fields_.extract(tag);
        return node.empty() ? std::nullopt : std::optional(std::move(node.mapped()));
    }

    template <typename Value>
    std::optional<Value> enumeration(Tag tag) {
        const auto at = fields_.find(tag);
        const auto value = at != fields_.end() ? at->second.as_enumeration() : std::nullopt;
        if (!value) {
            return std::nullopt;
        }
        fields_.erase(at);
        return static_cast<Value>(*value);
    }

    std::optional<Attributes> attributes(Tag tag) {
        const auto list = take(tag);
        return list ? std::optional(Attributes(list->children())) : std::nullopt;
    }

    std::optional<std::vector<std::uint8_t>> bytes(Tag tag) {
        const auto at = fields_.find(tag);
        const auto value = at != fields_.end() ? at->second.as_bytes() : std::nullopt;
        if (!value) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> copy(value->begin(), value->end());
        fields_.erase(at);
        return copy;
    }

    /// The data of a request: bytes, or what an earlier one of the message gives.
    std::optional<OperationData> data() {
        // Not with `bytes`, whose copy nobody wipes: it may be the plaintext.
        const auto at = fields_.find(Tag::Data);
        if (at == fields_.end()) {
            return std::nullopt;
        }
        std::optional<OperationData> data;
        if (const auto of = at->second.as_enumeration()) {
            data = OperationData::output_of(static_cast<spec::Data>(*of));
        } else if (const auto given = at->second.as_bytes()) {
            data = OperationData::of(*given);
        }
        if (data) {
            fields_.erase(at);
        }
        return data;
    }

private:
    std::map<Tag, Item> fields_;
};

} // namespace

AnyRequest request_of(const kmip_agility_step& step) {
    std::optional<Id> key;
    if (step.unique_identifier != nullptr) {
        key = Id::of(step.unique_identifier);
    }
    const std::optional<std::uint32_t> offset =
        step.has_offset ? std::optional(step.offset) : std::nullopt;
    std::vector<Item> items = items_of(step.items, step.items_len);
    Fields fields(items_of(step.fields, step.fields_len));

    const auto certifies = [&](auto request) {
        request.unique_identifier = key;
        request.certificate_request_type =
            fields.enumeration<spec::CertificateRequestType>(Tag::CertificateRequestType);
        request.certificate_request_value = fields.bytes(Tag::CertificateRequestValue);
        request.attributes = fields.attributes(Tag::Attributes);
        return request;
    };
    // Those that use a key.
    const auto protects = [&](auto request) {
        request.unique_identifier = key;
        request.cryptographic_parameters = fields.take(Tag::CryptographicParameters);
        request.data = fields.data();
        return request;
    };
    const auto encrypts = [&](auto request) {
        request = protects(std::move(request));
        request.iv_counter_nonce = fields.bytes(Tag::IVCounterNonce);
        request.authenticated_encryption_additional_data =
            fields.bytes(Tag::AuthenticatedEncryptionAdditionalData);
        return request;
    };
    const auto request = [&]() -> AnyRequest {
        switch (static_cast<spec::Operation>(step.operation)) {
        case spec::Operation::Locate: {
            LocateRequest locate{};
            if (step.maximum_items != 0) {
                locate.maximum_items = step.maximum_items;
            }
            if (step.offset_items != 0) {
                locate.offset_items = step.offset_items;
            }
            locate.attributes = Attributes(std::move(items));
            return locate;
        }
        case spec::Operation::GetAttributes:
            return GetAttributesRequest{.unique_identifier = key, .attribute_references = items};
        case spec::Operation::Activate: return ActivateRequest{.unique_identifier = key};
        case spec::Operation::ReKey: {
            ReKeyRequest again{};
            again.unique_identifier = key;
            again.offset = offset;
            return again;
        }
        case spec::Operation::ReKeyKeyPair: {
            ReKeyKeyPairRequest again{};
            again.private_key_unique_identifier = key;
            again.offset = offset;
            return again;
        }
        case spec::Operation::AddAttribute:
            return AddAttributeRequest{.unique_identifier = key, .new_attribute = items.at(0)};
        case spec::Operation::ModifyAttribute:
            return ModifyAttributeRequest{
                .unique_identifier = key,
                .current_attribute = items.at(1),
                .new_attribute = items.at(0)};
        case spec::Operation::DeleteAttribute: {
            DeleteAttributeRequest removal{};
            removal.unique_identifier = key;
            removal.current_attribute = items.at(0);
            return removal;
        }
        case spec::Operation::Create: {
            const auto kind = fields.take(Tag::ObjectType);
            const auto type = kind ? kind->as_enumeration() : std::nullopt;
            if (!type) {
                unknown(step.operation);
            }
            CreateRequest create{};
            create.object_type = static_cast<spec::ObjectType>(*type);
            create.attributes = Attributes(std::move(items));
            return create;
        }
        case spec::Operation::CreateKeyPair: {
            CreateKeyPairRequest create{};
            create.common_attributes = fields.attributes(Tag::CommonAttributes);
            create.private_key_attributes = fields.attributes(Tag::PrivateKeyAttributes);
            create.public_key_attributes = fields.attributes(Tag::PublicKeyAttributes);
            return create;
        }
        case spec::Operation::Encrypt: return encrypts(EncryptRequest{});
        case spec::Operation::Decrypt: {
            DecryptRequest decrypt = encrypts(DecryptRequest{});
            decrypt.authenticated_encryption_tag = fields.bytes(Tag::AuthenticatedEncryptionTag);
            return decrypt;
        }
        case spec::Operation::Sign: return protects(SignRequest{});
        case spec::Operation::SignatureVerify: {
            SignatureVerifyRequest verify = protects(SignatureVerifyRequest{});
            verify.signature_data = fields.bytes(Tag::SignatureData);
            return verify;
        }
        case spec::Operation::Get: {
            GetRequest get{};
            get.unique_identifier = key;
            return get;
        }
        case spec::Operation::Certify: return certifies(CertifyRequest{});
        case spec::Operation::ReCertify: {
            ReCertifyRequest again = certifies(ReCertifyRequest{});
            again.offset = offset;
            return again;
        }
        default: unknown(step.operation);
        }
    }();
    if (!fields.empty()) {
        unknown(step.operation);
    }
    return request;
}

Sender sender_of(Client& client) {
    // Not the object of the program: what a request calls may destroy it, or open it on another
    // server, before the next.
    const kmipkit::detail::Bound<Client> bound(client);
    return Sender{
        client.version(),
        [bound](const AnyRequest& any) {
            const auto open = bound.lock();
            return std::visit([&](const auto& request) { return open->send_raw(request); }, any);
        },
        [bound] { return bound.lock()->batch(); }};
}

Done run(const kmip_agility_guard* guard, const Sender& sender, const kmip_agility_task& task) {
    const bool makes = task.kind == KMIP_AGILITY_TASK_ROTATE ||
        task.kind == KMIP_AGILITY_TASK_ROTATE_IF_DUE || task.kind == KMIP_AGILITY_TASK_MIGRATE;
    return run(sender, makes, [&](std::uint32_t version, auto** out, auto** error) {
        return kmip_agility_guard_start(guard, &task, version, out, error);
    });
}

Done run(const Sender& sender, bool makes, const Start& start) {
    kmip_agility_steps* started = nullptr;
    call_c([&](auto error) {
        return start(static_cast<std::uint32_t>(sender.version), &started, error);
    });
    const Owned<kmip_agility_steps, kmip_agility_steps_free> steps(started);
    Failure failure{};
    std::exception_ptr stopped;
    while (true) {
        Step step(KMIP_AGILITY_STEP_INIT);
        kmip_agility_error* error = nullptr;
        const kmip_status status = kmip_agility_steps_next(steps.get(), &step.value, &error);
        if (status != KMIP_STATUS_OK) {
            // The library may take a serious failure for less than it is.
            const std::exception_ptr own = stopped != nullptr ? stopped
                : status == KMIP_AGILITY_STATUS_SENDING       ? failure.thrown
                                                              : nullptr;
            if (own != nullptr) {
                kmip_agility_error_free(error);
                std::rethrow_exception(own);
            }
            throw_error(status, error);
        }
        if (step.value.operation == 0) {
            return done_of(step.value);
        }
        failure = exchange(steps.get(), step.value, sender);
        if (failure.serious) {
            if (!makes) {
                std::rethrow_exception(failure.thrown);
            }
            stopped = failure.thrown;
        }
    }
}

// ---- what a task is given

std::uint32_t c_offset(std::chrono::seconds offset) {
    if (offset.count() < 0 || offset.count() > 0xFFFF'FFFFLL) {
        fail(Status::InvalidArgument, "the offset is negative or too long");
    }
    return static_cast<std::uint32_t>(offset.count());
}

kmip_bytes c_bytes(std::span<const std::uint8_t> bytes) noexcept {
    static constexpr std::uint8_t kNothing = 0;
    return kmip_bytes{bytes.empty() ? &kNothing : bytes.data(), bytes.size()};
}

kmip_bytes c_bytes(const std::optional<std::vector<std::uint8_t>>& bytes) noexcept {
    return bytes ? c_bytes(std::span(*bytes)) : kmip_bytes{nullptr, 0};
}

kmip_bytes c_bytes(const std::optional<Secret>& bytes) noexcept {
    return bytes ? c_bytes(bytes->span()) : kmip_bytes{nullptr, 0};
}

std::optional<Secret> c_item(const std::optional<Item>& item) {
    return item ? std::optional<Secret>(item->encode(Encoding::Ttlv)) : std::nullopt;
}

CEncrypted::CEncrypted(const Encrypted& data)
    : unique_identifier(c_text(data.unique_identifier)),
      parameters(c_item(data.cryptographic_parameters)) {
    c.unique_identifier = unique_identifier.c_str();
    c.data = c_bytes(std::span(data.data));
    c.iv_counter_nonce = c_bytes(data.iv_counter_nonce);
    c.authenticated_encryption_tag = c_bytes(data.authenticated_encryption_tag);
    c.authenticated_encryption_additional_data =
        c_bytes(data.authenticated_encryption_additional_data);
    c.cryptographic_parameters = c_bytes(parameters);
}

} // namespace kmipkit::agility::detail
