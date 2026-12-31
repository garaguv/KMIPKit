#include "detail/steps.hpp"

#include <algorithm>
#include <atomic>
#include <exception>
#include <map>
#include <new>
#include <type_traits>
#include <utility>

#include <kmipkit/errors.hpp>

#include "detail/ids.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"

namespace kmipkit::agility::detail {

namespace {

using CStep = Filled<kmip_agility_step, kmip_agility_step_free>;

/// What a request threw instead of its answer.
struct Failure {
    std::exception_ptr thrown{};
    std::string message{};
    bool connection_lost{false};
    bool nothing_was_sent{false};
    /// Of a kmipkit::Error: its status, and what the server said.
    std::uint32_t status{0};
    std::uint32_t result_status{0};
    std::uint32_t result_reason{0};
    std::vector<std::uint8_t> correlation_value{};
    /// What ends at once what makes no key, and is not taken by the library for a key that cannot
    /// be read: `thrown` if it is of the machine, a stop or not a std::exception.
    std::exception_ptr serious{};
};

/// That of the exception being handled.
Failure current_failure() {
    Failure failure{std::current_exception()};
    try {
        throw;
    } catch (const CancelledError& why) {
        failure.message = why.what();
        failure.connection_lost = true; // nor is anything else asked once it is stopped
        failure.nothing_was_sent = why.nothing_was_sent();
        failure.status = static_cast<std::uint32_t>(why.kind());
        failure.serious = failure.thrown;
    } catch (const kmipkit::Error& why) {
        failure.message = why.what();
        failure.connection_lost = why.is_connection_failure();
        failure.nothing_was_sent = why.nothing_was_sent();
        failure.status = static_cast<std::uint32_t>(why.kind());
        failure.result_status = static_cast<std::uint32_t>(
            why.result_status().value_or(spec::ResultStatus{}));
        failure.result_reason = static_cast<std::uint32_t>(
            why.result_reason().value_or(spec::ResultReason{}));
        failure.correlation_value = why.correlation_value();
    } catch (const std::bad_alloc& why) {
        failure.message = why.what();
        failure.serious = failure.thrown;
    } catch (const std::exception& why) {
        failure.message = why.what();
    } catch (...) {
        failure.message = "a request threw what is not a std::exception";
        failure.serious = failure.thrown;
    }
    std::erase(failure.message, '\0');
    return failure;
}

/// `thrown`, a kmipkit::Error, which no longer says that nothing was sent.
std::exception_ptr later(const std::exception_ptr& thrown) {
    try {
        std::rethrow_exception(thrown);
    } catch (kmipkit::Error& why) {
        kmipkit::detail::set_later_request(why);
        return std::current_exception();
    }
}

/// The answer of a request, or why there is none.
using Answer = std::variant<Secret, Failure>;

void tell(kmip_agility_steps* steps, const Answer& answer) noexcept {
    if (const Secret* payload = std::get_if<Secret>(&answer)) {
        kmip_agility_steps_answer(steps, payload->data(), payload->size(), nullptr);
    } else {
        const Failure& failure = std::get<Failure>(answer);
        kmip_agility_failure told = KMIP_AGILITY_FAILURE_INIT;
        told.message = failure.message.c_str();
        if (!failure.correlation_value.empty()) {
            told.correlation_value = {
                failure.correlation_value.data(), failure.correlation_value.size()};
        }
        told.status = failure.status;
        told.result_status = failure.result_status;
        told.result_reason = failure.result_reason;
        told.connection_lost = failure.connection_lost;
        told.nothing_was_sent = failure.nothing_was_sent;
        kmip_agility_steps_answer(steps, nullptr, 0, &told);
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

/// The requests of a step that go in one message, and what reads the answer of each.
struct Together {
    Batch batch;
    std::vector<std::function<Secret(const BatchResults&)>> readers{};

    std::vector<Answer> answers(const BatchResults& results) const {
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
};

/// How the request of `step` goes: once, if its answer may name an object that nobody else knows.
CallOptions call_of(const kmip_agility_step& step) {
    CallOptions call{};
    call.internal_send_once = step.send_once;
    return call;
}

/// `step` and those that follow it, in `batch`.
Together together(const kmip_agility_step& step, Batch batch) {
    Together all{std::move(batch)};
    for (const kmip_agility_step* part = &step; part != nullptr; part = part->next) {
        std::visit(
            [&]<typename Request>(const Request& request) {
                if constexpr (
                    std::is_same_v<Request, DecryptRequest> ||
                    std::is_same_v<Request, EncryptRequest>) {
                    const auto receipt = all.batch.add(request);
                    if (part->ephemeral) {
                        all.batch.ephemeral(receipt);
                    }
                    if (part->send_once) {
                        all.batch.call_options(call_of(*part));
                    }
                    all.readers.emplace_back([receipt](const BatchResults& results) {
                        return payload_of(results.get(receipt));
                    });
                } else {
                    unknown(part->operation); // `payload_of` would lose its answer.
                }
            },
            request_of(*part));
    }
    return all;
}

bool alone(const kmip_agility_step& step) { return step.next == nullptr && !step.ephemeral; }

/// What a request threw as the answers of its step.
std::vector<Answer> failed(Failure failure) {
    std::vector<Answer> answers;
    answers.emplace_back(std::move(failure));
    return answers;
}

std::vector<Answer> answered(const Item& payload) {
    std::vector<Answer> answers;
    answers.emplace_back(Secret(payload.encode(Encoding::Ttlv)));
    return answers;
}

/// A task in progress: what the library asks for, and what it is told.
class Progress {
public:
    Progress(Version version, bool makes, const Start& start) : makes_(makes) {
        kmip_agility_steps* started = nullptr;
        call_c([&](auto error) {
            return start(static_cast<std::uint32_t>(version), &started, error);
        });
        steps_.reset(started);
    }

    /// Fills `step` with the next request, or what the task gave: true if it ended. Throws if it
    /// ends without it.
    bool next(CStep& step) {
        kmip_agility_error* error = nullptr;
        const kmip_status status = kmip_agility_steps_next(steps_.get(), &step.value, &error);
        if (status != KMIP_STATUS_OK) {
            // Counted from the last one.
            const std::size_t back = kmip_agility_error_cause(error);
            const std::exception_ptr cause =
                back != 0 && back <= thrown_.size() ? thrown_[thrown_.size() - back] : nullptr;
            // The library may take a serious failure for less than it is; but what is left in the
            // server is told, unless it is worse than a stop.
            const bool is_left = cancelled_ && kmip_agility_error_left(error, 0) != nullptr;
            const std::exception_ptr own = status == KMIP_AGILITY_STATUS_SENDING ? cause
                : is_left                                                        ? nullptr
                                                                                 : stopped_;
            if (own != nullptr) {
                kmip_agility_error_free(error);
                std::rethrow_exception(own);
            }
            throw_error(status, error, cause);
        }
        return step.value.operation == 0;
    }

    /// Tells the library the answers of a step. Throws what is serious if no key is lost by it.
    /// With `stop`, the task was told to stop: any failure is.
    void tell(const std::vector<Answer>& answers, bool stop = false) {
        failure_ = {};
        for (const Answer& answer : answers) {
            detail::tell(steps_.get(), answer);
            if (const Failure* failure = std::get_if<Failure>(&answer);
                failure != nullptr) {
                thrown_.push_back(failure->thrown);
                if (failure_.thrown == nullptr) {
                    failure_ = *failure;
                }
            }
        }
        const std::size_t first = thrown_.size() -
            static_cast<std::size_t>(std::count_if(answers.begin(), answers.end(), [](const Answer& one) {
                return std::holds_alternative<Failure>(one);
            }));
        if (!failure_.nothing_was_sent) {
            sent_ = true;
        } else if (sent_) {
            failure_.thrown = later(failure_.thrown);
            thrown_.at(first) = failure_.thrown;
            if (failure_.serious != nullptr) {
                failure_.serious = failure_.thrown;
            }
        }
        if (stop && failure_.thrown != nullptr && failure_.serious == nullptr) {
            kmipkit::Error::Fields why;
            why.kind = static_cast<ErrorKind>(KMIP_STATUS_CANCELLED);
            why.message = "the task was cancelled: " + failure_.message;
            failure_.serious = std::make_exception_ptr(CancelledError(std::move(why)));
            failure_.status = KMIP_STATUS_CANCELLED;
        }
        if (failure_.serious != nullptr) {
            if (!makes_) {
                std::rethrow_exception(failure_.serious);
            }
            stopped_ = failure_.serious;
            cancelled_ = failure_.status == KMIP_STATUS_CANCELLED;
        }
    }

private:
    Owned<kmip_agility_steps, kmip_agility_steps_free> steps_{nullptr};
    bool makes_;
    /// Whether the server may have a request of the task.
    bool sent_{false};
    Failure failure_{};
    std::exception_ptr stopped_{};
    /// Whether `stopped_` is an order to stop, and not something worse.
    bool cancelled_{false};
    /// What each failure told to the library was, in order.
    std::vector<std::exception_ptr> thrown_{};
};

Done done_of(const kmip_agility_step& step);

} // namespace

/// The requests of a step, and who waits for their answers. Nothing here is of another thread.
class Mail {
public:
    using Tell = std::function<void(std::vector<Answer>)>;

    void ask(std::vector<Step> steps, Tell tell) {
        if (stop_.stop_requested()) {
            tell(closed());
            return;
        }
        asked_ = std::move(steps);
        tell_ = std::move(tell);
    }

    std::vector<Step> next() {
        if (handed_) {
            if (given_.size() != asked_.size() &&
                (given_.size() != 1 || std::holds_alternative<Secret>(given_.front()))) {
                given_.clear();
                fail(Status::InvalidArgument,
                     "as many answers have to be given as requests were to be sent");
            }
            tell(std::exchange(given_, {}));
        }
        handed_ = tell_ != nullptr;
        return asked_;
    }

    /// Of what it is, and made where it stays: GCC 15 takes an `Answer` that is moved
    /// there for one that was never set.
    template <typename What>
    void give(What answer) {
        if (!handed_) {
            fail(Status::InvalidArgument, "there is no request to answer: next() gives it");
        }
        given_.emplace_back(std::in_place_type<What>, std::move(answer));
    }

    void close() {
        stop_.request_stop();
        if (tell_ != nullptr) {
            given_.clear();
            tell(closed());
        }
    }

    [[nodiscard]] std::stop_token stop() const { return stop_.get_token(); }

private:
    /// Goes on with the task until it asks again, or ends.
    void tell(std::vector<Answer> answers) {
        const Tell waits = std::exchange(tell_, nullptr);
        asked_.clear();
        handed_ = false;
        waits(std::move(answers));
    }

    static std::vector<Answer> closed() {
        kmipkit::Error::Fields why;
        why.kind = static_cast<ErrorKind>(KMIP_STATUS_CANCELLED);
        why.message = "the task was closed";
        try {
            throw CancelledError(std::move(why));
        } catch (...) {
            return failed(current_failure());
        }
    }

    std::vector<Step> asked_{};
    std::vector<Answer> given_{};
    Tell tell_{};
    /// Whether the program has the requests, and owes their answers.
    bool handed_{false};
    std::stop_source stop_{};
};

namespace {

/// A task over a pool. Each answer goes on with it, on the thread that has it.
class Async : public std::enable_shared_from_this<Async> {
public:
    Async(
        AsyncSender sender, bool makes, const Start& start, std::function<void(Done)> on_done,
        OnError on_error)
        : sender_(std::move(sender)),
          progress_(sender_.version, makes, start),
          on_done_(std::move(on_done)),
          on_error_(std::move(on_error)) {}

    /// Goes on until an answer has to be waited for, or the end.
    void go() noexcept {
        std::optional<Done> done;
        try {
            while (true) {
                CStep step(KMIP_AGILITY_STEP_INIT);
                if (progress_.next(step)) {
                    done = done_of(step.value);
                    break;
                }
                // The second of the two, this thread and the answer, goes on: an answer that is
                // here already does not nest in the call that asked for it.
                here_ = false;
                send(step.value);
                if (!here_.exchange(true)) {
                    return;
                }
                progress_.tell(std::exchange(answers_, {}), sender_.stop.stop_requested());
            }
        } catch (...) {
            on_error_(std::current_exception());
            return;
        }
        on_done_(std::move(*done));
    }

private:
    void send(const kmip_agility_step& step) {
        const auto self = shared_from_this();
        const OnError on_error = [self](std::exception_ptr why) {
            Failure failure{};
            try {
                std::rethrow_exception(std::move(why));
            } catch (...) {
                failure = current_failure();
            }
            self->arrived(failed(std::move(failure)));
        };
        try {
            if (sender_.by_hand) {
                std::vector<agility::Step> steps;
                for (const kmip_agility_step* part = &step; part != nullptr; part = part->next) {
                    steps.push_back({request_of(*part), part->ephemeral, part->send_once});
                }
                // It is there while the task is: the `Steps` closes it before.
                sender_.mail.lock()->ask(std::move(steps), [self](std::vector<Answer> answers) {
                    self->arrived(std::move(answers));
                });
                return;
            }
            if (alone(step)) {
                sender_.send(
                    request_of(step), call_of(step),
                    [self](Item payload) { self->read([&] { return answered(payload); }); },
                    on_error);
                return;
            }
            const auto all = std::make_shared<Together>(together(step, sender_.batch()));
            sender_.send_batch(
                all->batch,
                [self, all](BatchResults results) {
                    self->read([&] { return all->answers(results); });
                },
                on_error);
        } catch (...) {
            // Neither function was called.
            arrived(failed(current_failure()));
        }
    }

    template <typename Read>
    void read(const Read& read) noexcept {
        std::vector<Answer> answers;
        try {
            answers = read();
        } catch (...) {
            // shortcut: if there is no memory for this either (after a std::bad_alloc), the program
            // ends, for this is noexcept; give on_error_ the exception if one must survive that.
            answers = failed(current_failure());
        }
        arrived(std::move(answers));
    }

    void arrived(std::vector<Answer> answers) noexcept {
        answers_ = std::move(answers);
        if (!here_.exchange(true)) {
            return;
        }
        try {
            progress_.tell(std::exchange(answers_, {}), sender_.stop.stop_requested());
        } catch (...) {
            on_error_(std::current_exception());
            return;
        }
        go();
    }

    AsyncSender sender_;
    Progress progress_;
    std::function<void(Done)> on_done_;
    OnError on_error_;
    std::vector<Answer> answers_{};
    std::atomic<bool> here_{false};
};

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
    done.key = id_of(step.unique_identifier).value_or(Id{});
    done.json = text(step.json);
    if (const kmip_agility_encrypted* data = step.encrypted) {
        done.encrypted = Encrypted{
            text(data->unique_identifier.text),
            bytes_of(data->data).value_or(std::vector<std::uint8_t>{}),
            bytes_of(data->iv_counter_nonce),
            bytes_of(data->authenticated_encryption_tag),
            bytes_of(data->authenticated_encryption_additional_data),
            item_of(data->cryptographic_parameters),
            data->unique_identifier.kind == KMIP_ID_REFERENCE};
    }
    for (std::size_t index = 0; index < 2; ++index) {
        if (const kmip_agility_signature* signature = step.signatures[index]) {
            done.signatures[index] = KeySignature{
                text(signature->public_key.text),
                bytes_of(signature->signature).value_or(std::vector<std::uint8_t>{}),
                item_of(signature->cryptographic_parameters),
                signature->public_key.kind == KMIP_ID_REFERENCE};
        }
        done.checks[index] = signature_check_of(step.checks[index], step.check_whys[index]);
    }
    done.created = step.created;
    for (std::size_t index = 0; index < step.left_count; ++index) {
        done.left.push_back(left_of(step.left[index]));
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

    std::optional<std::int32_t> integer(Tag tag) {
        const auto at = fields_.find(tag);
        const auto value = at != fields_.end() ? at->second.as_integer() : std::nullopt;
        if (value) {
            fields_.erase(at);
        }
        return value;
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
    const std::optional<Id> key = id_of(step.unique_identifier);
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
            if (const auto mask = fields.integer(Tag::StorageStatusMask)) {
                locate.storage_status_mask = static_cast<spec::StorageStatusMask>(*mask);
            }
            locate.attributes = Attributes(std::move(items));
            return locate;
        }
        case spec::Operation::GetAttributes:
            return GetAttributesRequest{.unique_identifier = key, .attribute_references = items};
        case spec::Operation::Query: {
            const auto function = fields.enumeration<spec::QueryFunction>(Tag::QueryFunction);
            if (!function) {
                unknown(step.operation);
            }
            QueryRequest query{};
            query.query_functions = {*function};
            return query;
        }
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
        [bound](const AnyRequest& any, const CallOptions& call) {
            const auto open = bound.lock();
            return std::visit(
                [&](const auto& request) { return open->send_raw(request, call); }, any);
        },
        [bound] { return bound.lock()->batch(); }};
}

AsyncSender sender_of(AsyncPool& pool, std::stop_token stop, bool makes) {
    // As above.
    const kmipkit::detail::Bound<AsyncPool> bound(pool);
    return AsyncSender{
        pool.version(),
        [bound, stop, makes](
            const AnyRequest& any, const CallOptions& call, std::function<void(Item)> on_ok,
            OnError on_error) {
            const auto open = bound.lock();
            std::visit(
                [&](const auto& request) {
                    open->send_raw_then(
                        request, call, makes ? before(stop) : stop, std::move(on_ok),
                        std::move(on_error));
                },
                any);
        },
        [bound] { return bound.lock()->batch(); },
        [stop, makes](Batch& batch, std::function<void(BatchResults)> on_ok, OnError on_error) {
            batch.send_async_then(
                makes ? before(stop) : stop, std::move(on_ok), std::move(on_error));
        },
        stop,
        {},
        false};
}

std::shared_ptr<Mail> new_mail() { return std::make_shared<Mail>(); }

AsyncSender sender_of(Version version, const std::shared_ptr<Mail>& mail) {
    return AsyncSender{version, {}, {}, {}, mail->stop(), mail, true};
}

Inventory inventory_in(Done done) {
    Inventory found = inventory_of(Json::read(done.json));
    found.json = std::move(done.json);
    return found;
}

bool makes_a_key(const kmip_agility_task& task) noexcept {
    return task.kind == KMIP_AGILITY_TASK_ROTATE || task.kind == KMIP_AGILITY_TASK_ROTATE_IF_DUE ||
        task.kind == KMIP_AGILITY_TASK_MIGRATE || task.kind == KMIP_AGILITY_TASK_KEY_OR_CREATE;
}

Done run(const kmip_agility_guard* guard, const Sender& sender, const kmip_agility_task& task) {
    return run(sender, makes_a_key(task), [&](std::uint32_t version, auto** out, auto** error) {
        return kmip_agility_guard_start(guard, &task, version, out, error);
    });
}

Done run(const Sender& sender, bool makes, const Start& start) {
    Progress progress(sender.version, makes, start);
    while (true) {
        CStep step(KMIP_AGILITY_STEP_INIT);
        if (progress.next(step)) {
            return done_of(step.value);
        }
        std::vector<Answer> answers;
        try {
            if (alone(step.value)) {
                answers = answered(sender.send(request_of(step.value), call_of(step.value)));
            } else {
                Together all = together(step.value, sender.batch());
                answers = all.answers(all.batch.send());
            }
        } catch (...) {
            answers = failed(current_failure());
        }
        progress.tell(answers);
    }
}

void begin(
    AsyncSender sender, bool makes, const Start& start, std::function<void(Done)> on_done,
    OnError on_error) {
    std::shared_ptr<Async> task;
    try {
        task = std::make_shared<Async>(std::move(sender), makes, start, std::move(on_done), on_error);
    } catch (...) {
        on_error(std::current_exception());
        return;
    }
    task->go();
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
    c.unique_identifier = c_id(unique_identifier.c_str(), data.reference);
    c.data = c_bytes(std::span(data.data));
    c.iv_counter_nonce = c_bytes(data.iv_counter_nonce);
    c.authenticated_encryption_tag = c_bytes(data.authenticated_encryption_tag);
    c.authenticated_encryption_additional_data =
        c_bytes(data.authenticated_encryption_additional_data);
    c.cryptographic_parameters = c_bytes(parameters);
}

} // namespace kmipkit::agility::detail

namespace kmipkit::agility {

StepsBase::StepsBase(std::shared_ptr<detail::Mail> mail) noexcept : mail_(std::move(mail)) {}

StepsBase::~StepsBase() { close(); }

StepsBase::StepsBase(StepsBase&&) noexcept = default;

StepsBase& StepsBase::operator=(StepsBase&& other) noexcept {
    if (this != &other) {
        close();
        mail_ = std::move(other.mail_);
    }
    return *this;
}

detail::Mail& StepsBase::mail() const {
    if (mail_ == nullptr) {
        detail::fail(Status::InvalidArgument, "the task was moved from");
    }
    return *mail_;
}

std::vector<Step> StepsBase::next() { return mail().next(); }

void StepsBase::answer(const Item& payload) {
    mail().give(Secret(payload.encode(Encoding::Ttlv)));
}

void StepsBase::answer(const DecryptResponse& response) { mail().give(detail::payload_of(response)); }

void StepsBase::answer(const EncryptResponse& response) { mail().give(detail::payload_of(response)); }

void StepsBase::fail(std::exception_ptr why) {
    if (why == nullptr) {
        detail::fail(Status::InvalidArgument, "there is no exception");
    }
    try {
        std::rethrow_exception(std::move(why));
    } catch (...) {
        mail().give(detail::current_failure());
    }
}

void StepsBase::close() noexcept {
    if (mail_ != nullptr) {
        mail_->close();
    }
}

void StepsBase::needs(bool ended) {
    if (!ended) {
        detail::fail(
            Status::InvalidArgument, "the task has not ended: next() gives its next request");
    }
}

} // namespace kmipkit::agility
