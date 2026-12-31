#pragma once

#include <chrono>
#include <exception>
#include <future>
#include <memory>
#include <utility>
#include <variant>
#include <vector>

#include <kmipkit/generated/operations.hpp>
#include <kmipkit/item.hpp>

namespace kmipkit::agility {

namespace detail {
class Mail;
struct Stepwise;
} // namespace detail

/// Every request that a task may ask for.
using AnyRequest = std::variant<
    LocateRequest, GetAttributesRequest, ActivateRequest, ReKeyRequest, ReKeyKeyPairRequest,
    AddAttributeRequest, ModifyAttributeRequest, DeleteAttributeRequest, CreateRequest,
    CreateKeyPairRequest, EncryptRequest, DecryptRequest, SignRequest, SignatureVerifyRequest,
    GetRequest, CertifyRequest, ReCertifyRequest, QueryRequest>;

/// A request of a task, for the program to send.
struct Step {
    /// It may have a plaintext: do not log it.
    AnyRequest request{};
    /// Whether its batch item says *Ephemeral* (`Batch::ephemeral`), so that the server does not
    /// return the data.
    bool ephemeral{false};
    /// Whether not to send it again if its answer is lost: every one that is not a read. From
    /// 2.0.0 on.
    bool send_once{false};
};

/// What a `Steps` does whatever its task gives.
class StepsBase {
public:
    /// What to send now, once the last was answered. One step: send its request alone
    /// (`Client::send_raw`), and give its answer. Several: send them in one message, a `Batch`,
    /// since one names the output of another, and give the answer of each in order, or one failure
    /// for all. None if the task ended.
    ///
    /// Throws `Status::InvalidArgument` if there are not as many answers as requests: those given
    /// are dropped, and nothing else changes.
    [[nodiscard]] std::vector<Step> next();

    /// Gives the answer of a request that was sent alone: its *Response Payload*, as
    /// `Client::send_raw` gives it.
    void answer(const Item& payload);
    /// Gives the answer of a *Decrypt* of a batch.
    void answer(const DecryptResponse& response);
    /// Gives the answer of an *Encrypt* of a batch.
    void answer(const EncryptResponse& response);

    /// Says why a request has no answer or, given alone, why none of the message has: by default the
    /// exception that is being handled. The task may end with it.
    void fail(std::exception_ptr why = std::current_exception());

    /// Ends the task, which asks for nothing more; nothing if it ended. If the server had made a key
    /// or a certificate `result` gives it, with what was left to do in its `problems`; otherwise it
    /// throws a `CancelledError`. The destructor does it too.
    void close() noexcept;

protected:
    explicit StepsBase(std::shared_ptr<detail::Mail> mail) noexcept;
    ~StepsBase();
    StepsBase(StepsBase&&) noexcept;
    StepsBase& operator=(StepsBase&&) noexcept;
    StepsBase(const StepsBase&) = delete;
    StepsBase& operator=(const StepsBase&) = delete;

    /// Throws unless the task `ended`.
    static void needs(bool ended);

private:
    detail::Mail& mail() const;

    std::shared_ptr<detail::Mail> mail_;
};

/// A task that asks for its requests, and sends none (docs/agility.md, "A task a request at a time"):
/// the library says each one and what the answers mean, and the program sends it as it wants, with a
/// client, in a queue of its own, or the next one tomorrow. `Guard::rotate_steps` and the other
/// functions with that ending begin one. From 1.6.0 on.
///
/// Until `next` gives none: send what it gave, and give its answer (`answer`), or why there is none
/// (`fail`). Then `result` is what the task gives. One thread at a time uses it.
///
/// **Give it every failure**: once the server made a key it does not end the task, and the new key is
/// told.
template <typename T>
class Steps : public StepsBase {
public:
    /// What the task gave, once `next` gave none: what the function of the same name without
    /// `_steps` returns, or throws. Throws `Status::InvalidArgument` if the task has not ended.
    [[nodiscard]] T result() const {
        needs(result_.valid() &&
              result_.wait_for(std::chrono::seconds(0)) == std::future_status::ready);
        return result_.get();
    }

private:
    friend struct detail::Stepwise;
    Steps(std::shared_ptr<detail::Mail> mail, std::future<T> result)
        : StepsBase(std::move(mail)), result_(std::move(result)) {}

    std::shared_future<T> result_;
};

} // namespace kmipkit::agility
