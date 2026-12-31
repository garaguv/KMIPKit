#include "kmipkit/agility/guard.hpp"

#include <cstddef>
#include <exception>
#include <memory>
#include <utility>

#include "detail/access.hpp"
#include "detail/ids.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"
#include "detail/steps.hpp"

namespace kmipkit::agility {

using detail::Access;
using detail::c_text;
using detail::call_c;

static_assert(Guard::kTagNamespace == KMIP_AGILITY_TAG_NAMESPACE);
static_assert(Guard::kTagVendor == KMIP_AGILITY_TAG_VENDOR);
static_assert(Guard::kTagAttribute == KMIP_AGILITY_TAG_ATTRIBUTE);
static_assert(Guard::kPublicSuffix == KMIP_AGILITY_PUBLIC_SUFFIX);
static_assert(Guard::kMigratingSuffix == KMIP_AGILITY_MIGRATING_SUFFIX);

namespace detail {

namespace {

extern "C" void kmipkit_agility_cpp_finding(void* user, const kmip_agility_finding* found) {
    Slot<Finding>::tell(
        user, [&] { return finding_of(*found); }, "a listener of findings failed; the request goes on");
}

Verdict decide(const GuardState& state, const Item& message) {
    const auto guard = state.handle.get();
    Filled<kmip_agility_decision, kmip_agility_decision_free> decision(KMIP_AGILITY_DECISION_INIT);
    // The request may carry key material: wiped however this ends.
    const Secret bytes(message.encode(Encoding::Ttlv));
    call_c([&](auto error) {
        return kmip_agility_guard_decide(
            guard.get(), bytes.data(), bytes.size(), &decision.value, error);
    });
    return verdict_of(
        decision.value.verdict, decision.value.reason,
        std::span(decision.value.message, decision.value.message_len));
}

/// The state of a guard that was not moved from.
const std::shared_ptr<GuardState>& live(const std::shared_ptr<GuardState>& state) {
    if (state == nullptr) {
        fail(Status::InvalidArgument, "the guard was moved from");
    }
    return state;
}

std::shared_ptr<kmip_agility_guard> pointer(const std::shared_ptr<GuardState>& state) {
    return live(state)->handle.get();
}

/// A task of `kind` with its texts.
struct Task {
    Task(std::uint32_t kind, std::optional<std::string_view> recipe_name,
         std::optional<std::string_view> key_name)
        : recipe(c_text(recipe_name)), name(c_text(key_name)) {
        c.kind = kind;
        c.recipe = c_str(recipe);
        c.name = c_str(name);
    }
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;

    std::optional<std::string> recipe;
    std::optional<std::string> name;
    kmip_agility_task c = KMIP_AGILITY_TASK_INIT;
};

/// Does `task` as `by` says, a `Now` or a `Later`: what `read` makes of what it gave.
template <typename By, typename Read>
auto run_task(
    const std::shared_ptr<GuardState>& state, const By& by, const Task& task, const Read& read) {
    // Held to the end, by `read`: closed meanwhile, its hook refuses the requests left, and the
    // task goes on to say what was made.
    const auto guard = pointer(state);
    return by(
        makes_a_key(task.c),
        [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_guard_start(guard.get(), &task.c, version, out, error);
        },
        [guard, read](Done done) { return read(std::move(done)); });
}

/// What a task that replaces a key did; none if the key is as it should be.
std::optional<Rotated> replaced(const Done& done) {
    return done.json.empty() ? std::nullopt : std::optional(rotated_of(Json::read(done.json)));
}

template <typename By, typename Read>
auto replace(
    const std::shared_ptr<GuardState>& state, const By& by, std::uint32_t kind,
    std::string_view recipe, std::string_view name, std::optional<std::chrono::seconds> offset,
    const Read& read) {
    Task task(kind, recipe, name);
    const std::uint32_t seconds = offset ? c_offset(*offset) : 0;
    if (offset) {
        task.c.offset = &seconds;
    }
    return run_task(state, by, task, read);
}

template <typename By>
auto migrate_by(
    const std::shared_ptr<GuardState>& state, const By& by, std::string_view recipe,
    std::string_view name, const MigrateOptions& options) {
    Task task(KMIP_AGILITY_TASK_MIGRATE, recipe, name);
    task.c.options = options.trial ? 0 : KMIP_AGILITY_OPTION_WITHOUT_TRIAL;
    return run_task(state, by, task, replaced);
}

template <typename By>
auto plan_by(
    const std::shared_ptr<GuardState>& state, const By& by, std::string_view recipe,
    std::string_view name) {
    return run_task(
        state, by, Task(KMIP_AGILITY_TASK_PLAN_MIGRATION, recipe, name), [](const Done& done) {
            return done.json.empty() ? std::nullopt : std::optional(plan_of(Json::read(done.json)));
        });
}

} // namespace

GuardState::GuardState(
    Owned<kmip_agility_guard, kmip_agility_guard_free> guard, std::shared_ptr<StoreState> store)
    : handle(
          std::shared_ptr<kmip_agility_guard>(
              guard.release(),
              [store = std::move(store)](kmip_agility_guard* held) {
                  kmip_agility_guard_free(held);
              }),
          "guard") {
    call_c([&](auto error) {
        return kmip_agility_guard_on_finding(
            handle.get().get(), kmipkit_agility_cpp_finding, slot.number(), error);
    });
}

Verdict verdict_of(
    std::uint32_t verdict, const char* reason, std::span<const std::uint8_t> message) {
    switch (verdict) {
    case KMIP_AGILITY_VERDICT_SEND: return Verdict::send();
    case KMIP_AGILITY_VERDICT_FILL:
        return Verdict::fill(Item::decode(Encoding::Ttlv, message));
    default:
        return Verdict::refuse(
            reason != nullptr ? reason
                              : "kmipkit-agility: a verdict this package does not know (" +
                    std::to_string(verdict) + ")");
    }
}

bool is_key(std::uint32_t kind) {
    if (kind != KMIP_AGILITY_KEY_OBJECT && kind != KMIP_AGILITY_KEY_PAIR) {
        fail(Status::Internal,
             "a kind of key request this package does not know (" + std::to_string(kind) + ")");
    }
    return kind == KMIP_AGILITY_KEY_OBJECT;
}

Finding finding_of(const kmip_agility_finding& found) {
    Finding finding{};
    finding.policy = text(found.policy);
    finding.rule = text(found.rule);
    finding.kind = static_cast<Finding::Kind>(found.kind);
    finding.operation = static_cast<spec::Operation>(found.operation);
    finding.message = text(found.message);
    finding.enforced = found.enforced;
    return finding;
}

std::vector<Item> items_of(const std::uint8_t* data, std::size_t len) {
    if (len == 0) {
        return {};
    }
    return std::move(Item::decode(Encoding::Ttlv, std::span(data, len)).children());
}

KeyRequest request_of(const kmip_agility_key_request& asked) {
    if (is_key(asked.kind)) {
        CreateRequest create{};
        create.object_type = static_cast<spec::ObjectType>(asked.object_type);
        create.attributes = Attributes(items_of(asked.attributes, asked.attributes_len));
        return create;
    }
    const auto list = [](const std::uint8_t* data, std::size_t len) {
        return len == 0 ? std::nullopt : std::optional(Attributes(items_of(data, len)));
    };
    CreateKeyPairRequest create{};
    create.common_attributes = list(asked.attributes, asked.attributes_len);
    create.private_key_attributes =
        list(asked.private_key_attributes, asked.private_key_attributes_len);
    create.public_key_attributes =
        list(asked.public_key_attributes, asked.public_key_attributes_len);
    return create;
}

} // namespace detail

std::string_view to_string(Mode mode) noexcept {
    switch (mode) {
    case Mode::Off: return "OFF";
    case Mode::Warn: return "WARN";
    case Mode::Enforce: return "ENFORCE";
    }
    return "OTHER";
}

Encrypted Encrypted::of(
    const EncryptResponse& answer, std::optional<std::vector<std::uint8_t>> additional_data,
    std::optional<Item> cryptographic_parameters) {
    const auto& key = answer.unique_identifier;
    if (!key || (key->kind != IdKind::Text && key->kind != IdKind::Reference) ||
        key->text.empty() || !answer.data) {
        detail::fail(Status::InvalidArgument,
            "the answer does not name the key with an identifier or a reference, or has no data");
    }
    return Encrypted{
        key->text,                         answer.data->bytes(),
        answer.iv_counter_nonce,           answer.authenticated_encryption_tag,
        std::move(additional_data),        std::move(cryptographic_parameters),
        key->kind == IdKind::Reference};
}

Guard::Guard(std::shared_ptr<detail::GuardState> state) noexcept : state_(std::move(state)) {}

Guard::Guard(const Policy& policy, Mode mode) {
    kmip_agility_guard* guard = nullptr;
    call_c([&](auto error) {
        return kmip_agility_guard_new(
            Access::get(policy), static_cast<std::uint32_t>(mode), &guard, error);
    });
    state_ = std::make_shared<detail::GuardState>(
        detail::Owned<kmip_agility_guard, kmip_agility_guard_free>(guard), nullptr);
}

Guard& Guard::operator=(Guard&& other) noexcept {
    if (this != &other) {
        close();
        state_ = std::move(other.state_);
    }
    return *this;
}

Guard::~Guard() noexcept { close(); }

void Guard::close() noexcept {
    if (const auto state = state_) {
        state->close();
    }
}

void Guard::set_policy(const Policy& policy) {
    const auto guard = detail::pointer(state_);
    call_c([&](auto error) {
        return kmip_agility_guard_set_policy(guard.get(), Access::get(policy), error);
    });
}

void Guard::set_mode(Mode mode) {
    const auto guard = detail::pointer(state_);
    call_c([&](auto error) {
        return kmip_agility_guard_set_mode(guard.get(), static_cast<std::uint32_t>(mode), error);
    });
}

Mode Guard::mode() const {
    return static_cast<Mode>(kmip_agility_guard_mode(detail::pointer(state_).get()));
}

void Guard::set_tag(PolicyTag tag) {
    const auto guard = detail::pointer(state_);
    call_c([&](auto error) {
        return kmip_agility_guard_set_tag(guard.get(), static_cast<std::uint32_t>(tag), error);
    });
}

PolicyTag Guard::tag() const {
    return static_cast<PolicyTag>(kmip_agility_guard_tag(detail::pointer(state_).get()));
}

std::vector<Policy> Guard::policies() const {
    const auto guard = detail::pointer(state_);
    kmip_agility_stored* stored = nullptr;
    call_c([&](auto error) { return kmip_agility_guard_policies(guard.get(), &stored, error); });
    const detail::Owned<kmip_agility_stored, kmip_agility_stored_free> owned(stored);
    std::vector<Policy> policies;
    const std::size_t count = kmip_agility_stored_count(stored);
    for (std::size_t index = 0; index < count; ++index) {
        policies.push_back(Access::policy(
            kmip_agility_policy_clone(kmip_agility_stored_policy(stored, index))));
    }
    return policies;
}

void Guard::on_finding(std::function<void(const Finding&)> listener) {
    const auto state = detail::live(state_);
    state->slot.set(std::move(listener));
}

Verdict Guard::decide(const Item& message) const {
    return detail::decide(*detail::live(state_), message);
}

RequestHook Guard::hook() const {
    return [state = detail::live(state_)](const Item& message) {
        return detail::decide(*state, message);
    };
}

KeyRequest Guard::key_request(
    std::string_view recipe, std::string_view name, Version version) const {
    const auto guard = detail::pointer(state_);
    const std::string by = c_text(recipe);
    const std::string named = c_text(name);
    detail::Filled<kmip_agility_key_request, kmip_agility_key_request_free> made(
        KMIP_AGILITY_KEY_REQUEST_INIT);
    call_c([&](auto error) {
        return kmip_agility_guard_key_request(
            guard.get(), by.c_str(), named.c_str(), static_cast<std::uint32_t>(version),
            &made.value, error);
    });
    return detail::request_of(made.value);
}

namespace {

/// The identifier of a key made, as the server wrote it; one that has no text is refused.
Id made(const Id& id) {
    if (id.text.empty()) {
        detail::fail(
            Status::Internal,
            "kmipkit-agility: the server named the key it made with what is no identifier");
    }
    return id;
}

Created created(const CreateResponse& response) {
    return Created{made(response.unique_identifier), std::nullopt};
}

Created created(const CreateKeyPairResponse& response) {
    return Created{
        made(response.private_key_unique_identifier), made(response.public_key_unique_identifier)};
}

} // namespace

Created Guard::create_key(
    Client& client, std::string_view recipe, std::string_view name) const {
    const kmipkit::detail::Bound<Client> open(client); // As in `sender_of`.
    const KeyRequest request = key_request(recipe, name, client.version());
    if (const auto* create = std::get_if<CreateRequest>(&request)) {
        return created(open.lock()->send(*create));
    }
    return created(open.lock()->send(std::get<CreateKeyPairRequest>(request)));
}

std::future<Created> Guard::create_key_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, std::stop_token stop) const {
    return detail::later([&] {
        auto promise = std::make_shared<std::promise<Created>>();
        auto future = promise->get_future();
        std::visit(
            [&](const auto& request) {
                pool.send_then(
                    request, {}, detail::before(stop),
                    [promise](const auto& response) {
                        try {
                            promise->set_value(created(response));
                        } catch (...) {
                            promise->set_exception(std::current_exception());
                        }
                    },
                    [promise](std::exception_ptr why) { promise->set_exception(std::move(why)); });
            },
            key_request(recipe, name, pool.version()));
        return future;
    });
}

namespace {

// What each function does, with a `detail::Now` or a `detail::Later`.

template <typename By>
auto key_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by, std::string_view name) {
    const detail::Task task(KMIP_AGILITY_TASK_KEY, std::nullopt, name);
    return detail::run_task(state, by, task, [](detail::Done done) { return std::move(done.key); });
}

template <typename By>
auto key_or_create_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by, std::string_view recipe,
    std::string_view name) {
    const detail::Task task(KMIP_AGILITY_TASK_KEY_OR_CREATE, recipe, name);
    return detail::run_task(state, by, task, [](detail::Done done) {
        return KeyInUse{std::move(done.key), done.created, std::move(done.left)};
    });
}

template <typename By>
auto rotate_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by, std::string_view recipe,
    std::string_view name, std::optional<std::chrono::seconds> offset) {
    return detail::replace(
        state, by, KMIP_AGILITY_TASK_ROTATE, recipe, name, offset, [](const detail::Done& done) {
            auto rotated = detail::replaced(done);
            if (!rotated) {
                detail::fail(
                    Status::Internal, "the library does not say what the rotation did");
            }
            return std::move(*rotated);
        });
}

template <typename By>
auto inventory_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by, std::uint32_t page_size,
    std::chrono::milliseconds time_limit) {
    const auto options = detail::c_listing(page_size, time_limit);
    // Held to the end, as in `run_task`.
    const auto guard = detail::pointer(state);
    return by(
        false,
        [&](std::uint32_t version, auto** out, auto** error) {
            return kmip_agility_inventory_start_with(guard.get(), &options, version, out, error);
        },
        [guard](detail::Done done) { return detail::inventory_in(std::move(done)); });
}

template <typename By>
auto reencrypt_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by, std::string_view recipe,
    std::string_view name, const Encrypted& data, const ReencryptOptions& options) {
    detail::Task task(KMIP_AGILITY_TASK_REENCRYPT, recipe, name);
    const detail::CEncrypted old(data);
    const auto parameters = detail::c_item(options.cryptographic_parameters);
    task.c.encrypted = &old.c;
    task.c.cryptographic_parameters = detail::c_bytes(parameters);
    task.c.options = options.through_the_client ? KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT : 0;
    const std::size_t count = options.old_keys.size();
    std::vector<std::string> names(count);
    std::vector<std::optional<Secret>> their(count);
    std::vector<kmip_agility_old_key> keys(count, KMIP_AGILITY_OLD_KEY_INIT);
    std::vector<const kmip_agility_old_key*> all(count);
    for (std::size_t index = 0; index < count; ++index) {
        const OldKey& key = options.old_keys[index];
        names[index] = c_text(key.unique_identifier);
        their[index] = detail::c_item(key.cryptographic_parameters);
        keys[index].unique_identifier = detail::c_id(names[index].c_str(), key.reference);
        keys[index].cryptographic_parameters = detail::c_bytes(their[index]);
        all[index] = &keys[index];
    }
    task.c.old_keys = all.empty() ? nullptr : all.data();
    task.c.old_keys_count = count;
    return detail::run_task(
        state, by, task, [](detail::Done done) { return std::move(done.encrypted); });
}

template <typename By>
auto sign_dual_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by,
    const std::array<SignWith, 2>& keys, std::span<const std::uint8_t> data) {
    detail::Task task(KMIP_AGILITY_TASK_SIGN_DUAL, std::nullopt, std::nullopt);
    std::array<std::string, 4> texts;
    std::array<std::optional<Secret>, 2> parameters;
    std::array<kmip_agility_sign_with, 2> with{
        KMIP_AGILITY_SIGN_WITH_INIT, KMIP_AGILITY_SIGN_WITH_INIT};
    for (std::size_t index = 0; index < 2; ++index) {
        texts[2 * index] = c_text(keys[index].recipe);
        texts[2 * index + 1] = c_text(keys[index].name);
        parameters[index] = detail::c_item(keys[index].cryptographic_parameters);
        with[index].recipe = texts[2 * index].c_str();
        with[index].name = texts[2 * index + 1].c_str();
        with[index].cryptographic_parameters = detail::c_bytes(parameters[index]);
        task.c.keys[index] = &with[index];
    }
    task.c.data = detail::c_bytes(data);
    return detail::run_task(
        state, by, task, [](detail::Done done) { return std::move(done.signatures); });
}

template <typename By>
auto verify_dual_by(
    const std::shared_ptr<detail::GuardState>& state, const By& by,
    std::span<const std::uint8_t> data, const std::array<KeySignature, 2>& signatures,
    const VerifyOptions& options) {
    detail::Task task(KMIP_AGILITY_TASK_VERIFY_DUAL, std::nullopt, std::nullopt);
    std::array<std::string, 2> keys;
    std::array<std::optional<Secret>, 2> parameters;
    std::array<kmip_agility_signature, 2> given{
        KMIP_AGILITY_SIGNATURE_INIT, KMIP_AGILITY_SIGNATURE_INIT};
    for (std::size_t index = 0; index < 2; ++index) {
        keys[index] = c_text(signatures[index].public_key);
        parameters[index] = detail::c_item(signatures[index].cryptographic_parameters);
        given[index].public_key = detail::c_id(keys[index].c_str(), signatures[index].reference);
        given[index].signature = detail::c_bytes(std::span(signatures[index].signature));
        given[index].cryptographic_parameters = detail::c_bytes(parameters[index]);
        task.c.signatures[index] = &given[index];
    }
    task.c.data = detail::c_bytes(data);
    task.c.options = (options.one_is_enough ? KMIP_AGILITY_OPTION_ONE_IS_ENOUGH : 0) |
        (options.accept_denied ? KMIP_AGILITY_OPTION_ACCEPT_DENIED : 0) |
        (options.without_private_key ? KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY : 0);
    return detail::run_task(
        state, by, task, [](detail::Done done) { return std::move(done.checks); });
}

} // namespace

Id Guard::key(Client& client, std::string_view name) const {
    return key_by(state_, detail::Now{client}, name);
}

std::future<Id> Guard::key_async(
    AsyncPool& pool, std::string_view name, std::stop_token stop) const {
    return detail::later([&] {
        return key_by(state_, detail::Later{pool, std::move(stop)}, name);
    });
}

KeyInUse Guard::key_or_create(
    Client& client, std::string_view recipe, std::string_view name) const {
    return key_or_create_by(state_, detail::Now{client}, recipe, name);
}

std::future<KeyInUse> Guard::key_or_create_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, std::stop_token stop) const {
    return detail::later([&] {
        return key_or_create_by(state_, detail::Later{pool, std::move(stop)}, recipe, name);
    });
}

Steps<KeyInUse> Guard::key_or_create_steps(
    Version version, std::string_view recipe, std::string_view name) const {
    return key_or_create_by(state_, detail::Stepwise{version}, recipe, name);
}

Rotated Guard::rotate(
    Client& client, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset) const {
    return rotate_by(state_, detail::Now{client}, recipe, name, offset);
}

std::future<Rotated> Guard::rotate_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset, std::stop_token stop) const {
    return detail::later([&] {
        return rotate_by(state_, detail::Later{pool, std::move(stop)}, recipe, name, offset);
    });
}

std::optional<Rotated> Guard::rotate_if_due(
    Client& client, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset) const {
    return detail::replace(
        state_, detail::Now{client}, KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe, name, offset,
        detail::replaced);
}

std::future<std::optional<Rotated>> Guard::rotate_if_due_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset, std::stop_token stop) const {
    return detail::later([&] {
        return detail::replace(
            state_, detail::Later{pool, std::move(stop)}, KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe,
            name, offset, detail::replaced);
    });
}

Inventory Guard::inventory(
    Client& client, std::uint32_t page_size, std::chrono::milliseconds time_limit) const {
    return inventory_by(state_, detail::Now{client}, page_size, time_limit);
}

std::future<Inventory> Guard::inventory_async(
    AsyncPool& pool, std::uint32_t page_size, std::stop_token stop,
    std::chrono::milliseconds time_limit) const {
    return detail::later([&] {
        return inventory_by(state_, detail::Later{pool, std::move(stop)}, page_size, time_limit);
    });
}

namespace {

std::string exported(const Inventory& inventory, std::uint32_t format) {
    char* written = nullptr;
    const std::string given = detail::c_text(detail::json_of(inventory));
    call_c([&](auto error) { return kmip_agility_inventory_export(given.c_str(), format, &written, error); });
    return detail::owned_text(written);
}

}  // namespace

std::string Inventory::csv() const {
    return exported(*this, KMIP_AGILITY_EXPORT_CSV);
}

std::string Inventory::cbom() const {
    return exported(*this, KMIP_AGILITY_EXPORT_CBOM);
}

std::optional<Rotated> Guard::migrate(
    Client& client, std::string_view recipe, std::string_view name,
    const MigrateOptions& options) const {
    return detail::migrate_by(state_, detail::Now{client}, recipe, name, options);
}

std::future<std::optional<Rotated>> Guard::migrate_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, std::stop_token stop) const {
    return migrate_async(pool, recipe, name, MigrateOptions{}, std::move(stop));
}

std::future<std::optional<Rotated>> Guard::migrate_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, const MigrateOptions& options,
    std::stop_token stop) const {
    return detail::later([&] {
        return detail::migrate_by(
            state_, detail::Later{pool, std::move(stop)}, recipe, name, options);
    });
}

std::optional<MigrationPlan> Guard::plan_migration(
    Client& client, std::string_view recipe, std::string_view name) const {
    return detail::plan_by(state_, detail::Now{client}, recipe, name);
}

std::future<std::optional<MigrationPlan>> Guard::plan_migration_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, std::stop_token stop) const {
    return detail::later([&] {
        return detail::plan_by(state_, detail::Later{pool, std::move(stop)}, recipe, name);
    });
}

std::optional<Encrypted> Guard::reencrypt(
    Client& client, std::string_view recipe, std::string_view name, const Encrypted& data,
    const ReencryptOptions& options) const {
    return reencrypt_by(state_, detail::Now{client}, recipe, name, data, options);
}

std::future<std::optional<Encrypted>> Guard::reencrypt_async(
    AsyncPool& pool, std::string_view recipe, std::string_view name, const Encrypted& data,
    const ReencryptOptions& options, std::stop_token stop) const {
    return detail::later([&] {
        return reencrypt_by(
            state_, detail::Later{pool, std::move(stop)}, recipe, name, data, options);
    });
}

std::array<KeySignature, 2> Guard::sign_dual(
    Client& client, const std::array<SignWith, 2>& keys,
    std::span<const std::uint8_t> data) const {
    return sign_dual_by(state_, detail::Now{client}, keys, data);
}

std::future<std::array<KeySignature, 2>> Guard::sign_dual_async(
    AsyncPool& pool, const std::array<SignWith, 2>& keys, std::span<const std::uint8_t> data,
    std::stop_token stop) const {
    return detail::later([&] {
        return sign_dual_by(state_, detail::Later{pool, std::move(stop)}, keys, data);
    });
}

std::array<SignatureCheck, 2> Guard::verify_dual(
    Client& client, std::span<const std::uint8_t> data,
    const std::array<KeySignature, 2>& signatures, const VerifyOptions& options) const {
    return verify_dual_by(state_, detail::Now{client}, data, signatures, options);
}

std::future<std::array<SignatureCheck, 2>> Guard::verify_dual_async(
    AsyncPool& pool, std::span<const std::uint8_t> data,
    const std::array<KeySignature, 2>& signatures, const VerifyOptions& options,
    std::stop_token stop) const {
    return detail::later([&] {
        return verify_dual_by(
            state_, detail::Later{pool, std::move(stop)}, data, signatures, options);
    });
}

Steps<Id> Guard::key_steps(Version version, std::string_view name) const {
    return key_by(state_, detail::Stepwise{version}, name);
}

Steps<Rotated> Guard::rotate_steps(
    Version version, std::string_view recipe, std::string_view name, std::optional<std::chrono::seconds> offset) const {
    return rotate_by(state_, detail::Stepwise{version}, recipe, name, offset);
}

Steps<std::optional<Rotated>> Guard::rotate_if_due_steps(
    Version version, std::string_view recipe, std::string_view name, std::optional<std::chrono::seconds> offset) const {
    return detail::replace(
        state_, detail::Stepwise{version}, KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe, name, offset,
        detail::replaced);
}

Steps<Inventory> Guard::inventory_steps(
    Version version, std::uint32_t page_size, std::chrono::milliseconds time_limit) const {
    return inventory_by(state_, detail::Stepwise{version}, page_size, time_limit);
}

Steps<std::optional<Rotated>> Guard::migrate_steps(
    Version version, std::string_view recipe, std::string_view name,
    const MigrateOptions& options) const {
    return detail::migrate_by(state_, detail::Stepwise{version}, recipe, name, options);
}

Steps<std::optional<MigrationPlan>> Guard::plan_migration_steps(
    Version version, std::string_view recipe, std::string_view name) const {
    return detail::plan_by(state_, detail::Stepwise{version}, recipe, name);
}

Steps<std::optional<Encrypted>> Guard::reencrypt_steps(
    Version version, std::string_view recipe, std::string_view name, const Encrypted& data, const ReencryptOptions& options) const {
    return reencrypt_by(state_, detail::Stepwise{version}, recipe, name, data, options);
}

Steps<std::array<KeySignature, 2>> Guard::sign_dual_steps(
    Version version, const std::array<SignWith, 2>& keys, std::span<const std::uint8_t> data) const {
    return sign_dual_by(state_, detail::Stepwise{version}, keys, data);
}

Steps<std::array<SignatureCheck, 2>> Guard::verify_dual_steps(
    Version version, std::span<const std::uint8_t> data, const std::array<KeySignature, 2>& signatures, const VerifyOptions& options) const {
    return verify_dual_by(state_, detail::Stepwise{version}, data, signatures, options);
}

} // namespace kmipkit::agility
