#include "kmipkit/agility/guard.hpp"

#include <cstddef>
#include <stdexcept>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#include "detail/access.hpp"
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
    Slot<Finding>::tell(user, [&] { return finding_of(*found); });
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

/// Whether `id` is an identifier a server gave: a name or a reference, sent back as a text, could
/// lead to another object.
bool assigned(const Id& id) noexcept { return id.kind == IdKind::Text && !id.text.empty(); }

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

Done run_task(const std::shared_ptr<GuardState>& state, Client& client, const Task& task) {
    // Held to the end: closed meanwhile, its hook refuses the requests left, and the task goes on
    // to say what was made.
    const auto guard = pointer(state);
    return run(guard.get(), sender_of(client), task.c);
}

/// The *Offset* of a rotation, in seconds as an unsigned number.
std::uint32_t c_offset(std::chrono::seconds offset) {
    if (offset.count() < 0 || offset.count() > 0xFFFF'FFFFLL) {
        fail(Status::InvalidArgument, "the offset is negative or too long");
    }
    return static_cast<std::uint32_t>(offset.count());
}

std::optional<Rotated> replace(
    const std::shared_ptr<GuardState>& state, Client& client, std::uint32_t kind,
    std::string_view recipe, std::string_view name, std::optional<std::chrono::seconds> offset) {
    Task task(kind, recipe, name);
    const std::uint32_t seconds = offset ? c_offset(*offset) : 0;
    if (offset) {
        task.c.offset = &seconds;
    }
    const Done done = run_task(state, client, task);
    return done.json.empty() ? std::nullopt : std::optional(rotated_of(Json::read(done.json)));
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
    // Only the fields that fit in the library's structure are there.
    const std::size_t size = found.size;
    Finding finding{};
    if (fits<const char*>(size, offsetof(kmip_agility_finding, policy))) {
        finding.policy = text(found.policy);
    }
    if (fits<const char*>(size, offsetof(kmip_agility_finding, rule))) {
        finding.rule = text(found.rule);
    }
    if (fits<std::uint32_t>(size, offsetof(kmip_agility_finding, kind))) {
        finding.kind = static_cast<Finding::Kind>(found.kind);
    }
    if (fits<std::uint32_t>(size, offsetof(kmip_agility_finding, operation))) {
        finding.operation = static_cast<spec::Operation>(found.operation);
    }
    if (fits<const char*>(size, offsetof(kmip_agility_finding, message))) {
        finding.message = text(found.message);
    }
    if (fits<bool>(size, offsetof(kmip_agility_finding, enforced))) {
        finding.enforced = found.enforced;
    }
    return finding;
}

std::vector<Item> items_of(const std::uint8_t* data, std::size_t len) {
    if (len == 0) {
        return {};
    }
    return std::move(Item::decode(Encoding::Ttlv, std::span(data, len)).children());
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
    if (!answer.unique_identifier || !detail::assigned(*answer.unique_identifier) ||
        !answer.data) {
        detail::fail(Status::InvalidArgument, "the answer does not name the key, or has no data");
    }
    return Encrypted{
        answer.unique_identifier->text,    answer.data->bytes(),
        answer.iv_counter_nonce,           answer.authenticated_encryption_tag,
        std::move(additional_data),        std::move(cryptographic_parameters)};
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
    const auto& asked = made.value;
    if (detail::is_key(asked.kind)) {
        CreateRequest create{};
        create.object_type = static_cast<spec::ObjectType>(asked.object_type);
        create.attributes = Attributes(detail::items_of(asked.attributes, asked.attributes_len));
        return create;
    }
    const auto list = [](const std::uint8_t* data, std::size_t len) {
        return len == 0 ? std::nullopt : std::optional(Attributes(detail::items_of(data, len)));
    };
    CreateKeyPairRequest create{};
    create.common_attributes = list(asked.attributes, asked.attributes_len);
    create.private_key_attributes =
        list(asked.private_key_attributes, asked.private_key_attributes_len);
    create.public_key_attributes =
        list(asked.public_key_attributes, asked.public_key_attributes_len);
    return create;
}

namespace {

/// The text of the identifier of a key made; what is no identifier the server gave is refused.
std::string made(const Id& id) {
    if (!detail::assigned(id)) {
        detail::fail(
            Status::Internal,
            "kmipkit-agility: the server named the key it made with what is no identifier");
    }
    return id.text;
}

} // namespace

Created Guard::create_key(
    Client& client, std::string_view recipe, std::string_view name) const {
    const kmipkit::detail::Bound<Client> open(client); // As in `sender_of`.
    const KeyRequest request = key_request(recipe, name, client.version());
    if (const auto* create = std::get_if<CreateRequest>(&request)) {
        return Created{made(open.lock()->send(*create).unique_identifier), std::nullopt};
    }
    const auto pair = open.lock()->send(std::get<CreateKeyPairRequest>(request));
    return Created{
        made(pair.private_key_unique_identifier), made(pair.public_key_unique_identifier)};
}

std::string Guard::key(Client& client, std::string_view name) const {
    const detail::Task task(KMIP_AGILITY_TASK_KEY, std::nullopt, name);
    return detail::run_task(state_, client, task).key;
}

Rotated Guard::rotate(
    Client& client, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset) const {
    auto rotated =
        detail::replace(state_, client, KMIP_AGILITY_TASK_ROTATE, recipe, name, offset);
    if (!rotated) {
        detail::fail(Status::Internal, "the library does not say what the rotation did");
    }
    return std::move(*rotated);
}

std::optional<Rotated> Guard::rotate_if_due(
    Client& client, std::string_view recipe, std::string_view name,
    std::optional<std::chrono::seconds> offset) const {
    return detail::replace(
        state_, client, KMIP_AGILITY_TASK_ROTATE_IF_DUE, recipe, name, offset);
}

Inventory Guard::inventory(Client& client, std::uint32_t page_size) const {
    detail::Task task(KMIP_AGILITY_TASK_INVENTORY, std::nullopt, std::nullopt);
    task.c.page_size = page_size;
    std::string json = detail::run_task(state_, client, task).json;
    Inventory inventory = detail::inventory_of(detail::Json::read(json));
    inventory.json = std::move(json);
    return inventory;
}

namespace {

std::string exported(const std::string& json, std::uint32_t format) {
    // Looked up, not linked: the binding still loads a library older than 1.2.0, which lacks it.
    using Export = decltype(&::kmip_agility_inventory_export);
#ifdef _WIN32
    HMODULE library = GetModuleHandleA("kmipkit_agility_c.dll");
    auto function = library != nullptr
        ? reinterpret_cast<Export>(GetProcAddress(library, "kmip_agility_inventory_export"))
        : nullptr;
#else
    auto function = reinterpret_cast<Export>(dlsym(RTLD_DEFAULT, "kmip_agility_inventory_export"));
#endif
    if (function == nullptr) {
        throw std::runtime_error(
            "the kmipkit_agility_c library has no kmip_agility_inventory_export: it is older than "
            "1.2.0, or linked statically");
    }
    char* written = nullptr;
    call_c([&](auto error) { return function(json.c_str(), format, &written, error); });
    return detail::owned_text(written);
}

}  // namespace

std::string Inventory::csv() const {
    return exported(json, KMIP_AGILITY_EXPORT_CSV);
}

std::string Inventory::cbom() const {
    return exported(json, KMIP_AGILITY_EXPORT_CBOM);
}

std::optional<Rotated> Guard::migrate(
    Client& client, std::string_view recipe, std::string_view name) const {
    return detail::replace(
        state_, client, KMIP_AGILITY_TASK_MIGRATE, recipe, name, std::nullopt);
}

std::optional<Encrypted> Guard::reencrypt(
    Client& client, std::string_view recipe, std::string_view name, const Encrypted& data,
    const ReencryptOptions& options) const {
    detail::Task task(KMIP_AGILITY_TASK_REENCRYPT, recipe, name);
    const detail::CEncrypted old(data);
    const auto parameters = detail::c_item(options.cryptographic_parameters);
    task.c.encrypted = &old.c;
    task.c.cryptographic_parameters = detail::c_bytes(parameters);
    task.c.options = options.through_the_client ? KMIP_AGILITY_OPTION_THROUGH_THE_CLIENT : 0;
    return detail::run_task(state_, client, task).encrypted;
}

std::array<KeySignature, 2> Guard::sign_dual(
    Client& client, const std::array<SignWith, 2>& keys,
    std::span<const std::uint8_t> data) const {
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
    return detail::run_task(state_, client, task).signatures;
}

std::array<SignatureCheck, 2> Guard::verify_dual(
    Client& client, std::span<const std::uint8_t> data,
    const std::array<KeySignature, 2>& signatures, const VerifyOptions& options) const {
    detail::Task task(KMIP_AGILITY_TASK_VERIFY_DUAL, std::nullopt, std::nullopt);
    std::array<std::string, 2> keys;
    std::array<std::optional<Secret>, 2> parameters;
    std::array<kmip_agility_signature, 2> given{
        KMIP_AGILITY_SIGNATURE_INIT, KMIP_AGILITY_SIGNATURE_INIT};
    for (std::size_t index = 0; index < 2; ++index) {
        keys[index] = c_text(signatures[index].public_key);
        parameters[index] = detail::c_item(signatures[index].cryptographic_parameters);
        given[index].public_key = keys[index].c_str();
        given[index].signature = detail::c_bytes(std::span(signatures[index].signature));
        given[index].cryptographic_parameters = detail::c_bytes(parameters[index]);
        task.c.signatures[index] = &given[index];
    }
    task.c.data = detail::c_bytes(data);
    task.c.options = (options.one_is_enough ? KMIP_AGILITY_OPTION_ONE_IS_ENOUGH : 0) |
        (options.accept_denied ? KMIP_AGILITY_OPTION_ACCEPT_DENIED : 0) |
        (options.without_private_key ? KMIP_AGILITY_OPTION_WITHOUT_PRIVATE_KEY : 0);
    return detail::run_task(state_, client, task).checks;
}

} // namespace kmipkit::agility
