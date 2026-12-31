#include "kmipkit/agility/central.hpp"

#include <algorithm>
#include <list>
#include <utility>

#include "detail/access.hpp"
#include "detail/call.hpp"
#include "detail/read.hpp"
#include "detail/state.hpp"
#include "detail/steps.hpp"

namespace kmipkit::agility {

using detail::Access;
using detail::c_text;
using detail::call_c;

namespace detail {

struct CentralState {
    explicit CentralState(Owned<kmip_agility_central, kmip_agility_central_free> central)
        : address(text(kmip_agility_central_address(central.get()))),
          port(kmip_agility_central_port(central.get())),
          handle(std::move(central), "central server") {}

    const std::string address;
    const std::uint16_t port;
    Handle<kmip_agility_central> handle;
};

namespace {

const CentralState& there(const std::shared_ptr<CentralState>& state) {
    if (state == nullptr) {
        fail(Status::InvalidArgument, "the central server was moved from");
    }
    return *state;
}

} // namespace

std::shared_ptr<kmip_agility_central> central_pointer(const std::shared_ptr<CentralState>& state) {
    return there(state).handle.get();
}

namespace {
/// A secret text for C, wiped when it goes; empty is absent.
Secret c_secret(const std::optional<Secret>& text) {
    if (!text) {
        return {};
    }
    std::vector<std::uint8_t> ended;
    ended.reserve(text->size() + 1);
    ended.assign(text->bytes().begin(), text->bytes().end());
    ended.push_back(0);
    Secret given(std::move(ended));
    if (std::find(given.bytes().begin(), given.bytes().end(), 0) != given.bytes().end() - 1) {
        fail(Status::InvalidArgument, "a text holds a zero byte, which C cannot carry");
    }
    return given;
}

const char* secret_str(const Secret& text) noexcept {
    return text.empty() ? nullptr : reinterpret_cast<const char*>(text.data());
}

/// `command`, which is `kmip_agility_deprecate` or `kmip_agility_restore`.
std::string mark(
    decltype(&kmip_agility_deprecate) command, std::string_view folder, std::string_view name,
    const std::optional<SigningKey>& signing) {
    const std::string in = c_text(folder);
    const std::string policy = c_text(name);
    if (signing && Access::get(*signing) == nullptr) {
        // For the library, no signature.
        fail(Status::InvalidArgument, "the signing key was moved from");
    }
    char* written = nullptr;
    call_c([&](auto error) {
        return command(
            in.c_str(), policy.c_str(), signing ? Access::get(*signing) : nullptr, &written,
            error);
    });
    return owned_text(written);
}

} // namespace

} // namespace detail

CentralServer CentralServer::start(const CentralOptions& options) {
    const std::string folder = c_text(options.folder);
    const std::string certificate = c_text(options.certificate_file);
    const std::string key = c_text(options.key_file);
    const std::string ca = c_text(options.ca_file);
    const Secret password = detail::c_secret(options.pkcs12_password);
    const Secret passphrase = detail::c_secret(options.key_passphrase);
    const auto address = c_text(options.address);
    const auto clients = c_text(options.clients_file);
    const auto state = c_text(options.state_folder);
    const auto ciphers = c_text(options.cipher_list);
    const auto suites = c_text(options.cipher_suites);
    const auto keys = detail::c_keys(options.signed_by);
    const auto lists = c_text(options.crl_file);
    // The texts of the lists, which stay where they are while `given` points to them.
    std::list<std::string> kept;
    const auto c_texts = [&](const std::vector<std::string>& texts) {
        std::vector<const char*> pointers;
        for (const std::string& each : texts) {
            pointers.push_back(kept.emplace_back(c_text(each)).c_str());
        }
        return pointers;
    };
    const auto server_names = c_texts(options.server_names);
    const auto authorities = c_texts(options.ca_files);
    const auto more_lists = c_texts(options.crl_files);
    kmip_agility_central_options given = KMIP_AGILITY_CENTRAL_OPTIONS_INIT;
    given.folder = folder.c_str();
    given.certificate_file = certificate.empty() ? nullptr : certificate.c_str();
    given.key_file = key.empty() ? nullptr : key.c_str();
    given.ca_file = ca.empty() ? nullptr : ca.c_str();
    given.certificate_pem = detail::c_bytes(options.certificate_pem);
    given.key_pem = detail::c_bytes(options.key_pem);
    given.pkcs12 = detail::c_bytes(options.pkcs12);
    given.pkcs12_password = detail::secret_str(password);
    given.key_passphrase = detail::secret_str(passphrase);
    given.ca_pem = detail::c_bytes(options.ca_pem);
    given.address = detail::c_str(address);
    given.every_ms = detail::c_millis(options.every, "every");
    given.ping_ms = detail::c_millis(options.ping_every, "ping every");
    given.signed_by = keys.data();
    given.signed_by_count = keys.size();
    given.clients_file = detail::c_str(clients);
    given.state_folder = detail::c_str(state);
    given.handshakes = options.handshakes;
    given.handshakes_per_address = options.handshakes_per_address;
    given.handshake_timeout_ms =
        detail::c_millis(options.handshake_timeout, "the handshake timeout");
    given.max_connections = options.max_connections;
    given.message_timeout_ms =
        static_cast<std::uint64_t>(detail::c_limit(options.message_timeout));
    given.timeout_ms = detail::c_limit(options.timeout);
    given.accept_timeout_ms = detail::c_limit(options.accept_timeout);
    given.max_message_size = options.max_message_size;
    given.max_depth = options.max_depth;
    given.max_connections_per_client = options.max_connections_per_client;
    given.crl_file = detail::c_str(lists);
    given.crl_pem = detail::c_bytes(options.crl_pem);
    given.server_names = server_names.data();
    given.server_names_count = server_names.size();
    given.allow_common_name = options.allow_common_name;
    given.max_message_items = options.max_message_items;
    given.ca_files = authorities.data();
    given.ca_files_count = authorities.size();
    given.crl_files = more_lists.data();
    given.crl_files_count = more_lists.size();
    given.cipher_list = detail::c_str(ciphers);
    given.cipher_suites = detail::c_str(suites);
    if (options.minimum_tls_version) {
        given.minimum_tls_version = static_cast<std::uint32_t>(*options.minimum_tls_version);
    }
    kmip_agility_central* central = nullptr;
    call_c([&](auto error) { return kmip_agility_central_start(&given, &central, error); });
    return CentralServer(std::make_shared<detail::CentralState>(
        detail::Owned<kmip_agility_central, kmip_agility_central_free>(central)));
}

void CentralServer::close() noexcept {
    if (state_ != nullptr) {
        state_->handle.take();
    }
}

std::string CentralServer::address() const {
    return detail::there(state_).address;
}

std::uint16_t CentralServer::port() const {
    return detail::there(state_).port;
}

std::vector<std::string> CentralServer::refresh() const {
    const auto central = detail::central_pointer(state_);
    kmip_agility_strings* names = nullptr;
    call_c([&](auto error) { return kmip_agility_central_refresh(central.get(), &names, error); });
    return detail::owned_texts(names);
}

std::string CentralServer::status() const {
    const auto central = detail::central_pointer(state_);
    char* json = nullptr;
    call_c([&](auto error) { return kmip_agility_central_status(central.get(), &json, error); });
    return detail::owned_text(json);
}

std::vector<CheckAnswer> CentralServer::check(
    std::string_view policy, std::string_view cn, std::chrono::milliseconds wait) const {
    const auto central = detail::central_pointer(state_);
    const std::string yaml = c_text(policy);
    const std::string names = c_text(cn);
    const std::uint64_t millis = detail::c_millis(wait, "the wait");
    char* json = nullptr;
    call_c([&](auto error) {
        return kmip_agility_central_check(
            central.get(), yaml.c_str(), names.c_str(), millis, &json, error);
    });
    return detail::answers_of(detail::Json::read(detail::owned_text(json)));
}

std::vector<std::string> validate(
    std::string_view folder, std::optional<std::string_view> clients_file,
    const std::vector<TrustedKey>& signed_by, std::optional<std::string_view> state_folder) {
    const std::string in = c_text(folder);
    const auto clients = c_text(clients_file);
    const auto state = c_text(state_folder);
    const auto keys = detail::c_keys(signed_by);
    kmip_agility_strings* mistakes = nullptr;
    call_c([&](auto error) {
        return kmip_agility_validate(
            in.c_str(), detail::c_str(clients), keys.data(), keys.size(), detail::c_str(state),
            &mistakes, error);
    });
    return detail::owned_texts(mistakes);
}

std::string deprecate(
    std::string_view folder, std::string_view name, const std::optional<SigningKey>& signing) {
    return detail::mark(kmip_agility_deprecate, folder, name, signing);
}

std::string restore(
    std::string_view folder, std::string_view name, const std::optional<SigningKey>& signing) {
    return detail::mark(kmip_agility_restore, folder, name, signing);
}

std::vector<CheckAnswer> check_with_server(
    std::string_view state_folder, std::string_view policy, std::string_view cn,
    std::chrono::milliseconds wait) {
    const std::string state = c_text(state_folder);
    const std::string yaml = c_text(policy);
    const std::string names = c_text(cn);
    const std::uint64_t millis = detail::c_millis(wait, "the wait");
    char* json = nullptr;
    call_c([&](auto error) {
        return kmip_agility_check_with_server(
            state.c_str(), yaml.c_str(), names.c_str(), millis, &json, error);
    });
    return detail::answers_of(detail::Json::read(detail::owned_text(json)));
}

} // namespace kmipkit::agility
