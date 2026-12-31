#include "cases.hpp"
#include "test_harness.hpp"

#include <atomic>
#include <chrono>
#include <future>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

class RecordingTransport : public CustomTransport {
public:
    struct State {
        std::atomic<int> requests_seen{0};
        std::atomic<bool> closed{false};
        std::vector<std::uint8_t> last_request{};
    };

    RecordingTransport(std::vector<std::uint8_t> canned_response, std::shared_ptr<State> state)
        : response_(std::move(canned_response)), state_(std::move(state)) {}

    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        state_->requests_seen.fetch_add(1);
        state_->last_request.assign(request.begin(), request.end());
        return response_;
    }

    void close() noexcept override { state_->closed.store(true); }

private:
    std::vector<std::uint8_t> response_;
    std::shared_ptr<State> state_;
};

std::vector<std::uint8_t> rewritten(
    std::span<const std::uint8_t> message, Encoding from, Encoding to) {
    return Item::decode(from, message).encode(to);
}

/// What a transport in an encoding was given.
struct Carriage {
    Encoding encoding{Encoding::Ttlv};
    std::vector<std::uint8_t> last{};
    std::vector<std::chrono::milliseconds> limits{};
    int to_come{0};
    int replies{0};
    bool broken{false};
    std::size_t largest{0};
};

const TlsDetails kOver{"TLSv1.3", std::nullopt, "X25519MLKEM768"};

std::vector<std::uint8_t> answer_to(Carriage& carriage, std::span<const std::uint8_t> request) {
    carriage.last.assign(request.begin(), request.end());
    const auto response =
        respond(Handler{}, rewritten(request, carriage.encoding, Encoding::Ttlv)).response;
    return rewritten(response, Encoding::Ttlv, carriage.encoding);
}

/// Over a handler in memory, in an encoding.
struct Written : CustomTransport {
    explicit Written(std::shared_ptr<Carriage> of) : carriage(std::move(of)) {}
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        return answer_to(*carriage, request);
    }
    Encoding encoding() const override { return carriage->encoding; }
    std::optional<TlsDetails> tls_details() const override { return kOver; }

    std::shared_ptr<Carriage> carriage;
};

/// The same, which can do the rest too.
struct Whole : Written, Responder {
    using Written::Written;
    bool limit_next_exchange(std::chrono::milliseconds timeout) override {
        carriage->limits.push_back(timeout);
        return true;
    }
    /// It is asked once, and so it says it once.
    Responder* responder() override { return std::exchange(asked, true) ? nullptr : this; }
    /// What the client sent last, as if the server sent it; then, the end.
    std::optional<std::vector<std::uint8_t>> receive() override {
        return carriage->to_come-- > 0 ? std::optional(carriage->last) : std::nullopt;
    }
    void reply(std::span<const std::uint8_t> response) override {
        if (carriage->broken) {
            throw std::runtime_error("the tunnel is down");
        }
        KMIP_CHECK(!rewritten(response, carriage->encoding, Encoding::Ttlv).empty());
        ++carriage->replies;
    }
    std::size_t max_message_size() const override { return carriage->largest; }
    bool asked = false;
};

/// A server that asks once, and what it is answered.
struct Asking : CustomTransport, Responder {
    Asking(std::size_t of, std::shared_ptr<std::string> to) : most(of), answer(std::move(to)) {}
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> sent) override {
        return respond(Handler{}, sent).response;
    }
    Responder* responder() override { return this; }
    std::optional<std::vector<std::uint8_t>> receive() override {
        return std::exchange(request, std::nullopt);
    }
    void reply(std::span<const std::uint8_t> response) override {
        answer->assign(response.begin(), response.end());
    }
    std::size_t max_message_items() const override { return most; }

    std::size_t most;
    std::shared_ptr<std::string> answer;
    std::optional<std::vector<std::uint8_t>> request{
        unhex_bytes(rows("message_of_too_many_items")[0][0])};
};

/// One that sends nothing while it is down, and says so.
struct Tunnel {
    bool down{true};
    bool closed{false};
    std::optional<TlsDetails> agreed{};
    std::optional<std::chrono::milliseconds> limit{};

    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) const {
        if (down) {
            throw LibraryError(ErrorKind::Configuration, "the tunnel is not up yet");
        }
        return respond(Handler{}, request).response;
    }
};

struct Through : CustomTransport {
    explicit Through(Tunnel& of) : tunnel(of) {}
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        return tunnel.exchange(request);
    }
    std::optional<TlsDetails> tls_details() const override { return tunnel.agreed; }
    void close() noexcept override { tunnel.closed = true; }
    Tunnel& tunnel;
};

struct ThroughAsync : AsyncTransport {
    explicit ThroughAsync(Tunnel& of) : tunnel(of) {}
    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        if (later && tunnel.down) {
            reply.fail_unsent("the tunnel is not up yet");
            return;
        }
        later = true;
        reply.set(tunnel.exchange(request));
    }
    std::optional<TlsDetails> tls_details() const override { return tunnel.agreed; }
    void limit_next_exchange(std::chrono::milliseconds timeout) override { tunnel.limit = timeout; }
    void close() noexcept override { tunnel.closed = true; }
    Tunnel& tunnel;
    bool later{false};
};

struct WrittenAsync : AsyncTransport {
    explicit WrittenAsync(std::shared_ptr<Carriage> of) : carriage(std::move(of)) {}
    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        reply.set(answer_to(*carriage, request));
    }
    Encoding encoding() const override { return carriage->encoding; }
    std::optional<TlsDetails> tls_details() const override { return kOver; }

    std::shared_ptr<Carriage> carriage;
};

void a_transport_in(Encoding encoding, std::uint8_t first) {
    const auto carriage = std::make_shared<Carriage>();
    carriage->encoding = encoding;
    const auto is_over_tls = [](const std::optional<TlsDetails>& tls) {
        return tls && tls->version == kOver.version && !tls->cipher_suite && tls->group == kOver.group;
    };
    CallOptions limited{};
    limited.exchange_timeout = std::chrono::milliseconds(1500);
    {
        auto client = Client::over(std::make_unique<Written>(carriage), Version::V2_1);
        (void)client.query(query_operations());
        KMIP_CHECK_EQ(static_cast<int>(carriage->last.at(0)), static_cast<int>(first));
        KMIP_CHECK(is_over_tls(client.tls_details()));
        // One that says no more can do neither.
        (void)error_of<ConfigurationError>(
            [&] { (void)client.send(query_operations(), limited); }, ErrorKind::Configuration);
        (void)error_of<ConfigurationError>(
            [&] { (void)client.serve(Handler{}); }, ErrorKind::Configuration);
    }
    {
        auto client = Client::over(std::make_unique<Whole>(carriage), Version::V2_1);
        (void)client.send(query_operations(), limited);
        limited.exchange_timeout = std::chrono::milliseconds(-1);
        (void)client.send(query_operations(), limited);
        KMIP_CHECK(carriage->limits ==
            (std::vector{std::chrono::milliseconds(1500), std::chrono::milliseconds(-1)}));
        carriage->to_come = 2;
        KMIP_CHECK(client.serve(Handler{}) == ServeEnd::Closed);
        KMIP_CHECK_EQ(carriage->replies, 2);
    }
    {
        carriage->broken = true;
        carriage->to_come = 1;
        auto client = Client::over(std::make_unique<Whole>(carriage), Version::V2_1);
        const auto down = error_of<ConnectionError>(
            [&] { (void)client.serve(Handler{}); }, ErrorKind::Connection);
        KMIP_CHECK(std::string(down.what()).find("the tunnel is down") != std::string::npos);
    }
    {
        // Larger than its Responder may give.
        carriage->broken = false;
        carriage->largest = 40;
        carriage->to_come = 1;
        carriage->replies = 0;
        auto client = Client::over(std::make_unique<Whole>(carriage));
        (void)error_of<InvalidResponseError>(
            [&] { (void)client.serve(Handler{}); }, ErrorKind::InvalidResponse);
        KMIP_CHECK_EQ(carriage->replies, 0);
    }
    carriage->last.clear();
    auto pool = AsyncPool::over(std::make_unique<WrittenAsync>(carriage), Version::V2_1);
    (void)pool.query(query_operations()).get();
    KMIP_CHECK_EQ(static_cast<int>(carriage->last.at(0)), static_cast<int>(first));
    KMIP_CHECK(is_over_tls(pool.tls_details()));
}

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("Client", {
        {"a_transport_in_each_encoding", [] {
            a_transport_in(Encoding::Ttlv, 0x42);
            a_transport_in(Encoding::Json, '{');
            a_transport_in(Encoding::Xml, '<');
        }},
        {"a_transport_that_sent_nothing_is_kept", [] {
            const auto unsent = [](const std::function<void()>& call) {
                const auto why = error_of<ConfigurationError>(call, ErrorKind::Configuration);
                KMIP_CHECK(why.nothing_was_sent());
                KMIP_CHECK(
                    std::string(why.what()).find("the tunnel is not up yet") != std::string::npos);
            };
            {
                Tunnel tunnel;
                auto client = Client::over(std::make_unique<Through>(tunnel), Version::V2_1);
                unsent([&] { (void)client.query(query_operations()); });
                KMIP_CHECK(!tunnel.closed);
                tunnel.down = false;
                (void)client.query(query_operations());
                // Asked each time what TLS agreed on.
                KMIP_CHECK(!client.tls_details());
                tunnel.agreed = kOver;
                KMIP_CHECK(client.tls_details()->version == kOver.version);
            }
            Tunnel tunnel;
            auto pool = AsyncPool::over(std::make_unique<ThroughAsync>(tunnel), Version::V2_1);
            // Thrown, and said with the reply.
            unsent([&] { (void)pool.query(query_operations()).get(); });
            unsent([&] { (void)pool.query(query_operations()).get(); });
            KMIP_CHECK(!tunnel.closed);
            tunnel.down = false;
            (void)pool.query(query_operations()).get();
            KMIP_CHECK(!pool.tls_details());
            tunnel.agreed = kOver;
            KMIP_CHECK(pool.tls_details()->version == kOver.version);
            KMIP_CHECK(!tunnel.limit);
            CallOptions limited{};
            limited.exchange_timeout = std::chrono::milliseconds(1500);
            (void)pool.send(query_operations(), limited).get();
            KMIP_CHECK(tunnel.limit == std::chrono::milliseconds(1500));
        }},
        {"the_version_is_told_after_closing_too", [&] {
            auto client = Client::connect(server.tls_options());
            client.close();
            KMIP_CHECK_EQ(client.version(), Version::V2_1);
        }},
        {"tls_lifecycle_and_operations", [&] {
            auto client = Client::connect(server.tls_options());
            KMIP_CHECK(client.is_open());
            KMIP_CHECK_EQ(client.version(), Version::V2_1);

            CreateRequest req{};
            req.object_type = spec::ObjectType::SymmetricKey;
            req.attributes
                .cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
                .cryptographic_length(256)
                .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
                .name("cpp-test-key");

            auto created = client.create(req);
            KMIP_CHECK(!created.unique_identifier.empty());

            auto activated = client.activate({.unique_identifier = created.unique_identifier});
            KMIP_CHECK_EQ(activated.unique_identifier.text, created.unique_identifier.text);

            const std::vector<std::uint8_t> plain = {'h', 'e', 'l', 'l', 'o', ' ', 'c', '+', '+'};
            EncryptRequest enc_req{};
            enc_req.unique_identifier = created.unique_identifier;
            enc_req.data = OperationData::of(plain);
            auto enc_res = client.encrypt(enc_req);
            KMIP_CHECK(enc_res.data.has_value());

            DecryptRequest dec_req{};
            dec_req.unique_identifier = created.unique_identifier;
            dec_req.data = OperationData::of(enc_res.data->span());
            dec_req.iv_counter_nonce = enc_res.iv_counter_nonce;
            auto dec_res = client.decrypt(dec_req);
            KMIP_CHECK(dec_res.data.has_value());
            KMIP_CHECK(dec_res.data->constant_time_equals(plain));

            auto retired = client.retire(
                created.unique_identifier.text,
                Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation));
            KMIP_CHECK_EQ(retired.unique_identifier.text, created.unique_identifier.text);
        }},
        {"https_kmip30_all_encodings", [&] {
            for (Encoding enc : {Encoding::Ttlv, Encoding::Json, Encoding::Xml}) {
                auto options = server.https_options(enc);
                options.https = false;
                options.https_path = "/kmip"; // It turns `https` on.
                auto client = Client::connect(options);
                KMIP_CHECK_EQ(client.version(), Version::V3_0);

                QueryRequest q{};
                q.query_functions = {spec::QueryFunction::QueryOperations};
                auto res = client.query(q);
                KMIP_CHECK(!res.operations.empty());
            }
        }},
        {"in_memory_pem_encrypted_key_and_pkcs12", [&] {
            // In-memory PEM + encrypted private key
            {
                ClientOptions opts{};
                opts.host = "127.0.0.1";
                opts.port = server.port;
                opts.server_name = "localhost";
                opts.ca_pem = read_file_bytes(server.dir / "ca.pem");
                opts.certificate_pem = read_file_bytes(server.dir / "client.pem");
                opts.key_pem = Secret(read_file_bytes(server.dir / "client-encrypted.key"));
                opts.key_passphrase = Secret("kmipkit test passphrase");
                auto client = Client::connect(opts);
                auto dv = client.discover_versions({});
                KMIP_CHECK(!dv.protocol_versions.empty());
                opts.wipe();
            }
            // In-memory unencrypted PEM
            {
                ClientOptions opts{};
                opts.host = "127.0.0.1";
                opts.port = server.port;
                opts.server_name = "localhost";
                opts.ca_pem = read_file_bytes(server.dir / "ca.pem");
                opts.certificate_pem = read_file_bytes(server.dir / "client.pem");
                opts.key_pem = Secret(read_file_bytes(server.dir / "client.key"));
                auto client = Client::connect(opts);
                auto dv = client.discover_versions({});
                KMIP_CHECK(!dv.protocol_versions.empty());
                opts.wipe();
            }
        }},
        {"batch_and_placeholders", [&] {
            auto client = Client::connect(server.tls_options());
            auto batch = client.batch();
            batch.error_continuation(spec::BatchErrorContinuationOption::Stop);
            Settings bs{};
            bs.unreadable_attributes = UnreadableAttributes::Keep;
            batch.settings(bs);

            auto create_req = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                .name("batch-key")
                .into_request();
            auto r_create = batch.add(create_req);
            auto r_act = batch.add_activate({.unique_identifier = Batch::id_placeholder()});
            auto r_attrs = batch.add_get_attributes({
                .unique_identifier = Batch::id_placeholder(),
                .attribute_references = {Structures::attribute_reference(Tag::State)},
            });

            auto results = batch.send();
            KMIP_CHECK_EQ(results.count(), std::size_t{3});
            auto created = results.get(r_create);
            auto activated = results.get(r_act);
            auto attrs = results.get(r_attrs);
            KMIP_CHECK_EQ(created.unique_identifier.text, activated.unique_identifier.text);
            KMIP_CHECK(attrs.attributes.state().has_value());
            KMIP_CHECK_EQ(*attrs.attributes.state(), spec::State::Active);

            client.retire(created.unique_identifier.text, no_longer_used());
        }},
        {"an_ephemeral_request_keeps_its_data_on_the_server", [&] {
            auto client = Client::connect(server.tls_options());
            const auto usage =
                spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt;
            const Id old = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).usage(usage).send().unique_identifier;
            const Id fresh = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).usage(usage).send().unique_identifier;
            (void)client.activate(old).send();
            (void)client.activate(fresh).send();
            const std::vector<std::uint8_t> secret = {'s', 'e', 'c', 'r', 'e', 't'};
            const Secret stored = client.encrypt(old, secret).send().data.value();

            auto batch = client.batch();
            auto decrypted = batch.add(client.decrypt(old, stored.span()).request());
            auto encrypted = batch.add(
                client.encrypt(fresh, OperationData::output_of(spec::Data::Decrypt)).request());
            batch.ephemeral(decrypted);
            const auto results = batch.send();
            KMIP_CHECK(!results.get(decrypted).data.has_value());
            const Secret again = results.get(encrypted).data.value();
            KMIP_CHECK(client.decrypt(fresh, again.span())
                           .send()
                           .data.value()
                           .constant_time_equals(secret));
            // It is sent once.
            const auto spent = [&](auto&& again) {
                const auto error = error_of<InvalidRequestError>(again, ErrorKind::InvalidRequest);
                KMIP_CHECK(error.nothing_was_sent());
            };
            spent([&] { batch.ephemeral(decrypted); });
            spent([&] { (void)batch.add(client.get(old).request()); });
            spent([&] { (void)batch.send(); });
            // The place of a request in one batch is not its place in another.
            auto another = client.batch();
            const auto first = another.add(client.decrypt(old, stored.span()).request());
            (void)error_of<InvalidArgumentError>([&] { another.ephemeral(decrypted); });
            const auto its = another.send();
            (void)error_of<InvalidArgumentError>([&] { (void)its.get(decrypted); });
            (void)error_of<InvalidArgumentError>([&] { (void)results.get(first); });
            KMIP_CHECK(its.get(first).data.has_value());

            // The same from a pool. One of which nothing was sent stays as it was.
            auto pool = AsyncPool::open(server.tls_options(), 1);
            auto later = pool.batch();
            (void)error_of<InvalidRequestError>([&] { (void)later.send_async().get(); }, ErrorKind::InvalidRequest);
            DeactivateRequest newer;
            newer.unique_identifier = old;
            (void)error_of<InvalidRequestError>([&] { (void)later.add(newer); }, ErrorKind::InvalidRequest);
            auto opened = later.add(client.decrypt(old, stored.span()).request());
            later.ephemeral(opened);
            KMIP_CHECK(!later.send_async().get().get(opened).data.has_value());
            (void)client.retire(old.text, no_longer_used());
            (void)client.retire(fresh.text, no_longer_used());
        }},
        {"tls_offers_the_groups_given_and_says_what_it_agreed_on", [&] {
            auto options = server.tls_options();
            options.groups = "secp384r1";
            auto client = Client::connect(options);
            const auto details = client.tls_details();
            KMIP_CHECK(details.has_value());
            KMIP_CHECK_EQ(details->version, "TLSv1.3");
            KMIP_CHECK(details->cipher_suite.has_value());
            KMIP_CHECK_EQ(details->group, "secp384r1");
            const auto of_pool = AsyncPool::open(options, 1).tls_details();
            KMIP_CHECK(of_pool.has_value() && of_pool->group == details->group);
            client.close();
            (void)error_of([&] { (void)client.tls_details(); });
            options.groups = "NO-SUCH-GROUP";
            (void)error_of<ConfigurationError>(
                [&] { (void)Client::connect(options); }, ErrorKind::Configuration);
            KMIP_CHECK(!Client::over(std::make_unique<LoopBack>(), Version::V2_1).tls_details().has_value());
        }},
        {"a_pool_checks_a_request_without_a_connection", [&] {
            // Nobody listens there.
            ClientOptions options;
            options.host = "localhost";
            options.port = std::uint16_t{1};
            options.versions = {Version::V2_0, Version::V2_1};
            int asked = 0;
            options.request_hook = [&](const Item&) {
                ++asked;
                return Verdict::send();
            };
            auto pool = Pool::open(options, 1);
            GetRequest ask;
            ask.unique_identifier = Id::of("a-key");
            pool.validate_request(ask);
            KMIP_CHECK(pool.preview_request(ask).find("a-key") != std::string::npos);
            KMIP_CHECK_EQ(asked, 2);
            ask.unique_identifier = Id::by_name("a-key");
            (void)error_of<InvalidRequestError>([&] { pool.validate_request(ask); }, ErrorKind::InvalidRequest);
            KMIP_CHECK_EQ(pool.idle(), std::size_t{0});
            pool.close();
            bool refused = false;
            try {
                pool.validate_request(ask);
            } catch (const Error&) {
                refused = true;
            }
            KMIP_CHECK(refused);
        }},
        {"common_message_of_too_many_items", [&] {
            auto options = server.tls_options();
            options.max_message_items = 2;
            const auto refused = error_of<InvalidResponseError>(
                [&] { (void)Client::connect(options); }, ErrorKind::InvalidResponse);
            KMIP_CHECK(refused.values()->ttlv_problem == TtlvProblem::TooManyItems);
            for (const std::size_t most : {std::size_t{0}, std::size_t{2}}) {
                const auto answer = std::make_shared<std::string>();
                auto client = Client::over(std::make_unique<Asking>(most, answer), Version::V2_1);
                KMIP_CHECK(client.serve(Handler{}) == ServeEnd::Closed);
                KMIP_CHECK_EQ(answer->find("item limit") != std::string::npos, most == 2);
            }
        }},
        {"common_revocation_lists_from_text", [&] {
            auto options = server.tls_options();
            options.crl_pem = read_file_bytes(server.dir / "ca.crl");
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
            options.crl_file = (server.dir / "ca.crl").string();
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
            options.crl_file.reset();
            const auto revoked = [&] {
                const auto refused = error_of<TlsError>([&] { (void)Client::connect(options); }, ErrorKind::Tls);
                return std::string(refused.what()).find("certificate revoked") != std::string::npos;
            };
            options.crl_pem = read_file_bytes(server.dir / "revoked.crl");
            KMIP_CHECK(revoked());
            options.crl_pem.reset();
            options.crl_files = {(server.dir / "ca.crl").string()};
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
            options.crl_files = {(server.dir / "revoked.crl").string()};
            KMIP_CHECK(revoked());
        }},
        {"common_tls_session_reused", [&] {
            const auto number = [&](const std::string& line) {
                const std::string answer = server.ask_server(line);
                return std::stoi(answer.substr(answer.rfind(' ') + 1));
            };
            const int port = number("resumes");
            const auto resumed = [&](const ClientOptions& options) {
                auto client = Client::connect(options);
                for (int sent = 0; sent < 3; ++sent) (void)client.discover_versions({});
                return number("resumed " + std::to_string(port));
            };
            auto options = server.tls_options(static_cast<std::uint16_t>(port));
            options.connection = ConnectionMode::PerRequest;
            const int reused = resumed(options);
            KMIP_CHECK(reused > 0);
            options.disable_tls_session_reuse = true;
            KMIP_CHECK_EQ(resumed(options), reused);
            auto other = server.tls_options(static_cast<std::uint16_t>(port));
            other.version = Version::V2_1;
            other.certificate_file = (server.dir / "other.pem").string();
            other.key_file = (server.dir / "other.key").string();
            KMIP_CHECK_EQ(resumed(other), reused);
        }},
        {"common_server_named_by_its_common_name", [&] {
            const std::string answer = server.ask_server("common-name");
            auto options = server.tls_options();
            options.host = "127.0.0.1";
            options.port = static_cast<std::uint16_t>(std::stoi(answer.substr(answer.find(' ') + 1)));
            options.server_name = "kms.example.com";
            const auto refused = error_of<TlsError>([&] { (void)Client::connect(options); }, ErrorKind::Tls);
            KMIP_CHECK(std::string(refused.what()).find("Subject Alternative Name") != std::string::npos);
            options.allow_common_name = true;
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
        }},
        {"common_tls_checked_without_connecting", [&] {
            const std::string none = (server.dir / "no-such-file").string();
            const std::string encrypted = (server.dir / "client-encrypted.key").string();
            const auto wrong = [&](const char* setting, const std::function<void(ClientOptions&)>& change) {
                auto options = server.tls_options();
                change(options);
                const auto found =
                    error_of<ConfigurationError>([&] { options.check_tls(); }, ErrorKind::Configuration);
                KMIP_CHECK_EQ(found.values()->setting, std::string(setting));
                KMIP_CHECK(std::string(found.what()).find("hunter2") == std::string::npos);
                // And so does connecting.
                const auto refused = error_of<ConfigurationError>(
                    [&] { (void)Client::connect(options); }, ErrorKind::Configuration);
                KMIP_CHECK_EQ(std::string(refused.what()), std::string(found.what()));
                KMIP_CHECK_EQ(refused.values()->setting, std::string(setting));
            };
            wrong("ca_file", [&](auto& o) { o.ca_file = none; });
            wrong("certificate_file", [&](auto& o) { o.certificate_file = none; });
            wrong("key_file", [&](auto& o) { o.key_file = (server.dir / "server.key").string(); });
            wrong("key_passphrase", [&](auto& o) { o.key_file = encrypted; });
            wrong("key_passphrase", [&](auto& o) {
                o.key_file = encrypted;
                o.key_passphrase = Secret("hunter2");
            });
            wrong("cipher_list", [&](auto& o) { o.cipher_list = "NO-SUCH-CIPHER"; });
            wrong("groups", [&](auto& o) { o.groups = "NO-SUCH-GROUP"; });
            wrong("maximum_tls_version", [&](auto& o) {
                o.minimum_tls_version = TlsVersion::Tls1_3;
                o.maximum_tls_version = TlsVersion::Tls1_2;
            });
            wrong("crl_file", [&](auto& o) { o.crl_file = none; });
            wrong("crl_pem", [&](auto& o) { o.crl_pem.emplace(); });
            // It needs no server, and what only the server can say is not an error.
            ClientOptions good;
            good.certificate_file = (server.dir / "client.pem").string();
            good.key_file = encrypted;
            good.key_passphrase = Secret("kmipkit test passphrase");
            good.crl_file = (server.dir / "revoked.crl").string();
            good.check_tls();
        }},
        {"the_signatures_accepted_and_the_revocation_lists", [&] {
            // The key of the server is on P-256.
            auto options = server.tls_options();
            options.signature_algorithms = "ecdsa_secp256r1_sha256";
            options.crl_file = (server.dir / "ca.crl").string();
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
            KMIP_CHECK(AsyncPool::open(options, 1).tls_details().has_value());
            options.crl_file = (server.dir / "revoked.crl").string();
            const auto revoked = error_of<TlsError>([&] { (void)Client::connect(options); }, ErrorKind::Tls);
            KMIP_CHECK(std::string(revoked.what()).find("certificate revoked") != std::string::npos);
            options.crl_file = "no-such.crl";
            (void)error_of<ConfigurationError>(
                [&] { (void)Client::connect(options); }, ErrorKind::Configuration);
            options.crl_file.reset();
            options.signature_algorithms.reset();
            options.ca_files = {(server.dir / "client.pem").string(), *options.ca_file};
            options.ca_file.reset();
            KMIP_CHECK(Client::connect(options).tls_details().has_value());
            options.signature_algorithms = "rsa_pss_rsae_sha256";
            (void)error_of<TlsError>([&] { (void)Client::connect(options); }, ErrorKind::Tls);
            options.signature_algorithms = "ed25519:NO-SUCH-NAME";
            const auto unknown = error_of<ConfigurationError>(
                [&] { (void)Client::connect(options); }, ErrorKind::Configuration);
            KMIP_CHECK(std::string(unknown.what()).find("NO-SUCH-NAME") != std::string::npos);
        }},
        {"pool_threads_and_try_get", [&] {
            auto pool = Pool::open(server.tls_options(), 2);
            KMIP_CHECK_EQ(pool.size(), std::size_t{2});

            auto c1 = pool.acquire();
            auto c2 = pool.try_acquire();
            KMIP_CHECK(c2.has_value());
            auto c3 = pool.try_acquire();
            KMIP_CHECK(!c3.has_value());

            auto dv1 = c1.discover_versions({});
            auto dv2 = c2->discover_versions({});
            KMIP_CHECK(!dv1.protocol_versions.empty());
            KMIP_CHECK(!dv2.protocol_versions.empty());

            KMIP_CHECK_EQ(pool.in_use(), std::size_t{2});
            c2.reset();
            KMIP_CHECK_EQ(pool.in_use(), std::size_t{1});
            auto c4 = pool.try_acquire();
            KMIP_CHECK(c4.has_value());
        }},
        {"a_call_is_one_event_with_its_operation_and_outcome", [&] {
            std::vector<TraceEvent> calls;
            auto opts = server.tls_options();
            opts.trace = [&](const TraceEvent& ev) {
                if (ev.kind == EventKind::Call) calls.push_back(ev);
            };
            auto client = Client::connect(opts);
            (void)client.discover_versions({});
            (void)error_of<ServerError>([&] { (void)client.get("no-such-object").send(); },
                                        ErrorKind::Server);
            KMIP_CHECK_EQ(calls.size(), std::size_t{2});
            KMIP_CHECK_EQ(calls[0].operation, std::string("Discover Versions"));
            KMIP_CHECK(calls[0].error_kind == ErrorKind::Ok);
            KMIP_CHECK_EQ(calls[1].operation, std::string("Get"));
            KMIP_CHECK(calls[1].error_kind == ErrorKind::Server);
            KMIP_CHECK(!calls[1].result_reason.empty());
            KMIP_CHECK(calls[1].duration.count() > 0);
        }},
        // A credential of the options is in every connection of a pool, and nothing shows its secret.
        {"a_credential_of_any_type_in_the_options", [&] {
            const Item device = Item::structure(
                Tag::Credential,
                {Item::enumeration(Tag::CredentialType, spec::CredentialType::Device),
                 Item::structure(
                     Tag::CredentialValue,
                     {Item::text(Tag::DeviceSerialNumber, "SN-0042"),
                      Item::text(Tag::Password, "hunter2")})});
            auto options = server.tls_options();
            options.username = "someone";
            options.credentials = {device};
            {
                auto pool = Pool::open(options, 2);
                auto one = pool.acquire();
                auto two = pool.acquire();
                for (Client* client : {&one, &two}) {
                    const std::string preview = client->preview_request(DiscoverVersionsRequest{});
                    KMIP_CHECK(preview.find("SN-0042") != std::string::npos);
                    KMIP_CHECK(preview.find("someone") != std::string::npos);
                    KMIP_CHECK(preview.find("hunter2") == std::string::npos);
                    (void)client->discover_versions(DiscoverVersionsRequest{});
                }
            }
            auto pool = AsyncPool::open(options, 1);
            KMIP_CHECK(pool.remove_credential(device));
            options.credentials = {Item::text(Tag::Username, "not a credential")};
            (void)error_of<InvalidArgumentError>([&] { (void)Client::connect(options); });
            options.credentials = {device};
            options.wipe();
            KMIP_CHECK(options.credentials[0] != device);
        }},
        {"send_raw_validate_preview_settings_and_trace", [&] {
            std::atomic<int> req_events{0};
            std::atomic<int> res_events{0};
            auto opts = server.tls_options();
            opts.trace = [&](const TraceEvent& ev) {
                if (ev.kind == EventKind::Request) req_events.fetch_add(1);
                if (ev.kind == EventKind::Response) res_events.fetch_add(1);
            };
            auto client = Client::connect(opts);

            QueryRequest q{};
            q.query_functions = {spec::QueryFunction::QueryOperations};
            client.validate_request(q);
            const std::string preview = client.preview_request(q);
            KMIP_CHECK(!preview.empty());

            auto raw = client.send_raw(q);
            KMIP_CHECK(!raw.empty());

            Settings s{};
            s.unreadable_attributes = UnreadableAttributes::Keep;
            client.set_settings(s);
            auto current = client.settings();
            KMIP_CHECK(current.unreadable_attributes == UnreadableAttributes::Keep);

            KMIP_CHECK(req_events.load() >= 1);
            KMIP_CHECK(res_events.load() >= 1);
        }},
        {"custom_transport_closes_on_dispose", [&] {
            auto state = std::make_shared<RecordingTransport::State>();
            auto transport = std::make_unique<RecordingTransport>(
                std::vector<std::uint8_t>{0x00, 0x01}, state);
            {
                auto client = Client::over(std::move(transport), Version::V2_1);
                bool threw = false;
                try {
                    (void)client.discover_versions({});
                } catch (const Error&) {
                    threw = true;
                }
                KMIP_CHECK(threw);
                KMIP_CHECK_EQ(state->requests_seen.load(), 1);
                KMIP_CHECK(!state->last_request.empty());
                KMIP_CHECK(!state->closed.load());
                client.close();
                KMIP_CHECK(state->closed.load());
            }
        }},
        {"a_moved_client_is_refused_and_its_batch_still_works", [&] {
            auto client = Client::connect(server.tls_options());
            auto batch = client.batch();
            auto receipt = batch.add(query_operations());
            auto moved = std::move(client);
            KMIP_CHECK(!client.is_open());
            (void)error_of([&] { (void)client.version(); });
            (void)error_of([&] { (void)client.batch(); });
            client.close();
            KMIP_CHECK(!batch.send().get(receipt).operations.empty());

            auto late = moved.batch();
            (void)late.add(query_operations());
            moved = Client::connect(server.tls_options());
            (void)error_of([&] { (void)late.send(); });
        }},
        {"a_function_the_client_calls_cannot_use_or_close_it", [&] {
            Client* self = nullptr;
            int refused = 0;
            const auto attempt = [&] {
                (void)error_of([&] { (void)self->query(query_operations()); });
                (void)error_of([&] { self->close(); });
                KMIP_CHECK(self->is_open());
                ++refused;
            };
            Handler handler{};
            handler.on_query = [&](const QueryRequest&, Version, QueryResponse&) {
                attempt();
            };
            auto client = Client::over(std::make_unique<LoopBack>(handler), Version::V2_1);
            self = &client;
            client.set_trace([&](const TraceEvent&) { attempt(); });
            (void)client.query(query_operations());
            KMIP_CHECK(refused >= 3); // the request, the handler and the response
            client.set_trace({});
            const int before = refused;
            (void)client.query(query_operations());
            KMIP_CHECK_EQ(refused, before + 1);
        }},
        {"empty_is_not_the_same_as_absent", [&] {
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            EncryptRequest request{};
            request.data = OperationData{};
            request.iv_counter_nonce.emplace();
            request.authenticated_encryption_additional_data.emplace();
            const std::string preview = client.preview_request(request);
            // What a request must have may be of no bytes; a list of masks may have none.
            KMIP_CHECK(
                client.preview_request(RNGSeedRequest{}).find("(0 bytes") != std::string::npos);
            CreateRequest create = client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt).into_request();
            KMIP_CHECK(
                client.preview_request(create).find("ProtectionStorage") == std::string::npos);
            create.protection_storage_masks.emplace();
            KMIP_CHECK(
                client.preview_request(create).find("ProtectionStorage") != std::string::npos);
            KMIP_CHECK(preview.find("UniqueIdentifier") == std::string::npos);
            KMIP_CHECK(preview.find("Data: (0 bytes") != std::string::npos);
            KMIP_CHECK(preview.find("IVCounterNonce") != std::string::npos);
            KMIP_CHECK(
                preview.find("AuthenticatedEncryptionAdditionalData") != std::string::npos);
            // An empty identifier is not "the last object of the batch".
            KMIP_CHECK(
                client.destroy("").preview().find("UniqueIdentifier") != std::string::npos);
        }},
        {"what_a_call_says_is_what_is_sent", [&] {
            auto client = Client::over(std::make_unique<LoopBack>(), Version::V2_1);
            using spec::AsynchronousIndicator;
            for (const auto indicator :
                 {AsynchronousIndicator::Mandatory,
                  AsynchronousIndicator::Optional,
                  AsynchronousIndicator::Prohibited}) {
                const auto preview = client.destroy("id").asynchronous(indicator).preview();
                KMIP_CHECK(
                    preview.find(
                        "AsynchronousIndicator: " +
                        std::string(spec::to_string(indicator))) != std::string::npos);
            }
            DecryptRequest previous{};
            previous.unique_identifier = Id::placeholder(spec::UniqueIdentifier::CreateKeyPair);
            previous.data = OperationData::output_of(spec::Data::Encrypt);
            auto kmip3 = Client::over(std::make_unique<LoopBack>(), Version::V3_0);
            const std::string preview = kmip3.preview_request(previous);
            KMIP_CHECK(preview.find("UniqueIdentifier: CreateKeyPair") != std::string::npos);
            KMIP_CHECK(preview.find("Data: Encrypt") != std::string::npos);
            KMIP_CHECK(
                kmip3.unique_identifier(Tag::UniqueIdentifier, "x") ==
                Item::identifier(Tag::UniqueIdentifier, "x"));

            // The server is asked for the version.
            KMIP_CHECK_EQ(
                Client::over(std::make_unique<LoopBack>()).version(), Version::V3_0);
        }},
        {"durations_that_mean_nothing_are_refused", [&] {
            const auto refused = [](const ClientOptions& options) {
                (void)error_of<InvalidArgumentError>(
                    [&] { (void)Client::connect(options); }, ErrorKind::InvalidArgument);
            };
            auto options = server.tls_options();
            options.timeout = std::chrono::milliseconds(0);
            refused(options);
            options = server.tls_options();
            for (const RetryPolicy& nothing :
                 {RetryPolicy{.delay = std::chrono::milliseconds(-1)},
                  RetryPolicy{.attempts = 1, .backoff = 0},
                  RetryPolicy{.delay = std::chrono::milliseconds(1)}}) {
                options.retry = nothing;
                refused(options);
            }
            options = server.tls_options();
            options.port = std::uint16_t{0};
            refused(options);
            options = server.tls_options();
            options.keep_unread_answer = -1;
            refused(options);
            // A file that could not be read is not one that was not given.
            options = server.tls_options();
            options.ca_pem.emplace();
            (void)error_of<ConfigurationError>(
                [&] { (void)Client::connect(options); }, ErrorKind::Configuration);

            // Zero is a wait of the pool: none.
            options = server.tls_options();
            options.pool_wait = std::chrono::milliseconds(0);
            auto pool = Pool::open(options, 1);
            auto lent = pool.acquire();
            const auto before = std::chrono::steady_clock::now();
            const auto none =
                error_of<PoolTimeoutError>([&] { (void)pool.acquire(); }, ErrorKind::PoolTimeout);
            KMIP_CHECK(std::string(none.what()).find("after 0") != std::string::npos);
            KMIP_CHECK(std::chrono::steady_clock::now() - before < std::chrono::seconds(5));
        }},
        {"one_version_in_the_list_is_asked_for", [&] {
            auto options = server.tls_options();
            options.versions = {Version::V2_1};
            KMIP_CHECK_EQ(Client::connect(options).version(), Version::V2_1);
            // The echo server refuses Discover Versions.
            options.port = server.echo_port;
            options.encoding = Encoding::Json;
            bool asked = false;
            try {
                (void)Client::connect(options);
            } catch (const Error&) {
                asked = true;
            }
            KMIP_CHECK(asked);
            options.version = Version::V2_1;
            KMIP_CHECK_EQ(Client::connect(options).version(), Version::V2_1);
        }},
        {"common_pool_sends_by_itself", [&] {
            {
                const auto pool = Pool::open(server.tls_options(), 1);
                KMIP_CHECK(!pool.send(DiscoverVersionsRequest{}).protocol_versions.empty());
                KMIP_CHECK(pool.idle() == 1 && pool.in_use() == 0);
            }
            auto options = server.tls_options(server.echo_port);
            options.version = Version::V2_1;
            options.encoding = Encoding::Json;
            const auto pool = Pool::open(options, 1);
            GetRequest request{};
            request.unique_identifier = Id::of("a-key");
            CallOptions call{};
            call.client_correlation_value = "by-the-pool";
            std::string echoed;
            try {
                (void)pool.send(request, call);
            } catch (const ServerError& error) {
                echoed = error.result_message();
            }
            KMIP_CHECK(echoed.find("by-the-pool") != std::string::npos);
            KMIP_CHECK(pool.idle() == 1 && pool.in_use() == 0);
        }},
        {"common_pool_closed_at_once", [&] {
            for (const bool waits : {false, true}) {
                std::promise<void> asked;
                std::promise<void> goes_on;
                auto told = goes_on.get_future();
                auto options = server.tls_options();
                options.request_hook = [&](const Item&) {
                    asked.set_value();
                    told.wait();
                    return Verdict::send();
                };
                auto pool = Pool::open(options, 1);
                auto client = pool.acquire();
                auto sending = std::async(std::launch::async,
                    [&] { return client.discover_versions({}).protocol_versions.size(); });
                asked.get_future().wait();
                std::future<void> closed;
                if (waits) {
                    closed = std::async(std::launch::async, [&] { pool.close(); });
                    while (pool.is_open()) {
                        std::this_thread::yield();
                    }
                } else {
                    pool.close_now();
                }
                KMIP_CHECK(!pool.is_open());
                const auto refused = [](const auto& use) {
                    try {
                        use();
                    } catch (const ClosedError&) {
                        return true;
                    }
                    return false;
                };
                KMIP_CHECK(refused([&] { (void)pool.acquire(); }));
                KMIP_CHECK(sending.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
                KMIP_CHECK(!waits || closed.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
                goes_on.set_value();
                KMIP_CHECK(sending.get() > 0);
                if (waits) {
                    closed.get();
                }
                KMIP_CHECK(refused([&] { (void)client.discover_versions({}); }));
                pool.close();
            }
        }},
        {"the_settings_of_a_batch_add_up", [&] {
            auto options = server.tls_options(server.echo_port);
            options.version = Version::V2_1;
            options.encoding = Encoding::Json;
            auto client = Client::connect(options);
            auto batch = client.batch();
            CallOptions call{};
            call.mask_names = MaskNames::Number;
            Settings settings{};
            settings.tag_names = TagNames::Hexadecimal;
            batch.call_options(call).settings(settings);
            auto receipt = batch.add(client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                                         .usage(spec::CryptographicUsageMask::Encrypt)
                                         .request());
            const auto results = batch.send();
            std::string echoed;
            try {
                (void)results.get(receipt);
            } catch (const ServerError& error) {
                echoed = error.result_message();
            }
            KMIP_CHECK(echoed.find("0x42002C") != std::string::npos);
            KMIP_CHECK(echoed.find("\"Encrypt\"") == std::string::npos);
        }},
        {"a_lent_client_outlives_its_pool_and_close_closes_it", [&] {
            auto events = std::make_shared<std::atomic<int>>(0);
            auto options = server.tls_options();
            options.trace = [events](const TraceEvent&) { events->fetch_add(1); };
            auto orphan = [&] { return Pool::open(options, 1).acquire(); }();
            KMIP_CHECK(!orphan.query(query_operations()).operations.empty());
            KMIP_CHECK(events->load() >= 2);
            orphan.close();
            KMIP_CHECK_EQ(events.use_count(), 2L); // ours and the options'

            auto pool = Pool::open(server.tls_options(), 1);
            auto lent = pool.acquire();
            const auto version = lent.version();
            // Waits for the connection this thread has, which closing gives back.
            std::atomic<int> refused{0};
            std::vector<std::thread> wait;
            for (int index = 0; index < 3; ++index) {
                wait.emplace_back([&] {
                    try {
                        (void)pool.acquire();
                    } catch (const LibraryError&) {
                        ++refused;
                    }
                });
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            pool.close();
            for (auto& thread : wait) {
                thread.join();
            }
            KMIP_CHECK_EQ(refused.load(), 3);
            KMIP_CHECK(!lent.is_open() && !pool.is_open());
            KMIP_CHECK_EQ(lent.version(), version);
            (void)error_of<ClosedError>([&] { (void)lent.batch(); });
            (void)error_of<ClosedError>([&] { (void)pool.acquire(); });
            (void)error_of<LibraryError>([&] { (void)pool.acquire(); }); // what it was before 1.4.0
            pool.close();
        }},
        {"a_trace_cannot_wait_for_a_connection_of_its_pool", [&] {
            auto options = server.tls_options();
            options.pool_wait = std::chrono::milliseconds(100);
            auto pool = Pool::open(options, 1);
            auto client = pool.acquire();
            int refused = 0;
            client.set_trace([&](const auto&) {
                try {
                    (void)pool.acquire();
                } catch (const LibraryError& error) {
                    refused += error.kind() == ErrorKind::InvalidArgument ? 1 : 0;
                }
            });
            (void)client.discover_versions(DiscoverVersionsRequest{});
            KMIP_CHECK(refused > 0);
            // One that throws is said in the logs, and the call goes on.
            std::vector<std::string> lines;
            {
                const ScopedLogger logger(LogLevel::Error, [&](const LogRecord& record) {
                    lines.push_back(record.message);
                });
                client.set_trace([](const auto&) { throw std::runtime_error("the file is gone"); });
                (void)client.discover_versions(DiscoverVersionsRequest{});
            }
            client.set_trace({});
            KMIP_CHECK(!lines.empty());
            KMIP_CHECK_EQ(
                lines.front(), std::string("a trace failed; the call goes on: the file is gone"));
        }},
        {"a_logger_may_move_or_close_the_pool_of_its_line", [&] {
            std::optional<Pool> pool(Pool::open(server.tls_options(), 1));
            std::optional<Pool> moved;
            {
                const ScopedLogger logger(LogLevel::Trace, [&](const LogRecord&) {
                    if (pool) {
                        moved = std::move(pool);
                        pool.reset();
                    }
                });
                const auto client = pool->acquire();
                KMIP_CHECK(moved.has_value() && client.is_open());
            }
            int refused = 0;
            const ScopedLogger logger(LogLevel::Trace, [&](const LogRecord&) {
                (void)error_of([&] { moved->close(); });
                ++refused;
            });
            moved->close();
            KMIP_CHECK(refused > 0);
        }},
        {"the_trace_of_a_pool_cannot_close_it", [&] {
            Pool* self = nullptr;
            int refused = 0;
            auto options = server.tls_options();
            options.trace = [&](const TraceEvent&) {
                (void)error_of([&] { self->close(); });
                ++refused;
            };
            auto pool = Pool::open(options, 1);
            self = &pool;
            auto client = pool.acquire();
            KMIP_CHECK(!client.query(query_operations()).operations.empty());
            KMIP_CHECK(refused >= 2);
        }},
    });
}
