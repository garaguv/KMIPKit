// The common tests: one for each case of tests/common/cases.txt, under the same name in every
// language (docs/testing.md#the-common-tests). Those that were here before are in the other files.
#include "cases.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fstream>
#include <functional>
#include <future>
#include <iterator>
#include <map>
#include <numeric>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stop_token>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

using Bytes = std::vector<std::uint8_t>;
using Answer = std::function<Bytes(std::span<const std::uint8_t>)>;

/// A transport of the program, which keeps the messages it is given and answers as told.
struct InMemory : CustomTransport {
    std::shared_ptr<std::vector<Item>> sent;
    Answer answer;

    Bytes exchange(std::span<const std::uint8_t> request) override {
        sent->push_back(Item::decode(Encoding::Ttlv, request));
        return answer(request);
    }
};

Bytes answered(std::span<const std::uint8_t> request) { return respond(Handler{}, request).response; }

struct Connected {
    std::shared_ptr<std::vector<Item>> sent = std::make_shared<std::vector<Item>>();
    Client client;

    explicit Connected(Answer answer = answered, Version version = Version::V2_1)
        : client(over(sent, std::move(answer), version)) {}

    static Client over(std::shared_ptr<std::vector<Item>> sent, Answer answer, Version version) {
        auto transport = std::make_unique<InMemory>();
        transport->sent = std::move(sent);
        transport->answer = std::move(answer);
        return Client::over(std::move(transport), version);
    }

    /// The Unique Identifier of each request of the message sent.
    std::vector<std::optional<std::string>> identifiers() const {
        std::vector<std::optional<std::string>> found;
        for (const Item* each : sent->at(0).children_with(Tag::BatchItem)) {
            const Item* identifier = each->child(Tag::RequestPayload)->child(Tag::UniqueIdentifier);
            found.push_back(identifier == nullptr
                    ? std::nullopt : std::optional(std::string(identifier->as_text().value())));
        }
        return found;
    }
};

TapeFormat tape_format(const std::string& name) {
    static const std::map<std::string, TapeFormat> formats{{"lto", TapeFormat::Lto}, {"lto4", TapeFormat::Lto4},
        {"lto5", TapeFormat::Lto5}, {"lto6", TapeFormat::Lto6}, {"lto7", TapeFormat::Lto7}};
    return formats.at(name);
}

/// What a `Tunnel` was asked, and the answer it gives when it is told to.
struct Told {
    std::mutex mutex;
    std::condition_variable changed;
    int asked = 0;
    bool answers = false;
    std::vector<std::pair<AsyncReply, Bytes>> waiting;

    void ask(AsyncReply reply, Bytes response) {
        {
            const std::lock_guard<std::mutex> lock(mutex);
            ++asked;
            if (!answers) {
                waiting.emplace_back(std::move(reply), std::move(response));
                changed.notify_all();
                return;
            }
        }
        reply.set(response);
    }

    void wait_asked(int times) {
        std::unique_lock<std::mutex> lock(mutex);
        changed.wait(lock, [&] { return asked >= times; });
    }

    void answer() {
        std::vector<std::pair<AsyncReply, Bytes>> now;
        {
            const std::lock_guard<std::mutex> lock(mutex);
            answers = true;
            now.swap(waiting);
        }
        for (const auto& [reply, response] : now) {
            reply.set(response);
        }
    }
};

/// A transport of the program that answers when it is told to.
struct Tunnel : AsyncTransport {
    std::shared_ptr<Told> told;
    std::chrono::milliseconds limit{0};
    std::optional<std::chrono::milliseconds> wait;

    explicit Tunnel(std::shared_ptr<Told> by) : told(std::move(by)) {}

    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        told->ask(std::move(reply), answered(request));
    }

    [[nodiscard]] std::chrono::milliseconds exchange_timeout() const override { return limit; }
    [[nodiscard]] std::optional<std::chrono::milliseconds> pool_wait() const override { return wait; }
};

/// A transport of a pool that keeps what it is given, and answers at once.
struct AtOnce : AsyncTransport {
    std::shared_ptr<std::vector<Item>> sent = std::make_shared<std::vector<Item>>();

    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        sent->push_back(Item::decode(Encoding::Ttlv, request));
        reply.set(answered(request));
    }
};

DestroyRequest destroy(std::optional<std::string> identifier) {
    DestroyRequest request{};
    if (identifier) {
        request.unique_identifier = Id::of(*identifier);
    }
    return request;
}

std::string hex(std::span<const std::uint8_t> bytes) {
    std::string out;
    for (const std::uint8_t byte : bytes) {
        out += "0123456789abcdef"[byte >> 4];
        out += "0123456789abcdef"[byte & 15];
    }
    return out;
}

Item make(const std::string& type, const std::string& value) {
    const Tag tag = Tag::Comment;
    if (type == "integer") return Item::integer(tag, std::stoi(value));
    if (type == "long") return Item::long_integer(tag, std::stoll(value));
    if (type == "big") return Item::big_integer(tag, unhex_bytes(value));
    if (type == "number") {
        const std::int64_t number = std::stoll(value);
        Bytes digits{static_cast<std::uint8_t>(number)};
        for (std::int64_t rest = number >> 7; rest != 0 && rest != -1; rest >>= 8) {
            digits.insert(digits.begin(), static_cast<std::uint8_t>(rest >> 1));
        }
        return Item::big_integer(tag, digits);
    }
    if (type == "enumeration") return Item::enumeration(tag, static_cast<std::uint32_t>(std::stoull(value)));
    if (type == "boolean") return Item::boolean(tag, value == "true");
    if (type == "text") return Item::text(tag, unhex(value));
    if (type == "bytes") return Item::bytes(tag, unhex_bytes(value));
    if (type == "date") return Item::date_time(tag, std::int64_t{std::stoll(value)});
    if (type == "interval") return Item::interval(tag, static_cast<std::uint32_t>(std::stoull(value)));
    if (type == "date-micros") return Item::date_time_extended(tag, std::stoll(value));
    if (type == "identifier") return Item::identifier(tag, unhex(value));
    if (type == "reference") return Item::reference(tag, unhex(value));
    if (type == "name-reference") return Item::name_reference(tag, unhex(value));
    throw std::runtime_error("not a type of the list: " + type);
}

std::string value_of(const std::string& type, const Item& item) {
    if (type == "integer") return std::to_string(item.as_integer().value());
    if (type == "long") return std::to_string(item.as_long_integer().value());
    if (type == "enumeration") return std::to_string(item.as_enumeration().value());
    if (type == "boolean") return item.as_boolean().value() ? "true" : "false";
    if (type == "date" || type == "date-micros") return std::to_string(item.as_date_time().value());
    if (type == "interval") return std::to_string(item.as_interval().value());
    if (type == "big" || type == "bytes") {
        const auto bytes = item.as_bytes().value();
        return bytes.empty() ? "-" : hex(bytes);
    }
    const std::string text(item.as_text().value());
    return text.empty() ? "-" : hex(Bytes(text.begin(), text.end()));
}

using Row = decltype(rows(""))::value_type;

/// What a line asks for: its parameters in TTLV, or the value of its algorithm.
std::string ready_to_use(const Row& row) {
    namespace p = kmipkit::parameters;
    const std::string& name = row[0];
    const auto yes = [&](std::size_t at) { return row[at] == "true"; };
    const auto number = [&](std::size_t at) { return static_cast<std::int32_t>(std::stol(row[at])); };
    const auto hash = [&](std::size_t at) { return static_cast<spec::HashingAlgorithm>(std::stoul(row[at])); };
    const auto algorithm = [&](std::size_t at) {
        return static_cast<spec::CryptographicAlgorithm>(std::stoul(row[at]));
    };
    const auto written = [](const CryptographicParameters& made) {
        return hex(made.to_item().encode(Encoding::Ttlv));
    };
    const auto value = [](spec::CryptographicAlgorithm found) { return std::to_string(spec::to_raw(found)); };
    if (name == "aes_gcm") return written(p::aes_gcm(yes(1)));
    if (name == "aes_ccm") return written(p::aes_ccm(std::stoull(row[1]), number(2), number(3), yes(4)));
    if (name == "aes_cbc_pkcs5") return written(p::aes_cbc_pkcs5(yes(1)));
    if (name == "aes_ctr") {
        const auto start = row[2] == "-" ? std::nullopt : std::optional(number(2));
        return written(p::aes_ctr(number(1), start, yes(3)));
    }
    if (name == "aes_key_wrap") return written(p::aes_key_wrap(yes(1)));
    if (name == "chacha20_poly1305") return written(p::chacha20_poly1305(yes(1)));
    if (name == "rsa_oaep") return written(p::rsa_oaep(hash(1), hash(2), unhex_bytes(row[3])));
    if (name == "rsa_pss") return written(p::rsa_pss(hash(1), number(2)));
    if (name == "rsa_pkcs1_v15") return written(p::rsa_pkcs1_v15(hash(1)));
    if (name == "ecdsa") return written(p::ecdsa(hash(1)));
    if (name == "hmac") return written(p::hmac(hash(1)));
    if (name == "cmac") return written(p::cmac(algorithm(1)));
    if (name == "ml_dsa") return written(p::ml_dsa(algorithm(1), unhex_bytes(row[2]), yes(3)));
    if (name == "hash_ml_dsa") return written(p::hash_ml_dsa(algorithm(1), unhex_bytes(row[2]), yes(3)));
    if (name == "slh_dsa") return written(p::slh_dsa(algorithm(1), unhex_bytes(row[2]), yes(3)));
    if (name == "ml_kem_algorithm") return value(p::ml_kem_algorithm(number(1)));
    if (name == "ml_dsa_algorithm") return value(p::ml_dsa_algorithm(number(1), yes(2)));
    if (name == "slh_dsa_algorithm") return value(p::slh_dsa_algorithm(number(1), yes(2), yes(3), yes(4)));
    throw std::runtime_error("not parameters of the list: " + name);
}

/// Sends, and waits if it is a call of a pool.
template <typename Call>
void sent_by(Call& call) {
    auto answer = call.send();
    if constexpr (requires { answer.get(); }) {
        (void)answer.get();
    }
}

/// The bytes of a text in hexadecimal.
std::vector<std::uint8_t> octets(const std::string& digits) {
    const std::string text = digits == "-" ? "" : unhex(digits);
    return {text.begin(), text.end()};
}

/// Asks for the *Register* of a line of `keys_and_certificates_registered`, of a client or a pool.
template <typename On>
void register_the_line(On& on, const Row& row) {
    const auto usage = static_cast<spec::CryptographicUsageMask>(std::stoul(row[2]));
    const auto data = octets(row[4]);
    if (row[0] == "symmetric_key") {
        auto call = on.register_symmetric_key(
            static_cast<spec::CryptographicAlgorithm>(std::stoul(row[1])), data, usage);
        sent_by(call);
    } else if (row[0] == "private_key") {
        auto call = row[3] == "-" ? on.register_private_key(data, usage)
                                  : on.register_private_key(data, usage, Secret(octets(row[3])));
        sent_by(call);
    } else if (row[0] == "public_key") {
        auto call = on.register_public_key(data, usage);
        sent_by(call);
    } else {
        auto call = on.register_certificate(data, usage);
        sent_by(call);
    }
}

/// Asks for the key of a line of `keys_made_for_one_thing`, to be active, of a client or a pool.
template <typename On>
void make_the_key(On& client, const Row& row) {
    const std::string& kind = row[1];
    // Unsigned: a vendor's algorithm does not fit in the `long` of Windows.
    const auto number = [&](std::size_t at) { return static_cast<std::int32_t>(std::stoul(row[at])); };
    const auto purpose = [&](std::size_t at = 3) { return static_cast<KeyPurpose>(std::stoul(row[at])); };
    if (kind == "aes_key") {
        sent_by(client.create_aes_key(number(2), purpose()).active());
    } else if (kind == "symmetric_key") {
        const auto algorithm = static_cast<spec::CryptographicAlgorithm>(number(2));
        sent_by(client.create_symmetric_key(algorithm, number(3), purpose(4)).active());
    } else if (kind == "algorithm") {
        const auto algorithm = static_cast<spec::CryptographicAlgorithm>(number(2));
        sent_by(client.create_key_pair(algorithm, number(3), purpose(4)).active());
    } else if (kind == "hmac_key") {
        const auto hash = static_cast<spec::HashingAlgorithm>(number(2));
        sent_by(client.create_hmac_key(hash, number(3)).active());
    } else if (kind == "rsa") {
        sent_by(client.create_rsa_key_pair(number(2), purpose()).active());
    } else if (kind == "ec") {
        const auto curve = static_cast<spec::RecommendedCurve>(number(2));
        sent_by(client.create_ec_key_pair(curve, purpose()).active());
    } else if (kind == "algorithm_of") {
        sent_by(client.create_key_pair_of(static_cast<spec::CryptographicAlgorithm>(number(2))).active());
    } else {
        const Bytes zeros(16);
        sent_by(client.register_object(Structures::symmetric_key(Structures::key_block(
            spec::KeyFormatType::Raw, zeros, spec::CryptographicAlgorithm::AES, 128))).active());
    }
}

/// The payload, with its Activation Date, which has to be of one hour ago, as 0.
std::string without_its_date(const Item& payload) {
    std::string written = hex(payload.encode(Encoding::Ttlv));
    const std::size_t at = written.find("4200010900000008") + 16;
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const std::int64_t ago = std::chrono::duration_cast<std::chrono::seconds>(now).count()
        - std::stoll(written.substr(at, 16), nullptr, 16);
    KMIP_CHECK(ago >= 3600 && ago < 3660);
    return written.replace(at, 16, std::string(16, '0'));
}

ClientOptions nobody() {
    ClientOptions options{};
    options.host = "127.0.0.1";
    options.port = std::uint16_t{1};
    options.version = Version::V2_1;
    return options;
}

template <typename Body>
void fails(Body&& body) {
    try {
        body();
    } catch (const std::exception&) {
        return;
    }
    throw AssertionFailed("no error was thrown");
}

} // namespace

int main() {
    return run_suite("common_cases", {
        // Items, structures and requests.
        {"common_item_written_and_read", [] {
            for (const auto& row : rows("item_written_and_read")) {
                KMIP_CHECK_EQ(hex(make(row[0], row[1]).encode(Encoding::Ttlv)), row[2]);
                const Item read = Item::decode(Encoding::Ttlv, unhex_bytes(row[2]));
                KMIP_CHECK_EQ(value_of(row[0], read), row[1]);
                KMIP_CHECK_EQ(hex(read.encode(Encoding::Ttlv)), row[2]);
            }
        }},
        {"common_item_equal_to_another", [] {
            for (const auto& row : rows("item_equal_to_another")) {
                const Item one = make(row[0], row[1]);
                const Item other = make(row[2], row[3]);
                const bool equal = row[4] == "equal";
                KMIP_CHECK_EQ(one == other, equal);
                KMIP_CHECK_EQ(
                    Item::structure(Tag::Attributes, {one}) == Item::structure(Tag::Attributes, {other}), equal);
            }
        }},
        {"common_item_read_within_limits", [] {
            for (const auto& row : rows("item_read_within_limits")) {
                const auto read = [&] {
                    (void)Item::decode(Encoding::Ttlv, unhex_bytes(row[0]),
                        DecodeLimits{std::stoul(row[1]), std::stoul(row[2]), std::stoul(row[3])});
                };
                if (row[4] == "read") {
                    read();
                    continue;
                }
                std::string words = row[4];
                std::replace(words.begin(), words.end(), '_', ' ');
                KMIP_CHECK(std::string(error_of(read).what()).find(words) != std::string::npos);
            }
        }},
        {"common_item_shown_to_a_person", [] {
            const auto shown = [](const Item& item) {
                std::string text = item.describe();
                KMIP_CHECK(text.find("hidden") != std::string::npos);
                KMIP_CHECK(text.find("s3cr3t") == std::string::npos);
                return text;
            };
            const auto all = rows("item_shown_to_a_person");
            for (const auto& row : all) {
                (void)shown(Item::decode(Encoding::Ttlv, unhex_bytes(row[0])));
            }
            std::vector<Item> items(50'000, Item::bytes(Tag::Data, std::vector<std::uint8_t>{}));
            items.push_back(Item::decode(Encoding::Ttlv, unhex_bytes(all[0][0])));
            const std::string text = shown(Item::structure(Tag::Attributes, std::move(items)));
            const auto lines = std::count(text.begin(), text.end(), '\n') - 1;
            KMIP_CHECK(text.ends_with(
                "\n... (cut at 1 MiB, " + std::to_string(50'002 - lines) + " items not shown whole)\n"));
        }},
        {"common_item_of_pkcs11_by_its_name", [] {
            for (const auto& row : rows("item_of_pkcs11_by_its_name")) {
                const Encoding encoding = row[0] == "xml" ? Encoding::Xml : Encoding::Json;
                const auto read = [&] { return Item::decode(encoding, unhex_bytes(row[1])); };
                if (row[3] == "refused") {
                    (void)error_of([&] { (void)read(); });
                    continue;
                }
                const Item item = read();
                KMIP_CHECK_EQ(hex(item.encode(Encoding::Ttlv)), row[2]);
                const auto written = item.encode(encoding);
                KMIP_CHECK(std::string(written.begin(), written.end()).find(row[3]) != std::string::npos);
            }
        }},
        {"common_item_text_that_is_no_text", [] {
            (void)error_of([] { (void)Item::text(Tag::Comment, "a\xff").encode(Encoding::Ttlv); });
            Connected on;
            (void)error_of([&] { (void)on.client.destroy("a\xff").send(); });
            KMIP_CHECK(on.sent->empty());
        }},
        {"common_payload_as_an_item", [] {
            const auto there_and_back = []<typename Payload>(const Item& item, Payload read) {
                (void)item;
                KMIP_CHECK(read.unique_identifier == Id::of("a-key"));
                return hex(read.to_item(Version::V2_1).encode(Encoding::Ttlv));
            };
            for (const auto& row : rows("payload_as_an_item")) {
                const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row[1]));
                const Version version = Version::V2_1;
                std::string made;
                if (row[0] == "get-request") {
                    made = there_and_back(item, GetRequest::from_item(item, version));
                    (void)error_of<InvalidArgumentError>(
                        [&] { (void)CreateRequest::from_item(item, version); }, ErrorKind::InvalidArgument);
                    (void)error_of<InvalidArgumentError>(
                        [&] { (void)GetResponse::from_item(item, version); }, ErrorKind::InvalidArgument);
                } else if (row[0] == "encrypt-request") {
                    made = there_and_back(item, EncryptRequest::from_item(item, version));
                } else if (row[0] == "get-response") {
                    made = there_and_back(item, GetResponse::from_item(item, version));
                } else {
                    made = there_and_back(item, EncryptResponse::from_item(item, version));
                }
                KMIP_CHECK_EQ(made, row[1]);
            }
            GetRequest by_name{};
            by_name.unique_identifier = Id::by_name("a name");
            const auto refused = error_of<InvalidRequestError>(
                [&] { (void)by_name.to_item(Version::V2_1); }, ErrorKind::InvalidRequest);
            KMIP_CHECK(refused.is_not_in_version());
        }},
        {"common_names_of_the_standard", [] {
            for (const auto& row : rows("names_of_the_standard")) {
                const std::string name = unhex(row[1]);
                std::optional<std::uint32_t> expected;
                if (row[2] != "-") {
                    expected = static_cast<std::uint32_t>(std::stoul(row[2], nullptr, 16));
                }
                if (row[0] == "tag") {
                    const auto tag = tag_from_name(name);
                    KMIP_CHECK_EQ(tag.has_value(), expected.has_value());
                    KMIP_CHECK(!tag || spec::to_raw(*tag) == *expected);
                    continue;
                }
                const Tag tag = spec::tag_from_raw(static_cast<std::uint32_t>(std::stoul(row[0], nullptr, 16)));
                KMIP_CHECK(value_from_name(tag, name) == expected);
                for (const auto& [written, version] : {std::pair{"2.0", Version::V2_0},
                         std::pair{"2.1", Version::V2_1}, std::pair{"3.0", Version::V3_0}}) {
                    if (expected) {
                        KMIP_CHECK_EQ(value_in_version(tag, *expected, version),
                            row[3].find(written) != std::string::npos);
                    }
                    KMIP_CHECK(!value_in_version(tag, 0x7777, version));
                }
            }
        }},
        {"common_names_in_json_and_xml", [] {
            const auto number = [](const std::string& text) {
                return static_cast<std::uint32_t>(std::stoul(text, nullptr, 16));
            };
            for (const auto& row : rows("names_in_json_and_xml")) {
                const std::uint32_t of = number(row[1]);
                if (row[0] == "list") {
                    std::vector<std::uint32_t> expected;
                    std::istringstream list(row[2] == "-" ? "" : row[2]);
                    for (std::string each; std::getline(list, each, ',');) {
                        expected.push_back(number(each));
                    }
                    KMIP_CHECK(values_of(spec::tag_from_raw(of)) == expected);
                    continue;
                }
                const bool is_tag = row[0] == "tag";
                const Tag tag = spec::tag_from_raw(is_tag ? of : number(row[0]));
                // An empty text is that there is none.
                const std::string name = row[2] == "-" ? "" : unhex(row[2]);
                const std::string wire_name = row[3] == "-" ? "" : unhex(row[3]);
                KMIP_CHECK_EQ(is_tag ? tag_name(tag) : value_name(tag, of), name);
                KMIP_CHECK_EQ(is_tag ? tag_wire_name(tag) : value_wire_name(tag, of), wire_name);
            }
            std::uint32_t last = 0;
            for (const Tag tag : all_tags()) {
                KMIP_CHECK(spec::to_raw(tag) > last && tag_from_name(tag_wire_name(tag)) == tag);
                last = spec::to_raw(tag);
                for (const std::uint32_t value : values_of(tag)) {
                    KMIP_CHECK(value_from_name(tag, value_wire_name(tag, value)) == value);
                }
            }
            KMIP_CHECK(last != 0);
        }},
        {"common_message_with_its_header", [] {
            const auto lines = rows("message_with_its_header");
            types::CredentialUsernameAndPassword ana{};
            ana.username = "ana";
            ana.password = Secret(std::string_view("a-word"));
            types::RequestMessage request{};
            auto& header = request.header;
            header.version = Version::V2_1;
            header.maximum_response_size = 4096;
            header.client_correlation_value = "a-call";
            header.server_correlation_value = "a-log";
            header.asynchronous_indicator = spec::AsynchronousIndicator::Optional;
            header.attestation_capable_indicator = true;
            header.attestation_types = {spec::AttestationType::TPMQuote};
            header.credentials = {ana.to_item()};
            header.batch_error_continuation_option = spec::BatchErrorContinuationOption::Continue;
            header.batch_order_option = true;
            header.time_stamp = 1700000000;
            auto& batch = request.batch_items.emplace_back();
            batch.operation = spec::Operation::Destroy;
            batch.unique_batch_item_id = Bytes{1};
            batch.payload = destroy("a-key").to_item(header.version).children();
            KMIP_CHECK_EQ(hex(request.to_item().encode(Encoding::Ttlv)), lines.at(0).at(0));

            const auto answer = types::ResponseMessage::from_item(
                Item::decode(Encoding::Ttlv, unhex_bytes(lines.at(1).at(0))));
            const auto& said = answer.header;
            KMIP_CHECK(said.version == Version::V2_1 && said.time_stamp == 1700000000);
            KMIP_CHECK(said.nonce && said.nonce->id == Bytes{10} && said.nonce->value == Bytes{11});
            KMIP_CHECK(said.server_hashed_password && hex(said.server_hashed_password->span()) == "0c");
            KMIP_CHECK(said.attestation_types.size() == 1 &&
                said.attestation_types.front() == spec::AttestationType::TPMQuote);
            KMIP_CHECK(said.client_correlation_value == "a-call");
            KMIP_CHECK(said.server_correlation_value == "a-log");
            KMIP_CHECK(answer.batch_items.size() == 1);
            const auto& result = answer.batch_items.at(0);
            KMIP_CHECK(result.operation == spec::Operation::Destroy);
            KMIP_CHECK(result.unique_batch_item_id == Bytes{1});
            KMIP_CHECK(result.result_status == spec::ResultStatus::Success);
            const auto destroyed = DestroyResponse::from_item(result.payload.value(), said.version);
            KMIP_CHECK(destroyed.unique_identifier == Id::of("a-key"));
        }},
        {"common_message_as_its_type", [] {
            for (const auto& row : rows("message_as_its_type")) {
                const auto again = [&](const Item& item) {
                    if (row[0] == "request") return types::RequestMessage::from_item(item).to_item();
                    if (row[0] == "response") return types::ResponseMessage::from_item(item).to_item();
                    if (row[0] == "request_header") return types::RequestHeader::from_item(item).to_item();
                    return types::ResponseHeader::from_item(item).to_item();
                };
                const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row[1]));
                if (row[2] == "read_only") {
                    const auto read = types::ResponseMessage::from_item(item);
                    const auto& result = read.batch_items.at(0);
                    KMIP_CHECK(result.result_status == spec::ResultStatus::OperationFailed);
                    KMIP_CHECK(!result.result_reason);
                    const std::string why = error_of<InvalidRequestError>(
                        [&] { (void)read.to_item(); }, ErrorKind::InvalidRequest).what();
                    KMIP_CHECK(why.find("Result Reason") != std::string::npos);
                    continue;
                }
                if (row[2] == "refused") {
                    fails([&] { (void)again(item); });
                    continue;
                }
                const Item made = again(item);
                const std::string& expected = row[2] == "same" ? row[1] : row[2];
                KMIP_CHECK_EQ(hex(made.encode(Encoding::Ttlv)), expected);
                for (const Encoding encoding : {Encoding::Json, Encoding::Xml}) {
                    const Item back = again(Item::decode(encoding, made.encode(encoding)));
                    KMIP_CHECK_EQ(hex(back.encode(Encoding::Ttlv)), expected);
                }
            }
            types::ResponseBatchItem result{};
            result.operation = spec::Operation::Destroy;
            types::ResponseHeader header{};
            header.version = Version::V2_1;
            types::RequestBatchItem wrapped{};
            wrapped.operation = spec::Operation::Destroy;
            wrapped.payload = {destroy("a-key").to_item(Version::V2_1)};
            const auto names = [](const auto& value, const char* field) {
                const std::string why = error_of<InvalidArgumentError>(
                    [&] { (void)value.to_item(); }, ErrorKind::InvalidArgument).what();
                KMIP_CHECK(why.find(field) != std::string::npos);
            };
            names(result, "result_status");
            names(header, "time_stamp");
            fails([&] { (void)wrapped.to_item(); });
        }},
        {"common_structure_missing_or_unexpected", [] {
            for (const auto& row : rows("structure_missing_or_unexpected")) {
                const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row[0]));
                std::optional<ErrorValues> values;
                try {
                    (void)types::Name::from_item(item);
                } catch (const Error& error) {
                    values = error.values();
                }
                KMIP_CHECK(values.has_value());
                KMIP_CHECK(values->tag == static_cast<Tag>(std::stoul(row[1], nullptr, 16)));
                KMIP_CHECK_EQ(values->missing, row[2] == "missing");
                KMIP_CHECK_EQ(values->unexpected, row[2] == "unexpected");
            }
        }},
        {"common_vendor_attribute_by_its_name", [] {
            const VendorAttributeName name{"example", "tier"};
            std::map<std::string, std::string> written;
            const auto bytes_of = [](const Item& item) { return hex(item.encode(Encoding::Ttlv)); };
            const auto value_in = [](const std::string& type, const std::string& text) -> VendorAttributeValue {
                if (type == "text") return unhex(text);
                if (type == "integer") return std::stoi(text);
                if (type == "boolean") return text == "true";
                if (type == "date") return std::chrono::system_clock::from_time_t(std::stoll(text));
                if (type == "bytes") return unhex_bytes(text);
                return Item::long_integer(Tag::AttributeValue, std::stoll(text));
            };
            for (const auto& row : rows("vendor_attribute_by_its_name")) {
                written[row[0]] = row[2];
                if (row[0] == "reference") {
                    continue;
                }
                const VendorAttributeValue value = value_in(row[0], row[1]);
                Attributes list;
                list.vendor_attribute({"other", "tier"}, "x")
                    .add_item(Item::structure(Tag::Attribute, {Item::text(Tag::VendorIdentification, "example"),
                                                                  Item::text(Tag::AttributeName, "tier")}))
                    .vendor_attribute(name, value);
                KMIP_CHECK_EQ(bytes_of(list.at(2)), row[2]);
                KMIP_CHECK_EQ(bytes_of(Structures::vendor_attribute(name, value)), row[2]);
                const Item* read = std::as_const(list).vendor_attribute(name);
                KMIP_CHECK(read != nullptr && row[2].ends_with(bytes_of(*read)));
                KMIP_CHECK(std::as_const(list).vendor_attribute({"example", "other"}) == nullptr);
            }
            Connected on;
            fails([&] {
                (void)on.client.create_symmetric_key(spec::CryptographicAlgorithm::AES, 256, kmipkit::KeyPurpose::Encrypt)
                    .vendor_attribute(name, 365).send();
            });
            fails([&] { (void)on.client.get_attributes("key").attribute({"example", "tier"}).send(); });
            fails([&] { (void)on.client.delete_attribute("key", name).send(); });
            KMIP_CHECK_EQ(on.sent->size(), std::size_t{3});
            KMIP_CHECK(bytes_of(on.sent->at(0)).find(written["integer"]) != std::string::npos);
            KMIP_CHECK(bytes_of(on.sent->at(1)).find(written["reference"]) != std::string::npos);
            KMIP_CHECK(bytes_of(on.sent->at(2)).find(written["reference"]) != std::string::npos);
            fails([&] { (void)Structures::vendor_attribute(name, Item::integer(Tag::Comment, 1)); });
        }},
        {"common_structure_where_an_item_is_asked", [] {
            std::vector<std::string> sent;
            Connected on([&](std::span<const std::uint8_t> request) {
                sent.push_back(hex(request));
                return Bytes{};
            });
            types::KeyInformation kek{};
            kek.with_unique_identifier(Id("kek"));
            types::KeyWrappingSpecification specification{};
            specification.with_wrapping_method(spec::WrappingMethod::Encrypt)
                .with_encryption_key_information(kek);
            GetRequest get{};
            get.with_unique_identifier(Id("a-key"))
                .with_key_format_type(spec::KeyFormatType::Raw)
                .with_key_wrapping_specification(specification);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.get(get); }, ErrorKind::InvalidResponse);
            types::RevocationReason reason{};
            reason.with_code(spec::RevocationReasonCode::Superseded).with_message("old");
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.revoke("a-key", reason).send(); }, ErrorKind::InvalidResponse);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.retire("a-key", reason, spec::State::Active); },
                ErrorKind::InvalidResponse);
            types::Name name{};
            name.with_value("b-key").with_name_type(spec::NameType::UninterpretedTextString);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.add_attribute("a-key", name).send(); }, ErrorKind::InvalidResponse);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.create_aes_key(128, KeyPurpose::Encrypt).attribute(name).send(); },
                ErrorKind::InvalidResponse);
            types::Certificate certificate{};
            certificate.with_certificate_type(spec::CertificateType::X509)
                .with_certificate_value(Bytes{1, 2});
            ValidateRequest validate{};
            validate.with_certificates({certificate});
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.validate(validate); }, ErrorKind::InvalidResponse);
            types::CredentialUsernameAndPassword user{};
            user.with_username("user").with_password(Secret("pass"));
            on.client.add_credential(user);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.get(get); }, ErrorKind::InvalidResponse);
            const auto expected = rows("structure_where_an_item_is_asked");
            KMIP_CHECK_EQ(sent.size(), expected.size());
            for (std::size_t at = 0; at + 1 < sent.size(); ++at) {
                KMIP_CHECK(sent[at].ends_with(expected[at].at(1)));
            }
            KMIP_CHECK(sent.back().find(expected.back().at(1)) != std::string::npos);
        }},
        {"common_adjustment_of_each_type", [] {
            for (const auto& row : rows("adjustment_of_each_type")) {
                std::string sent;
                Connected on([&](std::span<const std::uint8_t> request) {
                    sent = hex(request);
                    return Bytes{};
                });
                AdjustAttributeRequest adjust{};
                adjust.with_unique_identifier(Id("a-key"))
                    .with_attribute_reference(Structures::attribute_reference(Tag::ActivationDate))
                    .with_adjustment_type(spec::AdjustmentType::Increment)
                    .with_adjustment_value(Item::decode(Encoding::Ttlv, unhex_bytes(row.at(1))));
                (void)error_of<InvalidResponseError>(
                    [&] { (void)on.client.adjust_attribute(adjust); }, ErrorKind::InvalidResponse);
                KMIP_CHECK(sent.ends_with(row.at(1)));
            }
        }},
        {"common_structure_that_is_registered", [] {
            std::string sent;
            Connected on([&](std::span<const std::uint8_t> request) {
                sent = hex(request);
                return Bytes{};
            });
            std::vector<std::uint8_t> bytes(16);
            std::iota(bytes.begin(), bytes.end(), std::uint8_t{0});
            types::KeyBlock block{};
            block.with_key_format_type(spec::KeyFormatType::Raw)
                .with_key_material(Secret(bytes))
                .with_cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
                .with_cryptographic_length(128);
            types::SymmetricKey key{};
            key.with_key_block(block);
            (void)error_of<InvalidResponseError>(
                [&] { (void)on.client.register_object(key).send(); }, ErrorKind::InvalidResponse);
            KMIP_CHECK(sent.ends_with(rows("structure_that_is_registered").at(0).at(0)));
        }},
        {"common_message_extensions", [] {
            std::map<std::string, std::string> written;
            for (const auto& row : rows("message_extensions")) {
                written[row[0]] = row[1];
            }
            const std::vector<types::MessageExtension> both{
                {.vendor_identification = "example",
                    .criticality_indicator = false,
                    .vendor_extension = {Item::text(static_cast<Tag>(0x540001), "gold")}},
                {.vendor_identification = "acme",
                    .criticality_indicator = true,
                    .vendor_extension = {Item::integer(static_cast<Tag>(0x540002), 7)}}};
            const auto bytes_of = [](const types::MessageExtension& extension) {
                return hex(extension.to_item().encode(Encoding::Ttlv));
            };
            for (const std::string kind : {"read", "critical"}) {
                std::vector<std::string> sent;
                Connected on([&](std::span<const std::uint8_t> request) {
                    sent.push_back(hex(request));
                    return unhex_bytes(written[kind]);
                });
                CallOptions call{};
                call.message_extensions = both;
                const auto send = [&] { return on.client.send(destroy("key"), call); };
                if (kind == "read") {
                    const auto read = send().info.message_extensions;
                    KMIP_CHECK_EQ(read.size(), std::size_t{1});
                    KMIP_CHECK_EQ(bytes_of(read[0]), bytes_of(both[0]));
                } else {
                    (void)error_of<InvalidResponseError>([&] { (void)send(); }, ErrorKind::InvalidResponse);
                }
                Batch batch = on.client.batch();
                (void)batch.add(destroy("key"));
                const auto second = batch.add(destroy("key"));
                batch.message_extensions(second, both);
                try {
                    (void)batch.send();
                } catch (const Error&) {
                    // The answer has one item: only what was sent matters.
                }
                KMIP_CHECK_EQ(sent.size(), std::size_t{2});
                for (const std::string& message : sent) {
                    KMIP_CHECK_EQ(message.find(written["request"]), message.size() - written["request"].size());
                }
            }
        }},
        {"common_refusal_in_another_version", [] {
            for (const auto& row : rows("refusal_in_another_version")) {
                Connected on([&](std::span<const std::uint8_t>) { return unhex_bytes(row[1]); });
                Batch batch = on.client.batch();
                (void)batch.add(destroy("key"));
                const std::vector<std::function<void()>> asks{
                    [&] { (void)on.client.send(destroy("key")); }, [&] { (void)batch.send(); }};
                for (const auto& ask : asks) {
                    if (row[0] == "done") {
                        (void)error_of<InvalidResponseError>(ask, ErrorKind::InvalidResponse);
                        continue;
                    }
                    const auto refused = error_of<ServerError>(ask, ErrorKind::Server);
                    const std::string said = refused.what();
                    KMIP_CHECK(refused.result_reason() == spec::ResultReason::InvalidMessage);
                    KMIP_CHECK_EQ(refused.result_message(), std::string("it cannot be read"));
                    KMIP_CHECK(said.find("it cannot be read") != std::string::npos);
                    KMIP_CHECK(said.find("KMIP 1.4") != std::string::npos);
                }
            }
        }},
        {"common_vendor_of_the_program", [] {
            const std::string path = "vendors/example.yaml";
            const std::string acme = load_vendor(path);
            KMIP_CHECK_EQ(acme, std::string("Acme KMS"));
            KMIP_CHECK_EQ(vendor_products().back(), acme);
            Naming names;
            names.vendors = {acme};
            names.vendor_names = true;
            for (const auto& row : rows("vendor_of_the_program")) {
                const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row[0]));
                const auto json = item.encode(Encoding::Json, &names);
                KMIP_CHECK(std::string(json.begin(), json.end()).find(row[1]) != std::string::npos);
                const Item back = Item::decode(Encoding::Json, json, &names);
                KMIP_CHECK_EQ(hex(back.encode(Encoding::Ttlv)), row[0]);
            }
            std::ifstream file(path);
            std::string text{std::istreambuf_iterator<char>(file), {}};
            KMIP_CHECK_EQ(load_vendor_text(text), acme);
            const auto refused = [&] {
                const auto error = error_of<InvalidArgumentError>(
                    [&] { (void)load_vendor_text(text); }, ErrorKind::InvalidArgument);
                return std::string(error.what());
            };
            text.replace(text.find("name: Rack Position"), 19, "name: Rack Place");
            KMIP_CHECK(refused().find("something else") != std::string::npos);
            text.replace(text.find("\"54A001\""), 8, "\"420001\"");
            text.replace(text.find("8000A002"), 8, "00000002");
            KMIP_CHECK(refused().find("420001") != std::string::npos);
            KMIP_CHECK(refused().find("00000002") != std::string::npos);
        }},
        {"common_vendor_file_that_is_checked", [] {
            std::ifstream file("vendors/example.yaml");
            std::string text{std::istreambuf_iterator<char>(file), {}};
            text.replace(text.find("product: Acme KMS"), 17, "product: Test KMS");
            const auto known = vendor_products();
            validate_vendor(text);
            KMIP_CHECK(vendor_products() == known);
            text.replace(text.find("\"54A001\""), 8, "\"420001\"");
            text.replace(text.find("8000A002"), 8, "00000002");
            const auto expected = rows("vendor_file_that_is_checked");
            for (const bool load : {false, true}) {
                const auto refused = error_of<InvalidArgumentError>(
                    [&] { load ? (void)load_vendor_text(text) : validate_vendor(text); },
                    ErrorKind::InvalidArgument);
                const auto& problems = refused.problems();
                KMIP_CHECK_EQ(problems.size(), expected.size());
                KMIP_CHECK(problems.at(0).line < problems.at(1).line);
                for (std::size_t at = 0; at < problems.size(); ++at) {
                    KMIP_CHECK(problems[at].line > 0 && problems[at].column > 0);
                    KMIP_CHECK_EQ(problems[at].key, expected[at][0]);
                    KMIP_CHECK(problems[at].message.find(expected[at][1]) != std::string::npos);
                }
            }
            const auto other = error_of<InvalidArgumentError>(
                [] { (void)Item::decode(Encoding::Json, Bytes{}); }, ErrorKind::InvalidArgument);
            KMIP_CHECK(other.problems().empty());
        }},
        {"common_settings_as_a_naming", [] {
            Settings settings{};
            settings.tag_names = TagNames::Hexadecimal;
            settings.enumeration_names = EnumerationNames::Hexadecimal;
            settings.mask_names = MaskNames::Number;
            settings.extension_names = ExtensionNames::ByName;
            settings.json_numbers = JsonNumbers::Hexadecimal;
            settings.json_date_times = JsonDateTimes::Hexadecimal;
            settings.structure_types = StructureTypes::Written;
            settings.xml_namespace = XmlNamespace::Written;
            settings.text_reading = TextReading::Strict;
            const Naming names = settings.naming({"Cosmian KMS"});
            const Naming plain = Settings{}.naming();
            for (const auto& row : rows("settings_as_a_naming")) {
                const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row[0]));
                KMIP_CHECK_EQ(hex(item.encode(Encoding::Json, &names)), row[1]);
                KMIP_CHECK_EQ(hex(item.encode(Encoding::Xml, &names)), row[2]);
                KMIP_CHECK(item.encode(Encoding::Json) == item.encode(Encoding::Json, &plain));
            }
            const std::string text = R"({"tag":"username","type":"TextString","value":"x"})";
            const Bytes username(text.begin(), text.end());
            (void)error_of<InvalidArgumentError>(
                [&] { (void)Item::decode(Encoding::Json, username, &names); }, ErrorKind::InvalidArgument);
            KMIP_CHECK(Item::decode(Encoding::Json, username, &plain).tag() == Tag::Username);
        }},
        {"common_profile_that_is_refused", [] {
            for (const auto& row : rows("profile_that_is_refused")) {
                const auto refused = error_of<InvalidArgumentError>(
                    [&] { Profile::load_text(unhex(row[0])); }, ErrorKind::InvalidArgument);
                const std::string message = refused.what();
                KMIP_CHECK(message.find(row[1]) != std::string::npos);
                KMIP_CHECK(message.find_first_of("\n\x1b") == std::string::npos);
                KMIP_CHECK(message.find("\xe2\x80\xa8") == std::string::npos);
            }
        }},
        {"common_request_with_an_empty_identifier", [] {
            Connected on;
            Batch batch = on.client.batch();
            (void)batch.add(destroy(""));
            (void)batch.add(destroy(std::nullopt));
            (void)batch.send();
            KMIP_CHECK((on.identifiers() == std::vector<std::optional<std::string>>{"", std::nullopt}));
        }},
        {"common_request_with_an_empty_text", [] {
            Connected on;
            CallOptions empty{};
            empty.client_correlation_value = "";
            for (const CallOptions& call : {empty, CallOptions{}}) {
                (void)error_of<ServerError>(
                    [&] { (void)on.client.send(destroy("a-key"), call); }, ErrorKind::Server);
            }
            KMIP_CHECK_EQ(on.sent->size(), 2u);
            const auto value = [&](std::size_t at) {
                return on.sent->at(at).child(Tag::RequestHeader)->child(Tag::ClientCorrelationValue);
            };
            KMIP_CHECK(value(0) != nullptr && value(0)->as_text() == "");
            KMIP_CHECK(value(1) == nullptr);
        }},
        {"common_request_with_limits_of_zero", [] {
            Connected on;
            CallOptions size{};
            size.header_fields.emplace().maximum_response_size = 0;
            CallOptions time{};
            time.exchange_timeout = std::chrono::milliseconds(0);
            for (const CallOptions& call : {size, time}) {
                (void)error_of([&] { (void)on.client.send(destroy("a-key"), call); });
            }
            KMIP_CHECK(on.sent->empty());
        }},
        {"common_request_of_re_provision", [] {
            Connected on;
            const Bytes der{'d', 'e', 'r'};
            ReProvisionRequest request{};
            request.certificate = Structures::certificate(spec::CertificateType::X509, der);
            (void)error_of<ServerError>(
                [&] { (void)on.client.re_provision(request); }, ErrorKind::Server);
            const Item& sent = on.sent->at(0);
            KMIP_CHECK(sent.find(Tag::Operation)->as_enumeration()
                       == static_cast<std::uint32_t>(spec::Operation::ReProvision));
            KMIP_CHECK(*sent.find(Tag::Certificate) == *request.certificate);
        }},
        {"common_helpers_take_a_reference", [] {
            const Bytes wrapping_key = unhex_bytes(rows("helpers_take_a_reference").at(0).at(0));
            const Id key = Id::reference("k1");
            const Envelope envelope(key);
            KMIP_CHECK(envelope.key() == key);
            const Bytes data{1};
            const std::vector<std::function<void(Client&)>> helpers{
                [&](Client& client) {
                    (void)client.retire(key, Structures::revocation_reason(spec::RevocationReasonCode::Superseded));
                },
                [&](Client& client) { (void)Byok::wrap(client, key, Cloud::Aws, wrapping_key); },
                [&](Client& client) { (void)JwsKey(client, key); },
                [&](Client& client) { (void)envelope.seal(client, data, "context"); },
            };
            for (const auto& helper : helpers) {
                Connected on(answered, Version::V3_0);
                (void)error_of<ServerError>([&] { helper(on.client); }, ErrorKind::Server);
                KMIP_CHECK(*on.sent->at(0).find(Tag::UniqueIdentifier) == Item::reference(Tag::UniqueIdentifier, "k1"));
            }
        }},
        {"common_attribute_reference_of_a_tag", [] {
            const auto lines = rows("attribute_reference_of_a_tag");
            KMIP_CHECK(Structures::attribute_reference(Tag::State).encode(Encoding::Ttlv) ==
                unhex_bytes(lines.at(0).at(0)));
            KMIP_CHECK(Structures::attribute_reference(VendorAttributeName{"example", "tier"}).encode(Encoding::Ttlv) ==
                unhex_bytes(lines.at(1).at(0)));
        }},
        {"common_link_to_a_name", [] {
            const auto type = spec::LinkType::ReplacementObjectLink;
            const Item named = Structures::link_to(type, Id::by_name("new-key"), Version::V3_0);
            KMIP_CHECK(named.encode(Encoding::Ttlv) == unhex_bytes(rows("link_to_a_name").at(0).at(0)));
            KMIP_CHECK(Structures::linked_id_of(named) == Id::by_name("new-key"));
            KMIP_CHECK(Structures::linked_object_of(named) == std::string("new-key"));
            const Item plain = Structures::link(type, "new-key", Version::V2_1);
            KMIP_CHECK(Structures::linked_id_of(plain) == Id::of("new-key"));
            KMIP_CHECK(!Structures::linked_id_of(Structures::name("new-key")).has_value());
            fails([&] { (void)Structures::link_to(type, Id::by_name("new-key"), Version::V2_1); });
        }},
        {"common_object_type_of_an_item", [] {
            KMIP_CHECK(Structures::object_type_of(Item::structure(Tag::SymmetricKey)) == spec::ObjectType::SymmetricKey);
            KMIP_CHECK(!Structures::object_type_of(Structures::name("a-key")).has_value());
        }},
        {"common_header_fields_over_others", [] {
            HeaderFields first{};
            first.maximum_response_size = 4096;
            first.time_stamp = TimeStamp::Now;
            HeaderFields others{};
            others.maximum_response_size = 512;
            others.attestation_capable = true;
            others.attestation_types = {spec::AttestationType::TPMQuote};
            others.server_correlation_value = "srv-1";
            others.time_stamp = TimeStamp::At;
            others.time_stamp_at = std::chrono::sys_seconds(std::chrono::seconds(7));
            HeaderFields both = others;
            both.maximum_response_size = 4096;
            both.time_stamp = TimeStamp::Now;
            both.time_stamp_at = {};
            KMIP_CHECK(first.or_else(others) == both);
            KMIP_CHECK(HeaderFields{}.or_else(first) == first);
        }},
        {"common_structure_with_a_zero", [] {
            for (const std::optional<std::int32_t> length : {std::optional<std::int32_t>(0), std::optional<std::int32_t>()}) {
                types::KeyBlock block{};
                block.key_format_type = spec::KeyFormatType::Raw;
                block.key_material = Secret("k");
                block.cryptographic_length = length;
                const Item item = block.to_item();
                KMIP_CHECK((item.child(Tag::CryptographicLength) != nullptr) == length.has_value());
                KMIP_CHECK(types::KeyBlock::from_item(item).cryptographic_length == length);
                types::CryptographicDomainParameters domain{};
                domain.qlength = length;
                const Item parameters = domain.to_item();
                KMIP_CHECK((parameters.child(Tag::Qlength) != nullptr) == length.has_value());
                KMIP_CHECK(types::CryptographicDomainParameters::from_item(parameters).qlength == length);
            }
        }},
        {"common_request_with_a_zero_in_a_text", [] {
            Connected on;
            const std::string text("a\0b", 3);
            (void)error_of([&] { (void)on.client.destroy(text).send(); });
            CallOptions call{};
            call.client_correlation_value = text;
            (void)error_of([&] { (void)on.client.send(destroy("a-key"), call); });
            (void)error_of([&] { (void)Structures::link(spec::LinkType::ReplacementObjectLink, text); });
            KMIP_CHECK(on.sent->empty());
        }},
        {"common_secrets_are_not_shown", [] {
            const Bytes secret{'h', 'u', 'n', 't', 'e', 'r', '2'};
            types::CredentialUsernameAndPassword password{};
            password.username = "ana";
            password.password = Secret("hunter2");
            RegisterRequest request{};
            request.object_type = spec::ObjectType::SecretData;
            request.object = Structures::secret_data(spec::SecretDataType::Password,
                Structures::key_block(spec::KeyFormatType::Opaque, secret));
            Connected on;
            on.client.add_credential(password.to_item());
            // The language prints nothing by itself of an object.
            for (std::string text : {on.client.preview_request(request), password.to_item().describe(),
                     request.object.describe()}) {
                KMIP_CHECK(text.find("hunter2") == std::string::npos);
                KMIP_CHECK(text.find("aHVudGVyM") == std::string::npos);
                std::transform(text.begin(), text.end(), text.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                KMIP_CHECK(text.find(hex(secret)) == std::string::npos);
            }
        }},

        {"common_parameters_ready_to_use", [] {
            const auto refuses = [](const Row& row) {
                try {
                    (void)ready_to_use(row);
                } catch (const Error& error) {
                    return error.kind() == ErrorKind::InvalidRequest;
                }
                return false;
            };
            for (const auto& row : rows("parameters_ready_to_use")) {
                if (row.back() == "refused") {
                    KMIP_CHECK(refuses(row));
                } else {
                    KMIP_CHECK_EQ(ready_to_use(row), row.back());
                }
            }
        }},
        {"common_parameters_in_a_request", [] {
            const Bytes data{1};
            for (const auto& row : rows("parameters_in_a_request")) {
                const Version version = row[0] == "2.0" ? Version::V2_0
                    : row[0] == "2.1" ? Version::V2_1 : Version::V3_0;
                const std::string payments = row[1] == "ml_dsa" ? "payments" : "";
                const Bytes context(payments.begin(), payments.end());
                Connected on(answered, version);
                std::optional<ErrorKind> failed;
                try {
                    if (row[1] == "aes_gcm") {
                        // The example of the header.
                        on.client.encrypt("key-1", data)
                            .cryptographic_parameters(kmipkit::parameters::aes_gcm(true)).send();
                    } else {
                        on.client.sign("key-1", data)
                            .cryptographic_parameters(kmipkit::parameters::ml_dsa(
                                spec::CryptographicAlgorithm::MLDSA65, context)).send();
                    }
                } catch (const Error& error) {
                    failed = error.kind();
                }
                const bool refused = row[2] == "refused";
                KMIP_CHECK_EQ(failed == ErrorKind::InvalidRequest, refused);
                KMIP_CHECK_EQ(on.sent->size(), refused ? 0u : 1u);
                for (const Item& message : *on.sent) {
                    const Item* payload = message.child(Tag::BatchItem)->child(Tag::RequestPayload);
                    const Item* parameters = payload->child(Tag::CryptographicParameters);
                    KMIP_CHECK_EQ(hex(parameters->encode(Encoding::Ttlv)), row[2]);
                }
            }
        }},
        {"common_keys_made_for_one_thing", [] {
            const auto check = [](const Row& row, const std::vector<Item>& sent, const auto& make) {
                std::optional<ErrorKind> failed;
                try {
                    make();
                } catch (const Error& error) {
                    failed = error.kind();
                }
                const bool refused = row.back() == "refused";
                KMIP_CHECK_EQ(failed == ErrorKind::InvalidRequest, refused);
                KMIP_CHECK_EQ(sent.size(), refused ? 0u : 1u);
                for (const Item& message : sent) {
                    const Item* payload = message.child(Tag::BatchItem)->child(Tag::RequestPayload);
                    KMIP_CHECK_EQ(without_its_date(*payload), row.back());
                }
            };
            for (const auto& row : rows("keys_made_for_one_thing")) {
                const Version version = row[0] == "2.0" ? Version::V2_0
                    : row[0] == "2.1" ? Version::V2_1 : Version::V3_0;
                Connected on(answered, version);
                check(row, *on.sent, [&] { make_the_key(on.client, row); });
                auto transport = std::make_unique<AtOnce>();
                const auto sent = transport->sent;
                auto pool = AsyncPool::over(std::move(transport), version);
                check(row, *sent, [&] { make_the_key(pool, row); });
            }
        }},
        {"common_keys_and_certificates_registered", [] {
            const auto check = [](const Row& row, const std::vector<Item>& sent, const auto& make) {
                std::optional<ErrorKind> failed;
                try {
                    make();
                } catch (const Error& error) {
                    failed = error.kind();
                    KMIP_CHECK(std::string(error.what()).find("another") == std::string::npos);
                }
                if (row[5] == "unreadable" || row[5] == "refused") {
                    KMIP_CHECK(failed == (row[5] == "refused" ? ErrorKind::InvalidRequest
                                                             : ErrorKind::Configuration));
                    KMIP_CHECK(sent.empty());
                    return;
                }
                KMIP_CHECK_EQ(sent.size(), 1u);
                const Item* payload = sent.at(0).child(Tag::BatchItem)->child(Tag::RequestPayload);
                KMIP_CHECK_EQ(hex(payload->encode(Encoding::Ttlv)), row[5]);
            };
            for (const auto& row : rows("keys_and_certificates_registered")) {
                Connected on;
                check(row, *on.sent, [&] { register_the_line(on.client, row); });
                auto transport = std::make_unique<AtOnce>();
                const auto sent = transport->sent;
                auto pool = AsyncPool::over(std::move(transport), Version::V2_1);
                check(row, *sent, [&] { register_the_line(pool, row); });
            }
        }},

        {"common_objects_as_files", [] {
            for (const auto& row : rows("objects_as_files")) {
                const Item object = Item::decode(Encoding::Ttlv, octets(row[0]));
                if (row[1] == "unreadable") {
                    const auto no_to_der = error_of<ConfigurationError>(
                        [&] { (void)Structures::to_der(object); }, ErrorKind::Configuration);
                    KMIP_CHECK(std::string(no_to_der.what()).find(row[2]) != std::string::npos);
                    const auto no_to_pem = error_of<ConfigurationError>(
                        [&] { (void)Structures::to_pem(object); }, ErrorKind::Configuration);
                    KMIP_CHECK(std::string(no_to_pem.what()).find(row[2]) != std::string::npos);
                } else {
                    KMIP_CHECK(Structures::to_der(object).bytes() == octets(row[1]));
                    KMIP_CHECK(Structures::to_pem(object).bytes() == octets(row[2]));
                }
            }
        }},

        {"common_usage_and_date_said_again", [] {
            using Usage = spec::CryptographicUsageMask;
            Connected on;
            const auto date = [](std::int64_t seconds) { return Item::date_time(Tag::ActivationDate, seconds); };
            fails([&] {
                (void)on.client.create_aes_key(256, KeyPurpose::Encrypt).active()
                    .attributes(Attributes{}.usage(Usage::Encrypt))
                    .attribute(date(1000)).send();
            });
            fails([&] {
                (void)on.client.create_rsa_key_pair(3072, KeyPurpose::Sign)
                    .usage(Usage::Sign | Usage::CertificateSign, Usage::Verify).send();
            });
            fails([&] { (void)on.client.locate().attribute(date(1000)).attribute(date(2000)).send(); });
            {
                const auto both = static_cast<std::int32_t>(Usage::Sign | Usage::Verify);
                Batch batch = on.client.batch();
                (void)batch.add(on.client.create_rsa_key_pair(3072, KeyPurpose::Sign)
                    .attribute(Item::integer(Tag::CryptographicUsageMask, both)).request());
                (void)batch.send();
            }
            const auto list = [&](std::size_t at, Tag tag) -> const Item& {
                return *on.sent->at(at).child(Tag::BatchItem)->child(Tag::RequestPayload)->child(tag);
            };
            const auto masks = [](const Item& of) {
                std::string all;
                for (const Item* each : of.children_with(Tag::CryptographicUsageMask)) {
                    all += std::to_string(each->as_integer().value()) + " ";
                }
                return all;
            };
            const auto dates = [](const Item& of) {
                std::string all;
                for (const Item* each : of.children_with(Tag::ActivationDate)) {
                    all += std::to_string(each->as_date_time().value()) + " ";
                }
                return all;
            };
            KMIP_CHECK_EQ(masks(list(0, Tag::Attributes)), std::string("4 "));
            KMIP_CHECK_EQ(dates(list(0, Tag::Attributes)), std::string("1000 "));
            KMIP_CHECK_EQ(masks(list(1, Tag::PrivateKeyAttributes)), std::string("4097 "));
            KMIP_CHECK_EQ(masks(list(1, Tag::PublicKeyAttributes)), std::string("2 "));
            KMIP_CHECK_EQ(dates(list(2, Tag::Attributes)), std::string("1000 2000 "));
            KMIP_CHECK_EQ(masks(list(3, Tag::CommonAttributes)), std::string("3 "));
            const Item* payload = on.sent->at(3).child(Tag::BatchItem)->child(Tag::RequestPayload);
            KMIP_CHECK(payload->child(Tag::PrivateKeyAttributes) == nullptr);
            KMIP_CHECK(payload->child(Tag::PublicKeyAttributes) == nullptr);
        }},
        // Functions of the program.
        {"common_hook_that_throws", [] {
            Connected on;
            on.client.set_request_hook([](const Item&) -> Verdict { throw std::runtime_error("the hook fails"); });
            (void)error_of<RefusedError>(
                [&] { (void)on.client.destroy("a-key").send(); }, ErrorKind::Refused);
            KMIP_CHECK(on.sent->empty());
        }},
        {"common_trace_that_throws", [] {
            Connected on;
            on.client.set_trace([](const TraceEvent&) { throw std::runtime_error("the trace fails"); });
            (void)on.client.discover_versions({});
            KMIP_CHECK_EQ(on.sent->size(), 1u);
        }},
        {"common_transport_that_throws", [] {
            Connected on([](std::span<const std::uint8_t>) -> Bytes {
                throw std::runtime_error("the tunnel is gone");
            });
            const auto failed = error_of<ConnectionError>(
                [&] { (void)on.client.discover_versions({}); }, ErrorKind::Connection);
            KMIP_CHECK(std::string(failed.what()).find("the tunnel is gone") != std::string::npos);
        }},
        {"common_transport_that_says_its_error", [] {
            const std::map<std::string, ErrorKind> kinds{{"timeout", ErrorKind::Timeout},
                {"tls", ErrorKind::Tls}, {"http", ErrorKind::Http},
                {"invalid_response", ErrorKind::InvalidResponse}, {"connection", ErrorKind::Connection}};
            struct Gone : AsyncTransport {
                ErrorKind kind{};
                bool throws = false;
                bool platform = false;
                void exchange(std::span<const std::uint8_t>, AsyncReply reply) override {
                    if (platform) {
                        throw std::system_error(
                            std::make_error_code(std::errc::timed_out), "the tunnel is gone");
                    }
                    if (throws) {
                        throw LibraryError(kind, "the tunnel is gone");
                    }
                    reply.fail(kind, "the tunnel is gone");
                }
            };
            const auto says = [](const Error& failed) {
                return (failed.message() + failed.detail()).find("the tunnel is gone") !=
                    std::string::npos;
            };
            for (const auto& row : rows("transport_that_says_its_error")) {
                const ErrorKind kind = kinds.at(row.at(0));
                const bool platform = row.size() > 1 && row.at(1) == "platform";
                Connected on([kind, platform](std::span<const std::uint8_t>) -> Bytes {
                    if (platform) {
                        throw std::system_error(
                            std::make_error_code(std::errc::timed_out), "the tunnel is gone");
                    }
                    throw LibraryError(kind, "the tunnel is gone");
                });
                KMIP_CHECK(says(error_of<Error>([&] { (void)on.client.discover_versions({}); }, kind)));
                for (const bool throws : {false, true}) {
                    auto transport = std::make_unique<Gone>();
                    transport->kind = kind;
                    transport->throws = throws;
                    transport->platform = platform;
                    auto pool = AsyncPool::over(std::move(transport), Version::V2_1);
                    KMIP_CHECK(says(error_of<Error>(
                        [&] { (void)pool.send(DiscoverVersionsRequest{}).get(); }, kind)));
                }
            }
        }},
        {"common_answers_of_a_handler", [] {
            for (const auto& row : rows("answers_of_a_handler")) {
                const std::string& word = row.at(0);
                int calls = 0;
                // Refuses, or gives the answer an extension with a tag of KMIP.
                const auto refuses = [&](ResponseInfo& info) {
                    ++calls;
                    if (word == "refuses" || (word == "once" && calls > 1)) {
                        throw Refusal(spec::ResultReason::PermissionDenied, "not now");
                    }
                    if (word == "kmip-tag") {
                        info.extensions = {Item::text(Tag::ApplicationNamespace, "ns")};
                    }
                };
                Handler handler{};
                handler.on_put = [&](const PutRequest&) { ++calls; };
                handler.on_query = [&](const QueryRequest&, Version, QueryResponse& answer) {
                    refuses(answer.info);
                    if (word == "other") {
                        answer.vendor_identification = "Example";
                    } else if (word == "namespaces") {
                        answer.application_namespaces = {"ns"};
                    } else if (word == "defaults") {
                        answer.defaults_information = Item::structure(Tag::DefaultsInformation);
                    } else if (word == "masks") {
                        answer.protection_storage_masks = {static_cast<spec::ProtectionStorageMask>(1)};
                    } else if (word == "credentials") {
                        answer.credential_information = Item::structure(
                            Tag::CredentialInformation,
                            {Item::enumeration(Tag::CredentialType, std::uint32_t{1})});
                    }
                };
                handler.on_discover_versions =
                    [&](const DiscoverVersionsRequest&, Version, DiscoverVersionsResponse& answer) {
                        refuses(answer.info);
                        if (word == "other") {
                            answer.protocol_versions = {answer.protocol_versions.at(1)};
                        } else if (word == "stranger") {
                            answer.protocol_versions = {Item::structure(
                                Tag::ProtocolVersion,
                                {Item::integer(Tag::ProtocolVersionMajor, 3),
                                    Item::integer(Tag::ProtocolVersionMinor, 0)})};
                        }
                    };
                handler.on_set_endpoint_role =
                    [&](const SetEndpointRoleRequest&, Version, SetEndpointRoleResponse& answer) {
                        refuses(answer.info);
                        if (word == "other") {
                            answer.endpoint_role = spec::EndpointRole::Server;
                        } else if (word == "unknown") {
                            answer.endpoint_role = static_cast<spec::EndpointRole>(0x80000001);
                        }
                    };
                RespondOptions options{};
                options.time_stamp = std::chrono::system_clock::from_time_t(1'700'000'000);
                const auto [response, role] = respond(handler, unhex_bytes(row.at(1)), options);
                KMIP_CHECK(response == unhex_bytes(row.at(2)));
                KMIP_CHECK(
                    role
                    == (row.at(3) == "client" ? spec::EndpointRole::Client
                                              : spec::EndpointRole::Server));
                KMIP_CHECK_EQ(std::to_string(calls), row.at(4));
            }
        }},
        {"common_respond_to_so_many_items", [] {
            for (const auto& row : rows("respond_to_so_many_items")) {
                for (const std::size_t most : {std::size_t{2}, std::size_t{0}}) {
                    RespondOptions options{};
                    options.max_message_items = most;
                    const auto answer = respond(Handler{}, unhex_bytes(row.at(0)), options).response;
                    const std::string text = Item::decode(Encoding::Ttlv, answer).describe();
                    KMIP_CHECK_EQ(text.find("item limit") != std::string::npos, most == 2);
                    KMIP_CHECK_EQ(text.find("OperationFailed") != std::string::npos, most == 2);
                }
            }
        }},
        {"common_probe_with_a_connection_for_each_request", [] {
            ProbeOptions options{};
            options.connection.host = "127.0.0.1";
            options.connection.connection = ConnectionMode::PerRequest;
            options.tls_port = 1;
            options.https_port = 1;
            KMIP_CHECK(Probe::run(options).exit == ProbeExit::Failed);
            options.connection.mask_names = MaskNames::Number;
            const auto refused = error_of([&] { (void)Probe::run(options); });
            KMIP_CHECK(std::string(refused.what()).find("mask_names") != std::string::npos);
        }},
        {"common_retry_without_a_wait", [] {
            std::atomic<int> retries{0};
            ClientOptions options = nobody();
            RetryPolicy retry{};
            retry.attempts = 3;
            retry.delay = std::chrono::minutes(1);
            retry.max_delay = std::chrono::milliseconds(0);
            options.connect_retry = retry;
            options.trace = [&](const TraceEvent& event) { retries += event.kind == EventKind::Retrying ? 1 : 0; };
            const auto started = std::chrono::steady_clock::now();
            (void)error_of<ConnectionError>([&] { (void)Client::connect(options); }, ErrorKind::Connection);
            KMIP_CHECK_EQ(retries.load(), 3);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(30));
            retry = RetryPolicy{};
            retry.attempts = 0;
            retry.delay = std::chrono::milliseconds(0);
            retry.backoff = 2;
            retry.max_delay = std::chrono::seconds(30);
            options.connect_retry = retry;
            (void)error_of<ConnectionError>([&] { (void)Client::connect(options); }, ErrorKind::Connection);
            KMIP_CHECK_EQ(retries.load(), 3);
        }},
        {"common_tls_suite_that_openssl_does_not_have", [] {
            const std::string good = "TLS_AES_256_GCM_SHA384";
            ClientOptions options{};
            options.cipher_suites = good + ":TLS_AES_256_GCM_SHA348";
            const auto refused =
                error_of<ConfigurationError>([&] { options.check_tls(); }, ErrorKind::Configuration);
            KMIP_CHECK_EQ(refused.values()->setting, std::string("cipher_suites"));
            KMIP_CHECK(std::string(refused.what()).find("TLS_AES_256_GCM_SHA348") != std::string::npos);
            options.cipher_suites = good;
            options.check_tls();
        }},
        {"common_nobody_listens", [] {
            const auto failed = error_of<ConnectionError>(
                [] { (void)Client::connect(nobody()); }, ErrorKind::Connection);
            KMIP_CHECK(failed.nothing_was_sent());
        }},
        {"common_error_with_a_long_identifier", [] {
            for (const auto& row : rows("error_with_a_long_identifier")) {
                const std::string whole(std::stoul(row[0]), 'k');
                Connected on([&](std::span<const std::uint8_t>) { return unhex_bytes(row[1]); });
                const auto failed = error_of<InvalidResponseError>(
                    [&] { (void)on.client.destroy("key").send(); }, ErrorKind::InvalidResponse);
                KMIP_CHECK_EQ(failed.values().value().answered_identifier, whole);
                const auto says = [&](const std::string& words) {
                    return failed.message().find(words) != std::string::npos;
                };
                KMIP_CHECK(says(std::string(128, 'k')) && !says(std::string(129, 'k')));
                KMIP_CHECK_EQ(says("of 300 characters"), whole.size() > 128);
            }
        }},

        {"common_unread_answer_says_its_encoding", [] {
            struct NoKmip : CustomTransport {
                Bytes exchange(std::span<const std::uint8_t>) override { return {'{', '}'}; }
                [[nodiscard]] Encoding encoding() const override { return Encoding::Json; }
            };
            auto client = Client::over(std::make_unique<NoKmip>(), Version::V2_1);
            for (const std::int64_t kept : {0, 1}) {
                CallOptions call{};
                call.keep_unread_answer = kept;
                const auto unread = error_of<InvalidResponseError>(
                    [&] { (void)client.send(DiscoverVersionsRequest{}, call); }, ErrorKind::InvalidResponse);
                KMIP_CHECK(unread.unread_encoding() == Encoding::Json);
                KMIP_CHECK_EQ(unread.unread_answer().has_value(), kept > 0);
            }
            for (const std::int64_t kept : {1, 0}) {
                Settings settings{};
                settings.keep_unread_answer = kept;
                client.set_settings(settings);
                settings = client.settings();
                KMIP_CHECK(settings.keep_unread_answer == kept);
                client.set_settings(settings);
            }
            const auto failed = error_of<ConnectionError>(
                [] { (void)Client::connect(nobody()); }, ErrorKind::Connection);
            KMIP_CHECK(!failed.unread_encoding().has_value());
        }},
        {"common_refusal_says_how_it_was_sent", [] {
            struct RefusesInJson : CustomTransport {
                Bytes exchange(std::span<const std::uint8_t>) override {
                    return unhex_bytes(rows("refusal_says_how_it_was_sent").at(0)[0]);
                }
                [[nodiscard]] Encoding encoding() const override { return Encoding::Json; }
            };
            auto client = Client::over(std::make_unique<RefusesInJson>(), Version::V2_1);
            GetRequest request{};
            request.unique_identifier = Id::of("nothing");
            CallOptions call{};
            call.mask_names = MaskNames::Number;
            const auto refused =
                error_of<ServerError>([&] { (void)client.send(request, call); }, ErrorKind::Server);
            const Sent& sent = refused.sent().value();
            KMIP_CHECK(sent.operation == spec::Operation::Get);
            KMIP_CHECK(sent.encoding == Encoding::Json);
            Settings expected{};
            expected.mask_names = MaskNames::Number;
            KMIP_CHECK(sent.settings == expected);
            KMIP_CHECK(!sent.profile.has_value());
            const auto failed = error_of<ConnectionError>(
                [] { (void)Client::connect(nobody()); }, ErrorKind::Connection);
            KMIP_CHECK(!failed.sent().has_value());
        }},
        {"common_tls_details_of_one_connection", [] {
            struct Renewed : CustomTransport {
                mutable int asked{0};
                Bytes exchange(std::span<const std::uint8_t>) override {
                    throw std::runtime_error("nothing is sent");
                }
                [[nodiscard]] std::optional<TlsDetails> tls_details() const override {
                    return ++asked == 1 ? TlsDetails{"TLSv1.2", "one", "one"} : TlsDetails{"TLSv1.3", "two", "two"};
                }
            };
            const auto client = Client::over(std::make_unique<Renewed>(), Version::V2_1);
            for (const auto& [version, of] : {std::pair{"TLSv1.2", "one"}, std::pair{"TLSv1.3", "two"}}) {
                const auto details = client.tls_details().value();
                KMIP_CHECK(details.version == version && details.cipher_suite == of && details.group == of);
            }
        }},

        // Batches.
        {"common_batch_answer_that_cannot_be_read", [] {
            const auto operation = [](std::uint8_t type) {
                return Bytes{0x42, 0, 0x5C, type, 0, 0, 0, 4, 0, 0, 0,
                    static_cast<std::uint8_t>(spec::Operation::DiscoverVersions)};
            };
            Connected on([&](std::span<const std::uint8_t> request) {
                Bytes reply = answered(request);
                // Each Operation of the answer of Query comes after the two of the batch items.
                const Bytes from = operation(5);
                const Bytes to = operation(2);
                const auto found = std::search(reply.begin(), reply.end(), from.begin(), from.end());
                if (found != reply.end()) {
                    std::copy(to.begin(), to.end(), found);
                }
                return reply;
            });
            Batch batch = on.client.batch();
            const auto asked = batch.add(query_operations());
            const auto versions = batch.add(DiscoverVersionsRequest{});
            const BatchResults results = batch.send();
            (void)error_of<InvalidResponseError>(
                [&] { (void)results.get(asked); }, ErrorKind::InvalidResponse);
            KMIP_CHECK(results.payload(asked).child(Tag::Operation) != nullptr);
            (void)results.get(versions);
        }},
        {"common_batch_with_the_request_as_it_was_added", [] {
            Connected on;
            Batch batch = on.client.batch();
            DestroyRequest request = destroy("first");
            (void)batch.add(request);
            request.unique_identifier = Id::of("second");
            (void)batch.add(request);
            (void)batch.send();
            KMIP_CHECK((on.identifiers() == std::vector<std::optional<std::string>>{"first", "second"}));
        }},
        {"common_batch_with_the_receipt_of_another", [] {
            Connected on;
            Batch one = on.client.batch();
            Batch other = on.client.batch();
            const auto receipt = one.add(DiscoverVersionsRequest{});
            (void)other.add(DiscoverVersionsRequest{});
            (void)one.send();
            const BatchResults results = other.send();
            (void)error_of([&] { (void)results.get(receipt); });
        }},
        {"common_batch_is_sent_once", [] {
            Connected on;
            Batch batch = on.client.batch();
            const auto receipt = batch.add(DiscoverVersionsRequest{});
            (void)batch.send();
            fails([&] { (void)batch.send(); });
            fails([&] { batch.extensions(receipt, {}); });
            KMIP_CHECK_EQ(on.sent->size(), 1u);
        }},
        {"common_batch_setting_taken_back", [] {
            Connected on;
            Batch batch = on.client.batch();
            CallOptions call;
            call.client_correlation_value = "first";
            batch.error_continuation(spec::BatchErrorContinuationOption::Continue).call_options(call).any_order();
            (void)batch.add(destroy("a-key"));
            on.client.set_request_hook([](const Item&) { return Verdict::refuse("not now"); });
            const auto refused = error_of<RefusedError>([&] { (void)batch.send(); }, ErrorKind::Refused);
            KMIP_CHECK(refused.nothing_was_sent() && on.sent->empty());
            on.client.set_request_hook(nullptr);
            (void)batch.clear_settings().send();
            const Item* header = on.sent->at(0).child(Tag::RequestHeader);
            KMIP_CHECK(header->child(Tag::ClientCorrelationValue) == nullptr);
            KMIP_CHECK(header->child(Tag::BatchErrorContinuationOption) == nullptr);
            KMIP_CHECK(header->child(Tag::BatchOrderOption) == nullptr);
        }},
        {"common_batch_that_is_empty", [] {
            Connected on;
            Batch batch = on.client.batch();
            fails([&] { (void)batch.send(); });
            KMIP_CHECK(on.sent->empty());
        }},

        // Pools.
        {"common_pool_of_size_zero", [] {
            (void)error_of([] { (void)Pool::open(nobody(), 0); });
            (void)error_of([] { (void)AsyncPool::open(nobody(), 0); });
        }},
        {"common_pool_counts_after_closing", [] {
            struct Unused : AsyncTransport {
                void exchange(std::span<const std::uint8_t>, AsyncReply) override {
                    throw std::runtime_error("nothing is asked");
                }
            };
            Pool pool = Pool::open(nobody(), 3);
            AsyncPool other = AsyncPool::over(std::make_unique<Unused>(), Version::V2_1);
            KMIP_CHECK(pool.size() == 3 && other.size() == 1);
            pool.close();
            other.close();
            KMIP_CHECK(pool.size() == 3 && pool.idle() == 0 && pool.in_use() == 0);
            KMIP_CHECK(other.size() == 1 && other.idle() == 0 && other.in_use() == 0 && other.in_flight() == 0);
        }},
        {"common_credentials_in_their_order", [] {
            types::CredentialDevice device{};
            device.device_serial_number = "serial-1";
            ClientOptions options = nobody();
            options.username = "ana";
            options.credentials.push_back(device.to_item());
            GetRequest request{};
            request.unique_identifier = Id::of("a-key");
            const std::string shown = Pool::open(options, 1).preview_request(request);
            const auto user = shown.find("UsernameAndPassword");
            const auto of = shown.find("Device");
            KMIP_CHECK(user != std::string::npos && of != std::string::npos && user < of);
        }},
        {"common_pool_checks_without_a_connection", [] {
            const Pool pool = Pool::open(nobody(), 1);
            GetRequest request{};
            request.unique_identifier = Id::of("a-key");
            pool.validate_request(request);
            KMIP_CHECK(pool.preview_request(request).find("a-key") != std::string::npos);
            KMIP_CHECK_EQ(pool.in_use() + pool.idle(), 0u);
        }},
        {"common_async_pool_says_its_version", [] {
            struct Counts : AsyncTransport {
                std::shared_ptr<std::atomic<int>> asked;
                void exchange(std::span<const std::uint8_t>, AsyncReply) override {
                    ++*asked;
                    throw std::runtime_error("nothing is asked");
                }
            };
            auto transport = std::make_unique<Counts>();
            const auto asked = std::make_shared<std::atomic<int>>(0);
            transport->asked = asked;
            {
                const AsyncPool pool = AsyncPool::over(std::move(transport), Version::V2_0);
                KMIP_CHECK(pool.version() == Version::V2_0);
            }
            KMIP_CHECK_EQ(asked->load(), 0);
        }},

        {"common_async_pool_closed_at_once", [] {
            for (const bool waits : {false, true}) {
                const auto told = std::make_shared<Told>();
                auto pool = AsyncPool::over(std::make_unique<Tunnel>(told), Version::V2_1);
                auto first = pool.send(DiscoverVersionsRequest{});
                told->wait_asked(1);
                auto second = pool.send(DiscoverVersionsRequest{});
                std::future<void> closed;
                if (waits) {
                    closed = std::async(std::launch::async, [&] { pool.close(); });
                    while (pool.is_open()) {
                        std::this_thread::yield();
                    }
                } else {
                    pool.close_now();
                    const auto refused = error_of<ConfigurationError>(
                        [&] { (void)second.get(); }, ErrorKind::Configuration);
                    KMIP_CHECK(refused.nothing_was_sent());
                }
                KMIP_CHECK(!pool.is_open());
                fails([&] { (void)pool.send(DiscoverVersionsRequest{}).get(); });
                KMIP_CHECK(first.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout);
                KMIP_CHECK(!waits || closed.wait_for(std::chrono::seconds(0)) == std::future_status::timeout);
                if (!waits) {
                    // Its end does not wait either: the request is still under way.
                    const AsyncPool gone = std::move(pool);
                }
                told->answer();
                (void)first.get();
                if (waits) {
                    (void)second.get();
                    closed.get();
                }
            }
            auto pool = AsyncPool::over(
                std::make_unique<Tunnel>(std::make_shared<Told>()), Version::V2_1);
            auto client = pool.acquire().get();
            pool.close_now();
            KMIP_CHECK(!client.is_open());
            try {
                (void)client.send(DiscoverVersionsRequest{}).get();
                KMIP_CHECK(false);
            } catch (const ClosedError&) {
            }
        }},
        {"common_async_pool_closed_by_its_hook", [] {
            const auto over = [] {
                return AsyncPool::over(
                    std::make_unique<Tunnel>(std::make_shared<Told>()), Version::V2_1);
            };
            auto own = over();
            own.set_request_hook([&](const Item&) {
                own.close_now();
                return Verdict::send();
            });
            own.validate_request(DiscoverVersionsRequest{});
            KMIP_CHECK(!own.is_open());
            own.close();
            for (const bool lent : {false, true}) {
                auto pool = over();
                std::optional<AsyncClient> client;
                if (lent) {
                    client = pool.acquire().get();
                }
                AsyncPool& on = lent ? *client : pool;
                std::promise<void> asked, told;
                on.set_request_hook([&](const Item&) {
                    asked.set_value();
                    told.get_future().wait();
                    return Verdict::send();
                });
                auto check = std::async(std::launch::async,
                    [&] { on.validate_request(DiscoverVersionsRequest{}); });
                asked.get_future().wait();
                auto closed = std::async(std::launch::async, [&] { pool.close_now(); });
                const bool at_once =
                    closed.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
                KMIP_CHECK(at_once && !pool.is_open() && !on.is_open());
                told.set_value();
                check.get();
                closed.get();
                pool.close();
            }
        }},
        {"common_async_transport_with_a_time_of_its_own", [] {
            const auto told = std::make_shared<Told>();
            auto transport = std::make_unique<Tunnel>(told);
            transport->limit = std::chrono::milliseconds(50);
            auto pool = AsyncPool::over(std::move(transport), Version::V2_1);
            const auto started = std::chrono::steady_clock::now();
            (void)error_of<TimeoutError>(
                [&] { (void)pool.send(DiscoverVersionsRequest{}).get(); }, ErrorKind::Timeout);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(20));
        }},
        {"common_async_transport_with_a_wait_of_its_own", [] {
            const auto told = std::make_shared<Told>();
            auto transport = std::make_unique<Tunnel>(told);
            transport->wait = std::chrono::milliseconds(50);
            auto pool = AsyncPool::over(std::move(transport), Version::V2_1);
            auto first = pool.send(DiscoverVersionsRequest{});
            told->wait_asked(1);
            const auto started = std::chrono::steady_clock::now();
            (void)error_of<PoolTimeoutError>(
                [&] { (void)pool.send(DiscoverVersionsRequest{}).get(); }, ErrorKind::PoolTimeout);
            KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(20));
            told->answer();
            (void)first.get();
        }},
        // The same as common_refusal_in_another_version, with the pool and a client taken from it.
        {"refusal_in_another_version_through_the_async_pool", [] {
            struct Always : AsyncTransport {
                Bytes answer;
                explicit Always(Bytes with) : answer(std::move(with)) {}
                void exchange(std::span<const std::uint8_t>, AsyncReply reply) override { reply.set(answer); }
            };
            for (const auto& row : rows("refusal_in_another_version")) {
                auto pool = AsyncPool::over(std::make_unique<Always>(unhex_bytes(row[1])), Version::V2_1);
                const auto refuses = [&](AsyncPool& one) {
                    Batch batch = one.batch();
                    (void)batch.add(destroy("key"));
                    const std::vector<std::function<void()>> asks{[&] { (void)one.send(destroy("key")).get(); },
                        [&] { (void)batch.send_async().get(); }};
                    for (const auto& ask : asks) {
                        if (row[0] == "done") {
                            (void)error_of<InvalidResponseError>(ask, ErrorKind::InvalidResponse);
                            continue;
                        }
                        const auto refused = error_of<ServerError>(ask, ErrorKind::Server);
                        KMIP_CHECK(refused.result_reason() == spec::ResultReason::InvalidMessage);
                        KMIP_CHECK_EQ(refused.result_message(), std::string("it cannot be read"));
                        KMIP_CHECK(std::string(refused.what()).find("KMIP 1.4") != std::string::npos);
                    }
                };
                refuses(pool);
                // The one connection of the pool: nothing else is asked of the pool while it is out.
                AsyncClient client = pool.acquire().get();
                refuses(client);
            }
        }},
        {"common_trace_of_a_cancelled_call", [] {
            const auto told = std::make_shared<Told>();
            std::vector<bool> unsent;
            bool only_cancelled = true;
            {
                auto pool = AsyncPool::over(std::make_unique<Tunnel>(told), Version::V2_1);
                pool.set_trace([&](const TraceEvent& event) {
                    if (event.kind == EventKind::Call) {
                        only_cancelled = only_cancelled && event.error_kind == ErrorKind::Cancelled;
                        unsent.push_back(event.nothing_was_sent);
                    }
                });
                std::stop_source in_hook;
                // Once the call has the token: stopped before, it is a request that is sent.
                std::promise<void> given;
                pool.set_request_hook([&](const Item&) {
                    given.get_future().wait();
                    in_hook.request_stop();
                    return Verdict::send();
                });
                auto judged = pool.send(DiscoverVersionsRequest{}, {}, in_hook.get_token());
                given.set_value();
                fails([&] { (void)judged.get(); });
                pool.set_request_hook({});
                std::stop_source under_way;
                auto request = pool.send(DiscoverVersionsRequest{}, {}, under_way.get_token());
                told->wait_asked(1);
                under_way.request_stop();
                fails([&] { (void)request.get(); });
            }
            KMIP_CHECK(only_cancelled);
            KMIP_CHECK(unsent == (std::vector<bool>{true, false}));
        }},

        {"common_shortcut_of_each_operation", [] {
            for (const auto& row : rows("shortcut_of_each_operation")) {
                const auto bytes = unhex_bytes(row.at(1));
                const Item payload = Item::decode(Encoding::Ttlv, bytes);
                const auto child = [&](Tag tag) { return *payload.child(tag); };
                Connected on(answered, Version::V3_0);
                Client& client = on.client;
                const Bytes abc{'a', 'b', 'c'};
                const std::map<std::string, std::function<void()>> starts{
                    {"hash", [&] { (void)client.hash(child(Tag::CryptographicParameters), abc).send(); }},
                    {"check", [&] { (void)client.check("k").send(); }},
                    {"encapsulate", [&] { (void)client.encapsulate(Id::of("k")).send(); }},
                    {"derive_key", [&] {
                         (void)client.derive_key(spec::ObjectType::SecretData, "k",
                             spec::DerivationMethod::HMAC, child(Tag::DerivationParameters)).send();
                     }},
                    {"import", [&] { (void)client.import_object("k", child(Tag::Certificate)).send(); }},
                    {"put", [&] { (void)client.put("k", child(Tag::Certificate)).send(); }},
                    {"create_split_key", [&] {
                         (void)client.create_split_key(3, 2, spec::SplitKeyMethod::XOR).send();
                     }},
                    {"query", [&] {
                         (void)client.query(std::vector{spec::QueryFunction::QueryOperations}).send();
                     }},
                    {"adjust_attribute", [&] {
                         (void)client.adjust_attribute(
                             "k", Tag::UsageLimitsCount, spec::AdjustmentType::Increment).send();
                     }},
                    {"interop", [&] { (void)client.interop(spec::InteropFunction::Begin, "m1").send(); }},
                    {"get_usage_allocation", [&] { (void)client.get_usage_allocation("k", 5).send(); }},
                    {"ping", [&] { (void)client.ping().send(); }},
                };
                try {
                    starts.at(row.at(0))();
                } catch (const ServerError&) {
                    // What is sent is what matters: some have no answer here.
                }
                const Item* sent = on.sent->at(0).child(Tag::BatchItem)->child(Tag::RequestPayload);
                KMIP_CHECK_EQ(hex(sent->encode(Encoding::Ttlv)), row.at(1));
            }
            // What is between braces is the request, as it was before there were shortcuts.
            Connected on;
            KMIP_CHECK(on.client.check("k")
                           .with([](CheckRequest& request) { request.usage_limits_count = 1; })
                           .request()
                           .usage_limits_count == 1);
            (void)on.client.discover_versions({});
            (void)on.client.query({});
        }},

        // The envelope.
        {"common_envelope_time_that_is_negative", [] {
            Envelope envelope("a-key");
            (void)error_of([&] { envelope.reuse_data_key(1, std::chrono::seconds(-1)); });
            (void)error_of([&] { envelope.cache_data_keys(1, std::chrono::seconds(-1)); });
        }},
        {"common_envelope_limits", [] {
            const std::map<std::string, std::uint64_t> limits{
                {"segment_size", Envelope::default_segment_size},
                {"min_segment_size", Envelope::min_segment_size},
                {"max_segment_size", Envelope::max_segment_size},
                {"reuse_bytes", Envelope::default_reuse_bytes},
                {"max_reuse_messages", Envelope::max_reuse_messages},
                {"max_reuse_bytes", Envelope::max_reuse_bytes},
            };
            for (const auto& row : rows("envelope_limits")) {
                KMIP_CHECK_EQ(std::to_string(limits.at(row[0])), row[1]);
            }
            KMIP_CHECK_EQ(Envelope("a-key").key().text, std::string("a-key"));
        }},

        // The attributes of the keys of tapes.
        {"common_tape_key_attributes", [] {
            for (const auto& row : rows("tape_key_attributes")) {
                const TapeFormat format = tape_format(row[0]);
                const Bytes u = unhex_bytes(row[1]);
                const Bytes a = unhex_bytes(row[2]);
                const Item name = Item::structure(Tag::AlternativeName,
                    {Item::text(Tag::AlternativeNameValue, unhex(row[3])),
                        Item::enumeration(Tag::AlternativeNameType,
                            spec::AlternativeNameType::UninterpretedTextString)});
                const Item key = Item::structure(Tag::ApplicationSpecificInformation,
                    {Item::text(Tag::ApplicationNamespace, row[4]), Item::text(Tag::ApplicationData, row[5])});
                KMIP_CHECK_EQ(Tape::key_identifier(format, u, a), row[5]);
                const Attributes located = Tape::attributes_to_locate(format, u, a);
                KMIP_CHECK(located.size() == 1 && located.at(0) == key);
                const Attributes created = Tape::attributes_to_create(format, u, a, unhex(row[3]));
                KMIP_CHECK(created.size() == 2 && created.at(0) == name && created.at(1) == key);
            }
        }},
        {"common_tape_key_refused", [] {
            const auto refused = [](const auto& call, const std::string& words) {
                const auto error = error_of<InvalidArgumentError>(call);
                KMIP_CHECK(std::string(error.what()).find(words) != std::string::npos);
            };
            for (const auto& row : rows("tape_key_refused")) {
                const TapeFormat format = tape_format(row[0]);
                const Bytes u(std::stoul(row[1]), 171);
                const Bytes a(std::stoul(row[2]), 171);
                if (row[3].find_first_not_of("0123456789") == std::string::npos) {
                    KMIP_CHECK_EQ(Tape::key_identifier(format, u, a).size(), std::stoul(row[3]));
                    KMIP_CHECK_EQ(Tape::attributes_to_create(format, u, a, "XXA012A1").size(), std::size_t{2});
                    KMIP_CHECK_EQ(Tape::attributes_to_locate(format, u, a).size(), std::size_t{1});
                    continue;
                }
                std::string words = row[3];
                std::replace(words.begin(), words.end(), '_', ' ');
                refused([&] { (void)Tape::key_identifier(format, u, a); }, words);
                refused([&] { (void)Tape::attributes_to_create(format, u, a, "XXA012A1"); }, words);
                refused([&] { (void)Tape::attributes_to_locate(format, u, a); }, words);
            }
            const Bytes one{1};
            refused([&] { (void)Tape::attributes_to_create(TapeFormat::Lto4, one, one, ""); },
                "the barcode of the tape is empty");
        }},
    });
}
