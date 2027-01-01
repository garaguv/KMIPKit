// Every operation, with every field: each request is built from
// crates/kmipkit-ffi/tests/operations.txt, sent to a server that compares it with the bytes Rust
// writes, and its answer read field by field.

#include <algorithm>
#include <chrono>
#include <map>

#include "cases.hpp"
#include "operations_fields.hpp"
#include "samples.hpp"

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

/// The fields a version has, those it refuses with what the error says, and why it refuses the
/// operation.
struct Payload {
    std::vector<Line> lines;
    std::vector<std::pair<Line, std::string>> without;
    std::string refused;
    std::string payload;
};

/// The requests and the responses of a version, by operation.
struct List {
    std::map<std::string, Payload> requests;
    std::map<std::string, Payload> responses;
};

constexpr std::pair<Version, std::string_view> versions[] = {
    {Version::V2_0, "2.0"}, {Version::V2_1, "2.1"}, {Version::V3_0, "3.0"}};

List list_of(std::string_view version) {
    std::ifstream in("crates/kmipkit-ffi/tests/operations.txt", std::ios::binary);
    List list;
    Payload other;
    Payload* last = &other;
    bool without = false;
    for (std::string text; std::getline(in, text);) {
        if (!text.empty() && text.back() == '\r') {
            text.pop_back();
        }
        if (text.empty() || text.starts_with('#')) {
            continue;
        }
        if (text.starts_with("= ")) {
            last->payload = text.substr(2);
            continue;
        }
        if (text.starts_with('[')) {
            std::istringstream words(text.substr(1, text.size() - 2));
            std::string operation;
            std::string what;
            words >> operation >> what;
            last = &other;
            for (std::string each; words >> each;) {
                if (each == version) {
                    last = &(what == "request" ? list.requests : list.responses)[operation];
                }
            }
        } else if (text.starts_with("refused: ")) {
            (without ? last->without.back().second : last->refused) = text.substr(9);
            without = false;
        } else {
            without = text.starts_with("without ");
            text.erase(0, without ? 8 : 0);
            const auto kind = text.find(' ') + 1;
            const auto value = text.find(' ', kind) + 1;
            Line line{text.substr(0, kind - 1), text.substr(kind, value - 1 - kind),
                text.substr(value)};
            if (without) {
                last->without.emplace_back(std::move(line), "");
            } else {
                last->lines.push_back(std::move(line));
            }
        }
    }
    KMIP_CHECK_EQ(list.requests.size(), 66u);
    KMIP_CHECK(list.responses.size() >= 50);
    return list;
}

template <typename Request>
void fill(Request& request, const std::vector<Line>& lines) {
    std::size_t set = 0;
    each_field(request, [&](std::string_view field, auto& into) {
        for (const Line& line : lines) {
            if (line.field == field) {
                put(into, line.kind, line.value);
                ++set;
            }
        }
    });
    KMIP_CHECK_EQ(set, lines.size());
}

/// Whether what may be secret in a field is gone.
template <typename T>
bool is_wiped(const T& value) {
    if constexpr (Inside<T>::optional) {
        return !value.has_value() || is_wiped(*value);
    } else if constexpr (Inside<T>::list) {
        return std::ranges::all_of(value, [](const auto& each) { return is_wiped(each); });
    } else if constexpr (std::is_same_v<T, Secret>) {
        return value.span().empty();
    } else if constexpr (std::is_same_v<T, OperationData>) {
        return is_wiped(value.bytes);
    } else if constexpr (std::is_same_v<T, Attributes>) {
        bool all = true;
        for (std::size_t at = 0; at < value.size(); ++at) {
            all = all && is_wiped(value.at(at));
        }
        return all;
    } else if constexpr (std::is_same_v<T, Item>) {
        // Its text and its bytes; a number is not taken for a secret.
        const auto bytes = value.as_bytes();
        const auto text = value.as_text();
        return (!bytes || bytes->empty()) && (!text || text->empty()) &&
            std::ranges::all_of(value.children(), [](const Item& each) { return is_wiped(each); });
    } else {
        return true;
    }
}

/// Wipes a request or an answer, and looks at every field.
template <typename T>
void wipes(T value) {
    value.wipe();
    each_field(value, [](std::string_view field, const auto& left) {
        if (!is_wiped(left)) {
            throw AssertionFailed("not wiped: " + std::string(field));
        }
    });
}

/// Looks at every field of an answer.
template <typename Response>
void check(const Payload& sample, Response response) {
    std::size_t fields = 0;
    each_field(response, [&](std::string_view field, auto& value) {
        ++fields;
        std::remove_cvref_t<decltype(value)> expected{};
        for (const Line& line : sample.lines) {
            if (line.field == field) {
                put(expected, line.kind, line.value);
            }
        }
        if (!same(value, expected)) {
            throw AssertionFailed("read otherwise: " + std::string(field));
        }
    });
    KMIP_CHECK_EQ(fields, sample.lines.size() + sample.without.size());
    KMIP_CHECK_EQ(response.info.extensions.size(), 1u);
    KMIP_CHECK(response.info.extensions[0] == Item::integer(static_cast<Tag>(0x540001), 7));
    KMIP_CHECK(response.info.raw_ttlv.size() + response.info.raw_json.size() + response.info.raw_xml.size() > 0);
    wipes(response);
    response.wipe();
    KMIP_CHECK(is_wiped(response.info.raw_ttlv) && is_wiped(response.info.raw_json) && is_wiped(response.info.raw_xml));
}

ClientOptions options_of(TestServer& server, Version version) {
    const auto port = server.ask_server("operations").substr(std::string_view("operations ").size());
    ClientOptions options = server.tls_options(static_cast<std::uint16_t>(std::stoul(port)));
    options.version = version;
    return options;
}

/// Gives the request that a shortcut started the fields that it leaves empty.
template <typename Request>
void complete(Request& request, const std::vector<Line>& lines) {
    each_field(request, [&](std::string_view field, auto& into) {
        const std::remove_cvref_t<decltype(into)> nothing{};
        for (const Line& line : lines) {
            if (line.field == field && same(into, nothing)) {
                put(into, line.kind, line.value);
            }
        }
    });
}

/// Calls `use` with the request of each operation that the version has, what calls its method,
/// what adds it to a batch, its shortcut and what its answer has.
template <typename Use>
void with_requests(const List& list, Use&& use) {
    for (const auto& [name, response] : list.responses) {
        try {
            with_operation(name, [&, &name = name, &response = response](auto request, auto call, auto add, auto start) {
                fill(request, list.requests.at(name).lines);
                use(request, call, add, start, response);
            });
        } catch (const std::exception& failed) {
            throw AssertionFailed(name + ": " + failed.what());
        }
    }
}

void operations_in_every_form() {
    auto server = TestServer::start();
    for (const auto& [version, number] : versions) {
        const auto options = options_of(server, version);
        auto client = Client::connect(options);
        const auto pool = Pool::open(options, 1);
        auto calls = AsyncPool::open(options, 1);
        int shortcuts = 0;
        const List list = list_of(number);
        with_requests(list, [&](const auto& request, auto call, auto add, auto start, const Payload& sample) {
            auto last = request;
            if constexpr (!std::is_null_pointer_v<decltype(start)>) {
                const std::string& name = std::ranges::find_if(list.responses, [&](const auto& each) {
                    return &each.second == &sample;
                })->first;
                const auto rest = [&](auto& started) { complete(started, list.requests.at(name).lines); };
                auto started = start(client, request);
                started.with(rest);
                last = started.request();
                check(sample, started.send());
                check(sample, pool.send(last));
                auto pending = start(calls, request).with(rest).send();
                KMIP_CHECK(pending.wait_for(std::chrono::seconds(30)) == std::future_status::ready);
                check(sample, pending.get());
                ++shortcuts;
            }
            check(sample, call(client, request));
            check(sample, pool.send(request));
            auto pending = call(calls, request);
            KMIP_CHECK(pending.wait_for(std::chrono::seconds(30)) == std::future_status::ready);
            check(sample, pending.get());
            auto batch = client.batch();
            const auto one = add(batch, request);
            const auto other = add(batch, last);
            const auto results = batch.send();
            check(sample, results.get(one));
            check(sample, results.get(other));
            wipes(request);
        });
        KMIP_CHECK(shortcuts > 30);
    }
}

void operations_refused_by_a_version() {
    auto server = TestServer::start();
    int refused = 0;
    for (const auto& [version, number] : versions) {
        auto client = Client::connect(options_of(server, version));
        const List list = list_of(number);
        for (const auto& [name, sample] : list.requests) {
            with_operation(name, [&, &name = name, &sample = sample](auto empty, auto call, auto, auto) {
                const auto is_refused = [&](const std::vector<Line>& lines, const std::string& why) {
                    auto request = empty;
                    fill(request, lines);
                    const auto error = error_of<InvalidRequestError>(
                        [&] { (void)call(client, request); }, ErrorKind::InvalidRequest);
                    if (std::string_view(error.what()).find(why) == std::string_view::npos) {
                        throw AssertionFailed(name + ": " + error.what() + ", and not " + why);
                    }
                    ++refused;
                };
                if (!sample.refused.empty()) {
                    is_refused(sample.lines, sample.refused);
                    return;
                }
                for (const auto& [line, why] : sample.without) {
                    auto lines = sample.lines;
                    lines.push_back(line);
                    is_refused(lines, why);
                }
            });
        }
    }
    KMIP_CHECK(refused > 20);
}

/// Keeps the messages it is given, and answers as a server in memory.
struct Keeps : CustomTransport {
    std::shared_ptr<std::vector<Item>> sent = std::make_shared<std::vector<Item>>();

    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        sent->push_back(Item::decode(Encoding::Ttlv, request));
        return respond(Handler{}, request).response;
    }
};

void operations_without_an_identifier() {
    for (const auto& [version, number] : versions) {
        const List list = list_of(number);
        for (const auto& row : rows("operations_without_an_identifier")) {
            const std::string& name = row.at(0);
            auto lines = list.requests.at(name).lines;
            KMIP_CHECK_EQ(std::erase_if(lines, [](const Line& line) { return line.field == "unique_identifier"; }), 1u);
            auto transport = std::make_unique<Keeps>();
            const auto sent = transport->sent;
            auto client = Client::over(std::move(transport), version);
            with_operation(name, [&](auto request, auto call, auto, auto) {
                fill(request, lines);
                const auto send = [&] { (void)call(client, request); };
                if (version == Version::V3_0) {
                    const auto error = error_of<InvalidRequestError>(send, ErrorKind::InvalidRequest);
                    KMIP_CHECK(std::string_view(error.what()).find("Unique Identifier") != std::string_view::npos);
                    KMIP_CHECK(sent->empty());
                    return;
                }
                // The server in memory has none of them.
                (void)error_of<ServerError>(send, ErrorKind::Server);
                const Item* payload = sent->at(0).child(Tag::BatchItem)->child(Tag::RequestPayload);
                KMIP_CHECK(payload->child(Tag::UniqueIdentifier) == nullptr);
            });
        }
    }
}

void operations_in_json_and_xml() {
    auto server = TestServer::start();
    for (const auto& [version, number] : versions) {
        for (const Encoding encoding : {Encoding::Json, Encoding::Xml}) {
            auto options = options_of(server, version);
            options.encoding = encoding;
            auto client = Client::connect(options);
            with_requests(list_of(number), [&](const auto& request, auto call, auto, auto, const Payload& sample) {
                check(sample, call(client, request));
            });
        }
    }
}

void operations_polled() {
    auto server = TestServer::start();
    for (const auto& [version, number] : versions) {
        auto client = Client::connect(options_of(server, version));
        const List list = list_of(number);
        for (const auto& [name, sample] : list.responses) {
            with_operation(name, [&, &version = version, &name = name, &sample = sample](
                                     auto request, auto, auto, auto) {
                using Response = typename OperationTraits<decltype(request)>::response_type;
                if constexpr (!std::is_same_v<Response, PollResponse>) {
                    PollRequest poll;
                    poll.asynchronous_correlation_value.assign(name.begin(), name.end());
                    check(sample, Response::from_poll(client.poll(poll), version));
                }
            });
        }
    }
}

/// That `made` has the bytes of the list.
template <typename Made>
void is_the_payload(const Payload& sample, const Made& made, Version version) {
    KMIP_CHECK(made.to_item(version) == item_of(sample.payload));
}

void operations_as_items() {
    for (const auto& [version, number] : versions) {
        const List list = list_of(number);
        for (const auto& [name, sample] : list.requests) {
            if (sample.refused.empty()) {
                with_operation(name, [&, &version = version, &sample = sample](
                                         auto request, auto, auto, auto) {
                    using Request = decltype(request);
                    fill(request, sample.lines);
                    is_the_payload(sample, request, version);
                    is_the_payload(
                        sample, Request::from_item(item_of(sample.payload), version), version);
                });
            }
        }
        for (const auto& [name, sample] : list.responses) {
            with_operation(name, [&, &version = version, &sample = sample](
                                     auto request, auto, auto, auto) {
                using Response = typename OperationTraits<decltype(request)>::response_type;
                is_the_payload(
                    sample, Response::from_item(item_of(sample.payload), version), version);
            });
        }
    }
}

/// What the client's make is in test_shortcuts.
void every_shortcut_of_the_asynchronous_pool_makes_the_request_of_the_client() {
    auto server = TestServer::start();
    const auto options = options_of(server, Version::V2_1);
    auto client = Client::connect(options);
    auto pool = AsyncPool::open(options, 1);
    const std::vector<std::uint8_t> data(3);
    const std::vector<std::uint8_t> proof(5);
    const auto bytes = std::span<const std::uint8_t>(data);
    const auto given = OperationData::of(bytes);
    const Item length = Item::integer(Tag::CryptographicLength, 128);
    const Item reference = Item::enumeration(
        Tag::AttributeReference, static_cast<std::uint32_t>(Tag::CryptographicLength));
    const VendorAttributeName vendor{"x.vendor", "tier"};
    const Item key = build<types::SymmetricKey>("SymmetricKey full").to_item();
    // The same call with both.
    const auto alike = [&](auto call) { KMIP_CHECK_EQ(call(client).preview(), call(pool).preview()); };
    alike([&](auto& on) { return on.create(spec::ObjectType::SecretData); });
    alike([&](auto& on) { return on.create_symmetric_key(spec::CryptographicAlgorithm::AES, 192, kmipkit::KeyPurpose::Encrypt); });
    alike([&](auto& on) { return on.create_aes_key(256, kmipkit::KeyPurpose::Encrypt); });
    alike([&](auto& on) { return on.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048, kmipkit::KeyPurpose::Sign); });
    alike([&](auto& on) { return on.register_object(key); });
    alike([&](auto& on) { return on.locate(); });
    // With the text of the identifier, and with an identifier.
    const auto with = [&](const auto& id) {
        alike([&](auto& on) { return on.get(id); });
        alike([&](auto& on) { return on.get_attributes(id); });
        alike([&](auto& on) { return on.activate(id); });
        alike([&](auto& on) { return on.revoke(id, no_longer_used()); });
        alike([&](auto& on) { return on.destroy(id); });
        alike([&](auto& on) { return on.add_attribute(id, length); });
        alike([&](auto& on) { return on.set_attribute(id, length); });
        alike([&](auto& on) { return on.modify_attribute(id, length); });
        alike([&](auto& on) { return on.delete_attribute(id, Tag::CryptographicLength); });
        alike([&](auto& on) { return on.delete_attribute(id, reference); });
        alike([&](auto& on) { return on.delete_attribute(id, vendor); });
        alike([&](auto& on) { return on.re_key(id); });
        alike([&](auto& on) { return on.re_key_key_pair(id); });
        alike([&](auto& on) { return on.certify(id); });
        alike([&](auto& on) { return on.encrypt(id, bytes); });
        alike([&](auto& on) { return on.encrypt(id, given); });
        alike([&](auto& on) { return on.decrypt(id, bytes); });
        alike([&](auto& on) { return on.decrypt(id, given); });
        alike([&](auto& on) { return on.sign(id, bytes); });
        alike([&](auto& on) { return on.sign(id, given); });
        alike([&](auto& on) { return on.signature_verify(id, bytes, proof); });
        alike([&](auto& on) { return on.signature_verify(id, given, proof); });
        alike([&](auto& on) { return on.mac(id, bytes); });
        alike([&](auto& on) { return on.mac(id, given); });
        alike([&](auto& on) { return on.mac_verify(id, bytes, proof); });
        alike([&](auto& on) { return on.mac_verify(id, given, proof); });
    };
    with(std::string_view("a-key"));
    with(Id::of("a-key"));
    // And that of the request itself, for those that test_shortcuts has not.
    const Id id = Id::of("a-key");
    KMIP_CHECK_EQ(client.set_attribute(id, length).preview(),
        client.preview_request(SetAttributeRequest{.unique_identifier = id, .new_attribute = length}));
    KMIP_CHECK_EQ(client.modify_attribute(id, length).preview(),
        client.preview_request(ModifyAttributeRequest{.unique_identifier = id, .new_attribute = length}));
    KMIP_CHECK_EQ(client.re_key_key_pair(id).preview(),
        client.preview_request(ReKeyKeyPairRequest{.private_key_unique_identifier = id}));
}

} // namespace

int main() {
    return run_suite("test_operations", {
        {"common_operations_in_every_form", operations_in_every_form},
        {"common_operations_refused_by_a_version", operations_refused_by_a_version},
        {"common_operations_without_an_identifier", operations_without_an_identifier},
        {"common_operations_in_json_and_xml", operations_in_json_and_xml},
        {"common_operations_polled", operations_polled},
        {"common_operations_as_items", operations_as_items},
        {"every shortcut of the asynchronous pool makes the request of the client",
            every_shortcut_of_the_asynchronous_pool_makes_the_request_of_the_client},
    });
}
