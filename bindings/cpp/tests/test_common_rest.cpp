// More of the common tests (test_common_cases.cpp): the settings in each place that takes them, and
// what a server that says what it saw is needed for. And what no other test of this package calls.
#include "cases.hpp"
#include "test_harness.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include <kmipkit/structures.hpp>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

using Bytes = std::vector<std::uint8_t>;
constexpr const char* kCosmian = "Cosmian KMS";

TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

/// What the server answers to `words`, after its first word.
std::string say(const std::string& words) {
    const std::string line = server().ask_server(words);
    return line.substr(line.find(' ') + 1);
}

std::uint16_t port_of(const std::string& words) {
    return static_cast<std::uint16_t>(std::stoi(say(words)));
}

ClientOptions to(std::uint16_t port) {
    ClientOptions options = server().tls_options(port);
    options.version = Version::V2_1;
    return options;
}

CreateRequest create() {
    CreateRequest request{};
    request.object_type = spec::ObjectType::SymmetricKey;
    request.attributes.cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
        .cryptographic_length(256)
        .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt);
    return request;
}

Item field() {
    return Item::structure(static_cast<Tag>(vendor_tag(kCosmian, "CertificateAttributes")));
}

bool contains(std::string_view text, std::string_view part) {
    return text.find(part) != std::string_view::npos;
}

bool contains(const Bytes& bytes, const Bytes& part) {
    return std::search(bytes.begin(), bytes.end(), part.begin(), part.end()) != bytes.end();
}

std::string text_of(const Bytes& bytes) { return {bytes.begin(), bytes.end()}; }

/// What came of a request, in the words of the lines, or what the server says.
template <typename Ask>
std::string came(Ask&& ask) {
    try {
        ask();
        return "taken";
    } catch (const ServerError& error) {
        KMIP_CHECK(error.origin() == ErrorOrigin::Server);
        return error.result_message();
    } catch (const Error& error) {
        KMIP_CHECK(error.origin() == ErrorOrigin::Library && !error.nothing_was_sent());
        const auto& kept = error.unread_answer();
        if (kept && contains(kept->text(), "hunter2")) {
            KMIP_CHECK(kept->encoding() == Encoding::Json && !kept->truncated());
            return "kept";
        }
        return "refused";
    }
}

/// Says the setting `name` to a structure with a field for each; none if it is empty.
template <typename Told>
Told said(Told to, const std::string& name) {
    if (name == "tag_names") to.tag_names = TagNames::Hexadecimal;
    if (name == "enumeration_names") to.enumeration_names = EnumerationNames::Hexadecimal;
    if (name == "mask_names") to.mask_names = MaskNames::Number;
    if (name == "extension_names") to.extension_names = ExtensionNames::ByName;
    if (name == "json_numbers") to.json_numbers = JsonNumbers::Hexadecimal;
    if (name == "json_date_times") to.json_date_times = JsonDateTimes::Hexadecimal;
    if (name == "structure_types") to.structure_types = StructureTypes::Written;
    if (name == "xml_namespace") to.xml_namespace = XmlNamespace::Written;
    if (name == "text_reading") to.text_reading = TextReading::Strict;
    if (name == "unreadable_attributes") to.unreadable_attributes = UnreadableAttributes::Keep;
    if (name == "identifier_check") to.identifier_check = IdentifierCheck::Off;
    if (name == "keep_unread_answer") to.keep_unread_answer = 4096;
    return to;
}

/// The same, to a call made in parts, with a method for each.
template <typename Call>
void say_to(Call& call, const std::string& name) {
    if (name == "tag_names") call.tag_names(TagNames::Hexadecimal);
    if (name == "enumeration_names") call.enumeration_names(EnumerationNames::Hexadecimal);
    if (name == "mask_names") call.mask_names(MaskNames::Number);
    if (name == "extension_names") call.extension_names(ExtensionNames::ByName);
    if (name == "json_numbers") call.json_numbers(JsonNumbers::Hexadecimal);
    if (name == "json_date_times") call.json_date_times(JsonDateTimes::Hexadecimal);
    if (name == "structure_types") call.structure_types(StructureTypes::Written);
    if (name == "xml_namespace") call.xml_namespace(XmlNamespace::Written);
    if (name == "text_reading") call.text_reading(TextReading::Strict);
    if (name == "unreadable_attributes") call.unreadable_attributes(UnreadableAttributes::Keep);
    if (name == "identifier_check") call.identifier_check(IdentifierCheck::Off);
    if (name == "keep_unread_answer") call.keep_unread_answer(4096);
}

/// The call of one operation: of the Create of the lines, or of the attributes of `fake-1`.
template <typename Open>
auto call_of(Open& open, const CreateRequest& request) {
    auto call = open.create(request.object_type);
    call.attributes(request.attributes).extension(field());
    return call;
}

template <typename Open>
auto call_of(Open& open, const GetAttributesRequest&) {
    return open.get_attributes("fake-1");
}

/// What came of `request` with the setting said in each place that takes it.
template <typename Request>
std::vector<std::string> places(
    const ClientOptions& options, const Request& request, const std::vector<Item>& fields,
    const std::string& name) {
    std::vector<std::string> found;
    const Settings given = said(Settings{}, name);
    CallOptions plain{};
    plain.extensions = fields;
    ClientOptions all = options;
    all.with_settings(given);
    for (const ClientOptions& told : {said(options, name), all}) {
        auto client = Client::connect(told);
        found.push_back(came([&] { (void)client.send(request, plain); }));
    }
    auto client = Client::connect(options);
    auto pool = AsyncPool::open(options, 1);
    CallOptions whole = plain;
    whole.with_settings(given);
    for (const CallOptions& call : {said(plain, name), whole}) {
        found.push_back(came([&] { (void)client.send(request, call); }));
        found.push_back(came([&] { (void)pool.send(request, call).get(); }));
    }
    for (const bool alone : {true, false}) {
        auto now = call_of(client, request);
        auto later = call_of(pool, request);
        if (alone) {
            say_to(now, name);
            say_to(later, name);
        } else {
            now.settings(given);
            later.settings(given);
        }
        found.push_back(came([&] { (void)now.send(); }));
        found.push_back(came([&] { (void)later.send().get(); }));

        auto batch = client.batch();
        auto of_pool = pool.batch();
        for (Batch* each : {&batch, &of_pool}) {
            if (alone) {
                each->call_options(said(CallOptions{}, name));
            } else {
                each->settings(given);
            }
        }
        const auto receipt = batch.add(request);
        batch.extensions(receipt, fields);
        found.push_back(came([&] { (void)batch.send().get(receipt); }));
        const auto other = of_pool.add(request);
        of_pool.extensions(other, fields);
        found.push_back(came([&] { (void)of_pool.send_async().get().get(other); }));
    }
    client.set_settings(given);
    found.push_back(came([&] { (void)client.send(request, plain); }));
    pool.set_settings(given);
    found.push_back(came([&] { (void)pool.send(request, plain).get(); }));
    return found;
}

void settings_in_each_place() {
    CreateRequest dated = create();
    dated.attributes.activation_date(std::int64_t{7});
    GetAttributesRequest about{};
    about.unique_identifier = Id::of("fake-1");
    for (const auto& row : rows("settings_in_each_place")) {
        const bool echo = row.at(2) == "json" || row.at(2) == "xml";
        ClientOptions options = to(echo ? server().echo_port : port_of("watch " + row.at(2)));
        options.encoding = row.at(2) == "xml" ? Encoding::Xml : Encoding::Json;
        options.vendors = {Vendor::of(kCosmian)};
        for (const std::string& name : {row.at(0), std::string()}) {
            const auto all = echo ? places(options, dated, {field()}, name)
                                  : places(options, about, {}, name);
            KMIP_CHECK_EQ(all.size(), std::size_t{16});
            for (std::size_t place = 0; place < all.size(); ++place) {
                const bool there =
                    echo ? contains(all[place], unhex(row.at(3))) : all[place] == row.at(3);
                if (there == name.empty()) {
                    throw AssertionFailed(row.at(0) + " " + row.at(2) + ", place " +
                                          std::to_string(place) + ": " + all[place]);
                }
            }
        }
    }
}

void naming_of_an_item() {
    static const std::map<std::string, bool Naming::*> names{
        {"mask_numbers", &Naming::mask_numbers},
        {"hexadecimal_date_times", &Naming::hexadecimal_date_times},
        {"hexadecimal_tags", &Naming::hexadecimal_tags},
        {"hexadecimal_enumerations", &Naming::hexadecimal_enumerations},
        {"hexadecimal_numbers", &Naming::hexadecimal_numbers},
        {"structure_types", &Naming::structure_types},
        {"xml_namespace", &Naming::xml_namespace},
        {"vendor_names", &Naming::vendor_names},
        {"strict_reading", &Naming::strict_reading},
    };
    for (const auto& row : rows("naming_of_an_item")) {
        const Encoding encoding = row.at(1) == "xml" ? Encoding::Xml : Encoding::Json;
        const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row.at(2)));
        const Bytes text = unhex_bytes(row.at(3));
        Naming naming{};
        naming.*names.at(row.at(0)) = true;
        if (row.at(0) == "vendor_names") {
            naming.vendors = {kCosmian};
        }
        if (row.at(0) == "strict_reading") {
            KMIP_CHECK(came([&] {
                try {
                    (void)Item::decode(encoding, text, &naming);
                } catch (const Error&) {
                    return;
                }
                throw AssertionFailed("it was read");
            }) == "taken");
            KMIP_CHECK(Item::decode(encoding, text) == item);
            continue;
        }
        const Bytes written = item.encode(encoding, &naming);
        if (!contains(written, text)) {
            throw AssertionFailed(row.at(0) + ": " + text_of(written));
        }
        KMIP_CHECK(Item::decode(encoding, written, &naming) == item);
        KMIP_CHECK(!contains(item.encode(encoding), text));
    }
}

void names_of_another_version() {
    for (const auto& row : rows("names_of_another_version")) {
        const Encoding encoding = row.at(0) == "xml" ? Encoding::Xml : Encoding::Json;
        const Item item = Item::decode(Encoding::Ttlv, unhex_bytes(row.at(1)));
        const Bytes written = item.encode(encoding);
        if (!contains(written, unhex_bytes(row.at(2))) || contains(written, unhex_bytes(row.at(3)))) {
            throw AssertionFailed(text_of(written));
        }
        KMIP_CHECK(Item::decode(encoding, written) == item);
    }
}

using Sent = std::shared_ptr<std::vector<Bytes>>;

/// A transport of the program that keeps what it is given, and that of an asynchronous pool.
struct Kept : CustomTransport {
    Sent sent = std::make_shared<std::vector<Bytes>>();
    Bytes exchange(std::span<const std::uint8_t> request) override {
        sent->emplace_back(request.begin(), request.end());
        return respond(Handler{}, request).response;
    }
};

struct KeptLater : AsyncTransport {
    Sent sent = std::make_shared<std::vector<Bytes>>();
    void exchange(std::span<const std::uint8_t> request, AsyncReply reply) override {
        sent->emplace_back(request.begin(), request.end());
        reply.set(respond(Handler{}, request).response);
    }
};

std::pair<Client, Sent> in_memory(Version version = Version::V2_1) {
    auto transport = std::make_unique<Kept>();
    Sent sent = transport->sent;
    return {Client::over(std::move(transport), version), sent};
}

DestroyRequest destroy(Id id) {
    DestroyRequest request{};
    request.unique_identifier = std::move(id);
    return request;
}

void batch_that_may_be_answered_later() {
    const Bytes indicator = unhex_bytes(rows("batch_that_may_be_answered_later").at(0).at(0));
    auto [client, sent] = in_memory();
    for (const bool later : {true, false}) {
        auto batch = client.batch();
        if (later) {
            batch.asynchronous(spec::AsynchronousIndicator::Mandatory);
        }
        (void)batch.add(destroy(Id::of("key")));
        KMIP_CHECK_EQ(batch.send().count(), std::size_t{1});
        KMIP_CHECK(contains(sent->back(), indicator) == later);
    }
}

void batch_that_names_by_index() {
    auto [client, sent] = in_memory();
    auto batch = client.batch();
    (void)batch.add(destroy(Batch::id_at(2)));
    EncryptRequest encrypt{};
    encrypt.data = OperationData::output_of(std::int32_t{1});
    (void)batch.add(encrypt);
    (void)batch.send();
    for (const auto& row : rows("batch_that_names_by_index")) {
        KMIP_CHECK(contains(sent->at(0), unhex_bytes(row.at(0))));
    }
    KMIP_CHECK(Id::at_index(2) == Batch::id_at(2));
}

template <typename Task>
void took(const std::string& least, Task&& task) {
    const auto started = std::chrono::steady_clock::now();
    task();
    const auto waited = std::chrono::steady_clock::now() - started;
    KMIP_CHECK(waited >= std::chrono::milliseconds(std::stol(least)));
    KMIP_CHECK(waited < std::chrono::seconds(20));
}

void retry_as_it_was_said() {
    for (const auto& row : rows("retry_as_it_was_said")) {
        std::vector<long> numbers;
        std::istringstream all(row.at(0));
        for (std::string each; std::getline(all, each, ':');) {
            numbers.push_back(std::stol(each));
        }
        RetryPolicy retry{};
        retry.attempts = static_cast<std::uint32_t>(numbers.at(0));
        retry.delay = std::chrono::milliseconds(numbers.at(1));
        if (numbers.at(2) != 0) {
            retry.backoff = static_cast<std::uint32_t>(numbers.at(2));
        }
        if (numbers.at(3) != 0) {
            retry.max_delay = std::chrono::milliseconds(numbers.at(3));
        }
        ClientOptions loses = to(port_of("watch loses-2"));
        loses.retry = retry;
        auto client = Client::connect(loses);
        took(row.at(1), [&] { (void)client.locate().send(); });
        ClientOptions closes = to(port_of("watch closes-2"));
        closes.connect_retry = retry;
        took(row.at(1), [&] { (void)Client::connect(closes); });
    }
    for (const bool also : {false, true}) {
        ClientOptions loses = to(port_of("watch loses-1"));
        loses.retry = RetryPolicy{};
        loses.retry->attempts = 1;
        if (also) {
            loses.retry->also = {spec::Operation::Create};
        }
        auto client = Client::connect(loses);
        bool lost = false;
        try {
            KMIP_CHECK(!client.send(create()).unique_identifier.text.empty());
        } catch (const Error& error) {
            lost = error.is_connection_failure() && !error.nothing_was_sent();
        }
        KMIP_CHECK(lost == !also);
    }
    for (const bool part : {false, true}) {
        ClientOptions loses = to(port_of("watch loses-1"));
        loses.retry = RetryPolicy{};
        loses.retry->attempts = 1;
        loses.retry->also = {spec::Operation::Encrypt};
        auto client = Client::connect(loses);
        EncryptRequest encrypt{};
        encrypt.unique_identifier = Id::of("a-key");
        encrypt.data = OperationData::of(Secret("one"));
        if (part) {
            encrypt.init_indicator = true;
        }
        std::optional<bool> lost;
        try {
            (void)client.encrypt(encrypt);
        } catch (const Error& error) {
            lost = error.is_connection_failure();
        }
        KMIP_CHECK(lost == part);
    }
}

void transfer_that_cannot_begin() {
    const std::string ports = say("transfer import");
    const std::string target_port = ports.substr(ports.find(' ') + 1);
    auto source = Client::connect(to(static_cast<std::uint16_t>(std::stoi(ports))));
    auto target = Client::connect(to(static_cast<std::uint16_t>(std::stoi(target_port))));
    TransferOptions options;
    options.everything = true;
    options.wrapping_key_in_source = "nothing";
    options.wrapping_key_in_target = "kek-target";
    try {
        (void)Transfer::run(
            source, target, "old", (server().dir / "rest.journal").string(), options);
        throw AssertionFailed("it began");
    } catch (const Error& error) {
        KMIP_CHECK(error.kind() == ErrorKind::Configuration && !error.nothing_was_sent());
        KMIP_CHECK(contains(error.message(), "`nothing`"));
    }
    KMIP_CHECK_EQ(say("holds " + target_port), std::string("1"));
}

void transfer_that_says_nothing() {
    const std::string ports = say("transfer import");
    const std::string target_port = ports.substr(ports.find(' ') + 1);
    auto source = Client::connect(to(static_cast<std::uint16_t>(std::stoi(ports))));
    auto target = Client::connect(to(static_cast<std::uint16_t>(std::stoi(target_port))));
    const std::string journal = (server().dir / "nothing.journal").string();
    TransferOptions both;
    both.everything = true;
    both.only = {"aes"};
    for (const TransferOptions& options : {TransferOptions{}, both}) {
        try {
            (void)Transfer::run(source, target, "old", journal, options);
            throw AssertionFailed("it began");
        } catch (const Error& error) {
            KMIP_CHECK(error.kind() == ErrorKind::InvalidArgument && error.nothing_was_sent());
        }
    }
    TransferOptions none;
    none.only = std::vector<std::string>{};
    const auto report = Transfer::run(source, target, "old", journal, none);
    KMIP_CHECK(report.complete && report.objects.empty());
    KMIP_CHECK_EQ(say("holds " + target_port), std::string("1"));
}

std::string read(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void transfer_journal_of_an_older_version() {
    const std::string ports = say("transfer import");
    auto source = Client::connect(to(static_cast<std::uint16_t>(std::stoi(ports))));
    auto target = Client::connect(to(static_cast<std::uint16_t>(std::stoi(ports.substr(ports.find(' ') + 1)))));
    const std::string journal = (server().dir / "older.journal").string();
    const std::string older = unhex(rows("transfer_journal_of_an_older_version").at(0).at(0));
    TransferOptions both;
    both.only = {"aes", "aes-old"};
    both.allow_clear_material = true;
    for (const auto outcome : {TransferOutcome::Moved, TransferOutcome::AlreadyThere}) {
        const auto report = Transfer::run(source, target, "old", journal, both);
        KMIP_CHECK(report.objects.size() == 2 && report.objects[0].outcome == outcome
            && report.objects[1].outcome == outcome);
        if (outcome == TransferOutcome::Moved) std::ofstream(journal, std::ios::binary) << older;
    }
    KMIP_CHECK_EQ(read(journal), older);
}

void envelope_rewrapped_alone() {
    const auto at = [](const char* name) { return (server().dir / name).string(); };
    std::ofstream(at("rest-plain"), std::ios::binary) << "what is sealed";
    auto client = Client::connect(to(port_of("envelope")));
    std::vector<Id> keys;
    for (int made = 0; made < 2; ++made) {
        keys.push_back(client.send(create()).unique_identifier);
        (void)client.activate(keys.back()).send();
    }
    const std::string context = "a file";
    Envelope envelope(keys[0]);
    Envelope other(keys[1]);
    envelope.seal_file(client, at("rest-plain"), at("rest-sealed"), context);
    envelope.rewrap_file(client, at("rest-sealed"), at("rest-second"), keys[1]);
    envelope.rewrap_file(
        client, at("rest-sealed"), at("rest-sealed"), std::string_view(keys[1].text));
    for (const char* file : {"rest-second", "rest-sealed"}) {
        KMIP_CHECK_EQ(Envelope::info_file(at(file)).key, keys[1].text);
        other.open_file(client, at(file), at("rest-opened"), context);
        KMIP_CHECK_EQ(read(at("rest-opened")), std::string("what is sealed"));
    }
}

template <typename Response>
Response now(Response response) {
    return response;
}

template <typename Response>
Response now(std::future<Response> response) {
    return response.get();
}

template <typename Open>
void changed_while_open(Open& open, Open& reader) {
    const Item device = Item::structure(
        Tag::Credential,
        {Item::enumeration(Tag::CredentialType, spec::CredentialType::Device),
         Item::structure(
             Tag::CredentialValue, {Item::text(Tag::DeviceSerialNumber, "SN-0042")})});
    const auto sent = [&] {
        CallOptions call{};
        call.extensions = {field()};
        return came([&] { (void)now(open.send(create(), call)); });
    };
    KMIP_CHECK(!contains(sent(), "SN-0042"));
    open.add_credential(device);
    KMIP_CHECK(contains(sent(), "SN-0042"));
    KMIP_CHECK(open.remove_credential(device));
    KMIP_CHECK(!open.remove_credential(device));
    const std::string without = sent();
    KMIP_CHECK(!contains(without, "SN-0042") && contains(without, "0x540001"));
    open.add_vendor(Vendor::of(kCosmian));
    const std::string named = sent();
    KMIP_CHECK(contains(named, "CertificateAttributes") && !contains(named, "0x540001"));

    const auto reads = [&] {
        return came([&] { (void)now(reader.get_attributes("fake-1").send()); });
    };
    KMIP_CHECK_EQ(reads(), std::string("refused"));
    reader.set_settings({.unreadable_attributes = UnreadableAttributes::Keep});
    KMIP_CHECK_EQ(reads(), std::string("taken"));
    reader.set_settings({.unreadable_attributes = UnreadableAttributes::Fail});
    KMIP_CHECK_EQ(reads(), std::string("refused"));
    Settings numbers{};
    numbers.mask_names = MaskNames::Number;
    reader.set_settings(numbers);
    KMIP_CHECK(reader.settings().mask_names == MaskNames::Number);
}

void client_changed_while_open() {
    ClientOptions echo = to(server().echo_port);
    echo.encoding = Encoding::Json;
    echo.extension_names = ExtensionNames::ByName;
    const ClientOptions given = to(port_of("watch given"));
    auto client = Client::connect(echo);
    auto reader = Client::connect(given);
    changed_while_open(client, reader);
    auto pool = AsyncPool::open(echo, 1);
    auto readers = AsyncPool::open(given, 1);
    changed_while_open(pool, readers);
}

/// Sends each shortcut of `open`, a client or an asynchronous pool, whatever comes back.
template <typename Open>
int every_shortcut(Open& open) {
    const Id id = Id::of("key");
    const Bytes data{1, 2};
    const Bytes signature{3};
    const Item comment = Item::text(Tag::Comment, "a");
    const Item reference = Structures::attribute_reference(Tag::Comment);
    const Item reason = Structures::revocation_reason(spec::RevocationReasonCode::Superseded);
    const VendorAttributeName tier{"acme", "tier"};
    const auto output = [] { return OperationData::output_of(spec::Data::Decrypt); };
    int count = 0;
    const auto send = [&](auto call) {
        ++count;
        try {
            (void)now(call.send());
        } catch (const Error&) {
            // The transport answers no request: what was sent is what is looked at.
        }
    };
    send(open.create(spec::ObjectType::SecretData));
    send(open.create_symmetric_key(spec::CryptographicAlgorithm::AES, 128, kmipkit::KeyPurpose::Encrypt));
    send(open.create_aes_key(256, kmipkit::KeyPurpose::Encrypt));
    send(open.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048, kmipkit::KeyPurpose::Sign));
    send(open.register_object(Structures::opaque_object(0x80000001, data)));
    send(open.locate());
    send(open.get("key"));
    send(open.get(id));
    send(open.get_attributes("key"));
    send(open.get_attributes(id));
    send(open.activate("key"));
    send(open.activate(id));
    send(open.revoke("key", reason));
    send(open.revoke(id, reason));
    send(open.destroy("key"));
    send(open.destroy(id));
    send(open.add_attribute("key", comment));
    send(open.add_attribute(id, comment));
    send(open.set_attribute("key", comment));
    send(open.set_attribute(id, comment));
    send(open.modify_attribute("key", comment));
    send(open.modify_attribute(id, comment));
    send(open.delete_attribute("key", Tag::Comment));
    send(open.delete_attribute(id, Tag::Comment));
    send(open.delete_attribute("key", tier));
    send(open.delete_attribute(id, tier));
    send(open.delete_attribute("key", reference));
    send(open.delete_attribute(id, reference));
    send(open.re_key("key"));
    send(open.re_key(id));
    send(open.re_key_key_pair("key"));
    send(open.re_key_key_pair(id));
    send(open.certify("key"));
    send(open.certify(id));
    send(open.encrypt("key", data));
    send(open.encrypt(id, data));
    send(open.encrypt("key", output()));
    send(open.encrypt(id, output()));
    send(open.decrypt("key", data));
    send(open.decrypt(id, data));
    send(open.decrypt("key", output()));
    send(open.decrypt(id, output()));
    send(open.sign("key", data));
    send(open.sign(id, data));
    send(open.signature_verify("key", data, signature));
    send(open.signature_verify(id, data, signature));
    send(open.mac("key", data));
    send(open.mac(id, data));
    send(open.mac_verify("key", data, signature));
    send(open.mac_verify(id, data, signature));
    return count;
}

/// Each shortcut sends the request of its name, the same with a text and an `Id`, and the same with
/// the client and with the pool.
void shortcuts_of_the_client_and_of_the_pool() {
    auto [client, sent] = in_memory();
    auto transport = std::make_unique<KeptLater>();
    const Sent later = transport->sent;
    auto pool = AsyncPool::over(std::move(transport), Version::V2_1);
    const auto count = static_cast<std::size_t>(every_shortcut(client));
    KMIP_CHECK_EQ(sent->size(), count);
    (void)every_shortcut(pool);
    KMIP_CHECK_EQ(later->size(), count);
    const std::vector<spec::Operation> operations{
        spec::Operation::Create, spec::Operation::Create, spec::Operation::Create,
        spec::Operation::CreateKeyPair, spec::Operation::Register, spec::Operation::Locate,
        spec::Operation::Get, spec::Operation::GetAttributes, spec::Operation::Activate,
        spec::Operation::Revoke, spec::Operation::Destroy, spec::Operation::AddAttribute,
        spec::Operation::SetAttribute, spec::Operation::ModifyAttribute,
        spec::Operation::DeleteAttribute, spec::Operation::DeleteAttribute,
        spec::Operation::DeleteAttribute, spec::Operation::ReKey, spec::Operation::ReKeyKeyPair,
        spec::Operation::Certify, spec::Operation::Encrypt, spec::Operation::Encrypt,
        spec::Operation::Decrypt, spec::Operation::Decrypt, spec::Operation::Sign,
        spec::Operation::SignatureVerify, spec::Operation::MAC, spec::Operation::MACVerify};
    for (std::size_t i = 0; i < count; ++i) {
        // The first six take no identifier; the others come in pairs.
        const std::size_t of = i < 6 ? i : 6 + (i - 6) / 2;
        const Item message = Item::decode(Encoding::Ttlv, sent->at(i));
        KMIP_CHECK(message.find(Tag::Operation)->as_enumeration() ==
                   static_cast<std::uint32_t>(operations.at(of)));
        KMIP_CHECK(sent->at(i) == later->at(i));
        if (i >= 6) {
            KMIP_CHECK(sent->at(i) == sent->at(i ^ 1));
            const Item* id = message.find(
                operations[of] == spec::Operation::ReKeyKeyPair ? Tag::PrivateKeyUniqueIdentifier
                                                                : Tag::UniqueIdentifier);
            KMIP_CHECK(id != nullptr && id->as_text() == std::string_view("key"));
        }
    }
}

/// What each option of a shortcut writes is the field of the request.
void options_of_the_shortcuts() {
    auto [client, sent] = in_memory();
    const auto same = [&](auto call, const auto& request) {
        (void)came([&] { (void)call.send(); });
        (void)came([&] { (void)client.send(request); });
        KMIP_CHECK(sent->at(sent->size() - 1) == sent->at(sent->size() - 2));
    };
    const Item comment = Item::text(Tag::Comment, "a");
    const Item contact = Item::text(Tag::ContactInformation, "b");
    const VendorAttributeName tier{"acme", "tier"};
    const Item tiered = Structures::vendor_attribute(tier, "gold");
    const Id id = Id::of("k");
    const Bytes some{1, 2, 3};
    CryptographicParameters gcm{};
    gcm.block_cipher_mode = spec::BlockCipherMode::GCM;

    ActivateRequest activated{};
    activated.unique_identifier = id;
    KMIP_CHECK_EQ(client.activate(id).preview(), client.preview_request(activated));

    CreateRequest made{};
    made.object_type = spec::ObjectType::SecretData;
    made.attributes.object_group("g");
    made.protection_storage_masks =
        std::vector{spec::ProtectionStorageMask::Software, spec::ProtectionStorageMask::Hardware};
    same(client.create(spec::ObjectType::SecretData).object_group("g").protection_storage_masks(
             *made.protection_storage_masks), made);

    CreateKeyPairRequest pair{};
    pair.common_attributes.emplace()
        .cryptographic_algorithm(spec::CryptographicAlgorithm::RSA)
        .cryptographic_length(2048)
        .add_item(tiered);
    pair.private_key_attributes.emplace()
        .usage(spec::CryptographicUsageMask::Sign).add_item(comment);
    pair.public_key_attributes.emplace()
        .usage(spec::CryptographicUsageMask::Verify).add_item(contact);
    same(client.create_key_pair(spec::CryptographicAlgorithm::RSA, 2048, kmipkit::KeyPurpose::Sign)
             .vendor_attribute(tier, "gold").private_attribute(comment).public_attribute(contact),
         pair);

    RegisterRequest kept{};
    kept.object = Structures::opaque_object(0x80000001, some);
    kept.object_type = spec::ObjectType::OpaqueObject;
    kept.attributes.add_item(tiered).add_item(comment);
    same(client.register_object(kept.object).object_type(spec::ObjectType::OpaqueObject)
             .vendor_attribute(tier, "gold").attribute(comment), kept);

    LocateRequest found{};
    found.attributes.object_type(spec::ObjectType::SymmetricKey).state(spec::State::Active)
        .cryptographic_algorithm(spec::CryptographicAlgorithm::AES).object_group("g")
        .add_item(tiered).add_item(comment);
    found.offset_items = 5;
    found.storage_status_mask = spec::StorageStatusMask::ArchivalStorage;
    same(client.locate().object_type(spec::ObjectType::SymmetricKey).state(spec::State::Active)
             .cryptographic_algorithm(spec::CryptographicAlgorithm::AES).object_group("g")
             .vendor_attribute(tier, "gold").attribute(comment).offset_items(5)
             .storage_status_mask(spec::StorageStatusMask::ArchivalStorage), found);

    GetRequest got{};
    got.unique_identifier = id;
    got.key_wrap_type = spec::KeyWrapType::AsRegistered;
    got.key_compression_type = spec::KeyCompressionType::ECPublicKeyTypeUncompressed;
    got.key_wrapping_specification = Item::structure(
        Tag::KeyWrappingSpecification,
        {Item::enumeration(Tag::WrappingMethod, spec::WrappingMethod::Encrypt)});
    same(client.get("k").key_wrap_type(*got.key_wrap_type)
             .key_compression_type(*got.key_compression_type)
             .key_wrapping_specification(*got.key_wrapping_specification), got);

    ModifyAttributeRequest changed{};
    changed.unique_identifier = id;
    changed.new_attribute = comment;
    changed.current_attribute = contact;
    same(client.modify_attribute("k", comment).current_attribute(contact), changed);

    ReKeyRequest renewed{};
    renewed.unique_identifier = id;
    renewed.offset = 9;
    renewed.attributes.emplace().add_item(tiered).add_item(comment);
    same(client.re_key("k").offset(9).vendor_attribute(tier, "gold").attribute(comment), renewed);

    CertifyRequest certified{};
    certified.unique_identifier = id;
    certified.certificate_request_type = spec::CertificateRequestType::PKCS10;
    certified.certificate_request_value = some;
    certified.attributes.emplace().add_item(tiered).add_item(comment);
    same(client.certify("k").certificate_request_type(spec::CertificateRequestType::PKCS10)
             .certificate_request(some).vendor_attribute(tier, "gold").attribute(comment),
         certified);

    const auto parts = [&](auto call, auto request) {
        // The parameters as they are and as an item, and the first, the next and the last part.
        request.unique_identifier = id;
        request.data = OperationData::of(some);
        request.cryptographic_parameters = gcm.to_item();
        request.correlation_value = Bytes{6};
        request.init_indicator = true;
        request.final_indicator = true;
        auto with_item = call;
        same(call.cryptographic_parameters(gcm).correlation_value(Bytes{6}).first_part()
                 .last_part(), request);
        same(with_item.cryptographic_parameters(gcm.to_item()).correlation_value(Bytes{6})
                 .first_part().last_part(), request);
    };
    EncryptRequest encrypted{};
    encrypted.iv_counter_nonce = Bytes{9};
    parts(client.encrypt("k", some).iv(Bytes{9}), encrypted);
    DecryptRequest decrypted{};
    decrypted.iv_counter_nonce = Bytes{9};
    parts(client.decrypt("k", some).iv(Bytes{9}), decrypted);
    parts(client.sign("k", some), SignRequest{});
    SignatureVerifyRequest verified{};
    verified.signature_data = Bytes{5};
    parts(client.signature_verify("k", some, Bytes{5}), verified);
    parts(client.mac("k", some), MACRequest{});
    MACVerifyRequest compared{};
    compared.mac_data = Bytes{5};
    parts(client.mac_verify("k", some, Bytes{5}), compared);

    // What goes with a request, and not in it.
    types::MessageExtension gold{};
    gold.vendor_identification = "acme";
    gold.vendor_extension = {Item::text(static_cast<Tag>(0x540001), "gold")};
    HeaderFields fields{};
    fields.maximum_response_size = 4096;
    auto call = client.destroy("k");
    call.client_correlation_value("mine").header_fields(fields).message_extension(gold)
        .values_as_given().exchange_timeout(std::chrono::seconds(9))
        .asynchronous(spec::AsynchronousIndicator::Optional);
    const std::string preview = call.preview();
    KMIP_CHECK(contains(preview, "mine") && contains(preview, "4096") && contains(preview, "acme"));
    CallOptions alike{};
    alike.client_correlation_value = "mine";
    alike.header_fields = fields;
    alike.message_extensions = {gold};
    alike.asynchronous = spec::AsynchronousIndicator::Optional;
    // A transport of the program cannot limit an exchange unless it says so: nothing is sent.
    const std::size_t before = sent->size();
    try {
        (void)call.send();
        throw AssertionFailed("a time limit that the transport cannot keep was taken");
    } catch (const Error& error) {
        KMIP_CHECK(error.nothing_was_sent() && sent->size() == before);
    }
    auto again = client.destroy("k");
    (void)came([&] {
        (void)again.client_correlation_value("mine").header_fields(fields).message_extension(gold)
            .asynchronous(spec::AsynchronousIndicator::Optional).send();
    });
    (void)came([&] { (void)client.send(destroy(id), alike); });
    KMIP_CHECK(sent->at(sent->size() - 1) == sent->at(sent->size() - 2));
}

void what_a_profile_says() {
    const Profile cosmian = Profile::find(kCosmian, "5.30.0");
    KMIP_CHECK_EQ(cosmian.name(), std::string("cosmian_kms"));
    KMIP_CHECK_EQ(cosmian.vendor(), std::string(kCosmian));
    KMIP_CHECK(contains(cosmian.source(), "docs/interop/cosmian-kms"));
    KMIP_CHECK(cosmian.settings().mask_names == MaskNames::Number);
    KMIP_CHECK(cosmian.negotiation() == Negotiation::UnreadableIsRefusal);
    KMIP_CHECK(cosmian.identifies().has_value());
    KMIP_CHECK_EQ(cosmian.identifies()->vendor_identification, std::string("cosmian"));

    std::string text = read("crates/kmipkit/tests/profile-files/example-kms.yaml");
    const auto put = [&](const std::string& from, const std::string& by) {
        for (auto at = text.find(from); at != std::string::npos; at = text.find(from, at + by.size())) {
            text.replace(at, from.size(), by);
        }
    };
    put("\r\n", "\n");
    put("Example KMS", "Strict C++ KMS");
    put("setting: mask_names\n    value: number", "setting: negotiation\n    value: only_refusals");
    const Profile strict = Profile::from_string(text, "1.2.0");
    KMIP_CHECK(strict.negotiation() == Negotiation::OnlyRefusals && strict.vendor().empty());

    QueryResponse answer{};
    answer.vendor_identification = "cosmian";
    answer.server_information = Item::structure(
        Tag::ServerInformation,
        {Item::text(Tag::ServerName, kCosmian), Item::text(Tag::ServerVersion, "5.30.0")});
    // Nothing else of the answer is looked at: C could not hold this one.
    answer.application_namespaces = {std::string("a\0b", 3)};
    const DetectedProfile detected = Profile::identify(answer);
    KMIP_CHECK_EQ(detected.product + " " + detected.version, std::string("Cosmian KMS 5.30.0"));
    KMIP_CHECK_EQ(detected.server_name, std::string(kCosmian));
}

void values_a_program_makes() {
    KMIP_CHECK_EQ(vendor_value(kCosmian, Tag::BlockCipherMode, "GCMSIV"), 0x80000002u);
    KMIP_CHECK_EQ(vendor_value(kCosmian, Tag::BlockCipherMode, "Nothing"), 0u);
    KMIP_CHECK(to_string(ErrorOrigin::Library) == "library");
    KMIP_CHECK(to_string(ErrorOrigin::Server) == "server");
    KMIP_CHECK(to_string(Encoding::Ttlv) == "TTLV" && to_string(Encoding::Json) == "JSON" &&
               to_string(Encoding::Xml) == "XML");

    KMIP_CHECK_EQ(OperationData::of("ab").bytes.to_utf8(), std::string("ab"));
    Secret secret(std::string_view("ab"));
    secret.mutable_span()[0] = 'x';
    KMIP_CHECK_EQ(secret.to_utf8(), std::string("xb"));

    const Attributes none{};
    KMIP_CHECK(!none.usage());
    Attributes some{};
    some.usage(spec::CryptographicUsageMask::Sign);
    KMIP_CHECK(some.usage() == spec::CryptographicUsageMask::Sign);

    LibraryError error(ErrorKind::Timeout, "too late");
    KMIP_CHECK(error.origin() == ErrorOrigin::Library && error.correlation_value().empty());
    detail::set_later_request(error);
    KMIP_CHECK(!error.nothing_was_sent());
}

/// A logger that is moved is one logger still, which ends with the last that has it.
void a_logger_that_is_moved() {
    int lines = 0;
    const auto fail = [] {
        ClientOptions nobody = to(1);
        nobody.connect_timeout = std::chrono::seconds(5);
        (void)came([&] {
            try {
                (void)Client::connect(nobody);
            } catch (const Error&) {
            }
        });
    };
    {
        ScopedLogger first(LogLevel::Debug, [&](const LogRecord&) { ++lines; });
        ScopedLogger second(std::move(first));
        fail();
        KMIP_CHECK(lines > 0);
        first = std::move(second);
        const int until = lines;
        fail();
        KMIP_CHECK(lines > until);
    }
    const int ended = lines;
    fail();
    KMIP_CHECK_EQ(lines, ended);
}

/// The answer of a batch as the server wrote it, in the encoding of the client and in no other.
void the_answer_of_a_batch_as_it_came() {
    const Encoding all[] = {Encoding::Ttlv, Encoding::Json, Encoding::Xml};
    for (const Encoding encoding : all) {
        ClientOptions options = to(port_of("watch plain"));
        options.encoding = encoding;
        auto client = Client::connect(options);
        auto batch = client.batch();
        (void)batch.add(LocateRequest{});
        const auto results = batch.send();
        for (const Encoding each : all) {
            KMIP_CHECK(results.raw(each).empty() == (each != encoding));
        }
        KMIP_CHECK(Item::decode(encoding, results.raw(encoding).span()).tag() == Tag::ResponseMessage);
    }
}

/// An answer that is cut says so.
void an_answer_that_is_cut() {
    ClientOptions options = to(port_of("watch unreadable"));
    options.encoding = Encoding::Json;
    options.keep_unread_answer = 8;
    auto client = Client::connect(options);
    try {
        (void)client.locate().send();
        throw AssertionFailed("it was read");
    } catch (const Error& error) {
        KMIP_CHECK(error.unread_answer() && error.unread_answer()->truncated());
        KMIP_CHECK(contains(error.unread_answer()->text(), "{\"tag\":\""));
        KMIP_CHECK(contains(error.unread_answer()->text(), "8 of "));
    }
}

} // namespace

int main() {
    return run_suite("common_rest", {
        {"common_settings_in_each_place", settings_in_each_place},
        {"common_naming_of_an_item", naming_of_an_item},
        {"common_names_of_another_version", names_of_another_version},
        {"common_batch_that_may_be_answered_later", batch_that_may_be_answered_later},
        {"common_batch_that_names_by_index", batch_that_names_by_index},
        {"common_retry_as_it_was_said", retry_as_it_was_said},
        {"common_transfer_that_cannot_begin", transfer_that_cannot_begin},
        {"common_transfer_that_says_nothing", transfer_that_says_nothing},
        {"common_transfer_journal_of_an_older_version", transfer_journal_of_an_older_version},
        {"common_envelope_rewrapped_alone", envelope_rewrapped_alone},
        {"common_client_changed_while_open", client_changed_while_open},
        {"shortcuts_of_the_client_and_of_the_pool", shortcuts_of_the_client_and_of_the_pool},
        {"options_of_the_shortcuts", options_of_the_shortcuts},
        {"what_a_profile_says", what_a_profile_says},
        {"values_a_program_makes", values_a_program_makes},
        {"a_logger_that_is_moved", a_logger_that_is_moved},
        {"the_answer_of_a_batch_as_it_came", the_answer_of_a_batch_as_it_came},
        {"an_answer_that_is_cut", an_answer_that_is_cut},
    });
}
