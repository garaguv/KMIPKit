// Every setting of the connection of a store, by what the server sees of it: a common test
// (docs/testing.md#the-common-tests). The library of crypto-agility reads the options of a
// connection with code of its own.
#include "agility_harness.hpp"

#include <algorithm>
#include <chrono>
#include <functional>
#include <map>
#include <sstream>
#include <string>

#include <cases.hpp>

using namespace kmipkit;
using namespace kmipkit::agility;
using namespace kmipkit::agility::test;
using kmipkit::test::rows;

namespace {

constexpr const char* kPassphrase = "kmipkit test passphrase";

std::vector<std::string> parts(const std::string& text, char separator) {
    std::vector<std::string> found;
    std::istringstream all(text);
    for (std::string each; std::getline(all, each, separator);) {
        found.push_back(each);
    }
    return found;
}

std::chrono::milliseconds milliseconds(const std::string& value) {
    return std::chrono::milliseconds(std::stol(value));
}

/// The attempts, the delay, the backoff and the longest delay of a line.
RetryPolicy retry_of(const std::string& value) {
    const auto numbers = parts(value, ':');
    RetryPolicy retry{};
    retry.attempts = static_cast<std::uint32_t>(std::stoul(numbers.at(0)));
    retry.delay = milliseconds(numbers.at(1));
    if (numbers.at(2) != "0") {
        retry.backoff = static_cast<std::uint32_t>(std::stoul(numbers.at(2)));
    }
    if (numbers.at(3) != "0") {
        retry.max_delay = milliseconds(numbers.at(3));
    }
    return retry;
}

std::vector<std::uint8_t> bytes(const std::string& path) {
    const std::string text = read(path);
    return {text.begin(), text.end()};
}

Item device(const std::string& serial) {
    return Item::structure(
        Tag::Credential,
        {Item::enumeration(Tag::CredentialType, spec::CredentialType::Device),
         Item::structure(Tag::CredentialValue, {Item::text(Tag::DeviceSerialNumber, serial)})});
}

void set(ClientOptions& options, const std::string& name, const std::string& value) {
    const std::optional<std::string> path =
        value == "-" ? std::nullopt : std::optional(file(value.c_str()));
    const auto fields = [&]() -> HeaderFields& {
        return options.header_fields ? *options.header_fields : options.header_fields.emplace();
    };
    const std::map<std::string, std::function<void()>> settings{
        {"host", [&] { options.host = value; }},
        {"ca_file", [&] { options.ca_file = path; }},
        {"ca_files", [&] { options.ca_files = {*path}; }},
        {"ca_pem", [&] { options.ca_pem = bytes(*path); }},
        {"certificate_file", [&] { options.certificate_file = path; }},
        {"key_file", [&] { options.key_file = path; }},
        {"certificate_pem", [&] { options.certificate_pem = bytes(*path); }},
        {"key_pem", [&] { options.key_pem = Secret(bytes(*path)); }},
        {"pkcs12", [&] { options.pkcs12 = Secret(bytes(*path)); }},
        {"pkcs12_password", [&] { options.pkcs12_password = Secret(kPassphrase); }},
        {"key_passphrase", [&] { options.key_passphrase = Secret(kPassphrase); }},
        {"server_name", [&] { options.server_name = value; }},
        {"insecure_skip_verification", [&] { options.insecure_skip_verification = true; }},
        {"allow_common_name", [&] { options.allow_common_name = true; }},
        {"cipher_list", [&] { options.cipher_list = value; }},
        {"cipher_suites", [&] { options.cipher_suites = value; }},
        {"groups", [&] { options.groups = value; }},
        {"signature_algorithms", [&] { options.signature_algorithms = value; }},
        {"minimum_tls_version", [&] { options.minimum_tls_version = TlsVersion::Tls1_3; }},
        {"maximum_tls_version", [&] { options.maximum_tls_version = TlsVersion::Tls1_2; }},
        {"crl_file", [&] { options.crl_file = path; }},
        {"crl_files", [&] { options.crl_files = {*path}; }},
        {"crl_pem", [&] { options.crl_pem = bytes(*path); }},
        {"disable_tls_session_reuse", [&] { options.disable_tls_session_reuse = true; }},
        {"connection", [&] { options.connection = ConnectionMode::PerRequest; }},
        {"https", [&] { options.https = true; }},
        {"https_path", [&] { options.https_path = value; }},
        {"encoding", [&] { options.encoding = value == "json" ? Encoding::Json : Encoding::Xml; }},
        {"version", [&] { options.version = Version::V2_0; }},
        {"versions", [&] { options.versions = {Version::V2_0}; }},
        {"timeout_ms", [&] { options.timeout = milliseconds(value); }},
        {"connect_timeout_ms", [&] { options.connect_timeout = milliseconds(value); }},
        {"exchange_timeout_ms", [&] { options.exchange_timeout = milliseconds(value); }},
        {"max_message_size", [&] { options.max_message_size = std::stoul(value); }},
        {"max_depth", [&] { options.max_depth = std::stoul(value); }},
        {"max_message_items", [&] { options.max_message_items = std::stoul(value); }},
        {"username", [&] { options.username = value; }},
        {"password", [&] { options.password = Secret(value); }},
        {"credentials", [&] { options.credentials = {device(value)}; }},
        {"retry", [&] { options.retry = retry_of(value); }},
        {"connect_retry", [&] { options.connect_retry = retry_of(value); }},
        {"negotiation", [&] { options.negotiation = Negotiation::OnlyRefusals; }},
        {"text_reading", [&] { options.text_reading = TextReading::Strict; }},
        {"vendors", [&] { options.vendors = {Vendor{"Cosmian KMS"}}; }},
        {"unreadable_attributes", [&] { options.unreadable_attributes = UnreadableAttributes::Keep; }},
        {"identifier_check", [&] { options.identifier_check = IdentifierCheck::Off; }},
        {"profile", [&] {
                 options.profile_product = "Cosmian KMS";
                 options.profile_version = value;
             }},
        {"tag_names", [&] { options.tag_names = TagNames::Hexadecimal; }},
        {"enumeration_names", [&] { options.enumeration_names = EnumerationNames::Hexadecimal; }},
        {"json_numbers", [&] { options.json_numbers = JsonNumbers::Hexadecimal; }},
        {"json_date_times", [&] { options.json_date_times = JsonDateTimes::Hexadecimal; }},
        {"structure_types", [&] { options.structure_types = StructureTypes::Written; }},
        {"xml_namespace", [&] { options.xml_namespace = XmlNamespace::Written; }},
        {"maximum_response_size", [&] { fields().maximum_response_size = std::stoi(value); }},
        {"attestation_capable", [&] { fields().attestation_capable = true; }},
        {"attestation_type", [&] { fields().attestation_types = {static_cast<spec::AttestationType>(std::stoul(value))}; }},
        {"server_correlation_value", [&] { fields().server_correlation_value = value; }},
        {"time_stamp", [&] {
                 fields().time_stamp = value == "now" ? TimeStamp::Now : TimeStamp::At;
                 if (value != "now") {
                     fields().time_stamp_at = std::chrono::sys_seconds(std::chrono::seconds(std::stoll(value)));
                 }
             }},
    };
    settings.at(name)();
}

/// What the server answers to `words`, after its first word.
std::string say(const std::string& words) {
    const std::string line = server().ask_server(words);
    return line.substr(line.find(' ') + 1);
}

void a_line(const std::vector<std::string>& row) {
    const std::string port = say("watch " + row.at(1));
    ClientOptions options = server().tls_options(static_cast<std::uint16_t>(std::stoi(port)));
    options.timeout.reset();
    options.version.reset();
    for (const auto& each : parts(row.at(0), ',')) {
        const auto equals = each.find('=');
        set(options, each.substr(0, equals), each.substr(equals + 1));
    }
    kmipkit::agility::Connection to{};
    to.options = options;
    auto source = row.at(1) == "given" ? Source::central(to)
                                       : Source::kmip(to, {"orders"});
    const auto started = std::chrono::steady_clock::now();
    {
        Store store(std::move(source), {.when_unavailable = StoreOptions::Unavailable::Refuse});
        if (row.at(2) == "taken") {
            KMIP_CHECK_EQ(store.guard(Mode::Enforce).policies().size(), std::size_t{1});
        } else {
            (void)fails(Status::Unavailable, [&] { (void)store.guard(Mode::Enforce); });
        }
    }
    KMIP_CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(20));
    if (row.at(3) != "-") {
        std::string what = row.at(3);
        std::replace(what.begin(), what.end(), ':', ' ');
        KMIP_CHECK_EQ(say("seen " + port + " " + what), row.at(4));
    }
}

void central_server_with_a_depth() {
    const Folder folder;
    write(folder.in("orders.yaml"), "format: 1\nname: orders\n");
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: client\n    policies: [orders]\n");
    for (const std::size_t depth : {std::size_t{1}, std::size_t{0}}) {
        const CentralServer central = CentralServer::start({
            .folder = folder.string(),
            .certificate_file = file("server.pem"),
            .key_file = file("server.key"),
            .ca_file = file("ca.pem"),
            .address = "127.0.0.1:0",
            .max_depth = depth,
        });
        bool connected = true;
        try {
            (void)Client::connect(server().tls_options(central.port()));
        } catch (const Error&) {
            connected = false;
        }
        KMIP_CHECK_EQ(connected, depth == 0);
    }
}

void renewal_of_a_reference() {
    ClientOptions links = server().tls_options(another_port("links-by-name"));
    links.version = Version::V3_0;
    auto client = Client::connect(links);
    const auto found = certificates(client, std::chrono::seconds(0)).certificates;
    const auto web = std::find_if(found.begin(), found.end(), [](const auto& one) {
        return one.names == std::vector<std::string>{"web"};
    });
    const Id key = client.create_key_pair(spec::CryptographicAlgorithm::EC, 256, kmipkit::KeyPurpose::Sign)
                       .send()
                       .public_key_unique_identifier;
    client.activate(key).send();
    KMIP_CHECK(web != found.end() && key.kind == IdKind::Reference);
    RenewOptions options{};
    options.public_key = key.text;
    try {
        (void)renew_certificate(client, web->unique_identifier, options);
        throw kmipkit::test::AssertionFailed("a text named a reference");
    } catch (const Error& error) {
        KMIP_CHECK(contains(error.what(), "reference"));
    }
    options.public_key_reference = true;
    const Renewed renewed = renew_certificate(client, web->unique_identifier, options);
    KMIP_CHECK(renewed.problems.empty() && renewed.created.public_key == key);
}

} // namespace

int main() {
    return kmipkit::test::run_suite("connection", {
        {"common_agility_settings_of_a_connection", [] {
            for (const auto& row : rows("agility_settings_of_a_connection")) {
                try {
                    a_line(row);
                } catch (const std::exception& error) {
                    throw kmipkit::test::AssertionFailed(
                        row.at(0) + " " + row.at(1) + ": " + error.what());
                }
            }
        }},
        {"common_agility_central_server_with_a_depth", central_server_with_a_depth},
        {"common_agility_renewal_of_a_reference", renewal_of_a_reference},
    });
}
