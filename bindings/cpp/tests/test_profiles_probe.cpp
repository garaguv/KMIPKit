#include "test_harness.hpp"

#include <fstream>
#include <iterator>
#include <regex>

using namespace kmipkit;
using namespace kmipkit::test;

namespace {

const std::filesystem::path kScenarios = "crates/kmipkit-probe/tests/scenarios";

std::string joined(const std::vector<std::string>& parts, const char* separator) {
    std::string out;
    for (const auto& part : parts) {
        out += (&part == parts.data() ? "" : separator) + part;
    }
    return out;
}

std::string joined(const std::vector<std::uint32_t>& numbers) {
    std::vector<std::string> parts;
    for (std::uint32_t number : numbers) {
        parts.push_back(std::to_string(number));
    }
    return joined(parts, ",");
}

template <typename Enum>
std::string number(Enum value) {
    return std::to_string(static_cast<std::uint32_t>(value));
}

/// A result as the README of the scenarios writes it.
std::string canonical(const ProbeReport& result, const std::string& state) {
    std::string out;
    const auto line = [&out](const std::vector<std::string>& parts) {
        out += joined(parts, "\t") + "\n";
    };
    line({"exit", number(result.exit)});
    line({"stopped", result.stopped ? "yes" : "no"});
    line({"run", result.run_id});
    for (const auto& problem : result.problems) {
        line({"problem", problem});
    }
    line({"identity", result.vendor_identification, result.server_name, result.product_name,
          result.server_version});
    for (const auto& found : result.findings) {
        line({"finding", found.setting, number(found.outcome), found.value, found.why, found.text,
              joined(found.evidence), joined(found.details, " / ")});
    }
    for (const auto& seen : result.observations) {
        line({"observation", seen.subject, number(seen.transport),
              std::string(version_name(seen.version)), number(seen.verdict),
              joined(seen.evidence), seen.text});
    }
    for (const auto& made : result.objects) {
        line({"object", made.unique_identifier, made.name, made.kind, number(made.remains),
              made.remains_text, made.destroyed});
    }
    for (const auto& lost : result.lost) {
        line({"lost", joined(lost.names, ","), lost.why});
    }
    line({"server", state});
    if (!result.profile_yaml.empty()) {
        out += "profile\n" + result.profile_yaml;
    }
    static const std::regex version("kmipkit-probe [0-9]+\\.[0-9]+\\.[0-9]+");
    return std::regex_replace(out, version, "kmipkit-probe X.Y.Z");
}

/// The probe finds what every language finds, and leaves the server as it was.
void scenario(TestServer& server, const std::filesystem::path& file) {
    const auto bytes = read_file_bytes(file);
    std::string text(bytes.begin(), bytes.end());
    std::erase(text, '\r');
    const auto cut = text.find("\nexpect\n");
    KMIP_CHECK(cut != std::string::npos);
    std::istringstream lines(text.substr(0, cut));

    ProbeOptions opts{};
    opts.connection = server.tls_options();
    opts.connection.port.reset();
    opts.run_id = "ab12cd34";
    opts.date = "2026-12-10";
    const ProbeStop stop;
    opts.stop = &stop;
    bool cleanup = false;
    for (std::string line; std::getline(lines, line);) {
        const auto space = line.find(' ');
        const std::string word = line.substr(0, space);
        const std::string rest = space == std::string::npos ? "" : line.substr(space + 1);
        if (word == "server") {
            std::istringstream ports(server.ask_server("probe " + rest));
            std::string answer;
            KMIP_CHECK(ports >> answer >> opts.tls_port >> opts.https_port);
            KMIP_CHECK_EQ(answer, std::string("probe"));
        } else if (word == "vendor") {
            opts.vendor = rest;
        } else if (word == "product") {
            opts.product = rest;
        } else if (word == "product-version") {
            opts.product_version = rest;
        } else if (word == "product-vendor") {
            opts.product_vendor = rest;
        } else if (word == "read-only") {
            opts.read_only = true;
        } else if (word == "transports") {
            std::istringstream numbers(rest);
            for (std::string one; std::getline(numbers, one, ',');) {
                opts.transports.push_back(static_cast<ProbeTransport>(std::stoi(one)));
            }
        } else if (word == "stop") {
            opts.progress = [&stop, rest](std::uint64_t, std::string_view what) {
                if (what.starts_with(rest)) {
                    stop.stop();
                }
            };
        } else if (word == "cleanup") {
            cleanup = true;
        } else {
            throw AssertionFailed("not a line of a scenario: " + line);
        }
    }
    const auto result = cleanup ? Probe::cleanup(opts) : Probe::run(opts);
    const std::string state = server.ask_server("state " + std::to_string(opts.tls_port));
    const std::string expected = text.substr(cut + std::string("\nexpect\n").size());
    const std::string found = canonical(result, state.substr(std::string("state ").size()));
    if (found != expected) {
        throw AssertionFailed(file.string() + ": expected\n" + expected + "found\n" + found);
    }
    KMIP_CHECK(result.report_markdown.starts_with("# "));
    KMIP_CHECK(result.transcript.empty());
    KMIP_CHECK(result.replay_mismatch.empty());
}

} // namespace

int main() {
    auto server = TestServer::start();

    return run_suite("ProfilesAndProbe", {
        {"common_probe_scenarios", [&] {
            int run = 0;
            for (const auto& entry : std::filesystem::directory_iterator(kScenarios)) {
                if (entry.path().extension() == ".txt") {
                    scenario(server, entry.path());
                    ++run;
                }
            }
            KMIP_CHECK(run >= 6);
        }},
        {"built_in_profiles_and_detection", [&] {
            auto all = Profile::all();
            KMIP_CHECK(!all.empty());

            auto cosmian = Profile::find("Cosmian KMS", "5.30.0");
            KMIP_CHECK_EQ(cosmian.product(), std::string("Cosmian KMS"));
            KMIP_CHECK(cosmian.built_in());
            KMIP_CHECK(!cosmian.entries().empty());

            Profile::check("Cosmian KMS", "5.30.0");

            // Identity server 0 advertises Cosmian KMS 5.30.0
            auto client = Client::connect(server.tls_options(server.identity_ports.at(0)));
            auto detected = client.detect_profile();
            KMIP_CHECK_EQ(detected.server_name, std::string("Cosmian KMS"));
            KMIP_CHECK_EQ(detected.server_version, std::string("5.30.0"));
            KMIP_CHECK(!detected.profiles.empty());
        }},
        {"common_profile_without_settings", [&] {
            struct Known { const char* product; const char* version; const char* name; };
            for (const auto& [product, version, name] :
                 {Known{"keytend-kmip-server", "0.10.0", "keytend_kmip_server"},
                  Known{"PyKMIP", "0.11.0", "pykmip"}}) {
                const auto profile = Profile::find(product, version);
                KMIP_CHECK_EQ(Profile::find(name, version).product(), std::string(product));
                KMIP_CHECK_EQ(profile.name(), std::string(name));
                KMIP_CHECK(profile.built_in() && profile.vendor().empty());
                KMIP_CHECK(!profile.identifies() && profile.entries().empty());
                KMIP_CHECK(profile.settings() == Settings{} && !profile.negotiation());
                for (const Encoding encoding : {Encoding::Json, Encoding::Xml}) {
                    auto opts = server.tls_options(server.echo_port);
                    opts.version = Version::V2_1;
                    opts.encoding = encoding;
                    const auto sent = [&] {
                        try {
                            (void)Client::connect(opts).create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                                .usage(spec::CryptographicUsageMask::Encrypt).send();
                        } catch (const ServerError& error) {
                            return std::string(error.result_message());
                        }
                        throw AssertionFailed("not an echo");
                    };
                    const std::string plain = sent();
                    KMIP_CHECK(plain.find("CryptographicUsageMask") != std::string::npos);
                    opts.with_profile(profile);
                    KMIP_CHECK_EQ(sent(), plain);
                }
                const auto text = [&](const std::string& source) {
                    return "format: 1\nproduct: " + std::string(name) + "\nversions: [" + version +
                           "]\nsource: " + source + "\nsettings: []\n";
                };
                Profile::load_text(text("mine"));
                KMIP_CHECK(!Profile::find(product, version).built_in());
                std::size_t listed = 0;
                for (const auto& one : Profile::all()) {
                    listed += one.name() == name && one.version() == version ? 1 : 0;
                }
                KMIP_CHECK_EQ(listed, std::size_t{1});
                bool refused = false;
                try {
                    Profile::load_text(text("another"));
                } catch (const InvalidArgumentError&) {
                    refused = true;
                }
                KMIP_CHECK(refused);
            }
        }},
        {"what_is_wrong_as_values", [&] {
            const auto values_of = [](const auto& call) {
                try {
                    call();
                } catch (const Error& error) {
                    return error.values().value();
                }
                return ErrorValues{};
            };
            const auto asked = values_of([] { (void)Profile::find("Cosmian KMS", "5.0.0"); });
            KMIP_CHECK(asked.product == "Cosmian KMS" && asked.product_version == "5.0.0");
            KMIP_CHECK(!asked.product_versions.empty());
            // A BatchCount, an integer, of 3 bytes.
            const std::vector<std::uint8_t> ttlv{0x42, 0, 0x0D, 2, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0};
            const auto wrong = values_of([&] { (void)Item::decode(Encoding::Ttlv, ttlv); });
            KMIP_CHECK(wrong.ttlv_problem == TtlvProblem::InvalidLength && wrong.ttlv_value == 3);
            KMIP_CHECK(wrong.found_type == ItemType::Integer && wrong.ttlv_offset.has_value());
            const std::string_view json =
                R"({"tag":"RequestMessage","value":[{"tag":"BatchCount","type":"Integer","value":"x"}]})";
            const auto text = values_of([&] { (void)Item::decode(Encoding::Json, json); });
            KMIP_CHECK(text.item_path == "RequestMessage/BatchCount" && !text.problem.empty());
            KMIP_CHECK(!text.ttlv_offset.has_value() && !text.tag.has_value());
        }},
        {"profile_validation_and_echo_wire_settings", [&] {
            bool threw = false;
            try {
                Profile::validate("not: [valid: profile");
            } catch (const Error&) {
                threw = true;
            }
            KMIP_CHECK(threw);

            const std::string path = "crates/kmipkit/tests/profile-files/example-kms.yaml";
            KMIP_CHECK_EQ(Profile::from_file(path, "1.2.0").product(), std::string("Example KMS"));
            std::ifstream file(path);
            const std::string yaml{std::istreambuf_iterator<char>(file), {}};
            KMIP_CHECK_EQ(
                Profile::from_string(yaml, "1.2.0").product(), std::string("Example KMS"));
            Profile::load(path);
            Profile::load_text(yaml);
            Profile::check("Example KMS", "1.2.0");
            KMIP_CHECK(!ProbeOptions{}.connection.port);

            auto opts = server.tls_options(server.echo_port);
            opts.version = Version::V2_1;
            opts.encoding = Encoding::Json;
            opts.mask_names = MaskNames::Number;
            auto client = Client::connect(opts);
            std::string echoed;
            try {
                (void)client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)
                    .usage(spec::CryptographicUsageMask::Encrypt)
                    .send();
            } catch (const ServerError& err) {
                echoed = err.result_message();
            }
            KMIP_CHECK(!echoed.empty());
            KMIP_CHECK(echoed.find("CryptographicUsageMask") != std::string::npos);
        }},
        {"probe_command_help_and_read_only_run", [&] {
            KMIP_CHECK(has_probe());
            const std::int32_t help_rc = Probe::command({"--help"});
            KMIP_CHECK_EQ(help_rc, 0);

            ProbeOptions opts{};
            opts.connection = server.tls_options();
            opts.tls_port = server.port;
            opts.connection.port.reset();
            opts.transports = {ProbeTransport::TtlvTls};
            opts.read_only = true;
            opts.product = "test-kms";
            opts.product_version = "1.0.0";
            opts.product_vendor = "KMIPKit";
            auto report = Probe::run(opts);
            KMIP_CHECK(!report.report_markdown.empty());
            KMIP_CHECK(!report.run_id.empty());

            // The largest message and the deepest nesting of the connection count: no answer fits.
            auto narrow = opts;
            narrow.connection.max_message_size = 40;
            narrow.connection.max_depth = 8;
            KMIP_CHECK(Probe::run(narrow).exit == ProbeExit::Failed);

            // A progress that lets go of itself is called to the end all the same.
            auto steps = std::make_shared<int>(0);
            opts.progress = [&opts, steps](std::uint64_t, std::string_view) {
                opts.progress = nullptr;
                ++*steps;
            };
            (void)Probe::run(opts);
            KMIP_CHECK(*steps > 1);
            // What was to stop it and cannot is an error, not a run that nothing stops.
            ProbeStop stop;
            const ProbeStop elsewhere = std::move(stop);
            opts.stop = &stop;
            (void)error_of([&] { (void)Probe::run(opts); });
            (void)error_of([&] { (void)Probe::command({"--help"}, &stop); });
            opts.stop = nullptr;

            // A probe has no trace and no request hook: the library says so, instead of nothing being called.
            opts.connection.trace = [](const TraceEvent&) {};
            (void)error_of<Error>([&] { (void)Probe::run(opts); }, ErrorKind::InvalidArgument);
            opts.connection.trace = {};
            opts.connection.request_hook = [](const Item&) { return Verdict::send(); };
            const auto refused =
                error_of<Error>([&] { (void)Probe::run(opts); }, ErrorKind::InvalidArgument);
            KMIP_CHECK(
                refused.message().find("connection.request_hook is not for a probe") !=
                std::string::npos);
        }},
    });
}
