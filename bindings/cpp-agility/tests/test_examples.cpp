// The examples run against the fake server, as a reader would run them, and print what those of
// the other languages print. The folder of their programs is the argument.

#include <cstdio>
#include <cstdlib>

#include "../examples/common.hpp"
#include "agility_harness.hpp"

using namespace kmipkit::agility::test;

namespace {

std::filesystem::path programs;

void set_variable(const char* name, const std::string& value) {
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

/// Runs the example `name` with the server at `port`: the lines it printed.
std::vector<std::string> run(
    const std::string& name, std::uint16_t port, const std::string& argument = "",
    const std::string& second = "") {
    set_variable("KMIP_PORT", std::to_string(port));
    std::string command = "\"" + (programs / ("agility_example_" + name)).string() + "\"";
    for (const auto* given : {&argument, &second}) {
        if (!given->empty()) {
            command += " \"" + *given + "\"";
        }
    }
#ifdef _WIN32
    // cmd takes off the first and the last quote.
    std::FILE* const out = _popen(("\"" + command + "\"").c_str(), "r");
#else
    std::FILE* const out = popen(command.c_str(), "r");
#endif
    KMIP_CHECK(out != nullptr);
    std::vector<std::string> lines(1);
    for (int next = std::fgetc(out); next != EOF; next = std::fgetc(out)) {
        if (next == '\n') {
            lines.emplace_back();
        } else if (next != '\r') {
            lines.back() += static_cast<char>(next);
        }
    }
    lines.pop_back();
#ifdef _WIN32
    const int status = _pclose(out);
#else
    const int status = pclose(out);
#endif
    if (status != 0) {
        std::string printed = name + " failed:";
        for (const auto& line : lines) {
            printed += "\n  " + line;
        }
        throw kmipkit::test::AssertionFailed(printed);
    }
    return lines;
}

bool between(const std::string& line, std::string_view start, std::string_view part) {
    return line.starts_with(start) && contains(line, part);
}

void the_policy() {
    const auto lines = run("policy", server().port);
    KMIP_CHECK_EQ(lines.size(), 2u);
    KMIP_CHECK(between(lines[0], "made ", " as the recipe payments-dek says"));
    KMIP_CHECK(between(lines[1], "refused, as the policy says: ", "no-des"));
}

void the_rollout() {
    const auto lines = run("policy_rollout", server().port);
    const std::string refused =
        "Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being "
        "retired";
    KMIP_CHECK_EQ(lines.size(), 6u);
    KMIP_CHECK_EQ(lines[0], "policy strict, rule aes-256: refused (would be, once enforced): " + refused);
    KMIP_CHECK(lines[1].starts_with("warn mode: made "));
    KMIP_CHECK_EQ(lines[2], "policy strict, rule aes-256: refused: " + refused);
    KMIP_CHECK(between(
        lines[3], "enforced: refused: ", "policy \"strict\", rule \"aes-256\": " + refused));
    KMIP_CHECK_EQ(
        lines[4],
        "policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged");
    KMIP_CHECK(lines[5].starts_with("policy relaxed: made "));
}

void the_signed_policies() {
    const Folder keys;
    std::ofstream(keys.in("signing.pem"), std::ios::binary) << kPrivate;
    std::ofstream(keys.in("trusted.pem"), std::ios::binary) << kPublic;
    const auto lines =
        run("policy_signed", server().port, keys.in("signing.pem"), keys.in("trusted.pem"));
    KMIP_CHECK_EQ(lines.size(), 5u);
    KMIP_CHECK(lines[0].starts_with("made "));
    KMIP_CHECK(between(lines[1], "the store says: ", "signature"));
    KMIP_CHECK_EQ(lines[2], "AES-128 is still refused");
    KMIP_CHECK_EQ(lines[3], "the store put the new signed version in force");
    KMIP_CHECK(between(
        lines[4], "the store says of the older signed version: ", "serial 1 is not above 2"));
}

void the_store() {
    const auto lines = run("store", server().port);
    const std::string applied = "the store put a new version of payments in force";
    KMIP_CHECK_EQ(lines.size(), 6u);
    KMIP_CHECK_EQ(lines[0], applied);
    KMIP_CHECK(lines[1].starts_with("made "));
    KMIP_CHECK_EQ(lines[2], applied);
    KMIP_CHECK(between(lines[3], "refused, as the new version says: ", "ChaCha20"));
    KMIP_CHECK(lines[4].starts_with("the store says of payments: "));
    KMIP_CHECK(lines[5].starts_with("made "));
}

void the_asynchronous_pool() {
    const auto lines = run("policy_async", server().port);
    KMIP_CHECK_EQ(lines.size(), 2u);
    KMIP_CHECK(between(lines[0], "made ", " as the recipe payments-dek says"));
    KMIP_CHECK(between(lines[1], "refused: ", "no-des"));
}

void the_mark() {
    const auto lines = run("policy_tag", server().port);
    KMIP_CHECK_EQ(lines.size(), 3u);
    const std::string start = "policy \"payments\", version ";
    KMIP_CHECK(between(lines[0], start, ", serial 1"));
    const std::string version = lines[0].substr(start.size(), 16);
    KMIP_CHECK(contains(lines[1], " was made under "));
    KMIP_CHECK(contains(lines[1], "\"version\":\"" + version + "\""));
    KMIP_CHECK(contains(lines[1], "\"recipe\":\"payments-dek\""));
    // The server is shared by the tests: other keys may have the mark.
    const std::string key = lines[1].substr(0, lines[1].find(' '));
    KMIP_CHECK(between(lines[2], "a Locate by it finds ", " key(s), " + key + " among them: true"));
}

void the_policy_on_the_kms() {
    const auto lines = run("policy_from_kmip", server().port);
    KMIP_CHECK_EQ(lines.size(), 4u);
    KMIP_CHECK(lines[0].starts_with("the store read the policy from the object "));
    KMIP_CHECK(lines[1].starts_with("made "));
    KMIP_CHECK_EQ(lines[2], "the store says of the policy: Applied");
    KMIP_CHECK(between(lines[3], "refused, as the new version says: ", "ChaCha20"));
}

void the_targeting() {
    const auto lines = run("policy_targeting", server().port);
    KMIP_CHECK_EQ(lines.size(), 5u);
    KMIP_CHECK_EQ(lines[0], "given: [payments]");
    KMIP_CHECK(lines[1].starts_with("the store: orders Applied: fingerprint orders-"));
    KMIP_CHECK_EQ(lines[2], "given: [orders, payments]");
    KMIP_CHECK_EQ(lines[3], "the store: orders Withdrawn: no longer given; no longer applied");
    KMIP_CHECK_EQ(lines[4], "given: [payments]");
}

void the_deprecated_policy() {
    const auto lines = run("policy_deprecate", server().port);
    KMIP_CHECK(lines.size() > 7);
    KMIP_CHECK(lines[0].starts_with("made "));
    KMIP_CHECK(lines[1].ends_with("payments.yaml: deprecated"));
    KMIP_CHECK_EQ(lines[2], "the store: payments Deprecated");
    KMIP_CHECK(between(lines[3], "refused: ", "payments-dek"));
    KMIP_CHECK_EQ(lines[4], "what the server knows:");
    KMIP_CHECK(std::any_of(lines.begin() + 5, lines.end(), [](const auto& line) {
        return contains(line, "\"state\": \"deprecated\"");
    }));
    KMIP_CHECK_EQ(lines[lines.size() - 2], "the store: payments Applied");
    KMIP_CHECK(between(lines.back(), "made ", " again"));
}

/// `folder`, with the sample policy given to every program.
std::string sample(const Folder& folder) {
    put(folder.string(), read("docs/agility/samples/payments.yaml"));
    write(folder.in("clients.yaml"),
          "format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n");
    return folder.string();
}

void the_central_server() {
    const Folder folder;
    const auto lines = run("central", server().port, sample(folder));
    KMIP_CHECK(lines.size() > 5);
    KMIP_CHECK(lines[0].starts_with("the central server listens on 127.0.0.1:"));
    KMIP_CHECK(between(lines[1], "made ", " as the recipe says"));
    // None if its own thread, which reads the folder every second, was first.
    KMIP_CHECK(
        lines[2] == "the server pushed 1 new version(s)" ||
        lines[2] == "the server pushed 0 new version(s)");
    KMIP_CHECK(between(lines[3], "refused, as the new version says: ", "ChaCha20"));
    KMIP_CHECK_EQ(lines[4], "what the server knows:");
    KMIP_CHECK(std::any_of(lines.begin() + 5, lines.end(), [](const auto& line) {
        return contains(line, "\"payments\"");
    }));
}

void the_check() {
    const Folder folder;
    // The fake server does not say what it is: no recipe is a yes.
    const auto lines = run("policy_check", server().port, sample(folder));
    KMIP_CHECK_EQ(lines.size(), 12u);
    KMIP_CHECK(lines[0].starts_with("next-dek: UNKNOWN, "));
    KMIP_CHECK(lines[2].starts_with("next-signing: NO, "));
    KMIP_CHECK_EQ(lines[3], "client: CHECKED");
    KMIP_CHECK_EQ(lines[4], "  main: KMIP 2.1");
    KMIP_CHECK_EQ(lines[8], "  backup: KMIP 2.1");
}

void the_rotation() {
    auto lines = run("policy_rotate", server().port);
    KMIP_CHECK_EQ(lines.size(), 8u);
    KMIP_CHECK_EQ(lines.back(), "the CBOM is CycloneDX 1.6: true");
    lines.pop_back();
    std::sort(lines.begin() + 5, lines.end());
    KMIP_CHECK_EQ(
        lines,
        (std::vector<std::string>{
            "rotated because it was due: false",
            "rotated: the new key is Active, the old one Active",
            "the name leads to the new key: true",
            "the old order is read: true",
            "every page was read: true",
            "the new key, Active: made under IN_FORCE, allowed today, due: false",
            "the old key, Active: made under IN_FORCE, allowed today, due: false"}));
}

void the_migration() {
    KMIP_CHECK_EQ(
        run("policy_migrate", server().forgets_output_port),
        (std::vector<std::string>{
            "migrated, with 0 problems",
            "there is nothing more to migrate: true",
            "the server needs the plaintext to come to the program",
            "the letter is read with the new key: true",
            "the two signatures: VALID, VALID",
            "with one altered, refused: INVALID, VALID",
            "if one is enough: INVALID, VALID"}));
}

void the_certificates() {
    const auto port = certificates_port();
    const auto lines = run("certificate_expiry", port);
    KMIP_CHECK_EQ(lines.size(), 2u);
    KMIP_CHECK(lines[0].starts_with("expires: fake-3, CN=web.example.com, O=Example, at 20"));
    KMIP_CHECK(lines[1].starts_with("not known: fake-5: "));
    KMIP_CHECK((run("certificate_expiry", port, "fake-3") ==
                std::vector<std::string>{"renewed: fake-6 replaces fake-3"}));
    KMIP_CHECK_EQ(run("certificate_expiry", port).size(), 1u);
}

void the_cbom() {
    std::string printed;
    for (const auto& line : run("kms_cbom", certificates_port())) {
        printed += line + '\n';
    }
    for (const std::string_view part :
         {R"("specVersion": "1.6")", R"("assetType": "certificate")", R"("name": "web-key")"}) {
        KMIP_CHECK(printed.find(part) != std::string::npos);
    }
}

/// The helper of the examples: what they print of others cannot act on a terminal.
void the_text_of_others_is_escaped() {
    KMIP_CHECK_EQ(examples::escaped("a \"b\" \033[2J\n\xc2\x9b"), "a \"b\" \\x1b[2J\\x0a\\xc2\\x9b");
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: " << argv[0] << " <the folder of the examples>\n";
        return 2;
    }
    programs = argv[1];
    set_variable("KMIP_HOST", "localhost");
    set_variable("KMIP_CA", file("ca.pem"));
    set_variable("KMIP_CERT", file("client.pem"));
    set_variable("KMIP_KEY", file("client.key"));
    set_variable("CENTRAL_CERT", file("server.pem"));
    set_variable("CENTRAL_KEY", file("server.key"));
    return kmipkit::test::run_suite(
        "examples",
        {{"the_policy", the_policy},
         {"the_rollout", the_rollout},
         {"the_signed_policies", the_signed_policies},
         {"the_asynchronous_pool", the_asynchronous_pool},
         {"the_mark", the_mark},
         {"the_store", the_store},
         {"the_policy_on_the_kms", the_policy_on_the_kms},
         {"the_targeting", the_targeting},
         {"the_deprecated_policy", the_deprecated_policy},
         {"the_central_server", the_central_server},
         {"the_check", the_check},
         {"the_rotation", the_rotation},
         {"the_migration", the_migration},
         {"the_certificates", the_certificates},
         {"the_cbom", the_cbom},
         {"the_text_of_others_is_escaped", the_text_of_others_is_escaped}});
}
