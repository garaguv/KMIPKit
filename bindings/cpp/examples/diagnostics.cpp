// Find out why something does not work: see the messages, check a request before sending it, read
// where an error comes from and what it suggests, and turn the library's logs on.
//
//     example_diagnostics
//     KMIPKIT_LOG=debug example_diagnostics        # the logs, without changing the program
//     KMIP_LOG_TO_PROGRAM=1 example_diagnostics    # the logs, to a function of the program
//
// common.hpp says which variables name the server.
#include "common.hpp"

#include <iostream>
#include <optional>
#include <string>

namespace {

using namespace kmipkit;

/// 1. A trace: every message, as it is exchanged. The text has no secrets in it (keys, data and
/// passwords are shown as their size), so it can go to a log. The function is called by the thread
/// that uses the client.
void print_event(const TraceEvent& event) { std::cerr << event.text << "\n\n"; }

void example(Client& client) {
    // The request form: the request as an object, every field by its name in the specification. It is
    // what the shortcuts (`client.create_aes_key(256, kmipkit::KeyPurpose::Encrypt)` builds this same request) build and send; a
    // program writes it itself to keep a request, check or preview it before sending it, put it in a
    // batch later, or give a field no shortcut has (docs/cpp/requests.md).
    CreateRequest create{};
    create.object_type = spec::ObjectType::SymmetricKey;
    create.attributes.cryptographic_algorithm(spec::CryptographicAlgorithm::AES)
        .cryptographic_length(256)
        .name(examples::unique_name("diagnostics"))
        .usage(spec::CryptographicUsageMask::Encrypt);

    // 2. A request can be seen and checked before it is sent. The preview is the message as it would
    //    travel; validating says whether it can be written in the KMIP version of the connection.
    std::cout << "--- what would be sent ---\n" << client.preview_request(create) << '\n';
    client.validate_request(create);
    const examples::Made key(client, client.send(create).unique_identifier);

    // Something this version of KMIP does not have is found without the server: before KMIP 3.0 an
    // object cannot be fetched by its name.
    GetRequest by_name{};
    by_name.unique_identifier = Id::by_name("backups");
    try {
        client.validate_request(by_name);
    } catch (const Error& refusal) {
        std::cout << "--- not valid in KMIP " << to_string(client.version()) << " ---\n"
                  << refusal.message() << "\n\n";
    }

    // 3. An error says where it comes from and what happened; its hint, when there is one, what to
    //    try; its detail, what is technical. The trace has printed the message and the hint already.
    //    The first question: did the server answer, or was there nothing to act on?
    try {
        (void)client.get("there is no such object").send();
    } catch (const ServerError& refusal) {
        std::cout << "--- an error ---\n" << refusal.message() << '\n';
        if (!refusal.hint().empty()) {
            std::cout << "hint: " << refusal.hint() << '\n';
        }
        // Errors are data, too: a program can tell them apart.
        std::cout << "the server refused; kind: " << to_string(refusal.kind()) << ", result reason: "
                  << (refusal.result_reason() ? spec::to_string(*refusal.result_reason()) : "?")
                  << '\n';
    } catch (const LibraryError& failure) {
        std::cout << "--- an error ---\n" << failure.message() << '\n';
        if (!failure.detail().empty()) {
            std::cout << "detail: " << failure.detail() << '\n';
        }
        std::cout << "the library's error; kind: " << to_string(failure.kind()) << '\n';
    }

    // 4. A response keeps the message it was read from, exactly as it arrived, for when even the
    //    trace is not enough.
    const auto got = client.get(key.id()).send();
    std::cout << "\n--- the raw response: " << got.info.raw_ttlv.size() << " bytes of TTLV ---\n";
}

} // namespace

int main() {
    // 5. The library's logs: off unless asked for. KMIPKIT_LOG turns them on without changing the
    //    program; here the program does, and gets each line. What a program sets wins over the
    //    environment.
    std::optional<ScopedLogger> logger;
    if (!examples::env_or("KMIP_LOG_TO_PROGRAM").empty()) {
        logger.emplace(LogLevel::Info, [](const LogRecord& record) {
            std::cerr << '[' << record.target << "] " << record.message << '\n';
        });
    }
    return examples::guarded([] {
        auto options = examples::options_from_env();
        options.trace = print_event;
        auto client = Client::connect(options);
        example(client);
    });
}
