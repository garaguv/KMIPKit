// Be the end a KMIP server sends requests to: accept the connections it opens and answer its *Put*,
// *Notify*, *Query* and *Discover Versions*.
//
// A server pushes objects (*Put*) and tells that attributes changed (*Notify*) to clients that listen
// for it. The program says what to do with those two; the library answers the rest and writes the
// responses.
//
//     KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem
//         example_listener
//
//     KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
//     KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
//                            end presents and its key.
//     KMIP_CA                PEM file with the authority that        required
//                            signed the certificates of the servers
//                            to accept.
//     KMIP_SERVER_NAME       The name their certificate must be for. any of that
//                                                                    authority
//
// It runs until it is stopped.
#include "common.hpp"

#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace kmipkit;
using examples::escaped;

std::string required(const char* name) {
    const std::string value = examples::env_or(name);
    if (value.empty()) {
        throw std::runtime_error(std::string(name) + " is not set");
    }
    return value;
}

/// What this program does with what a server sends: it prints it. A real one would store the object,
/// or drop its copy of what changed. A function that returns accepts the request; one that throws
/// `Refusal` refuses it. `on_query` is not set: the library answers *Query* itself.
Handler printing() {
    Handler handler{};
    handler.on_put = [](const PutRequest& request) {
        // `request.object` holds the key material, and erases it when the request goes: copy what is
        // to be kept.
        const Item* material = request.object.find(Tag::KeyMaterial);
        const auto key = material != nullptr ? material->as_bytes() : std::nullopt;
        const std::size_t size = key ? key->size() : 0;
        std::cout << "put: " << escaped(request.unique_identifier.text) << " ("
                  << spec::to_string(request.put_function) << ", " << tag_name(request.object.tag())
                  << ", " << size << " bytes of key)" << std::endl;
    };
    handler.on_notify = [](const NotifyRequest& request) {
        std::cout << "notify: " << escaped(request.unique_identifier.text) << " ("
                  << (request.attributes ? request.attributes->size() : 0)
                  << " attributes changed, "
                  << request.deleted_attributes.size() << " deleted)" << std::endl;
    };
    return handler;
}

/// Answers every request until the server closes the connection.
void serve(Connection& connection, const Handler& handler) {
    std::cout << "connection from " << connection.peer() << std::endl;
    try {
        const ServeEnd end = connection.serve(handler);
        std::cout << "the connection ended: "
                  << (end == ServeEnd::Closed ? "Closed" : "RolesRestored") << std::endl;
    } catch (const Error& error) {
        std::cerr << "the connection failed: " << error.message() << '\n';
    }
}

void example() {
    // Like any TLS server, the listener presents a certificate. It accepts only servers whose own
    // certificate is signed by the authority given and, if that authority signs others too, is for
    // the name of the server: what arrives here is key material to trust.
    ListenerOptions options{};
    options.address = examples::env_or("KMIP_LISTEN", "127.0.0.1:5696");
    options.certificate_file = required("KMIP_CERT");
    options.key_file = required("KMIP_KEY");
    options.ca_file = required("KMIP_CA");
    if (const char* name = std::getenv("KMIP_SERVER_NAME"); name != nullptr) {
        options.server_names.emplace_back(name);
    }

    const auto listener = Listener::bind(options);
    // The port is the one asked for, or the one the system chose for port 0.
    std::cout << "listening on " << options.address << " (port " << listener.port() << ")"
              << std::endl;
    const Handler handler = printing();
    for (;;) {
        try {
            auto connection = listener.accept();
            serve(connection, handler);
        } catch (const TimeoutError&) {
            // Nobody connected in the accept timeout (5 minutes unless told otherwise): the listener
            // is still usable, accept again.
        } catch (const TlsError& refused) {
            // A peer that was not accepted: the listener is still usable.
            std::cerr << "not accepted: " << refused.message() << '\n';
        } catch (const ListenerClosedError&) {
            // Another thread closed it: the end of accepting.
            return;
        }
    }
}

} // namespace

int main() { return examples::guarded(example); }
