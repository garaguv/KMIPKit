// The servers of the common tests of the shortcuts (test_common_shortcuts.cpp,
// test_common_post_quantum.cpp): `shortcuts` of the test server.
#pragma once

#include "test_harness.hpp"

#include <algorithm>
#include <string>
#include <vector>

namespace kmipkit::test {

using Bytes = std::vector<std::uint8_t>;

inline TestServer& server() {
    static TestServer started = TestServer::start();
    return started;
}

/// A client and an asynchronous pool of a new server, which does what `words` say.
struct On {
    ClientOptions options;
    Client client;
    AsyncPool pool;

    static ClientOptions to(const std::string& words, const std::string& groups) {
        const std::string line = server().ask_server("shortcuts " + words);
        ClientOptions options = server().tls_options(
            static_cast<std::uint16_t>(std::stoi(line.substr(line.find(' ') + 1))));
        options.version = words == "post-quantum" || words.find("3.0") != std::string::npos
                              ? Version::V3_0
                              : Version::V2_1;
        if (!groups.empty()) {
            options.groups = groups;
        }
        return options;
    }

    explicit On(const std::string& words, const std::string& groups = {})
        : options(to(words, groups)),
          client(Client::connect(options)),
          pool(AsyncPool::open(options, 1)) {}
};

inline std::string spaced(std::string words) {
    std::replace(words.begin(), words.end(), '_', ' ');
    return words;
}

template <typename Call>
Error refused(ErrorKind kind, const std::string& words, Call call) {
    Error error = error_of<Error>(call, kind);
    KMIP_CHECK(std::string(error.what()).find(spaced(words)) != std::string::npos);
    return error;
}

inline Bytes text(const std::string& given) { return {given.begin(), given.end()}; }

inline Bytes changed(Bytes bytes) {
    bytes.at(0) ^= 1;
    return bytes;
}

} // namespace kmipkit::test
