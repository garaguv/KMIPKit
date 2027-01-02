/*
 * The connection itself: the versions of TLS the server accepts, whether it
 * agrees on a hybrid post-quantum key exchange, and whether it can be
 * reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or later;
 * the library offers nothing older. The counterpart of
 * ../c/checks_connection.c.
 */

#include "checks.hpp"

namespace kmipkit::verify {

namespace {

constexpr area AREA = AREA_CONNECTION;

void query_reaching(Session& s, const struct reach& how) {
    s.reach(how);
    query(s, "Query", {QueryFunction::QueryServerInformation});
}

void tls_1_2(Session& s) {
    struct reach how{};
    how.maximum_tls = static_cast<std::uint32_t>(TlsVersion::Tls1_2);
    query_reaching(s, how);
}

void tls_1_3(Session& s) {
    struct reach how{};
    how.minimum_tls = static_cast<std::uint32_t>(TlsVersion::Tls1_3);
    query_reaching(s, how);
}

/// The hybrid post-quantum group alone, and TLS 1.3, which it needs.
void tls_1_3_x25519mlkem768(Session& s) {
    struct reach how{};
    how.minimum_tls = static_cast<std::uint32_t>(TlsVersion::Tls1_3);
    how.groups = "X25519MLKEM768";
    query_reaching(s, how);
    const auto details = s.client().tls_details();
    const auto group = details ? details->group : std::nullopt;
    ensure(group == "X25519MLKEM768", [&] {
        return std::format(
            "the connection agreed on {}", group ? std::format("Some(\"{}\")", *group) : "None");
    });
}

void ipv6(Session& s, const char* address) {
    s.note(std::format("address: {}", address));
    struct reach how{};
    how.address = address;
    query_reaching(s, how);
}

} // namespace

} // namespace kmipkit::verify

void checks_connection(session* raw) {
    using namespace kmipkit::verify;
    Session s(raw);
    // [connection/tls-1-2]
    // The server answers a Query to a client that offers TLS 1.2 and nothing newer.
    // No message here: what is tried is the handshake; the request is a Query of the Server
    // Information.
    s.check(
        AREA, "TLS 1.2", "nothing newer offered",
        "Query (Server Information), offering TLS 1.2 at most", tls_1_2);
    // [connection/tls-1-3]
    // The server answers a Query to a client that accepts TLS 1.3 and nothing older.
    // No message here: what is tried is the handshake; the request is a Query of the Server
    // Information.
    s.check(
        AREA, "TLS 1.3", "nothing older accepted",
        "Query (Server Information), accepting TLS 1.3 only", tls_1_3);
    if (hybrid_group_available()) {
        // [connection/tls-1-3-with-x25519mlkem768]
        // The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when the
        // client offers TLS 1.3 and no other group.
        // No message here: what is tried is the handshake; the request is a Query of the Server
        // Information.
        s.check(
            AREA, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group "
            "X25519MLKEM768 only",
            tls_1_3_x25519mlkem768);
    } else {
        s.not_run(
            AREA, "TLS 1.3 with X25519MLKEM768", "the hybrid post-quantum group alone",
            "Query (Server Information), offering TLS 1.3 and the key exchange group "
            "X25519MLKEM768 only",
            "the OpenSSL of this program is older than 3.5");
    }
    const char* address = ipv6_address();
    const std::string row = "IPv6", variant = "an IPv6 address of the server",
                      sent = "Query (Server Information) at an IPv6 address of the server "
                             "(--ipv6-host, or one --host has)";
    if (address == nullptr) {
        s.not_run(AREA, row, variant, sent, "needs --ipv6-host");
        return;
    }
    // [connection/ipv6]
    // The server answers at the IPv6 address of --ipv6-host. Without that option the check is not
    // run.
    // No message here: what is tried is the network; the request is a Query of the Server
    // Information.
    s.check(AREA, row, variant, sent, [&](Session& x) { ipv6(x, address); });
}
