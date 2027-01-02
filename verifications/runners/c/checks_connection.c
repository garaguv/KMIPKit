/*
 * The connection itself: the versions of TLS the server accepts, whether it
 * agrees on a hybrid post-quantum key exchange, and whether it can be
 * reached at an IPv6 address. The KMIP Profiles require TLS 1.2 or later;
 * the library offers nothing older.
 *
 * The counterpart of verifications/runners/rust/src/checks/connection.rs.
 */

#include <string.h>

#include "checks.h"

#define AREA AREA_CONNECTION

static bool connection_query(session *s)
{
    static const uint32_t functions[] = {KMIP_QUERY_FUNCTION_QUERY_SERVER_INFORMATION};
    kmip_query_response answer = KMIP_QUERY_RESPONSE_INIT;
    return query(s, "Query", functions, 1, &answer);
}

static bool tls_1_2(session *s, const void *argument)
{
    (void)argument;
    reach r = {0};
    r.maximum_tls = KMIP_TLS_1_2;
    session_reach(s, r);
    return connection_query(s);
}

static bool tls_1_3(session *s, const void *argument)
{
    (void)argument;
    reach r = {0};
    r.minimum_tls = KMIP_TLS_1_3;
    session_reach(s, r);
    return connection_query(s);
}

/* The hybrid post-quantum group alone, and TLS 1.3, which it needs. */
static bool tls_1_3_x25519mlkem768(session *s, const void *argument)
{
    (void)argument;
    reach r = {0};
    r.minimum_tls = KMIP_TLS_1_3;
    r.groups = "X25519MLKEM768";
    session_reach(s, r);
    if (!connection_query(s)) {
        return false;
    }
    const char *group =
        keep_string(s, kmip_client_copy_tls_detail(session_client(s), KMIP_TLS_DETAIL_GROUP));
    return ensure(s, group != NULL && strcmp(group, "X25519MLKEM768") == 0,
                  "the connection agreed on %s",
                  group != NULL ? keep_format(s, "Some(\"%s\")", group) : "None");
}

static bool ipv6(session *s, const void *argument)
{
    const char *address = argument;
    reach r = {0};
    r.address = address;
    session_reach(s, r);
    note(s, "address: %s", address);
    return connection_query(s);
}

void checks_connection(session *s)
{
    /* [connection/tls-1-2]
     * The server answers a Query to a client that offers TLS 1.2 and nothing newer.
     * No message here: what is tried is the handshake; the request is a Query of the Server
     * Information. */
    check(s, AREA, "TLS 1.2", "nothing newer offered",
          "Query (Server Information), offering TLS 1.2 at most", tls_1_2, NULL);
    /* [connection/tls-1-3]
     * The server answers a Query to a client that accepts TLS 1.3 and nothing older.
     * No message here: what is tried is the handshake; the request is a Query of the Server
     * Information. */
    check(s, AREA, "TLS 1.3", "nothing older accepted",
          "Query (Server Information), accepting TLS 1.3 only", tls_1_3, NULL);
    const char *row = "TLS 1.3 with X25519MLKEM768";
    const char *variant = "the hybrid post-quantum group alone";
    const char *sent = "Query (Server Information), offering TLS 1.3 and the key exchange group "
                       "X25519MLKEM768 only";
    if (hybrid_group_available()) {
        /* [connection/tls-1-3-with-x25519mlkem768]
         * The server agrees on X25519MLKEM768, a key exchange with a post-quantum part, when the
         * client offers TLS 1.3 and no other group.
         * No message here: what is tried is the handshake; the request is a Query of the Server
         * Information. */
        check(s, AREA, row, variant, sent, tls_1_3_x25519mlkem768, NULL);
    } else {
        not_run(s, AREA, row, variant, sent, "the OpenSSL of this program is older than 3.5");
    }
    row = "IPv6";
    variant = "an IPv6 address of the server";
    sent = "Query (Server Information) at an IPv6 address of the server (--ipv6-host, or one "
           "--host has)";
    const char *address = ipv6_address();
    if (address == NULL) {
        not_run(s, AREA, row, variant, sent, "needs --ipv6-host");
        return;
    }
    /* [connection/ipv6]
     * The server answers at the IPv6 address of --ipv6-host. Without that option the check is not
     * run.
     * No message here: what is tried is the network; the request is a Query of the Server
     * Information. */
    check(s, AREA, row, variant, sent, ipv6, address);
}
