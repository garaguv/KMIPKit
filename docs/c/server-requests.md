# Answering the server: Put, Notify, Query

Part of the [C guide](../c-abi.md). KMIP has five *server-to-client*
operations, in which the server sends the request and the client answers:

| Operation | The server | Who answers |
|---|---|---|
| *Put* | pushes an object to the client, new or replacing another. | Your `on_put`. |
| *Notify* | says attributes of an object changed or were deleted. | Your `on_notify`. |
| *Query* | asks what the client supports. | The library; your `on_query` to say more. |
| *Discover Versions* | asks which KMIP versions the client speaks. | The library: 3.0, 2.1 and 2.0; your `on_discover_versions` to say fewer. |
| *Set Endpoint Role* | exchanges the roles of the two ends of a connection. | The library; your `on_set_endpoint_role` to refuse. |

Any other operation the server sends is refused with *Operation Not
Supported*.

A batch of the server stops at the first request that fails, as KMIP says,
unless it asks to continue (*Batch Error Continuation Option*); one that asks
to undo is refused whole (*Feature Not Supported*), because what a handler
did cannot be undone.

A server may put a *Message Extension*, what a vendor adds to KMIP, in a
request. Unless the program reads them, the library ignores them, or, if one
is marked critical, refuses the whole message with *Unknown Message
Extension*, as KMIP asks, and nothing of it is performed.

To read them, set `on_message_extensions` of `kmip_handler` (from 1.5.0 on). It
is called once for each request that has any, before any request of the message
is performed, with the operation, a structure whose items are the extensions
(`kmip_message_extension_from_item` reads each, and
`kmip_message_extension_to_item` makes one), the KMIP version, and the structure
the extensions for the response are added to with `kmip_item_add`. Both
structures are the library's. It returns 0 if it understood every one that is
critical. If it did not, it returns
`KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION`, and the whole message is refused;
the same reason when none is critical means that they are ignored. Any other
reason refuses the whole message.

```c
static uint32_t on_extensions(void *user, uint32_t operation, const kmip_item *extensions,
                              uint32_t version, kmip_item *answers, kmip_refusal *refusal)
{
    (void)user, (void)operation, (void)version;
    (void)answers, (void)refusal; /* no extension in the response, no message */
    bool unknown = false;
    for (size_t i = 0; i < kmip_item_count(extensions); i++) {
        kmip_message_extension said = KMIP_MESSAGE_EXTENSION_INIT;
        if (kmip_message_extension_from_item(kmip_item_at(extensions, i), &said, NULL) != KMIP_STATUS_OK) {
            return KMIP_RESULT_REASON_GENERAL_FAILURE;
        }
        if (strcmp(said.vendor_identification, "acme") == 0) {
            printf("acme says %zu things\n", said.vendor_extension.count);
        } else {
            unknown = unknown || said.criticality_indicator;
        }
        kmip_message_extension_free(&said);
    }
    return unknown ? KMIP_RESULT_REASON_UNKNOWN_MESSAGE_EXTENSION : 0;
}
```

## Running a listener

A server opens connections to clients that listen for it. This program
accepts them and prints what arrives. It is
[`listener.c`](../../crates/kmipkit-ffi/examples/listener.c), and like the
first program of the guide it uses nothing of the other examples.

<!-- c-example: crates/kmipkit-ffi/examples/listener.c -->
```c
/*
 * Be the end a KMIP server sends requests to: accept the connections it
 * opens and answer its *Put*, *Notify*, *Query* and *Discover Versions*.
 *
 * A server pushes objects (*Put*) and tells that attributes changed
 * (*Notify*) to clients that listen for it. The program says what to do
 * with those two; the library answers the rest and writes the responses.
 *
 *   KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
 *       ./listener
 *
 *   KMIP_LISTEN            Address and port to listen on.          127.0.0.1:5696
 *   KMIP_CERT, KMIP_KEY    PEM files with the certificate this     required
 *                          end presents and its key.
 *   KMIP_CA                PEM file with the authority that        required
 *                          signed the certificates of the servers
 *                          to accept.
 *   KMIP_SERVER_NAME       The name their certificate must be for. any of that
 *                                                                  authority
 *
 * It runs until it is stopped. Like quickstart.c, it uses nothing of the
 * other examples.
 */

#ifdef _WIN32
#define _CRT_SECURE_NO_WARNINGS /* getenv, for the C library of Windows */
#endif

#include <stdio.h>
#include <stdlib.h>

#include "kmipkit.h"

static const char *name_or(const char *name, const char *otherwise)
{
    return name != NULL ? name : otherwise;
}

/*
 * What this program does with what a server sends: it prints it. A real
 * one would store the object, or drop its copy of what changed. Each
 * function returns 0 to accept the request, or the Result Reason
 * (KMIP_RESULT_REASON_*) to refuse it with.
 */
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    /*
     * `put->object` holds the key material. Like everything the request
     * points to, it lives only during this call (the library erases it
     * afterwards): what is to be kept is copied here.
     */
    kmip_bytes key = kmip_item_get_bytes(kmip_item_find(put->object, KMIP_TAG_KEY_MATERIAL));
    printf("put: %s (%s, %s, %zu bytes of key)\n", name_or(put->unique_identifier.text, "?"),
           name_or(kmip_value_name(KMIP_TAG_PUT_FUNCTION, put->put_function), "?"),
           name_or(kmip_tag_name(kmip_item_tag(put->object)), "?"), key.len);
    fflush(stdout);
    /* Returning 0 tells the server we have it. */
    return 0;
}

static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    printf("notify: %s (%zu attributes changed, %zu deleted)\n",
           name_or(notification->unique_identifier.text, "?"),
           kmip_attributes_count(notification->attributes),
           notification->deleted_attributes.count);
    fflush(stdout);
    return 0;
}

static const char *required(const char *name)
{
    const char *value = getenv(name);
    if (value == NULL) {
        fprintf(stderr, "error: %s is not set\n", name);
        exit(EXIT_FAILURE);
    }
    return value;
}

int main(void)
{
    /*
     * Like any TLS server, the listener presents a certificate. It accepts
     * only servers whose own certificate is signed by the authority given
     * and, if that authority signs others too, is for the name of the server:
     * what arrives here is key material to trust.
     */
    kmip_listener_options options = KMIP_LISTENER_OPTIONS_INIT;
    options.address = name_or(getenv("KMIP_LISTEN"), "127.0.0.1:5696");
    options.certificate_file = required("KMIP_CERT");
    options.key_file = required("KMIP_KEY");
    options.ca_file = required("KMIP_CA");
    const char *server_name = getenv("KMIP_SERVER_NAME");
    if (server_name != NULL) {
        options.server_names.items = &server_name;
        options.server_names.count = 1;
    }

    kmip_listener *listener = NULL;
    kmip_error *error = NULL;
    kmip_status status = kmip_listener_bind(&options, &listener, &error);
    if (status != KMIP_STATUS_OK) {
        fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
        kmip_error_free(error);
        return EXIT_FAILURE;
    }
    /* The port is the one asked for, or the one the system chose for port 0. */
    printf("listening on %s (port %u)\n", options.address,
           (unsigned)kmip_listener_port(listener));
    fflush(stdout);

    /* on_query is left null: the library answers Query itself. */
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.on_put = on_put;
    handler.on_notify = on_notify;
    for (;;) {
        kmip_connection *connection = NULL;
        status = kmip_listener_accept(listener, &connection, &error);
        if (status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS) {
            /* Nobody connected in the accept timeout (5 minutes unless told
             * otherwise), or a peer that was not accepted: the listener is
             * still usable, accept again. */
            if (status == KMIP_STATUS_TLS) {
                fprintf(stderr, "not accepted: %s\n", name_or(kmip_error_message(error), "?"));
            }
            kmip_error_free(error);
            error = NULL;
            continue;
        }
        if (status != KMIP_STATUS_OK) {
            /* KMIP_STATUS_LISTENER_CLOSED: another thread closed it, the end
             * of accepting; anything else is a failure. */
            break;
        }
        char *peer = kmip_connection_peer(connection);
        printf("connection from %s\n", name_or(peer, "?"));
        fflush(stdout);
        kmip_string_free(peer);

        /* Answers every request until the server closes the connection. */
        uint32_t how = 0;
        status = kmip_connection_serve(connection, &handler, &how, &error);
        if (status == KMIP_STATUS_OK) {
            printf("the connection ended: %s\n",
                   how == KMIP_SERVE_END_ROLES_RESTORED ? "RolesRestored" : "Closed");
            fflush(stdout);
        } else {
            fprintf(stderr, "the connection failed: %s\n",
                    name_or(kmip_error_message(error), "?"));
            kmip_error_free(error);
            error = NULL;
        }
        kmip_connection_free(connection);
    }

    int closed = status == KMIP_STATUS_LISTENER_CLOSED;
    if (!closed) {
        fprintf(stderr, "error: %s\n", name_or(kmip_error_message(error), "no details"));
    }
    kmip_error_free(error);
    kmip_listener_free(listener);
    return closed ? EXIT_SUCCESS : EXIT_FAILURE;
}
```

```bash
cargo build -p kmipkit-ffi
make -C crates/kmipkit-ffi/examples listener
KMIP_LISTEN=0.0.0.0:5696 KMIP_CERT=client.pem KMIP_KEY=client.key KMIP_CA=kms-ca.pem \
    crates/kmipkit-ffi/examples/listener
```

When a server connects, sends a *Put* with a 256-bit key and then a
*Notify*, and closes:

<!-- c-output: listener -->
```text
listening on 127.0.0.1:0 (port 39953)
connection from 127.0.0.1:46236
put: key-1 (New, Symmetric Key, 32 bytes of key)
notify: key-1 (1 attributes changed, 1 deleted)
the connection ended: Closed
```

That output is from the tests, where this library's own client plays the
server's part on the loopback interface: the address and the port are the
test's.

### The handler

A `kmip_handler` is seven functions and a `user` pointer given to each.
It starts from `KMIP_HANDLER_INIT`, which sets its `size`, as every
structure does. A function that is null is answered by the library: *Put* and *Notify*
are refused as not supported, the other requests get the library's own answer.
The fourth, `on_message`, answers nothing: it is told the KMIP version
(`KMIP_VERSION_*`) of each message the server sends, before the other
functions are called for its requests. The fifth, `on_message_extensions`, is
explained at the start of this page.

A program that makes these functions in another language may set `confirms`, from
1.6.0 on. Then what a function returns counts only if it said it before: a 0 with
`kmip_refusal_accept(refusal)`, and a reason with `kmip_refusal_set_message`, whose message may
be empty. Without it the request is refused with *General Failure*. Some runtimes can end a
function before its first line, as Python does when a signal arrives, and leave a 0, or any
other number, that nobody returned.

```c
static uint32_t on_put(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    if (kmip_item_tag(put->object) != KMIP_TAG_SYMMETRIC_KEY) {
        /* Refused: the Result Reason is what is returned, the message is optional. */
        kmip_refusal_set_message(refusal, "only symmetric keys are accepted");
        return KMIP_RESULT_REASON_INVALID_FIELD;
    }
    /* ... store a copy of put->object ... */
    return 0; /* accepted */
}
```

| | |
|---|---|
| Return 0 | The request is accepted: the server is told *Success* (with `confirms`, only after `kmip_refusal_accept`). |
| Return a `KMIP_RESULT_REASON_*` | The request is refused with that *Result Reason*, and with the *Result Message* given to `kmip_refusal_set_message`, if any (with `confirms`, it has to be given one, which may be empty). |
| The request (`put`, `notification`) | The same structure a client would fill to send that operation, filled by the library. It is lent: it and everything it points to live only during the call ([memory](memory.md#what-is-lent)). The key material of a *Put* is erased afterwards. |
| To keep an object | `kmip_item_clone(put->object)`: a copy to free with `kmip_item_free`. |
| The thread | The functions are called by the thread that is inside `kmip_connection_serve`, one at a time. |

A handler function for *Put* and *Notify* is not told the KMIP version of
the request. `on_message` is: keep the version it receives in `user` for
`kmip_object_key_bytes`, which needs it, or read the *Key Material*
straight from the item with `kmip_item_find`, as the example does.

```c
static void on_message(void *user, uint32_t version)
{
    *(uint32_t *)user = version; /* the version of the requests that follow */
}
```

### What the listener accepts

A listener is a TLS server. It must be given a certificate to present and
the authority that signed the certificates of the servers it accepts;
without either, `kmip_listener_bind` fails with
`KMIP_STATUS_CONFIGURATION`. Whoever has no certificate of that authority does not
get in: what arrives here is key material to trust.

> [!WARNING]
> **Every certificate of that authority gets in**, not only the one of the KMS. If the
> authority also signs the certificates of the clients of the KMS, each of them can push
> keys to this program. Say which servers are expected with `server_names` (from
> 1.6.0 on), or give an authority that signs nothing else.

```c
static const char *const servers[] = {"kms-1.example.com", "kms-2.example.com"};

static void only_the_kms(kmip_listener_options *options)
{
    options->ca_file = "kms-ca.pem";
    options->server_names.items = servers;
    options->server_names.count = 2;
    options->crl_file = "kms-ca.crl";
}
```

`server_names` takes host names and IP addresses, and a certificate for any of them is
enough. They are looked for as a client looks for the name of its server: in the
*Subject Alternative Name* of the certificate or, with `allow_common_name`, in its *Common Name*
if it has no host name there.

`crl_file`, or `crl_pem` in memory, has the revocation lists of the authorities
of the chain, as [for a client](../tls-recipes.md#revoked-certificates): whose
certificate is in one does not get in. The file is read again for each connection.
Replace it before its *Next Update*: **with a list that has ended, or a file that
cannot be used, nobody gets in**. Without them nothing looks at whether a
certificate was revoked. From 1.6.0 on.

At most 64 servers may be in their TLS handshake at once (`max_handshakes`), and
16 from one address (`max_handshakes_per_address`): who connects past that is
closed, and the listener goes on. Behind a balancer or a NAT, where every server comes from the same
address, raise the second. Many addresses can still take them all: keep the port
behind a firewall where others than the servers can reach it. From 1.6.0 on.

| Field of `kmip_listener_options` | Default | What it decides |
|---|---|---|
| `address` | none: required | Where to listen: `"0.0.0.0:5696"`. Port 0 lets the system choose; `kmip_listener_port` says which it chose. |
| `certificate_file` and `key_file`, or `certificate_pem` and `key_pem`, or `pkcs12` and `pkcs12_password` | none: required | The certificate and private key this end presents. |
| `key_passphrase` | null: an encrypted PEM key is `KMIP_STATUS_CONFIGURATION` | The passphrase of the private key, if it is encrypted. Nothing asks for it on the terminal. |
| `ca_file`, `ca_files` (a list of more files), `ca_pem` | none: required | The authorities whose servers are accepted: those of all of them. A revocation list in them is refused by `kmip_listener_bind`: nobody would look at it. |
| `server_names` (a list) | none: every certificate of the authorities | The names of the servers accepted: host names or IP addresses. From 1.6.0 on. |
| `allow_common_name` | false | Whether those names are looked for in the *Common Name* too, of a certificate that has no host name in its *Subject Alternative Name*. From 2.0.0 on. |
| `crl_file`, `crl_files` (a list of more files), `crl_pem` | null: nothing is checked | The revocation lists that the certificate of whoever connects, and its chain, is looked for in. The lists of all three count. From 1.6.0 on. |
| `max_handshakes`, `max_handshakes_per_address` | 0: 64 and 16 | How many servers may be between connecting and the end of their handshake at once, in all and from one address (one network of 64 bits, in IPv6). `SIZE_MAX`: no limit. From 1.6.0 on. |
| `encoding` | TTLV | The encoding of the messages, straight over TLS: a `KMIP_ENCODING_*`. |
| `https`, `https_path` | straight over TLS; `/kmip` | Messages arrive as HTTPS `POST` requests to that path. A path turns `https` on by itself. |
| `timeout_ms` | 30 seconds | How long to wait for a server to speak, and so for its next request. Negative: forever. |
| `accept_timeout_ms` | 0: 5 minutes | How long `kmip_listener_accept` waits for a server to connect before it returns `KMIP_STATUS_TIMEOUT`, after which the listener is still usable: accept again. `KMIP_NO_WAIT` (from 1.5.0 on): it does not wait, and takes a server that has already connected. Another negative: for as long as it takes. Either way `kmip_listener_close` interrupts the wait. |
| `handshake_timeout_ms` | 0: `timeout_ms`, and 30 seconds at most | How long the whole TLS handshake with a server that connected may take, however its reads and writes are spread: past it, the handshake fails and the connection is closed, so that whoever sends a byte now and then cannot hold it. Negative: no bound beyond `timeout_ms` for each read and write, and then `kmip_listener_accept` makes one handshake after another: a server that says nothing holds the rest. |
| `message_timeout_ms` | 0: 120 seconds, or `timeout_ms` if that is longer; none if that is off | How long a whole message may take on a connection, from its first byte to its last, however its bytes are spread: what is received (over HTTPS, the whole request) and the answer sent. Past it, `kmip_connection_serve` returns `KMIP_STATUS_TIMEOUT` and the connection is closed, so that whoever sends a byte now and then cannot hold it. The wait for the next message is not in it: that is `timeout_ms`. Negative: no bound beyond `timeout_ms` for each read and write. From 1.2.0 on. |
| `minimum_tls_version` | 0: TLS 1.2 | The oldest TLS accepted from whoever connects: `KMIP_TLS_1_2` or `KMIP_TLS_1_3`. With `KMIP_TLS_1_3`, one that offers only TLS 1.2 fails the handshake (`KMIP_STATUS_TLS` from `kmip_listener_accept`). From 1.2.0 on. |
| `cipher_list`, `cipher_suites` | null: Mozilla's "intermediate" list for servers (ECDHE and DHE with AES-GCM or ChaCha20-Poly1305); the three suites of TLS 1.3 | The TLS 1.2 cipher suites accepted and the TLS 1.3 ones, each in OpenSSL's syntax: two settings, as in `kmip_options`. Whoever shares none fails the handshake; a list OpenSSL does not accept fails `kmip_listener_bind` with `KMIP_STATUS_CONFIGURATION`. KMIP Profiles 2.1 (3.1.2) requires `"AES256-SHA256:AES128-SHA256"` of TLS 1.2, which the default leaves out. From 1.2.0 on. |
| `max_message_size`, `max_depth` | 16 MiB, 64 levels | The largest and most deeply nested request read. The depth is at most 128. |
| `max_message_items` | 262,144, or one for each 64 bytes of `max_message_size` if that is more | The most items a request may have, counting each structure and each field: an item takes 8 bytes of a message and up to some 180 of memory once it is read. From 1.6.0 on. |
| `naming` | null: the forms of the standard | In JSON and XML, a `kmip_naming`: the forms the answers are written in, how strictly the requests are read, and which products' names are understood ([options](options.md#names-in-json-and-xml-kmip_naming)). |
| `hand_over_unreadable` | false | Whether the program is told of a request over HTTPS whose JSON or XML cannot be read, to answer it itself, instead of its being answered `400 Bad Request` ([below](#carrying-the-messages-yourself)). From 1.5.0 on. |
| `insecure_accept_anyone` | `false` | Accepts any peer, with or without a certificate. Whoever reaches the port can then push keys to the program. Only for tests. |

In the four times a 0 is one not given: its default. A negative one is no limit.

| Function | What it does |
|---|---|
| `kmip_listener_bind` | Starts listening. |
| `kmip_listener_port` | The port it listens at. |
| `kmip_listener_address` | The whole address, `"127.0.0.1:5697"`, to free with `kmip_string_free`. From 1.4.0 on. |
| `kmip_listener_is_closed` | Whether `kmip_listener_close` was called: nothing is accepted any more. Any thread may ask. From 1.4.0 on. |
| `kmip_listener_options_verifies_clients` | Whether a listener with those `kmip_listener_options` asks whoever connects for a certificate its authorities sign: true unless `insecure_accept_anyone` is set. For a program that takes its options from elsewhere and must not start open to anyone. From 1.4.0 on. |
| `kmip_listener_accept` | Waits for a server to connect and does the TLS handshake with it. It waits for `accept_timeout_ms` (5 minutes unless told otherwise) and then returns `KMIP_STATUS_TIMEOUT`: accept again. A server that is not accepted, or does not finish its handshake in time, is `KMIP_STATUS_TLS`: accept again too. The handshakes of several servers go on beside each other: one that connects and says nothing holds no other. Once the listener is closed it returns `KMIP_STATUS_LISTENER_CLOSED`. |
| `kmip_listener_incoming` | The first half of `kmip_listener_accept`: waits for a server to connect and gives a `kmip_incoming`, before the TLS handshake. From 1.4.0 on. |
| `kmip_incoming_peer` | The address that server connected from, to free with `kmip_string_free`. |
| `kmip_incoming_read_exactly` | The next bytes of what comes before the TLS handshake, as many as asked for ([behind a balancer](#behind-a-balancer)). From 1.5.0 on. |
| `kmip_incoming_socket` | The number of its socket (a file descriptor or, on Windows, a `SOCKET`), for `setsockopt` of what the listener has no setting for. The socket stays the library's: do not close it, read from it or write to it, nor use it after the handshake. From 1.6.0 on. |
| `kmip_incoming_handshake` | The second half: makes the handshake and gives the connection. It takes the `kmip_incoming`, also when it fails. It can run in another thread. |
| `kmip_incoming_free` | Closes the connection of a server whose handshake was not made. |
| `kmip_connection_peer` | The address of the server that connected, to free with `kmip_string_free`. Any thread may ask, also while the connection serves (from 1.3.0 on). |
| `kmip_connection_peer_certificate` | The certificate it presented, in DER, in a `kmip_buffer`: to tell servers apart. Any thread, as the one above. |
| `kmip_connection_serve` | Answers what the server sends until it closes the connection or gives the roles back. `how` receives which: `KMIP_SERVE_END_CLOSED` or `KMIP_SERVE_END_ROLES_RESTORED`. |
| `kmip_connection_receive`, `kmip_connection_reply` | The two halves of it, for one message at a time ([below](#carrying-the-messages-yourself)). From 1.5.0 on. |
| `kmip_listener_close` | Interrupts a `kmip_listener_accept` that waits, in any thread, within a few milliseconds: it returns `KMIP_STATUS_LISTENER_CLOSED`, and so does every call after it. The connections already accepted are not touched. |
| `kmip_connection_encoding` | The encoding of the last request received. From 1.5.0 on. |
| `kmip_connection_close` | Ends a connection from another thread, from 1.2.0 on: what it is doing, a `kmip_connection_serve` that waits included, returns `KMIP_STATUS_CONNECTION` at once, or when the handler's function it is in returns, and so does everything after it. A function of the handler may call it for its own connection. `kmip_error_closed_here` of the error is then true (from 1.5.0 on): the program closed the connection, it was not lost. It frees nothing. |
| `kmip_connection_free`, `kmip_listener_free` | Close the connection; stop listening and free the listener (interrupting an accept that waits, as `kmip_listener_close` does, and waiting for it to return). |

From 1.5.1 on, every connection makes a whole handshake: the listener keeps no
TLS session and gives no ticket for one. Unless it accepts anyone
(`insecure_accept_anyone`), the certificate, its dates and its authority are
looked at each time.

A server that is not accepted makes `kmip_listener_accept` fail with
`KMIP_STATUS_TLS`, and an accept timeout with `KMIP_STATUS_TIMEOUT` (no
other failure of `kmip_listener_accept` has that status, and its hint says
"accept again"): the listener is still usable either way, and the example
goes on to the next connection. A loop that serves treats both as "accept
again", and `KMIP_STATUS_LISTENER_CLOSED` as the end. **Any other status is a
failure of the listener itself**, such as no file descriptors left
(`KMIP_STATUS_CONNECTION`): the next call would fail at once with the same, so
a loop that ignores it spins. Say what happened and leave the loop, or wait
before calling again.

### Behind a balancer

A balancer that passes the TLS on can say who connected, in a header that it
sends before the TLS handshake (the PROXY protocol). The library does not read
that header. From 1.5.0 on, `kmip_incoming_read_exactly` gives the program the next bytes of the
connection, as many as it asks for and none beyond.

**Ask for no byte that is not of the header: one too many, and the handshake
fails.** Version 2 of the protocol takes two reads. The first is of 16 bytes:
12 that are always the same, 2 that say what follows, and the length of the rest
in the last 2. The second is of the rest. That length comes from outside, so the
program puts a bound on it before it asks for that many:

```c
#include <string.h>

/* The next server, or null if it did not come through the balancer. */
static kmip_connection *balanced(const kmip_listener *listener, kmip_error **error)
{
    kmip_incoming *incoming = NULL;
    if (kmip_listener_incoming(listener, &incoming, error) != KMIP_STATUS_OK) {
        return NULL;
    }
    uint8_t start[16], rest[512];
    if (kmip_incoming_read_exactly(incoming, start, sizeof start, error) == KMIP_STATUS_OK) {
        size_t length = (size_t)start[14] << 8 | start[15];
        if (memcmp(start, "\r\n\r\n\0\r\nQUIT\n", 12) == 0 && length <= sizeof rest &&
            kmip_incoming_read_exactly(incoming, rest, length, error) == KMIP_STATUS_OK) {
            /* The addresses are in `rest`. The handshake takes `incoming`. */
            kmip_connection *connection = NULL;
            kmip_incoming_handshake(incoming, &connection, error);
            return connection;
        }
    }
    kmip_incoming_free(incoming);
    return NULL;
}
```

The first of these reads starts the time of the handshake (`handshake_timeout_ms`),
which is for all of them and the handshake together. Past it, the read fails
with `KMIP_STATUS_TIMEOUT`; if the other end closes the connection before, with
`KMIP_STATUS_CONNECTION`. After either the connection is of no use: `kmip_incoming_free`.

Believe that header only if nobody but the balancer can reach the port: whoever
can reach it writes there the address they want.

### Stopping

`kmip_listener_close` stops a thread that accepts: the
call that waits returns `KMIP_STATUS_LISTENER_CLOSED` within a few
milliseconds (the library looks every 10 ms), whatever `accept_timeout_ms`
says, and so does every call after it. The thread ends its loop there; the
program waits for it, then frees the listener:

```c
#include <pthread.h>

static void *accept_until_closed(void *argument)
{
    const kmip_listener *listener = argument;
    for (;;) {
        kmip_connection *connection = NULL;
        kmip_error *error = NULL;
        kmip_status status = kmip_listener_accept(listener, &connection, &error);
        if (status == KMIP_STATUS_OK) {
            /* ... kmip_connection_serve(connection, &handler, NULL, NULL) ... */
            kmip_connection_free(connection);
            continue;
        }
        bool again = status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS;
        if (!again && status != KMIP_STATUS_LISTENER_CLOSED) {
            fprintf(stderr, "no longer accepting: %s\n", kmip_error_message(error));
        }
        kmip_error_free(error);
        if (!again) {
            return NULL; /* closed by another thread, or it cannot accept: the end */
        }
    }
}

static void stop(kmip_listener *listener, pthread_t accepting)
{
    kmip_listener_close(listener);
    pthread_join(accepting, NULL);
    kmip_listener_free(listener);
}
```

`kmip_listener_free` also interrupts a call that waits, and waits for it to
return before it frees; what it cannot do is stop a thread from starting
another call with a listener already freed. That is why the thread is
joined between the two. The servers whose handshake was under way when the
listener is closed are closed.

The connections already accepted go on. To end one that another thread
serves, call `kmip_connection_close` with it: its `kmip_connection_serve`
returns `KMIP_STATUS_CONNECTION` at once. The connection is freed after
that, when no thread uses it:

```c
#include <pthread.h>

static void stop_serving(kmip_connection *connection, pthread_t serving)
{
    kmip_connection_close(connection);
    pthread_join(serving, NULL);
    kmip_connection_free(connection);
}
```

### More than one server at a time

`kmip_listener_accept` hands out one connection, and
`kmip_connection_serve` stays on it until it ends. The listener can be
shared between threads; a connection is for one thread. To serve several
servers at once, give each connection to a thread:

```c
#include <pthread.h>

static uint32_t on_put_for_all(void *user, const kmip_put_request *put, kmip_refusal *refusal)
{
    (void)user;
    (void)put;
    (void)refusal;
    return 0;
}

static void *serve_one(void *argument)
{
    kmip_connection *connection = argument;
    /* The handler is read on every request: it lives as long as the call. */
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.on_put = on_put_for_all;
    kmip_connection_serve(connection, &handler, NULL, NULL);
    kmip_connection_free(connection);
    return NULL;
}

static void accept_all(const kmip_listener *listener)
{
    for (;;) {
        kmip_connection *connection = NULL;
        kmip_error *error = NULL;
        kmip_status status = kmip_listener_accept(listener, &connection, &error);
        if (status != KMIP_STATUS_OK) {
            bool again = status == KMIP_STATUS_TIMEOUT || status == KMIP_STATUS_TLS;
            if (!again && status != KMIP_STATUS_LISTENER_CLOSED) {
                fprintf(stderr, "no longer accepting: %s\n", kmip_error_message(error));
            }
            kmip_error_free(error);
            if (again) {
                continue;
            }
            return; /* the listener was closed, or it cannot accept */
        }
        pthread_t thread;
        if (pthread_create(&thread, NULL, serve_one, connection) == 0) {
            pthread_detach(thread);
        } else {
            kmip_connection_free(connection);
        }
    }
}
```

The functions of a handler shared by several threads are then called by
several threads at once: what they share needs a lock.

## Answering on the client's connection

A server can also send its requests on a connection the client opened,
after the two exchange roles with *Set Endpoint Role*. `kmip_client_serve`
asks for the exchange and answers until the server gives the role back or
closes:

```c
static uint32_t on_notify(void *user, const kmip_notify_request *notification,
                          kmip_refusal *refusal)
{
    (void)user;
    (void)refusal;
    const char *id = notification->unique_identifier.text; /* null if it is not a text */
    printf("%s changed\n", id != NULL ? id : "an object");
    return 0;
}

static kmip_status wait_for_news(kmip_client *client, kmip_error **error)
{
    kmip_handler handler = KMIP_HANDLER_INIT;
    handler.on_notify = on_notify;
    uint32_t how = 0;
    kmip_status status = kmip_client_serve(client, &handler, &how, error);
    if (status == KMIP_STATUS_OK && how == KMIP_SERVE_END_ROLES_RESTORED) {
        /* The client can send requests again. */
    }
    return status;
}
```

It needs a persistent connection straight over TLS (the default): over HTTPS, or
with `KMIP_CONNECTION_PER_REQUEST`, it fails with `KMIP_STATUS_CONFIGURATION`
before anything is sent. Waiting for each
request is subject to the client's timeout: connect with a negative
`timeout_ms` to wait for as long as it takes.

## Customising the Query answer

By default the library answers *Query* with the five operations above and
every object type of the request's KMIP version. `on_query` receives that
answer already filled and changes what it wants:

```c
static uint32_t on_query(void *user, const kmip_query_request *query, uint32_t version,
                         kmip_query_response *response, kmip_refusal *refusal)
{
    (void)user;
    (void)query;   /* what the server asked for: query->query_functions */
    (void)version; /* the KMIP version of the request, a KMIP_VERSION_* */
    (void)refusal;
    response->vendor_identification = "Example Client 1.0";
    return 0;
}
```

In this function memory goes the other way: what it puts
in the response is read by the library **after** the function returns. It
must stay valid until the request has been answered, that is, until the
next function of the handler is called or the serving call returns. Text
and arrays that live as long as the program, as here, are the simple way.
The fields the library filled belong to the library: replace their
pointers, do not free them.

*Application Namespace*, *Defaults Information*, *Protection Storage Masks* and
*Credential Information* are only in the answer of a server, as KMIP says. With one of
them in yours the server is told *General Failure*, from 2.0.0 on.

## Answering Discover Versions and Set Endpoint Role

From 2.0.0 on, `on_discover_versions` answers *Discover Versions* and `on_set_endpoint_role`
*Set Endpoint Role*, as `on_query` answers *Query*, with the same rule for the memory.

The first starts from the versions of the library that the server lists, or all if it
lists none, and may leave some out; with another, the server is told *General Failure*.

The second is asked to take a role, and the roles of the request and of the answer are
**of this program**, not of the server. The end that is the client sends the next
request. An example, while `kmip_client_serve` answers a server:

1. The server has no more to send, and asks this program to be the client
   (`KMIP_ENDPOINT_ROLE_CLIENT`).
2. If the answer is `KMIP_ENDPOINT_ROLE_CLIENT`, as the library's is, this program is the client
   again: `kmip_client_serve` ends with `KMIP_SERVE_END_ROLES_RESTORED`, and the next request is this program's
   to send.
3. If the function refuses, or answers `KMIP_ENDPOINT_ROLE_SERVER`, this program goes on as the
   server: `kmip_client_serve` does not end, and the next request is still the other end's.

A refusal leaves the role as it was, and what counts is the role at the end of the
message. If a server asks twice in one message, and this program takes the role of the
client in the first and refuses the second, it is the client.

This handler says only the newest version, and does not take the role back:

```c
static uint32_t on_discover_versions(void *user, const kmip_discover_versions_request *request,
                                     uint32_t version, kmip_discover_versions_response *response,
                                     kmip_refusal *refusal)
{
    (void)user, (void)request, (void)version, (void)refusal;
    if (response->protocol_versions.count > 1) {
        response->protocol_versions.count = 1; /* the newest of them alone */
    }
    return 0;
}

static uint32_t on_set_endpoint_role(void *user, const kmip_set_endpoint_role_request *request,
                                     uint32_t version, kmip_set_endpoint_role_response *response,
                                     kmip_refusal *refusal)
{
    (void)user, (void)request, (void)version, (void)response;
    kmip_refusal_set_message(refusal, "not now");
    return KMIP_RESULT_REASON_PERMISSION_DENIED;
}
```

## Carrying the messages yourself

`kmip_respond` turns one request message of a server into its response,
without touching a connection: for a program that receives the bytes some
other way.

```c
static kmip_status answer_one(const kmip_handler *handler, const uint8_t *message, size_t len,
                              kmip_error **error)
{
    kmip_bytes request = {message, len};   /* one whole request message, in TTLV */
    kmip_buffer reply = KMIP_BUFFER_INIT;
    uint32_t role = 0;                     /* KMIP_ENDPOINT_ROLE_* after this request */
    kmip_status status = kmip_respond(handler, request, NULL, &reply, &role, error);
    if (status == KMIP_STATUS_OK) {
        /* ... send reply.data, reply.len back to the server ... */
    }
    kmip_buffer_free(&reply);
    return status;
}
```

A request the library cannot read is still answered: the reply is then a
KMIP error response for the server, and the call succeeds.

The null is for a `kmip_responding`: `time_stamp` is the *Time Stamp* of the
response, in seconds since 1970 (null: now), and `max_message_size`, `max_depth`
and `max_message_items` the most bytes, the deepest nesting and the most items of
the request (0: 16 MiB, 64 levels, and 262,144, or one for each 64 bytes of the
first if that is more). A request over them is answered with *Invalid Message*.
From 1.6.0 on the answer has at most the bytes that the *Maximum Response Size* of
the request says, and at most `max_message_size`, or 64 KiB if that is more:
what does not fit is refused with *Response Too Large*.

On a connection of a listener, `kmip_connection_receive` and
`kmip_connection_reply` do what `kmip_connection_serve` does, one message at a
time: for a program that does something between two of them. The `data` of the
request is null when the server closed the connection. The times and the limits
are those of the listener.

```c
static kmip_status serve_by_hand(kmip_connection *connection, const kmip_handler *handler,
                                 kmip_error **error)
{
    for (;;) {
        kmip_buffer request = KMIP_BUFFER_INIT;
        kmip_status status = kmip_connection_receive(connection, &request, error);
        if (status != KMIP_STATUS_OK || request.data == NULL) {
            return status; /* it failed, or the server closed the connection */
        }
        kmip_bytes message = {request.data, request.len};
        kmip_buffer reply = KMIP_BUFFER_INIT;
        status = kmip_respond(handler, message, NULL, &reply, NULL, error);
        if (status == KMIP_STATUS_OK) {
            kmip_bytes response = {reply.data, reply.len};
            status = kmip_connection_reply(connection, response, error);
        }
        kmip_buffer_free(&reply);
        kmip_buffer_free(&request);
        if (status != KMIP_STATUS_OK) {
            return status;
        }
    }
}
```

Over HTTPS each request chooses its encoding: `kmip_connection_encoding` says
that of the last one received, which its answer goes in, also in a function of
the handler. It is TTLV before the first.

A request over HTTPS whose JSON or XML cannot be read is answered `400 Bad
Request`, and the program does not hear of it. With `hand_over_unreadable` in
the options, `kmip_connection_receive` returns `KMIP_STATUS_INVALID_RESPONSE`,
as it does without HTTPS, and the connection goes on: answer with
`kmip_connection_reply`, and receive again. `kmip_connection_serve` ends with
that error, unanswered; after `kmip_connection_reply` it can be called again.
The answer to give is that of `kmip_respond` to what is not KMIP, *Invalid
Message*.

A request whose HTTP head cannot be read is answered `400 Bad Request`, and
one over the largest size `413 Content Too Large`. Then
`kmip_connection_receive` and `kmip_connection_serve` fail with
`KMIP_STATUS_HTTP`, and the connection is over: the next
`kmip_connection_receive` gives a null `data`.

These are from 1.5.0 on.

## Limits

- **Blocking only.** The asynchronous pool does not answer the server's
  requests; a listener runs on a thread of the program.
- **Credentials in the server's requests are not looked at.** The server
  is authenticated by TLS when the connection is opened.
- **Vendor fields in a request the server sends are not kept**
  ([vendors.md](../vendors.md#limits)).
- **Tested without a real server.** No server that sends these requests
  was at hand: the tests play the server's part with the library's own
  client, over real TLS on the loopback interface. `cargo test -p
  kmipkit-ffi` runs `listener.c` that way, and compares what it prints
  with this page.
