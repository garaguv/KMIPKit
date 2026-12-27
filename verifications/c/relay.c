/*
 * The relay of the checks of connections that are lost (relay.h): one thread,
 * which looks at its orders every few milliseconds.
 */

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <process.h>
#else
/* What macOS hides from a program that asks for POSIX alone. */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#endif

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "relay.h"
#include "verify.h"

#ifdef _WIN32
typedef SOCKET end;
typedef int length_of;
typedef volatile LONG shared;
#define NO_END INVALID_SOCKET
#define close_end closesocket
#define SELECT_ENDS(last) 0
#define load(value) InterlockedCompareExchange(value, 0, 0)
#define add_one(value) InterlockedIncrement(value)
#define store(value, new) InterlockedExchange(value, new)
#define swap(value, old, new) (InterlockedCompareExchange(value, new, old) == (old))
#define nap() Sleep(1)
#else
typedef int end;
typedef socklen_t length_of;
typedef atomic_long shared;
#define NO_END (-1)
#define close_end close
#define SELECT_ENDS(last) ((last) + 1)
#define load(value) atomic_load(value)
#define add_one(value) atomic_fetch_add(value, 1)
#define store(value, new) atomic_store(value, new)
#define nap() nanosleep(&(struct timespec){0, 1000000}, NULL)
static bool swap(shared *value, long old, long new)
{
    return atomic_compare_exchange_strong(value, &old, new);
}
#endif

/* shortcut: connections at once, more only if a check needs them. */
enum { PAIRS = 8 };

struct relay {
    end listener;
    uint16_t port;
    char *host;
    char service[6];
    shared order;
    shared connections;
    /* The two ends of each connection: the client's and the server's. */
    end pairs[PAIRS][2];
#ifdef _WIN32
    HANDLE thread;
#else
    pthread_t thread;
#endif
};

static void close_pair(end pair[2])
{
    for (int i = 0; i < 2; i++) {
        if (pair[i] != NO_END) {
            (void)close_end(pair[i]);
            pair[i] = NO_END;
        }
    }
}

static end connect_to(const relay *r)
{
    struct addrinfo hints = {0}, *found = NULL;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(r->host, r->service, &hints, &found) != 0) {
        return NO_END;
    }
    end made = NO_END;
    for (const struct addrinfo *at = found; at != NULL && made == NO_END; at = at->ai_next) {
        made = socket(at->ai_family, at->ai_socktype, at->ai_protocol);
        if (made != NO_END && connect(made, at->ai_addr, (length_of)at->ai_addrlen) != 0) {
            (void)close_end(made);
            made = NO_END;
        }
    }
    freeaddrinfo(found);
    return made;
}

static void take(relay *r)
{
    end client = accept(r->listener, NULL, NULL);
    if (client == NO_END) {
        return;
    }
#ifdef SO_NOSIGPIPE
    int on = 1;
    (void)setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    for (int i = 0; i < PAIRS; i++) {
        if (r->pairs[i][0] == NO_END) {
            r->pairs[i][0] = client;
            r->pairs[i][1] = connect_to(r);
            if (r->pairs[i][1] == NO_END) {
                close_pair(r->pairs[i]);
                return;
            }
#ifdef SO_NOSIGPIPE
            (void)setsockopt(r->pairs[i][1], SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
            (void)add_one(&r->connections);
            return;
        }
    }
    (void)close_end(client);
}

/* Passes what one end has to the other, or cuts; false if the connection is over. */
static bool pass(relay *r, end pair[2], int from)
{
    char bytes[1 << 14];
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    long long left = recv(pair[from], bytes, sizeof bytes, 0);
    if (left <= 0 || swap(&r->order, from == 0 ? RELAY_CUT_REQUEST : RELAY_CUT_ANSWER, RELAY_PASS)) {
        return false;
    }
    for (const char *next = bytes; left > 0;) {
#ifdef _WIN32
        long long sent = send(pair[1 - from], next, (int)left, flags);
#else
        long long sent = send(pair[1 - from], next, (size_t)left, flags);
#endif
        if (sent <= 0) {
            return false;
        }
        next += sent;
        left -= sent;
    }
    return true;
}

static void work(relay *r)
{
    while (load(&r->order) != RELAY_END) {
        if (load(&r->order) == RELAY_CLOSE_ALL) {
            for (int i = 0; i < PAIRS; i++) {
                close_pair(r->pairs[i]);
            }
            (void)swap(&r->order, RELAY_CLOSE_ALL, RELAY_PASS);
        }
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(r->listener, &ready);
        end last = r->listener;
        for (int i = 0; i < PAIRS; i++) {
            for (int side = 0; side < 2 && r->pairs[i][0] != NO_END; side++) {
                FD_SET(r->pairs[i][side], &ready);
                last = r->pairs[i][side] > last ? r->pairs[i][side] : last;
            }
        }
        struct timeval wait = {0, 5000};
        if (select(SELECT_ENDS(last), &ready, NULL, NULL, &wait) <= 0) {
            continue;
        }
        for (int i = 0; i < PAIRS; i++) {
            for (int side = 0; side < 2 && r->pairs[i][0] != NO_END; side++) {
                if (FD_ISSET(r->pairs[i][side], &ready) && !pass(r, r->pairs[i], side)) {
                    close_pair(r->pairs[i]);
                }
            }
        }
        if (FD_ISSET(r->listener, &ready)) {
            take(r);
        }
    }
}

#ifdef _WIN32
static unsigned __stdcall relay_thread(void *r)
{
    work(r);
    return 0;
}
#else
static void *relay_thread(void *r)
{
    work(r);
    return NULL;
}
#endif

relay *relay_new(const char *host, uint16_t port)
{
#ifdef _WIN32
    WSADATA ignored;
    (void)WSAStartup(MAKEWORD(2, 2), &ignored);
#endif
    relay *r = allocate(sizeof *r);
    memset(r, 0, sizeof *r);
    for (int i = 0; i < PAIRS; i++) {
        r->pairs[i][0] = r->pairs[i][1] = NO_END;
    }
    r->host = copy_text(host);
    snprintf(r->service, sizeof r->service, "%u", (unsigned)port);
    struct sockaddr_in here = {0};
    here.sin_family = AF_INET;
    here.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    length_of size = sizeof here;
    r->listener = socket(AF_INET, SOCK_STREAM, 0);
    bool ready = r->listener != NO_END &&
                 bind(r->listener, (const struct sockaddr *)&here, size) == 0 &&
                 listen(r->listener, PAIRS) == 0 &&
                 getsockname(r->listener, (struct sockaddr *)&here, &size) == 0;
    r->port = ntohs(here.sin_port);
#ifdef _WIN32
    r->thread = ready ? (HANDLE)_beginthreadex(NULL, 0, relay_thread, r, 0, NULL) : NULL;
    ready = r->thread != NULL;
#else
    ready = ready && pthread_create(&r->thread, NULL, relay_thread, r) == 0;
#endif
    if (!ready) {
        if (r->listener != NO_END) {
            (void)close_end(r->listener);
        }
        free(r->host);
        free(r);
        return NULL;
    }
    return r;
}

uint16_t relay_port(const relay *r)
{
    return r->port;
}

unsigned relay_connections(relay *r)
{
    return (unsigned)load(&r->connections);
}

void relay_tell(relay *r, relay_order order)
{
    (void)store(&r->order, order);
    while (order == RELAY_CLOSE_ALL && load(&r->order) == RELAY_CLOSE_ALL) {
        nap();
    }
}

void relay_free(relay *r)
{
    relay_tell(r, RELAY_END);
#ifdef _WIN32
    (void)WaitForSingleObject(r->thread, INFINITE);
    (void)CloseHandle(r->thread);
#else
    (void)pthread_join(r->thread, NULL);
#endif
    for (int i = 0; i < PAIRS; i++) {
        close_pair(r->pairs[i]);
    }
    (void)close_end(r->listener);
    free(r->host);
    free(r);
}
