/*
 * A relay between a client and a port of this machine which, once told to,
 * passes what the client sends a byte at a time: a peer whose bytes trickle,
 * whatever TLS puts in them. It carries one connection, on a thread of its
 * own. For the tests in C and C++, on Unix; it needs _POSIX_C_SOURCE.
 */
#ifndef KMIPKIT_TESTS_RELAY_H
#define KMIPKIT_TESTS_RELAY_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* An end that is gone is an error of send, not a signal. macOS has an option
 * of the socket for it, which _POSIX_C_SOURCE hides, and no flag. */
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#if defined(__APPLE__) && !defined(SO_NOSIGPIPE)
#define SO_NOSIGPIPE 0x1022
#endif

struct relay {
    int listening;
    uint16_t port; /* where the client connects */
    uint16_t to;   /* where the relay does */
    int pause_ms;  /* after each byte of the client; 0: no trickle */
    pthread_t thread;
};

static struct sockaddr_in relay_address(uint16_t port)
{
    struct sockaddr_in address;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr("127.0.0.1");
    return address;
}

/* All of it, a byte at a time if the relay was told to; 0 if the other end
 * is gone. */
static int relay_pass(struct relay *relay, int to, const char *bytes, ssize_t len, int trickles)
{
    while (len > 0) {
        int pause = trickles ? __atomic_load_n(&relay->pause_ms, __ATOMIC_SEQ_CST) : 0;
        ssize_t sent = send(to, bytes, pause > 0 ? 1 : (size_t)len, MSG_NOSIGNAL);
        if (sent <= 0) {
            return 0;
        }
        bytes += sent;
        len -= sent;
        if (pause > 0) {
            struct timespec wait;
            wait.tv_sec = pause / 1000;
            wait.tv_nsec = (pause % 1000) * 1000000L;
            nanosleep(&wait, NULL);
        }
    }
    return 1;
}

static void *relay_run(void *argument)
{
    struct relay *relay = (struct relay *)argument;
    int client = accept(relay->listening, NULL, NULL);
    int server = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = relay_address(relay->to);
#ifdef SO_NOSIGPIPE
    int on = 1;
    setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
    setsockopt(server, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    int open = client >= 0
        && connect(server, (struct sockaddr *)&address, sizeof address) == 0;
    while (open) {
        struct pollfd ends[2];
        memset(ends, 0, sizeof ends);
        ends[0].fd = client;
        ends[1].fd = server;
        ends[0].events = ends[1].events = POLLIN;
        if (poll(ends, 2, -1) <= 0) {
            break;
        }
        for (int from = 0; from < 2 && open; from++) {
            if (ends[from].revents != 0) {
                char bytes[4096];
                ssize_t len = recv(ends[from].fd, bytes, sizeof bytes, 0);
                open = len > 0 && relay_pass(relay, ends[1 - from].fd, bytes, len, from == 0);
            }
        }
    }
    close(client);
    close(server);
    return NULL;
}

/* Starts a relay to the port `to`: the client connects to `relay->port`. */
static int relay_start(struct relay *relay, uint16_t to)
{
    memset(relay, 0, sizeof *relay);
    relay->to = to;
    relay->listening = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = relay_address(0);
    socklen_t size = sizeof address;
    if (bind(relay->listening, (struct sockaddr *)&address, sizeof address) != 0
        || listen(relay->listening, 1) != 0
        || getsockname(relay->listening, (struct sockaddr *)&address, &size) != 0) {
        return 0;
    }
    relay->port = ntohs(address.sin_port);
    return pthread_create(&relay->thread, NULL, relay_run, relay) == 0;
}

/* From now on, `pause_ms` after each byte the client sends. */
static void relay_trickle(struct relay *relay, int pause_ms)
{
    __atomic_store_n(&relay->pause_ms, pause_ms, __ATOMIC_SEQ_CST);
}

/* Waits for the connection to end, at either end. */
static void relay_end(struct relay *relay)
{
    pthread_join(relay->thread, NULL);
    close(relay->listening);
}

#endif
