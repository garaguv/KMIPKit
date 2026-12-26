/*
 * A relay of this program, on its own machine, between the client and the
 * server: it passes the bytes as they are, and closes the connection when a
 * check says. No server is asked to misbehave, and a Create is cut before the
 * server has it, so that no key is left that nobody knows of.
 */

#ifndef KMIPKIT_VERIFY_RELAY_H
#define KMIPKIT_VERIFY_RELAY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct relay relay;

/* What it does with the next bytes. */
typedef enum relay_order {
    RELAY_PASS,
    /* Closes the connection when the client sends, and the server gets nothing. */
    RELAY_CUT_REQUEST,
    /* Closes it when the server answers, and the client gets nothing. */
    RELAY_CUT_ANSWER,
    /* Closes every connection it has now. */
    RELAY_CLOSE_ALL,
    /* For relay_free(). */
    RELAY_END
} relay_order;

/* Listens at 127.0.0.1, at a port the system chooses, for connections to `host`; NULL if it could
 * not. relay_free() ends it. */
relay *relay_new(const char *host, uint16_t port);
uint16_t relay_port(const relay *r);
/* How many connections it has had. */
unsigned relay_connections(relay *r);
/* Gives it an order; RELAY_CLOSE_ALL is done when this returns. */
void relay_tell(relay *r, relay_order order);
void relay_free(relay *r);

#ifdef __cplusplus
}
#endif

#endif
