/*
 * The C side of the listeners: the library calls these functions, which
 * call the Go functions of listeners.go with the cgo.Handle of the Go
 * function as an integer. No Go pointer is ever given to C.
 */

#ifndef KMIPKIT_AGILITY_GO_SHIM_H
#define KMIPKIT_AGILITY_GO_SHIM_H

#include <stdint.h>

#include "kmipkit_agility.h"

/* kmip_agility_guard_on_finding with the listener of handle; 0: none. */
kmip_status kmipkit_agility_go_on_finding(const kmip_agility_guard *guard, uintptr_t handle,
                                          kmip_agility_error **error);

/* kmip_agility_store_on_change with the listener of handle; 0: none. */
kmip_status kmipkit_agility_go_on_change(const kmip_agility_store *store, uintptr_t handle,
                                         kmip_agility_error **error);

/* Whether this thread is in a function that gives a connection. */
int kmipkit_agility_go_connecting(void);
/* Has connection ask the function of handle. */
void kmipkit_agility_go_ask(kmip_agility_connection *connection, uintptr_t handle);

#endif
