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

/*
 * The certificates (certificates.go) came with kmipkit_agility_c 1.2.0: not
 * linked as the others are, so that the package still loads an older library
 * (as those of shim.h of the core's module). They may be called only if
 * kmipkit_agility_go_certificates_present is not 0.
 */
int kmipkit_agility_go_certificates_present(void);
kmip_status kmipkit_agility_go_certificates_start(uint64_t within_seconds, uint32_t page_size,
                                                  uint32_t version, kmip_agility_steps **out,
                                                  kmip_agility_error **error);
kmip_status kmipkit_agility_go_renewal_start(const kmip_agility_renewal *renewal, uint32_t version,
                                             kmip_agility_steps **out, kmip_agility_error **error);

/*
 * The inventory without policies, the CBOM with certificates and what follows
 * came with kmipkit_agility_c 1.3.0: in the same way, only if
 * kmipkit_agility_go_from_130 is not 0.
 */
int kmipkit_agility_go_from_130(void);
kmip_status kmipkit_agility_go_inventory_start(uint32_t page_size, uint32_t version,
                                               kmip_agility_steps **out,
                                               kmip_agility_error **error);
kmip_status kmipkit_agility_go_inventory_cbom(const char *inventory, const char *certificates,
                                              char **out, kmip_agility_error **error);
kmip_status kmipkit_agility_go_policy_recipe(const kmip_agility_policy *policy, const char *recipe,
                                             kmip_agility_key_request *out, uint64_t *rotate_every,
                                             kmip_agility_error **error);
kmip_status kmipkit_agility_go_policy_under(const kmip_agility_policy *policy,
                                            const kmip_agility_policy *floor,
                                            kmip_agility_policy **out, kmip_agility_error **error);
kmip_status kmipkit_agility_go_sign_with(const kmip_agility_signing_key *key, const char *text,
                                         const char *digest, char **out,
                                         kmip_agility_error **error);

kmip_status kmipkit_agility_go_central_clients(const kmip_agility_central *central, char **json,
                                               kmip_agility_error **error);
kmip_status kmipkit_agility_go_central_policies(const kmip_agility_central *central,
                                                kmip_agility_strings **names,
                                                kmip_agility_strings **identifiers,
                                                kmip_agility_error **error);
kmip_status kmipkit_agility_go_status_has_trouble(const char *json, bool *trouble,
                                                  kmip_agility_error **error);
/*
 * A connection asked for each time came with kmipkit_agility_c 1.5.0: in the
 * same way, only if kmipkit_agility_go_from_150 is not 0.
 */
int kmipkit_agility_go_from_150(void);
/* Whether this thread is in a function that gives a connection. */
int kmipkit_agility_go_connecting(void);
/* Has connection ask the function of handle. */
void kmipkit_agility_go_ask(kmip_agility_connection *connection, uintptr_t handle);
kmip_status kmipkit_agility_go_connecting_use(kmip_agility_connecting *connecting,
                                              const kmip_agility_connection *connection,
                                              kmip_agility_error **error);
kmip_status kmipkit_agility_go_connecting_fail(kmip_agility_connecting *connecting,
                                               const char *reason, kmip_agility_error **error);

/* These may be called always: with an older library, KMIP_ID_TEXT. */
uint32_t kmipkit_agility_go_step_identifier_kind(const kmip_agility_step *step);
uint32_t kmipkit_agility_go_named_kind(const kmip_agility_error *error);
uint32_t kmipkit_agility_go_replaced_kind(const kmip_agility_error *error, size_t index);
uint32_t kmipkit_agility_go_waiting_kind(const kmip_agility_error *error, size_t index);

#endif
