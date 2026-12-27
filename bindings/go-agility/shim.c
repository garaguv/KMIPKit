#include "shim.h"

#include "_cgo_export.h"

static void finding(void *user, const kmip_agility_finding *found) {
    goAgilityFinding((uintptr_t)user, (kmip_agility_finding *)found);
}

static void change(void *user, const kmip_agility_change *changed) {
    goAgilityChange((uintptr_t)user, (kmip_agility_change *)changed);
}

static _Thread_local int connecting_now;

static void connect_function(void *user, kmip_agility_connecting *connecting) {
    connecting_now++;
    goAgilityConnect((uintptr_t)user, connecting);
    connecting_now--;
}

int kmipkit_agility_go_connecting(void) { return connecting_now; }

void kmipkit_agility_go_ask(kmip_agility_connection *connection, uintptr_t handle) {
    connection->connect = connect_function;
    connection->connect_user = (void *)handle;
}

kmip_status kmipkit_agility_go_on_finding(const kmip_agility_guard *guard, uintptr_t handle,
                                          kmip_agility_error **error) {
    return kmip_agility_guard_on_finding(guard, handle ? finding : NULL, (void *)handle, error);
}

kmip_status kmipkit_agility_go_on_change(const kmip_agility_store *store, uintptr_t handle,
                                         kmip_agility_error **error) {
    return kmip_agility_store_on_change(store, handle ? change : NULL, (void *)handle, error);
}

/* The certificates and what 1.3.0 added: shim.h says why these are not linked. */
#ifdef _WIN32
#include <windows.h>
static void *symbol(const char *name) {
    HMODULE library = GetModuleHandleA("kmipkit_agility_c.dll");
    return library ? (void *)GetProcAddress(library, name) : NULL;
}
#define IF_PRESENT(name) ((__typeof__(&name))symbol(#name))
#else
#pragma weak kmip_agility_certificates_start
#pragma weak kmip_agility_renewal_start
#pragma weak kmip_agility_inventory_start
#pragma weak kmip_agility_inventory_cbom
#pragma weak kmip_agility_policy_recipe
#pragma weak kmip_agility_policy_under
#pragma weak kmip_agility_central_clients
#pragma weak kmip_agility_central_policies
#pragma weak kmip_agility_signing_key_sign_with
#pragma weak kmip_agility_step_identifier_kind
#pragma weak kmip_agility_error_named_kind
#pragma weak kmip_agility_error_replaced_kind
#pragma weak kmip_agility_error_waiting_kind
#pragma weak kmip_agility_status_has_trouble
#pragma weak kmip_agility_connecting_use
#pragma weak kmip_agility_connecting_fail
#define IF_PRESENT(name) (&name)
#endif

int kmipkit_agility_go_certificates_present(void) {
    return IF_PRESENT(kmip_agility_certificates_start) != NULL &&
           IF_PRESENT(kmip_agility_renewal_start) != NULL;
}

kmip_status kmipkit_agility_go_certificates_start(uint64_t within_seconds, uint32_t page_size,
                                                  uint32_t version, kmip_agility_steps **out,
                                                  kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_certificates_start)(within_seconds, page_size, version, out,
                                                       error);
}

kmip_status kmipkit_agility_go_renewal_start(const kmip_agility_renewal *renewal, uint32_t version,
                                             kmip_agility_steps **out, kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_renewal_start)(renewal, version, out, error);
}

int kmipkit_agility_go_from_130(void) {
    return IF_PRESENT(kmip_agility_inventory_start) != NULL &&
           IF_PRESENT(kmip_agility_inventory_cbom) != NULL &&
           IF_PRESENT(kmip_agility_policy_recipe) != NULL &&
           IF_PRESENT(kmip_agility_policy_under) != NULL &&
           IF_PRESENT(kmip_agility_central_clients) != NULL &&
           IF_PRESENT(kmip_agility_central_policies) != NULL &&
           IF_PRESENT(kmip_agility_signing_key_sign_with) != NULL &&
           IF_PRESENT(kmip_agility_step_identifier_kind) != NULL &&
           IF_PRESENT(kmip_agility_status_has_trouble) != NULL;
}

int kmipkit_agility_go_from_150(void) {
    return IF_PRESENT(kmip_agility_connecting_use) != NULL &&
           IF_PRESENT(kmip_agility_connecting_fail) != NULL;
}

kmip_status kmipkit_agility_go_connecting_use(kmip_agility_connecting *connecting,
                                              const kmip_agility_connection *connection,
                                              kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_connecting_use)(connecting, connection, error);
}

kmip_status kmipkit_agility_go_connecting_fail(kmip_agility_connecting *connecting,
                                               const char *reason, kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_connecting_fail)(connecting, reason, error);
}

kmip_status kmipkit_agility_go_status_has_trouble(const char *json, bool *trouble,
                                                  kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_status_has_trouble)(json, trouble, error);
}

kmip_status kmipkit_agility_go_inventory_start(uint32_t page_size, uint32_t version,
                                               kmip_agility_steps **out,
                                               kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_inventory_start)(page_size, version, out, error);
}

kmip_status kmipkit_agility_go_inventory_cbom(const char *inventory, const char *certificates,
                                              char **out, kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_inventory_cbom)(inventory, certificates, out, error);
}

kmip_status kmipkit_agility_go_policy_recipe(const kmip_agility_policy *policy, const char *recipe,
                                             kmip_agility_key_request *out, uint64_t *rotate_every,
                                             kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_policy_recipe)(policy, recipe, out, rotate_every, error);
}

kmip_status kmipkit_agility_go_policy_under(const kmip_agility_policy *policy,
                                            const kmip_agility_policy *floor,
                                            kmip_agility_policy **out, kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_policy_under)(policy, floor, out, error);
}

kmip_status kmipkit_agility_go_central_clients(const kmip_agility_central *central, char **json,
                                               kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_central_clients)(central, json, error);
}

kmip_status kmipkit_agility_go_central_policies(const kmip_agility_central *central,
                                                kmip_agility_strings **names,
                                                kmip_agility_strings **identifiers,
                                                kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_central_policies)(central, names, identifiers, error);
}

uint32_t kmipkit_agility_go_step_identifier_kind(const kmip_agility_step *step) {
    return kmipkit_agility_go_from_130() ? IF_PRESENT(kmip_agility_step_identifier_kind)(step)
                                         : KMIP_ID_TEXT;
}

uint32_t kmipkit_agility_go_named_kind(const kmip_agility_error *error) {
    return IF_PRESENT(kmip_agility_error_named_kind) != NULL
               ? IF_PRESENT(kmip_agility_error_named_kind)(error)
               : KMIP_ID_TEXT;
}

uint32_t kmipkit_agility_go_replaced_kind(const kmip_agility_error *error, size_t index) {
    return IF_PRESENT(kmip_agility_error_replaced_kind) != NULL
               ? IF_PRESENT(kmip_agility_error_replaced_kind)(error, index)
               : KMIP_ID_TEXT;
}

uint32_t kmipkit_agility_go_waiting_kind(const kmip_agility_error *error, size_t index) {
    return IF_PRESENT(kmip_agility_error_waiting_kind) != NULL
               ? IF_PRESENT(kmip_agility_error_waiting_kind)(error, index)
               : KMIP_ID_TEXT;
}

kmip_status kmipkit_agility_go_sign_with(const kmip_agility_signing_key *key, const char *text,
                                         const char *digest, char **out,
                                         kmip_agility_error **error) {
    return IF_PRESENT(kmip_agility_signing_key_sign_with)(key, text, digest, out, error);
}
