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
