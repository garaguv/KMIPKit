#include "shim.h"

#include "_cgo_export.h"

static void finding(void *user, const kmip_agility_finding *found) {
    goAgilityFinding((uintptr_t)user, (kmip_agility_finding *)found);
}

static void change(void *user, const kmip_agility_change *changed) {
    goAgilityChange((uintptr_t)user, (kmip_agility_change *)changed);
}

kmip_status kmipkit_agility_go_on_finding(const kmip_agility_guard *guard, uintptr_t handle,
                                          kmip_agility_error **error) {
    return kmip_agility_guard_on_finding(guard, handle ? finding : NULL, (void *)handle, error);
}

kmip_status kmipkit_agility_go_on_change(const kmip_agility_store *store, uintptr_t handle,
                                         kmip_agility_error **error) {
    return kmip_agility_store_on_change(store, handle ? change : NULL, (void *)handle, error);
}

/* The certificates: shim.h says why these are not linked. */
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
