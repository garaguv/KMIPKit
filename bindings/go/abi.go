package kmipkit

/*
#if !defined(_WIN32) && !defined(__APPLE__)
#define _GNU_SOURCE
#endif
#include <stdlib.h>
#include <string.h>
#include "kmipkit.h"

// The file the shared library was loaded from, to free; NULL when it is
// linked into the program or cannot be told.
#if defined(_WIN32)
#include <windows.h>
static char *kmipkit_go_library_file(void)
{
    // By its name: the address of a function of a DLL can be that of a jump in
    // the program.
    HMODULE module = GetModuleHandleA("kmipkit_c.dll");
    WCHAR path[4096];
    DWORD length;
    char *utf8;
    int size;
    if (module == NULL) {
        return NULL;
    }
    length = GetModuleFileNameW(module, path, 4096);
    if (length == 0 || length >= 4096) {
        return NULL;
    }
    size = WideCharToMultiByte(CP_UTF8, 0, path, -1, NULL, 0, NULL, NULL);
    utf8 = size > 0 ? malloc((size_t)size) : NULL;
    if (utf8 != NULL) {
        WideCharToMultiByte(CP_UTF8, 0, path, -1, utf8, size, NULL, NULL);
    }
    return utf8;
}
#elif defined(__APPLE__)
#include <dlfcn.h>
static char *kmipkit_go_library_file(void)
{
    Dl_info library, here;
    if (dladdr((const void *)&kmip_abi_version, &library) == 0 ||
        dladdr((const void *)&kmipkit_go_library_file, &here) == 0 ||
        library.dli_fbase == here.dli_fbase) {
        return NULL;
    }
    return strdup(library.dli_fname);
}
#else
#include <link.h>
static int kmipkit_go_holds(const struct dl_phdr_info *info, uintptr_t address)
{
    for (int i = 0; i < info->dlpi_phnum; i++) {
        // Less than its size, also when the address is before it.
        if (info->dlpi_phdr[i].p_type == PT_LOAD &&
            address - (info->dlpi_addr + info->dlpi_phdr[i].p_vaddr) < info->dlpi_phdr[i].p_memsz) {
            return 1;
        }
    }
    return 0;
}
// Not dladdr, which older systems have in a library of its own.
static int kmipkit_go_library_found(struct dl_phdr_info *info, size_t size, void *found)
{
    (void)size;
    if (!kmipkit_go_holds(info, (uintptr_t)&kmip_abi_version)) {
        return 0;
    }
    if (!kmipkit_go_holds(info, (uintptr_t)&kmipkit_go_library_found)) {
        *(char **)found = strdup(info->dlpi_name);
    }
    return 1;
}
static char *kmipkit_go_library_file(void)
{
    char *found = NULL;
    dl_iterate_phdr(kmipkit_go_library_found, &found);
    return found;
}
#endif
*/
import "C"

import (
	"fmt"
	"unsafe"
)

// ABI is the version of the binary interface of the C library this package
// was compiled for: KMIP_ABI_VERSION of the kmipkit.h it was built with. It
// changes only when the interface changes in a way that breaks programs
// built against an older one.
const ABI = uint32(C.KMIP_ABI_VERSION)

// ABIVersion is the version of the binary interface of the C library the
// program runs with. It is [ABI]: a program whose library has another one
// stops when it starts (see init).
func ABIVersion() uint32 { return uint32(C.kmip_abi_version()) }

// The header is read when the program is compiled; the shared library, when
// it starts, and it can be another one: a newer or older release installed
// since, or another file found first in the library path. A library of
// another ABI would misread the structures this package gives it, so the
// program stops at once, with what to do, rather than fail at random later.
func init() {
	if problem := abiProblem(libraryFile(), ABIVersion(), ABI); problem != "" {
		panic(problem)
	}
}

// LibraryPath is the file the C library was loaded from, to know which of
// several it was; "" when it is linked into the program. From 1.3.0 on.
func LibraryPath() string {
	file := C.kmipkit_go_library_file()
	if file == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(file))
	return C.GoString(file)
}

// libraryFile names the shared library the program loaded, or says that it
// is linked into the program.
func libraryFile() string {
	if file := LibraryPath(); file != "" {
		return file
	}
	return "linked into the program"
}

// abiProblem is why a library of ABI found cannot be used by a package
// compiled for ABI expected, or "" if it can.
func abiProblem(file string, found, expected uint32) string {
	if found == expected {
		return ""
	}
	return fmt.Sprintf("kmipkit: the C library (%s) has ABI %d, and this program was built "+
		"for ABI %d: run it with a release of kmipkit_c with ABI %d, or build it again against "+
		"the headers of the library it runs with (docs/go/troubleshooting.md#the-library-has-another-abi)",
		file, found, expected, expected)
}
