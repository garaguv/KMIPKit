# Builds the C library of KMIPKit and installs it where C programs look.
#
#   make                 builds the library for release, in ../../target/release
#   make install         installs it under PREFIX (default /usr/local):
#                          include/kmipkit.h, kmipkit_operations.h, kmipkit_constants.h, kmipkit_otel.h
#                          lib/libkmipkit_c.so.<abi> (and .so), libkmipkit_c.a
#                          lib/pkgconfig/kmipkit.pc
#   make dist DISTDIR=d  the same files in the directory d, as a tree that can
#                        be moved anywhere: kmipkit.pc finds the rest from
#                        where it is, and on macOS the library is named
#                        @rpath/... (what a release archive holds,
#                        docs/releases.md)
#   make uninstall       removes what install put there
#
# PREFIX, LIBDIR and INCLUDEDIR say where; DESTDIR is put before them, for
# who makes a package. FEATURES says which optional parts the library has:
# without "async" it has no asynchronous pool, without "probe" no
# kmip_probe_* functions (a program that includes the header then defines
# KMIP_NO_ASYNC, KMIP_NO_PROBE). FEATURES="async probe vendored-openssl"
# builds OpenSSL from source into the library instead of linking the system's. RUST_TARGET=<triple> builds for
# another target (x86_64-apple-darwin on an arm64 Mac).
#
# <abi> is the number of the binary interface, KMIP_ABI_VERSION in
# src/item.rs. It changes only when a program built against an older header
# could no longer use the library, so a program that asks the loader for
# libkmipkit_c.so.<abi> gets only a library it can use
# (docs/decisions/0021-versions-and-releases.md). The version of the
# library is in kmipkit.pc and kmip_library_version().
#
# A program is then built with what pkg-config says:
#
#   cc program.c $(pkg-config --cflags --libs kmipkit)
#
# On Linux and macOS. On Windows, `cargo build --release -p kmipkit-ffi`
# gives kmipkit_c.dll and kmipkit_c.dll.lib, and the headers are in include/.

PREFIX     ?= /usr/local
LIBDIR     ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
FEATURES   ?= async probe
CARGO      ?= cargo
INSTALL    ?= install

ROOT        := $(abspath ../..)
TARGET      ?= $(ROOT)/target
RUST_TARGET ?=
BUILT       := $(TARGET)/$(if $(RUST_TARGET),$(RUST_TARGET)/)release
VERSION := $(shell sed -n '/^\[package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
ABI     := $(shell sed -n 's/^pub const KMIP_ABI_VERSION: u32 = \([0-9]*\);/\1/p' src/item.rs)
HEADERS := include/kmipkit.h include/kmipkit_operations.h include/kmipkit_constants.h include/kmipkit_otel.h

# Built from source, OpenSSL is inside the library: a program that links the
# static one then needs only the system's own libraries.
ifneq ($(filter vendored-openssl,$(FEATURES)),)
OPENSSL_LIBS :=
else
OPENSSL_LIBS := -lssl -lcrypto
endif

ifeq ($(shell uname -s),Darwin)
SHARED       := libkmipkit_c.dylib
COMPAT       := libkmipkit_c.$(ABI).dylib
INSTALL_NAME ?= $(LIBDIR)/$(COMPAT)
PRIVATE_LIBS := $(OPENSSL_LIBS) -framework Security -framework CoreFoundation
else
SHARED       := libkmipkit_c.so
COMPAT       := libkmipkit_c.so.$(ABI)
INSTALL_NAME ?= $(COMPAT)
PRIVATE_LIBS := $(OPENSSL_LIBS) -lpthread -ldl -lm
endif

all: build

# Cargo runs without this make's variables: given to `make dist`, DESTDIR,
# PREFIX and LIBDIR would reach, through MAKEFLAGS, the make that builds a
# vendored OpenSSL, which would install itself somewhere else.
build:
	env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL -u DESTDIR \
	    KMIPKIT_INSTALL_NAME=$(INSTALL_NAME) $(CARGO) build --release --locked -p kmipkit-ffi \
	    --no-default-features --features "$(FEATURES)" --target-dir $(TARGET) \
	    $(if $(RUST_TARGET),--target $(RUST_TARGET))

install: build
	$(INSTALL) -d $(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(LIBDIR)/pkgconfig
	$(INSTALL) -m 644 $(HEADERS) $(DESTDIR)$(INCLUDEDIR)
	$(INSTALL) -m 755 $(BUILT)/$(SHARED) $(DESTDIR)$(LIBDIR)/$(COMPAT)
	ln -sf $(COMPAT) $(DESTDIR)$(LIBDIR)/$(SHARED)
	$(INSTALL) -m 644 $(BUILT)/libkmipkit_c.a $(DESTDIR)$(LIBDIR)
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
	    -e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
	    -e 's|@PRIVATE_LIBS@|$(PRIVATE_LIBS)|' kmipkit.pc.in \
	    > $(DESTDIR)$(LIBDIR)/pkgconfig/kmipkit.pc

# An installation under DISTDIR whose kmipkit.pc says where the rest is with
# pkg-config's ${pcfiledir}, so that the tree can be unpacked anywhere.
dist:
	@test -n "$(DISTDIR)" || { echo "make dist needs DISTDIR=<directory>" >&2; exit 1; }
	$(MAKE) install DESTDIR="$(abspath $(DISTDIR))" PREFIX=/ LIBDIR=/lib INCLUDEDIR=/include \
	    INSTALL_NAME="$(if $(filter Darwin,$(shell uname -s)),@rpath/$(COMPAT),$(COMPAT))"
	sed -e 's|^prefix=.*|prefix=$${pcfiledir}/../..|' -e 's|^libdir=.*|libdir=$${prefix}/lib|' \
	    -e 's|^includedir=.*|includedir=$${prefix}/include|' \
	    "$(abspath $(DISTDIR))/lib/pkgconfig/kmipkit.pc" > "$(abspath $(DISTDIR))/kmipkit.pc.new"
	mv "$(abspath $(DISTDIR))/kmipkit.pc.new" "$(abspath $(DISTDIR))/lib/pkgconfig/kmipkit.pc"

uninstall:
	rm -f $(addprefix $(DESTDIR)$(INCLUDEDIR)/,$(notdir $(HEADERS)))
	rm -f $(DESTDIR)$(LIBDIR)/$(COMPAT) \
	    $(DESTDIR)$(LIBDIR)/$(SHARED) $(DESTDIR)$(LIBDIR)/libkmipkit_c.a \
	    $(DESTDIR)$(LIBDIR)/pkgconfig/kmipkit.pc

.PHONY: all build install dist uninstall
