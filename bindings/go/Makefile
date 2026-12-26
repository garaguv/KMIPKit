# The Go binding of KMIPKit, against the library built in this repository.
#
#   make             builds the library (cargo) and the binding, and vets it
#   make test        the tests, against the fake servers of the Rust tests
#                    (crates/kmipkit-test-server, built here with cargo)
#   make examples    builds the examples into ./bin
#   make pkgconfig   only writes .pkgconfig/kmipkit.pc (see below)
#
# The binding finds the C library with pkg-config. An installed library
# (make -C crates/kmipkit-ffi install) has its kmipkit.pc; for the one in
# target/ of the repository, this Makefile writes one in .pkgconfig that
# also remembers where the library is (rpath), so that programs run
# without LD_LIBRARY_PATH. KMIPKIT_LIB says which build: target/debug by
# default.

ROOT        := $(abspath ../..)
KMIPKIT_LIB ?= $(ROOT)/target/debug
KMIPKIT_INC ?= $(ROOT)/crates/kmipkit-ffi/include
CARGO       ?= cargo
GO          ?= go
PCDIR       := $(CURDIR)/.pkgconfig

export PKG_CONFIG_PATH := $(PCDIR)$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))

all: library pkgconfig
	$(GO) build ./...
	$(GO) vet ./...

library:
	$(CARGO) build -p kmipkit-ffi --locked

testserver:
	$(CARGO) build -p kmipkit-test-server --locked

pkgconfig:
	@mkdir -p $(PCDIR)
	@printf '%s\n' \
	    'libdir=$(KMIPKIT_LIB)' \
	    'includedir=$(KMIPKIT_INC)' \
	    '' \
	    'Name: KMIPKit' \
	    'Description: KMIPKit, built in the repository' \
	    'Version: 1.4.0' \
	    'Libs: -L$${libdir} -lkmipkit_c -Wl,-rpath,$${libdir}' \
	    'Cflags: -I$${includedir}' > $(PCDIR)/kmipkit.pc

test: library testserver pkgconfig
	$(GO) test ./...

examples: library pkgconfig
	$(GO) build -o bin/ ./examples/...
	cd examples/jwt && $(GO) build -o ../../bin/ .

.PHONY: all library testserver pkgconfig test examples
