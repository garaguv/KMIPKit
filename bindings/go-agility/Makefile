# The Go package of crypto-agility, against the libraries built in this
# repository.
#
#   make             builds the libraries (cargo) and the package, and vets it
#   make test        the tests, against the fake server of the core's tests
#   make examples    builds the examples into ./bin
#   make pkgconfig   only writes .pkgconfig/kmipkit_agility.pc (and the
#                    core's kmipkit.pc, which its module needs)
#
# The package finds the C library with pkg-config: this Makefile writes a
# kmipkit_agility.pc in .pkgconfig for the library in target/ of the
# repository, which also remembers where it is (rpath). KMIPKIT_LIB says
# which build: target/debug by default.

ROOT        := $(abspath ../..)
KMIPKIT_LIB ?= $(ROOT)/target/debug
CARGO       ?= cargo
GO          ?= go
PCDIR       := $(ROOT)/bindings/go/.pkgconfig

export PKG_CONFIG_PATH := $(PCDIR)$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))

all: library pkgconfig
	$(GO) build ./...
	$(GO) vet ./...

library:
	$(CARGO) build -p kmipkit-ffi -p kmipkit-agility-ffi --locked

testserver:
	$(CARGO) build -p kmipkit-test-server --locked

pkgconfig:
	@$(MAKE) -s -C ../go pkgconfig KMIPKIT_LIB=$(KMIPKIT_LIB)
	@printf '%s\n' \
	    'libdir=$(KMIPKIT_LIB)' \
	    'includedir=$(ROOT)/crates/kmipkit-agility-ffi/include' \
	    'coreincludedir=$(ROOT)/crates/kmipkit-ffi/include' \
	    '' \
	    'Name: KMIPKit agility' \
	    'Description: Crypto-agility for KMIPKit, built in the repository' \
	    'Version: 1.2.0' \
	    'Libs: -L$${libdir} -lkmipkit_agility_c -Wl,-rpath,$${libdir}' \
	    'Cflags: -I$${includedir} -I$${coreincludedir}' > $(PCDIR)/kmipkit_agility.pc

test: library testserver pkgconfig
	$(GO) test ./...

examples: library pkgconfig
	$(GO) build -o bin/ ./examples/...

.PHONY: all library testserver pkgconfig test examples
