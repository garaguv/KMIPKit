# kmipkit-verify-c: the verification battery, built on the C ABI of KMIPKit.
#
#   make                 builds ./kmipkit-verify-c against ../../../target/debug
#   make SANITIZE=1      the same with the address and undefined-behaviour
#                        sanitizers (leaks are reported when the program ends)
#   make KMIPKIT_LIB=dir links the libraries of another directory
#   make OPENSSL_PREFIX=dir  OpenSSL 3 of another directory (Homebrew)
#
# The libraries are built first with
# `cargo build -p kmipkit-ffi -p kmipkit-agility-ffi`.

ROOT        ?= ../../..
KMIPKIT_INC ?= $(ROOT)/crates/kmipkit-ffi/include
AGILITY_INC ?= $(ROOT)/crates/kmipkit-agility-ffi/include
KMIPKIT_LIB ?= $(ROOT)/target/debug

CC      ?= cc
CFLAGS  ?= -O1 -g
CASES    = -DVERIFY_CASES='"$(abspath $(ROOT))/tests/common/cases.txt"' \
           -DVERIFY_POST_QUANTUM='"$(abspath $(ROOT))/verifications/fixtures/post-quantum/"'
WARN     = -std=c11 -Wall -Wextra -Wpedantic -Wsign-conversion -Werror
ifdef SANITIZE
CFLAGS  += -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS += -fsanitize=address,undefined
endif

# Where OpenSSL 3 is, when it is not where the compiler looks (macOS with
# Homebrew: make OPENSSL_PREFIX=$(brew --prefix openssl@3)).
OPENSSL_PREFIX ?=
ifneq ($(OPENSSL_PREFIX),)
CFLAGS  += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib
endif

# OpenSSL is what local.c computes with, to compare with the server; the
# library itself needs it too.
LIBS = -L$(KMIPKIT_LIB) -lkmipkit_agility_c -lkmipkit_c -Wl,-rpath,$(abspath $(KMIPKIT_LIB)) -lssl -lcrypto -lpthread

SOURCES = main.c options.c claims.c catalogue.c harness.c connection.c kit.c local.c report.c \
          checks_operations.c checks_messages.c checks_connection.c checks_objects.c checks_algorithms.c \
          checks_attributes.c checks_versions.c checks_agility.c checks_policies.c checks_policy_places.c \
          checks_envelope.c \
          checks_data.c checks_signing.c checks_transfer.c checks_client.c checks_vendor.c settings.c relay.c tls.c util.c
OBJECTS = $(SOURCES:.c=.o)
HEADERS = verify.h relay.h tls.h kit.h local.h checks.h $(wildcard $(KMIPKIT_INC)/*.h $(AGILITY_INC)/*.h)

kmipkit-verify-c: $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(LIBS)

%.o: %.c $(HEADERS)
	$(CC) $(WARN) $(CFLAGS) $(CASES) -I$(KMIPKIT_INC) -I$(AGILITY_INC) -c $< -o $@

clean:
	rm -f $(OBJECTS) kmipkit-verify-c

.PHONY: clean
