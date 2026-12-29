# The C examples of KMIPKit. `make` builds them all, `make quickstart` one.
#
# The library is built first, from the root of the repository:
#
#     cargo build -p kmipkit-ffi
#
# KMIPKIT_LIB says where it was left (libkmipkit_c.so), KMIPKIT_INCLUDE where
# the header is. The programs remember KMIPKIT_LIB (rpath), so they run
# without LD_LIBRARY_PATH.

KMIPKIT_INCLUDE ?= ../include
KMIPKIT_LIB ?= $(abspath ../../../target/debug)

CC ?= cc
CFLAGS ?= -O1 -g
WARNINGS = -std=c11 -Wall -Wextra -Wpedantic -Wsign-conversion -Werror

EXAMPLES = quickstart connect key_lifecycle encrypt sign jwt signing_key byok tape config_secret post_quantum wrap_export certificate \
           pool async_pool batch reencrypt envelope profiles diagnostics request_hook telemetry listener probe kmipkit_probe transfer

all: $(EXAMPLES)

$(EXAMPLES): %: %.c common.h portable.h config_secret.h
	$(CC) $(WARNINGS) $(CFLAGS) -I$(KMIPKIT_INCLUDE) $< -o $@ \
	    -L$(KMIPKIT_LIB) -lkmipkit_c -Wl,-rpath,$(KMIPKIT_LIB) -lpthread $(LDFLAGS)

clean:
	rm -f $(EXAMPLES)

.PHONY: all clean
