# The C examples of kmipkit-agility. `make` builds them.
#
# Both libraries are built first, from the root of the repository:
#
#     cargo build -p kmipkit-ffi -p kmipkit-agility-ffi
#
# KMIPKIT_LIB says where they were left, KMIPKIT_INCLUDE and
# KMIPKIT_AGILITY_INCLUDE where the headers are. The examples share
# common.h with those of the core (crates/kmipkit-ffi/examples), and
# agility_common.h.

KMIPKIT_INCLUDE ?= ../../kmipkit-ffi/include
KMIPKIT_AGILITY_INCLUDE ?= ../include
KMIPKIT_EXAMPLES ?= ../../kmipkit-ffi/examples
KMIPKIT_LIB ?= $(abspath ../../../target/debug)

CC ?= cc
CFLAGS ?= -O1 -g
WARNINGS = -std=c11 -Wall -Wextra -Wpedantic -Wsign-conversion -Werror

EXAMPLES = policy policy_rollout policy_signed policy_async policy_tag \
    store policy_from_kmip central policy_targeting policy_deprecate policy_check policy_rotate policy_migrate \
    certificate_expiry kms_cbom

all: $(EXAMPLES)

# The headers too: part of the library is written in them.
$(EXAMPLES): %: %.c $(KMIPKIT_INCLUDE)/kmipkit.h $(KMIPKIT_AGILITY_INCLUDE)/kmipkit_agility.h $(KMIPKIT_EXAMPLES)/common.h agility_common.h
	$(CC) $(WARNINGS) $(CFLAGS) -I$(KMIPKIT_INCLUDE) -I$(KMIPKIT_AGILITY_INCLUDE) \
	    -I$(KMIPKIT_EXAMPLES) $< -o $@ \
	    -L$(KMIPKIT_LIB) -lkmipkit_agility_c -lkmipkit_c -Wl,-rpath,$(KMIPKIT_LIB) -lpthread $(LDFLAGS)

clean:
	rm -f $(EXAMPLES)

.PHONY: all clean
