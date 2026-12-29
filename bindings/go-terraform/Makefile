# The Terraform provider of KMIPKit (docs/terraform.md).
#
#   make             builds the C library, the fake server of the tests and
#                    the provider, into bin/, against target/debug
#   make test        the tests; those that run Terraform itself need
#                    `terraform` or `tofu` in PATH and are skipped without it
#   make docs        writes the arguments of docs/ again, from the schemas
#   make dist PLATFORM=linux_amd64
#                    the provider as it is released for a platform, one file
#                    that needs no other, in a zip in dist/: with KMIPKit and
#                    OpenSSL inside
#
# What `make dist` needs besides Go and Rust with the target of the platform
# (rustup target add), and python3 for the licences and the zip:
#
#   linux_amd64, linux_arm64     musl-gcc (package musl-tools), on a machine
#                                of that processor
#   darwin_amd64, darwin_arm64   a Mac, of either processor
#   windows_amd64                x86_64-w64-mingw32-gcc (package gcc-mingw-w64-x86-64)

ROOT    := $(abspath ../..)
CARGO   ?= cargo
GO      ?= go
PYTHON  ?= python3
VERSION := $(shell sed -n 's/^const version = "\(.*\)"/\1/p' main.go)

export PKG_CONFIG_PATH := $(ROOT)/bindings/go/.pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))

all: library
	$(GO) build -o bin/terraform-provider-kmip .

library:
	$(MAKE) -C $(ROOT)/bindings/go library testserver pkgconfig

test: all
	$(GO) vet ./...
	$(GO) test ./...

docs: library
	$(GO) test ./internal/provider -run TestDocs -update

# Linux is linked to musl, whole: a glibc program would not start in the
# image hashicorp/terraform, which is Alpine. musl gives a thread the stack
# the program asks for in its header, 128 KB if it asks for none, and the
# library needs 320 (docs/evaluating/stack.md): it asks for 8 MB, glibc's.
# The unwinder is the one Rust ships for musl: that of the system's GCC wants
# glibc's _dl_find_object.
# Windows is MinGW's, as cgo's compiler is.
rust_linux_amd64   := x86_64-unknown-linux-musl
rust_linux_arm64   := aarch64-unknown-linux-musl
rust_darwin_amd64  := x86_64-apple-darwin
rust_darwin_arm64  := aarch64-apple-darwin
rust_windows_amd64 := x86_64-pc-windows-gnu
cc_linux   := musl-gcc
cc_darwin  := clang
cc_windows := x86_64-w64-mingw32-gcc
libs_linux   = $(UNWIND) -lpthread -ldl -lm
libs_darwin  := -framework Security -framework CoreFoundation
libs_windows := -lws2_32 -lcrypt32 -lbcrypt -lntdll -luserenv -ladvapi32 -luser32 -lgdi32 -ldbghelp -lsynchronization
link_linux   := -static -Wl,-z,stack-size=8388608
link_windows := -static

SYSTEM      := $(firstword $(subst _, ,$(PLATFORM)))
PROCESSOR   := $(lastword $(subst _, ,$(PLATFORM)))
RUST_TARGET := $(rust_$(PLATFORM))
DIST_CC     := $(cc_$(SYSTEM))$(if $(filter darwin_amd64,$(PLATFORM)), -arch x86_64)
NAME        := terraform-provider-kmip_$(VERSION)_$(PLATFORM)
PROGRAM     := terraform-provider-kmip_v$(VERSION)$(if $(filter windows,$(SYSTEM)),.exe)
UNWIND      = $(shell rustc --print sysroot)/lib/rustlib/$(RUST_TARGET)/lib/self-contained/libunwind.a

dist:
	@test -n "$(RUST_TARGET)" || { echo "make dist needs PLATFORM: linux_amd64, linux_arm64, darwin_amd64, darwin_arm64 or windows_amd64" >&2; exit 1; }
	cd $(ROOT) && env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL $(CARGO) rustc --release --locked -p kmipkit-ffi \
	    --no-default-features --features vendored-openssl --crate-type staticlib --target $(RUST_TARGET)
	mkdir -p dist/$(NAME)
	CGO_ENABLED=1 GOOS=$(SYSTEM) GOARCH=$(PROCESSOR) CC="$(DIST_CC)" \
	CGO_CFLAGS="-O2 -I$(ROOT)/crates/kmipkit-ffi/include" \
	CGO_LDFLAGS="$(ROOT)/target/$(RUST_TARGET)/release/libkmipkit_c.a $(libs_$(SYSTEM))" \
	    $(GO) build -trimpath -tags kmipkit_manual,kmipkit_no_async,kmipkit_no_probe \
	    -ldflags '-s -w -linkmode external -extldflags "$(link_$(SYSTEM))"' \
	    -o dist/$(NAME)/$(PROGRAM) .
	cp LICENSE CHANGELOG.md dist/$(NAME)/
	source="$$(sed -n '/^name = "openssl-src"$$/{n;s/^version = "\(.*\)"$$/\1/p;}' $(ROOT)/Cargo.lock)"; \
	    cp "$$(find "$${CARGO_HOME:-$$HOME/.cargo}/registry/src" -path "*/openssl-src-$$source/openssl/LICENSE.txt" | head -n 1)" \
	    dist/$(NAME)/LICENSE-OpenSSL.txt
	CGO_ENABLED=1 GOOS=$(SYSTEM) GOARCH=$(PROCESSOR) $(PYTHON) licenses.py > dist/$(NAME)/LICENSE-third-party.txt
	cd dist/$(NAME) && $(PYTHON) -m zipfile -c ../$(NAME).zip $(PROGRAM) LICENSE LICENSE-OpenSSL.txt LICENSE-third-party.txt CHANGELOG.md

.PHONY: all library test docs dist
