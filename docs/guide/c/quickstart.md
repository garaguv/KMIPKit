# C Quickstart

`kmipkit_c` is the C99/C11 native library behind all non-Rust bindings. It exposes every KMIP 2.0, 2.1, and 3.0 operation as a plain C function with typed request/response structs and explicit status codes. No Rust toolchain is required to link the prebuilt archives.

## Install

Download the prebuilt archive for your platform from [GitHub Releases](https://github.com/garaguv/KMIPKit/releases/latest) (`linux-x86_64`, `linux-aarch64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`):

```bash
curl -LO https://github.com/garaguv/KMIPKit/releases/download/v1.6.0/kmipkit_c-1.6.0-linux-x86_64.tar.gz
tar -xzf kmipkit_c-1.6.0-linux-x86_64.tar.gz
KMIPKIT=$PWD/kmipkit_c-1.6.0-linux-x86_64

export PKG_CONFIG_PATH=$KMIPKIT/lib/pkgconfig
cc -std=c11 program.c $(pkg-config --cflags --libs kmipkit) -Wl,-rpath,$KMIPKIT/lib -o program
```

On Linux, the archive links system OpenSSL 3 (`libssl.so.3`); on macOS and Windows, OpenSSL is bundled. To build from source instead: `make -C crates/kmipkit-ffi install PREFIX=$HOME/.local`.

## First request

Every options, request, and response struct **must** be initialized with its `*_INIT` macro (which writes `struct_size` for ABI safety):

```c
#include <kmipkit.h>
#include <stdio.h>

int main(void) {
    kmip_options options = KMIP_OPTIONS_INIT;
    options.host = "kms.example.com";
    options.ca_file = "ca.pem";
    options.certificate_file = "client.pem";
    options.key_file = "client.key";

    kmip_client *client = NULL;
    kmip_error *error = NULL;
    if (kmip_client_connect(&options, &client, &error) != KMIP_STATUS_OK) {
        fprintf(stderr, "connect failed: %s\n", kmip_error_message(error));
        kmip_error_free(error);
        return 1;
    }

    kmip_get_request req = KMIP_GET_REQUEST_INIT;
    req.unique_identifier.text = "my-key-id";
    kmip_get_response resp = KMIP_GET_RESPONSE_INIT;

    if (kmip_get(client, &req, &resp, &error) == KMIP_STATUS_OK) {
        printf("object type: %s\n", kmip_value_name(KMIP_TAG_OBJECT_TYPE, resp.object_type));
    } else {
        fprintf(stderr, "get failed: %s\n", kmip_error_message(error));
        kmip_error_free(error);
    }

    kmip_response_free(&resp);
    kmip_client_free(client);
    return 0;
}
```

**Next:** [C Usage & Memory Ownership](guide.md) · [Header (`kmipkit.h`)](../../../crates/kmipkit-ffi/include/kmipkit.h) · [Runnable examples](../../../crates/kmipkit-ffi/examples/README.md)
