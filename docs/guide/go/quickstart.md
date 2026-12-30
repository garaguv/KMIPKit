# Go Quickstart

The Go binding (`github.com/garaguv/KMIPKit/bindings/go`) uses **cgo** to call `kmipkit_c` with zero third-party Go module dependencies.

## Install

Requires **Go 1.24+**, **cgo** (a C compiler; MinGW-w64 on Windows), and `kmipkit_c`. Use the bundled `kmipkit-library` helper to download and verify the matching prebuilt C archive automatically:

```bash
go get github.com/garaguv/KMIPKit/bindings/go@v1.6.0
eval "$(go run github.com/garaguv/KMIPKit/bindings/go/cmd/kmipkit-library@v1.6.0)"
go run .
```

On Linux, system OpenSSL 3 (`libssl.so.3`) is used; on macOS and Windows, OpenSSL is bundled inside the archive.

## First request

```go
package main

import (
	"context"
	"fmt"
	"log"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func main() {
	ctx := context.Background()
	client, err := kmipkit.Connect(&kmipkit.Options{
		Host:            "kms.example.com",
		CAFile:          "ca.pem",
		CertificateFile: "client.pem",
		KeyFile:         "client.key",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithName("payments"),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt),
	)
	if err != nil {
		log.Fatal(err)
	}
	key := created.UniqueIdentifier

	if _, err := client.Activate(ctx, kmipkit.NewActivateRequest(key)); err != nil {
		log.Fatal(err)
	}

	ivLen, tagLen, randomIV := int32(96), int32(16), true
	gcm := kmipkit.CryptographicParameters{
		BlockCipherMode: kmipkit.BlockCipherModeGCM,
		IVLength:        &ivLen,
		TagLength:       &tagLen,
		RandomIV:        &randomIV,
	}.Item()

	enc, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(key, []byte("sensitive payload"), kmipkit.WithParameters(gcm)))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("encrypted %d bytes with key %s\n", len(enc.Data), key.Text)
}
```

## Try it locally without a KMIP server

From a clone of the repository:

```bash
# Terminal 1
cargo run -p kmipkit-test-server -- /tmp/kmipkit-certs

# Terminal 2
cargo build -p kmipkit-ffi
export PKG_CONFIG_PATH=$PWD/crates/kmipkit-ffi/target
export KMIP_PORT=<tls-port>
export KMIP_CA=/tmp/kmipkit-certs/ca.pem
export KMIP_CERT=/tmp/kmipkit-certs/client.pem
export KMIP_KEY=/tmp/kmipkit-certs/client.key
go -C bindings/go run ./examples/quickstart
```

**Next:** [Go Usage Guide](guide.md) · [pkg.go.dev](https://pkg.go.dev/github.com/garaguv/KMIPKit/bindings/go) · [Runnable examples](../../../bindings/go/examples/README.md)
