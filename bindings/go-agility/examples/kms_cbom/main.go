// What is in the KMS, without any policy: a CycloneDX 1.6 CBOM of its keys
// and its certificates on standard output, and on standard error the keys
// that could not be read. It changes nothing. The server is named as for every
// example (internal/common).
//
//	go run ./examples/kms_cbom > cbom.json
package main

import (
	"context"
	"fmt"
	"os"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

func cbom(ctx context.Context, client *kmipkit.Client) (string, error) {
	// [cbom]
	keys, err := agility.ReadInventory(ctx, client, nil)
	if err != nil {
		return "", err
	}
	for _, key := range keys.Keys {
		if key.Failure != "" {
			fmt.Fprintf(os.Stderr, "not read: %q: %q\n", key.UniqueIdentifier, key.Failure)
		}
	}
	// The time is for Expiring, which a CBOM does not say.
	certificates, err := agility.Certificates(ctx, client, 0, nil)
	if err != nil {
		return "", err
	}
	return keys.CBOMWith(certificates)
	// [/cbom]
}

func main() {
	client, err := kmipkit.Connect(common.Options(nil))
	common.Exit(err)
	defer client.Close()
	written, err := cbom(context.Background(), client)
	common.Exit(err)
	fmt.Println(written)
}
