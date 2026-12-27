// Take a key of the KMS to AWS KMS without having it in clear: the KMS wraps it
// with the public key AWS gives, and the program writes the file that
// aws kms import-key-material takes. For Azure and Google it is the same call
// with another Cloud (docs/byok.md has the commands of each). From 1.3.0 on.
//
// WRAPPING_KEY names the file with the public key; the result is written beside
// it.
//
//	WRAPPING_KEY=WrappingPublicKey.bin go run ./examples/byok
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func example(client *kmipkit.Client, key, file string) error {
	wrappingKey, err := os.ReadFile(file)
	if err != nil {
		return err
	}

	wrapped, err := kmipkit.BYOKWrap(client, kmipkit.TextID(key), kmipkit.CloudAWS, wrappingKey, "")
	if err != nil {
		return err
	}

	out := filepath.Join(filepath.Dir(file), "EncryptedKeyMaterial.bin")
	if err := os.WriteFile(out, wrapped, 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %d bytes for AWS KMS\n", len(wrapped))
	return nil
}

func main() {
	file := common.Variable("WRAPPING_KEY")
	if file == "" {
		common.Exit(errors.New("WRAPPING_KEY is not set: the file with the public key the cloud gave"))
	}
	common.Run(func(ctx context.Context, client *kmipkit.Client) error {
		// The key to take to the cloud; yours is there already.
		key, err := common.CreateAESKey(ctx, client, common.UniqueName("byok"),
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
		if err != nil {
			return err
		}
		defer common.Retire(ctx, client, key)
		return example(client, key, file)
	})
}
