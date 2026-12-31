// Take a key out of the server safely: wrapped (encrypted) with another
// key, so that it never travels or rests in the clear.
//
// The usual reason is moving a key to another system that holds the same
// wrapping key, or keeping a backup that is useless without the server.
//
//	go run ./examples/wrap_export
package main

import (
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// keyWrap is AES Key Wrap (RFC 3394), the algorithm made for wrapping keys. A
// server wraps only as the Cryptographic Parameters of the wrapping key say
// (KMIP 2.1, Key Wrapping Specification), so the key is made with them.
var keyWrap = kmipkit.CryptographicParameters{
	BlockCipherMode:        kmipkit.BlockCipherModeNISTKeyWrap,
	CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
}

// specification is how to wrap: encrypt the key bytes with the wrapping key.
func specification(wrappingKey kmipkit.ID) (*kmipkit.Item, error) {
	return kmipkit.KeyWrappingSpecification{
		WrappingMethod: kmipkit.WrappingMethodEncrypt,
		EncryptionKeyInformation: &kmipkit.KeyInformation{
			UniqueIdentifier:        wrappingKey,
			CryptographicParameters: &keyWrap,
		},
		// Wrap the key bytes alone, not a TTLV structure around them: what
		// any other implementation of RFC 3394 unwraps.
		EncodingOption: kmipkit.EncodingOptionNoEncoding,
	}.ToItem()
}

func example(ctx context.Context, client *kmipkit.Client, wrappingKey, dataKey kmipkit.ID) error {
	if err := common.Activate(ctx, client, wrappingKey); err != nil {
		return err
	}
	if err := common.Activate(ctx, client, dataKey); err != nil {
		return err
	}
	wrapping, err := specification(wrappingKey)
	if err != nil {
		return err
	}
	wrapped, err := client.Get(ctx, kmipkit.NewGetRequest(dataKey, kmipkit.WithWrapping(wrapping)))
	if err != nil {
		return err
	}
	// Wrapped, it is no secret; a server may have returned it unwrapped.
	defer wrapped.Wipe()
	var object kmipkit.SymmetricKey
	if err := object.FromItem(wrapped.Object); err != nil {
		return err
	}
	block := object.KeyBlock
	if block.WrappedKeyValue == nil || block.KeyWrappingData == nil {
		return errors.New("the server returned the key unwrapped")
	}
	// 32 bytes of key become 40: RFC 3394 adds 8 of integrity check.
	fmt.Printf("the key, wrapped: %d bytes\n", len(block.WrappedKeyValue))

	// The key block says how it was wrapped, for whoever unwraps it.
	fmt.Printf("wrapping method: %s\n", block.KeyWrappingData.WrappingMethod)

	// For comparison, the same key in the clear. A server lets a key out
	// like this only if it is extractable and not sensitive; many keys
	// should be neither.
	plain, err := client.Get(ctx, kmipkit.NewGetRequest(dataKey))
	if err != nil {
		return err
	}
	// The response holds the key: erase it once it is not needed.
	defer plain.Wipe()
	// The bytes of the key, whatever the format the server sent it in.
	key, err := kmipkit.ObjectKeyBytes(plain.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Printf("the key, in the clear: %d bytes\n", len(key))
	return nil
}

func withKeys(ctx context.Context, client *kmipkit.Client) error {
	// The wrapping key: it may wrap and unwrap other keys, nothing else.
	created, err := client.CreateAESKey(ctx, 256, kmipkit.KeyPurposeEncrypt, kmipkit.WithName(common.UniqueName("wrapping")),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskWrapKey|kmipkit.CryptographicUsageMaskUnwrapKey),
		kmipkit.WithAttribute(keyWrap))
	if err != nil {
		return err
	}
	wrappingKey := created.UniqueIdentifier
	defer common.Retire(ctx, client, wrappingKey)
	// The key to take out.
	dataKey, err := common.CreateAESKey(ctx, client, common.UniqueName("data"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, dataKey)
	return example(ctx, client, wrappingKey, dataKey)
}

func main() {
	common.Run(withKeys)
}
