// The key of a tape, as the Tape Library Client profile of KMIP asks: made with
// the barcode of the cartridge and with the bytes (the KAD) by which the tape
// names it, and found again with what the tape says (docs/tape.md). From 1.6.0
// on.
//
//	go run ./examples/tape
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// find is the tape back in the drive: which is its key?
func find(ctx context.Context, client *kmipkit.Client, kad []byte) error {
	identifier, err := kmipkit.TapeKeyIdentifier(kmipkit.TapeFormatLTO6, kad, nil)
	if err != nil {
		return err
	}
	fmt.Println("key identifier:", identifier)

	// By the KAD, never by the barcode: two keys can have the same.
	attributes, err := kmipkit.TapeAttributesToLocate(kmipkit.TapeFormatLTO6, kad, nil)
	if err != nil {
		return err
	}
	found, err := client.Locate(ctx, &kmipkit.LocateRequest{
		Attributes: attributes.Add(kmipkit.Enumeration(kmipkit.TagObjectType, kmipkit.ObjectTypeSymmetricKey)),
	})
	if err != nil {
		return err
	}
	if len(found.UniqueIdentifiers) != 1 {
		return fmt.Errorf("%d keys for this tape, and not one", len(found.UniqueIdentifiers))
	}
	got, err := client.Get(ctx, kmipkit.NewGetRequest(found.UniqueIdentifiers[0]))
	if err != nil {
		return err
	}
	defer got.Wipe()
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Printf("found the key of the tape: %d bits\n", len(key)*8)
	return nil
}

func main() {
	common.Run(func(ctx context.Context, client *kmipkit.Client) error {
		// The program chooses it, writes it on the tape and never repeats it: at
		// most 32 bytes of unauthenticated KAD and 60 of authenticated in LTO-6.
		// This one is new for each process only: enough here, where its key is destroyed.
		kad := []byte(common.UniqueName("tape"))
		attributes, err := kmipkit.TapeAttributesToCreate(kmipkit.TapeFormatLTO6, kad, nil, "XXA012L6")
		if err != nil {
			return err
		}
		created, err := client.Create(ctx, &kmipkit.CreateRequest{
			ObjectType: kmipkit.ObjectTypeSymmetricKey,
			Attributes: attributes.
				Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithmAES)).
				AddInteger(kmipkit.TagCryptographicLength, 256).
				AddUsage(kmipkit.CryptographicUsageMaskEncrypt | kmipkit.CryptographicUsageMaskDecrypt),
		})
		if err != nil {
			return err
		}
		defer common.Retire(ctx, client, created.UniqueIdentifier)
		return find(ctx, client, kad)
	})
}
