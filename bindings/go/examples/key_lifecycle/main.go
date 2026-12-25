// The life of a key: create it, find it by name, put it in use, rotate it,
// retire it and destroy it.
//
// A key on a KMIP server has a state. It is created Pre-Active (nobody can
// use it yet), becomes Active, and must be Deactivated or Compromised before
// it can be destroyed: KMIP has the server enforce the order, which not every
// server does every time. Revoke does it, and in KMIP 3.0, where Revoke
// always says Compromised, Deactivate: client.Retire sends the right one.
//
//	go run ./examples/key_lifecycle
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func printState(ctx context.Context, client *kmipkit.Client, key string) error {
	// Ask for the attributes wanted, by tag; without any, the server returns
	// all of them.
	read, err := client.GetAttributes(ctx, kmipkit.NewGetAttributesRequest(kmipkit.TextID(key),
		kmipkit.WithAttributeReference(kmipkit.TagState)))
	if err != nil {
		return err
	}
	if value, ok := read.Attributes.Get(kmipkit.TagState).AsEnumeration(); ok {
		fmt.Printf("state: %s\n", kmipkit.State(value))
	}
	return nil
}

func example(ctx context.Context, client *kmipkit.Client) (err error) {
	name := common.UniqueName("lifecycle")
	// The two keys of this example; "" until the server has made them.
	var key, rotated string
	defer func() {
		if err != nil {
			// Something failed on the way: leave nothing behind all the same.
			common.Retire(ctx, client, key)
			common.Retire(ctx, client, rotated)
		}
	}()

	// 1. Create. The server makes the key; it never has to leave it. The
	//    usage mask says what the key may do, and the server refuses the
	//    rest. CreateAESKey writes the algorithm and the length; each option
	//    adds an attribute (kmipkit.WithAttribute adds any other).
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithName(name),
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return err
	}
	// A response is a Go value: it stays after the call, like any other.
	key = created.UniqueIdentifier.Text
	fmt.Printf("created %s\n", key)

	// 2. Find it again. A program usually keeps the name, not the identifier
	//    the server chose. Locate takes the attributes the objects wanted
	//    have.
	found, err := client.Locate(ctx, kmipkit.NewLocateRequest(kmipkit.WithName(name)))
	if err != nil {
		return err
	}
	for _, id := range found.UniqueIdentifiers {
		fmt.Printf("found by name: %s\n", id)
	}

	// 3. Activate: from now on the key can be used.
	if err = common.Activate(ctx, client, key); err != nil {
		return err
	}
	if err = printState(ctx, client, key); err != nil {
		return err
	}

	// 4. Rotate: a new key with the same attributes replaces this one. The
	//    server links the two, so the old one can still decrypt old data.
	replaced, err := client.ReKey(ctx, kmipkit.NewReKeyRequest(kmipkit.TextID(key)))
	if err != nil {
		return err
	}
	rotated = replaced.UniqueIdentifier.Text
	fmt.Printf("rotated: %s is replaced by %s\n", key, rotated)

	// 5. Retire both. KMIP does not let an Active key be destroyed: it is
	//    taken out of use first. Some servers leave the old key Deactivated
	//    after the Re-key (Cosmian KMS 5.30.0 does) and the new one may not
	//    be Active yet, so Retire reads the state (Get Attributes), revokes
	//    the key (in KMIP 3.0, deactivates it) only if it is Active, and
	//    then destroys it.
	for _, id := range []string{key, rotated} {
		if _, err = client.Retire(ctx, kmipkit.TextID(id), common.RevocationReason("the example is over")); err != nil {
			return err
		}
		fmt.Printf("destroyed %s\n", id)
	}
	return nil
}

func main() {
	common.Run(example)
}
