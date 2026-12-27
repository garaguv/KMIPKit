// The certificates of the server that end within 30 days and, if one is
// named, its renewal for the same key pair. Without an argument it changes
// nothing. No policy is needed. The server is named as for every example
// (internal/common).
//
//	go run ./examples/certificate_expiry
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
	"github.com/garaguv/KMIPKit/bindings/go-agility/examples/internal/common"
)

func expiring(ctx context.Context, client *kmipkit.Client) error {
	// [expiring]
	found, err := agility.Certificates(ctx, client, 30*24*time.Hour, nil)
	if err != nil {
		return err
	}
	if !found.Complete {
		fmt.Println("the server did not give every certificate it says it has")
	}
	for _, one := range found.Certificates {
		if one.Expiring == nil {
			// Not a no: somebody has to look at it.
			fmt.Printf("not known: %q: %q\n", one.UniqueIdentifier, one.Failure)
		} else if *one.Expiring {
			fmt.Printf("expires: %q, %q, at %s\n", one.UniqueIdentifier, one.Subject, one.NotAfter.Format(time.DateOnly))
		}
	}
	// [/expiring]
	return nil
}

func renew(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	// [renew]
	// Of a new key: the PublicKey or the CertificateRequest of its options.
	renewed, err := agility.RenewCertificate(ctx, client, id, nil)
	if err != nil {
		return err
	}
	fmt.Printf("renewed: %q replaces %q\n", renewed.Created.UniqueIdentifier, id)
	for _, problem := range renewed.Problems {
		fmt.Printf("look at it before you install it: %s: %q\n", problem.Kind, problem.Message)
	}
	// The old one is still in the server, and Active: revoke it once the
	// new one is installed everywhere.
	// [/renew]
	return nil
}

func main() {
	ctx := context.Background()
	client, err := kmipkit.Connect(common.Options(nil))
	common.Exit(err)
	defer client.Close()
	if len(os.Args) > 1 {
		err = renew(ctx, client, kmipkit.TextID(os.Args[1]))
	} else {
		err = expiring(ctx, client)
	}
	common.Exit(err)
}
