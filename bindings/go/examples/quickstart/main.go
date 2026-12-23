// The first request: connect, have the server make a key, read it back and
// destroy it.
//
// This file is a whole program and uses nothing of the other examples, so
// that it can be copied as the main.go of a new module.
//
//	KMIP_HOST=kms.example.com KMIP_CA=ca.pem KMIP_CERT=client.pem KMIP_KEY=client.key \
//	    go run ./examples/quickstart
//
// With a server this library has a profile for, name it in KMIP_PROFILE,
// the product and then its version: KMIP_PROFILE="Cosmian KMS 5.30.0".
// Without one the client speaks standard KMIP.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func main() {
	if err := run(context.Background()); err != nil {
		// An error says what happened; its hint, what may fix it.
		fmt.Fprintln(os.Stderr, "error:", err)
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.Hint != "" {
			fmt.Fprintln(os.Stderr, "hint:", failure.Hint)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	// Where the server is, from the environment. What is left at zero in
	// Options is the library's default: port 5696, TTLV over TLS.
	options := &kmipkit.Options{Host: os.Getenv("KMIP_HOST")}
	if options.Host == "" {
		options.Host = "localhost"
	}
	if port := os.Getenv("KMIP_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return fmt.Errorf("KMIP_PORT is not a port: %w", err)
		}
		options.Port = uint16(number)
	}

	// Whom to trust (the authority that signed the server's certificate)
	// and who we are (a client certificate and its private key).
	options.CAFile = os.Getenv("KMIP_CA")
	options.CertificateFile = os.Getenv("KMIP_CERT")
	options.KeyFile = os.Getenv("KMIP_KEY")

	// A server that needs more than KMIP says (Cosmian KMS, for one) is named
	// by its profile, which sets what it needs. A server that follows KMIP
	// needs none.
	if named := os.Getenv("KMIP_PROFILE"); named != "" {
		product, version := named, ""
		if space := strings.LastIndex(named, " "); space >= 0 {
			product, version = named[:space], named[space+1:]
		}
		profile, err := kmipkit.FindProfile(product, version)
		if err != nil {
			return err
		}
		options.Profile = profile
	}

	// Connecting agrees on a KMIP version both ends speak. Close
	// frees the connection when run returns.
	client, err := kmipkit.Connect(options)
	if err != nil {
		return err
	}
	defer client.Close()
	fmt.Println("connected, speaking KMIP", client.Version())

	// The server makes a 256-bit AES key for encrypting and decrypting, and
	// answers with its identifier.
	created, err := client.CreateAESKey(ctx, 256,
		kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
	if err != nil {
		return err
	}
	id := created.UniqueIdentifier
	fmt.Println("created", id)
	// Destroyed at the end, also if what follows fails.
	defer func() {
		_, failed := client.Destroy(ctx, kmipkit.NewDestroyRequest(id))
		if failed == nil {
			fmt.Println("destroyed", id)
		}
		err = errors.Join(err, failed)
	}()

	// Get returns the object. The key is a kmipkit.Secret, which prints as
	// <redacted>; Wipe overwrites it with zeros once it is not needed, as
	// Go does not erase the memory it collects.
	got, err := client.Get(ctx, kmipkit.NewGetRequest(id))
	if err != nil {
		return err
	}
	defer got.Wipe()
	key, err := kmipkit.ObjectKeyBytes(got.Object, client.Version())
	if err != nil {
		return err
	}
	defer key.Wipe()
	fmt.Println("read it back:", len(key), "bytes of key")
	return nil
}
