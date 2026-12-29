// Encrypt and decrypt with a key that never leaves the server.
//
// The program sends the data and gets the ciphertext back; it never sees
// the key. This is what a KMS is for: nothing that runs the program can
// leak the key, and the server decides who may use it.
//
//	go run ./examples/encrypt
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

var (
	ivLength  int32 = 96   // in bits
	tagLength int32 = 16   // in bytes: GCM needs both
	randomIV        = true // the server makes the IV
)

// gcm is how to encrypt: AES in GCM mode, which also authenticates the data.
// CryptographicParameters has a field for each of the structure's; Item
// writes those set, as the specification orders them.
var gcm = kmipkit.WithParameters(kmipkit.CryptographicParameters{
	BlockCipherMode:        kmipkit.BlockCipherModeGCM,
	CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
	IVLength:               &ivLength,
	TagLength:              &tagLength,
	RandomIV:               &randomIV,
}.Item())

func example(ctx context.Context, client *kmipkit.Client, id kmipkit.ID) error {
	plaintext := []byte("the invoice of March")
	// Data that is authenticated but not encrypted: decrypting with other
	// additional data fails.
	context42 := []byte("customer 42")

	encrypted, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(id, plaintext, gcm,
		kmipkit.WithAdditionalData(context42)))
	if err != nil {
		return err
	}
	// Three things come back, and all three are needed to decrypt: store
	// them together. None of them is secret.
	if encrypted.Data == nil || encrypted.IVCounterNonce == nil || encrypted.AuthenticatedEncryptionTag == nil {
		return errors.New("the server did not return the ciphertext, an IV and a tag")
	}
	fmt.Printf("%d bytes encrypted to %d (IV %d bytes, tag %d bytes)\n", len(plaintext),
		len(encrypted.Data), len(encrypted.IVCounterNonce), len(encrypted.AuthenticatedEncryptionTag))

	decrypt := kmipkit.NewDecryptRequest(id, encrypted.Data, gcm,
		kmipkit.WithIV(encrypted.IVCounterNonce),
		kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag),
		kmipkit.WithAdditionalData(context42))
	decrypted, err := client.Decrypt(ctx, decrypt)
	if err != nil {
		return err
	}
	// The plaintext is a secret: its type, kmipkit.Secret, prints as
	// <redacted>, and Wipe erases it when it is no longer needed.
	defer decrypted.Wipe()
	if !bytes.Equal(decrypted.Data, plaintext) {
		return errors.New("the server did not return the plaintext")
	}
	fmt.Printf("decrypted: %s\n", []byte(decrypted.Data))

	// With another context the server refuses: the data was tampered with.
	// What a shortcut built is a request as any other: a field can be
	// changed before it is sent again.
	decrypt.AuthenticatedEncryptionAdditionalData = []byte("customer 43")
	tampered, err := client.Decrypt(ctx, decrypt)
	if err == nil {
		tampered.Wipe()
		return errors.New("with another context: accepted")
	}
	if !errors.Is(err, kmipkit.ErrServer) {
		return err // The server did not say it: the connection failed, say.
	}
	fmt.Printf("with another context: refused (%v)\n", err)
	return nil
}

func withKey(ctx context.Context, client *kmipkit.Client) error {
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("encrypt"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	if err := common.Activate(ctx, client, key); err != nil {
		return err
	}
	return example(ctx, client, key)
}

func main() {
	common.Run(withKey)
}
