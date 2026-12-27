// Change the key under encrypted data without the plaintext reaching the
// program: one batch that decrypts with the old key and encrypts with the
// new one, on the server.
//
// The Decrypt is marked Ephemeral (batch.Ephemeral(receipt)): the server
// keeps its output instead of returning it, and the Encrypt after it in the
// batch names that output instead of bytes
// (kmipkit.DataOutputOf(kmipkit.DataDecrypt)). What comes back is only the
// new ciphertext. This is how data moves to a new key, or a new algorithm,
// without the plaintext ever travelling.
//
//	go run ./examples/reencrypt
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
	gcm             = kmipkit.CryptographicParameters{
		BlockCipherMode: kmipkit.BlockCipherModeGCM,
		IVLength:        &ivLength,
		TagLength:       &tagLength,
		RandomIV:        &randomIV,
	}.Item()
)

func reencrypt(ctx context.Context, client *kmipkit.Client, oldKey, newKey kmipkit.ID) error {
	// 1. Data encrypted some time ago with the old key: what a program has
	//    stored.
	plaintext := []byte("the payroll of December")
	stored, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(oldKey, plaintext, kmipkit.WithParameters(gcm)))
	if err != nil {
		return err
	}

	// 2. One message: decrypt with the old key, and encrypt with the new one
	//    what that decrypt produced. DataOutputOf(DataDecrypt) names the
	//    output of the last Decrypt of the batch instead of bytes. The IV
	//    and the tag the server chose (AES-GCM has both) go back with the
	//    ciphertext.
	// [batch]
	batch := client.NewBatch()
	var decrypted kmipkit.DecryptResponse
	var encrypted kmipkit.EncryptResponse
	decrypt, err := batch.Add(kmipkit.NewDecryptRequest(oldKey, stored.Data, kmipkit.WithParameters(gcm),
		kmipkit.WithIV(stored.IVCounterNonce), kmipkit.WithTag(stored.AuthenticatedEncryptionTag)), &decrypted)
	if err != nil {
		return err
	}
	encrypt, err := batch.Add(&kmipkit.EncryptRequest{
		UniqueIdentifier:        newKey,
		CryptographicParameters: gcm,
		Data:                    kmipkit.DataOutputOf(kmipkit.DataDecrypt),
	}, &encrypted)
	if err != nil {
		return err
	}
	// The plaintext stays on the server: the answer to the decrypt has no
	// data.
	if err := batch.Ephemeral(decrypt); err != nil {
		return err
	}
	results, err := client.SendBatch(ctx, batch)
	// [/batch]
	if err != nil {
		return err
	}
	// For a server that returns the plaintext all the same.
	defer results.Wipe()
	defer decrypted.Wipe()
	if err := errors.Join(results.Err(decrypt), results.Err(encrypt)); err != nil {
		return err
	}
	fmt.Printf("the plaintext came back: %t\n", decrypted.Data != nil)
	// What decrypting it needs is kept: the ciphertext, its IV and its tag.
	fmt.Printf("encrypted again with the new key: %d bytes\n", len(encrypted.Data))

	// 3. The new ciphertext opens with the new key; the old key can now be
	//    retired.
	opened, err := client.Decrypt(ctx, kmipkit.NewDecryptRequest(newKey, encrypted.Data, kmipkit.WithParameters(gcm),
		kmipkit.WithIV(encrypted.IVCounterNonce), kmipkit.WithTag(encrypted.AuthenticatedEncryptionTag)))
	if err != nil {
		return err
	}
	defer opened.Wipe()
	if !bytes.Equal(opened.Data, plaintext) {
		return errors.New("the new key did not open it")
	}
	fmt.Printf("the new key opens it: %s\n", []byte(opened.Data))
	return nil
}

// newKey is an active AES key that encrypts and decrypts.
func newKey(ctx context.Context, client *kmipkit.Client, what string) (kmipkit.ID, error) {
	key, err := common.CreateAESKey(ctx, client, common.UniqueName(what),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return kmipkit.ID{}, err
	}
	if err := common.Activate(ctx, client, key); err != nil {
		common.Retire(ctx, client, key)
		return kmipkit.ID{}, err
	}
	return key, nil
}

func example(ctx context.Context, client *kmipkit.Client) error {
	oldKey, err := newKey(ctx, client, "reencrypt-old")
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, oldKey)
	fresh, err := newKey(ctx, client, "reencrypt-new")
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, fresh)
	return reencrypt(ctx, client, oldKey, fresh)
}

func main() {
	common.Run(example)
}
