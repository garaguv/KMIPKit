// Envelope encryption: seal data here with a key of its own, used once,
// that a key of the KMS protects.
//
// The KMS sees 32 bytes per message, never the data, and its key never
// leaves it. The context ("table=users;column=iban") is not stored: data
// opens only with the context it was sealed with. Many values then share a
// data key, for fewer calls to the KMS. Then the KMS key is rotated: a folder
// of sealed files moves to a new KMS key with RewrapFiles. docs/envelope.md
// says when to use this, and how.
//
//	go run ./examples/envelope
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func example(client *kmipkit.Client, key string) error {
	iban := []byte("ES91 2100 0418 4502 0005 1332")
	context := []byte("table=users;column=iban")
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
	if err != nil {
		return err
	}
	defer envelope.Close()

	// One Encrypt of the KMS: it encrypts the data key, not the data.
	sealed, err := envelope.Seal(client, iban, context)
	if err != nil {
		return err
	}
	// What the sealed data says of itself, without the KMS.
	info, err := kmipkit.EnvelopeInfo(sealed)
	if err != nil {
		return err
	}
	named := info.Key
	if named == key {
		named = "created here"
	}
	fmt.Printf("%d bytes sealed to %d, under the KMS key %s\n", len(iban), len(sealed), named)

	// One Decrypt of the KMS. A Secret prints as <redacted>; Wipe erases it.
	opened, err := envelope.Open(client, sealed, context)
	if err != nil {
		return err
	}
	defer opened.Wipe()
	fmt.Printf("opened: %s\n", []byte(opened))

	// The suite 2: the nonces are made inside the cryptographic module. The
	// setting is for what this envelope seals from now on; any envelope reads
	// both suites. docs/envelope.md says when to use it.
	if err := envelope.SetSuite(2); err != nil {
		return err
	}
	second, err := envelope.Seal(client, iban, context)
	if err != nil {
		return err
	}
	again, err := envelope.Open(client, second, context)
	if err != nil {
		return err
	}
	defer again.Wipe()
	fmt.Printf("with suite 2: %d bytes open too\n", len(again))

	// With another context it does not open.
	_, err = envelope.Open(client, sealed, []byte("table=users;column=name"))
	var failed *kmipkit.Error
	if !errors.As(err, &failed) || failed.Kind != kmipkit.StatusIntegrity {
		return fmt.Errorf("with another context: %v", err)
	}
	fmt.Printf("with another context: %v\n", failed.Kind)
	return nil
}

// manyValues is a program that seals many values: they share a data key for
// up to 1000 values, 16 MiB or 5 minutes, and the keys it opened are kept as
// long. What that costs in safety is in docs/envelope.md.
func manyValues(client *kmipkit.Client, key string) error {
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
	if err != nil {
		return err
	}
	defer envelope.Close()
	var calls atomic.Int32
	err = errors.Join(
		envelope.ReuseDataKey(1000, 5*time.Minute),
		envelope.ReuseDataKeyBytes(16<<20),
		envelope.CacheDataKeys(100, 5*time.Minute),
		client.SetTrace(func(event kmipkit.Event) {
			if event.Kind == kmipkit.EventCall {
				calls.Add(1)
			}
		}))
	if err != nil {
		return err
	}
	for row := range 100 {
		// Each value still has its own context, and a key derived for it.
		context := fmt.Appendf(nil, "users.iban.%d", row)
		sealed, err := envelope.Seal(client, []byte("ES91 2100 0418"), context)
		if err != nil {
			return err
		}
		opened, err := envelope.Open(client, sealed, context)
		if err != nil {
			return err
		}
		opened.Wipe()
	}
	fmt.Printf("100 values sealed and opened with %d calls to the KMS\n", calls.Load())
	// When the KMS key is revoked, do not wait the 5 minutes.
	return envelope.ClearDataKeys()
}

// rotateFiles moves sealed files from the old KMS key to the new one, in
// place, after a rotation. Only the data keys are encrypted again.
func rotateFiles(client *kmipkit.Client, old, newKey string) error {
	folder, err := os.MkdirTemp("", "kmipkit-envelope-files-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	sealing, err := kmipkit.NewEnvelope(kmipkit.TextID(old))
	if err != nil {
		return err
	}
	defer sealing.Close()
	files := []string{filepath.Join(folder, "a.sealed"), filepath.Join(folder, "b.sealed")}
	for _, file := range files {
		sealed, err := sealing.Seal(client, []byte("a backup"), []byte("backups"))
		if err != nil {
			return err
		}
		if err := os.WriteFile(file, sealed, 0o600); err != nil {
			return err
		}
	}

	// The new key seals; the old one is still accepted, to open what it sealed.
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(newKey))
	if err != nil {
		return err
	}
	defer envelope.Close()
	if err := envelope.Accept(kmipkit.TextID(old)); err != nil {
		return err
	}
	report, err := envelope.RewrapFiles(client, files)
	if err != nil {
		return err
	}
	fmt.Printf("rewrap_files: %d rewrapped, %d failed\n", report.Rewrapped, len(report.Failed))
	// A second run (as after a stop) finds by their header that they are done.
	again, err := envelope.RewrapFiles(client, files)
	if err != nil {
		return err
	}
	fmt.Printf("again: %d rewrapped, %d already done\n", again.Rewrapped, again.Already)
	return nil
}

// kmsKey is an Active AES key that may Encrypt and Decrypt: a KMS key. The
// caller retires it.
func kmsKey(ctx context.Context, client *kmipkit.Client, what string) (string, error) {
	key, err := common.CreateAESKey(ctx, client, common.UniqueName(what),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return "", err
	}
	if err := common.Activate(ctx, client, key); err != nil {
		common.Retire(ctx, client, key)
		return "", err
	}
	return key, nil
}

func withKey(ctx context.Context, client *kmipkit.Client) error {
	key, err := kmsKey(ctx, client, "envelope")
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	if err := example(client, key); err != nil {
		return err
	}
	if err := manyValues(client, key); err != nil {
		return err
	}
	newKey, err := kmsKey(ctx, client, "envelope-new")
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, newKey)
	return rotateFiles(client, key, newKey)
}

func main() {
	common.Run(withKey)
}
