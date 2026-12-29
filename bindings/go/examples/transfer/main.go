// Move a key of one KMIP server to another, wrapped on the way: first a
// rehearsal, which writes nothing, and then the transfer, with its report and
// the table of old and new identifiers. From 1.3.0 on.
//
// The source is the server of every example. The target is named by
// KMIP_TARGET_HOST, KMIP_TARGET_PORT, KMIP_TARGET_CA, KMIP_TARGET_CERT and
// KMIP_TARGET_KEY; what is not set is as in the source. KMIP_WRAPPING_KEY and
// KMIP_TARGET_WRAPPING_KEY are the same AES key, by its identifier in each
// server: docs/transfer.md says how to put it in both.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

func targetOptions() (*kmipkit.Options, error) {
	options := common.StandardOptions() // The profile of the environment is of the source.
	if host := common.Variable("KMIP_TARGET_HOST"); host != "" {
		options.Host = host
	}
	if port := common.Variable("KMIP_TARGET_PORT"); port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, fmt.Errorf("KMIP_TARGET_PORT is not a port number: %w", err)
		}
		options.Port = uint16(number)
	}
	if ca := common.Variable("KMIP_TARGET_CA"); ca != "" {
		options.CAFile = ca
	}
	if certificate := common.Variable("KMIP_TARGET_CERT"); certificate != "" {
		options.CertificateFile, options.KeyFile = certificate, common.Variable("KMIP_TARGET_KEY")
	}
	return options, nil
}

func example(ctx context.Context, source, target *kmipkit.Client, key kmipkit.ID) error {
	folder, err := os.MkdirTemp("", "kmipkit-transfer-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(folder)
	journal := filepath.Join(folder, "old-kms.journal") // Yours: a place that stays.
	options := &kmipkit.TransferOptions{
		WrappingKeyInSource: kmipkit.TextID(common.Variable("KMIP_WRAPPING_KEY")),
		WrappingKeyInTarget: kmipkit.TextID(common.Variable("KMIP_TARGET_WRAPPING_KEY")),
		Only:                []string{key.Text}, // `Everything: true` in its place moves all the client can see.
		DryRun:              true,
	}
	rehearsal, err := kmipkit.Transfer(source, target, "old-kms", journal, options)
	if err != nil {
		return err
	}
	fmt.Println(rehearsal.Text)

	options.DryRun = false
	report, err := kmipkit.Transfer(source, target, "old-kms", journal, options)
	if err != nil {
		return err
	}
	fmt.Println(report.Text) // report.JSON has all of it, for a program.
	fmt.Print(report.CSV)
	for _, moved := range report.Objects {
		// Only what this run made: with no way, it was there already.
		if moved.Way != 0 && moved.TargetID != "" {
			common.Retire(ctx, target, kmipkit.TextID(moved.TargetID))
		}
	}
	return nil
}

func main() {
	if common.Variable("KMIP_WRAPPING_KEY") == "" || common.Variable("KMIP_TARGET_WRAPPING_KEY") == "" {
		common.Exit(errors.New("KMIP_WRAPPING_KEY and KMIP_TARGET_WRAPPING_KEY are not set: the key both servers have"))
	}
	common.Run(func(ctx context.Context, source *kmipkit.Client) error {
		options, err := targetOptions()
		if err != nil {
			return err
		}
		target, err := kmipkit.Connect(options)
		if err != nil {
			return err
		}
		defer target.Close()
		// A key to move; yours are there already.
		key, err := common.CreateAESKey(ctx, source, common.UniqueName("transfer"),
			kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
		if err != nil {
			return err
		}
		defer common.Retire(ctx, source, key)
		return example(ctx, source, target, key)
	})
}
