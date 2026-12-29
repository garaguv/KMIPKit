// A column of a database sealed on write and opened on read, through
// database/sql and the package sqlfield.
//
// The context "customers.iban" binds each value to its column: copied to
// another one it does not open. A second column, with a keyed fingerprint of
// the value, finds the row: docs/blind-index.md says what it reveals. This
// program keeps its only row in memory,
// so that it needs no driver; yours opens its own with sql.Open.
// docs/go/field-encryption.md says the rest.
//
//	go run ./examples/field_encryption
package main

import (
	"context"
	"fmt"
	"strings"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
	"github.com/garaguv/KMIPKit/bindings/go/internal/memdb"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

// normalised is one way to write an IBAN, to store it and to look for it.
func normalised(iban string) string {
	return strings.ToUpper(strings.ReplaceAll(iban, " ", ""))
}

// openIndex makes a key for the fingerprints and opens the index of a column.
// A real program makes the key once, and keeps it, sealed as it is, with its
// settings.
func openIndex(ctx context.Context, envelope *kmipkit.Envelope, pool *kmipkit.Pool, column string) (*kmipkit.BlindIndex, error) {
	client, err := pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	sealedKey, err := kmipkit.NewBlindIndexKeyFor(envelope, client, []byte(column))
	if err != nil {
		return nil, err
	}
	return kmipkit.OpenBoundBlindIndex(envelope, client, sealedKey, []byte(column))
}

func example(ctx context.Context, envelope *kmipkit.Envelope, pool *kmipkit.Pool) error {
	db := memdb.Open()
	defer db.Close()
	column := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "customers.iban"}

	ibans, err := openIndex(ctx, envelope, pool, column.Context)
	if err != nil {
		return err
	}
	defer ibans.Close()

	iban := normalised("ES91 2100 0418 4502 0005 1332")
	field := column.String(&iban)
	if _, err := db.Exec("INSERT INTO customers (iban, iban_fingerprint) VALUES ($1, $2)", field, field.Fingerprint(ibans)); err != nil {
		return err
	}
	var stored, fingerprint, read string
	if err := db.QueryRow("SELECT iban, iban_fingerprint FROM customers").Scan(&stored, &fingerprint); err != nil {
		return err
	}
	fmt.Printf("stored: %s...\n", stored[:20])
	wanted := normalised("es9121000418450200051332")
	if err := db.QueryRow("SELECT iban, iban_fingerprint FROM customers WHERE iban_fingerprint = $1", column.String(&wanted).Fingerprint(ibans)).
		Scan(column.String(&read), &fingerprint); err != nil {
		return err
	}
	fmt.Printf("found: %s\n", read)
	return nil
}

func run(ctx context.Context) error {
	pool, err := kmipkit.NewPool(common.Options(), 2)
	if err != nil {
		return err
	}
	defer pool.Close()
	client, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer client.Close()
	key, err := common.CreateAESKey(ctx, client, common.UniqueName("fields"),
		kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt)
	if err != nil {
		return err
	}
	defer common.Retire(ctx, client, key)
	if err := common.Activate(ctx, client, key); err != nil {
		return err
	}
	envelope, err := kmipkit.NewEnvelope(kmipkit.TextID(key))
	if err != nil {
		return err
	}
	defer envelope.Close()
	return example(ctx, envelope, pool)
}

func main() {
	if err := run(context.Background()); err != nil {
		common.Exit(err)
	}
}
