// A column of a database sealed on write and opened on read, through
// database/sql and the package sqlfield.
//
// The context "customers.iban" binds each value to its column: copied to
// another one it does not open. This program keeps its only row in memory,
// so that it needs no driver; yours opens its own with sql.Open.
// docs/go/field-encryption.md says the rest.
//
//	go run ./examples/field_encryption
package main

import (
	"context"
	"fmt"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
	"github.com/garaguv/KMIPKit/bindings/go/internal/memdb"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

func example(envelope *kmipkit.Envelope, pool *kmipkit.Pool) error {
	db := memdb.Open()
	defer db.Close()
	column := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "customers.iban"}

	iban := "ES91 2100 0418 4502 0005 1332"
	if _, err := db.Exec("INSERT INTO customers (iban) VALUES ($1)", column.String(&iban)); err != nil {
		return err
	}
	var stored, read string
	if err := db.QueryRow("SELECT iban FROM customers").Scan(&stored); err != nil {
		return err
	}
	fmt.Printf("stored: %s...\n", stored[:20])
	if err := db.QueryRow("SELECT iban FROM customers").Scan(column.String(&read)); err != nil {
		return err
	}
	fmt.Printf("read: %s\n", read)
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
	envelope, err := kmipkit.NewEnvelope(key)
	if err != nil {
		return err
	}
	defer envelope.Close()
	return example(envelope, pool)
}

func main() {
	if err := run(context.Background()); err != nil {
		common.Exit(err)
	}
}
