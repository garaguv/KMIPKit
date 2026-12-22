# Encrypted columns with database/sql

From 1.2.0 on. A value that is sealed when it is an argument of a statement
and opened when a row is scanned, with the program's envelope and whatever
driver it uses. What is stored, what cannot be done with a sealed column
and how the context works are on the
[page for every language](../field-encryption.md): read it first.

It is the package `github.com/garaguv/KMIPKit/bindings/go/sqlfield` of the
module, which needs only the standard library.

## Sealing and opening a column

A `sqlfield.Column` holds the envelope, the pool each value takes a client
from, and the context. Its methods take a pointer to a variable and give a
value for both `Exec` and `Scan`:

| Method | The variable | The column |
|---|---|---|
| `String(*string)` | A text; a `NULL` does not scan into it | Text, in base64 |
| `NullString(*sql.NullString)` | A text or `NULL` | Text, in base64 |
| `Bytes(*[]byte)` | Bytes; a nil slice is `NULL` | Binary |

```go
func saveAndRead(db *sql.DB, envelope *kmipkit.Envelope, pool *kmipkit.Pool) error {
	column := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "customers.iban"}

	iban := "ES91 2100 0418 4502 0005 1332"
	if _, err := db.Exec("INSERT INTO customers (id, iban) VALUES ($1, $2)", 42, column.String(&iban)); err != nil {
		return err
	}
	var read string
	if err := db.QueryRow("SELECT iban FROM customers WHERE id = $1", 42).Scan(column.String(&read)); err != nil {
		return err
	}
	return nil
}
```

A `Column` is three fields and costs nothing to make, so it can name the
row too: a value copied to another row then does not open there.

```go
func ibanOf(envelope *kmipkit.Envelope, pool *kmipkit.Pool, id int64) sqlfield.Column {
	return sqlfield.Column{Envelope: envelope, Pool: pool, Context: fmt.Sprintf("customers.iban.%d", id)}
}
```

`database/sql` gives no `context.Context` to a conversion: `ExecContext`
does not cut short the wait for the KMS, which `Options.Timeout` and
`Options.PoolWait` limit.

The example is
[`field_encryption`](../../bindings/go/examples/field_encryption/main.go).

## Fewer calls to the KMS

Let the envelope reuse a data key and keep the opened ones
([what each setting costs](../envelope.md#reusing-a-data-key-and-caching-opened-ones)):

```go
func fewerCalls(envelope *kmipkit.Envelope) error {
	if err := envelope.ReuseDataKey(500, 5*time.Minute); err != nil {
		return err
	}
	return envelope.CacheDataKeys(1000, 5*time.Minute)
}
```

## After a rotation of the KMS key

Make the envelope with the new key and `Accept` the old one, then move the
stored values, read and written as they are, without `sqlfield`
([why it is safe while the program runs](../field-encryption.md#rotating-the-kms-key)).
For each row:

```go
func rewrapIBAN(db *sql.DB, client *kmipkit.Client, envelope *kmipkit.Envelope, newKey string, id int64) error {
	var stored sql.NullString
	err := db.QueryRow("SELECT iban FROM customers WHERE id = $1", id).Scan(&stored)
	if err != nil || !stored.Valid {
		return err
	}
	sealed, err := base64.StdEncoding.DecodeString(stored.String)
	if err != nil {
		return err
	}
	info, err := kmipkit.EnvelopeInfo(sealed)
	if err != nil || info.Key == newKey {
		return err
	}
	moved, err := envelope.Rewrap(client, sealed, newKey)
	if err != nil {
		return err
	}
	_, err = db.Exec("UPDATE customers SET iban = $1 WHERE id = $2 AND iban = $3",
		base64.StdEncoding.EncodeToString(moved), id, stored.String)
	return err
}
```

## Errors

An error says which column it is about (`encrypted column customers.iban:
...`) and wraps the `*kmipkit.Error`, which `errors.As` finds: its `Kind` is
`StatusIntegrity` when the value was changed or belongs to another column.
It never has the clear value, also when the KMS or the pool fails.

A `String` or `NullString` that is not valid UTF-8 is refused, when it is
written and when it is read: `the text is not valid UTF-8`. For any bytes, use
`Bytes` and a binary column.
