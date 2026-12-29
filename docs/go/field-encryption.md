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

## Finding a row by its value

From 1.3.0 on. A second column holds a fingerprint of the value, which the
queries compare. **It shows which rows have equal values**: read
[what it reveals](../blind-index.md#what-it-reveals) and for which columns not to
use it, before anything else.

`Fingerprint(index)` of a value gives the argument for the second column, and for
the query: the 64 digits, or `NULL` for a `NULL`.

```go
// normalised is one way to write an IBAN, to store it and to look for it.
func normalised(iban string) string {
	return strings.ToUpper(strings.ReplaceAll(iban, " ", ""))
}

func saveIBAN(db *sql.DB, column sqlfield.Column, ibans *kmipkit.BlindIndex, id int64, iban string) error {
	iban = normalised(iban)
	field := column.String(&iban)
	_, err := db.Exec("INSERT INTO customers (id, iban, iban_fingerprint) VALUES ($1, $2, $3)",
		id, field, field.Fingerprint(ibans))
	return err
}

func customerWithIBAN(db *sql.DB, column sqlfield.Column, ibans *kmipkit.BlindIndex, iban string) (id int64, err error) {
	iban = normalised(iban)
	err = db.QueryRow("SELECT id FROM customers WHERE iban_fingerprint = $1",
		column.String(&iban).Fingerprint(ibans)).Scan(&id)
	return id, err
}
```

The index is opened once, when the program starts, with a key that is made once
(`NewBlindIndexKeyFor`, or [the command line](../blind-index.md#the-key)) and kept
with the settings of the program:

```go
func openIBANs(envelope *kmipkit.Envelope, client *kmipkit.Client, sealedKey []byte) (*kmipkit.BlindIndex, error) {
	return kmipkit.OpenBoundBlindIndex(envelope, client, sealedKey, []byte("customers.iban"))
}
```

`defer index.Close()` where the program uses it: it erases the key. `OpenBoundBlindIndex`,
from 1.6.0 on, takes only a key of that column; `OpenBlindIndex` takes one of any column too,
as those of 1.5 ([of one column, or of any](../blind-index.md#of-one-column-or-of-any)).

The context of the index is that of the column, without the row: with
`customers.iban.42` nothing would be found.

### Adding it to a column with data, or changing its key

[The steps](../blind-index.md#adding-it-to-a-column-with-data-and-changing-its-key)
are the same for both. The walk, for each row:

```go
func fillFingerprint(db *sql.DB, column sqlfield.Column, index *kmipkit.BlindIndex, id int64) error {
	var stored, iban string
	var old sql.NullString
	if err := db.QueryRow("SELECT iban, iban_fingerprint_2 FROM customers WHERE id = $1 AND iban IS NOT NULL", id).
		Scan(&stored, &old); err != nil {
		return err
	}
	if err := column.String(&iban).Scan(stored); err != nil {
		return err
	}
	fingerprint, err := index.Fingerprint([]byte(normalised(iban)))
	if err != nil || fingerprint == old.String {
		return err
	}
	_, err = db.Exec("UPDATE customers SET iban_fingerprint_2 = $1 WHERE id = $2 AND iban = $3", fingerprint, id, stored)
	return err
}
```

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
	moved, err := envelope.Rewrap(client, sealed, kmipkit.TextID(newKey))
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
