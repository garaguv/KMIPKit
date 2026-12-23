// Package sqlfield encrypts columns with database/sql, whatever the driver:
// a value is sealed with a kmipkit.Envelope when it is an argument of a
// statement, and opened when a row is scanned (docs/go/field-encryption.md).
// From 1.2.0 on.
//
//	iban := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "customers.iban"}
//	db.Exec("INSERT INTO customers (id, iban) VALUES ($1, $2)", 1, iban.String(&text))
//	db.QueryRow("SELECT iban FROM customers WHERE id = $1", 1).Scan(iban.String(&text))
package sqlfield

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"unicode/utf8"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// Column is an encrypted column. It holds nothing of its own: the envelope
// and the pool are the program's to close. Several goroutines may use it.
type Column struct {
	// Envelope seals and opens the values, with the KMS key of the column.
	Envelope *kmipkit.Envelope
	// Pool is where each value takes a client from.
	Pool *kmipkit.Pool
	// Context says where the values live, such as "customers.iban", or
	// "customers.iban.42" to bind a value to its row too: a value copied to
	// a place of another context does not open there (StatusIntegrity).
	Context string
}

// Field is a variable of the program as a value of an encrypted column: an
// argument of a statement (driver.Valuer) or a destination of Scan
// (sql.Scanner).
type Field struct {
	column Column
	// text columns hold the sealed bytes in base64.
	text bool
	// get gives the variable, or false for NULL.
	get func() ([]byte, bool)
	// set puts what was opened in the variable, or NULL if it is not valid.
	set func(opened []byte, valid bool) error
}

var (
	_ driver.Valuer = (*Field)(nil)
	_ sql.Scanner   = (*Field)(nil)
)

// The other languages read a text column as UTF-8, and refuse what is not.
var errNotUTF8 = errors.New("the text is not valid UTF-8: use Bytes, and a binary column")

// Not base64's own error, which says where the character is: the column may
// hold the clear value.
var errNotBase64 = errors.New("the column does not hold a sealed value: it is not base64")

// String is a text, sealed in base64 in a text column. A NULL does not scan
// into it: NullString takes one.
func (c Column) String(value *string) *Field {
	return &Field{column: c, text: true,
		get: func() ([]byte, bool) { return []byte(*value), true },
		set: func(opened []byte, valid bool) error {
			if !valid {
				return errors.New("a NULL does not go into a string: use NullString")
			}
			*value = string(opened)
			return nil
		},
	}
}

// NullString is a text that may be NULL, sealed in base64 in a text column.
func (c Column) NullString(value *sql.NullString) *Field {
	return &Field{column: c, text: true,
		get: func() ([]byte, bool) { return []byte(value.String), value.Valid },
		set: func(opened []byte, valid bool) error {
			*value = sql.NullString{String: string(opened), Valid: valid}
			return nil
		},
	}
}

// Bytes is bytes sealed in a binary column. A nil slice is NULL.
func (c Column) Bytes(value *[]byte) *Field {
	return &Field{column: c,
		get: func() ([]byte, bool) { return *value, *value != nil },
		set: func(opened []byte, valid bool) error {
			switch {
			case !valid:
				*value = nil
			case opened == nil:
				*value = []byte{}
			default:
				*value = opened
			}
			return nil
		},
	}
}

// Value seals the variable, for database/sql.
func (f *Field) Value() (driver.Value, error) {
	data, valid := f.get()
	if !valid {
		return nil, nil
	}
	if f.text {
		defer clear(data) // a copy of the variable's
	}
	if f.text && !utf8.Valid(data) {
		return nil, f.failed(errNotUTF8)
	}
	client, err := f.client()
	if err != nil {
		return nil, f.failed(err)
	}
	defer client.Close()
	sealed, err := f.column.Envelope.Seal(client, data, []byte(f.column.Context))
	if err != nil {
		return nil, f.failed(err)
	}
	if f.text {
		return base64.StdEncoding.EncodeToString(sealed), nil
	}
	return sealed, nil
}

// Fingerprint is the fingerprint of the variable (docs/blind-index.md), for
// the column beside the encrypted one and for the queries that look for the
// value: 64 hexadecimal digits in a text column, or NULL for NULL. index is
// that of the column. From 1.3.0 on.
//
//	db.Exec("INSERT INTO customers (iban, iban_fingerprint) VALUES ($1, $2)", column.String(&iban), column.String(&iban).Fingerprint(ibans))
//	db.QueryRow("SELECT id FROM customers WHERE iban_fingerprint = $1", column.String(&iban).Fingerprint(ibans))
func (f *Field) Fingerprint(index *kmipkit.BlindIndex) driver.Valuer {
	return fingerprint{field: f, index: index}
}

type fingerprint struct {
	field *Field
	index *kmipkit.BlindIndex
}

// Value is the fingerprint, for database/sql.
func (f fingerprint) Value() (driver.Value, error) {
	data, valid := f.field.get()
	if !valid {
		return nil, nil
	}
	if f.field.text {
		defer clear(data) // a copy of the variable's
	}
	if f.field.text && !utf8.Valid(data) {
		return nil, f.field.failed(errNotUTF8)
	}
	if f.index == nil {
		return nil, f.field.failed(errors.New("Fingerprint needs the BlindIndex of the column"))
	}
	made, err := f.index.Fingerprint(data)
	if err != nil {
		return nil, f.field.failed(err)
	}
	return made, nil
}

// Scan opens the column into the variable, for database/sql.
func (f *Field) Scan(src any) error {
	var sealed []byte
	switch src := src.(type) {
	case nil:
		if err := f.set(nil, false); err != nil {
			return f.failed(err)
		}
		return nil
	case []byte:
		sealed = src
	case string:
		sealed = []byte(src)
	default:
		return f.failed(fmt.Errorf("a column of %T holds no sealed value", src))
	}
	if f.text {
		decoded, err := base64.StdEncoding.DecodeString(string(sealed))
		if err != nil {
			return f.failed(errNotBase64)
		}
		sealed = decoded
	}
	client, err := f.client()
	if err != nil {
		return f.failed(err)
	}
	defer client.Close()
	opened, err := f.column.Envelope.Open(client, sealed, []byte(f.column.Context))
	if err != nil {
		return f.failed(err)
	}
	if f.text {
		defer opened.Wipe() // the variable has a copy
	}
	if f.text && !utf8.Valid(opened) {
		return f.failed(errNotUTF8)
	}
	return f.set(opened, true)
}

func (f *Field) client() (*kmipkit.Client, error) {
	if f.column.Envelope == nil || f.column.Pool == nil {
		return nil, errors.New("the Column needs an Envelope and a Pool")
	}
	return f.column.Pool.Acquire(context.Background())
}

func (f *Field) failed(err error) error {
	return fmt.Errorf("encrypted column %s: %w", f.column.Context, err)
}
