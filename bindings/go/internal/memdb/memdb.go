// Package memdb is a driver of database/sql for the tests and the example of
// sqlfield, which must not bring a real one to the module. It is no
// database: whatever the text of the statement, Exec adds its arguments as a
// row, and Query gives the last row, or with an argument the rows that have it
// in some column.
package memdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"slices"
	"strconv"
)

// Open is a new store.
func Open() *sql.DB { return sql.OpenDB(&store{}) }

// store is its own connector and driver; its connections share the rows, which
// one goroutine uses at a time.
type store struct{ rows [][]driver.Value }

func (s *store) Connect(context.Context) (driver.Conn, error) { return conn{s}, nil }
func (s *store) Driver() driver.Driver                        { return s }
func (s *store) Open(string) (driver.Conn, error)             { return conn{s}, nil }

type conn struct{ *store }

func (c conn) Prepare(string) (driver.Stmt, error) { return stmt{c.store}, nil }
func (c conn) Close() error                        { return nil }
func (c conn) Begin() (driver.Tx, error)           { return nil, errors.New("memdb has no transactions") }

type stmt struct{ *store }

func (s stmt) Close() error  { return nil }
func (s stmt) NumInput() int { return -1 }

func (s stmt) Exec(args []driver.Value) (driver.Result, error) {
	s.rows = append(s.rows, args)
	return driver.RowsAffected(1), nil
}

func (s stmt) Query(args []driver.Value) (driver.Rows, error) {
	if len(args) == 0 {
		return &rows{all: s.rows[max(len(s.rows)-1, 0):]}, nil
	}
	found := &rows{}
	for _, row := range s.rows {
		// As in SQL, NULL is equal to nothing. Bytes are not compared.
		if text, ok := args[0].(string); ok && slices.Contains(row, driver.Value(text)) {
			found.all = append(found.all, row)
		}
	}
	return found, nil
}

type rows struct {
	all  [][]driver.Value
	next int
}

func (r *rows) Columns() []string {
	if len(r.all) == 0 {
		return nil
	}
	names := make([]string, len(r.all[0]))
	for i := range names {
		names[i] = "c" + strconv.Itoa(i)
	}
	return names
}

func (r *rows) Close() error { return nil }

func (r *rows) Next(row []driver.Value) error {
	if r.next == len(r.all) {
		return io.EOF
	}
	copy(row, r.all[r.next])
	r.next++
	return nil
}
