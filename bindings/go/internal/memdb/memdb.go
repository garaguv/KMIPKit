// Package memdb is a driver of database/sql for the tests and the example of
// sqlfield, which must not bring a real one to the module. It is no
// database: whatever the text of the statement, Exec keeps its arguments as
// the only row, and Query gives that row.
package memdb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strconv"
)

// Open is a new store.
func Open() *sql.DB { return sql.OpenDB(&store{}) }

// store is its own connector and driver; its connections share the row, which
// one goroutine uses at a time.
type store struct{ row []driver.Value }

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
	s.row = args
	return driver.RowsAffected(1), nil
}

func (s stmt) Query([]driver.Value) (driver.Rows, error) {
	return &rows{row: s.row}, nil
}

type rows struct {
	row  []driver.Value
	done bool
}

func (r *rows) Columns() []string {
	names := make([]string, len(r.row))
	for i := range names {
		names[i] = "c" + strconv.Itoa(i)
	}
	return names
}

func (r *rows) Close() error { return nil }

func (r *rows) Next(row []driver.Value) error {
	if r.done || r.row == nil {
		return io.EOF
	}
	r.done = true
	copy(row, r.row)
	return nil
}
