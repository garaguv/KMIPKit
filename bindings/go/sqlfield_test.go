package kmipkit_test

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/internal/memdb"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

// Encrypted columns through database/sql (docs/field-encryption.md).

func TestSqlfieldSealsAnArgumentAndOpensAScan(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewPool(acmeOptions(s), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	envelope := newEnvelope(t, kmsKey(t, s.connect(t, acmeOptions(s))))
	column := func(context string) sqlfield.Column {
		return sqlfield.Column{Envelope: envelope, Pool: pool, Context: context}
	}
	db := memdb.Open()
	t.Cleanup(func() { _ = db.Close() })
	exec := func(args ...any) {
		t.Helper()
		if _, err := db.Exec("insert", args...); err != nil {
			t.Fatal(err)
		}
	}
	scan := func(into ...any) {
		t.Helper()
		if err := db.QueryRow("select").Scan(into...); err != nil {
			t.Fatal(err)
		}
	}

	iban, empty, photo, none := "ES91 2100 0418 4502 0005 1332", "", []byte{0, 1}, []byte(nil)
	note, null := sql.NullString{String: "a note", Valid: true}, sql.NullString{}
	exec(column("c.iban").String(&iban), column("c.empty").String(&empty), column("c.photo").Bytes(&photo),
		column("c.none").Bytes(&none), column("c.note").NullString(&note), column("c.null").NullString(&null))

	var storedIBAN, storedPhoto []byte
	var storedNone, storedNull any
	scan(&storedIBAN, new(string), &storedPhoto, &storedNone, new(string), &storedNull)
	sealed, err := base64.StdEncoding.DecodeString(string(storedIBAN))
	if err != nil {
		t.Fatal(err)
	}
	for _, stored := range []struct {
		sealed []byte
		size   int
	}{{sealed, len(iban)}, {storedPhoto, len(photo)}} {
		if info, err := kmipkit.EnvelopeInfo(stored.sealed); err != nil || info.PlaintextSize != uint64(stored.size) {
			t.Fatalf("%+v %v", info, err)
		}
	}
	if storedNone != nil || storedNull != nil {
		t.Fatalf("NULL was sealed: %v %v", storedNone, storedNull)
	}

	readIBAN, readEmpty, readPhoto, readNone := "", "x", []byte(nil), []byte("x")
	readNote, readNull := sql.NullString{}, sql.NullString{String: "x", Valid: true}
	scan(column("c.iban").String(&readIBAN), column("c.empty").String(&readEmpty), column("c.photo").Bytes(&readPhoto),
		column("c.none").Bytes(&readNone), column("c.note").NullString(&readNote), column("c.null").NullString(&readNull))
	if readIBAN != iban || readEmpty != "" || string(readPhoto) != string(photo) || readNone != nil || readNote != note || readNull != null {
		t.Fatalf("%q %q %v %v %v %v", readIBAN, readEmpty, readPhoto, readNone, readNote, readNull)
	}

	// Empty bytes are not NULL.
	photo = []byte{}
	exec(column("c.photo").Bytes(&photo))
	scan(column("c.photo").Bytes(&readPhoto))
	if readPhoto == nil || len(readPhoto) != 0 {
		t.Fatalf("%v", readPhoto)
	}

	// A value copied to another column does not open there, and the error says which.
	exec(string(storedIBAN))
	err = db.QueryRow("select").Scan(column("c.note").String(&readIBAN))
	if kindOf(err) != kmipkit.StatusIntegrity || !strings.Contains(err.Error(), "encrypted column c.note: ") {
		t.Fatal(err)
	}
	for _, wrong := range []any{"not base64!", int64(1), nil} {
		exec(wrong)
		// Nor where it stops being base64: the column may hold a clear value.
		err := db.QueryRow("select").Scan(column("c.iban").String(&readIBAN))
		if err == nil || strings.Contains(err.Error(), "byte") {
			t.Fatalf("%v: %v", wrong, err)
		}
	}
}

func TestSqlfieldAColumnThatIsNotFilledInIsAnError(t *testing.T) {
	db := memdb.Open()
	t.Cleanup(func() { _ = db.Close() })
	text := "ES91 2100"
	_, err := db.Exec("insert", sqlfield.Column{Context: "c.iban"}.String(&text))
	if err == nil || !strings.Contains(err.Error(), "c.iban") {
		t.Fatal(err)
	}
}

func TestSqlfieldAFailureToSealDoesNotShowTheValue(t *testing.T) {
	s := needServer(t)
	nowhere := acmeOptions(s)
	nowhere.Port = 1 // nothing listens there
	down, err := kmipkit.NewPool(nowhere, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = down.Close() })
	db := memdb.Open()
	t.Cleanup(func() { _ = db.Close() })
	column := sqlfield.Column{Envelope: newEnvelope(t, "a-key"), Pool: down, Context: "c.iban"}
	text, data, notUTF8 := "ES91 2100", []byte("ES91 2100"), "ES91 \xff"
	for _, value := range []*sqlfield.Field{column.String(&text), column.Bytes(&data), column.String(&notUTF8)} {
		_, err := db.Exec("insert", value)
		if err == nil {
			t.Fatal("it was sealed")
		}
		for ; err != nil; err = errors.Unwrap(err) {
			if shown := fmt.Sprintf("%v %+v %#v", err, err, err); strings.Contains(shown, "ES91") {
				t.Fatal(shown)
			}
		}
	}
}

func TestSqlfieldTheExample(t *testing.T) {
	s := needServer(t)
	dir := t.TempDir()
	if out, err := goCommand(t, ".", "", "build", "-o", dir+string(filepath.Separator), "./examples/field_encryption").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "field_encryption",
		"KMIP_HOST=localhost",
		"KMIP_PORT="+strconv.Itoa(int(s.identityPorts[acmeServer])),
		"KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"),
		"KMIP_KEY="+s.file("client.key")).Output()
	if err != nil || !strings.Contains(string(out), "read: ES91 2100 0418 4502 0005 1332") || strings.Contains(string(out), "stored: ES91") {
		t.Fatalf("%v\n%s", err, out)
	}
}
