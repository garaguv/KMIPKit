package kmipkit_test

import (
	"bytes"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/internal/memdb"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

// The blind index (docs/blind-index.md).

func openIndex(t *testing.T, envelope *kmipkit.Envelope, client *kmipkit.Client, key []byte, column string) *kmipkit.BlindIndex {
	t.Helper()
	index, err := kmipkit.OpenBlindIndex(envelope, client, key, []byte(column))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = index.Close() })
	return index
}

func newIndexKey(t *testing.T, envelope *kmipkit.Envelope, client *kmipkit.Client) []byte {
	t.Helper()
	key, err := kmipkit.NewBlindIndexKeyForAnyColumn(envelope, client)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestCommonBlindIndexVectors(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	list, err := os.ReadFile("../../docs/blind-index/vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	decode := func(digits string) []byte {
		data, err := hex.DecodeString(strings.TrimPrefix(digits, "-"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var key []byte
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(list)), "\n") {
		words := strings.Fields(line)
		switch words[0] {
		case "#":
		case "key":
			if key, err = envelope.Seal(client, decode(words[1]), []byte("kmipkit blind index key 1")); err != nil {
				t.Fatal(err)
			}
		default:
			index := openIndex(t, envelope, client, key, string(decode(words[1])))
			if made, err := index.Fingerprint(decode(words[2])); err != nil || made != words[3] {
				t.Errorf("%s: %s %v", line, made, err)
			}
			checked++
		}
	}
	if checked != 15 {
		t.Fatalf("%d vectors", checked)
	}
}

func TestCommonMadeByAnOlderVersion(t *testing.T) {
	s := needServer(t)
	options := s.options()
	options.Port = uint16(must(strconv.Atoi(strings.TrimPrefix(s.ask(t, "envelope"), "envelope "))))
	client := s.connect(t, options)
	envelope := newEnvelope(t, "vector-kms-key")
	for _, row := range commonRows(t, "made_by_an_older_version") {
		column, value, made := commonHex(row[1]), commonHex(row[2]), commonHex(row[3])
		if row[0] == "value" {
			opened, err := envelope.Open(client, made, column)
			expect(t, err == nil && bytes.Equal(opened, value), fmt.Sprint(row[1], ": ", err))
			continue
		}
		index := openIndex(t, envelope, client, made, string(column))
		expect(t, must(index.Fingerprint(value)) == row[4], row[0])
		bound, err := kmipkit.OpenBoundBlindIndex(envelope, client, made, column)
		if row[0] == "any" {
			expect(t, kindOf(err) == kmipkit.StatusIntegrity, fmt.Sprint(err))
			continue
		}
		expect(t, must(must(bound, err).Fingerprint(value)) == row[4], row[0])
		_ = bound.Close()
	}
}

func TestCommonBlindIndexKeyOfAColumn(t *testing.T) {
	const iban, email = "customers.iban", "customers.email"
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	// made is the fingerprint of "a", taking any key and only one of the column;
	// "" if the key is not of it.
	made := func(key []byte, column string) (any, bound string) {
		t.Helper()
		of := func(index *kmipkit.BlindIndex, err error) string {
			if err != nil {
				expect(t, kindOf(err) == kmipkit.StatusIntegrity, fmt.Sprint(err))
				return ""
			}
			defer index.Close()
			return must(index.Fingerprint([]byte("a")))
		}
		return of(kmipkit.OpenBlindIndex(envelope, client, key, []byte(column))),
			of(kmipkit.OpenBoundBlindIndex(envelope, client, key, []byte(column)))
	}
	ofIBAN := must(kmipkit.NewBlindIndexKey(envelope, client, []byte(iban)))
	any, bound := made(ofIBAN, iban)
	expect(t, any != "" && any == bound, "the key of the column")
	any, bound = made(ofIBAN, email)
	expect(t, any == "" && bound == "", "that of another column")
	ofAny := must(kmipkit.NewBlindIndexKeyForAnyColumn(envelope, client))
	any, bound = made(ofAny, iban)
	expect(t, any != "" && bound == "", "that of no column")
	before, _ := made(ofAny, email)
	ofEmail := must(kmipkit.BindBlindIndexKey(envelope, client, ofAny, []byte(email)))
	any, bound = made(ofEmail, email)
	expect(t, before != "" && any == before && bound == before, "bound to its column")
	any, bound = made(ofEmail, iban)
	expect(t, any == "" && bound == "", "bound to another")

	_, noKey := kmipkit.NewBlindIndexKey(envelope, client, nil)
	_, notBound := kmipkit.BindBlindIndexKey(envelope, client, ofAny, nil)
	_, notOpen := kmipkit.OpenBoundBlindIndex(envelope, client, ofIBAN, nil)
	for _, err := range []error{noKey, notBound, notOpen} {
		expect(t, kindOf(err) == kmipkit.StatusConfiguration, fmt.Sprint("no name: ", err))
	}
	for _, row := range commonRows(t, "blind_index_key_of_a_column") {
		sealed := must(envelope.Seal(client, bytes.Repeat([]byte{7}, 32), commonHex(row[0])))
		wantedAny, wantedBound := row[2], ""
		switch row[1] {
		case "-":
			wantedAny = ""
		case "bound":
			wantedBound = row[2]
		}
		any, bound := made(sealed, iban)
		expect(t, any == wantedAny && bound == wantedBound, row[0]+": "+any+" "+bound)
	}
}

func TestBlindIndexWhatIsNotAKeyDoesNotOpenAndAClosedOneSaysSo(t *testing.T) {
	s := needServer(t)
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	value, err := envelope.Seal(client, make([]byte, 32), []byte("customers.iban"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kmipkit.OpenBlindIndex(envelope, client, value, []byte("customers.iban")); kindOf(err) != kmipkit.StatusIntegrity {
		t.Fatal(err)
	}
	if _, err := kmipkit.NewBlindIndexKeyForAnyColumn(nil, client); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Errorf("no envelope: %v", err)
	}
	if _, err := kmipkit.OpenBlindIndex(nil, client, value, nil); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Errorf("no envelope: %v", err)
	}
	index := openIndex(t, envelope, client, newIndexKey(t, envelope, client), "t.c")
	if err := index.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := index.Fingerprint(nil); err == nil {
		t.Fatal("a closed index answered")
	}
	// A copy is the same index: closed with it.
	again := openIndex(t, envelope, client, newIndexKey(t, envelope, client), "t.c")
	if err := copied(again).Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := again.Fingerprint(nil); err == nil {
		t.Fatal("its copy was closed, and the index answered")
	}
}

func TestSqlfieldARowIsFoundByItsFingerprint(t *testing.T) {
	s := needServer(t)
	pool, err := kmipkit.NewPool(acmeOptions(s), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	client := s.connect(t, acmeOptions(s))
	envelope := newEnvelope(t, kmsKey(t, client))
	key := newIndexKey(t, envelope, client)
	ibans, payers := openIndex(t, envelope, client, key, "c.iban"), openIndex(t, envelope, client, key, "c.payer")
	column := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "c.iban"}
	payer := sqlfield.Column{Envelope: envelope, Pool: pool, Context: "c.payer"}
	db := memdb.Open()
	t.Cleanup(func() { _ = db.Close() })

	text := func(value string) *sql.NullString { return &sql.NullString{String: value, Valid: true} }
	insert := func(id string, iban, paidBy *sql.NullString) {
		t.Helper()
		if _, err := db.Exec("insert", id, column.NullString(iban), column.NullString(iban).Fingerprint(ibans),
			payer.NullString(paidBy), payer.NullString(paidBy).Fingerprint(payers)); err != nil {
			t.Fatal(err)
		}
	}
	insert("1", text("ES91"), text("ES91"))
	insert("2", text("ES92"), &sql.NullString{})

	// find gives the id of the only row with the fingerprint, after opening its value.
	find := func(value string, index *kmipkit.BlindIndex) string {
		t.Helper()
		var id, opened string
		err := db.QueryRow("select", column.String(&value).Fingerprint(index)).
			Scan(&id, column.String(&opened), new(any), new(any), new(any))
		if err == sql.ErrNoRows {
			return ""
		}
		if err != nil || opened != value {
			t.Fatalf("%q: %q %v", value, opened, err)
		}
		return id
	}
	if one, two, none := find("ES91", ibans), find("ES92", ibans), find("es91", ibans); one != "1" || two != "2" || none != "" {
		t.Fatalf("%q %q %q", one, two, none)
	}

	// What is not text is not looked for, as it is not sealed.
	notUTF8 := "ES91 \xff"
	if _, err := column.String(&notUTF8).Fingerprint(ibans).Value(); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("not UTF-8: %v", err)
	}

	// NULL has no fingerprint; equal values of two columns have different ones; no column holds the value.
	var fingerprint, sealed, paidBy string
	if err := db.QueryRow("select", text("1")).Scan(new(any), &sealed, &fingerprint, new(any), &paidBy); err != nil {
		t.Fatal(err)
	}
	if fingerprint == paidBy || len(fingerprint) != 64 || strings.Contains(sealed+fingerprint+paidBy, "ES91") {
		t.Fatalf("%q %q %q", sealed, fingerprint, paidBy)
	}
	var null any = "x"
	if err := db.QueryRow("select").Scan(new(any), new(any), new(any), new(any), &null); err != nil || null != nil {
		t.Fatalf("%v %v", null, err)
	}

	// Another key: from the stored value, opened, to a second fingerprint.
	next := openIndex(t, envelope, client, newIndexKey(t, envelope, client), "c.iban")
	var opened string
	if err := db.QueryRow("select", text("1")).Scan(new(any), column.String(&opened), new(any), new(any), new(any)); err != nil {
		t.Fatal(err)
	}
	if find("ES91", next) != "" {
		t.Fatal("found with another key")
	}
	if _, err := db.Exec("update", "1", column.String(&opened), column.String(&opened).Fingerprint(ibans),
		nil, column.String(&opened).Fingerprint(next)); err != nil {
		t.Fatal(err)
	}
	if find("ES91", next) != "1" {
		t.Fatal("not found with the new key")
	}
}
