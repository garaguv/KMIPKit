package provider

// The fake server of the tests of KMIPKit (crates/kmipkit-test-server): the
// program KMIPKIT_TEST_SERVER names, or the one `make -C bindings/go-terraform`
// built. Without it the tests that need it are skipped.

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// fake is a fake server that runs: KMIP 2.1 over TLS, KMIP 3.0 over HTTPS,
// one over TLS that says it is Cosmian KMS and makes key pairs too, and one that
// takes a name that another object has, as Cosmian KMS does.
type fake struct {
	tls, https, pairs, repeats int
	dir                        string
	in                         io.Writer
	out                        *bufio.Reader
}

func startFake(t *testing.T) *fake {
	t.Helper()
	program := os.Getenv("KMIPKIT_TEST_SERVER")
	if program == "" {
		program = filepath.Join("..", "..", "..", "..", "target", "debug", "kmipkit-test-server")
		if runtime.GOOS == "windows" {
			program += ".exe"
		}
	}
	program, err := filepath.Abs(program)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(program); err != nil {
		t.Skipf("no fake server (cargo build -p kmipkit-test-server makes it, KMIPKIT_TEST_SERVER names it): %v", err)
	}
	f := &fake{dir: t.TempDir()}
	command := exec.Command(program, f.dir, "--identity", "cosmian|Cosmian KMS|5.30.0", "--forgets-output")
	command.Stderr = os.Stderr
	in, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		in.Close()
		_ = command.Wait()
	})
	f.in, f.out = in, bufio.NewReader(out)
	if _, err := fmt.Fscanf(f.out, "ready %d %d\nidentity %d\nforgets-output %d\n",
		&f.tls, &f.https, &f.pairs, &f.repeats); err != nil {
		t.Fatalf("the fake server did not start: %v", err)
	}
	return f
}

// A server that gives some at a time, and its count of all or not.
func TestEveryPage(t *testing.T) {
	all := []string{"a", "a", "b", "b", "c", "d", "e"}
	total := int32(len(all))
	below := int32(-1) // as nothing said
	for _, count := range []*int32{nil, &total, &below} {
		asked := 0
		ids, err := everyPage(func(received int) (*kmipkit.LocateResponse, error) {
			asked++
			page := &kmipkit.LocateResponse{LocatedItems: count}
			for _, id := range all[min(received, len(all)):min(received+2, len(all))] {
				page.UniqueIdentifiers = append(page.UniqueIdentifiers, kmipkit.TextID(id))
			}
			return page, nil
		})
		if err != nil || fmt.Sprint(ids) != "[a b c d e]" {
			t.Fatalf("%v, %v", ids, err)
		}
		// Seven in pages of two, and an empty one: they are five.
		if asked != 5 {
			t.Fatalf("asked %d times", asked)
		}
	}
	_, err := everyPage(func(received int) (*kmipkit.LocateResponse, error) {
		return &kmipkit.LocateResponse{UniqueIdentifiers: []kmipkit.ID{kmipkit.TextID(fmt.Sprint(received))}}, nil
	})
	if err == nil {
		t.Fatal("a list without an end")
	}
	// Of another kind, as text it could be the identifier of another object.
	named := &kmipkit.LocateResponse{UniqueIdentifiers: []kmipkit.ID{kmipkit.NameID("a")}}
	if ids, err := everyPage(func(int) (*kmipkit.LocateResponse, error) { return named, nil }); err == nil {
		t.Fatalf("%v is not an identifier", ids)
	}
	// Too many, also if the server says that they are all.
	many := &kmipkit.LocateResponse{}
	for number := range most + 1 {
		many.UniqueIdentifiers = append(many.UniqueIdentifiers, kmipkit.TextID(fmt.Sprint(number)))
	}
	count := int32(most + 1)
	many.LocatedItems = &count
	if _, err := everyPage(func(int) (*kmipkit.LocateResponse, error) { return many, nil }); err == nil {
		t.Fatal("more than the most")
	}
	// Few, and too long together.
	if _, err := everyPage(func(received int) (*kmipkit.LocateResponse, error) {
		id := kmipkit.TextID(fmt.Sprint(received) + strings.Repeat("a", mostBytes/3))
		return &kmipkit.LocateResponse{UniqueIdentifiers: []kmipkit.ID{id}}, nil
	}); err == nil {
		t.Fatal("longer than the most")
	}
	// The same page again, of a server that does not look at Offset Items: they
	// may be all or not, and only the number of them says it.
	same := &kmipkit.LocateResponse{UniqueIdentifiers: []kmipkit.ID{kmipkit.TextID("a"), kmipkit.TextID("b")}}
	again := func(int) (*kmipkit.LocateResponse, error) { return same, nil }
	if ids, err := everyPage(again); err == nil {
		t.Fatalf("%v, and nobody said they are all", ids)
	}
	count = 2
	same.LocatedItems = &count
	if ids, err := everyPage(again); err != nil || len(ids) != 2 {
		t.Fatalf("%v, %v", ids, err)
	}
	count = 4
	same.LocatedItems = &count
	if ids, err := everyPage(again); err == nil {
		t.Fatalf("%v, and the server says it has four", ids)
	}
	// Also if it says so only with the first page.
	ids, err := everyPage(func(received int) (*kmipkit.LocateResponse, error) {
		page := &kmipkit.LocateResponse{UniqueIdentifiers: same.UniqueIdentifiers}
		if received == 0 {
			page.LocatedItems = &count
		}
		return page, nil
	})
	if err == nil {
		t.Fatalf("%v, and the server said it has four", ids)
	}
}

// What was made over KMIP 3.0 and named by a Reference is found, and destroyed,
// over a version that has none.
func TestAReferenceOverAnEarlierVersion(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	state := c.make(symmetric, aes("was-a-reference"))
	id := kmipkit.ReferenceID(state.text(t, "id"))
	other := kms.client(t, kms.tls)
	if f := must(other.read(t.Context(), id))(t); f == nil {
		t.Fatal("it is there")
	}
	if err := other.destroy(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if f := must(other.read(t.Context(), id))(t); f != nil {
		t.Fatal("it was destroyed")
	}
	if err := other.rename(t.Context(), id, "was-a-reference", "b"); err == nil || !strings.Contains(err.Error(), "has no object") {
		t.Fatal(err)
	}
}

// An identifier that the server made to pass for the text around it is quoted.
func TestAnIdentifierIsNotTheTextAroundIt(t *testing.T) {
	for id, wanted := range map[string]string{
		"4a5f-77":                 "4a5f-77",
		"":                        `""`,
		"1 is kept. The object 2": `"1 is kept. The object 2"`,
		"1\n\x1b[2J\u2028\u202e":  `"1\n\x1b[2J\u2028\u202e"`,
		`"1"`:                     `"\"1\""`,
	} {
		if got := shown(id); got != wanted {
			t.Errorf("%q is shown as %s, not %s", id, got, wanted)
		}
	}
	var diagnostics diag.Diagnostics
	warnRevoked("1\nno", &facts{state: kmipkit.StateDeactivated}, &diagnostics)
	warnUnread("1\nno", &facts{stateUnread: true}, &diagnostics)
	for _, each := range diagnostics {
		if strings.Contains(each.Summary(), "\n") {
			t.Error(each.Summary())
		}
	}
	if len(diagnostics) != 2 {
		t.Fatal(diagnostics)
	}
}

// The search of a name ends, however many identifiers there are to ask about.
func TestTheSearchOfANameEnds(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls)
	defer c.destroy(symmetric, c.make(symmetric, aes("long-search")))
	before := longest
	longest = time.Nanosecond
	defer func() { longest = before }()
	_, refused := c.data(values{"name": "long-search"})
	says(t, refused, "took more than 1ns")
}

// stored is how many objects the server over TLS has.
func (f *fake) stored(t *testing.T) int {
	t.Helper()
	fmt.Fprintln(f.in, "stored?")
	line, err := f.out.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if _, err := fmt.Sscanf(line, "stored %d", &count); err != nil {
		t.Fatal(err)
	}
	return count
}

// settings are those of the provider for the server at port.
func (f *fake) settings(port int) values {
	return values{
		"host": "localhost", "port": port,
		"ca":   filepath.Join(f.dir, "ca.pem"),
		"cert": filepath.Join(f.dir, "client.pem"),
		"key":  filepath.Join(f.dir, "client.key"),
	}
}

// core is a Terraform whose provider is configured for the server at port.
func (f *fake) core(t *testing.T, port int, more ...values) *core {
	t.Helper()
	settings := f.settings(port)
	for _, each := range more {
		for name, value := range each {
			settings[name] = value
		}
	}
	c := newCore(t)
	none(t, c.configure(settings))
	return c
}

// until is the port of a way to the server at port that is cut, for good,
// once done says so: it is asked before each piece that goes through.
func (f *fake) until(t *testing.T, port int, done func() bool) int {
	t.Helper()
	way, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { way.Close() })
	pass := func(to, from net.Conn) {
		defer to.Close()
		defer from.Close()
		piece := make([]byte, 64<<10)
		for {
			n, err := from.Read(piece)
			if err != nil || done() {
				return
			}
			if _, err := to.Write(piece[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := way.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
			if err != nil {
				client.Close()
				continue
			}
			go pass(server, client)
			go pass(client, server)
		}
	}()
	return way.Addr().(*net.TCPAddr).Port
}

// client is another client of the server at port: who changes things
// outside Terraform.
func (f *fake) client(t *testing.T, port int) *server {
	t.Helper()
	pool, err := kmipkit.NewPool(&kmipkit.Options{
		Host: "localhost", Port: uint16(port),
		CAFile:               filepath.Join(f.dir, "ca.pem"),
		CertificateFile:      filepath.Join(f.dir, "client.pem"),
		KeyFile:              filepath.Join(f.dir, "client.key"),
		UnreadableAttributes: kmipkit.UnreadableAttributesKeep,
	}, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return &server{pool}
}

func must[T any](answer T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
}

func equal(t *testing.T, what, got, wanted string) {
	t.Helper()
	if got != wanted {
		t.Fatalf("%s: %q, not %q", what, got, wanted)
	}
}

// A server that says that it makes the object later may make it, and one that
// refuses does not.
func TestAnObjectThatIsMadeLater(t *testing.T) {
	for _, kind := range []kmipkit.Status{kmipkit.StatusPending, kmipkit.StatusServer} {
		var diagnostics diag.Diagnostics
		failMaking(&diagnostics, "The key was not made", &kmipkit.Error{Kind: kind, Message: "said"})
		told := strings.Contains(diagnostics[0].Detail(), "terraform import")
		if told != (kind == kmipkit.StatusPending) {
			t.Error(kind, diagnostics[0].Detail())
		}
	}
}
