package kmipkit_test

// What the documentation of the binding shows is what the binding has. The
// pages are the guide (docs/go.md and docs/go/, with a page for each
// operation in docs/go/operations/), the READMEs of the binding and of its
// examples, and the README of the battery written with it (docPages). Each
// check reads a page with its line ends made \n (git on Windows may check
// it out with \r\n) and its paths made with filepath, so that it says the
// same on every system; the go commands it runs take the GOFLAGS of the one
// that runs the tests (the tag kmipkit_manual, on Windows).
//
//   - Every block of Go compiles and passes go vet, against this package:
//     no page can show a function that does not exist or a field that was
//     renamed (TestDocumentationCompiles).
//   - A block after <!-- go-example: path --> is that file, to the letter
//     (TestDocumentationShowsTheExamples).
//   - A block after <!-- go-output: name --> is what the example prints
//     when it runs against the test server, as a reader would run it
//     (TestDocumentationOutputs).
//   - A block after <!-- go-error: case --> is what the library says when
//     the case is reproduced against the test server: its message and its
//     hint. After <!-- go-error-hint: case -->, whose message has the text
//     of OpenSSL or of the system, the kind and the hint
//     (TestDocumentationErrors).
//   - A go.mod after <!-- go-module: ... --> and a go.work after
//     <!-- go-work: ... --> are ones the quickstart compiles in
//     (TestDocumentationModules).
//   - The pages that say they list everything do: every operation, every
//     setting, every kind of error; and every exported name of the
//     hand-written files is in the guide (TestDocumentationLists).
//   - Every relative link leads to a file, and to a heading of it if it
//     names one; every fence starts its line (TestDocumentationLinks).
//
// The markers are go-* so that they are not those of the Rust tool `cargo
// xtask doc-examples`, which reads <!-- example: ... --> in every page of
// docs/.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// repository is the root of the repository, from bindings/go.
var repository = filepath.Join("..", "..")

// docsGo is false when the package is built without the asynchronous pool
// or the probe (docs_noasync_test.go, docs_noprobe_test.go): the guide's Go
// then cannot compile.
var docsGo = true

// docPages are the pages of the binding's documentation, relative to the
// repository, with / on every system.
func docPages(t *testing.T) []string {
	t.Helper()
	pages := []string{"docs/go.md"}
	for _, dir := range []string{"docs/go/", "docs/go/operations/", "docs/go/operations/server/"} {
		entries, err := os.ReadDir(filepath.Join(repository, filepath.FromSlash(dir)))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			// docs/go/agility.md is the page of another module,
			// go-agility: its own tests read it.
			if strings.HasSuffix(entry.Name(), ".md") && dir+entry.Name() != "docs/go/agility.md" {
				pages = append(pages, dir+entry.Name())
			}
		}
	}
	sort.Strings(pages[1:])
	return append(pages,
		"bindings/go/README.md",
		"bindings/go/examples/README.md",
		"verifications/runners/go/README.md")
}

// guidePages are the pages of the guide alone: docs/go.md and docs/go/.
func guidePages(t *testing.T) []string {
	var pages []string
	for _, page := range docPages(t) {
		if strings.HasPrefix(page, "docs/") {
			pages = append(pages, page)
		}
	}
	return pages
}

// readPage is a file of the repository as text, its line ends made \n.
func readPage(t *testing.T, page string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repository, filepath.FromSlash(page)))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

// docBlock is a fenced block of a page.
type docBlock struct {
	page     string // relative to the repository, with /
	line     int    // of the opening fence, from 1
	language string // what follows the fence: go, text, bash...
	marker   string // the HTML comment on the line before the fence, or ""
	text     string // what is inside
}

func (b docBlock) where() string { return b.page + ":" + strconv.Itoa(b.line) }

// marked is the value of a marker of the kind ("go-example"), or "".
func (b docBlock) marked(kind string) string {
	value, ok := strings.CutPrefix(b.marker, kind+":")
	if !ok {
		return ""
	}
	return strings.TrimSpace(value)
}

var fencedBlock = regexp.MustCompile("(?ms)(?:^<!-- ([^\n]*?) -->\n)?^```([A-Za-z0-9]*)\n(.*?)^```$")

// blocksOf are the fenced blocks of a page, in order.
func blocksOf(t *testing.T, page string) []docBlock {
	t.Helper()
	text := readPage(t, page)
	var blocks []docBlock
	for _, m := range fencedBlock.FindAllStringSubmatchIndex(text, -1) {
		group := func(n int) string {
			if m[2*n] < 0 {
				return ""
			}
			return text[m[2*n]:m[2*n+1]]
		}
		fence := m[4] - 3
		blocks = append(blocks, docBlock{
			page:     page,
			line:     1 + strings.Count(text[:fence], "\n"),
			language: group(2),
			marker:   group(1),
			text:     group(3),
		})
	}
	return blocks
}

// markedBlock is the block of a page after <!-- kind: value -->.
func markedBlock(t *testing.T, page, kind, value string) docBlock {
	t.Helper()
	for _, block := range blocksOf(t, page) {
		if block.marked(kind) == value {
			return block
		}
	}
	t.Fatalf("%s has no block after <!-- %s: %s -->", page, kind, value)
	return docBlock{}
}

// goCommand is the go command, run in dir, with the GOFLAGS of the one that
// runs the tests and the flags given.
func goCommand(t *testing.T, dir string, extraFlags string, arguments ...string) *exec.Cmd {
	t.Helper()
	if testing.Short() {
		t.Skip("runs the go command: not in -short")
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not in PATH")
	}
	command := exec.Command(goTool, arguments...)
	command.Dir = dir
	command.Env = append(os.Environ(), "GOFLAGS="+strings.TrimSpace(os.Getenv("GOFLAGS")+" "+extraFlags))
	return command
}

// The imports every page's Go has, used once so that a page need not use
// them all.
const docHeader = `
import (
	"database/sql"
	"encoding/base64"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/cosmian"
	"github.com/garaguv/KMIPKit/bindings/go/sqlfield"
)

var (
	_ = bytes.Equal
	_ = context.Background
	_ = sha256.New
	_ tls.Certificate
	_ = x509.ParseCertificate
	_ = json.Marshal
	_ = pem.Encode
	_ = errors.New
	_ = fmt.Println
	_ = io.EOF
	_ = log.Print
	_ = slog.Default
	_ = net.JoinHostPort
	_ = os.Exit
	_ = signal.Notify
	_ = strings.Cut
	_ sync.Mutex
	_ = syscall.SIGTERM
	_ = time.Now
	_ = kmipkit.Connect
	_ sql.DB
	_ = base64.StdEncoding
	_ sqlfield.Column
	_ cosmian.CertificateAttributes
)
`

// TestDocumentationCompiles builds the blocks of Go of every page with go
// vet: each page is a package of its own (two pages may declare the same
// name), and each block declarations of it (functions, types).
func TestDocumentationCompiles(t *testing.T) {
	if !docsGo {
		t.Skip("the guide uses the asynchronous pool and the probe, and this build leaves one out")
	}
	binding, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, text string) {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module docs\n\ngo 1.26.0\n\nrequire github.com/garaguv/KMIPKit/bindings/go v0.0.0\n\n"+
		"replace github.com/garaguv/KMIPKit/bindings/go => "+filepath.ToSlash(binding)+"\n")
	blocks := 0
	for n, page := range docPages(t) {
		var source strings.Builder
		count := 0
		for _, block := range blocksOf(t, page) {
			if block.language != "go" || block.marked("go-example") != "" {
				continue
			}
			// A //line comment makes go vet name the page and the line.
			fmt.Fprintf(&source, "\n//line %s:%d\n%s", page, block.line+1, block.text)
			count++
		}
		if count == 0 {
			continue
		}
		blocks += count
		write(fmt.Sprintf("page%d/doc.go", n), fmt.Sprintf("package page%d\n%s%s", n, docHeader, source.String()))
	}
	vet := goCommand(t, dir, "-mod=mod", "vet", "./...")
	if out, err := vet.CombinedOutput(); err != nil {
		t.Fatalf("the documentation's Go does not build (%d blocks, in %s):\n%s", blocks, dir, out)
	}
	if blocks < 60 {
		t.Errorf("the guide has its fragments in ```go blocks: only %d found", blocks)
	}
}

// TestDocumentationShowsTheExamples checks that a block marked as an
// example is the file as it is now.
func TestDocumentationShowsTheExamples(t *testing.T) {
	shown := 0
	for _, page := range docPages(t) {
		for _, block := range blocksOf(t, page) {
			example := block.marked("go-example")
			if example == "" {
				continue
			}
			shown++
			if readPage(t, example) != block.text {
				t.Errorf("%s is not %s as it is now", block.where(), example)
			}
		}
	}
	if shown < 3 {
		t.Errorf("the guide shows the quickstart, the batch and the listener: %d shown", shown)
	}
}

// TestDocumentationModules compiles (go vet) the quickstart in a module whose go.mod
// is the block after <!-- go-module: ... -->, and in one whose go.work is
// the block after <!-- go-work: ... -->, with the path of the clone they
// show (../KMIPKit/bindings/go) made this binding's.
func TestDocumentationModules(t *testing.T) {
	binding, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	quickstart := readPage(t, "bindings/go/examples/quickstart/main.go")
	built := 0
	for _, page := range docPages(t) {
		for _, block := range blocksOf(t, page) {
			module, work := block.marked("go-module"), block.marked("go-work")
			if module == "" && work == "" {
				continue
			}
			text := strings.ReplaceAll(block.text, "../KMIPKit/bindings/go", filepath.ToSlash(binding))
			// The real path: on macOS the temporary directory is behind a
			// symbolic link, and a workspace does not find the module of
			// the directory it is in when the two paths differ.
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			files := map[string]string{"main.go": quickstart}
			flags := "-mod=mod"
			if module != "" {
				files["go.mod"] = text
			} else {
				// In a workspace the module needs no require: the
				// workspace has the package.
				files["go.mod"] = "module example.com/app\n\ngo 1.26.0\n"
				files["go.work"] = text
				flags = "" // -mod=mod is refused in workspace mode
			}
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			vet := goCommand(t, dir, flags, "vet", "./...")
			if flags == "" {
				vet.Env = append(vet.Env, "GOWORK="+filepath.Join(dir, "go.work"))
			} else {
				vet.Env = append(vet.Env, "GOWORK=off")
			}
			if out, err := vet.CombinedOutput(); err != nil {
				t.Errorf("%s: the quickstart does not build with it:\n%s", block.where(), out)
			}
			built++
		}
	}
	if built < 2 {
		t.Errorf("the guide shows a go.mod with replace and a go.work: %d found", built)
	}
}

// steady makes what differs from one run to the next the same: the
// identifiers the test server gives and the ports the system does.
func steady(output string) string {
	output = regexp.MustCompile(`fake-\d+`).ReplaceAllString(output, "fake-N")
	return regexp.MustCompile(`127\.0\.0\.1:\d+`).ReplaceAllString(output, "127.0.0.1:PORT")
}

// buildExamples builds the examples the guide shows the output of, as a
// reader would: go build, in a directory of their own.
func buildExamples(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	build := goCommand(t, ".", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/quickstart", "./examples/batch", "./examples/profiles", "./examples/listener",
		"./examples/request_hook", "./examples/reencrypt", "./examples/config_secret")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the examples do not build:\n%s", out)
	}
	return dir
}

// example is the command that runs a built example, with the environment
// of the test without its KMIP_ variables, and those given.
func example(dir, name string, variables ...string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	command := exec.Command(filepath.Join(dir, name))
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "KMIP_") {
			command.Env = append(command.Env, variable)
		}
	}
	command.Env = append(command.Env, variables...)
	command.Stderr = os.Stderr
	return command
}

// TestDocumentationOutputs runs the quickstart, the batch, the profiles
// and the listener against the test server and compares what they print
// with what the guide shows.
func TestDocumentationOutputs(t *testing.T) {
	s := needServer(t)
	dir := buildExamples(t)
	server := []string{
		"KMIP_HOST=localhost",
		"KMIP_PORT=" + strconv.Itoa(int(s.tlsPort)),
		"KMIP_CA=" + s.file("ca.pem"),
		"KMIP_CERT=" + s.file("client.pem"),
		"KMIP_KEY=" + s.file("client.key"),
	}
	// profiles: the TLS server and, as the second, the HTTPS one (JSON).
	twoServers := append(append([]string{}, server...),
		"KMIP_PROFILE_PORT="+strconv.Itoa(int(s.httpsPort)), "KMIP_PROFILE_HTTPS=1")
	for name, page := range map[string]string{"quickstart": "docs/go.md", "batch": "docs/go/batches.md",
		"profiles": "docs/go/connecting.md", "request_hook": "docs/go/request-hook.md",
		"reencrypt": "docs/go/batches.md"} {
		environment := server
		if name == "profiles" {
			environment = twoServers
		}
		out, err := example(dir, name, environment...).Output()
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", name, err, out)
		}
		shown := markedBlock(t, page, "go-output", name)
		if steady(shown.text) != steady(strings.ReplaceAll(string(out), "\r\n", "\n")) {
			t.Errorf("%s is not what %s prints:\n%s", shown.where(), name, out)
		}
	}

	// The test server answers Get Attributes as Cosmian KMS does.
	out, err := example(dir, "config_secret", append(append([]string{}, server...),
		"KMIP_PROFILE=Cosmian KMS 5.30.0")...).Output()
	if err != nil || !strings.Contains(string(out), "a password of 13 characters") ||
		!strings.Contains(string(out), "would not start") {
		t.Errorf("config_secret: %v\n%s", err, out)
	}
	// A State that cannot be read may be that of a revoked secret. The profile
	// sets apart what cannot be read, instead of an error.
	s.ask(t, "garbles State")
	defer s.ask(t, "garbles ")
	unread := example(dir, "config_secret", append(append([]string{}, server...),
		"KMIP_PORT="+strconv.Itoa(int(s.identityPorts[cosmianServer])), "KMIP_PROFILE=Cosmian KMS 5.30.0")...)
	unread.Stderr = nil
	said, err := unread.CombinedOutput()
	if err == nil || !strings.Contains(string(said), "its state cannot be read") {
		t.Errorf("config_secret with a State that cannot be read: %v\n%s", err, said)
	}

	// The listener, in a process of its own; this test plays the server
	// that pushes to it.
	listener := example(dir, "listener",
		"KMIP_LISTEN=127.0.0.1:0",
		"KMIP_CERT="+s.file("server.pem"),
		"KMIP_KEY="+s.file("server.key"),
		"KMIP_CA="+s.file("ca.pem"))
	stdout, err := listener.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = listener.Process.Kill()
		_ = listener.Wait()
	}()
	lines := bufio.NewReader(stdout)
	readLine := func() string {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("the listener printed %q and then: %v", line, err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	printed := []string{readLine()}
	_, port, ok := strings.Cut(printed[0], "127.0.0.1:")
	if !ok {
		t.Fatalf("the listener printed %q", printed[0])
	}
	options := s.options()
	options.Port = func() uint16 { n, _ := strconv.Atoi(port); return uint16(n) }()
	options.Version = kmipkit.Version21
	pusher, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect to the listener: %v", err)
	}
	bits := int32(256)
	key := kmipkit.SymmetricKey{KeyBlock: kmipkit.KeyBlock{
		KeyFormatType:          kmipkit.KeyFormatTypeRaw,
		KeyMaterial:            make(kmipkit.Secret, 32),
		CryptographicAlgorithm: kmipkit.CryptographicAlgorithmAES,
		CryptographicLength:    &bits,
	}}
	_, err = pusher.Put(ctx, (&kmipkit.PutRequest{UniqueIdentifier: kmipkit.TextID("key-1"),
		PutFunction: kmipkit.PutFunctionNew}).WithObject(key))
	if err == nil {
		_, err = pusher.Notify(ctx, &kmipkit.NotifyRequest{UniqueIdentifier: kmipkit.TextID("key-1"),
			Attributes: kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagState, kmipkit.StateActive))})
	}
	pusher.Close()
	if err != nil {
		t.Fatalf("push to the listener: %v", err)
	}
	// What it prints for one server that came and went: four lines more.
	for range 4 {
		printed = append(printed, readLine())
	}
	shown := markedBlock(t, "docs/go/server-requests.md", "go-output", "listener")
	if got := strings.Join(printed, "\n") + "\n"; steady(shown.text) != steady(got) {
		t.Errorf("%s is not what the listener prints:\n%s", shown.where(), got)
	}
}

// errorCases are the failures the pages show, by the name of their marker.
func errorCases(s *testServer) map[string]func() error {
	connect := func(options *kmipkit.Options) error {
		client, err := kmipkit.Connect(options)
		if err != nil {
			return err
		}
		defer client.Close()
		_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
		return err
	}
	with := func(change func(*kmipkit.Options)) *kmipkit.Options {
		options := s.options()
		change(options)
		return options
	}
	send := func(request kmipkit.Request) func() error {
		return func() error {
			client, err := kmipkit.Connect(s.options())
			if err != nil {
				return err
			}
			defer client.Close()
			return client.Send(ctx, request, nil)
		}
	}
	return map[string]func() error{
		"untrusted": func() error { return connect(with(func(o *kmipkit.Options) { o.CAFile = "" })) },
		"mismatch":  func() error { return connect(with(func(o *kmipkit.Options) { o.Host = "127.0.0.1" })) },
		"unreadable": func() error {
			return connect(with(func(o *kmipkit.Options) { o.CAFile = s.file("there-is-no-such-file.pem") }))
		},
		"refused": func() error {
			return connect(with(func(o *kmipkit.Options) { o.Host, o.Port = "127.0.0.1", 1 }))
		},
		"wrong-port": func() error {
			return connect(with(func(o *kmipkit.Options) { o.Port, o.Timeout = s.httpsPort, time.Second }))
		},
		"closed": func() error { return connect(with(func(o *kmipkit.Options) { o.HTTPS = true })) },
		"not-found": func() error {
			return connect(with(func(o *kmipkit.Options) { o.Port, o.HTTPS, o.HTTPSPath = s.httpsPort, true, "/nothing" }))
		},
		"no-host": func() error { return connect(&kmipkit.Options{}) },
		"not-kmip": func() error {
			return connect(with(func(o *kmipkit.Options) {
				o.Port, o.Encoding, o.Versions = s.unreadablePort, kmipkit.EncodingJSON, []kmipkit.Version{kmipkit.Version21}
			}))
		},
		"zero-byte": func() error {
			return connect(with(func(o *kmipkit.Options) { o.Password = "pass\x00word" }))
		},
		"not-in-version":   send(&kmipkit.DeactivateRequest{UniqueIdentifier: kmipkit.TextID("x")}),
		"not-supported":    send(&kmipkit.CheckRequest{UniqueIdentifier: kmipkit.TextID("nothing")}),
		"not-found-object": send(&kmipkit.GetRequest{UniqueIdentifier: kmipkit.TextID("nothing")}),
		"request-hook": func() error {
			client, err := kmipkit.Connect(with(func(o *kmipkit.Options) {
				o.RequestHook = func(*kmipkit.Item) kmipkit.Verdict {
					return kmipkit.Refuse("this program never destroys keys")
				}
			}))
			if err != nil {
				return err
			}
			defer client.Close()
			_, err = client.Destroy(ctx, kmipkit.NewDestroyRequest(kmipkit.TextID("nothing")))
			return err
		},
		"pool": func() error {
			pool, err := kmipkit.NewPool(with(func(o *kmipkit.Options) { o.PoolWait = 200 * time.Millisecond }), 1)
			if err != nil {
				return err
			}
			defer pool.Close()
			first, err := pool.Acquire(ctx)
			if err != nil {
				return err
			}
			defer first.Close()
			// The second waits for the first, which is not given back.
			second, err := pool.Acquire(ctx)
			if err == nil {
				second.Close()
			}
			return err
		},
		"closed-client": func() error {
			client, err := kmipkit.Connect(s.options())
			if err != nil {
				return err
			}
			client.Close()
			_, err = client.DiscoverVersions(ctx, &kmipkit.DiscoverVersionsRequest{})
			return err
		},
		"other-object": func() error {
			options := with(func(o *kmipkit.Options) {
				o.Port, o.Versions = s.otherPort, []kmipkit.Version{kmipkit.Version21}
			})
			client, err := kmipkit.Connect(options)
			if err != nil {
				return err
			}
			defer client.Close()
			created, err := client.Create(ctx, aesKey("other object"))
			if err != nil {
				return err
			}
			id := created.UniqueIdentifier
			_, err = client.Get(ctx, &kmipkit.GetRequest{UniqueIdentifier: id})
			off := &kmipkit.CallOptions{IdentifierCheck: kmipkit.IdentifierCheckOff}
			if destroyErr := client.SendWith(ctx, &kmipkit.DestroyRequest{UniqueIdentifier: id}, nil, off); destroyErr != nil {
				return destroyErr
			}
			return err
		},
		"unknown-profile-version": func() error {
			_, err := kmipkit.FindProfile("Cosmian KMS", "5.31.0")
			return err
		},
		"canceled": func() error {
			client, err := kmipkit.Connect(s.options())
			if err != nil {
				return err
			}
			defer client.Close()
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			_, err = client.DiscoverVersions(canceled, &kmipkit.DiscoverVersionsRequest{})
			return err
		},
	}
}

// varies is where what depends on the system or on the run begins in a
// message: OpenSSL's or the system's reason, an identifier, a path.
var varies = regexp.MustCompile(" \\(|`|the file ")

// prefixOf is what the message of an error starts with, before that.
func prefixOf(failure *kmipkit.Error) string {
	if at := varies.FindStringIndex(failure.Message); at != nil {
		return failure.Message[:at[1]]
	}
	return failure.Message
}

// rewriteLine puts text in the place of a line (from 1) of a page.
func rewriteLine(t *testing.T, page string, line int, text string) {
	t.Helper()
	name := filepath.Join("..", "..", filepath.FromSlash(page))
	lines := strings.Split(readPage(t, page), "\n")
	lines[line-1] = text
	if err := os.WriteFile(name, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDocumentationErrors reproduces each failure a page shows and checks
// that the library still says what the page shows. With KMIPKIT_WRITE_DOCS
// set, it writes the messages instead.
func TestDocumentationErrors(t *testing.T) {
	cases := errorCases(needServer(t))
	shown := map[string]bool{}
	for _, page := range docPages(t) {
		for _, block := range blocksOf(t, page) {
			exact := block.marked("go-error")
			name := exact
			if name == "" {
				name = block.marked("go-error-hint")
			}
			if name == "" {
				continue
			}
			reproduce, ok := cases[name]
			if !ok {
				t.Errorf("%s: no case called %q", block.where(), name)
				continue
			}
			shown[name] = true
			err := reproduce()
			if err == nil {
				t.Errorf("%s: %s did not fail", block.where(), name)
				continue
			}
			lines := strings.Split(strings.TrimSuffix(block.text, "\n"), "\n")
			var hint string
			for _, line := range lines[1:] {
				if strings.HasPrefix(line, "hint: ") {
					hint = line
				}
			}
			var failure *kmipkit.Error
			want := ""
			if errors.As(err, &failure) && failure.Hint != "" {
				want = "hint: " + failure.Hint
			}
			if hint != want {
				t.Errorf("%s: the hint is now\n  %s", block.where(), want)
			}
			if same := exact == "" && failure != nil && strings.HasPrefix(lines[0], "error: "+prefixOf(failure)); os.Getenv("KMIPKIT_WRITE_DOCS") != "" && !same {
				rewriteLine(t, page, block.line+1, "error: "+err.Error())
				continue
			}
			if exact != "" && lines[0] != "error: "+err.Error() {
				t.Errorf("%s: the message is now\n  error: %v", block.where(), err)
			}
			if exact == "" && failure != nil && !strings.HasPrefix(lines[0], "error: "+prefixOf(failure)) {
				t.Errorf("%s: the message is now like\n  error: %v", block.where(), err)
			}
		}
	}
	for name := range cases {
		if !shown[name] {
			t.Errorf("the case %q is shown in no page", name)
		}
	}
}

// codeWords are the identifiers inside the code of the pages: inline code
// and fenced blocks.
func codeWords(t *testing.T, pages []string) map[string]bool {
	words := map[string]bool{}
	inline := regexp.MustCompile("`[^`\n]+`")
	word := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`)
	for _, page := range pages {
		text := readPage(t, page)
		var code []string
		for _, block := range blocksOf(t, page) {
			code = append(code, block.text)
		}
		code = append(code, inline.FindAllString(fencedBlock.ReplaceAllString(text, ""), -1)...)
		for _, piece := range code {
			for _, w := range word.FindAllString(piece, -1) {
				words[w] = true
			}
		}
	}
	return words
}

// exported are the exported names the files of the package declare that
// match keep: "Type" for a type, function, constant or variable, and
// "Type.Method" for a method of an exported type.
func exported(t *testing.T, keep func(file string) bool) []string {
	t.Helper()
	files := token.NewFileSet()
	matches, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, name := range matches {
		if strings.HasSuffix(name, "_test.go") || !keep(name) {
			continue
		}
		file, err := parser.ParseFile(files, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			switch d := declaration.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					names = append(names, d.Name.Name)
					continue
				}
				receiver := d.Recv.List[0].Type
				if star, ok := receiver.(*ast.StarExpr); ok {
					receiver = star.X
				}
				if ident, ok := receiver.(*ast.Ident); ok {
					names = append(names, ident.Name+"."+d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						names = append(names, s.Name.Name)
					case *ast.ValueSpec:
						for _, n := range s.Names {
							names = append(names, n.Name)
						}
					}
				}
			}
		}
	}
	// A method counts by its own name: those of the unexported type
	// operations are the methods of Client, Pool and AsyncPool.
	var out []string
	for _, name := range names {
		member := name[strings.LastIndex(name, ".")+1:]
		if unicode.IsUpper([]rune(member)[0]) {
			out = append(out, name)
		}
	}
	return out
}

// listed checks that a page has a row of a table for each name: a line
// that starts with "| `Name`".
func listed(t *testing.T, page string, names []string, what string) {
	t.Helper()
	text := readPage(t, page)
	var missing []string
	for _, name := range names {
		if !strings.Contains(text, "\n| `"+name+"`") {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Errorf("%s has no row for %s: %v", page, what, missing)
	}
}

// fieldsOf are the exported fields of the type of a value.
func fieldsOf(value any) []string {
	var names []string
	kind := reflect.TypeOf(value)
	for n := range kind.NumField() {
		if field := kind.Field(n); field.IsExported() && !field.Anonymous {
			names = append(names, field.Name)
		}
	}
	return names
}

// TestDocumentationLists checks the pages that say they list everything,
// and that every exported name of the hand-written files is in the guide.
func TestDocumentationLists(t *testing.T) {
	var operations []string
	for _, name := range exported(t, func(file string) bool { return file == "operations_gen.go" }) {
		if method, ok := strings.CutPrefix(name, "operations."); ok {
			operations = append(operations, method)
		}
	}
	if len(operations) < 60 {
		t.Fatalf("operations: %v", operations)
	}
	// The index has the call in its second column; what only a server sends
	// has a table of its own.
	index := readPage(t, "docs/go/operations.md")
	for _, name := range operations {
		if !strings.Contains(index, "| `client."+name+"` |") && !strings.Contains(index, "\n| `"+name+"` |") {
			t.Errorf("docs/go/operations.md has no row for the operation %s", name)
		}
	}

	var kinds []string
	for _, name := range exported(t, func(file string) bool { return file == "kmipkit.go" }) {
		if strings.HasPrefix(name, "Status") && name != "Status" && !strings.Contains(name, ".") {
			kinds = append(kinds, name)
		}
	}
	listed(t, "docs/go/errors.md", kinds, "every kind of error")
	listed(t, "docs/go/errors.md", fieldsOf(kmipkit.Error{}), "every field of Error")

	for _, settings := range []any{kmipkit.Options{}, kmipkit.Retry{}, kmipkit.Vendor{}, kmipkit.Profile{},
		kmipkit.CallOptions{}, kmipkit.Batch{}, kmipkit.ListenerOptions{}, kmipkit.Naming{}, kmipkit.Settings{}} {
		listed(t, "docs/go/settings.md", fieldsOf(settings), reflect.TypeOf(settings).Name())
	}

	// Every exported name written by hand, in the code of the guide.
	words := codeWords(t, guidePages(t))
	var missing []string
	for _, name := range exported(t, func(file string) bool { return !strings.HasSuffix(file, "_gen.go") }) {
		_, member, isMethod := strings.Cut(name, ".")
		if !isMethod {
			member = name
		}
		if !words[member] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Errorf("the guide does not name %v", missing)
	}
}

var markdownLink = regexp.MustCompile(`(?m)(?:^|[^!])\[(?:[^\]\[]|\[[^\]]*\])*\]\(([^)\s]+)\)`)

// prose is a page without its fenced blocks and its inline code: where
// links are links.
func prose(text string) string {
	text = fencedBlock.ReplaceAllString(text, "")
	return regexp.MustCompile("`[^`\n]*`").ReplaceAllString(text, "``")
}

// anchors are the anchors GitHub gives the headings of a page.
func anchors(text string) map[string]bool {
	found := map[string]bool{}
	seen := map[string]int{}
	heading := regexp.MustCompile(`(?m)^#{1,6}\s+(.*?)\s*$`)
	link := regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	for _, m := range heading.FindAllStringSubmatch(fencedBlock.ReplaceAllString(text, ""), -1) {
		title := strings.ToLower(link.ReplaceAllString(m[1], "$1"))
		var slug strings.Builder
		for _, r := range title {
			switch {
			case r == ' ':
				slug.WriteRune('-')
			case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
				slug.WriteRune(r)
			}
		}
		base := slug.String()
		if count := seen[base]; count > 0 {
			found[base+"-"+strconv.Itoa(count)] = true
		} else {
			found[base] = true
		}
		seen[base]++
	}
	return found
}

// TestDocumentationLinks checks every relative link of the pages, and
// their fences.
func TestDocumentationLinks(t *testing.T) {
	links := 0
	for _, page := range docPages(t) {
		text := readPage(t, page)
		if regexp.MustCompile("(?m)^[ \t>]+```").MatchString(text) {
			t.Errorf("%s has a fence that does not start its line", page)
		}
		fences := 0
		for line := range strings.SplitSeq(text, "\n") {
			if strings.HasPrefix(line, "```") {
				fences++
			}
		}
		if fences%2 != 0 {
			t.Errorf("%s has a fence that is not closed", page)
		}
		for _, m := range markdownLink.FindAllStringSubmatch(prose(text), -1) {
			target := m[1]
			if regexp.MustCompile(`^[a-z][a-z0-9+.-]*:`).MatchString(target) {
				continue // https:, mailto:
			}
			links++
			file, anchor, _ := strings.Cut(target, "#")
			to := filepath.Join(repository, filepath.FromSlash(page))
			if file != "" {
				to = filepath.Join(filepath.Dir(to), filepath.FromSlash(file))
			}
			info, err := os.Stat(to)
			if err != nil {
				t.Errorf("%s: %s: no such file", page, target)
				continue
			}
			if anchor == "" || info.IsDir() || !strings.HasSuffix(to, ".md") {
				continue
			}
			data, err := os.ReadFile(to)
			if err != nil {
				t.Fatal(err)
			}
			if !anchors(strings.ReplaceAll(string(data), "\r\n", "\n"))[anchor] {
				t.Errorf("%s: %s: no such heading", page, target)
			}
		}
	}
	if links < 150 {
		t.Errorf("the pages link to each other: %d links", links)
	}
}
