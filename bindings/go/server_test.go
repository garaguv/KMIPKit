package kmipkit_test

// The tests start the fake servers of the Rust tests (the workspace crate
// crates/kmipkit-test-server, the ones the C ABI is tested against) on the
// loopback interface. They build it with cargo (cargo build -p
// kmipkit-test-server, into the workspace's target/), or use the program
// KMIPKIT_TEST_SERVER names; without either, the tests that need a server
// are skipped and the others run. It is started with --echo: the server that
// answers each JSON or XML request with the request as it arrived, which
// the tests of the settings (profiles_test.go) read; and with --unreadable:
// the server that answers every request with a message that arrives whole
// and cannot be read, which the tests of KeepUnreadAnswer (unread_test.go)
// send to; and with --other-identifier: a server like the first whose
// answers name another object than their request did (an identifier `id`
// comes back as `id-other`), which the tests of IdentifierCheck
// (identifier_test.go) send to; and with --identity, once for each of
// identities: servers like the first whose answer to Query says which
// product they are, which the tests of detecting a server's profile
// (detect_test.go) send to.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// testServer is the running fake server.
type testServer struct {
	tlsPort, httpsPort uint16
	echoPort           uint16
	unreadablePort     uint16
	otherPort          uint16
	// identityPorts are those of the servers of identities, in order.
	identityPorts []uint16
	// program is the test server's program, for a test that runs in a
	// process of its own (inOwnProcess).
	program string
	dir     string
	mu      sync.Mutex
	in      io.WriteCloser
	out     *bufio.Reader
	cmd     *exec.Cmd
}

// identities are the products the servers started with --identity say
// they are, VENDOR|NAME|VERSION: a known product at a known version, the
// same at a version no profile was prepared for, a product no profile
// identifies, and the product of the example profile file
// (crates/kmipkit/tests/profile-files/example-kms.yaml), which the tests
// load at run time.
var identities = []string{
	"cosmian|Cosmian KMS|5.30.0",
	"cosmian|Cosmian KMS|5.31.0",
	"acme|Acme KMS|1.0.0",
	"example|Example KMS|1.2.0",
}

var (
	server     *testServer
	serverWhy  string
	serverOnce sync.Once
)

func TestMain(m *testing.M) {
	code := m.Run()
	if server != nil {
		if stored := server.stored(); stored != 0 && code == 0 {
			fmt.Fprintf(os.Stderr, "the tests left %d object(s) on the fake server\n", stored)
			code = 1
		}
		server.in.Close()
		_ = server.cmd.Wait()
		os.RemoveAll(server.dir)
	}
	os.Exit(code)
}

// noCargo is the one reason to skip the tests that need the server: any
// other is a failure.
const noCargo = "cargo is not installed and KMIPKIT_TEST_SERVER is not set"

// needServer starts the server the first time it is needed, or skips the
// test if there is nothing to build it with.
func needServer(t *testing.T) *testServer {
	t.Helper()
	serverOnce.Do(func() { server, serverWhy = startServer() })
	if serverWhy == noCargo {
		t.Skip("no fake server: " + serverWhy)
	}
	if server == nil {
		t.Fatal("no fake server: " + serverWhy)
	}
	return server
}

func startServer() (started *testServer, why string) {
	dir, err := os.MkdirTemp("", "kmipkit-go-test")
	if err != nil {
		return nil, err.Error()
	}
	defer func() {
		if started == nil {
			os.RemoveAll(dir)
		}
	}()
	program := os.Getenv("KMIPKIT_TEST_SERVER")
	if program == "" {
		built, why := buildServer()
		if built == "" {
			return nil, why
		}
		program = built
	}
	arguments := []string{dir, "--echo", "--unreadable", "--other-identifier"}
	for _, identity := range identities {
		arguments = append(arguments, "--identity", identity)
	}
	cmd := exec.Command(program, arguments...)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err.Error()
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err.Error()
	}
	if err := cmd.Start(); err != nil {
		return nil, err.Error()
	}
	out := bufio.NewReader(stdout)
	line, err := out.ReadString('\n')
	fields := strings.Fields(line)
	if err != nil || len(fields) != 3 || fields[0] != "ready" {
		_ = cmd.Process.Kill()
		return nil, fmt.Sprintf("the fake server did not start: %q %v", line, err)
	}
	tlsPort, _ := strconv.Atoi(fields[1])
	httpsPort, _ := strconv.Atoi(fields[2])
	// With --echo, a second line: echo <port>.
	line, err = out.ReadString('\n')
	fields = strings.Fields(line)
	if err != nil || len(fields) != 2 || fields[0] != "echo" {
		_ = cmd.Process.Kill()
		return nil, fmt.Sprintf("the fake server did not start its echo server: %q %v", line, err)
	}
	echoPort, _ := strconv.Atoi(fields[1])
	// With --unreadable, a third line: unreadable <port>.
	line, err = out.ReadString('\n')
	fields = strings.Fields(line)
	if err != nil || len(fields) != 2 || fields[0] != "unreadable" {
		_ = cmd.Process.Kill()
		return nil, fmt.Sprintf("the fake server did not start its unreadable server: %q %v", line, err)
	}
	unreadablePort, _ := strconv.Atoi(fields[1])
	// With --other-identifier, a fifth line: other-identifier <port>.
	line, err = out.ReadString('\n')
	fields = strings.Fields(line)
	if err != nil || len(fields) != 2 || fields[0] != "other-identifier" {
		_ = cmd.Process.Kill()
		return nil, fmt.Sprintf("the fake server did not start its other-identifier server: %q %v", line, err)
	}
	otherPort, _ := strconv.Atoi(fields[1])
	// With --identity, the last lines: identity <port>, one for each.
	var identityPorts []uint16
	for range identities {
		line, err = out.ReadString('\n')
		fields = strings.Fields(line)
		if err != nil || len(fields) != 2 || fields[0] != "identity" {
			_ = cmd.Process.Kill()
			return nil, fmt.Sprintf("the fake server did not start its identity servers: %q %v", line, err)
		}
		port, _ := strconv.Atoi(fields[1])
		identityPorts = append(identityPorts, uint16(port))
	}
	return &testServer{
		tlsPort:        uint16(tlsPort),
		httpsPort:      uint16(httpsPort),
		echoPort:       uint16(echoPort),
		unreadablePort: uint16(unreadablePort),
		otherPort:      uint16(otherPort),
		identityPorts:  identityPorts,
		program:        program,
		dir:            dir,
		in:             in,
		out:            out,
		cmd:            cmd,
	}, ""
}

// buildServer builds the test server with cargo and returns its path, or
// "" and why it could not.
func buildServer() (string, string) {
	cargo, err := exec.LookPath("cargo")
	if err != nil {
		return "", noCargo
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		return "", err.Error()
	}
	build := exec.Command(cargo, "build", "--quiet", "--locked", "-p", "kmipkit-test-server")
	build.Dir = root
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		return "", "cargo build -p kmipkit-test-server: " + err.Error()
	}
	target := os.Getenv("CARGO_TARGET_DIR")
	if target == "" {
		target = filepath.Join(root, "target")
	} else if !filepath.IsAbs(target) {
		target = filepath.Join(root, target)
	}
	program := filepath.Join(target, "debug", "kmipkit-test-server")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	return program, ""
}

// stored is how many objects the TLS server holds.
func (s *testServer) stored() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := io.WriteString(s.in, "stored?\n"); err != nil {
		return -1
	}
	line, err := s.out.ReadString('\n')
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "stored ")))
	if err != nil {
		return -1
	}
	return n
}

// ask sends a line to the test server and gives its answer.
func (s *testServer) ask(t *testing.T, line string) string {
	t.Helper()
	return s.asking(t, line)()
}

// asking is ask without the wait, for a test that has something to do before the server
// can answer: what it gives waits for the answer, in the goroutine of the test, the only
// one that may end it.
func (s *testServer) asking(t *testing.T, line string) func() string {
	var answer string
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, err = io.WriteString(s.in, line+"\n"); err == nil {
			answer, err = s.out.ReadString('\n')
		}
	}()
	return func() string {
		t.Helper()
		<-done
		if err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		return strings.TrimRight(answer, "\r\n")
	}
}

func (s *testServer) file(name string) string { return filepath.Join(s.dir, name) }

// options are those of the TLS server, KMIP 2.1.
func (s *testServer) options() *kmipkit.Options {
	return &kmipkit.Options{
		Host:            "localhost",
		Port:            s.tlsPort,
		CAFile:          s.file("ca.pem"),
		CertificateFile: s.file("client.pem"),
		KeyFile:         s.file("client.key"),
		Timeout:         10 * time.Second,
	}
}

func (s *testServer) connect(t *testing.T, options *kmipkit.Options) *kmipkit.Client {
	t.Helper()
	client, err := kmipkit.Connect(options)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { client.Close() })
	return client
}
