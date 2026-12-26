package agility_test

// The fake server of the core's tests (kmipkit-test-server), started once:
// the program KMIPKIT_TEST_SERVER names, or the one cargo builds.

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
	agility "github.com/garaguv/KMIPKit/bindings/go-agility"
)

// repository is the root of the repository.
var repository, _ = filepath.Abs(filepath.Join("..", ".."))

type testServer struct {
	port uint16
	// https is the port of another one, over HTTPS.
	https uint16
	// pairs is the port of another one, which makes key pairs, signs, and
	// authenticates what it encrypts.
	pairs uint16
	// forgets is the same, but it does not keep the output of one request
	// for another of its message, as Cosmian KMS.
	forgets uint16
	dir     string
	in      io.WriteCloser
	out     *bufio.Reader
	cmd     *exec.Cmd
}

var (
	server     *testServer
	serverWhy  string
	serverOnce sync.Once
)

func TestMain(m *testing.M) {
	code := m.Run()
	if server != nil {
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
	program := os.Getenv("KMIPKIT_TEST_SERVER")
	if program == "" {
		cargo, err := exec.LookPath("cargo")
		if err != nil {
			return nil, noCargo
		}
		build := exec.Command(cargo, "build", "--quiet", "--locked", "-p", "kmipkit-test-server")
		build.Dir, build.Stderr = repository, os.Stderr
		if err := build.Run(); err != nil {
			return nil, "cargo build -p kmipkit-test-server: " + err.Error()
		}
		target := os.Getenv("CARGO_TARGET_DIR")
		if target == "" {
			target = filepath.Join(repository, "target")
		} else if !filepath.IsAbs(target) {
			target = filepath.Join(repository, target)
		}
		program = filepath.Join(target, "debug", "kmipkit-test-server")
		if runtime.GOOS == "windows" {
			program += ".exe"
		}
	}
	dir, err := os.MkdirTemp("", "kmipkit-agility-go-test")
	if err != nil {
		return nil, err.Error()
	}
	defer func() {
		if started == nil {
			os.RemoveAll(dir)
		}
	}()
	cmd := exec.Command(program, dir, "--identity", "a vendor||", "--forgets-output")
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
	lines := bufio.NewReader(stdout)
	line, err := lines.ReadString('\n')
	fields := strings.Fields(line)
	if err != nil || len(fields) != 3 || fields[0] != "ready" {
		_ = cmd.Process.Kill()
		return nil, fmt.Sprintf("the fake server did not start: %q %v", line, err)
	}
	port, _ := strconv.Atoi(fields[1])
	https, _ := strconv.Atoi(fields[2])
	line, _ = lines.ReadString('\n')
	pairs, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "identity ")))
	line, _ = lines.ReadString('\n')
	forgets, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "forgets-output ")))
	return &testServer{port: uint16(port), https: uint16(https), pairs: uint16(pairs), forgets: uint16(forgets), dir: dir, in: in, out: lines, cmd: cmd}, ""
}

// certificates is the port of a server that is an authority, a new one each
// time: two certificates it signed, the first of which ends in 10 days, and
// one that cannot be read.
func (s *testServer) certificates(t *testing.T) uint16 { return s.another(t, "certificates") }

// another is the port of a new server of a kind.
func (s *testServer) another(t *testing.T, kind string) uint16 {
	t.Helper()
	_, err := io.WriteString(s.in, kind+"\n")
	check(t, err)
	line := must(s.out.ReadString('\n'))
	return uint16(must(strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, kind+" ")))))
}

func (s *testServer) file(name string) string { return filepath.Join(s.dir, name) }

// connection is a connection of a store to port, as the program "client".
func (s *testServer) connection(port uint16) agility.Connection {
	return agility.Connection{
		Host: "localhost", Port: port, CAFile: s.file("ca.pem"),
		CertificateFile: s.file("client.pem"), KeyFile: s.file("client.key"),
	}
}

// options are those of the server, KMIP 2.1, every request through hook.
func (s *testServer) options(hook kmipkit.RequestHook) *kmipkit.Options {
	return &kmipkit.Options{
		Host:            "localhost",
		Port:            s.port,
		CAFile:          s.file("ca.pem"),
		CertificateFile: s.file("client.pem"),
		KeyFile:         s.file("client.key"),
		Timeout:         10 * time.Second,
		RequestHook:     hook,
	}
}
