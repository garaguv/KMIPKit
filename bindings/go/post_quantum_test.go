package kmipkit_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPostQuantumTheExample runs the example of post-quantum keys against
// the server of the tests that does ML-DSA and ML-KEM for real, and compares
// what it prints with what docs/post-quantum.md shows.
func TestPostQuantumTheExample(t *testing.T) {
	s := needServer(t)
	port := strings.Fields(s.ask(t, "post-quantum"))[1]
	if port == "0" {
		t.Skip("the program openssl has no ML-DSA nor ML-KEM (it needs 3.5)")
	}
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "post-quantum.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, shown, found := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"),
		"<!-- output: post_quantum -->\n```text\n")
	shown, _, _ = strings.Cut(shown, "```")
	if !found {
		t.Fatal("the page does not show what the example prints")
	}

	dir := t.TempDir()
	if out, err := goCommand(t, ".", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/post_quantum").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "post_quantum",
		"KMIP_HOST=localhost",
		"KMIP_PORT="+port,
		"KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"),
		"KMIP_KEY="+s.file("client.key")).Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != shown {
		t.Fatalf("%v\n%s", err, out)
	}
	if left := s.ask(t, "post-quantum"); left != "post-quantum "+port+" 0" {
		t.Errorf("it left objects behind: %s", left)
	}
}
