package kmipkit_test

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The key of a tape (docs/tape.md), made and found by the example. What the
// functions give is in common_cases_test.go.
func TestTheExampleOfATape(t *testing.T) {
	s := needServer(t)
	dir := t.TempDir()
	if out, err := goCommand(t, "", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/tape").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "tape", "KMIP_HOST=localhost", "KMIP_PORT="+strconv.Itoa(int(s.tlsPort)), "KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"), "KMIP_KEY="+s.file("client.key")).Output()
	if err != nil || !strings.Contains(string(out), "found the key of the tape: 256 bits") {
		t.Fatalf("%v\n%s", err, out)
	}
}
