package agility_test

// The examples (bindings/go-agility/examples) run against the fake server,
// each built as a reader builds it and run in a process of its own,
// printing what the C, Java and Python examples print.

import (
	"bytes"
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
)

// run builds the example name and runs it from the root of the repository:
// what it printed.
func run(t *testing.T, name string, arguments ...string) []string {
	t.Helper()
	return runOn(t, needServer(t).port, name, arguments...)
}

// runOn is run with the server at port.
func runOn(t *testing.T, port uint16, name string, arguments ...string) []string {
	t.Helper()
	s := needServer(t)
	program := filepath.Join(t.TempDir(), name)
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	build := exec.Command("go", "build", "-o", program, "./examples/"+name)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build ./examples/%s: %v\n%s", name, err, out)
	}
	command := exec.Command(program, arguments...)
	command.Dir = repository
	command.Env = append(os.Environ(),
		"KMIP_HOST=localhost",
		"KMIP_PORT="+strconv.Itoa(int(port)),
		"KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"),
		"KMIP_KEY="+s.file("client.key"),
		"CENTRAL_CERT="+s.file("server.pem"),
		"CENTRAL_KEY="+s.file("server.key"),
		"KMIP_PROFILE=", "KMIP_TRACE=")
	var printed, errors bytes.Buffer
	command.Stdout, command.Stderr = &printed, &errors
	if err := command.Run(); err != nil {
		t.Fatalf("%s: %v\n%s%s", name, err, printed.String(), errors.String())
	}
	return strings.Split(strings.TrimRight(printed.String(), "\n"), "\n")
}

func TestTheExampleOfAPolicy(t *testing.T) {
	lines := run(t, "policy")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "made ") || !strings.HasSuffix(lines[0], " as the recipe payments-dek says") ||
		!strings.HasPrefix(lines[1], "refused, as the policy says: ") || !strings.Contains(lines[1], "no-des") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfARollout(t *testing.T) {
	lines := run(t, "policy_rollout")
	refused := "Cryptographic Length 128 is not allowed (allowed: at least 256): 128-bit keys are being retired"
	if len(lines) != 6 ||
		lines[0] != "policy strict, rule aes-256: refused (would be, once enforced): "+refused ||
		!strings.HasPrefix(lines[1], "warn mode: made ") ||
		lines[2] != "policy strict, rule aes-256: refused: "+refused ||
		!strings.HasPrefix(lines[3], "enforced: refused: ") ||
		!strings.HasSuffix(lines[3], `policy "strict", rule "aes-256": `+refused) ||
		lines[4] != "policy relaxed, rule aes-128-reported: warned: Cryptographic Length 128 is discouraged" ||
		!strings.HasPrefix(lines[5], "policy relaxed: made ") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfARotation(t *testing.T) {
	lines := run(t, "policy_rotate")
	if len(lines) != 8 || lines[7] != "the CBOM is CycloneDX 1.6: true" {
		t.Fatalf("printed %q", lines)
	}
	lines = lines[:7]
	sort.Strings(lines[5:])
	if want := []string{
		"rotated because it was due: false",
		"rotated: the new key is Active, the old one Active",
		"the name leads to the new key: true",
		"the old order is read: true",
		"every page was read: true",
		`the new key, Active: made under "in force", allowed today, due: false`,
		`the old key, Active: made under "in force", allowed today, due: false`,
	}; !reflect.DeepEqual(lines, want) {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfAMigration(t *testing.T) {
	want := []string{
		"migrated, with 0 problems",
		"there is nothing more to migrate: true",
		"the server needs the plaintext to come to the program",
		"the letter is read with the new key: true",
		"the two signatures: valid, valid",
		"with one altered, refused: invalid, valid",
		"if one is enough: invalid, valid",
	}
	if lines := runOn(t, needServer(t).forgets, "policy_migrate"); !reflect.DeepEqual(lines, want) {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfSignedPolicies(t *testing.T) {
	private, public := keyPair(t)
	folder := t.TempDir()
	signing, trusted := filepath.Join(folder, "signing.pem"), filepath.Join(folder, "trusted.pem")
	if err := os.WriteFile(signing, private, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trusted, public, 0o600); err != nil {
		t.Fatal(err)
	}
	lines := run(t, "policy_signed", signing, trusted)
	if len(lines) != 5 || !strings.HasPrefix(lines[0], "made ") ||
		!strings.HasPrefix(lines[1], "the store says: ") || !strings.Contains(lines[1], "signature") ||
		lines[2] != "AES-128 is still refused" || lines[3] != "the store put the new signed version in force" ||
		!strings.HasPrefix(lines[4], "the store says of the older signed version: ") ||
		!strings.Contains(lines[4], "serial 1 is not above 2") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfAStore(t *testing.T) {
	lines := run(t, "store")
	applied := "the store put a new version of payments in force"
	if len(lines) != 6 || lines[0] != applied || !strings.HasPrefix(lines[1], "made ") || lines[2] != applied ||
		!strings.HasPrefix(lines[3], "refused, as the new version says: ") || !strings.Contains(lines[3], "ChaCha20") ||
		!strings.HasPrefix(lines[4], "the store says of payments: ") || !strings.HasPrefix(lines[5], "made ") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfAnAsynchronousPool(t *testing.T) {
	lines := run(t, "policy_async")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "made ") || !strings.HasSuffix(lines[0], " as the recipe payments-dek says") ||
		!strings.HasPrefix(lines[1], "refused: ") || !strings.Contains(lines[1], "no-des") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfTheMark(t *testing.T) {
	lines := run(t, "policy_tag")
	if len(lines) != 3 {
		t.Fatalf("printed %q", lines)
	}
	policy := regexp.MustCompile(`^policy "payments", version ([0-9a-f]{16}), serial 1$`).FindStringSubmatch(lines[0])
	key, mark, _ := strings.Cut(lines[1], " was made under ")
	// The server is shared by the tests: other keys may have the mark.
	found := regexp.MustCompile(`^a Locate by it finds [1-9]\d* key\(s\), ` + regexp.QuoteMeta(key) + ` among them: true$`)
	if policy == nil || !strings.Contains(mark, `"version":"`+policy[1]+`"`) ||
		!strings.Contains(mark, `"recipe":"payments-dek"`) || !found.MatchString(lines[2]) {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfAPolicyOnTheKMS(t *testing.T) {
	lines := run(t, "policy_from_kmip")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "the store read the policy from the object ") ||
		!strings.HasPrefix(lines[1], "made ") || lines[2] != "the store says of the policy: applied" ||
		!strings.HasPrefix(lines[3], "refused, as the new version says: ") || !strings.Contains(lines[3], "ChaCha20") {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfTargeting(t *testing.T) {
	lines := run(t, "policy_targeting")
	if len(lines) != 5 || lines[0] != `given: ["payments"]` ||
		!strings.HasPrefix(lines[1], `the store: "orders" applied: fingerprint orders-`) ||
		lines[2] != `given: ["orders" "payments"]` ||
		lines[3] != `the store: "orders" withdrawn: no longer given; no longer applied` ||
		lines[4] != `given: ["payments"]` {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfADeprecatedPolicy(t *testing.T) {
	lines := run(t, "policy_deprecate")
	if len(lines) < 8 || !strings.HasPrefix(lines[0], "made ") || !strings.HasSuffix(lines[1], "payments.yaml: deprecated") ||
		lines[2] != `the store: "payments" deprecated` ||
		!strings.HasPrefix(lines[3], "refused: ") || !strings.Contains(lines[3], "payments-dek") ||
		lines[4] != "what the server knows:" || !strings.Contains(strings.Join(lines, "\n"), `"state": "deprecated"`) ||
		lines[len(lines)-2] != `the store: "payments" applied` || !strings.HasSuffix(lines[len(lines)-1], " again") {
		t.Fatalf("printed %q", lines)
	}
}

// centralFolder is the folder of a central server for an example: the
// sample policy, given to every program.
func centralFolder(t *testing.T) string {
	t.Helper()
	folder := t.TempDir()
	sample, err := os.ReadFile(filepath.Join(repository, "docs", "agility", "samples", "payments.yaml"))
	check(t, err)
	check(t, os.WriteFile(filepath.Join(folder, "payments.yaml"), sample, 0o600))
	check(t, os.WriteFile(filepath.Join(folder, "clients.yaml"),
		[]byte("format: 1\nclients:\n  - cn: \"*\"\n    policies: [payments]\n"), 0o600))
	return folder
}

func TestTheExampleOfACheck(t *testing.T) {
	// The fake server does not say what it is: no recipe is a yes.
	lines := run(t, "policy_check", centralFolder(t))
	if len(lines) != 12 || !strings.HasPrefix(lines[0], `"next-dek": unknown, "`) ||
		!strings.HasPrefix(lines[2], `"next-signing": no, "`) || lines[3] != `"client": checked` ||
		lines[4] != `  "main": KMIP 2.1` || lines[8] != `  "backup": KMIP 2.1` {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfTheCertificates(t *testing.T) {
	port := needServer(t).certificates(t)
	lines := runOn(t, port, "certificate_expiry")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], `expires: "fake-3", "CN=web.example.com, O=Example", at 20`) ||
		!strings.HasPrefix(lines[1], `not known: "fake-5": `) {
		t.Fatalf("printed %q", lines)
	}
	lines = runOn(t, port, "certificate_expiry", "fake-3")
	if !reflect.DeepEqual(lines, []string{`renewed: "fake-6" replaces "fake-3"`}) {
		t.Fatalf("printed %q", lines)
	}
	if lines = runOn(t, port, "certificate_expiry"); len(lines) != 1 {
		t.Fatalf("printed %q", lines)
	}
}

func TestTheExampleOfACBOM(t *testing.T) {
	printed := strings.Join(runOn(t, needServer(t).certificates(t), "kms_cbom"), "\n")
	for _, expected := range []string{`"specVersion": "1.6"`, `"assetType": "certificate"`, `"name": "web-key"`} {
		if !strings.Contains(printed, expected) {
			t.Fatalf("no %s in %s", expected, printed)
		}
	}
}

func TestTheExampleOfACentralServer(t *testing.T) {
	lines := run(t, "central", centralFolder(t))
	if len(lines) < 5 || !strings.HasPrefix(lines[0], "the central server listens on 127.0.0.1:") ||
		!strings.HasPrefix(lines[1], "made ") || !strings.HasSuffix(lines[1], " as the recipe says") ||
		// 0 if the server had read the folder by itself just before.
		(lines[2] != "the server pushed 1 new version(s)" && lines[2] != "the server pushed 0 new version(s)") ||
		!strings.HasPrefix(lines[3], "refused, as the new version says: ") || !strings.Contains(lines[3], "ChaCha20") ||
		lines[4] != "what the server knows:" || !strings.Contains(strings.Join(lines, "\n"), `"payments"`) {
		t.Fatalf("printed %q", lines)
	}
}
