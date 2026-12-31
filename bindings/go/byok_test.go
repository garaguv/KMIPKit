package kmipkit_test

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// A key wrapped for a cloud (docs/byok.md), by a server that wraps for real.

const kekID = "https://v.vault.azure.net/keys/kek/1"

// wrappingServer starts a server that wraps as how says (docs/testing.md), and
// gives its port and the public key of the cloud.
func wrappingServer(t *testing.T, how string) (*testServer, string, []byte) {
	t.Helper()
	s := needServer(t)
	port := strings.Fields(s.ask(t, "wraps "+how))[1]
	public, err := os.ReadFile(s.file("wrapping-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return s, port, public
}

// wrappingClient is a client of that server, and a key of it.
func wrappingClient(t *testing.T, s *testServer, port string) (*kmipkit.Client, string) {
	t.Helper()
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options := s.options()
	options.Port = uint16(number)
	client := s.connect(t, options)
	made, err := client.CreateAESKey(context.Background(), 256, kmipkit.KeyPurposeEncrypt)
	if err != nil {
		t.Fatal(err)
	}
	return client, made.UniqueIdentifier.Text
}

func TestEachCloudOpensTheKey(t *testing.T) {
	s, port, public := wrappingServer(t, "well")
	client, key := wrappingClient(t, s, port)
	for name, cloud := range map[string]kmipkit.Cloud{
		"aws": kmipkit.CloudAWS, "azure": kmipkit.CloudAzure, "google": kmipkit.CloudGoogle,
	} {
		kek := ""
		if cloud == kmipkit.CloudAzure {
			kek = kekID
		}
		wrapped, err := kmipkit.BYOKWrap(client, kmipkit.TextID(key), cloud, public, kek)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := s.ask(t, strings.Join([]string{"opens", port, name, key, hex.EncodeToString(wrapped)}, " ")); got != "opens yes 1" {
			t.Errorf("%s: %s", name, got)
		}
	}
	for _, wrong := range []struct {
		cloud  kmipkit.Cloud
		public []byte
		kek    string
		kind   kmipkit.Status
	}{
		{kmipkit.CloudAzure, public, "", kmipkit.StatusInvalidArgument},
		{kmipkit.CloudAWS, public, kekID, kmipkit.StatusInvalidArgument},
		{0, public, "", kmipkit.StatusInvalidArgument},
		{kmipkit.CloudGoogle, []byte{1}, "", kmipkit.StatusConfiguration},
	} {
		_, err := kmipkit.BYOKWrap(client, kmipkit.TextID(key), wrong.cloud, wrong.public, wrong.kek)
		if kind := kindOf(err); kind != wrong.kind {
			t.Errorf("%v: %v", err, kind)
		}
	}
}

func TestAKMSThatDoesNotWrapSaysWhatItLacks(t *testing.T) {
	for _, c := range []struct {
		how, hint string
		kind      kmipkit.Status
	}{
		{"only-with-aes", "RSA public key", kmipkit.StatusServer},
		{"in-clear", "the key is not given", kmipkit.StatusInvalidResponse},
	} {
		s, port, public := wrappingServer(t, c.how)
		client, key := wrappingClient(t, s, port)
		_, err := kmipkit.BYOKWrap(client, kmipkit.TextID(key), kmipkit.CloudAWS, public, "")
		var failure *kmipkit.Error
		if !errors.As(err, &failure) {
			t.Fatalf("%s: %v", c.how, err)
		}
		if failure.Kind != c.kind || !strings.Contains(failure.Hint, c.hint) {
			t.Errorf("%s: %v: %s", c.how, err, failure.Hint)
		}
		if c.kind == kmipkit.StatusServer && failure.ResultReason != kmipkit.ResultReasonCryptographicFailure {
			t.Errorf("%s: %v", c.how, failure.ResultReason)
		}
	}
}

func TestTheExampleWrapsForAWS(t *testing.T) {
	s, port, _ := wrappingServer(t, "well")
	dir := t.TempDir()
	if out, err := goCommand(t, "", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/byok").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "byok", "KMIP_HOST=localhost", "KMIP_PORT="+port, "KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"), "KMIP_KEY="+s.file("client.key"),
		"WRAPPING_KEY="+s.file("wrapping-key.pem")).Output()
	if err != nil || strings.TrimSpace(string(out)) != "wrote 384 bytes for AWS KMS" {
		t.Fatalf("%v\n%s", err, out)
	}
	if written, err := os.ReadFile(s.file("EncryptedKeyMaterial.bin")); err != nil || len(written) != 384 {
		t.Errorf("%d bytes, %v", len(written), err)
	}
}
