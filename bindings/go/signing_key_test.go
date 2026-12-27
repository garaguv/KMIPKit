package kmipkit_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The keys of the KMS as Go wants one (docs/platform-keys.md), verified by the
// packages of Go.

func signingPool(t *testing.T) *kmipkit.Pool {
	t.Helper()
	s, port := signingServer(t)
	options := s.options()
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	options.Port = uint16(number)
	pool, err := kmipkit.NewPool(options, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func signingKeyPair(t *testing.T, pool *kmipkit.Pool, algorithm kmipkit.CryptographicAlgorithm, length int32) (string, string) {
	t.Helper()
	client, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	pair, err := client.CreateKeyPair(context.Background(), kmipkit.NewCreateKeyPairRequest(algorithm, length,
		kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign|kmipkit.CryptographicUsageMaskDecrypt,
			kmipkit.CryptographicUsageMaskVerify|kmipkit.CryptographicUsageMaskEncrypt)))
	if err != nil {
		t.Fatal(err)
	}
	private := pair.PrivateKeyUniqueIdentifier
	if _, err := client.Activate(context.Background(), &kmipkit.ActivateRequest{UniqueIdentifier: private}); err != nil {
		t.Fatal(err)
	}
	return private.Text, pair.PublicKeyUniqueIdentifier.Text
}

func signingKey(t *testing.T, pool *kmipkit.Pool, algorithm kmipkit.CryptographicAlgorithm, length int32) *kmipkit.SigningKey {
	t.Helper()
	private, public := signingKeyPair(t, pool, algorithm, length)
	key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(private), kmipkit.TextID(public))
	if err != nil {
		t.Fatal(err)
	}
	if key.PrivateKeyID() != kmipkit.TextID(private) {
		t.Fatalf("got %v, want %q", key.PrivateKeyID(), private)
	}
	return key
}

func verifies(public crypto.PublicKey, message, digest, signature []byte, opts crypto.SignerOpts) bool {
	switch key := public.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, digest, signature)
	case ed25519.PublicKey:
		return ed25519.Verify(key, message, signature)
	case *rsa.PublicKey:
		if pss, ok := opts.(*rsa.PSSOptions); ok {
			return rsa.VerifyPSS(key, pss.Hash, digest, signature, pss) == nil
		}
		return rsa.VerifyPKCS1v15(key, opts.HashFunc(), digest, signature) == nil
	}
	return false
}

func TestSigningKeySignsMessagesAndDigests(t *testing.T) {
	pool := signingPool(t)
	hashes := []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}
	var hashed, all []crypto.SignerOpts
	for _, hash := range hashes {
		hashed = append(hashed, hash)
		all = append(all, hash, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: hash},
			&rsa.PSSOptions{SaltLength: hash.Size(), Hash: hash})
	}
	for _, c := range []struct {
		algorithm kmipkit.CryptographicAlgorithm
		length    int32
		opts      []crypto.SignerOpts
	}{
		{kmipkit.CryptographicAlgorithmRSA, 2048, all},
		{kmipkit.CryptographicAlgorithmEC, 256, hashed},
		{kmipkit.CryptographicAlgorithmEC, 384, hashed},
		{kmipkit.CryptographicAlgorithmEC, 521, hashed},
		{kmipkit.CryptographicAlgorithmEd25519, 0, []crypto.SignerOpts{crypto.Hash(0), &ed25519.Options{}}},
	} {
		key := signingKey(t, pool, c.algorithm, c.length)
		for _, opts := range c.opts {
			for _, message := range [][]byte{nil, []byte("a message"), make([]byte, 1<<20+1)} {
				digest := message
				if hash := opts.HashFunc(); hash != 0 {
					h := hash.New()
					h.Write(message)
					digest = h.Sum(nil)
				} else if len(message) > 1<<20 {
					continue // No hash of it can be sent.
				}
				signature, err := key.Sign(rand.Reader, digest, opts)
				if err != nil || !verifies(key.Public(), message, digest, signature, opts) {
					t.Errorf("a digest, %T %v: %v", key.Public(), opts, err)
				}
				signature, err = key.SignMessage(nil, message, opts)
				if err != nil || !verifies(key.Public(), message, digest, signature, opts) {
					t.Errorf("a message, %T %v: %v", key.Public(), opts, err)
				}
			}
		}
	}
}

func TestSigningKeyWhatWouldNotVerifyIsRefused(t *testing.T) {
	pool := signingPool(t)
	private, public := signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmEC, 256)
	other, _ := signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmEC, 256)
	if _, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(private), kmipkit.TextID(private)); kindOf(err) != kmipkit.StatusConfiguration {
		t.Errorf("a private key: %v", err)
	}
	for _, none := range []*kmipkit.SigningKey{nil, {}} {
		if _, err := none.Sign(nil, make([]byte, 32), crypto.SHA256); kindOf(err) != kmipkit.StatusInvalidArgument {
			t.Errorf("signed with no key: %v", err)
		}
		if _, err := none.Decrypter(); kindOf(err) != kmipkit.StatusInvalidArgument {
			t.Errorf("a decrypter of no key: %v", err)
		}
	}
	if _, err := kmipkit.ReadSigningKey(nil, kmipkit.TextID(private), kmipkit.TextID(public)); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Errorf("no pool: %v", err)
	}
	wrong, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(other), kmipkit.TextID(public))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.SignMessage(nil, []byte("m"), crypto.SHA256); kindOf(err) != kmipkit.StatusInvalidResponse {
		t.Errorf("the key of another pair: %v", err)
	}
	key := signingKey(t, pool, kmipkit.CryptographicAlgorithmRSA, 2048)
	decrypter, err := key.Decrypter()
	if err != nil {
		t.Fatal(err)
	}
	ed := signingKey(t, pool, kmipkit.CryptographicAlgorithmEd25519, 0)
	for name, call := range map[string]func() ([]byte, error){
		"no options": func() ([]byte, error) { return key.Sign(nil, make([]byte, 32), nil) },
		"no hash":    func() ([]byte, error) { return key.Sign(nil, make([]byte, 32), crypto.Hash(0)) },
		"SHA-1":      func() ([]byte, error) { return key.Sign(nil, make([]byte, 20), crypto.SHA1) },
		"SHA-224":    func() ([]byte, error) { return key.Sign(nil, make([]byte, 28), crypto.SHA224) },
		"a digest of another hash": func() ([]byte, error) {
			return key.Sign(nil, make([]byte, 32), crypto.SHA384)
		},
		"the longest salt": func() ([]byte, error) {
			return key.Sign(nil, make([]byte, 32), &rsa.PSSOptions{Hash: crypto.SHA256})
		},
		"PSS without a hash": func() ([]byte, error) { return key.Sign(nil, make([]byte, 32), &rsa.PSSOptions{}) },
		"a message, PSS without a hash": func() ([]byte, error) {
			return key.SignMessage(nil, []byte("m"), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		},
		"nil options of PSS":     func() ([]byte, error) { return key.Sign(nil, make([]byte, 32), (*rsa.PSSOptions)(nil)) },
		"nil options of Ed25519": func() ([]byte, error) { return ed.SignMessage(nil, nil, (*ed25519.Options)(nil)) },
		"nil options of OAEP": func() ([]byte, error) {
			return decrypter.Decrypt(nil, make([]byte, 256), (*rsa.OAEPOptions)(nil))
		},
		"Ed25519ph":        func() ([]byte, error) { return ed.Sign(nil, make([]byte, 64), crypto.SHA512) },
		"Ed25519ctx":       func() ([]byte, error) { return ed.Sign(nil, nil, &ed25519.Options{Context: "c"}) },
		"PKCS#1 v1.5":      func() ([]byte, error) { return decrypter.Decrypt(nil, make([]byte, 256), nil) },
		"a key that signs": func() ([]byte, error) { _, err := ed.Decrypter(); return nil, err },
		"a label": func() ([]byte, error) {
			return decrypter.Decrypt(nil, make([]byte, 256), &rsa.OAEPOptions{Hash: crypto.SHA256, Label: []byte("l")})
		},
	} {
		if _, err := call(); kindOf(err) != kmipkit.StatusConfiguration {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSigningKeyDecrypts(t *testing.T) {
	pool := signingPool(t)
	private, public := signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmRSA, 2048)
	key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(private), kmipkit.TextID(public))
	if err != nil {
		t.Fatal(err)
	}
	decrypter, err := key.Decrypter()
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA1, crypto.SHA256} {
		sealed, err := rsa.EncryptOAEP(hash.New(), rand.Reader, key.Public().(*rsa.PublicKey), []byte("a data key"), nil)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := decrypter.Decrypt(nil, sealed, &rsa.OAEPOptions{Hash: hash})
		if err != nil || string(plain) != "a data key" {
			t.Errorf("%v: %v", hash, err)
		}
	}
	// With another hash in the mask, encrypted by the KMS: crypto/rsa cannot before Go 1.26.
	client, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Activate(context.Background(), &kmipkit.ActivateRequest{UniqueIdentifier: kmipkit.TextID(public)}); err != nil {
		t.Fatal(err)
	}
	oaep := kmipkit.CryptographicParameters{
		PaddingMethod:                 kmipkit.PaddingMethodOAEP,
		HashingAlgorithm:              kmipkit.HashingAlgorithmSHA256,
		MaskGenerator:                 kmipkit.MaskGeneratorMGF1,
		MaskGeneratorHashingAlgorithm: kmipkit.HashingAlgorithmSHA1,
	}
	sealed, err := client.Encrypt(context.Background(), &kmipkit.EncryptRequest{UniqueIdentifier: kmipkit.TextID(public),
		CryptographicParameters: oaep.Item(), Data: kmipkit.DataBytes([]byte("a data key"))})
	if err != nil {
		t.Fatal(err)
	}
	plain, err := decrypter.Decrypt(nil, sealed.Data, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1})
	if err != nil || string(plain) != "a data key" {
		t.Errorf("SHA-1 in the mask: %v", err)
	}
	// A key without an identifier decrypts nothing: the server would choose the key.
	_, public = signingKeyPair(t, pool, kmipkit.CryptographicAlgorithmRSA, 2048)
	if _, err := kmipkit.ReadSigningKey(pool, kmipkit.ID{}, kmipkit.TextID(public)); kindOf(err) != kmipkit.StatusInvalidArgument {
		t.Errorf("an empty identifier: %v", err)
	}
}

// signedBy is a certificate of key for localhost, that it signs itself.
func signedBy(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	// Go verifies it before it gives it.
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

// TestSigningKeyTLS is a handshake in which both sides sign with a key of the
// KMS, with each version of TLS.
func TestSigningKeyTLS(t *testing.T) {
	pool := signingPool(t)
	ec := signingKey(t, pool, kmipkit.CryptographicAlgorithmEC, 256)
	rsaKey := signingKey(t, pool, kmipkit.CryptographicAlgorithmRSA, 2048)
	ed := signingKey(t, pool, kmipkit.CryptographicAlgorithmEd25519, 0)
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, pair := range [][2]*kmipkit.SigningKey{{ec, rsaKey}, {rsaKey, ec}, {ed, ed}} {
			own, peer := signedBy(t, pair[0]), signedBy(t, pair[1])
			roots, clients := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(own)
			clients.AddCert(peer)
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{own.Raw}, PrivateKey: pair[0]}},
				ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: clients, MinVersion: version,
			})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				connection, err := listener.Accept()
				if err == nil {
					_, _ = connection.Write([]byte("hello"))
					connection.Close()
				}
			}()
			connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{
				Certificates: []tls.Certificate{{Certificate: [][]byte{peer.Raw}, PrivateKey: pair[1]}},
				RootCAs:      roots, ServerName: "localhost", MaxVersion: version,
			})
			if err != nil {
				t.Fatalf("%x %T: %v", version, pair[0].Public(), err)
			}
			said, err := io.ReadAll(connection)
			if err != nil || string(said) != "hello" || connection.ConnectionState().Version != version {
				t.Errorf("%x %T: %q %v", version, pair[0].Public(), said, err)
			}
			connection.Close()
			listener.Close()
		}
	}
}

func TestSigningKeyRequests(t *testing.T) {
	pool := signingPool(t)
	key := signingKey(t, pool, kmipkit.CryptographicAlgorithmRSA, 2048)
	for _, algorithm := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.SHA256WithRSAPSS} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "web.example.com"}, SignatureAlgorithm: algorithm,
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		request, err := x509.ParseCertificateRequest(der)
		if err != nil || request.CheckSignature() != nil {
			t.Errorf("%v: %v", algorithm, err)
		}
	}
}

func TestSigningKeyManyGoroutines(t *testing.T) {
	key := signingKey(t, signingPool(t), kmipkit.CryptographicAlgorithmEC, 256)
	var group sync.WaitGroup
	for number := range uint32(40) {
		group.Add(1)
		go func() {
			defer group.Done()
			message := binary.BigEndian.AppendUint32(nil, number)
			h := crypto.SHA256.New()
			h.Write(message)
			signature, err := key.SignMessage(nil, message, crypto.SHA256)
			if err != nil || !verifies(key.Public(), message, h.Sum(nil), signature, crypto.SHA256) {
				t.Errorf("%d: %v", number, err)
			}
		}()
	}
	group.Wait()
}

func TestSigningKeyTheExample(t *testing.T) {
	s, port := signingServer(t)
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "platform-keys.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, shown, found := strings.Cut(strings.ReplaceAll(string(page), "\r\n", "\n"), "<!-- output: tls_key -->\n```text\n")
	shown, _, _ = strings.Cut(shown, "```")
	if !found {
		t.Fatal("the page does not show what the example prints")
	}
	before := s.ask(t, "signing")
	dir := t.TempDir()
	if out, err := goCommand(t, "", "", "build", "-o", dir+string(filepath.Separator),
		"./examples/tls_key").CombinedOutput(); err != nil {
		t.Fatalf("the example does not build:\n%s", out)
	}
	out, err := example(dir, "tls_key", "KMIP_HOST=localhost", "KMIP_PORT="+port, "KMIP_CA="+s.file("ca.pem"),
		"KMIP_CERT="+s.file("client.pem"), "KMIP_KEY="+s.file("client.key")).Output()
	if err != nil || strings.ReplaceAll(string(out), "\r\n", "\n") != shown {
		t.Fatalf("%v\n%s", err, out)
	}
	if left := s.ask(t, "signing"); left != before {
		t.Errorf("it left objects behind: %s, not %s", left, before)
	}
}
