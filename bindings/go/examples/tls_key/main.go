// A TLS server whose private key never leaves the KMS: crypto/tls asks for the
// signature of each handshake, and the KMS makes it.
//
// The client that connects knows nothing of the KMS. docs/platform-keys.md has
// what else takes such a key. From 1.3.0 on.
//
//	go run ./examples/tls_key
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
	"github.com/garaguv/KMIPKit/bindings/go/examples/internal/common"
)

// certificateOf is a certificate of key for localhost, signed by itself. A real
// program asks its authority for one, with x509.CreateCertificateRequest.
func certificateOf(key *kmipkit.SigningKey) (*x509.Certificate, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// serve answers one connection.
func serve(listener net.Listener) {
	connection, err := listener.Accept()
	if err == nil {
		defer connection.Close()
		_, err = io.WriteString(connection, "hello, signed by the KMS")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "the server:", err)
	}
}

func example(pool *kmipkit.Pool, privateKey, publicKey string) error {
	key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(privateKey), kmipkit.TextID(publicKey))
	if err != nil {
		return err
	}
	certificate, err := certificateOf(key)
	if err != nil {
		return err
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate.Raw}, PrivateKey: key}},
	})
	if err != nil {
		return err
	}
	defer listener.Close()
	go serve(listener)

	// The client trusts the certificate, and nothing else.
	trusted := x509.NewCertPool()
	trusted.AddCert(certificate)
	connection, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{RootCAs: trusted, ServerName: "localhost"})
	if err != nil {
		return err
	}
	defer connection.Close()
	said, err := io.ReadAll(connection)
	if err != nil {
		return err
	}
	version := connection.ConnectionState().Version
	fmt.Printf("TLSv1.%d, and the server says: %s\n", version-tls.VersionTLS10, said)
	return nil
}

func main() {
	common.Run(func(ctx context.Context, client *kmipkit.Client) error {
		// A real program has the identifiers of its key in its settings.
		pair, err := client.CreateKeyPair(ctx, kmipkit.NewCreateKeyPairRequest(kmipkit.CryptographicAlgorithmEC, 256,
			kmipkit.WithAttribute(kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurveP256}.Item()),
			kmipkit.WithKeyPairUsage(kmipkit.CryptographicUsageMaskSign, kmipkit.CryptographicUsageMaskVerify)))
		if err != nil {
			return err
		}
		private, public := pair.PrivateKeyUniqueIdentifier, pair.PublicKeyUniqueIdentifier.Text
		defer common.Retire(ctx, client, public)
		defer common.Retire(ctx, client, private.Text)
		if _, err := client.Activate(ctx, &kmipkit.ActivateRequest{UniqueIdentifier: private}); err != nil {
			return err
		}
		pool, err := kmipkit.NewPool(common.Options(), 4)
		if err != nil {
			return err
		}
		defer pool.Close()
		return example(pool, private.Text, public)
	})
}
