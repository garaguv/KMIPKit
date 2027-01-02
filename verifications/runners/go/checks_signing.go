package main

// A key of the KMS as what the packages of Go sign and decrypt with
// (docs/platform-keys.md), and the keys of tokens over a change (docs/jwt.md).
// The library verifies each signature with the public key before it gives it,
// so one that arrives is right.
//
// The counterpart of verifications/runners/rust/src/checks/signing.rs.

import (
	"bytes"
	"crypto"
	stdecdsa "crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdrsa "crypto/rsa"
	"crypto/tls"
	stdx509 "crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

var signingMessage = []byte("signed by a key that never leaves the KMS")

func checksSigning(s *session) {
	needs := []string{"Create Key Pair", "Get", "Sign"}
	// [signing-tokens/the-old-key-and-the-new-one-after]
	// Of two pairs, before and after a change, both public keys are in one JWK Set, each with its
	// own `kid`, and verify the tokens of theirs.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(41 bytes)"/>
	//   </RequestPayload>
	s.checkIf(areaTokens, "JWK Set: the old key and the new one after a change", "two pairs of P-256, ES256",
		"Create Key Pair; Activate; Get the public key; Sign (for each pair)", needs, changedKeys)
	for _, one := range []struct {
		row       string
		algorithm kmipkit.CryptographicAlgorithm
		bits      int32
		options   []crypto.SignerOpts
	}{
		{"Platform key: RSA, PKCS#1 v1.5 and PSS", kmipkit.CryptographicAlgorithmRSA, 2048, []crypto.SignerOpts{
			crypto.SHA256,
			&stdrsa.PSSOptions{SaltLength: stdrsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256},
		}},
		{"Platform key: EC P-256", kmipkit.CryptographicAlgorithmEC, 256, []crypto.SignerOpts{crypto.SHA256}},
	} {
		// [signing-platform-keys/a-message]
		// A key of the KMS signs as a private key of the platform does: OpenSSL verifies the
		// signature with the public key.
		// It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
		// It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
		// CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
		//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//     </CryptographicParameters>
		//     <Data type="ByteString" value="(41 bytes)"/>
		//   </RequestPayload>
		s.checkIf(areaPlatformKeys, one.row, "a message, with SHA-256",
			"Create Key Pair; Activate; Get the public key; Sign (Data)", needs, func(s *session) bool {
				key, ok := s.platformSigner(one.algorithm, one.bits)
				if !ok {
					return false
				}
				for _, options := range one.options {
					if _, err := key.SignMessage(rand.Reader, signingMessage, options); !s.settle("Sign", err) {
						return false
					}
				}
				return true
			})
		// [signing-platform-keys/a-digest]
		// The same with a digest that the program computed: the server does not hash it again.
		// It makes 2 checks: Platform key: RSA, PKCS#1 v1.5 and PSS | Platform key: EC P-256.
		// It sends, in KMIP 2.1, for Platform key: RSA, PKCS#1 v1.5 and PSS (in the others change
		// CryptographicAlgorithm, DigitalSignatureAlgorithm, PaddingMethod):
		//   <Operation type="Enumeration" value="Sign"/>
		//   <RequestPayload>
		//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
		//     <CryptographicParameters>
		//       <PaddingMethod type="Enumeration" value="PKCS1V1_5"/>
		//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
		//       <DigitalSignatureAlgorithm type="Enumeration" value="SHA_256WithRSAEncryption"/>
		//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
		//     </CryptographicParameters>
		//     <DigestedData type="ByteString" value="(32 bytes)"/>
		//   </RequestPayload>
		s.checkIf(areaPlatformKeys, one.row, "a digest made here, of SHA-256",
			"Create Key Pair; Activate; Get the public key; Sign (Digested Data)", needs, func(s *session) bool {
				key, ok := s.platformSigner(one.algorithm, one.bits)
				if !ok {
					return false
				}
				digest := crypto.SHA256.New()
				digest.Write(signingMessage)
				for _, options := range one.options {
					if _, err := key.Sign(rand.Reader, digest.Sum(nil), options); !s.settle("Sign a digest", err) {
						return false
					}
				}
				return true
			})
	}
	// [signing-platform-keys/ed25519]
	// An Ed25519 key of the KMS signs as a private key of the platform does: OpenSSL verifies the
	// signature with the public key.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <Data type="ByteString" value="(41 bytes)"/>
	//   </RequestPayload>
	s.checkIf(areaPlatformKeys, "Platform key: Ed25519", "a message",
		"Create Key Pair; Activate; Get the public key; Sign (Data)", needs, func(s *session) bool {
			key, ok := s.platformSigner(kmipkit.CryptographicAlgorithmEd25519, 256)
			if !ok {
				return false
			}
			_, err := key.SignMessage(rand.Reader, signingMessage, crypto.Hash(0))
			return s.settle("Sign", err)
		})
	// [signing-platform-keys/decrypts-rsa-oaep]
	// A key of the KMS decrypts, as a private key of the platform does, what OpenSSL encrypted with
	// the public one.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Decrypt"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <PaddingMethod type="Enumeration" value="OAEP"/>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="RSA"/>
	//       <MaskGenerator type="Enumeration" value="MGF1"/>
	//       <MaskGeneratorHashingAlgorithm type="Enumeration" value="SHA_256"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(bytes)"/>
	//   </RequestPayload>
	s.checkIf(areaPlatformKeys, "Platform key: decrypts RSA-OAEP",
		"SHA-256, of what OpenSSL encrypted here with the public key",
		"Create Key Pair (RSA-2048); Activate; Get the public key; Decrypt",
		[]string{"Create Key Pair", "Get", "Decrypt"}, platformKeyDecrypts)
	// [signing-platform-keys/a-certificate-request]
	// A key of the KMS signs a certificate request, and OpenSSL verifies it.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(bytes)"/>
	//   </RequestPayload>
	s.checkIf(areaPlatformKeys, "Platform key: a certificate request", "PKCS#10 of a P-256 key, with SHA-256",
		"Create Key Pair; Activate; Get the public key; Sign (what the request signs)", needs, platformKeyRequests)
	// [signing-platform-keys/a-tls-server]
	// A TLS server on this machine, whose key does not leave the KMS, ends its handshake with a
	// client.
	// It sends, in KMIP 2.1:
	//   <Operation type="Enumeration" value="Sign"/>
	//   <RequestPayload>
	//     <UniqueIdentifier type="TextString" value="$UNIQUE_IDENTIFIER_0"/>
	//     <CryptographicParameters>
	//       <HashingAlgorithm type="Enumeration" value="SHA_256"/>
	//       <DigitalSignatureAlgorithm type="Enumeration" value="ECDSAWithSHA256"/>
	//       <CryptographicAlgorithm type="Enumeration" value="ECDSA"/>
	//     </CryptographicParameters>
	//     <Data type="ByteString" value="(bytes)"/>
	//   </RequestPayload>
	s.checkIf(areaPlatformKeys, "Platform key: a TLS server", "TLS 1.3 on this machine, with a P-256 key",
		"Create Key Pair; Activate; Get the public key; Sign (in the handshake)", needs, platformKeyServes)
}

// platformKey is a pair of the server, as the library gives it.
func (s *session) platformKey(algorithm kmipkit.CryptographicAlgorithm, bits int32,
	privateUsage, publicUsage kmipkit.CryptographicUsageMask) (*kmipkit.SigningKey, bool) {
	var curve kmipkit.RecommendedCurve
	if algorithm == kmipkit.CryptographicAlgorithmEC {
		curve = kmipkit.RecommendedCurveP256
	}
	private, public, ok := s.keyPair(algorithm, bits, curve, privateUsage, publicUsage)
	if !ok {
		return nil, false
	}
	pool, ok := s.newPool(1)
	if !ok {
		return nil, false
	}
	key, err := kmipkit.ReadSigningKey(pool, kmipkit.TextID(private), kmipkit.TextID(public))
	return key, s.settle("Read the public key", err)
}

func (s *session) platformSigner(algorithm kmipkit.CryptographicAlgorithm, bits int32) (*kmipkit.SigningKey, bool) {
	return s.platformKey(algorithm, bits, signUsage, verifyUsage)
}

func changedKeys(s *session) bool {
	var keys [2]*kmipkit.JWSKey
	for i := range keys {
		private, public, ok := s.keyPair(kmipkit.CryptographicAlgorithmEC, 256, kmipkit.RecommendedCurveP256,
			signUsage, verifyUsage)
		if !ok || s.connection() == nil {
			return false
		}
		var err error
		keys[i], err = kmipkit.ReadJWSKey(s.client, kmipkit.TextID(public), "ES256")
		if !s.settle("Read the public key", err) || s.connection() == nil {
			return false
		}
		if _, err = keys[i].Sign(s.client, kmipkit.TextID(private), signingMessage); !s.settle("Sign", err) {
			return false
		}
	}
	before, after := keys[0], keys[1]
	if !s.ensure(before.KID() != after.KID(), "the two keys have the same kid") {
		return false
	}
	// Who verifies finds each by its kid, and the same one twice is there once.
	set, err := kmipkit.JWKSet(before, after, before)
	return s.settle("the set", err) &&
		s.ensure(set == fmt.Sprintf(`{"keys":[%s,%s]}`, before.JWK(), after.JWK()),
			"the set has not the two keys, once each")
}

func platformKeyDecrypts(s *session) bool {
	key, ok := s.platformKey(kmipkit.CryptographicAlgorithmRSA, 2048,
		kmipkit.CryptographicUsageMaskDecrypt, kmipkit.CryptographicUsageMaskEncrypt)
	if !ok {
		return false
	}
	der, err := stdx509.MarshalPKIXPublicKey(key.Public())
	if !s.localOK(err == nil) {
		return false
	}
	encrypted, ok := localRSAEncrypt(s.localPublicKeyFromDER(der), kmipkit.HashingAlgorithmSHA256, signingMessage)
	if !s.localOK(ok) {
		return false
	}
	decrypter, err := key.Decrypter()
	if !s.settle("Decrypt", err) {
		return false
	}
	opened, err := decrypter.Decrypt(rand.Reader, encrypted, &stdrsa.OAEPOptions{Hash: crypto.SHA256})
	return s.settle("Decrypt", err) &&
		s.ensure(bytes.Equal(opened, signingMessage), "Decrypt gave something else than what was encrypted")
}

func platformKeyRequests(s *session) bool {
	key, ok := s.platformSigner(kmipkit.CryptographicAlgorithmEC, 256)
	if !ok {
		return false
	}
	der, err := stdx509.CreateCertificateRequest(rand.Reader, &stdx509.CertificateRequest{
		Subject: pkix.Name{CommonName: s.newName()}, SignatureAlgorithm: stdx509.ECDSAWithSHA256,
	}, key)
	if !s.settle("Sign", err) {
		return false
	}
	request, err := stdx509.ParseCertificateRequest(der)
	return s.localOK(err == nil) &&
		s.ensure(request.CheckSignature() == nil, "crypto/x509 does not accept the request")
}

// ---- TLS ----------------------------------------------------------------------------

// tlsHello is what the server of the check says to who connects.
const tlsHello = "hello, signed by the KMS"

func platformKeyServes(s *session) bool {
	key, ok := s.platformSigner(kmipkit.CryptographicAlgorithmEC, 256)
	if !ok {
		return false
	}
	s.note("the TLS server is of crypto/tls")
	// Of an authority that nobody has: this certificate is trusted by itself.
	authority, err := stdecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if !s.localOK(err == nil) {
		return false
	}
	template := &stdx509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := stdx509.CreateCertificate(rand.Reader, template, template, key.Public(), authority)
	if !s.localOK(err == nil) {
		return false
	}
	certificate, err := stdx509.ParseCertificate(der)
	if !s.localOK(err == nil) {
		return false
	}
	answer, err := handshakeWith(certificate, key)
	// Why the KMS did not sign is in the error of the server.
	return s.ensure(err == nil, "%v", err) && s.ensure(answer == tlsHello, "the TLS server says %q", answer)
}

// handshakeWith serves one connection with key, and connects to it.
func handshakeWith(certificate *stdx509.Certificate, key crypto.Signer) (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	served := make(chan error, 1)
	until := time.Now().Add(60 * time.Second)
	go func() {
		served <- func() error {
			socket, err := listener.Accept()
			if err != nil {
				return err
			}
			defer socket.Close()
			socket.SetDeadline(until)
			server := tls.Server(socket, &tls.Config{
				MinVersion:   tls.VersionTLS13,
				Certificates: []tls.Certificate{{Certificate: [][]byte{certificate.Raw}, PrivateKey: key}},
			})
			if _, err := io.WriteString(server, tlsHello); err != nil {
				return err
			}
			return server.Close()
		}()
	}()
	trust := stdx509.NewCertPool()
	trust.AddCert(certificate)
	answer, asked := func() (string, error) {
		client, err := tls.DialWithDialer(&net.Dialer{Deadline: until}, "tcp", listener.Addr().String(),
			&tls.Config{ServerName: "localhost", RootCAs: trust, MinVersion: tls.VersionTLS13})
		if err != nil {
			return "", err
		}
		defer client.Close()
		client.SetDeadline(until)
		answer, err := io.ReadAll(client)
		return string(answer), err
	}()
	listener.Close()
	if err := <-served; err != nil {
		return "", fmt.Errorf("the TLS server: %w", err)
	}
	if asked != nil {
		return "", fmt.Errorf("the handshake: %w", asked)
	}
	return answer, nil
}
