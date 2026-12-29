package provider

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

func TestSettingsThatAreWrong(t *testing.T) {
	for wanted, settings := range map[string]values{
		"KMIP_HOST":                              {},
		`"tls" is not one of ttlv-tls`:           {"host": "h", "transport": "tls"},
		`"70000" is not a port number`:           {"host": "h", "port": 70000},
		`"1.4" is not one of 2.0, 2.1, 3.0`:      {"host": "h", "kmip_version": "1.4"},
		`"soon" is not a time such as 10s`:       {"host": "h", "timeout": "soon"},
		"goes without cert and key":              {"host": "h", "cert": "c", "key": "k", "pkcs12": "a.p12"},
		"It needs pkcs12":                        {"host": "h", "pkcs12_password": "x"},
		"It needs transport":                     {"host": "h", "https_path": "/kms"},
		"It has to begin with /":                 {"host": "h", "https_path": "kms", "transport": "json-https"},
		"setting connect_timeout is not valid":   {"host": "h", "connect_timeout": "10"},
		"setting exchange_timeout is not valid":  {"host": "h", "exchange_timeout": "-1s"},
		`"none" is not one of persistent`:        {"host": "h", "connection": "none"},
		"It needs device_serial_number":          {"host": "h", "device_password": "x"},
		`"1.1" is not one of 1.2, 1.3`:           {"host": "h", "minimum_tls_version": "1.1"},
		`"TLS1.3" is not one of 1.2, 1.3`:        {"host": "h", "maximum_tls_version": "TLS1.3"},
		"The setting crl_file is not valid":      {"host": "h", "crl_file": "no-such.crl"},
		"The setting ca is not valid":            {"host": "h", "ca": "settings_test.go"},
		"The setting cipher_list is not valid":   {"host": "h", "cipher_list": "NO-SUCH-NAME"},
		"The setting cipher_suites is not valid": {"host": "h", "cipher_suites": "NO-SUCH-NAME"},
		"The setting groups is not valid":        {"host": "h", "groups": "NO-SUCH-NAME"},
		"The setting signature_algorithms is no": {"host": "h", "signature_algorithms": "NO-SUCH-NAME"},
		"cert and key go together":               {"host": "h", "cert": "client.pem"},
		"The setting profile is not valid":       {"host": "h", "profile": "Nobody 1.0.0"},
		`has no profile for "nobody"`:            {"host": "h", "profile": "nobody"},
		"The setting profile_file is not valid":  {"host": "h", "profile_file": "no-such-file.yaml"},
		`"Nobody 1.0.0" is not a product`:        {"host": "h", "vendors": []string{"Nobody 1.0.0"}},
		`"Cosmian KMS 5.70000.0": 70000 is not`:  {"host": "h", "vendors": []string{"Cosmian KMS 5.70000.0"}},
		"no-such-file.pem":                       {"host": "h", "cert": "no-such-file.pem", "key": "-----BEGIN PRIVATE KEY-----"},
		"A setting of the connection is not kno": {"host": tftypes.NewValue(tftypes.String, tftypes.UnknownValue)},
	} {
		says(t, newCore(t).configure(settings), wanted)
	}
}

// What is said as the key may be the key, in a form that is not PEM text: an
// error says what is wrong with it, and not what was said.
func TestTheKeyIsInNoError(t *testing.T) {
	kms := startFake(t)
	const key = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
	for _, cert := range []string{filepath.Join(kms.dir, "client.pem"), "-----BEGIN CERTIFICATE-----"} {
		settings := kms.settings(kms.tls)
		settings["cert"], settings["key"] = cert, key
		diagnostics := newCore(t).configure(settings)
		says(t, diagnostics, "It is neither PEM text nor a file that can be read")
		for _, each := range diagnostics {
			if strings.Contains(each.Summary+each.Detail, key) {
				t.Errorf("%s: %s", each.Summary, each.Detail)
			}
		}
	}
}

func TestSettingsFromTheEnvironment(t *testing.T) {
	kms := startFake(t)
	for variable, value := range map[string]string{
		"KMIP_HOST": "localhost", "KMIP_CA": filepath.Join(kms.dir, "ca.pem"), "KMIP_VERSION": "2.1",
		"KMIP_CERT": filepath.Join(kms.dir, "client.pem"), "KMIP_KEY": filepath.Join(kms.dir, "client-encrypted.key"),
		"KMIP_KEY_PASSPHRASE": "kmipkit test passphrase", "KMIP_PORT": "1",
	} {
		t.Setenv(variable, value)
	}
	c := newCore(t)
	// The configuration wins over the environment.
	none(t, c.configure(values{"port": kms.tls}))
	c.destroy(symmetric, c.make(symmetric, aes("from-the-environment")))
}

// A certificate with its name in the Common Name alone, unless told not to take it.
func TestTheNameOfTheServerIsNotTakenFromTheCommonNameIfToldSo(t *testing.T) {
	kms := startFake(t)
	var port int
	fmt.Fprintln(kms.in, "common-name")
	if _, err := fmt.Fscanf(kms.out, "common-name %d\n", &port); err != nil {
		t.Fatal(err)
	}
	named := values{"server_name": "kms.example.com"}
	c := kms.core(t, port, named)
	c.destroy(symmetric, c.make(symmetric, aes("named")))
	named["require_subject_alt_name"] = true
	c = kms.core(t, port, named)
	_, refused := c.apply(symmetric, c.null(symmetric), c.plan(symmetric, c.null(symmetric), aes("named")), aes("named"))
	says(t, refused, "Subject Alternative Name")
}

// Each setting of TLS as what the connection is: the fake server has a key of
// a curve and TLS 1.3 alone.
func TestTheSettingsOfTLSReachTheConnection(t *testing.T) {
	kms := startFake(t)
	c := kms.core(t, kms.tls, values{"minimum_tls_version": "1.3", "cipher_suites": "TLS_AES_128_GCM_SHA256",
		"groups": "secp384r1", "signature_algorithms": "ecdsa_secp256r1_sha256", "crl_file": filepath.Join(kms.dir, "ca.crl"),
		"disable_tls_session_reuse": true})
	c.destroy(symmetric, c.make(symmetric, aes("tls")))
	for wanted, wrong := range map[string]values{
		"revoked":   {"crl_file": filepath.Join(kms.dir, "revoked.crl")},
		"handshake": {"signature_algorithms": "rsa_pss_rsae_sha256"},
		"TLS":       {"maximum_tls_version": "1.2"},
	} {
		c := kms.core(t, kms.tls, wrong)
		_, refused := c.apply(symmetric, c.null(symmetric), c.plan(symmetric, c.null(symmetric), aes("tls")), aes("tls"))
		says(t, refused, wanted)
	}
	// From the environment too, and what groups did.
	t.Setenv("KMIP_GROUPS", "secp521r1")
	path := func(name string) types.String { return types.StringValue(filepath.Join(kms.dir, name)) }
	told := settings{Host: types.StringValue("localhost"), Port: types.Int32Value(int32(kms.tls)), CA: path("ca.pem"),
		Cert: path("client.pem"), Key: path("client.key"), Vendors: types.ListNull(types.StringType)}
	var diagnostics diag.Diagnostics
	client, err := kmipkit.Connect(told.options(t.Context(), &diagnostics))
	if err != nil {
		t.Fatal(err, diagnostics)
	}
	defer client.Close()
	if details, known := client.TLSDetails(); !known || details.Group != "secp521r1" {
		t.Fatalf("%+v", details)
	}
}

// What a server receives over HTTPS: the path, the certificate of the archive
// and the credential of the device.
func TestTheRestOfTheConnectionReachesTheServer(t *testing.T) {
	kms := startFake(t)
	pair, err := tls.LoadX509KeyPair(filepath.Join(kms.dir, "client.pem"), filepath.Join(kms.dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		select {
		case received <- fmt.Sprint(r.URL.Path, " ", len(r.TLS.PeerCertificates), " ", string(body)):
		default:
		}
		w.WriteHeader(http.StatusTeapot)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	number, _ := strconv.Atoi(port)
	t.Setenv("KMIP_MEDIA_IDENTIFIER", "media-1")
	t.Setenv("KMIP_TIMEOUT", "20")
	c := newCore(t)
	none(t, c.configure(values{"host": "localhost", "port": number, "insecure": true, "transport": "json-https",
		"https_path": "/kms", "pkcs12": filepath.Join(kms.dir, "server.p12"), "pkcs12_password": "kmipkit test passphrase",
		"device_serial_number": "serial-1", "device_password": "hunter2", "device_identifier": "device-1",
		"network_identifier": "network-1", "machine_identifier": "machine-1", "kmip_version": "2.1"}))
	c.apply(symmetric, c.null(symmetric), c.plan(symmetric, c.null(symmetric), aes("https")), aes("https"))
	said := <-received
	for _, wanted := range []string{"/kms 1 ", "serial-1", "hunter2", "device-1", "network-1", "machine-1", "media-1"} {
		if !strings.Contains(said, wanted) {
			t.Errorf("%s: %s", wanted, said)
		}
	}
}

func TestCertificatesInTheConfiguration(t *testing.T) {
	kms := startFake(t)
	for _, names := range [][]string{{"ca", "cert", "key"}, {"cert"}, {"key"}} {
		settings := kms.settings(kms.tls)
		for _, name := range names {
			settings[name] = string(must(os.ReadFile(settings[name].(string)))(t))
		}
		c := newCore(t)
		none(t, c.configure(settings))
		c.destroy(symmetric, c.make(symmetric, aes("pem")))
	}
}

func TestOptions(t *testing.T) {
	read := func(told settings) *kmipkit.Options {
		t.Helper()
		told.Host = types.StringValue("kms")
		if len(told.Vendors.Elements()) == 0 {
			told.Vendors = types.ListNull(types.StringType)
		}
		var diagnostics diag.Diagnostics
		options := told.options(t.Context(), &diagnostics)
		if diagnostics.HasError() {
			t.Fatal(diagnostics)
		}
		return options
	}
	https := read(settings{Transport: types.StringValue("xml-https")})
	// 0 is the port of KMIP, 5696, also over HTTPS.
	if !https.HTTPS || https.Port != 0 || https.Encoding != kmipkit.EncodingXML {
		t.Fatalf("%+v", https)
	}
	// Loaded twice, as two provider blocks do.
	file := filepath.Join("..", "..", "..", "..", "crates", "kmipkit", "tests", "profile-files", "example-kms.yaml")
	for range 2 {
		loaded := read(settings{ProfileFile: types.StringValue(file), Profile: types.StringValue("Example KMS 1.2.0")})
		if loaded.Profile == nil || loaded.Profile.Product != "Example KMS" {
			t.Fatalf("%+v", loaded.Profile)
		}
	}
	vendors := read(settings{Vendors: types.ListValueMust(types.StringType,
		[]attr.Value{types.StringValue("Cosmian KMS 5.30.1"), types.StringValue("cosmian")})}).Vendors
	if !slices.Equal(vendors, []kmipkit.Vendor{
		{Product: "Cosmian KMS", Versioned: true, Major: 5, Minor: 30, Patch: 1}, {Product: "cosmian"}}) {
		t.Fatalf("%+v", vendors)
	}
}

func TestNames(t *testing.T) {
	usage := standardNames(kmipkit.TagCryptographicUsageMask)
	for _, name := range []string{"Encrypt", "Wrap Key", "Derive Key"} {
		if !slices.Contains(usage, name) {
			t.Fatalf("no %s in %v", name, usage)
		}
	}
	// Every name of the four lists says its own value and is said by it.
	for _, tag := range []kmipkit.Tag{kmipkit.TagCryptographicAlgorithm, kmipkit.TagRecommendedCurve,
		kmipkit.TagSecretDataType, kmipkit.TagObjectType, kmipkit.TagCryptographicUsageMask} {
		names := standardNames(tag)
		if len(names) < 2 {
			t.Fatalf("%v: %v", tag, names)
		}
		for _, name := range names {
			value, known := valueOf(tag, name)
			if !known || nameOf(tag, value, "") != name {
				t.Fatalf("%v %s: %x %v", tag, name, value, known)
			}
		}
	}
	// The name a vendor gives a value of its own, and a value nobody names.
	value, known := valueOf(kmipkit.TagCryptographicAlgorithm, "CoverCrypt")
	if !known || nameOf(kmipkit.TagCryptographicAlgorithm, value, "CoverCrypt") != "CoverCrypt" {
		t.Fatalf("CoverCrypt: %x %v", value, known)
	}
	equal(t, "a value without a name", nameOf(kmipkit.TagCryptographicAlgorithm, 0x8FFFFFFF, "AES"), "0x8FFFFFFF")
	if _, known := valueOf(kmipkit.TagCryptographicAlgorithm, "aes"); known {
		t.Fatal("aes is not how KMIP writes it")
	}

	c := newCore(t)
	to := c.plan(symmetric, c.null(symmetric), with(aes("wrong"), values{"algorithm": "aes", "usage": []string{"encrypt"}}))
	says(t, to.diagnostics, `"aes" is not one, written as KMIP names it`, `"encrypt" is not one`, "Unwrap Key")
	to = c.plan(symmetric, c.null(symmetric), with(aes("wrong"), values{"usage": []string{}}))
	says(t, to.diagnostics, "It has no name")
}

// A hint of the library speaks of the arguments of the provider.
func TestHints(t *testing.T) {
	equal(t, "explained", explain(&kmipkit.Error{Message: "KMIPKit: no", Hint: "see `Options.CAFile` and `Options.Timeout`"}),
		"KMIPKit: no\n\nsee `ca` and `timeout`")
}
