package provider

import (
	"os"
	"path/filepath"
	"slices"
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
