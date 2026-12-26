package provider

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// settings are those of the connection, named as the command line kmipkit
// names them (docs/cli.md).
type settings struct {
	Host          types.String `tfsdk:"host"`
	Port          types.Int32  `tfsdk:"port"`
	CA            types.String `tfsdk:"ca"`
	Cert          types.String `tfsdk:"cert"`
	Key           types.String `tfsdk:"key"`
	KeyPassphrase types.String `tfsdk:"key_passphrase"`
	ServerName    types.String `tfsdk:"server_name"`
	KMIPVersion   types.String `tfsdk:"kmip_version"`
	Profile       types.String `tfsdk:"profile"`
	ProfileFile   types.String `tfsdk:"profile_file"`
	Vendors       types.List   `tfsdk:"vendors"`
	Transport     types.String `tfsdk:"transport"`
	Timeout       types.String `tfsdk:"timeout"`
	Username      types.String `tfsdk:"username"`
	Password      types.String `tfsdk:"password"`
	Insecure      types.Bool   `tfsdk:"insecure"`
}

// product is a product and its version, "Cosmian KMS 5.30.0", or without it.
var product = regexp.MustCompile(`^(.+?)(?: (\d+)\.(\d+)\.(\d+))?$`)

// options are the settings as the library takes them; what is wrong goes to
// diagnostics, at the attribute that says it.
func (s *settings) options(ctx context.Context, diagnostics *diag.Diagnostics) *kmipkit.Options {
	wrong := func(name, detail string) {
		diagnostics.AddAttributeError(path.Root(name), "The setting "+name+" is not valid", detail)
	}
	// What the configuration says, or else the environment.
	text := func(value types.String, variable string) string {
		if value.IsNull() {
			return os.Getenv(variable)
		}
		return value.ValueString()
	}
	options := &kmipkit.Options{
		Host:                     text(s.Host, "KMIP_HOST"),
		KeyPassphrase:            kmipkit.SecretText(text(s.KeyPassphrase, "KMIP_KEY_PASSPHRASE")),
		ServerName:               text(s.ServerName, "KMIP_SERVER_NAME"),
		Username:                 text(s.Username, "KMIP_USERNAME"),
		Password:                 kmipkit.SecretText(text(s.Password, "KMIP_PASSWORD")),
		InsecureSkipVerification: s.Insecure.ValueBool(),
		// An attribute that is not as KMIP defines it does not hide the
		// others: a resource reads the few it asks for.
		UnreadableAttributes: kmipkit.UnreadableAttributesKeep,
	}
	if options.Host == "" {
		wrong("host", "It is not set: give host, or the variable KMIP_HOST.")
	}

	isPEM := func(text string) bool { return strings.Contains(text, "-----BEGIN ") }
	if ca := text(s.CA, "KMIP_CA"); isPEM(ca) {
		options.CAPEM = []byte(ca)
	} else {
		options.CAFile = ca
	}
	cert, key := text(s.Cert, "KMIP_CERT"), text(s.Key, "KMIP_KEY")
	if (cert == "") != (key == "") {
		wrong("cert", "cert and key go together, and one of them is not set.")
	}
	// The library takes both from files or both from memory: if one of them is a
	// text, the file of the other is read here.
	texts := isPEM(cert) || isPEM(key)
	contents := func(name, said string) []byte {
		if isPEM(said) || said == "" {
			return []byte(said)
		}
		read, err := os.ReadFile(said)
		if err != nil {
			wrong(name, err.Error())
		}
		return read
	}
	if texts {
		options.CertificatePEM, options.KeyPEM = contents("cert", cert), contents("key", key)
	} else {
		options.CertificateFile, options.KeyFile = cert, key
	}

	switch transport := text(s.Transport, "KMIP_TRANSPORT"); transport {
	case "", "ttlv-tls":
	case "ttlv-https":
		options.HTTPS = true
	case "json-https":
		options.HTTPS, options.Encoding = true, kmipkit.EncodingJSON
	case "xml-https":
		options.HTTPS, options.Encoding = true, kmipkit.EncodingXML
	default:
		wrong("transport", fmt.Sprintf("%q is not one of ttlv-tls, ttlv-https, json-https, xml-https.", transport))
	}
	if options.HTTPS {
		options.Port = 9998
	}
	port := os.Getenv("KMIP_PORT")
	if !s.Port.IsNull() {
		port = strconv.Itoa(int(s.Port.ValueInt32()))
	}
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			wrong("port", fmt.Sprintf("%q is not a port number.", port))
		}
		options.Port = uint16(number)
	}

	if version := text(s.KMIPVersion, "KMIP_VERSION"); version != "" {
		for _, known := range []kmipkit.Version{kmipkit.Version20, kmipkit.Version21, kmipkit.Version30} {
			if known.String() == version {
				options.Versions = []kmipkit.Version{known}
			}
		}
		if options.Versions == nil {
			wrong("kmip_version", fmt.Sprintf("%q is not one of 2.0, 2.1, 3.0.", version))
		}
	}
	if !s.Timeout.IsNull() {
		timeout, err := time.ParseDuration(s.Timeout.ValueString())
		if err != nil || timeout <= 0 {
			wrong("timeout", fmt.Sprintf("%q is not a time such as 10s or 2m.", s.Timeout.ValueString()))
		}
		options.Timeout = timeout
	}

	if file := text(s.ProfileFile, "KMIP_PROFILE_FILE"); file != "" {
		if err := kmipkit.LoadProfileFile(file); err != nil {
			wrong("profile_file", explain(err))
		}
	}
	if named := text(s.Profile, "KMIP_PROFILE"); named != "" {
		cut := strings.LastIndex(named, " ")
		if cut < 0 {
			cut = len(named)
		}
		profile, err := kmipkit.FindProfile(named[:cut], strings.TrimSpace(named[cut:]))
		if err != nil {
			wrong("profile", explain(err))
		}
		options.Profile = profile
	}
	var vendors []string
	diagnostics.Append(s.Vendors.ElementsAs(ctx, &vendors, false)...)
	for _, named := range vendors {
		parts := product.FindStringSubmatch(named)
		if parts == nil {
			parts = make([]string, 5)
		}
		vendor := kmipkit.Vendor{Product: parts[1], Versioned: parts[2] != ""}
		for n, part := range []*uint16{&vendor.Major, &vendor.Minor, &vendor.Patch} {
			number, err := strconv.ParseUint("0"+parts[n+2], 10, 16)
			if err != nil {
				wrong("vendors", fmt.Sprintf("%q: %s is not a number of a version.", named, parts[n+2]))
			}
			*part = uint16(number)
		}
		if _, known := kmipkit.VendorProduct(vendor.Product); !known {
			wrong("vendors", fmt.Sprintf("%q is not a product KMIPKit has the names of: %s.",
				named, strings.Join(kmipkit.VendorProducts(), ", ")))
		}
		options.Vendors = append(options.Vendors, vendor)
	}
	return options
}
