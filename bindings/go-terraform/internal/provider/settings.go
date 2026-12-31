package provider

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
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
	PKCS12        types.String `tfsdk:"pkcs12"`
	PKCS12Secret  types.String `tfsdk:"pkcs12_password"`
	ServerName    types.String `tfsdk:"server_name"`
	MinimumTLS    types.String `tfsdk:"minimum_tls_version"`
	MaximumTLS    types.String `tfsdk:"maximum_tls_version"`
	CipherList    types.String `tfsdk:"cipher_list"`
	CipherSuites  types.String `tfsdk:"cipher_suites"`
	Groups        types.String `tfsdk:"groups"`
	Signatures    types.String `tfsdk:"signature_algorithms"`
	CRLFile       types.String `tfsdk:"crl_file"`
	CommonName    types.Bool   `tfsdk:"allow_common_name"`
	AltNameOnly   types.Bool   `tfsdk:"require_subject_alt_name"`
	WholeTLS      types.Bool   `tfsdk:"disable_tls_session_reuse"`
	KMIPVersion   types.String `tfsdk:"kmip_version"`
	Profile       types.String `tfsdk:"profile"`
	ProfileFile   types.String `tfsdk:"profile_file"`
	Vendors       types.List   `tfsdk:"vendors"`
	Transport     types.String `tfsdk:"transport"`
	HTTPSPath     types.String `tfsdk:"https_path"`
	Timeout       types.String `tfsdk:"timeout"`
	Connect       types.String `tfsdk:"connect_timeout"`
	Exchange      types.String `tfsdk:"exchange_timeout"`
	Connection    types.String `tfsdk:"connection"`
	Username      types.String `tfsdk:"username"`
	Password      types.String `tfsdk:"password"`
	DeviceSerial  types.String `tfsdk:"device_serial_number"`
	DeviceSecret  types.String `tfsdk:"device_password"`
	Device        types.String `tfsdk:"device_identifier"`
	Network       types.String `tfsdk:"network_identifier"`
	Machine       types.String `tfsdk:"machine_identifier"`
	Media         types.String `tfsdk:"media_identifier"`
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
		CipherList:               text(s.CipherList, "KMIP_CIPHER_LIST"),
		CipherSuites:             text(s.CipherSuites, "KMIP_CIPHER_SUITES"),
		Groups:                   text(s.Groups, "KMIP_GROUPS"),
		SignatureAlgorithms:      text(s.Signatures, "KMIP_SIGNATURE_ALGORITHMS"),
		CRLFile:                  text(s.CRLFile, "KMIP_CRL_FILE"),
		Username:                 text(s.Username, "KMIP_USERNAME"),
		Password:                 kmipkit.SecretText(text(s.Password, "KMIP_PASSWORD")),
		InsecureSkipVerification: s.Insecure.ValueBool(),
		AllowCommonName:          s.CommonName.ValueBool(),
		DisableTLSSessionReuse:   s.WholeTLS.ValueBool(),
		// An attribute that is not as KMIP defines it does not hide the
		// others: a resource reads the few it asks for.
		UnreadableAttributes: kmipkit.UnreadableAttributesKeep,
	}
	if !s.AltNameOnly.IsNull() {
		wrong("require_subject_alt_name", "It is what is always done from 2.0.0 on: take it out; for a certificate with only a Common Name, allow_common_name = true.")
	}
	if options.Host == "" {
		wrong("host", "It is not set: give host, or the variable KMIP_HOST.")
	}

	tls := func(name, version string) kmipkit.TLSVersion {
		switch version {
		case "1.2":
			return kmipkit.TLS12
		case "1.3":
			return kmipkit.TLS13
		case "":
		default:
			wrong(name, fmt.Sprintf("%q is not one of 1.2, 1.3.", version))
		}
		return 0
	}
	options.MinimumTLSVersion = tls("minimum_tls_version", text(s.MinimumTLS, "KMIP_MINIMUM_TLS_VERSION"))
	options.MaximumTLSVersion = tls("maximum_tls_version", text(s.MaximumTLS, "KMIP_MAXIMUM_TLS_VERSION"))
	isPEM := func(text string) bool { return strings.Contains(text, "-----BEGIN ") }
	if ca := text(s.CA, "KMIP_CA"); isPEM(ca) {
		options.CAPEM = []byte(ca)
	} else {
		options.CAFile = ca
	}
	// Before the key is given: one in a device would be logged in to twice.
	// Connecting says what is wrong with it.
	if err := options.CheckTLS(); err != nil {
		var failure *kmipkit.Error
		if errors.As(err, &failure) && failure.Values.Setting != "" {
			name := failure.Values.Setting
			if name == "ca_file" || name == "ca_pem" {
				name = "ca"
			}
			wrong(name, err.Error())
		} else {
			diagnostics.AddError("The settings of TLS cannot be checked", err.Error())
		}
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
		var why *fs.PathError
		if name == "key" && errors.As(err, &why) {
			// Without what was said: it may be the key itself, in another form.
			wrong(name, "It is neither PEM text nor a file that can be read: "+why.Err.Error()+".")
		} else if err != nil {
			wrong(name, err.Error())
		}
		return read
	}
	if texts {
		options.CertificatePEM, options.KeyPEM = contents("cert", cert), contents("key", key)
	} else {
		// The library would say the name of a file it cannot read.
		clear(contents("key", key))
		options.CertificateFile, options.KeyFile = cert, key
	}

	if file := text(s.PKCS12, "KMIP_PKCS12"); file != "" {
		if cert+key != "" {
			wrong("pkcs12", "It has the certificate and the key: it goes without cert and key.")
		}
		archive, err := os.ReadFile(file)
		if err != nil {
			wrong("pkcs12", err.Error())
		}
		options.PKCS12 = archive
		options.PKCS12Password = kmipkit.SecretText(text(s.PKCS12Secret, "KMIP_PKCS12_PASSWORD"))
	} else if !s.PKCS12Secret.IsNull() {
		wrong("pkcs12_password", "It needs pkcs12, the archive it opens.")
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
	if path := text(s.HTTPSPath, "KMIP_HTTPS_PATH"); path != "" {
		if !options.HTTPS {
			wrong("https_path", "It needs transport to be one of ttlv-https, json-https, xml-https.")
		} else if !strings.HasPrefix(path, "/") {
			wrong("https_path", "It has to begin with /.")
		}
		options.HTTPSPath = path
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
				options.Version = known
			}
		}
		if options.Version == 0 {
			wrong("kmip_version", fmt.Sprintf("%q is not one of 2.0, 2.1, 3.0.", version))
		}
	}
	limit := func(name string, value types.String, variable string) time.Duration {
		said := value.ValueString()
		if value.IsNull() {
			if said = os.Getenv(variable); said == "" {
				return 0
			}
			said += "s" // The variable is the command line's, in seconds.
		}
		limit, err := time.ParseDuration(said)
		if err != nil || limit <= 0 {
			wrong(name, fmt.Sprintf("%q is not a time such as 10s or 2m (%s has a number of seconds).", said, variable))
		}
		return limit
	}
	options.Timeout = limit("timeout", s.Timeout, "KMIP_TIMEOUT")
	options.ConnectTimeout = limit("connect_timeout", s.Connect, "KMIP_CONNECT_TIMEOUT")
	options.ExchangeTimeout = limit("exchange_timeout", s.Exchange, "KMIP_EXCHANGE_TIMEOUT")
	switch connection := text(s.Connection, "KMIP_CONNECTION"); connection {
	case "", "persistent":
	case "per-request":
		options.Connection = kmipkit.ConnectionPerRequest
	default:
		wrong("connection", fmt.Sprintf("%q is not one of persistent, per-request.", connection))
	}

	var device []*kmipkit.Item
	for _, field := range []struct {
		tag      kmipkit.Tag
		value    types.String
		variable string
	}{
		{kmipkit.TagDeviceSerialNumber, s.DeviceSerial, "KMIP_DEVICE_SERIAL_NUMBER"},
		{kmipkit.TagPassword, s.DeviceSecret, "KMIP_DEVICE_PASSWORD"},
		{kmipkit.TagDeviceIdentifier, s.Device, "KMIP_DEVICE_IDENTIFIER"},
		{kmipkit.TagNetworkIdentifier, s.Network, "KMIP_NETWORK_IDENTIFIER"},
		{kmipkit.TagMachineIdentifier, s.Machine, "KMIP_MACHINE_IDENTIFIER"},
		{kmipkit.TagMediaIdentifier, s.Media, "KMIP_MEDIA_IDENTIFIER"},
	} {
		if said := text(field.value, field.variable); said != "" {
			device = append(device, kmipkit.Text(field.tag, said))
		}
	}
	switch {
	case len(device) == 1 && device[0].Tag == kmipkit.TagPassword:
		if !s.DeviceSecret.IsNull() {
			wrong("device_password", "It needs device_serial_number or another attribute of the device.")
		}
	case device != nil:
		options.Credentials = []*kmipkit.Item{kmipkit.Structure(kmipkit.TagCredential,
			kmipkit.Enumeration(kmipkit.TagCredentialType, kmipkit.CredentialTypeDevice),
			kmipkit.Structure(kmipkit.TagCredentialValue, device...))}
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
