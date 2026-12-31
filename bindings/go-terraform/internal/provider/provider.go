// Package provider is the Terraform provider kmip: the settings of the
// connection, the resources and the data source, over the Go binding.
package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// connections is how many connections the provider opens at most:
// Terraform's own default of operations at once (-parallelism).
const connections = 10

// kmipProvider is the provider.
type kmipProvider struct{ version string }

// New gives the function Terraform's server calls to make the provider.
func New(version string) func() provider.Provider {
	return func() provider.Provider { return &kmipProvider{version: version} }
}

func (p *kmipProvider) Metadata(_ context.Context, _ provider.MetadataRequest, response *provider.MetadataResponse) {
	response.TypeName = "kmip"
	response.Version = p.version
}

func (p *kmipProvider) Schema(_ context.Context, _ provider.SchemaRequest, response *provider.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "Manages the keys and secrets of any KMIP 2.0, 2.1 or 3.0 server.",
		Attributes: map[string]schema.Attribute{
			"host": schema.StringAttribute{Optional: true,
				Description: "The server. Required, here or in `KMIP_HOST`."},
			"port": schema.Int32Attribute{Optional: true,
				Description: "Its port. `KMIP_PORT`. Default: 5696, also over HTTPS, which Cosmian KMS has on 9998."},
			"ca": schema.StringAttribute{Optional: true,
				Description: "The CA certificates the server is verified with: a PEM file, or the PEM text itself. `KMIP_CA`. Without it, those `SSL_CERT_FILE` and `SSL_CERT_DIR` name: the provider has its own OpenSSL, which does not know where the system keeps its."},
			"cert": schema.StringAttribute{Optional: true,
				Description: "The client certificate, with `key`: a PEM file, or the PEM text itself. `KMIP_CERT`."},
			"key": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "The private key of the client certificate: a PEM file, or the PEM text itself. `KMIP_KEY`."},
			"key_passphrase": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "The passphrase of `key`, if it is encrypted. `KMIP_KEY_PASSPHRASE`."},
			"pkcs12": schema.StringAttribute{Optional: true,
				Description: "A PKCS#12 file with the client certificate and its key, instead of `cert` and `key`. `KMIP_PKCS12`."},
			"pkcs12_password": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "The password of the archive. `KMIP_PKCS12_PASSWORD`."},
			"server_name": schema.StringAttribute{Optional: true,
				Description: "The name the server's certificate is checked against, when it is not the host. `KMIP_SERVER_NAME`."},
			"minimum_tls_version": schema.StringAttribute{Optional: true,
				Description: "The oldest TLS accepted: `1.2` or `1.3`. `KMIP_MINIMUM_TLS_VERSION`. Default: `1.2`."},
			"maximum_tls_version": schema.StringAttribute{Optional: true,
				Description: "The newest TLS offered: `1.2` or `1.3`. `KMIP_MAXIMUM_TLS_VERSION`. Default: `1.3`."},
			"cipher_list": schema.StringAttribute{Optional: true,
				Description: "The cipher suites of TLS 1.2, as OpenSSL names them, separated by colons. `KMIP_CIPHER_LIST`. Default: OpenSSL's."},
			"cipher_suites": schema.StringAttribute{Optional: true,
				Description: "The cipher suites of TLS 1.3, separated by colons: `TLS_AES_256_GCM_SHA384`. `KMIP_CIPHER_SUITES`. Default: OpenSSL's."},
			"groups": schema.StringAttribute{Optional: true,
				Description: "The key exchange groups of TLS, separated by colons, the first preferred: `X25519MLKEM768:x25519`. `KMIP_GROUPS`. Default: OpenSSL's."},
			"signature_algorithms": schema.StringAttribute{Optional: true,
				Description: "The signature algorithms of the TLS handshake, separated by colons: `ecdsa_secp384r1_sha384`. `KMIP_SIGNATURE_ALGORITHMS`. Default: OpenSSL's."},
			"crl_file": schema.StringAttribute{Optional: true,
				Description: "A PEM file with the revocation lists that the server's certificate and its chain are looked for in: that of every authority of the chain. `KMIP_CRL_FILE`. Default: nothing is checked."},
			"allow_common_name": schema.BoolAttribute{Optional: true,
				Description: "Takes the certificate of the server by its Common Name, if it has no host name in its Subject Alternative Name. Default: `false`, the name is looked for only there."},
			"require_subject_alt_name": schema.BoolAttribute{Optional: true,
				Description: "Gone from 2.0.0 on, and refused: it is what is always done."},
			"disable_tls_session_reuse": schema.BoolAttribute{Optional: true,
				Description: "Makes a whole TLS handshake for every connection. Default: `false`, a later connection offers the TLS session of an earlier one."},
			"kmip_version": schema.StringAttribute{Optional: true,
				Description: "`2.0`, `2.1` or `3.0`. `KMIP_VERSION`. Default: agreed with the server."},
			"profile": schema.StringAttribute{Optional: true,
				Description: "The server's profile, product and version: `Cosmian KMS 5.30.0`. `KMIP_PROFILE`. Default: standard KMIP."},
			"profile_file": schema.StringAttribute{Optional: true,
				Description: "A profile file to load first; `profile` then names it. `KMIP_PROFILE_FILE`."},
			"vendors": schema.ListAttribute{Optional: true, ElementType: types.StringType,
				Description: "The products the server is, whose names KMIPKit then knows, each with its version or without it: `Cosmian KMS 5.30.0`. A profile already says its own."},
			"transport": schema.StringAttribute{Optional: true,
				Description: "`ttlv-tls`, `ttlv-https`, `json-https` or `xml-https`. `KMIP_TRANSPORT`. Default: `ttlv-tls`."},
			"https_path": schema.StringAttribute{Optional: true,
				Description: "The path of the requests over HTTPS. `KMIP_HTTPS_PATH`. Default: `/kmip`."},
			"timeout": schema.StringAttribute{Optional: true,
				Description: "The longest that connecting, a read or a write may take, as `10s` or `2m`. `KMIP_TIMEOUT`, in seconds. Default: 30 seconds."},
			"connect_timeout": schema.StringAttribute{Optional: true,
				Description: "The longest that connecting may take. `KMIP_CONNECT_TIMEOUT`, in seconds. Default: that of `timeout`."},
			"exchange_timeout": schema.StringAttribute{Optional: true,
				Description: "The longest that a request and its whole answer may take. `KMIP_EXCHANGE_TIMEOUT`, in seconds. Default: 2 minutes."},
			"connection": schema.StringAttribute{Optional: true,
				Description: "`persistent`, or `per-request` for a server that closes the connection after its answer. `KMIP_CONNECTION`. Default: `persistent`."},
			"username": schema.StringAttribute{Optional: true,
				Description: "A user name sent with every request. `KMIP_USERNAME`."},
			"password": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "Its password. `KMIP_PASSWORD`."},
			"device_serial_number": schema.StringAttribute{Optional: true,
				Description: "The serial number of a Device credential, sent with every request to a server that knows its clients by it. Any attribute of the device sends it. `KMIP_DEVICE_SERIAL_NUMBER`."},
			"device_password": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "The password of the device. `KMIP_DEVICE_PASSWORD`."},
			"device_identifier": schema.StringAttribute{Optional: true,
				Description: "The device identifier. `KMIP_DEVICE_IDENTIFIER`."},
			"network_identifier": schema.StringAttribute{Optional: true,
				Description: "The network identifier of the device. `KMIP_NETWORK_IDENTIFIER`."},
			"machine_identifier": schema.StringAttribute{Optional: true,
				Description: "The machine identifier of the device. `KMIP_MACHINE_IDENTIFIER`."},
			"media_identifier": schema.StringAttribute{Optional: true,
				Description: "The media identifier of the device. `KMIP_MEDIA_IDENTIFIER`."},
			"insecure": schema.BoolAttribute{Optional: true,
				Description: "Do not verify the server's certificate: whoever answers gets your credentials and your secrets. For tests only. Default: `false`."},
		},
	}
}

// Configure reads the settings; nothing connects until a resource needs it.
func (p *kmipProvider) Configure(ctx context.Context, request provider.ConfigureRequest, response *provider.ConfigureResponse) {
	var values map[string]tftypes.Value
	if err := request.Config.Raw.As(&values); err != nil {
		response.Diagnostics.AddError("The settings of the provider cannot be read", err.Error())
		return
	}
	for name, value := range values {
		if !value.IsFullyKnown() {
			response.Diagnostics.AddAttributeError(path.Root(name), "A setting of the connection is not known yet",
				"It comes from something this run has still to make. Make that first (terraform apply -target=...), or give the value itself.")
		}
	}
	if response.Diagnostics.HasError() {
		return
	}
	var told settings
	response.Diagnostics.Append(request.Config.Get(ctx, &told)...)
	if response.Diagnostics.HasError() {
		return
	}
	options := told.options(ctx, &response.Diagnostics)
	// The pool has a copy of its own. The texts of Terraform cannot be erased;
	// the bytes read from the files (the key, the PKCS#12 archive) can.
	defer options.KeyPEM.Wipe()
	defer options.PKCS12.Wipe()
	if response.Diagnostics.HasError() {
		return
	}
	pool, err := kmipkit.NewPool(options, connections)
	if err != nil {
		fail(&response.Diagnostics, "The settings of the connection are not valid", err)
		return
	}
	kms := &server{pool}
	response.ResourceData, response.DataSourceData = kms, kms
}

func (p *kmipProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		func() resource.Resource { return &symmetricKey{} },
		func() resource.Resource { return &keyPair{} },
		func() resource.Resource { return &secretData{} },
	}
}

func (p *kmipProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{func() datasource.DataSource { return &objectData{} }}
}
