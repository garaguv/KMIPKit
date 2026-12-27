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
			"server_name": schema.StringAttribute{Optional: true,
				Description: "The name the server's certificate is checked against, when it is not the host. `KMIP_SERVER_NAME`."},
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
			"timeout": schema.StringAttribute{Optional: true,
				Description: "How long to wait for the server each time, as `10s` or `2m`. Default: 30 seconds."},
			"username": schema.StringAttribute{Optional: true,
				Description: "A user name sent with every request. `KMIP_USERNAME`."},
			"password": schema.StringAttribute{Optional: true, Sensitive: true,
				Description: "Its password. `KMIP_PASSWORD`."},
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
	// The pool has a copy of its own. The texts of Terraform cannot be erased.
	defer options.KeyPEM.Wipe()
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
