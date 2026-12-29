package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// objectData is the data source kmip_object.
type objectData struct{ kms *server }

type objectDataModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	ObjectType types.String `tfsdk:"object_type"`
	State      types.String `tfsdk:"state"`
	Algorithm  types.String `tfsdk:"algorithm"`
	Length     types.Int32  `tfsdk:"length"`
	Usage      types.Set    `tfsdk:"usage"`
}

func (d *objectData) Metadata(_ context.Context, request datasource.MetadataRequest, response *datasource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_object"
}

func (d *objectData) Schema(_ context.Context, _ datasource.SchemaRequest, response *datasource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "An object the server already has, found by its identifier or by its name: its attributes, never the key.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Optional: true, Computed: true,
				Description: "Its *Unique Identifier*. Give this or `name`."},
			"name": schema.StringAttribute{Optional: true, Computed: true,
				Description: "Its *Name*. Exactly one object must have it: none, or more than one, is an error."},
			"object_type": schema.StringAttribute{Optional: true, Computed: true,
				Validators:  []validator.String{known{kmipkit.TagObjectType}},
				Description: "Its *Object Type* as KMIP names it, such as `Symmetric Key` or `Public Key`. Given, only an object of that type is found."},
			"state": schema.StringAttribute{Computed: true,
				Description: "Its *State*: `Active`, `Pre-Active`, `Deactivated`, `Compromised`. A destroyed object is not found."},
			"algorithm": schema.StringAttribute{Computed: true,
				Description: "Its *Cryptographic Algorithm*, if it has one."},
			"length": schema.Int32Attribute{Computed: true,
				Description: "Its length in bits, if it has one."},
			"usage": schema.SetAttribute{Computed: true, ElementType: types.StringType,
				Description: "What it may do, its *Cryptographic Usage Mask*."},
		},
	}
}

func (d *objectData) Configure(_ context.Context, request datasource.ConfigureRequest, _ *datasource.ConfigureResponse) {
	if kms, ok := request.ProviderData.(*server); ok {
		d.kms = kms
	}
}

func (d *objectData) ValidateConfig(ctx context.Context, request datasource.ValidateConfigRequest, response *datasource.ValidateConfigResponse) {
	var told objectDataModel
	response.Diagnostics.Append(request.Config.Get(ctx, &told)...)
	if !told.ID.IsUnknown() && !told.Name.IsUnknown() && told.ID.IsNull() == told.Name.IsNull() {
		response.Diagnostics.AddError("Which object it is", "Give id or name, one of the two.")
	}
}

func (d *objectData) Read(ctx context.Context, request datasource.ReadRequest, response *datasource.ReadResponse) {
	var told objectDataModel
	response.Diagnostics.Append(request.Config.Get(ctx, &told)...)
	if response.Diagnostics.HasError() {
		return
	}
	number, _ := valueOf(kmipkit.TagObjectType, told.ObjectType.ValueString())
	objectType := kmipkit.ObjectType(number)
	id := kmipkit.TextID(told.ID.ValueString())
	if told.ID.IsNull() {
		found, err := d.kms.one(ctx, told.Name.ValueString(), objectType)
		if err != nil {
			fail(&response.Diagnostics, "The object was not found", err)
			return
		}
		id, told.ID = found, types.StringValue(found.Text)
	}
	f, err := d.kms.read(ctx, id)
	if err != nil {
		fail(&response.Diagnostics, "The object "+shown(id.Text)+" cannot be read", err)
		return
	}
	if f == nil || (objectType != 0 && f.objectType != 0 && f.objectType != objectType) {
		what := "object"
		if objectType != 0 {
			what = objectType.String()
		}
		response.Diagnostics.AddError("The object was not found", "The server has no "+what+" "+shown(id.Text)+".")
		return
	}
	told.Name = refreshName(told.Name, f)
	told.ObjectType = refreshValue(told.ObjectType, kmipkit.TagObjectType, uint32(f.objectType))
	told.State = stateName(f.state)
	warnUnread(id.Text, f, &response.Diagnostics)
	told.Algorithm = refreshValue(types.StringNull(), kmipkit.TagCryptographicAlgorithm, f.algorithm)
	told.Length = refreshLength(types.Int32Null(), f.length)
	told.Usage = refreshUsage(types.SetNull(types.StringType), f.usage)
	response.Diagnostics.Append(response.State.Set(ctx, &told)...)
}
