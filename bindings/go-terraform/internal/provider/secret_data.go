package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// secretData is the resource kmip_secret_data.
type secretData struct{ base }

type secretDataModel struct {
	object
	Name           types.String `tfsdk:"name"`
	Type           types.String `tfsdk:"type"`
	ValueWO        types.String `tfsdk:"value_wo"`
	ValueWOVersion types.Int32  `tfsdk:"value_wo_version"`
	Usage          types.Set    `tfsdk:"usage"`
}

func (r *secretData) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_secret_data"
}

func (r *secretData) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "A secret of yours kept on the server, such as a password: *Secret Data*. Its value is sent to the server and is neither in the plan nor in the state. Needs Terraform or OpenTofu 1.11.1, for its write-only argument.",
		Attributes: attributes("the object", map[string]schema.Attribute{
			"name": schema.StringAttribute{Required: true,
				Description: "Its *Name*. Changed in place."},
			"type": schema.StringAttribute{Optional: true, Computed: true,
				Default:       stringdefault.StaticString(kmipkit.SecretDataTypePassword.String()),
				Validators:    []validator.String{known{kmipkit.TagSecretDataType}},
				PlanModifiers: []planmodifier.String{replaced{}},
				Description:   "Its *Secret Data Type*: `Password` or `Seed`. Default: `Password`. The server does not say it when it is asked for the attributes, so a change outside Terraform is not seen. Changing it replaces the object."},
			"value_wo": schema.StringAttribute{Required: true, Sensitive: true, WriteOnly: true,
				Description: "The secret, as text. Write-only: Terraform keeps it nowhere, and so cannot see that it changed: say it with `value_wo_version`."},
			"value_wo_version": schema.Int32Attribute{Required: true,
				PlanModifiers: []planmodifier.Int32{replaced{}},
				Description:   "A number of yours for the value: change it when `value_wo` changes, and the object is replaced by one with the new value."},
			"usage": schema.SetAttribute{Optional: true, Computed: true, ElementType: types.StringType,
				Validators:    []validator.Set{known{kmipkit.TagCryptographicUsageMask}},
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown(), replaced{}},
				Description:   "What the secret may do, its *Cryptographic Usage Mask*, such as `Derive Key`. Default: what the server gives it. Changing it replaces the object."},
		}),
	}
}

func (r *secretData) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan secretDataModel
	var value types.String
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	// A write-only value is in the configuration and nowhere else.
	response.Diagnostics.Append(request.Config.GetAttribute(ctx, path.Root("value_wo"), &value)...)
	usage := maskOf(ctx, plan.Usage, &response.Diagnostics)
	custom := plan.custom(ctx, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	if value.ValueString() == "" {
		response.Diagnostics.AddAttributeError(path.Root("value_wo"), "The secret is empty", "There is nothing to register.")
		return
	}
	options := []kmipkit.RegisterOption{kmipkit.WithName(plan.Name.ValueString())}
	if usage != 0 {
		options = append(options, kmipkit.WithUsage(usage))
	}
	for key, value := range custom {
		options = append(options, kmipkit.WithAttribute(customAttribute(key, value)))
	}
	kind, _ := valueOf(kmipkit.TagSecretDataType, plan.Type.ValueString())
	material := kmipkit.Secret(value.ValueString())
	secret := kmipkit.SecretData{
		SecretDataType: kmipkit.SecretDataType(kind),
		KeyBlock:       kmipkit.KeyBlock{KeyFormatType: kmipkit.KeyFormatTypeOpaque, KeyMaterial: material},
	}
	registration := kmipkit.NewRegisterRequest(secret, options...)
	registered, err := r.kms.Register(ctx, registration)
	material.Wipe()
	registration.Object.Wipe()
	if err != nil {
		failMaking(&response.Diagnostics, "The secret was not registered", err)
		return
	}
	plan.ID = types.StringValue(registered.UniqueIdentifier.Text)
	plan.State = types.StringNull()
	asked := plan.Usage
	plan.Usage = settled(asked, types.SetNull(types.StringType))
	// In the state before anything else can fail: the secret is on the server.
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
	keep(ctx, response.Private, ofID, registered.UniqueIdentifier, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	f, err := r.kms.settle(ctx, registered.UniqueIdentifier, plan.Activate.ValueBool())
	if err != nil {
		fail(&response.Diagnostics, "The secret was registered, and could not be activated", err)
		return
	}
	plan.State = stateName(f.state)
	got := refreshUsage(plan.Usage, f.usage)
	asAsked("usage", asked, got, &response.Diagnostics)
	plan.Usage = settled(asked, got)
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *secretData) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state secretDataModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	f := r.look(ctx, id, &state.object, &response.State, &response.Diagnostics)
	if f == nil {
		return
	}
	keep(ctx, response.Private, ofID, f.id, &response.Diagnostics)
	state.Name = refreshName(state.Name, f)
	state.Usage = refreshUsage(state.Usage, f.usage)
	response.Diagnostics.Append(response.State.Set(ctx, &state)...)
}

func (r *secretData) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var state, plan secretDataModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	if r.change(ctx, id, &state.object, &plan.object, state.Name, plan.Name, &response.Diagnostics) {
		plan.Usage = settled(plan.Usage, state.Usage)
		response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
	}
}

func (r *secretData) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state secretDataModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	r.remove(ctx, id, &state.object, &response.Diagnostics)
}

func (r *secretData) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	r.importNamed(ctx, request.ID, response, kmipkit.ObjectTypeSecretData)
}

func (r *secretData) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	warnOfDestroy(ctx, request, response, "type", "value_wo_version", "usage")
}
