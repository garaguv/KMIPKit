package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// symmetricKey is the resource kmip_symmetric_key.
type symmetricKey struct{ base }

type symmetricKeyModel struct {
	object
	Name      types.String `tfsdk:"name"`
	Algorithm types.String `tfsdk:"algorithm"`
	Length    types.Int32  `tfsdk:"length"`
	Usage     types.Set    `tfsdk:"usage"`
}

func (r *symmetricKey) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_symmetric_key"
}

func (r *symmetricKey) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "A symmetric key the server makes. The key itself never leaves the server, and is not in the state.",
		Attributes: attributes("the key", map[string]schema.Attribute{
			"name": schema.StringAttribute{Required: true,
				Description: "Its *Name*. Changed in place."},
			"algorithm": schema.StringAttribute{Required: true,
				Validators:    []validator.String{known{kmipkit.TagCryptographicAlgorithm}},
				PlanModifiers: []planmodifier.String{replaced{}},
				Description:   "Its *Cryptographic Algorithm* as KMIP names it, such as `AES`. Changing it replaces the key."},
			"length": schema.Int32Attribute{Required: true,
				PlanModifiers: []planmodifier.Int32{replaced{}},
				Description:   "Its length in bits, such as `256`. Changing it replaces the key."},
			"usage": schema.SetAttribute{Required: true, ElementType: types.StringType,
				Validators:    []validator.Set{known{kmipkit.TagCryptographicUsageMask}},
				PlanModifiers: []planmodifier.Set{replaced{}},
				Description:   "What the key may do, its *Cryptographic Usage Mask*: names as KMIP writes them, such as `Encrypt`, `Decrypt`, `Wrap Key`, `Unwrap Key`. Changing it replaces the key: KMIP does not let a client change it."},
		}),
	}
}

func (r *symmetricKey) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan symmetricKeyModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	usage := maskOf(ctx, plan.Usage, &response.Diagnostics)
	custom := plan.custom(ctx, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	algorithm, _ := valueOf(kmipkit.TagCryptographicAlgorithm, plan.Algorithm.ValueString())
	options := []kmipkit.CreateOption{
		kmipkit.WithAttribute(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, kmipkit.CryptographicAlgorithm(algorithm))),
		kmipkit.WithAttribute(kmipkit.Integer(kmipkit.TagCryptographicLength, plan.Length.ValueInt32())),
		kmipkit.WithUsage(usage), kmipkit.WithName(plan.Name.ValueString()),
	}
	for key, value := range custom {
		options = append(options, kmipkit.WithAttribute(customAttribute(key, value)))
	}
	created, err := r.kms.Create(ctx, kmipkit.NewCreateRequest(kmipkit.ObjectTypeSymmetricKey, options...))
	if err != nil {
		failMaking(&response.Diagnostics, "The key was not made", err)
		return
	}
	plan.ID = types.StringValue(created.UniqueIdentifier.Text)
	plan.State = types.StringNull()
	// In the state before anything else can fail: the key is on the server.
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
	keep(ctx, response.Private, ofID, created.UniqueIdentifier, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	f, err := r.kms.settle(ctx, created.UniqueIdentifier, plan.Activate.ValueBool())
	if err != nil {
		fail(&response.Diagnostics, "The key was made, and could not be activated", err)
		return
	}
	plan.State = stateName(f.state)
	asAsked("algorithm", plan.Algorithm, refreshValue(plan.Algorithm, kmipkit.TagCryptographicAlgorithm, f.algorithm), &response.Diagnostics)
	asAsked("length", plan.Length, refreshLength(plan.Length, f.length), &response.Diagnostics)
	asAsked("usage", plan.Usage, refreshUsage(plan.Usage, f.usage), &response.Diagnostics)
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *symmetricKey) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state symmetricKeyModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	f := r.look(ctx, id, &state.object, &response.State, &response.Diagnostics)
	if f == nil {
		return
	}
	keep(ctx, response.Private, ofID, f.id, &response.Diagnostics)
	state.Name = refreshName(state.Name, f)
	state.Algorithm = refreshValue(state.Algorithm, kmipkit.TagCryptographicAlgorithm, f.algorithm)
	state.Length = refreshLength(state.Length, f.length)
	state.Usage = refreshUsage(state.Usage, f.usage)
	response.Diagnostics.Append(response.State.Set(ctx, &state)...)
}

func (r *symmetricKey) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var state, plan symmetricKeyModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	if r.change(ctx, id, &state.object, &plan.object, state.Name, plan.Name, &response.Diagnostics) {
		response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
	}
}

func (r *symmetricKey) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state symmetricKeyModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	r.remove(ctx, id, &state.object, &response.Diagnostics)
}

func (r *symmetricKey) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	r.importNamed(ctx, request.ID, response, kmipkit.ObjectTypeSymmetricKey)
}

func (r *symmetricKey) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	warnOfDestroy(ctx, request, response, "algorithm", "length", "usage")
}
