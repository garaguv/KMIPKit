package provider

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int32planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// keyPair is the resource kmip_key_pair.
type keyPair struct{ base }

// keyPairModel has, in object, what is the private key's: id and state. The
// other three of object are of both keys.
type keyPairModel struct {
	object
	PrivateKeyName   types.String `tfsdk:"private_key_name"`
	PublicKeyName    types.String `tfsdk:"public_key_name"`
	Algorithm        types.String `tfsdk:"algorithm"`
	Length           types.Int32  `tfsdk:"length"`
	RecommendedCurve types.String `tfsdk:"recommended_curve"`
	PrivateKeyUsage  types.Set    `tfsdk:"private_key_usage"`
	PublicKeyUsage   types.Set    `tfsdk:"public_key_usage"`
	PublicKeyID      types.String `tfsdk:"public_key_id"`
	PublicKeyState   types.String `tfsdk:"public_key_state"`
}

// public is the object of the public key.
func (m *keyPairModel) public() object {
	public := m.object
	public.ID, public.State = m.PublicKeyID, m.PublicKeyState
	return public
}

func (r *keyPair) Metadata(_ context.Context, request resource.MetadataRequest, response *resource.MetadataResponse) {
	response.TypeName = request.ProviderTypeName + "_key_pair"
}

func (r *keyPair) Schema(_ context.Context, _ resource.SchemaRequest, response *resource.SchemaResponse) {
	response.Schema = schema.Schema{
		Description: "A private key and its public key, made by the server. The private key never leaves it, and neither key is in the state.",
		Attributes: attributes("the private key", map[string]schema.Attribute{
			"private_key_name": schema.StringAttribute{Required: true,
				Description: "The *Name* of the private key. Changed in place."},
			"public_key_name": schema.StringAttribute{Required: true,
				Description: "The *Name* of the public key: another one, since KMIP wants names to be unique. Changed in place."},
			"algorithm": schema.StringAttribute{Required: true,
				Validators:    []validator.String{known{kmipkit.TagCryptographicAlgorithm}},
				PlanModifiers: []planmodifier.String{replaced{}},
				Description:   "The *Cryptographic Algorithm* as KMIP names it, such as `RSA`, `EC`, `ML-DSA-65`. Changing it replaces the pair."},
			"length": schema.Int32Attribute{Optional: true, Computed: true,
				PlanModifiers: []planmodifier.Int32{int32planmodifier.UseStateForUnknown(), replaced{}},
				Description:   "The length in bits, such as `3072`. Leave it out where the algorithm or the curve already says it. Changing it replaces the pair."},
			"recommended_curve": schema.StringAttribute{Optional: true, Computed: true,
				Validators:    []validator.String{known{kmipkit.TagRecommendedCurve}},
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), replaced{}},
				Description:   "The *Recommended Curve* of an elliptic curve pair as KMIP names it, such as `P-256`. Changing it replaces the pair."},
			"private_key_usage": schema.SetAttribute{Required: true, ElementType: types.StringType,
				Validators:    []validator.Set{known{kmipkit.TagCryptographicUsageMask}},
				PlanModifiers: []planmodifier.Set{replaced{}},
				Description:   "What the private key may do, its *Cryptographic Usage Mask*, such as `Sign`. Changing it replaces the pair."},
			"public_key_usage": schema.SetAttribute{Required: true, ElementType: types.StringType,
				Validators:    []validator.Set{known{kmipkit.TagCryptographicUsageMask}},
				PlanModifiers: []planmodifier.Set{replaced{}},
				Description:   "What the public key may do, such as `Verify`. Changing it replaces the pair."},
			"public_key_id": schema.StringAttribute{Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				Description:   "The *Unique Identifier* of the public key."},
			"public_key_state": schema.StringAttribute{Computed: true,
				Description: "The *State* of the public key."},
		}),
	}
}

func (r *keyPair) Create(ctx context.Context, request resource.CreateRequest, response *resource.CreateResponse) {
	var plan keyPairModel
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	private := maskOf(ctx, plan.PrivateKeyUsage, &response.Diagnostics)
	public := maskOf(ctx, plan.PublicKeyUsage, &response.Diagnostics)
	custom := plan.custom(ctx, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	algorithm, _ := valueOf(kmipkit.TagCryptographicAlgorithm, plan.Algorithm.ValueString())
	common := kmipkit.NewAttributes().Add(kmipkit.Enumeration(kmipkit.TagCryptographicAlgorithm, algorithm))
	if length := plan.Length.ValueInt32(); length != 0 {
		common.AddInteger(kmipkit.TagCryptographicLength, length)
	}
	if curve, given := valueOf(kmipkit.TagRecommendedCurve, plan.RecommendedCurve.ValueString()); given {
		common.AddCryptographicDomainParameters(kmipkit.CryptographicDomainParameters{RecommendedCurve: kmipkit.RecommendedCurve(curve)})
	}
	for key, value := range custom {
		common.Add(customAttribute(key, value))
	}
	created, err := r.kms.CreateKeyPair(ctx, &kmipkit.CreateKeyPairRequest{
		CommonAttributes: common,
		PrivateKeyAttributes: kmipkit.NewAttributes().AddName(plan.PrivateKeyName.ValueString(), 0).
			AddMask(kmipkit.TagCryptographicUsageMask, uint32(private)),
		PublicKeyAttributes: kmipkit.NewAttributes().AddName(plan.PublicKeyName.ValueString(), 0).
			AddMask(kmipkit.TagCryptographicUsageMask, uint32(public)),
	})
	if err != nil {
		failMaking(&response.Diagnostics, "The key pair was not made", err)
		return
	}
	plan.ID = types.StringValue(created.PrivateKeyUniqueIdentifier.Text)
	plan.PublicKeyID = types.StringValue(created.PublicKeyUniqueIdentifier.Text)
	plan.State, plan.PublicKeyState = types.StringNull(), types.StringNull()
	length, curve := plan.Length, plan.RecommendedCurve
	plan.Length, plan.RecommendedCurve = settled(length, types.Int32Null()), settled(curve, types.StringNull())
	// In the state before anything else can fail: the keys are on the server.
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
	keep(ctx, response.Private, ofID, created.PrivateKeyUniqueIdentifier, &response.Diagnostics)
	keep(ctx, response.Private, ofPublicKeyID, created.PublicKeyUniqueIdentifier, &response.Diagnostics)
	if response.Diagnostics.HasError() {
		return
	}
	f, err := r.kms.settle(ctx, created.PrivateKeyUniqueIdentifier, plan.Activate.ValueBool())
	var g *facts
	if err == nil {
		g, err = r.kms.settle(ctx, created.PublicKeyUniqueIdentifier, plan.Activate.ValueBool())
	}
	if err != nil {
		fail(&response.Diagnostics, "The key pair was made, and could not be activated", err)
		return
	}
	plan.State, plan.PublicKeyState = stateName(f.state), stateName(g.state)
	plan.Length = settled(length, refreshLength(types.Int32Null(), f.length))
	plan.RecommendedCurve = settled(curve, refreshValue(types.StringNull(), kmipkit.TagRecommendedCurve, f.curve))
	asAsked("algorithm", plan.Algorithm, refreshValue(plan.Algorithm, kmipkit.TagCryptographicAlgorithm, f.algorithm), &response.Diagnostics)
	asAsked("length", length, refreshLength(plan.Length, f.length), &response.Diagnostics)
	asAsked("curve", curve, refreshValue(plan.RecommendedCurve, kmipkit.TagRecommendedCurve, f.curve), &response.Diagnostics)
	asAsked("usage of the private key", plan.PrivateKeyUsage, refreshUsage(plan.PrivateKeyUsage, f.usage), &response.Diagnostics)
	asAsked("usage of the public key", plan.PublicKeyUsage, refreshUsage(plan.PublicKeyUsage, g.usage), &response.Diagnostics)
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *keyPair) Read(ctx context.Context, request resource.ReadRequest, response *resource.ReadResponse) {
	var state keyPairModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	public := state.public()
	keys := slices.Collect(maps.Keys(public.custom(ctx, &response.Diagnostics)))
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	f := r.look(ctx, id, &state.object, &response.State, &response.Diagnostics)
	if f == nil {
		if response.State.Raw.IsNull() {
			response.Diagnostics.AddWarning("The private key "+shown(state.ID.ValueString())+" is not on the server",
				"The pair leaves the state, and its public key "+shown(public.ID.ValueString())+", if the server still has it, is no longer managed by Terraform.")
		}
		return
	}
	keep(ctx, response.Private, ofID, f.id, &response.Diagnostics)
	g, err := r.kms.read(ctx, kept(ctx, request.Private, ofPublicKeyID, public.ID, &response.Diagnostics), keys...)
	if err != nil {
		fail(&response.Diagnostics, "The public key "+shown(public.ID.ValueString())+" cannot be read", err)
		return
	}
	if g == nil {
		// The private key still signs or opens: not a reason to replace it.
		response.Diagnostics.AddWarning("The public key "+shown(public.ID.ValueString())+" is not on the server",
			"Its private key is, and stays in the state. To have a new pair, terraform apply -replace=ADDRESS.")
		state.PublicKeyState = types.StringValue(kmipkit.StateDestroyed.String())
	} else {
		keep(ctx, response.Private, ofPublicKeyID, g.id, &response.Diagnostics)
		state.PublicKeyState = stateName(g.state)
		warnUnread(public.ID.ValueString(), g, &response.Diagnostics)
		warnRevoked(public.ID.ValueString(), g, &response.Diagnostics)
		// The pair has its custom attributes when both keys do: what the public
		// one has changed or lost is a change to put back, too.
		custom := state.CustomAttributes.Elements()
		for key, value := range custom {
			has, ok := g.customValue(key)
			switch {
			case !ok:
				delete(custom, key)
			case value.Equal(public.CustomAttributes.Elements()[key]):
				custom[key] = types.StringValue(has)
			}
		}
		if len(keys) > 0 {
			state.CustomAttributes = types.MapValueMust(types.StringType, custom)
		}
		if f.state == kmipkit.StateActive && g.state == kmipkit.StatePreActive {
			// The pair is Active when both are: the next apply activates it.
			state.Activate = types.BoolValue(false)
		}
		state.PublicKeyName = refreshName(state.PublicKeyName, g)
		state.PublicKeyUsage = refreshUsage(state.PublicKeyUsage, g.usage)
	}
	state.PrivateKeyName = refreshName(state.PrivateKeyName, f)
	state.Algorithm = refreshValue(state.Algorithm, kmipkit.TagCryptographicAlgorithm, f.algorithm)
	state.Length = refreshLength(state.Length, f.length)
	state.RecommendedCurve = refreshValue(state.RecommendedCurve, kmipkit.TagRecommendedCurve, f.curve)
	state.PrivateKeyUsage = refreshUsage(state.PrivateKeyUsage, f.usage)
	response.Diagnostics.Append(response.State.Set(ctx, &state)...)
}

func (r *keyPair) Update(ctx context.Context, request resource.UpdateRequest, response *resource.UpdateResponse) {
	var state, plan keyPairModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	response.Diagnostics.Append(request.Plan.Get(ctx, &plan)...)
	if response.Diagnostics.HasError() {
		return
	}
	id := kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics)
	if !r.change(ctx, id, &state.object, &plan.object, state.PrivateKeyName, plan.PrivateKeyName, &response.Diagnostics) {
		return
	}
	if gone := kmipkit.StateDestroyed.String(); state.PublicKeyState.ValueString() == gone {
		plan.PublicKeyState = state.PublicKeyState
	} else {
		before, after := state.public(), plan.public()
		id := kept(ctx, request.Private, ofPublicKeyID, before.ID, &response.Diagnostics)
		if !r.change(ctx, id, &before, &after, state.PublicKeyName, plan.PublicKeyName, &response.Diagnostics) {
			return
		}
		plan.PublicKeyState = after.State
	}
	plan.Length, plan.RecommendedCurve = settled(plan.Length, state.Length), settled(plan.RecommendedCurve, state.RecommendedCurve)
	response.Diagnostics.Append(response.State.Set(ctx, &plan)...)
}

func (r *keyPair) Delete(ctx context.Context, request resource.DeleteRequest, response *resource.DeleteResponse) {
	var state keyPairModel
	response.Diagnostics.Append(request.State.Get(ctx, &state)...)
	public := state.public()
	// The public key first: if the other fails, the resource stays in the
	// state, which a refresh without its private key would take it from.
	r.remove(ctx, kept(ctx, request.Private, ofPublicKeyID, public.ID, &response.Diagnostics), &public, &response.Diagnostics)
	r.remove(ctx, kept(ctx, request.Private, ofID, state.ID, &response.Diagnostics), &state.object, &response.Diagnostics)
}

// ImportState takes the private key as the other resources take theirs, and
// finds the public one by its link; or both identifiers, PRIVATE,PUBLIC.
func (r *keyPair) ImportState(ctx context.Context, request resource.ImportStateRequest, response *resource.ImportStateResponse) {
	text, public := request.ID, ""
	if !strings.HasPrefix(text, "name=") {
		text, public, _ = strings.Cut(text, ",")
	}
	f := r.importNamed(ctx, text, response, kmipkit.ObjectTypePrivateKey)
	if f == nil {
		return
	}
	if public == "" && f.publicKey == "" {
		response.Diagnostics.AddError("The public key is not known",
			"The server does not say which it is (a link of the private key to it). Give both identifiers: PRIVATE,PUBLIC.")
		return
	}
	to, err := linked(f.publicKey, f.id), error(nil)
	if public != "" {
		to, err = r.importID(ctx, public, kmipkit.ObjectTypePublicKey)
	}
	if err == nil {
		_, err = r.importAs(ctx, to, ofPublicKeyID, response, kmipkit.ObjectTypePublicKey)
	}
	if err != nil {
		fail(&response.Diagnostics, "The public key cannot be imported", err)
	}
}

func (r *keyPair) ModifyPlan(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse) {
	warnOfDestroy(ctx, request, response, "algorithm", "length", "recommended_curve", "private_key_usage", "public_key_usage")
}
