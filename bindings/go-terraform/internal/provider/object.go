package provider

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// What the three resources have in common.

// object is the part of the state every resource has.
type object struct {
	ID               types.String `tfsdk:"id"`
	Activate         types.Bool   `tfsdk:"activate"`
	State            types.String `tfsdk:"state"`
	CustomAttributes types.Map    `tfsdk:"custom_attributes"`
	SkipDestroy      types.Bool   `tfsdk:"skip_destroy"`
}

// attributes is own with the attributes every resource has; id is what the
// identifier is of.
func attributes(id string, own map[string]schema.Attribute) map[string]schema.Attribute {
	maps.Copy(own, map[string]schema.Attribute{
		"id": schema.StringAttribute{Computed: true,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			Description:   "The *Unique Identifier* of " + id + "."},
		"activate": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true),
			Description: "Make the object *Active*, so that it can be used. With `false` Terraform leaves its state alone: a new object is *Pre-Active* unless the server says otherwise. An object that is Active stays so when this changes to `false`: KMIP has no way back. Default: `true`."},
		"state": schema.StringAttribute{Computed: true,
			Description: "The *State* of the object as KMIP names it: `Active`, `Pre-Active`, `Deactivated`, `Compromised`."},
		"custom_attributes": schema.MapAttribute{Optional: true, ElementType: types.StringType,
			Validators:  []validator.Map{customKeys{}},
			Description: "Attributes of your own, text by name. The key `name` is the attribute of the client's vendor `x`, as KMIP keeps for custom attributes; `vendor:name` is that of another vendor. Those the object has and this does not name are left alone."},
		"skip_destroy": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
			Description: "Leave the object on the server when Terraform destroys or replaces the resource, and only forget it. Apply it before the destroy: what counts is the value in the state. Default: `false`: the object is revoked and destroyed, **which cannot be undone**."},
	})
	return own
}

// private is what the provider keeps in the state of a resource and nobody
// sees: which of its identifiers are a Reference of KMIP 3.0, by their
// attribute. A server that names its objects so takes nothing else back. With
// nothing said an identifier is one as text, as in the states of 1.5.1.
type private interface {
	GetKey(ctx context.Context, key string) ([]byte, diag.Diagnostics)
	SetKey(ctx context.Context, key string, value []byte) diag.Diagnostics
}

const (
	ofID          = "id"
	ofPublicKeyID = "public_key_id"
	reference     = `"Reference"`
)

// keep keeps the kind of the identifier that the attribute has as text.
func keep(ctx context.Context, state private, attribute string, id kmipkit.ID, diagnostics *diag.Diagnostics) {
	if err := ofObject(id); err != nil {
		diagnostics.AddError("The object has no identifier", err.Error())
	}
	if id.Kind == kmipkit.IDReference {
		diagnostics.Append(state.SetKey(ctx, attribute, []byte(reference))...)
	}
}

// kept is the identifier that the attribute has as text.
func kept(ctx context.Context, state private, attribute string, id types.String, diagnostics *diag.Diagnostics) kmipkit.ID {
	kind, problems := state.GetKey(ctx, attribute)
	diagnostics.Append(problems...)
	if string(kind) == reference {
		return kmipkit.ReferenceID(id.ValueString())
	}
	return kmipkit.TextID(id.ValueString())
}

// customKeys accepts only keys that name an attribute, and each only once.
type customKeys struct{}

func (customKeys) Description(context.Context) string {
	return "each key is the name of an attribute, or vendor:name"
}

func (c customKeys) MarkdownDescription(ctx context.Context) string { return c.Description(ctx) }

func (customKeys) ValidateMap(_ context.Context, request validator.MapRequest, response *validator.MapResponse) {
	named := map[string]string{}
	for _, key := range slices.Sorted(maps.Keys(request.ConfigValue.Elements())) {
		vendor, name := customName(key)
		if vendor == "" || name == "" {
			response.Diagnostics.AddAttributeError(request.Path, "Not the name of an attribute",
				fmt.Sprintf("%q is not one: write name, or vendor:name.", key))
			continue
		}
		if before, twice := named[vendor+":"+name]; twice {
			response.Diagnostics.AddAttributeError(request.Path, "An attribute is given twice",
				fmt.Sprintf("%q and %q are the same: a name alone is of the vendor %s.", before, key, customVendor))
		}
		named[vendor+":"+name] = key
	}
}

// base is what every resource holds.
type base struct{ kms *server }

func (b *base) Configure(_ context.Context, request resource.ConfigureRequest, _ *resource.ConfigureResponse) {
	// Nil while Terraform only validates.
	if kms, ok := request.ProviderData.(*server); ok {
		b.kms = kms
	}
}

// custom are the custom attributes of the state or of the plan, each by its
// vendor:name: "team" and "x:team" are the same one, and a configuration may
// go from one to the other.
func (o *object) custom(ctx context.Context, diagnostics *diag.Diagnostics) map[string]string {
	custom := map[string]string{}
	if !o.CustomAttributes.IsNull() {
		written := map[string]string{}
		diagnostics.Append(o.CustomAttributes.ElementsAs(ctx, &written, false)...)
		for key, value := range written {
			vendor, name := customName(key)
			custom[vendor+":"+name] = value
		}
	}
	return custom
}

// refresh writes in the state what the server says of the object: its
// state, and the custom attributes Terraform manages.
func (o *object) refresh(ctx context.Context, f *facts, diagnostics *diag.Diagnostics) {
	preActive := f.state == kmipkit.StatePreActive
	if o.Activate.IsNull() || preActive {
		o.Activate = types.BoolValue(!preActive)
	}
	if o.SkipDestroy.IsNull() {
		o.SkipDestroy = types.BoolValue(false)
	}
	o.State = stateName(f.state)
	if !o.CustomAttributes.IsNull() {
		values := map[string]attr.Value{}
		// By the keys as they are written, or the next plan would change them.
		for key := range o.CustomAttributes.Elements() {
			if value, ok := f.customValue(key); ok {
				values[key] = types.StringValue(value)
			}
		}
		o.CustomAttributes = types.MapValueMust(types.StringType, values)
	}
	warnUnread(o.ID.ValueString(), f, diagnostics)
	warnRevoked(o.ID.ValueString(), f, diagnostics)
}

// shown is an identifier in a text for people. The server chooses it: one that
// is not a plain word is quoted, so that it cannot pass for the text around it.
func shown(id string) string {
	if quoted := strconv.Quote(id); quoted != `"`+id+`"` || id == "" || strings.Contains(id, " ") {
		return quoted
	}
	return id
}

// warnRevoked says that the object was revoked outside Terraform.
func warnRevoked(id string, f *facts, diagnostics *diag.Diagnostics) {
	if f.state == kmipkit.StateDeactivated || f.state == kmipkit.StateCompromised {
		diagnostics.AddWarning(fmt.Sprintf("The object %s is %s", shown(id), f.state),
			"It was revoked outside Terraform, and KMIP has no way back to Active. Terraform does not replace it by itself: "+
				"what it protects may still have to be opened. To have a new one, terraform apply -replace=ADDRESS.")
	}
}

// warnUnread says that the State of the object cannot be read: null alone would
// be as if the server did not say it.
func warnUnread(id string, f *facts, diagnostics *diag.Diagnostics) {
	if f.stateUnread {
		diagnostics.AddWarning(fmt.Sprintf("The State of the object %s cannot be read", shown(id)),
			"The server gave it, and not as KMIP says: the object may have been revoked outside Terraform. "+
				"Look at it on the server before you rely on it.")
	}
}

// stateName is the state as an attribute; null if the server does not say, or
// if it cannot be read, which warnUnread says.
func stateName(state kmipkit.State) types.String {
	if state == 0 {
		return types.StringNull()
	}
	return types.StringValue(state.String())
}

// refreshName keeps the name of the state if the object still has it, or
// else takes the first it has.
func refreshName(name types.String, f *facts) types.String {
	switch {
	case slices.Contains(f.names, name.ValueString()):
		return name
	case len(f.names) > 0:
		return types.StringValue(f.names[0])
	}
	return types.StringNull()
}

// refreshValue is an enumeration of the server as an attribute; what the
// server does not say stays as it was.
func refreshValue(before types.String, tag kmipkit.Tag, value uint32) types.String {
	if value == 0 {
		return before
	}
	return types.StringValue(nameOf(tag, value, before.ValueString()))
}

func refreshLength(before types.Int32, length int32) types.Int32 {
	if length == 0 {
		return before
	}
	return types.Int32Value(length)
}

func refreshUsage(before types.Set, usage *kmipkit.CryptographicUsageMask) types.Set {
	if usage == nil {
		return before
	}
	return namesOf(*usage)
}

// asAsked warns of what a new object has and was not asked for: the next
// plan would replace the object for it.
func asAsked(what string, wanted, got attr.Value, diagnostics *diag.Diagnostics) {
	if !wanted.IsUnknown() && !wanted.IsNull() && !wanted.Equal(got) {
		diagnostics.AddWarning("The server made the object with another "+what,
			fmt.Sprintf("It was asked for %s and made it with %s. The next plan will want to replace the object: "+
				"write in the configuration what the server makes.", wanted, got))
	}
}

// settled is what was planned, or what the server says if the plan left it
// to the server.
func settled[T attr.Value](planned, got T) T {
	if planned.IsUnknown() {
		return got
	}
	return planned
}

// importID is the identifier an import names: the text itself, or with
// "name=" in front, that of the only object of the type with that name.
func (b *base) importID(ctx context.Context, text string, objectType kmipkit.ObjectType) (kmipkit.ID, error) {
	if name, ok := strings.CutPrefix(text, "name="); ok {
		return b.kms.one(ctx, name, objectType)
	}
	return kmipkit.TextID(text), nil
}

// importAs puts in the state, as the attribute, the identifier of an object
// that is there and of the type; Read does the rest.
func (b *base) importAs(ctx context.Context, id kmipkit.ID, attribute string, response *resource.ImportStateResponse, objectType kmipkit.ObjectType) (*facts, error) {
	f, err := b.kms.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("the server has no object %s", shown(id.Text))
	}
	if f.objectType != 0 && f.objectType != objectType {
		return nil, fmt.Errorf("the object %s is a %s, not a %s", shown(id.Text), f.objectType, objectType)
	}
	response.Diagnostics.Append(response.State.SetAttribute(ctx, path.Root(attribute), id.Text)...)
	keep(ctx, response.Private, attribute, f.id, &response.Diagnostics)
	return f, nil
}

// importNamed imports the object that text names; nil if it failed.
func (b *base) importNamed(ctx context.Context, text string, response *resource.ImportStateResponse, objectType kmipkit.ObjectType) *facts {
	id, err := b.importID(ctx, text, objectType)
	var f *facts
	if err == nil {
		f, err = b.importAs(ctx, id, ofID, response, objectType)
	}
	if err != nil {
		fail(&response.Diagnostics, "The object cannot be imported", err)
	}
	return f
}

// warnOfDestroy says in the plan what the apply cannot undo.
func warnOfDestroy(ctx context.Context, request resource.ModifyPlanRequest, response *resource.ModifyPlanResponse, replacing ...string) {
	if request.State.Raw.IsNull() {
		return
	}
	var id types.String
	var skip types.Bool
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("id"), &id)...)
	response.Diagnostics.Append(request.State.GetAttribute(ctx, path.Root("skip_destroy"), &skip)...)
	if skip.ValueBool() {
		return
	}
	why := ""
	if request.Plan.Raw.IsNull() {
		why = "The resource is destroyed"
	} else {
		var before, after map[string]tftypes.Value
		if request.State.Raw.As(&before) != nil || request.Plan.Raw.As(&after) != nil {
			return
		}
		for _, name := range replacing {
			if !before[name].IsNull() && !before[name].Equal(after[name]) {
				why = "KMIP cannot change " + name + ", so the object is replaced"
				break
			}
		}
	}
	if why != "" {
		response.Diagnostics.AddWarning("The object "+shown(id.ValueString())+" will be destroyed on the server, for ever",
			why+": it is revoked and destroyed, and what it protects can never be opened again. "+
				"To keep it on the server, apply skip_destroy = true first.")
	}
}

// replaced replaces the object when the value changes, for what KMIP cannot
// change. A value the state does not have is taken as it is: an imported
// object whose server does not say it is not destroyed for that.
type replaced struct{}

func (replaced) Description(context.Context) string { return "Changing it replaces the object." }

func (r replaced) MarkdownDescription(ctx context.Context) string { return r.Description(ctx) }

func (replaced) PlanModifyString(_ context.Context, request planmodifier.StringRequest, response *planmodifier.StringResponse) {
	response.RequiresReplace = replaces(request.State, request.Plan, request.StateValue, request.PlanValue)
}

func (replaced) PlanModifyInt32(_ context.Context, request planmodifier.Int32Request, response *planmodifier.Int32Response) {
	response.RequiresReplace = replaces(request.State, request.Plan, request.StateValue, request.PlanValue)
}

func (replaced) PlanModifySet(_ context.Context, request planmodifier.SetRequest, response *planmodifier.SetResponse) {
	response.RequiresReplace = replaces(request.State, request.Plan, request.StateValue, request.PlanValue)
}

func replaces(state tfsdk.State, plan tfsdk.Plan, before, after attr.Value) bool {
	return !state.Raw.IsNull() && !plan.Raw.IsNull() && !before.IsNull() && !before.Equal(after)
}

// look reads the object of the state and refreshes what every resource
// has; nil if there is nothing more to do: it failed, or the server no
// longer has the object, which then leaves the state.
func (b *base) look(ctx context.Context, id kmipkit.ID, o *object, state *tfsdk.State, diagnostics *diag.Diagnostics) *facts {
	if diagnostics.HasError() {
		return nil
	}
	keys := slices.Collect(maps.Keys(o.custom(ctx, diagnostics)))
	f, err := b.kms.read(ctx, id, keys...)
	if err != nil {
		fail(diagnostics, "The object "+shown(o.ID.ValueString())+" cannot be read", err)
		return nil
	}
	if f == nil {
		state.RemoveResource(ctx)
		return nil
	}
	o.refresh(ctx, f, diagnostics)
	return f
}

// change makes in place the changes KMIP allows, and writes the new state
// of the object in the plan; false if it failed.
func (b *base) change(ctx context.Context, id kmipkit.ID, state, plan *object, before, name types.String, diagnostics *diag.Diagnostics) bool {
	if !name.Equal(before) {
		if err := b.kms.rename(ctx, id, before.ValueString(), name.ValueString()); err != nil {
			fail(diagnostics, "The name of the object was not changed", err)
			return false
		}
	}
	if err := b.kms.recustom(ctx, id, state.custom(ctx, diagnostics), plan.custom(ctx, diagnostics)); err != nil {
		fail(diagnostics, "The custom attributes of the object were not changed", err)
		return false
	}
	// Only a change to true activates: an object revoked since is not the
	// business of a change of its name.
	f, err := b.kms.settle(ctx, id, plan.Activate.ValueBool() && !state.Activate.ValueBool())
	if err != nil {
		fail(diagnostics, "The object was not activated", err)
		return false
	}
	plan.State = stateName(f.state)
	return !diagnostics.HasError()
}

// remove destroys the object on the server, or leaves it there if
// skip_destroy says so.
func (b *base) remove(ctx context.Context, id kmipkit.ID, o *object, diagnostics *diag.Diagnostics) {
	if diagnostics.HasError() || o.SkipDestroy.ValueBool() {
		return
	}
	if err := b.kms.destroy(ctx, id); err != nil {
		fail(diagnostics, "The object "+shown(o.ID.ValueString())+" was not destroyed", err)
	}
}
