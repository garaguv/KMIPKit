package provider

// What Terraform does with a provider, without Terraform: the calls of its
// protocol in the order it makes them (plan, apply, refresh, import), with
// the checks it makes on the answers. The tests with the program itself are
// in acceptance_test.go.

import (
	"fmt"
	"maps"
	"math/big"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

type values = map[string]any

// core is a Terraform with the provider configured.
type core struct {
	t        *testing.T
	provider tfprotov6.ProviderServer
	schemas  *tfprotov6.GetProviderSchemaResponse
}

func newCore(t *testing.T) *core {
	t.Helper()
	made, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := made.GetProviderSchema(t.Context(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	none(t, schemas.Diagnostics)
	return &core{t, made, schemas}
}

// configure gives the provider its settings.
func (c *core) configure(settings values) []*tfprotov6.Diagnostic {
	c.t.Helper()
	config := object6(c.t, c.schemas.Provider, settings)
	answer, err := c.provider.ConfigureProvider(c.t.Context(), &tfprotov6.ConfigureProviderRequest{Config: config.dynamic(c.t)})
	if err != nil {
		c.t.Fatal(err)
	}
	return answer.Diagnostics
}

// value is a value of a schema: the state or the configuration of a resource.
type value struct {
	schema *tfprotov6.Schema
	tftypes.Value
	// private is what the provider keeps with a state, or with a plan.
	private []byte
}

// convert is a Go value as a value of the type.
func convert(t *testing.T, kind tftypes.Type, from any) tftypes.Value {
	t.Helper()
	switch from := from.(type) {
	case tftypes.Value:
		return from
	case int:
		return tftypes.NewValue(kind, big.NewFloat(float64(from)))
	case []string:
		all := []tftypes.Value{}
		for _, text := range from {
			all = append(all, tftypes.NewValue(tftypes.String, text))
		}
		return tftypes.NewValue(kind, all)
	case map[string]string:
		all := map[string]tftypes.Value{}
		for key, text := range from {
			all[key] = tftypes.NewValue(tftypes.String, text)
		}
		return tftypes.NewValue(kind, all)
	}
	return tftypes.NewValue(kind, from)
}

// object6 is a value of the schema, null where told says nothing.
func object6(t *testing.T, schema *tfprotov6.Schema, told values) value {
	t.Helper()
	all := map[string]tftypes.Value{}
	for _, attribute := range schema.Block.Attributes {
		all[attribute.Name] = convert(t, attribute.Type, told[attribute.Name])
	}
	for name := range told {
		if _, known := all[name]; !known {
			t.Fatalf("the schema has no %s", name)
		}
	}
	return value{schema: schema, Value: tftypes.NewValue(schema.ValueType(), all)}
}

func (v value) dynamic(t *testing.T) *tfprotov6.DynamicValue {
	t.Helper()
	dynamic, err := tfprotov6.NewDynamicValue(v.schema.ValueType(), v.Value)
	if err != nil {
		t.Fatal(err)
	}
	return &dynamic
}

func (v value) of(t *testing.T, dynamic *tfprotov6.DynamicValue, private ...byte) value {
	t.Helper()
	read, err := dynamic.Unmarshal(v.schema.ValueType())
	if err != nil {
		t.Fatal(err)
	}
	return value{v.schema, read, private}
}

// attributes are the attributes of a value that is not null.
func (v value) attributes(t *testing.T) map[string]tftypes.Value {
	t.Helper()
	var all map[string]tftypes.Value
	if err := v.As(&all); err != nil {
		t.Fatal(err)
	}
	return all
}

// text is an attribute as a person reads it: "" if it is null, "?" if it is
// not known yet.
func (v value) text(t *testing.T, name string) string {
	t.Helper()
	return textOf(t, v.attributes(t)[name])
}

func textOf(t *testing.T, one tftypes.Value) string {
	t.Helper()
	if !one.IsKnown() {
		return "?"
	}
	if one.IsNull() {
		return ""
	}
	var err error
	var out string
	switch kind := one.Type(); {
	case kind.Is(tftypes.String):
		err = one.As(&out)
	case kind.Is(tftypes.Number):
		number := new(big.Float)
		err = one.As(&number)
		out = number.String()
	case kind.Is(tftypes.Bool):
		var yes bool
		err = one.As(&yes)
		out = fmt.Sprint(yes)
	case kind.Is(tftypes.Map{}):
		var all map[string]tftypes.Value
		err = one.As(&all)
		parts := map[string]string{}
		for key, each := range all {
			parts[key] = textOf(t, each)
		}
		out = fmt.Sprint(parts)
	default:
		var all []tftypes.Value
		err = one.As(&all)
		for _, each := range all {
			out += "[" + textOf(t, each) + "]"
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// null is the state of a resource that does not exist.
func (c *core) null(resource string) value {
	c.t.Helper()
	schema := c.schemas.ResourceSchemas[resource]
	return value{schema: schema, Value: tftypes.NewValue(schema.ValueType(), nil)}
}

// planned is a plan: the state wanted, the attributes that make it a
// replacement and what the provider says.
type planned struct {
	value
	replaces    []string
	diagnostics []*tfprotov6.Diagnostic
}

// plan asks for a plan as Terraform does: what the configuration does not
// say and the provider computes is what it was; and a replacement is
// planned again as a new resource. A nil config plans the destroy.
func (c *core) plan(resource string, prior value, config values) planned {
	c.t.Helper()
	wanted, proposed := c.null(resource), c.null(resource)
	if config != nil {
		wanted = object6(c.t, prior.schema, config)
		before := map[string]tftypes.Value{}
		if !prior.IsNull() {
			before = prior.attributes(c.t)
		}
		all := maps.Clone(wanted.attributes(c.t))
		for _, attribute := range prior.schema.Block.Attributes {
			switch was, had := before[attribute.Name]; {
			case attribute.WriteOnly:
				all[attribute.Name] = tftypes.NewValue(attribute.Type, nil)
			case attribute.Computed && all[attribute.Name].IsNull() && had:
				all[attribute.Name] = was
			}
		}
		proposed.Value = tftypes.NewValue(prior.schema.ValueType(), all)
	}
	validated, err := c.provider.ValidateResourceConfig(c.t.Context(), &tfprotov6.ValidateResourceConfigRequest{
		TypeName: resource, Config: wanted.dynamic(c.t),
		ClientCapabilities: &tfprotov6.ValidateResourceConfigClientCapabilities{WriteOnlyAttributesAllowed: true},
	})
	if err != nil {
		c.t.Fatal(err)
	}
	if config != nil && len(validated.Diagnostics) > 0 {
		return planned{proposed, nil, validated.Diagnostics}
	}
	answer, err := c.provider.PlanResourceChange(c.t.Context(), &tfprotov6.PlanResourceChangeRequest{
		TypeName: resource, PriorState: prior.dynamic(c.t),
		ProposedNewState: proposed.dynamic(c.t), Config: wanted.dynamic(c.t), PriorPrivate: prior.private,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	out := planned{diagnostics: answer.Diagnostics}
	if len(answer.RequiresReplace) > 0 {
		for _, at := range answer.RequiresReplace {
			out.replaces = append(out.replaces, strings.TrimSuffix(strings.TrimPrefix(at.String(), `AttributeName("`), `")`))
		}
		again := c.plan(resource, c.null(resource), config)
		out.value = again.value
		out.diagnostics = append(out.diagnostics, again.diagnostics...)
		return out
	}
	out.value = prior.of(c.t, answer.PlannedState, answer.PlannedPrivate...)
	return out
}

// apply applies a plan: the new state, checked to be the one planned.
func (c *core) apply(resource string, prior value, to planned, config values) (value, []*tfprotov6.Diagnostic) {
	c.t.Helper()
	wanted := c.null(resource)
	if config != nil {
		wanted = object6(c.t, prior.schema, config)
	}
	answer, err := c.provider.ApplyResourceChange(c.t.Context(), &tfprotov6.ApplyResourceChangeRequest{
		TypeName: resource, PriorState: prior.dynamic(c.t), PlannedState: to.dynamic(c.t), Config: wanted.dynamic(c.t),
		PlannedPrivate: to.private,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	state := prior.of(c.t, answer.NewState, answer.Private...)
	if !failed(answer.Diagnostics) && config != nil {
		after := state.attributes(c.t)
		for name, one := range to.attributes(c.t) {
			if one.IsFullyKnown() && !one.Equal(after[name]) {
				c.t.Fatalf("%s: planned %s, applied %s", name, one, after[name])
			}
			if !after[name].IsFullyKnown() {
				c.t.Fatalf("%s is not known after the apply", name)
			}
		}
	}
	return state, answer.Diagnostics
}

// make plans and applies a new resource, and checks that the next plan is
// empty.
func (c *core) make(resource string, config values) value {
	c.t.Helper()
	to := c.plan(resource, c.null(resource), config)
	none(c.t, to.diagnostics)
	state, diagnostics := c.apply(resource, c.null(resource), to, config)
	none(c.t, diagnostics)
	return c.settled(resource, state, config)
}

// change plans and applies a change in place.
func (c *core) change(resource string, state value, config values) value {
	c.t.Helper()
	to := c.plan(resource, state, config)
	none(c.t, to.diagnostics)
	if to.replaces != nil {
		c.t.Fatalf("the change replaces the object: %v", to.replaces)
	}
	state, diagnostics := c.apply(resource, state, to, config)
	none(c.t, diagnostics)
	return c.settled(resource, state, config)
}

// settled refreshes the state and checks that nothing is left to do.
func (c *core) settled(resource string, state value, config values) value {
	c.t.Helper()
	refreshed, diagnostics := c.read(resource, state)
	none(c.t, diagnostics)
	if !refreshed.Equal(state.Value) {
		c.t.Fatalf("the refresh changes the state:\n%s\n%s", state, refreshed)
	}
	to := c.plan(resource, refreshed, config)
	none(c.t, to.diagnostics)
	if !to.Equal(refreshed.Value) || to.replaces != nil {
		c.t.Fatalf("the plan is not empty (replaces %v):\n%s\n%s", to.replaces, refreshed, to.value)
	}
	return refreshed
}

func (c *core) read(resource string, state value) (value, []*tfprotov6.Diagnostic) {
	c.t.Helper()
	answer, err := c.provider.ReadResource(c.t.Context(), &tfprotov6.ReadResourceRequest{TypeName: resource, CurrentState: state.dynamic(c.t), Private: state.private})
	if err != nil {
		c.t.Fatal(err)
	}
	return state.of(c.t, answer.NewState, answer.Private...), answer.Diagnostics
}

func (c *core) destroy(resource string, state value) {
	c.t.Helper()
	to := c.plan(resource, state, nil)
	if failed(to.diagnostics) {
		none(c.t, to.diagnostics)
	}
	after, diagnostics := c.apply(resource, state, to, nil)
	none(c.t, diagnostics)
	if !after.IsNull() {
		c.t.Fatalf("destroyed, and in the state: %s", after)
	}
}

// adopt imports an object and reads it.
func (c *core) adopt(resource, id string) (value, []*tfprotov6.Diagnostic) {
	c.t.Helper()
	answer, err := c.provider.ImportResourceState(c.t.Context(), &tfprotov6.ImportResourceStateRequest{TypeName: resource, ID: id})
	if err != nil {
		c.t.Fatal(err)
	}
	if failed(answer.Diagnostics) {
		return c.null(resource), answer.Diagnostics
	}
	made := answer.ImportedResources[0]
	return c.read(resource, c.null(resource).of(c.t, made.State, made.Private...))
}

// data reads the data source kmip_object.
func (c *core) data(config values) (value, []*tfprotov6.Diagnostic) {
	c.t.Helper()
	const name = "kmip_object"
	wanted := object6(c.t, c.schemas.DataSourceSchemas[name], config)
	validated, err := c.provider.ValidateDataResourceConfig(c.t.Context(), &tfprotov6.ValidateDataResourceConfigRequest{TypeName: name, Config: wanted.dynamic(c.t)})
	if err != nil {
		c.t.Fatal(err)
	}
	if failed(validated.Diagnostics) {
		return wanted, validated.Diagnostics
	}
	answer, err := c.provider.ReadDataSource(c.t.Context(), &tfprotov6.ReadDataSourceRequest{TypeName: name, Config: wanted.dynamic(c.t)})
	if err != nil {
		c.t.Fatal(err)
	}
	if failed(answer.Diagnostics) {
		return wanted, answer.Diagnostics
	}
	return wanted.of(c.t, answer.State), answer.Diagnostics
}

func failed(diagnostics []*tfprotov6.Diagnostic) bool {
	for _, one := range diagnostics {
		if one.Severity == tfprotov6.DiagnosticSeverityError {
			return true
		}
	}
	return false
}

func said(diagnostics []*tfprotov6.Diagnostic) string {
	text := ""
	for _, one := range diagnostics {
		text += fmt.Sprintf("%s: %s: %s: %s\n", one.Severity, one.Attribute, one.Summary, one.Detail)
	}
	return text
}

// none fails the test if the provider said anything.
func none(t *testing.T, diagnostics []*tfprotov6.Diagnostic) {
	t.Helper()
	if len(diagnostics) > 0 {
		t.Fatal(said(diagnostics))
	}
}

// says fails the test if what the provider said has not every text.
func says(t *testing.T, diagnostics []*tfprotov6.Diagnostic, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if !strings.Contains(said(diagnostics), text) {
			t.Fatalf("nothing says %q in: %s", text, said(diagnostics))
		}
	}
}
