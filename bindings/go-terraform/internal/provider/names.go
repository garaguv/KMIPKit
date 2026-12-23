package provider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	kmipkit "github.com/garaguv/KMIPKit/bindings/go"
)

// The names of KMIP a configuration writes are those of the specification,
// asked of the library: none is written here.

// lastValue is above every value the standard gives an enumeration: the
// ones from 80000000 on are the vendors'.
const lastValue = 0xFFF

// standardNames are the names of the values of the enumeration tag holds,
// or of the bits of the mask it holds.
func standardNames(tag kmipkit.Tag) []string {
	var names []string
	if tag == kmipkit.TagCryptographicUsageMask {
		for bit := range 32 {
			if name, known := kmipkit.ValueName(tag, 1<<bit); known {
				names = append(names, name)
			}
		}
		return names
	}
	for value := range uint32(lastValue) {
		if name, known := kmipkit.ValueName(tag, value); known {
			names = append(names, name)
		}
	}
	return names
}

// valueOf is the value name says: the standard's, or that of a product
// KMIPKit has the names of.
func valueOf(tag kmipkit.Tag, name string) (uint32, bool) {
	if tag == kmipkit.TagCryptographicUsageMask {
		for bit := range 32 {
			if known, ok := kmipkit.ValueName(tag, 1<<bit); ok && known == name {
				return 1 << bit, true
			}
		}
		return 0, false
	}
	for value := range uint32(lastValue) {
		if known, ok := kmipkit.ValueName(tag, value); ok && known == name {
			return value, true
		}
	}
	for _, product := range kmipkit.VendorProducts() {
		if value, known := kmipkit.VendorValue(product, tag, name); known {
			return value, true
		}
	}
	return 0, false
}

// nameOf is the name of a value a server gave. before is the name the
// state has: kept if it says the same value, as a vendor's name does.
func nameOf(tag kmipkit.Tag, value uint32, before string) string {
	if same, known := valueOf(tag, before); known && same == value {
		return before
	}
	if name, known := kmipkit.ValueName(tag, value); known {
		return name
	}
	return fmt.Sprintf("0x%08X", value)
}

// maskOf is the mask the names say.
func maskOf(ctx context.Context, names types.Set, diagnostics *diag.Diagnostics) kmipkit.CryptographicUsageMask {
	var texts []string
	if !names.IsNull() && !names.IsUnknown() {
		diagnostics.Append(names.ElementsAs(ctx, &texts, false)...)
	}
	var mask uint32
	for _, text := range texts {
		bit, _ := valueOf(kmipkit.TagCryptographicUsageMask, text)
		mask |= bit
	}
	return kmipkit.CryptographicUsageMask(mask)
}

// namesOf are the names of the bits of a mask.
func namesOf(mask kmipkit.CryptographicUsageMask) types.Set {
	names := []attr.Value{}
	for bit := range 32 {
		if one := uint32(mask) & (1 << bit); one != 0 {
			names = append(names, types.StringValue(nameOf(kmipkit.TagCryptographicUsageMask, one, "")))
		}
	}
	return types.SetValueMust(types.StringType, names)
}

// known accepts only names of the values of tag, in a text or in each text
// of a set.
type known struct{ tag kmipkit.Tag }

func (k known) Description(context.Context) string {
	return fmt.Sprintf("a %s as KMIP names it", k.tag)
}

func (k known) MarkdownDescription(ctx context.Context) string { return k.Description(ctx) }

func (k known) check(at path.Path, value types.String, diagnostics *diag.Diagnostics) {
	if value.IsNull() || value.IsUnknown() {
		return
	}
	if _, ok := valueOf(k.tag, value.ValueString()); !ok {
		names := standardNames(k.tag)
		slices.Sort(names)
		diagnostics.AddAttributeError(at, fmt.Sprintf("Not a %s", k.tag),
			fmt.Sprintf("%q is not one, written as KMIP names it: %s.", value.ValueString(), strings.Join(names, ", ")))
	}
}

func (k known) ValidateString(_ context.Context, request validator.StringRequest, response *validator.StringResponse) {
	k.check(request.Path, request.ConfigValue, &response.Diagnostics)
}

func (k known) ValidateSet(ctx context.Context, request validator.SetRequest, response *validator.SetResponse) {
	if request.ConfigValue.IsNull() || request.ConfigValue.IsUnknown() {
		return
	}
	var names []types.String
	response.Diagnostics.Append(request.ConfigValue.ElementsAs(ctx, &names, false)...)
	if len(names) == 0 {
		response.Diagnostics.AddAttributeError(request.Path, fmt.Sprintf("Not a %s", k.tag), "It has no name.")
	}
	for _, name := range names {
		k.check(request.Path, name, &response.Diagnostics)
	}
}
