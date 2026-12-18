package hclutil

import (
	"fmt"

	"github.com/hashicorp/hcl/v2"
	"github.com/zclconf/go-cty/cty"
)

// DecodeStringOrList decodes an HCL string or a list/tuple of strings.
// A missing or null expression returns nil.
func DecodeStringOrList(expr hcl.Expression) ([]string, error) {
	if expr == nil {
		return nil, nil
	}

	v, diags := expr.Value(nil)
	if diags.HasErrors() {
		return nil, fmt.Errorf("evaluate expression: %s", diags.Error())
	}
	if v.IsNull() {
		return nil, nil
	}

	if v.Type() == cty.String {
		return []string{v.AsString()}, nil
	}

	if v.Type().IsTupleType() || v.Type().IsListType() || v.Type().IsSetType() {
		elems := v.AsValueSlice()
		out := make([]string, 0, len(elems))
		for _, e := range elems {
			if e.IsNull() || e.Type() != cty.String {
				return nil, fmt.Errorf("expected a list of strings, got element of type %s", e.Type().FriendlyName())
			}
			out = append(out, e.AsString())
		}
		return out, nil
	}

	return nil, fmt.Errorf("expected a string or a list of strings, got %s", v.Type().FriendlyName())
}
