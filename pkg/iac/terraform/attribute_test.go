package terraform

import (
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"

	"github.com/aquasecurity/trivy/pkg/iac/terraform/context"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func newTestAttribute(t *testing.T, expr string, vars map[string]cty.Value) *Attribute {
	t.Helper()
	evalCtx := &hcl.EvalContext{Variables: vars}
	ctx := context.NewContext(evalCtx, nil)
	exp, diags := hclsyntax.ParseExpression([]byte(expr), "", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors())
	return NewAttribute(&hcl.Attribute{
		Name:      "test",
		Expr:      exp,
		Range:     hcl.Range{},
		NameRange: hcl.Range{},
	}, ctx, "", types.Metadata{}, Reference{}, "", nil)
}

func Test_Attribute_AsMapValue(t *testing.T) {
	tests := []struct {
		name     string
		val      cty.Value
		expected map[string]string
	}{
		{
			name: "all valid string values",
			val: cty.ObjectVal(map[string]cty.Value{
				"env":  cty.StringVal("staging"),
				"team": cty.StringVal("platform"),
			}),
			expected: map[string]string{"env": "staging", "team": "platform"},
		},
		{
			name: "null value is skipped",
			val: cty.ObjectVal(map[string]cty.Value{
				"env":     cty.StringVal("staging"),
				"project": cty.NullVal(cty.String),
			}),
			expected: map[string]string{"env": "staging"},
		},
		{
			name: "all null values",
			val: cty.ObjectVal(map[string]cty.Value{
				"env":     cty.NullVal(cty.String),
				"project": cty.NullVal(cty.String),
			}),
			expected: make(map[string]string),
		},
		{
			name: "unknown value is skipped",
			val: cty.ObjectVal(map[string]cty.Value{
				"env":     cty.StringVal("staging"),
				"project": cty.UnknownVal(cty.String),
			}),
			expected: map[string]string{"env": "staging"},
		},
		{
			name: "non-string value is skipped",
			val: cty.ObjectVal(map[string]cty.Value{
				"env":   cty.StringVal("staging"),
				"count": cty.NumberIntVal(5),
			}),
			expected: map[string]string{"env": "staging"},
		},
		{
			name:     "non-map type returns nil",
			val:      cty.StringVal("not-a-map"),
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attr := newTestAttribute(t, "val", map[string]cty.Value{"val": tt.val})
			assert.Equal(t, tt.expected, attr.AsMapValue().Value())
		})
	}
}

func Test_Attribute_AsStringValues(t *testing.T) {
	tests := []struct {
		name     string
		expr     string
		expected []string
	}{
		{
			name:     "strings",
			expr:     `["80", "9090-9095"]`,
			expected: []string{"80", "9090-9095"},
		},
		{
			name:     "numbers",
			expr:     `[80, 8080]`,
			expected: []string{"80", "8080"},
		},
		{
			name:     "number in exponent notation",
			expr:     `[1e3]`,
			expected: []string{"1000"},
		},
		{
			name:     "numbers mixed with strings",
			expr:     `[80, "9090-9095"]`,
			expected: []string{"80", "9090-9095"},
		},
		{
			name:     "bools",
			expr:     `[true, false]`,
			expected: []string{"true", "false"},
		},
		{
			name:     "value that has no string representation",
			expr:     `[["80"]]`,
			expected: []string{""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attr := newTestAttribute(t, tt.expr, nil)
			assert.Equal(t, tt.expected, attr.AsStringValues().AsStrings())
		})
	}
}

func Test_Attribute_Marks(t *testing.T) {
	val := cty.StringVal("secret").Mark("sensitive")
	attr := newTestAttribute(t, "val", map[string]cty.Value{"val": val})

	assert.False(t, attr.Value().IsMarked())
	assert.True(t, attr.MarkedValue().IsMarked())
	assert.True(t, attr.NullableValue().IsMarked())
}

func Test_Attribute_NullableValue(t *testing.T) {
	null := newTestAttribute(t, "null", nil)
	assert.True(t, null.NullableValue().IsNull())
	assert.False(t, null.Value().IsKnown())

	unknown := newTestAttribute(t, "val", map[string]cty.Value{"val": cty.UnknownVal(cty.String)})
	assert.False(t, unknown.NullableValue().IsKnown())
	assert.False(t, unknown.NullableValue().IsNull())
}

func Test_Attribute_OrDefault_NullAndUnknown(t *testing.T) {
	parent := &Block{}
	null := newTestAttribute(t, "null", nil)
	unknown := newTestAttribute(t, "val", map[string]cty.Value{"val": cty.DynamicVal})

	t.Run("string", func(t *testing.T) {
		val := null.AsStringValueOrDefault("def", parent)
		assert.Equal(t, "def", val.Value())
		assert.True(t, val.GetMetadata().IsDefault())
		assert.False(t, unknown.AsStringValueOrDefault("def", parent).GetMetadata().IsResolvable())
	})

	t.Run("bytes", func(t *testing.T) {
		val := null.AsBytesValueOrDefault([]byte("def"), parent)
		assert.Equal(t, []byte("def"), val.Value())
		assert.True(t, val.GetMetadata().IsDefault())
		assert.False(t, unknown.AsBytesValueOrDefault([]byte("def"), parent).GetMetadata().IsResolvable())
	})

	t.Run("bool", func(t *testing.T) {
		val := null.AsBoolValueOrDefault(true, parent)
		assert.True(t, val.Value())
		assert.True(t, val.GetMetadata().IsDefault())
		assert.False(t, unknown.AsBoolValueOrDefault(true, parent).GetMetadata().IsResolvable())
	})

	t.Run("int", func(t *testing.T) {
		val := null.AsIntValueOrDefault(7, parent)
		assert.Equal(t, 7, val.Value())
		assert.True(t, val.GetMetadata().IsDefault())
		assert.False(t, unknown.AsIntValueOrDefault(7, parent).GetMetadata().IsResolvable())
	})

	t.Run("strings", func(t *testing.T) {
		values := null.AsStringValuesOrDefault(parent, "a", "b")
		require.Len(t, values, 2)
		assert.Equal(t, "a", values[0].Value())
		assert.Equal(t, "b", values[1].Value())
		assert.True(t, values[0].GetMetadata().IsDefault())

		values = unknown.AsStringValuesOrDefault(parent, "a", "b")
		require.Len(t, values, 1)
		assert.False(t, values[0].GetMetadata().IsResolvable())
	})
}

func Test_Attribute_AccessorsIgnoreMarks(t *testing.T) {
	newAttr := func(t *testing.T, val cty.Value) *Attribute {
		t.Helper()
		return newTestAttribute(t, "val", map[string]cty.Value{"val": val.Mark("sensitive")})
	}

	t.Run("string", func(t *testing.T) {
		attr := newAttr(t, cty.StringVal("secret"))
		assert.Equal(t, "secret", attr.AsStringValueOrDefault("", nil).Value())
		assert.Equal(t, []byte("secret"), attr.AsBytesValueOrDefault(nil, nil).Value())
		assert.True(t, attr.Equals("secret"))
		assert.False(t, attr.IsEmpty())
		assert.True(t, attr.IsResolvable())
		assert.Equal(t, cty.String, attr.Type())
	})

	t.Run("object", func(t *testing.T) {
		attr := newAttr(t, cty.ObjectVal(map[string]cty.Value{"env": cty.StringVal("staging")}))
		assert.Equal(t, map[string]string{"env": "staging"}, attr.AsMapValue().Value())
		assert.True(t, attr.IsIterable())
		assert.True(t, attr.Contains("env"))
		require.NoError(t, attr.Each(func(_, _ cty.Value) {}))
	})

	t.Run("list", func(t *testing.T) {
		attr := newAttr(t, cty.TupleVal([]cty.Value{cty.StringVal("a")}))
		values := attr.AsStringValues()
		require.Len(t, values, 1)
		assert.Equal(t, "a", values[0].Value())
		assert.Equal(t, []string{"a"}, attr.GetRawValue())
	})

	t.Run("bool", func(t *testing.T) {
		attr := newAttr(t, cty.True)
		assert.True(t, attr.AsBoolValueOrDefault(false, nil).Value())
	})

	t.Run("number", func(t *testing.T) {
		attr := newAttr(t, cty.NumberIntVal(42))
		assert.Equal(t, 42, attr.AsIntValueOrDefault(0, nil).Value())
		assert.True(t, attr.Equals(42))
	})
}

func Test_AllReferences(t *testing.T) {
	cases := []struct {
		input string
		refs  []string
	}{
		{
			input: "42", // literal
			refs:  []string{},
		},
		{
			input: "5 == 5", // comparison
			refs:  []string{},
		},
		{
			input: "var.foo",
			refs:  []string{"variable.foo"},
		},
		{
			input: "resource.foo.bar[local.idx].name",
			refs:  []string{"foo.bar", "locals.idx"},
		},
		{
			input: "resource.foo.bar[0].name",
			refs:  []string{"foo.bar[0].name"},
		},
		{
			input: "resource.aws_instance.id",
			refs:  []string{"aws_instance.id"},
		},
		{
			input: "data.aws_ami.ubuntu.most_recent",
			refs:  []string{"data.aws_ami.ubuntu.most_recent"},
		},
		{
			input: "5 == 5 ? var.foo : data.aws_ami.ubuntu.most_recent", // conditional
			refs:  []string{"variable.foo", "data.aws_ami.ubuntu.most_recent"},
		},
		{
			input: `{x = 1, y = data.aws_ami.ubuntu.most_recent}`,
			refs:  []string{"data.aws_ami.ubuntu.most_recent"},
		},
		{
			input: `{foo = 1 == 1 ? var.bar : data.aws_ami.ubuntu.most_recent}`,
			refs:  []string{"variable.bar", "data.aws_ami.ubuntu.most_recent"},
		},
		{
			input: `[var.foo, var.bar]`,
			refs:  []string{"variable.foo", "variable.bar"},
		},
		{
			// Expression in the key
			input: `{(local.foo): local.bar}`,
			refs:  []string{"locals.foo", "locals.bar"},
		},
	}

	for _, test := range cases {
		t.Run(test.input, func(t *testing.T) {
			a := newTestAttribute(t, test.input, nil)

			refs := a.AllReferences()
			humanRefs := make([]string, 0, len(refs))
			for _, ref := range refs {
				humanRefs = append(humanRefs, ref.HumanReadable())
			}

			require.ElementsMatch(t, test.refs, humanRefs)
		})
	}
}

func Test_AllReferences_JSON(t *testing.T) {
	tests := []struct {
		src      string
		expected []string
	}{
		{
			src:      `"hello ${noun}"`,
			expected: []string{"noun"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.src, func(t *testing.T) {
			expr, diag := json.ParseExpression([]byte(tt.src), "")
			if diag.HasErrors() {
				require.NoError(t, diag)
			}

			attr := NewAttribute(&hcl.Attribute{
				Name:      "test",
				Expr:      expr,
				Range:     hcl.Range{},
				NameRange: hcl.Range{},
			}, context.NewContext(&hcl.EvalContext{}, nil), "", types.Metadata{}, Reference{}, "", nil)

			refs := attr.AllReferences()
			humanRefs := make([]string, 0, len(refs))
			for _, ref := range refs {
				humanRefs = append(humanRefs, ref.HumanReadable())
			}

			require.ElementsMatch(t, tt.expected, humanRefs)
		})
	}
}

func Test_Attribute_Contains(t *testing.T) {
	const asgTags = `[
	{
		"key"                 = "Name"
		"propagate_at_launch" = "true"
		"value"               = "couchbase-seb-develop-dev"
	},
	{
		"key"                 = "app"
		"propagate_at_launch" = "true"
		"value"               = "myapp"
	}
]`

	tests := []struct {
		name       string
		expr       string
		value      string
		ignoreCase bool
		expected   bool
	}{
		{
			name:     "substring of a string",
			expr:     `"bucketName"`,
			value:    "etNa",
			expected: true,
		},
		{
			name:     "string without the value",
			expr:     `"public-read"`,
			value:    "private",
			expected: false,
		},
		{
			name:     "key of a map",
			expr:     `{ Department = "Finance" }`,
			value:    "Department",
			expected: true,
		},
		{
			name:     "element of a list",
			expr:     `["10.0.0.0/16", "172.0.0.0/8"]`,
			value:    "172.0.0.0/8",
			expected: true,
		},
		{
			name:     "value in a list of maps",
			expr:     asgTags,
			value:    "Name",
			expected: true,
		},
		{
			name:     "value in the second map of a list",
			expr:     asgTags,
			value:    "app",
			expected: true,
		},
		{
			name:     "value missing from a list of maps",
			expr:     asgTags,
			value:    "NotThere",
			expected: false,
		},
		{
			name:       "element of a list with a different case",
			expr:       `["Foo", "Bar"]`,
			value:      "foo",
			ignoreCase: true,
			expected:   true,
		},
		{
			name:     "element of a list with a different case and no option",
			expr:     `["Foo", "Bar"]`,
			value:    "foo",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attr := newTestAttribute(t, tt.expr, nil)
			if tt.ignoreCase {
				assert.Equal(t, tt.expected, attr.Contains(tt.value, IgnoreCase))
			} else {
				assert.Equal(t, tt.expected, attr.Contains(tt.value))
			}
		})
	}
}

func Test_Attribute_IsEmpty(t *testing.T) {
	tests := []struct {
		name     string
		expr     string
		expected bool
	}{
		{
			name:     "string with a value",
			expr:     `"public-read"`,
			expected: false,
		},
		{
			name:     "empty string",
			expr:     `""`,
			expected: true,
		},
		{
			name:     "map with a key",
			expr:     `{ Department = "Finance" }`,
			expected: false,
		},
		{
			name:     "empty map",
			expr:     `{}`,
			expected: true,
		},
		{
			name:     "list with an element",
			expr:     `["0.0.0.0/0"]`,
			expected: false,
		},
		{
			name:     "empty list",
			expr:     `[]`,
			expected: true,
		},
		{
			name:     "zero number",
			expr:     `0`,
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, newTestAttribute(t, tt.expr, nil).IsEmpty())
		})
	}
}

func Test_Attribute_IsTrueAndIsFalse(t *testing.T) {
	tests := []struct {
		name    string
		expr    string
		isTrue  bool
		isFalse bool
	}{
		{
			name:   "boolean true",
			expr:   `true`,
			isTrue: true,
		},
		{
			name:   "string true",
			expr:   `"true"`,
			isTrue: true,
		},
		{
			name:    "boolean false",
			expr:    `false`,
			isFalse: true,
		},
		{
			name:    "string false",
			expr:    `"false"`,
			isFalse: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attr := newTestAttribute(t, tt.expr, nil)
			assert.Equal(t, tt.isTrue, attr.IsTrue())
			assert.Equal(t, tt.isFalse, attr.IsFalse())
		})
	}
}
