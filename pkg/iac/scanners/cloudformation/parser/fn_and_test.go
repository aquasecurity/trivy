package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/cftypes"
)

func Test_resolve_and_value(t *testing.T) {

	property1 := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::Equals": {
				Type: cftypes.List,
				Value: []*Property{
					{
						Type:  cftypes.String,
						Value: "foo",
					},
					{
						Type:  cftypes.String,
						Value: "foo",
					},
				},
			},
		},
	}

	property2 := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::Equals": {
				Type: cftypes.List,
				Value: []*Property{
					{
						Type:  cftypes.String,
						Value: "foo",
					},
					{
						Type:  cftypes.String,
						Value: "foo",
					},
				},
			},
		},
	}
	andProperty := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::And": {
				Type: cftypes.List,
				Value: []*Property{
					property1,
					property2,
				},
			},
		},
	}

	resolvedProperty, success := ResolveIntrinsicFunc(andProperty)
	require.True(t, success)

	assert.True(t, resolvedProperty.IsTrue())
}

func Test_resolve_and_value_not_the_same(t *testing.T) {

	property1 := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::Equals": {
				Type: cftypes.List,
				Value: []*Property{
					{
						Type:  cftypes.String,
						Value: "foo",
					},
					{
						Type:  cftypes.String,
						Value: "bar",
					},
				},
			},
		},
	}

	property2 := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::Equals": {
				Type: cftypes.List,
				Value: []*Property{
					{
						Type:  cftypes.String,
						Value: "foo",
					},
					{
						Type:  cftypes.String,
						Value: "foo",
					},
				},
			},
		},
	}
	andProperty := &Property{
		name: "BucketName",
		Type: cftypes.Map,
		Value: map[string]*Property{
			"Fn::And": {
				Type: cftypes.List,
				Value: []*Property{
					property1,
					property2,
				},
			},
		},
	}

	resolvedProperty, success := ResolveIntrinsicFunc(andProperty)
	require.True(t, success)

	assert.False(t, resolvedProperty.IsTrue())
}

func Test_resolve_and_operands(t *testing.T) {
	tests := []struct {
		name     string
		operands []bool
		want     bool
	}{
		{"all false", []bool{false, false}, false},
		{"one false", []bool{true, false}, false},
		{"all true", []bool{true, true}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var list []*Property
			for _, v := range tt.operands {
				list = append(list, &Property{Type: cftypes.Bool, Value: v})
			}

			prop := &Property{
				name: "BucketName",
				Type: cftypes.Map,
				Value: map[string]*Property{
					"Fn::And": {Type: cftypes.List, Value: list},
				},
			}

			resolved, success := ResolveIntrinsicFunc(prop)
			require.True(t, success)
			assert.Equal(t, tt.want, resolved.IsTrue())
		})
	}
}
