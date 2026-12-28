package parser

import (
	"maps"
	"reflect"

	"github.com/zclconf/go-cty/cty"

	"github.com/aquasecurity/trivy/pkg/iac/terraform"
)

// maxEvaluations limits how often everything is evaluated for nullInputs. More
// than two are only needed if using a default makes another argument null. The
// limit is also reached if the key of a module instance is a generated ID, as
// it is different in each evaluation.
const maxEvaluations = 5

// nullInputs holds the module arguments that are null and are passed to a
// variable with "nullable = false". Terraform uses the default of the variable
// for them, so they are evaluated as if they were not set.
//
// Whether an argument is null is only known once everything is evaluated, and
// expanded blocks are never collapsed again. So the arguments are collected
// after an evaluation, and then everything is evaluated again from the start.
//
// The value is false for an argument that stopped being null in a later
// evaluation. It is not omitted again, so that the evaluations always end.
type nullInputs map[string]bool

func nullInputKey(module *terraform.Block, name string) string {
	return module.FullName() + ":" + name
}

// updateNullInputs updates the null arguments of all submodules, and reports
// whether there was a change. The given inputs are the ones of this module.
// Unlike e.inputVars, an unknown input is not replaced with null.
func (e *evaluator) updateNullInputs(inputs map[string]cty.Value) bool {
	changed := false
	scope := e.exactScope(inputs)

	for _, sm := range e.submodules {
		module := sm.definition.Definition
		smInputs := exactArguments(module, scope)

		for _, variable := range sm.eval.blocks.OfType("variable") {
			val, exists := smInputs[variable.Label()]
			if !exists || variable.GetAttribute("default").IsNil() ||
				!variable.GetAttribute("nullable").IsFalse() {
				continue
			}

			key := nullInputKey(module, variable.Label())
			omitted, seen := e.parentParser.nullInputs[key]
			if omitted != val.IsNull() && (omitted || !seen) {
				omitted = val.IsNull()
				e.parentParser.nullInputs[key] = omitted
				changed = true
			}
			if omitted {
				delete(smInputs, variable.Label())
			}
		}

		if sm.eval.updateNullInputs(smInputs) {
			changed = true
		}
	}
	return changed
}

// exactArguments evaluates the arguments of a module block in the given scope.
func exactArguments(module *terraform.Block, scope map[string]cty.Value) map[string]cty.Value {
	if forEach := module.GetAttribute("for_each"); forEach.IsNotNil() {
		each := cty.DynamicVal
		key := module.Reference().RawKey()
		collection, _ := forEach.ValueInScope(scope).Unmark()
		if collection.IsKnown() && !collection.IsNull() && key.Type() == cty.String && key.IsKnown() {
			value := key // the elements of a set are their own keys
			if ty := collection.Type(); ty.IsObjectType() || ty.IsMapType() {
				var exists bool
				if value, exists = collection.AsValueMap()[key.AsString()]; !exists {
					value = cty.DynamicVal
				}
			}
			each = cty.ObjectVal(map[string]cty.Value{"key": key, "value": value})
		}
		scope = maps.Clone(scope)
		scope["each"] = each
	}

	args := make(map[string]cty.Value)
	for _, attr := range module.GetAttributes() {
		args[attr.Name()] = attr.ValueInScope(scope)
	}
	return args
}

// exactScope returns the variables of this module with a null only where the
// configuration has a null. The evaluation context also has a null for some
// values that could not be resolved. Those are unknown here.
func (e *evaluator) exactScope(inputs map[string]cty.Value) map[string]cty.Value {
	scope := make(map[string]cty.Value)
	for name, val := range e.ctx.Inner().Variables {
		// It is not known where a null in a resource or a module output is from
		if exact, err := cty.Transform(val, nullToUnknown); err == nil {
			scope[name] = exact
		} else {
			scope[name] = cty.DynamicVal
		}
	}

	exact := *e
	exact.inputVars = inputs
	scope["var"] = exact.getValuesByBlockType("variable")

	// a local can refer to other locals
	for range maxContextIterations {
		locals := make(map[string]cty.Value)
		for _, block := range e.blocks.OfType("locals") {
			for _, attr := range block.GetAttributes() {
				locals[attr.Name()] = attr.ValueInScope(scope)
			}
		}
		previous := scope["local"]
		scope["local"] = cty.ObjectVal(locals)
		if reflect.DeepEqual(previous, scope["local"]) {
			break
		}
	}
	return scope
}

func nullToUnknown(_ cty.Path, val cty.Value) (cty.Value, error) {
	if val.IsNull() {
		return cty.UnknownVal(val.Type()), nil
	}
	return val, nil
}
