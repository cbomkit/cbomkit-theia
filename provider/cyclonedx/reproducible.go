package cyclonedx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func MakeReproducible(bom *cdx.BOM, inputComponents int) error {
	if bom.Components == nil {
		return nil
	}
	components := *bom.Components
	inputComponents = min(inputComponents, len(components))

	decoded := make([]map[string]any, len(components))
	generated := make(map[string]int)
	for i, component := range components {
		raw, err := json.Marshal(component)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &decoded[i]); err != nil {
			return err
		}
		delete(decoded[i], "bom-ref")
		if i >= inputComponents && component.BOMRef != "" {
			generated[component.BOMRef] = i
		}
	}

	newRefs := make(map[string]string, len(generated))
	rename := func(ref string) string {
		if newRef, ok := newRefs[ref]; ok {
			return newRef
		}
		return ref
	}
	var resolve func(ref string) string
	resolve = func(ref string) string {
		if _, ok := newRefs[ref]; ok {
			return rename(ref)
		}
		newRefs[ref] = ref // a reference cycle, which no mapper creates, keeps the old ref
		encoded, err := json.Marshal(replaceRefs(decoded[generated[ref]], generated, resolve))
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(encoded)
		newRefs[ref] = hex.EncodeToString(sum[:16])
		return newRefs[ref]
	}
	for ref := range generated {
		resolve(ref)
	}

	for i := range components {
		replaced := replaceRefs(decoded[i], generated, rename).(map[string]any)
		if components[i].BOMRef != "" {
			replaced["bom-ref"] = rename(components[i].BOMRef)
		}
		raw, err := json.Marshal(replaced)
		if err != nil {
			return err
		}
		var component cdx.Component
		if err := json.Unmarshal(raw, &component); err != nil {
			return err
		}
		components[i] = component
	}

	tail := slices.Clone(components[inputComponents:])
	slices.SortStableFunc(tail, func(a, b cdx.Component) int { return strings.Compare(a.BOMRef, b.BOMRef) })
	tail = slices.CompactFunc(tail, func(a, b cdx.Component) bool { return a.BOMRef != "" && a.BOMRef == b.BOMRef })
	components = append(components[:inputComponents], tail...)
	bom.Components = &components

	if bom.Dependencies != nil {
		for i := range *bom.Dependencies {
			dependency := &(*bom.Dependencies)[i]
			dependency.Ref = rename(dependency.Ref)
			if dependency.Dependencies != nil {
				dependsOn := *dependency.Dependencies
				for j := range dependsOn {
					dependsOn[j] = rename(dependsOn[j])
				}
				slices.Sort(dependsOn)
				*dependency.Dependencies = slices.Compact(dependsOn)
			}
		}
	}
	return nil
}

func replaceRefs(value any, refs map[string]int, replace func(string) string) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			out[key] = replaceRefs(child, refs, replace)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = replaceRefs(child, refs, replace)
		}
		return out
	case string:
		if _, ok := refs[v]; ok {
			return replace(v)
		}
	}
	return value
}
