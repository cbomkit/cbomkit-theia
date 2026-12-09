// Copyright 2026 PQCA
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package cyclonedx

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"reflect"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// BOMDocument keeps the submitted JSON alongside the model used by plugins.
type BOMDocument struct {
	BOM      *cdx.BOM
	original any
	before   any
}

// ReadBOMDocument reads a BOM and captures the model before any plugin changes it.
func ReadBOMDocument(reader io.Reader) (*BOMDocument, error) {
	// Decode both the plugin model and the original JSON, preserving numeric precision.
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	bom, err := parseBOM(data)
	if err != nil {
		return nil, err
	}
	original, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	// The schema accepts an empty tools object, which the SDK cannot encode by itself.
	if bom.Metadata != nil && bom.Metadata.Tools != nil {
		tools := bom.Metadata.Tools
		if tools.Tools == nil && tools.Components == nil && tools.Services == nil {
			bom.Metadata.Tools = nil
		}
	}

	// Capture the model's JSON so differences reflect plugin changes rather than SDK omissions.
	before, err := bomJSON(bom)
	if err != nil {
		return nil, err
	}
	return &BOMDocument{BOM: bom, original: original, before: before}, nil
}

// Write validates and writes the BOM with any plugin changes applied to the submitted JSON.
func (doc *BOMDocument) Write(writer io.Writer) error {
	// Fresh BOMs can be written directly from the plugin model.
	if doc.original == nil {
		return WriteBOM(doc.BOM, writer)
	}

	// Keep the original representation of data that the plugins did not change.
	after, err := bomJSON(doc.BOM)
	if err != nil {
		return err
	}
	merged := applyJSONChanges(doc.original, doc.before, after)
	return writeBOMJSON(writer, BOMVersion(doc.BOM.SpecVersion.String()), merged)
}

func bomJSON(bom *cdx.BOM) (any, error) {
	data, err := json.Marshal(bom)
	if err != nil {
		return nil, err
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(data))
}

// applyJSONChanges applies the model's changes to the original value. Plugins update
// existing entries in place and append new entries at the end of BOM arrays.
func applyJSONChanges(original, before, after any) any {
	// Keep untouched data, including schema fields the SDK does not model.
	if reflect.DeepEqual(before, after) {
		return original
	}

	// Update only the object fields that changed between the two model snapshots.
	originalObject, originalOK := original.(map[string]any)
	beforeObject, beforeOK := before.(map[string]any)
	afterObject, afterOK := after.(map[string]any)
	if originalOK && beforeOK && afterOK {
		result := maps.Clone(originalObject)
		for key, value := range afterObject {
			oldValue, existed := beforeObject[key]
			if !existed {
				result[key] = value
			} else if !reflect.DeepEqual(oldValue, value) {
				result[key] = applyJSONChanges(originalObject[key], oldValue, value)
			}
		}
		for key := range beforeObject {
			if _, exists := afterObject[key]; !exists {
				delete(result, key)
			}
		}
		return result
	}

	// Update existing array entries by position, then append the generated entries.
	originalList, originalOK := original.([]any)
	beforeList, beforeOK := before.([]any)
	afterList, afterOK := after.([]any)
	if originalOK && beforeOK && afterOK && len(originalList) == len(beforeList) && len(afterList) >= len(beforeList) {
		result := slices.Clone(originalList)
		for i := range beforeList {
			result[i] = applyJSONChanges(originalList[i], beforeList[i], afterList[i])
		}
		return append(result, afterList[len(beforeList):]...)
	}

	return after
}
