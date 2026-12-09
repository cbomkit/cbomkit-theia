// Copyright 2024 PQCA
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
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

// BOMVersion identifies the CycloneDX versions Theia supports for creating and enriching BOMs.
type BOMVersion string

const (
	BOMVersion16 BOMVersion = "1.6"
	BOMVersion17 BOMVersion = "1.7"
)

// ParseBOMVersion checks a requested version against the supported CycloneDX versions.
func ParseBOMVersion(value string) (BOMVersion, error) {
	version := BOMVersion(value)
	if _, err := version.specVersion(); err != nil {
		return "", err
	}
	return version, nil
}

func (version BOMVersion) specVersion() (cdx.SpecVersion, error) {
	// Map the selected version to the SDK's specification version.
	switch version {
	case BOMVersion16:
		return cdx.SpecVersion1_6, nil
	case BOMVersion17:
		return cdx.SpecVersion1_7, nil
	case "":
		return 0, fmt.Errorf("CycloneDX BOM is missing specVersion (supported versions: %s, %s)", BOMVersion16, BOMVersion17)
	}
	return 0, fmt.Errorf("unsupported CycloneDX specVersion %q (supported versions: %s, %s)", version, BOMVersion16, BOMVersion17)
}

// NewBOMWithMetadata creates a fresh BOM for the requested CycloneDX version.
func NewBOMWithMetadata(version BOMVersion) (*cdx.BOM, error) {
	// Resolve the version before constructing the BOM header.
	specVersion, err := version.specVersion()
	if err != nil {
		return nil, err
	}

	// Initialize the schema identifiers and metadata for the selected version.
	return &cdx.BOM{
		JSONSchema:   schemaURL(version),
		XMLNS:        schemaBaseURL + "bom/" + string(version),
		BOMFormat:    cdx.BOMFormat,
		SpecVersion:  specVersion,
		Version:      1,
		SerialNumber: "urn:uuid:" + uuid.New().String(),
		Metadata: &cdx.Metadata{
			Timestamp: time.Now().Format(time.RFC3339),
		},
	}, nil
}

// WriteBOM validates and writes a CycloneDX JSON BOM.
func WriteBOM(bom *cdx.BOM, writer io.Writer) error {
	// Convert the SDK model to the JSON value that will be validated and written.
	value, err := bomJSON(bom)
	if err != nil {
		return err
	}
	return writeBOMJSON(writer, BOMVersion(bom.SpecVersion.String()), value)
}

// AddComponents Add components to the given bom
func AddComponents(bom *cdx.BOM, components []cdx.Component) {
	if len(components) > 0 {
		if bom.Components == nil {
			comps := make([]cdx.Component, 0, len(components))
			bom.Components = &comps
		}
		*bom.Components = append(*bom.Components, components...)
	}
}

// AddDependencies Add dependencies to the given bom
func AddDependencies(bom *cdx.BOM, dependencyMap map[cdx.BOMReference][]string) {
	if len(dependencyMap) > 0 {
		if bom.Dependencies == nil {
			deps := make([]cdx.Dependency, 0, len(dependencyMap))
			bom.Dependencies = &deps
		}
		*bom.Dependencies = mergeDependencyStructSlice(*bom.Dependencies, dependencyMapToStructSlice(dependencyMap))
	}
}

// ParseBOM decodes a CycloneDX JSON BOM with a supported specification version.
func ParseBOM(bomReader io.Reader) (*cdx.BOM, error) {
	// Read the whole document so malformed JSON after the BOM is rejected.
	bomBytes, err := io.ReadAll(bomReader)
	if err != nil {
		return new(cdx.BOM), err
	}
	return parseBOM(bomBytes)
}

func parseBOM(bomBytes []byte) (*cdx.BOM, error) {
	// Decode the raw version alongside the SDK model so unsupported versions can be reported by name.
	var input struct {
		cdx.BOM
		SpecVersion BOMVersion `json:"specVersion"`
	}
	log.Debug("Decoding CycloneDX BOM from JSON")
	if err := json.Unmarshal(bomBytes, &input); err != nil {
		return new(cdx.BOM), err
	}

	// Populate the SDK version only after confirming Theia supports it.
	version, err := input.SpecVersion.specVersion()
	if err != nil {
		return new(cdx.BOM), err
	}
	input.BOM.SpecVersion = version
	return &input.BOM, nil
}

func dependencyMapToStructSlice(dependencyMap map[cdx.BOMReference][]string) []cdx.Dependency {
	dependencies := make([]cdx.Dependency, 0)
	for ref, dependsOn := range dependencyMap {
		if dependsOn == nil {
			dependsOn = []string{}
		}
		dependencies = append(dependencies, cdx.Dependency{
			Ref:          string(ref),
			Dependencies: &dependsOn,
		})
	}
	return dependencies
}

func mergeDependencyStructSlice(a []cdx.Dependency, b []cdx.Dependency) []cdx.Dependency {
	for _, bStruct := range b {
		i := indexBomRefInDependencySlice(a, cdx.BOMReference(bStruct.Ref))
		if i != -1 {
			// A submitted dependency can omit dependsOn.
			if a[i].Dependencies == nil {
				a[i].Dependencies = &[]string{}
			}
			for _, s := range *bStruct.Dependencies {
				if !slices.Contains(*a[i].Dependencies, s) {
					*a[i].Dependencies = append(*a[i].Dependencies, s)
				}
			}
		} else {
			a = append(a, bStruct)
		}
	}
	return a
}

// Return index in slice if bomRef is found in slice or -1 if not present
func indexBomRefInDependencySlice(slice []cdx.Dependency, bomRef cdx.BOMReference) int {
	for i, dep := range slice {
		if dep.Ref == string(bomRef) {
			return i
		}
	}
	return -1
}
