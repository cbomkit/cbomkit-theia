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
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaBaseURL = "http://cyclonedx.org/schema/"

// Vendored from the CycloneDX specification tags 1.6.2 and 1.7.2.
// https://github.com/CycloneDX/specification/releases
//
//go:embed schemas/*/*.json
var schemas embed.FS

var (
	schema16 = sync.OnceValues(func() (*jsonschema.Schema, error) {
		return compileSchema(BOMVersion16, "1.6.2")
	})
	schema17 = sync.OnceValues(func() (*jsonschema.Schema, error) {
		return compileSchema(BOMVersion17, "1.7.2")
	})
)

func schemaURL(version BOMVersion) string {
	return schemaBaseURL + "bom-" + string(version) + ".schema.json"
}

func compileSchema(version BOMVersion, release string) (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(schemaLoader(release))
	return compiler.Compile(schemaURL(version))
}

type schemaLoader string

func (loader schemaLoader) Load(url string) (any, error) {
	// Resolve schema references from the same pinned release without network access.
	name, ok := strings.CutPrefix(url, schemaBaseURL)
	if !ok || strings.Contains(name, "/") {
		return nil, fmt.Errorf("unsupported CycloneDX schema resource %q", url)
	}

	file, err := schemas.Open("schemas/" + string(loader) + "/" + name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return jsonschema.UnmarshalJSON(file)
}

func schemaForVersion(version BOMVersion) (*jsonschema.Schema, error) {
	switch version {
	case BOMVersion16:
		return schema16()
	case BOMVersion17:
		return schema17()
	}
	return nil, fmt.Errorf("unsupported CycloneDX specVersion %q", version)
}

func writeBOMJSON(writer io.Writer, version BOMVersion, value any) error {
	// Validate the entire document before writing any bytes to the destination.
	schema, err := schemaForVersion(version)
	if err != nil {
		return err
	}
	if err := schema.Validate(value); err != nil {
		return schemaValidationError(version, err)
	}

	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func schemaValidationError(version BOMVersion, err error) error {
	// Report a validation path and keyword without logging values from the BOM.
	var violation *jsonschema.ValidationError
	if !errors.As(err, &violation) {
		return fmt.Errorf("CycloneDX %s schema validation failed: %w", version, err)
	}
	for len(violation.Causes) > 0 {
		violation = violation.Causes[0]
	}

	path := "/" + strings.Join(violation.InstanceLocation, "/")
	keyword := strings.Join(violation.ErrorKind.KeywordPath(), "/")
	return fmt.Errorf("CycloneDX %s schema validation failed at %s (%s)", version, path, keyword)
}
