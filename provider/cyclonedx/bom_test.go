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
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/require"
)

func TestWriteBOMRejectsInvalidOutputBeforeWriting(t *testing.T) {
	// A field added in 1.7 must fail validation if it reaches a 1.6 BOM.
	bom, err := NewBOMWithMetadata(BOMVersion16)
	require.NoError(t, err)
	AddComponents(bom, []cdx.Component{{
		Type: cdx.ComponentTypeCryptographicAsset,
		Name: "Ed25519",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{EllipticCurve: "other/Ed25519"},
		},
	}})

	// A validation failure must leave stdout untouched.
	var output bytes.Buffer
	err = WriteBOM(bom, &output)
	require.ErrorContains(t, err, "CycloneDX 1.6 schema validation failed at /components/0/cryptoProperties/algorithmProperties")
	require.Empty(t, output.String())
}

var testfileFolder = "./testfiles"

var tests = []struct {
	in  string
	err bool
}{
	{testfileFolder + "/algorithm.json", false},
	{testfileFolder + "/algorithmBroken.json", true},
	{testfileFolder + "/protocol.json", false},
}

// Test if the BOMs are parsed as expected
func TestParseBOM(t *testing.T) {
	for _, test := range tests {
		t.Run(test.in, func(t *testing.T) {
			inReader, _ := os.Open(test.in)
			_, err := ParseBOM(inReader)
			if (err != nil) != test.err {
				t.Fatalf("Failed to parse %v", test.in)
			}
		})
	}
}

func TestNewBOMWithMetadata(t *testing.T) {
	// Verify that both supported versions produce matching schema identifiers.
	cases := []struct {
		version BOMVersion
		want    cdx.SpecVersion
		schema  string
		xmlns   string
	}{
		{
			version: BOMVersion16,
			want:    cdx.SpecVersion1_6,
			schema:  "http://cyclonedx.org/schema/bom-1.6.schema.json",
			xmlns:   "http://cyclonedx.org/schema/bom/1.6",
		},
		{
			version: BOMVersion17,
			want:    cdx.SpecVersion1_7,
			schema:  "http://cyclonedx.org/schema/bom-1.7.schema.json",
			xmlns:   "http://cyclonedx.org/schema/bom/1.7",
		},
	}
	for _, tc := range cases {
		t.Run(string(tc.version), func(t *testing.T) {
			bom, err := NewBOMWithMetadata(tc.version)
			require.NoError(t, err)
			require.Equal(t, tc.want, bom.SpecVersion)
			require.Equal(t, tc.schema, bom.JSONSchema)
			require.Equal(t, tc.xmlns, bom.XMLNS)
			require.Equal(t, 1, bom.Version)
		})
	}

	// Reject versions for which Theia has no plugin entry point.
	t.Run("unsupported", func(t *testing.T) {
		bom, err := NewBOMWithMetadata(BOMVersion("1.8"))
		require.ErrorContains(t, err, `unsupported CycloneDX specVersion "1.8"`)
		require.Nil(t, bom)
	})
}

func TestParseBOMVersion(t *testing.T) {
	// Exercise supported, older, future, and missing versions at the input boundary.
	cases := []struct {
		name    string
		version string
		want    cdx.SpecVersion
		wantErr string
	}{
		{name: "1.6", version: "1.6", want: cdx.SpecVersion1_6},
		{name: "1.7", version: "1.7", want: cdx.SpecVersion1_7},
		{name: "older", version: "1.5", wantErr: `unsupported CycloneDX specVersion "1.5"`},
		{name: "future", version: "1.8", wantErr: `unsupported CycloneDX specVersion "1.8"`},
		{name: "missing", wantErr: "missing specVersion"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Include a revision to check that it is decoded separately from specVersion.
			input := struct {
				Format      string `json:"bomFormat"`
				SpecVersion string `json:"specVersion,omitempty"`
				Revision    int    `json:"version"`
			}{Format: cdx.BOMFormat, SpecVersion: tc.version, Revision: 4}
			data, err := json.Marshal(input)
			require.NoError(t, err)

			// Verify the decoded model or the diagnostic listing Theia's supported versions.
			bom, err := ParseBOM(strings.NewReader(string(data)))
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.ErrorContains(t, err, "supported versions: 1.6, 1.7")
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, bom.SpecVersion)
			require.Equal(t, 4, bom.Version)
		})
	}
}
