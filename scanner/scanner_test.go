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

package scanner

import (
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/cbomkit/cbomkit-theia/scanner/plugins"
	"github.com/stretchr/testify/require"
)

type recordingPlugin struct {
	versions []cyclonedx.BOMVersion
	bom      *cdx.BOM
}

func (*recordingPlugin) GetName() string        { return "recording plugin" }
func (*recordingPlugin) GetExplanation() string { return "records the selected version" }
func (*recordingPlugin) GetType() plugins.PluginType {
	return plugins.PluginTypeAppend
}

func (plugin *recordingPlugin) UpdateBOM16(_ filesystem.Filesystem, bom *cdx.BOM) error {
	plugin.versions = append(plugin.versions, cyclonedx.BOMVersion16)
	plugin.bom = bom
	return nil
}

func (plugin *recordingPlugin) UpdateBOM17(_ filesystem.Filesystem, bom *cdx.BOM) error {
	plugin.versions = append(plugin.versions, cyclonedx.BOMVersion17)
	plugin.bom = bom
	return nil
}

func TestScanDispatchesByBOMVersion(t *testing.T) {
	for _, version := range []cyclonedx.BOMVersion{cyclonedx.BOMVersion16, cyclonedx.BOMVersion17} {
		t.Run(string(version), func(t *testing.T) {
			// Select the version from a decoded input BOM as the CLI does.
			input := `{"bomFormat":"CycloneDX","specVersion":"` + string(version) + `"}`
			bom, err := cyclonedx.ParseBOM(strings.NewReader(input))
			require.NoError(t, err)
			plugin := new(recordingPlugin)
			scan := newScanner([]plugins.Plugin{plugin})

			// Verify that only the matching method receives the input BOM.
			_, err = scan.scan(bom, nil, cyclonedx.BOMVersion(bom.SpecVersion.String()))
			require.NoError(t, err)
			require.Equal(t, []cyclonedx.BOMVersion{version}, plugin.versions)
			require.Same(t, bom, plugin.bom)
		})
	}
}
