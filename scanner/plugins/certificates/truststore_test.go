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

package certificates

import (
	"sort"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const trustStoreFixture = "../../../testdata/os_trust_store/dir"

type certificateFinding struct {
	components int
	locations  []string
	trustStore string
}

func scanCertificates(t *testing.T) map[string]certificateFinding {
	t.Helper()
	bom := cdx.NewBOM()
	bom.Components = &[]cdx.Component{}
	plugin, err := NewCertificatePlugin()
	require.NoError(t, err)
	require.NoError(t, plugin.UpdateBOM17(filesystem.NewPlainFilesystem(trustStoreFixture), bom))

	findings := make(map[string]certificateFinding)
	for _, component := range *bom.Components {
		if component.CryptoProperties == nil || component.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		finding := findings[component.Name]
		finding.components++
		if component.Evidence != nil && component.Evidence.Occurrences != nil {
			for _, occurrence := range *component.Evidence.Occurrences {
				finding.locations = append(finding.locations, occurrence.Location)
			}
		}
		if component.Properties != nil {
			for _, property := range *component.Properties {
				if property.Name == "theia:trust-store" {
					finding.trustStore = property.Value
				}
			}
		}
		sort.Strings(finding.locations)
		findings[component.Name] = finding
	}
	return findings
}

func TestOsTrustStore(t *testing.T) {
	t.Run("certificates reported once w/ OS trust store certificates tagged", func(t *testing.T) {
		assert.Equal(t, map[string]certificateFinding{
			"Distro Root CA A": {
				components: 1,
				locations: []string{
					"etc/ssl/certs/Distro_Root_CA_A.pem",
					"etc/ssl/certs/ca-certificates.crt",
					"usr/share/ca-certificates/mozilla/Distro_Root_CA_A.crt",
				},
				trustStore: "os",
			},
			"Distro Root CA B": {
				components: 1,
				locations:  []string{"etc/ssl/certs/ca-certificates.crt"},
				trustStore: "os",
			},
			// in the trust store but was added
			"Corp Internal CA": {
				components: 1,
				locations: []string{
					"etc/ssl/certs/ca-certificates.crt",
					"usr/local/share/ca-certificates/corp.crt",
				},
			},
			"app.example.test": {components: 1, locations: []string{"app/certs/server.pem"}},
		}, scanCertificates(t))
	})

	t.Run("OS trust store can be excluded", func(t *testing.T) {
		viper.Set("exclude_os_trust_store", true)
		t.Cleanup(func() { viper.Set("exclude_os_trust_store", false) })

		assert.Equal(t, map[string]certificateFinding{
			"Corp Internal CA": {components: 1, locations: []string{"usr/local/share/ca-certificates/corp.crt"}},
			"app.example.test": {components: 1, locations: []string{"app/certs/server.pem"}},
		}, scanCertificates(t))
	})
}
