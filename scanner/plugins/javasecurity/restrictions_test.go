// Copyright 2025 PQCA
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

package javasecurity

import (
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/require"
)

func TestEvaluation(t *testing.T) {
	t.Run("Extracting TLS Rules from security file", func(t *testing.T) {
		component := cyclonedx.Component{
			Name: "RSA",
			CryptoProperties: &cyclonedx.CryptoProperties{
				AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
					ParameterSetIdentifier: "2048",
				},
			},
		}
		algorithmRestriction := AlgorithmRestriction{"RSA", keySizeOperatorGreater, 2048}
		confidenceLevel, err := algorithmRestriction.allowed(&component)
		if err != nil {
			t.Fatal(err)
		}
		println(confidenceLevel)
	})
}

func TestAlgorithmRestrictionNames(t *testing.T) {
	// Check the same algorithm rules against registry names and submitted BOM labels.
	for _, test := range []struct {
		name, family, rule string
		allowed            bool
	}{
		{"SHA256withRSA", "", "SHA256", false},
		{"SHA256withRSA", "", "SHA384", true},
		{"RSA-PSS-SHA-256-MGF1-32", "", "RSA", false},
		{"RSA-PSS-SHA-256-MGF1-32", "", "RSASSA-PSS", false},
		{"RSA-PSS-SHA-256-MGF1-32", "RSASSA-PSS", "SHA256", false},
		{"RSA-PSS-SHA-256-MGF1-32", "RSASSA-PSS", "SHA1", true},
		{"SHA-384", "SHA-2", "SHA256", true},
		{"ECDHE", "ECDH", "ECDH", true},
		{"ECDH-secp256r1", "ECDH", "ECDH", false},
		{"AES-128-GCM", "", "AES", false},
		{"ML-DSA-44", "ML-DSA", "DSA", true},
		{"3DES-CBC", "", "DESede", false},
		{"3DES-CBC", "", "3DES_EDE_CBC", false},
		{"3DES-168-CBC", "3DES", "3DES_EDE_CBC", false},
		{"DES-EDE3-CBC", "", "DES", true},
	} {
		t.Run(test.name+"/"+test.rule, func(t *testing.T) {
			component := cyclonedx.Component{
				Name: test.name,
				CryptoProperties: &cyclonedx.CryptoProperties{
					AssetType:           cyclonedx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{AlgorithmFamily: test.family},
				},
			}
			rule := AlgorithmRestriction{algorithm: test.rule, keySizeOperator: keySizeOperatorNone}
			allowed, err := rule.allowed(&component)
			require.NoError(t, err)
			require.Equal(t, test.allowed, allowed)
		})
	}
}
