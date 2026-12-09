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

package javasecurity

import (
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/magiconair/properties"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestJDKPath(t *testing.T) {
	type args struct {
		dockerConfig v1.Config
	}
	tests := []struct {
		name      string
		args      args
		wantValue string
		wantOk    bool
	}{
		{
			name: "Test 1",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"java", "-jar", "app.jar"},
				},
			},
			wantValue: "",
			wantOk:    false,
		},
		{
			name: "Test 2",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"java", "-jar", "app.jar"},
					Env: []string{"JAVA_HOME=/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
		{
			name: "Test 3",
			args: args{
				dockerConfig: v1.Config{
					Cmd: []string{"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64/bin/java", "-jar", "app.jar"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
		{
			name: "Test 4",
			args: args{
				dockerConfig: v1.Config{
					Entrypoint: []string{"/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64/bin/java", "-jar", "app.jar"},
				},
			},
			wantValue: "/usr/lib/jvm/java-1.8.0-openjdk-1.8.0.292.b10-0.el8_4.x86_64",
			wantOk:    true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotValue, gotOk := getJDKPath(tt.args.dockerConfig)
			if gotValue != tt.wantValue {
				t.Errorf("getJDKPathFromRunCommand() gotValue = %v, want %v", gotValue, tt.wantValue)
			}
			if gotOk != tt.wantOk {
				t.Errorf("getJDKPathFromRunCommand() gotOk = %v, want %v", gotOk, tt.wantOk)
			}
		})
	}
}

func TestExtractTLSRules(t *testing.T) {
	// Keep valid rules even when the property contains unsupported or malformed entries.
	props := properties.NewProperties()
	_, _, err := props.Set(tlsDisabledAlgorithmsProperty, "SHA384, RSA keySize <, RSA jdkCA, , EC keySize <224")
	require.NoError(t, err)

	javaSecurity := New(*props, "java.security")
	require.Equal(t, []AlgorithmRestriction{
		{algorithm: "SHA384", keySizeOperator: keySizeOperatorNone},
		{algorithm: "EC", keySizeOperator: keySizeOperatorLower, keySize: 224},
	}, javaSecurity.extractTLSRules())
}

func TestParseTLSRuleKeySizeComparisons(t *testing.T) {
	// Check the parser and evaluator together on sizes below, at, and above the limit.
	for _, test := range []struct {
		operator string
		disabled [3]bool
	}{
		{"<", [3]bool{true, false, false}},
		{"<=", [3]bool{true, true, false}},
		{"==", [3]bool{false, true, false}},
		{"!=", [3]bool{true, false, true}},
		{">=", [3]bool{false, true, true}},
		{">", [3]bool{false, false, true}},
	} {
		t.Run(test.operator, func(t *testing.T) {
			rule, err := parseTLSRule("RSA keySize " + test.operator + " 2048")
			require.NoError(t, err)

			component := cyclonedx.Component{
				Name: "RSA",
				CryptoProperties: &cyclonedx.CryptoProperties{
					AssetType:           cyclonedx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{},
				},
			}
			for i, size := range []string{"1024", "2048", "4096"} {
				component.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier = size
				allowed, err := rule.allowed(&component)
				require.NoError(t, err)
				require.Equal(t, !test.disabled[i], allowed, "key size %s", size)
			}
		})
	}
}

func TestParseTLSRuleRejectsUnsupportedAndMalformedEntries(t *testing.T) {
	// None of these entries can be evaluated as an unconditional algorithm restriction.
	for _, entry := range []string{
		"", "RSA keySize", "RSA keySize >", "RSA keySize | 2048", "RSA keySize < 2147483648",
		"RSA keySize < 2048 & usage TLSServer", "RSA jdkCA", "SHA1 denyAfter 2025-01-01",
		"SHA1 usage HandshakeSignature", "include jdk.disabled.namedCurves", "TLS_RSA_*",
	} {
		t.Run(entry, func(t *testing.T) {
			_, err := parseTLSRule(entry)
			require.Error(t, err)
		})
	}
}

func TestUpdateComponent(t *testing.T) {
	t.Run("Extracting TLS Rules from security file", func(t *testing.T) {
		props := properties.NewProperties()
		_, _, err := props.Set("jdk.tls.disabledAlgorithms", "SHA384, RSA keySize < 4096")
		if err != nil {
			t.Error("could not prepare java.security file")
		}

		javaSecurity := New(*props, "java.security")
		javaSecurity.tlsDisabledAlgorithms = javaSecurity.extractTLSRules()

		assert.NoError(t, err)
		assert.Len(t, javaSecurity.tlsDisabledAlgorithms, 2)

		component := cyclonedx.Component{
			Name:   "RSA-2048",
			BOMRef: uuid.New().String(),
			Type:   cyclonedx.ComponentTypeCryptographicAsset,
			Evidence: &cyclonedx.Evidence{
				Occurrences: &[]cyclonedx.EvidenceOccurrence{
					{
						Location: "src/main/java/com/mastercard/developer/utils/EncryptionUtils.java",
					},
				},
			},
			CryptoProperties: &cyclonedx.CryptoProperties{
				AssetType: cyclonedx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
					Primitive:              cyclonedx.CryptoPrimitivePKE,
					ParameterSetIdentifier: "2048",
				},
				OID: "1.2.840.113549.1.1.1",
			},
		}

		err = javaSecurity.updateComponent(&component, &[]cyclonedx.Component{component})
		assert.NoError(t, err)
		assert.Len(t, *component.Properties, 3)
	})
}
