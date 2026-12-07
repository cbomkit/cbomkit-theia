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

package tls

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// protocolComponent builds a TLS protocol component with the named suites,
// the shape the CycloneDX mapper emits.
func protocolComponent(version string, suiteNames []string) *cdx.Component {
	suites := make([]cdx.CipherSuite, 0, len(suiteNames))
	for _, name := range suiteNames {
		suites = append(suites, cdx.CipherSuite{Name: name})
	}
	return &cdx.Component{
		Type: cdx.ComponentTypeCryptographicAsset,
		Name: "TLSv" + version,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: &cdx.CryptoProtocolProperties{
				Type:         cdx.CryptoProtocolTypeTLS,
				Version:      version,
				CipherSuites: &suites,
			},
		},
	}
}

func suiteGroups(proto *cdx.Component) map[string][]string {
	got := map[string][]string{}
	for _, cs := range *proto.CryptoProperties.ProtocolProperties.CipherSuites {
		if cs.TLSGroups != nil {
			got[cs.Name] = *cs.TLSGroups
		}
	}
	return got
}

func TestAddTLSGroups(t *testing.T) {
	suites := []string{"TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256"}
	groups := ParseOpenSSLGroups("X25519MLKEM768:x25519:secp256r1")

	proto13 := protocolComponent("1.3", suites)
	require.NotNil(t, proto13)
	AddTLSGroups(proto13, groups)
	assert.Equal(t, map[string][]string{
		"TLS_AES_128_GCM_SHA256": {"X25519MLKEM768", "x25519", "secp256r1"},
	}, suiteGroups(proto13), "a TLS 1.3 component takes groups only on TLS 1.3 suites")

	proto12 := protocolComponent("1.2", suites)
	require.NotNil(t, proto12)
	AddTLSGroups(proto12, groups)
	assert.Equal(t, map[string][]string{
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": {"x25519", "secp256r1"},
	}, suiteGroups(proto12), "a TLS 1.2 component takes groups only on TLS 1.2 suites")
}

func TestAddTLSGroups_NotAccurate(t *testing.T) {
	proto := protocolComponent("1.3", []string{"TLS_AES_128_GCM_SHA256"})
	require.NotNil(t, proto)

	AddTLSGroups(proto, ParseOpenSSLGroups("DEFAULT:-X25519MLKEM768"))

	for _, cs := range *proto.CryptoProperties.ProtocolProperties.CipherSuites {
		assert.Nil(t, cs.TLSGroups, cs.Name)
	}
}

func TestAddTLSGroups_NilSafe(t *testing.T) {
	AddTLSGroups(nil, ParseOpenSSLGroups("x25519"))
}
