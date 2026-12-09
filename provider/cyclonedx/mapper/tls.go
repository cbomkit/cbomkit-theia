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

package mapper

import (
	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/google/uuid"
)

// TLS maps a protocol and its cipher suites into components and dependencies.
func (m Mapper) TLS(tlsVersion string, suites []cryptography.CipherSuite, path string) ([]cdx.Component, map[cdx.BOMReference][]string) {
	// Give each suite's algorithms BOM references and record the matching identifiers.
	evidence := fileEvidence(path, nil)
	var components []cdx.Component
	var dependencies []string
	refs := make([]cdx.BOMReference, 0)
	cipherSuites := make([]cdx.CipherSuite, 0, len(suites))
	for _, suite := range suites {
		algorithms := make([]cdx.BOMReference, 0, len(suite.Algorithms))
		for _, finding := range suite.Algorithms {
			// Preserve the existing TLS fields while collecting richer detector metadata.
			algorithm := finding.Algorithm
			algorithm.Functions = nil
			algorithm.Padding = ""
			if algorithm.Family != cryptography.FamilyAES || (algorithm.Mode != cryptography.CBC && algorithm.Mode != cryptography.GCM) {
				algorithm.Mode = ""
			}
			component := m.algorithmComponent(algorithm, evidence)
			ref := cdx.BOMReference(component.BOMRef)
			algorithms = append(algorithms, ref)
			refs = append(refs, ref)
			dependencies = append(dependencies, component.BOMRef)
			components = append(components, component)
		}
		cipherSuites = append(cipherSuites, cdx.CipherSuite{
			Name:        suite.Name,
			Algorithms:  &algorithms,
			Identifiers: &suite.Identifiers,
		})
	}

	// Link the protocol to its algorithms using the selected schema.
	protocol := &cdx.CryptoProtocolProperties{
		Type:         cdx.CryptoProtocolTypeTLS,
		Version:      tlsVersion,
		CipherSuites: &cipherSuites,
	}
	switch m.version {
	case cyclonedx.BOMVersion16:
		protocol.CryptoRefArray = &refs
	case cyclonedx.BOMVersion17:
		if len(refs) > 0 {
			related := make([]cdx.RelatedCryptographicAsset, 0, len(refs))
			for _, ref := range refs {
				related = append(related, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: string(ref)})
			}
			protocol.RelatedCryptographicAssets = &related
		}
	}

	// Append the protocol and record its dependency on the emitted algorithm components.
	protocolRef := uuid.NewString()
	components = append(components, cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   "TLSv" + tlsVersion,
		BOMRef: protocolRef,
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:          cdx.CryptoAssetTypeProtocol,
			ProtocolProperties: protocol,
		},
		Evidence: evidence,
	})
	if len(dependencies) == 0 {
		return components, nil
	}
	return components, map[cdx.BOMReference][]string{cdx.BOMReference(protocolRef): dependencies}
}
