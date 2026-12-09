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
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/google/uuid"
)

// Keys maps parsed keys, including their encryption algorithms when available.
func (m Mapper) Keys(finding cryptography.KeyFinding, path string, line int, description string) []cdx.Component {
	components := make([]cdx.Component, 0, len(finding.Keys)+3)
	evidence := fileEvidence(path, &line)

	// Link the encrypted key to its cipher and record its KDF when known.
	if encryption := finding.Encryption; encryption != nil {
		cipher := m.keyProtectionAlgorithmComponent(encryption.Cipher, evidence)
		encryptedKey := m.keyComponent(cryptography.Key{Name: "encrypted-private-key", Private: true}, evidence)
		encryptedKey.CryptoProperties.RelatedCryptoMaterialProperties.SecuredBy = &cdx.SecuredBy{
			Mechanism:    "Software",
			AlgorithmRef: cdx.BOMReference(cipher.BOMRef),
		}
		components = append(components, encryptedKey, cipher)
		if encryption.KDF != nil {
			components = append(components, m.keyProtectionAlgorithmComponent(*encryption.KDF, evidence))
		}
	}

	// Include the parsed keys and any public key from the encryption header.
	for _, material := range finding.Keys {
		components = append(components, m.keyComponent(material, evidence))
	}

	// Preserve any key-specific description alongside the detector's description.
	for i := range components {
		if components[i].Description != "" {
			components[i].Description = strings.Join([]string{components[i].Description, description}, ";")
		} else {
			components[i].Description = description
		}
	}
	return components
}

func (m Mapper) keyProtectionAlgorithmComponent(algorithm cryptography.Algorithm, evidence *cdx.Evidence) cdx.Component {
	// Preserve the existing BOM fields for encrypted keys when the registry supplies an OID.
	algorithm.OID = ""
	return m.algorithmComponent(algorithm, evidence)
}

// Secret maps a detected secret and the location of its match.
func (m Mapper) Secret(name, description string, kind cdx.RelatedCryptoMaterialType, path string, line int) cdx.Component {
	// Give separate matches distinct references even when they share a rule and source line.
	return cdx.Component{
		Name:        name,
		Description: description,
		Type:        cdx.ComponentTypeCryptographicAsset,
		BOMRef:      uuid.NewString(),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type: kind,
			},
		},
		Evidence: fileEvidence(path, &line),
	}
}
