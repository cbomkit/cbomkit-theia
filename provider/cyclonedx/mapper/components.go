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
	"cmp"
	"encoding/base64"
	"path/filepath"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/google/uuid"
)

// Mapper converts detector findings into components for a target CycloneDX version.
type Mapper struct {
	version cyclonedx.BOMVersion
}

// New selects the BOM version used when mapping findings.
func New(version cyclonedx.BOMVersion) Mapper {
	return Mapper{version: version}
}

func (m Mapper) algorithmComponent(algorithm cryptography.Algorithm, evidence *cdx.Evidence) cdx.Component {
	// Map the algorithm details shared by both supported CycloneDX versions.
	properties := &cdx.CryptoAlgorithmProperties{
		Primitive:              cdx.CryptoPrimitive(algorithm.Primitive),
		ParameterSetIdentifier: algorithm.ParameterSet,
		Mode:                   cdx.CryptoAlgorithmMode(algorithm.Mode),
	}
	m.setAlgorithmCurve(properties, algorithm.Curve)
	switch algorithm.Padding {
	case cryptography.PKCS1v15:
		properties.Padding = cdx.CryptoPaddingPKCS1v15
	case cryptography.PSS, cryptography.MD2:
		properties.Padding = cdx.CryptoPaddingOther
	}
	if len(algorithm.Functions) > 0 {
		functions := make([]cdx.CryptoFunction, 0, len(algorithm.Functions))
		for _, function := range algorithm.Functions {
			functions = append(functions, cdx.CryptoFunction(function))
		}
		properties.CryptoFunctions = &functions
	}

	// Give the algorithm a BOM reference for use by the plugin's other components.
	return cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   algorithm.Name,
		BOMRef: uuid.NewString(),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: properties,
			OID:                 algorithm.OID,
		},
		Evidence: evidence,
	}
}

func (m Mapper) setAlgorithmCurve(properties *cdx.CryptoAlgorithmProperties, curve cryptography.Curve) {
	// Preserve the legacy spelling when writing Ed25519 to the free-text field.
	name := string(curve)
	if curve == cryptography.CurveEd25519 {
		name = "Ed25519"
	}

	// Use the registered identifier when the selected schema supports it.
	switch m.version {
	case cyclonedx.BOMVersion16:
		properties.Curve = name
	case cyclonedx.BOMVersion17:
		if registered := registeredCurveName(curve); registered != "" {
			properties.EllipticCurve = registered
		} else {
			properties.Curve = name
		}
	}
}

func registeredCurveName(curve cryptography.Curve) string {
	switch curve {
	case cryptography.CurveP192, cryptography.CurveP224, cryptography.CurveP256, cryptography.CurveP384,
		cryptography.CurveP521, cryptography.CurveSecp256k1, cryptography.CurveSect163k1, cryptography.CurveSect163r2,
		cryptography.CurveSect233k1, cryptography.CurveSect233r1, cryptography.CurveSect283k1, cryptography.CurveSect283r1,
		cryptography.CurveSect409k1, cryptography.CurveSect409r1, cryptography.CurveSect571k1, cryptography.CurveSect571r1:
		return "secg/" + string(curve)
	case cryptography.CurveBrainpoolP256r1, cryptography.CurveBrainpoolP384r1, cryptography.CurveBrainpoolP512r1:
		return "brainpool/" + string(curve)
	case cryptography.CurveX25519, cryptography.CurveX448:
		return "other/" + string(curve)
	case cryptography.CurveEd25519:
		return "other/Ed25519"
	case cryptography.CurveEd448:
		return "other/Ed448"
	}
	return ""
}

func (m Mapper) keyComponent(material cryptography.Key, evidence *cdx.Evidence) cdx.Component {
	// Record the key type and encode only public key data.
	properties := &cdx.RelatedCryptoMaterialProperties{
		Type: cdx.RelatedCryptoMaterialTypePublicKey,
		Size: material.SizeBits,
	}
	if material.Private {
		properties.Type = cdx.RelatedCryptoMaterialTypePrivateKey
		properties.Format = "PEM"
	} else if len(material.PublicDER) > 0 {
		properties.Format = "DER"
		properties.Value = base64.StdEncoding.EncodeToString(material.PublicDER)
	}

	// Give the key a BOM reference for use by the plugin's other components.
	return cdx.Component{
		Type:        cdx.ComponentTypeCryptographicAsset,
		Name:        cmp.Or(material.Name, material.Algorithm.Name),
		Description: material.Description,
		BOMRef:      uuid.NewString(),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:                       cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: properties,
			OID:                             material.Algorithm.OID,
		},
		Evidence: evidence,
	}
}

// File maps a file and its collected properties into the BOM.
func (m Mapper) File(path, description string, properties []cdx.Property) cdx.Component {
	return cdx.Component{
		Type:        cdx.ComponentTypeFile,
		Name:        filepath.Base(path),
		Description: description,
		BOMRef:      uuid.NewString(),
		Properties:  &properties,
		Evidence:    fileEvidence(path, nil),
	}
}

func fileEvidence(path string, line *int) *cdx.Evidence {
	return &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{{Location: path, Line: line}}}
}
