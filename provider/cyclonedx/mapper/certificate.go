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
	"path/filepath"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/google/uuid"
)

// Certificate maps a certificate, its public key, and its signature dependencies.
func (m Mapper) Certificate(finding cryptography.Certificate) ([]cdx.Component, map[cdx.BOMReference][]string) {
	// Use the same file evidence for the certificate and all its assets.
	evidence := fileEvidence(finding.Path, nil)
	components := make([]cdx.Component, 0, 6)
	dependencies := make(map[cdx.BOMReference][]string)

	// Record the certificate signature and its constituent algorithms.
	var signatureRef cdx.BOMReference
	if finding.Signature.Name != "" {
		signatureRef = m.appendSignatureAlgorithm(finding.Signature, evidence, &components, dependencies)
	}

	// Record the public key and the certificate properties shared by both versions.
	keyAlgorithm := m.algorithmComponent(finding.KeyAlgorithm, evidence)
	publicKey := m.keyComponent(finding.PublicKey, evidence)
	certificate := &cdx.CertificateProperties{
		SubjectName:       finding.Subject,
		IssuerName:        finding.Issuer,
		NotValidBefore:    finding.NotBefore.Format(time.RFC3339),
		NotValidAfter:     finding.NotAfter.Format(time.RFC3339),
		CertificateFormat: finding.Format,
	}
	material := publicKey.CryptoProperties.RelatedCryptoMaterialProperties
	extension := strings.TrimPrefix(filepath.Ext(finding.Path), ".")
	components = append(components, keyAlgorithm, publicKey)

	// Write certificate properties and key links in the selected format.
	switch m.version {
	case cyclonedx.BOMVersion16:
		certificate.CertificateExtension = extension
		certificate.SignatureAlgorithmRef = signatureRef
		certificate.SubjectPublicKeyRef = cdx.BOMReference(publicKey.BOMRef)
		material.AlgorithmRef = cdx.BOMReference(keyAlgorithm.BOMRef)
	case cyclonedx.BOMVersion17:
		certificate.CertificateFileExtension = extension
		var related []cdx.RelatedCryptographicAsset
		if signatureRef != "" {
			related = append(related, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: string(signatureRef)})
		}
		related = append(related, cdx.RelatedCryptographicAsset{Type: "publicKey", Ref: publicKey.BOMRef})
		certificate.RelatedCryptographicAssets = &related
		if extensions := certificateExtensions(finding); len(extensions) > 0 {
			certificate.CertificateExtensions = &extensions
		}
		material.RelatedCryptographicAssets = &[]cdx.RelatedCryptographicAsset{{Type: "algorithm", Ref: keyAlgorithm.BOMRef}}
	}

	// Append the certificate after the assets it links to.
	components = append(components, cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   finding.Subject,
		BOMRef: uuid.NewString(),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:             cdx.CryptoAssetTypeCertificate,
			CertificateProperties: certificate,
		},
		Evidence: evidence,
	})
	return components, dependencies
}

// certificateExtensions lists the extensions CycloneDX 1.7 has a common name for.
func certificateExtensions(finding cryptography.Certificate) []cdx.CertificateExtension {
	var extensions []cdx.CertificateExtension
	if constraints := finding.BasicConstraints; constraints != nil {
		extensions = append(extensions, cdx.CertificateExtension{Common: &cdx.CommonCertificateExtension{
			Name:  cdx.CertExtBasicConstraints,
			Value: basicConstraintsText(*constraints),
		}})
	}
	return extensions
}

// basicConstraintsText writes the extension as OpenSSL prints it, for example "CA:TRUE, pathlen:0".
func basicConstraintsText(constraints cryptography.BasicConstraints) string {
	text := "CA:FALSE"
	if constraints.IsCA {
		text = "CA:TRUE"
	}
	if constraints.PathLen != nil {
		text += ", pathlen:" + strconv.Itoa(*constraints.PathLen)
	}
	return text
}

func (m Mapper) appendSignatureAlgorithm(algorithm cryptography.Algorithm, evidence *cdx.Evidence, components *[]cdx.Component, dependencies map[cdx.BOMReference][]string) cdx.BOMReference {
	// Emit each part before the algorithm that depends on it.
	component := m.algorithmComponent(algorithm, evidence)
	ref := cdx.BOMReference(component.BOMRef)
	for _, part := range algorithm.Parts {
		partRef := m.appendSignatureAlgorithm(part, evidence, components, dependencies)
		dependencies[ref] = append(dependencies[ref], string(partRef))
	}
	*components = append(*components, component)
	return ref
}
