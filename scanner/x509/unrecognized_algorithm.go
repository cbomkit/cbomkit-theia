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

package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
)

// crypto/x509 parses certificates whose signature or public key algorithm it does not know
// (for example SLH-DSA or composite signatures), but reports them only as
// x509.UnknownSignatureAlgorithm / x509.UnknownPublicKeyAlgorithm. The helpers in this file read the
// algorithm identifiers straight from the DER encoding so that such certificates still end up in the CBOM
// instead of being dropped.

// The outer structure of an X.509 certificate, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type rawCertificateStructure struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

// The SubjectPublicKeyInfo structure, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type rawSubjectPublicKeyInfoStructure struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// An algorithm that crypto/x509 does not know, but that we can name from its OID
type namedAlgorithm struct {
	name                   string
	parameterSetIdentifier string
	publicKeySize          int // size of the encoded public key in bytes
}

// OIDs of the SLH-DSA parameter sets (FIPS 205). In X.509 the same OID identifies the public key and the
// signature algorithm, and the parameters field is absent.
// See: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
// and https://www.rfc-editor.org/rfc/rfc9909.html
var namedAlgorithmsByOID = map[string]namedAlgorithm{
	"2.16.840.1.101.3.4.3.20": {name: "SLH-DSA-SHA2-128s", parameterSetIdentifier: "128s", publicKeySize: 32},
	"2.16.840.1.101.3.4.3.21": {name: "SLH-DSA-SHA2-128f", parameterSetIdentifier: "128f", publicKeySize: 32},
	"2.16.840.1.101.3.4.3.22": {name: "SLH-DSA-SHA2-192s", parameterSetIdentifier: "192s", publicKeySize: 48},
	"2.16.840.1.101.3.4.3.23": {name: "SLH-DSA-SHA2-192f", parameterSetIdentifier: "192f", publicKeySize: 48},
	"2.16.840.1.101.3.4.3.24": {name: "SLH-DSA-SHA2-256s", parameterSetIdentifier: "256s", publicKeySize: 64},
	"2.16.840.1.101.3.4.3.25": {name: "SLH-DSA-SHA2-256f", parameterSetIdentifier: "256f", publicKeySize: 64},
	"2.16.840.1.101.3.4.3.26": {name: "SLH-DSA-SHAKE-128s", parameterSetIdentifier: "128s", publicKeySize: 32},
	"2.16.840.1.101.3.4.3.27": {name: "SLH-DSA-SHAKE-128f", parameterSetIdentifier: "128f", publicKeySize: 32},
	"2.16.840.1.101.3.4.3.28": {name: "SLH-DSA-SHAKE-192s", parameterSetIdentifier: "192s", publicKeySize: 48},
	"2.16.840.1.101.3.4.3.29": {name: "SLH-DSA-SHAKE-192f", parameterSetIdentifier: "192f", publicKeySize: 48},
	"2.16.840.1.101.3.4.3.30": {name: "SLH-DSA-SHAKE-256s", parameterSetIdentifier: "256s", publicKeySize: 64},
	"2.16.840.1.101.3.4.3.31": {name: "SLH-DSA-SHAKE-256f", parameterSetIdentifier: "256f", publicKeySize: 64},
}

// Look up an algorithm identifier. Named algorithms are only accepted with absent parameters, as their
// specifications require; anything else is reported by OID only.
func lookupAlgorithm(algorithm pkix.AlgorithmIdentifier) (string, namedAlgorithm, bool) {
	oid := algorithm.Algorithm.String()
	if len(algorithm.Parameters.FullBytes) != 0 {
		return oid, namedAlgorithm{}, false
	}
	named, ok := namedAlgorithmsByOID[oid]
	return oid, named, ok
}

// Get the OID of the algorithm the issuer used to sign this certificate, read from the DER encoding
func (x509CertificateWithMetadata *CertificateWithMetadata) getRawSignatureAlgorithmOID() (string, namedAlgorithm, bool, error) {
	var cert rawCertificateStructure
	if _, err := asn1.Unmarshal(x509CertificateWithMetadata.Raw, &cert); err != nil {
		return "", namedAlgorithm{}, false, err
	}
	if len(cert.SignatureAlgorithm.Algorithm) == 0 {
		return "", namedAlgorithm{}, false, asn1.StructuralError{Msg: "empty signature algorithm identifier"}
	}
	oid, named, ok := lookupAlgorithm(cert.SignatureAlgorithm)
	return oid, named, ok, nil
}

// Get the OID of the public key algorithm and the length of the public key in bits, read from the DER encoding
func (x509CertificateWithMetadata *CertificateWithMetadata) getRawPublicKeyAlgorithmOID() (string, namedAlgorithm, bool, int, error) {
	var publicKeyInfo rawSubjectPublicKeyInfoStructure
	if _, err := asn1.Unmarshal(x509CertificateWithMetadata.RawSubjectPublicKeyInfo, &publicKeyInfo); err != nil {
		return "", namedAlgorithm{}, false, 0, err
	}
	if len(publicKeyInfo.Algorithm.Algorithm) == 0 {
		return "", namedAlgorithm{}, false, 0, asn1.StructuralError{Msg: "empty public key algorithm identifier"}
	}
	oid, named, ok := lookupAlgorithm(publicKeyInfo.Algorithm)
	return oid, named, ok, publicKeyInfo.PublicKey.BitLength, nil
}

// Generate the CycloneDX component for a signature algorithm that crypto/x509 does not know.
// If the OID is not one we can name, the OID itself is used as the name and no other properties are claimed.
func getUnrecognizedSignatureAlgorithmComponent(path string, oid string, named namedAlgorithm, isNamed bool) cdx.Component {
	comp := getGenericSignatureAlgorithmComponent(path)
	comp.Name = oid
	comp.CryptoProperties.OID = oid
	if isNamed {
		comp.Name = named.name
		comp.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier = named.parameterSetIdentifier
		comp.CryptoProperties.AlgorithmProperties.CryptoFunctions = &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}
	}
	return comp
}

// Generate the CycloneDX component for a public key algorithm that crypto/x509 does not know.
// For an unnamed OID we cannot know whether it is a signature, KEM or other algorithm, so no primitive is set.
func getUnrecognizedPublicKeyAlgorithmComponent(path string, oid string, named namedAlgorithm, isNamed bool) cdx.Component {
	if isNamed {
		// All named algorithms are signature algorithms
		return getUnrecognizedSignatureAlgorithmComponent(path, oid, named, isNamed)
	}
	comp := getGenericPublicKeyAlgorithmComponent(path)
	comp.Name = oid
	comp.CryptoProperties.OID = oid
	return comp
}

// Generate the CycloneDX component for a public key whose algorithm crypto/x509 does not know.
// The key size is only reported when it matches the size defined for a named parameter set.
func (x509CertificateWithMetadata *CertificateWithMetadata) getUnrecognizedPublicKeyComponent() (*cdx.Component, error) {
	oid, named, isNamed, bitLength, err := x509CertificateWithMetadata.getRawPublicKeyAlgorithmOID()
	if err != nil {
		return nil, err
	}
	component := &cdx.Component{
		Type:   cdx.ComponentTypeCryptographicAsset,
		Name:   oid,
		BOMRef: uuid.New().String(),
		CryptoProperties: &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial,
			RelatedCryptoMaterialProperties: &cdx.RelatedCryptoMaterialProperties{
				Type:   cdx.RelatedCryptoMaterialTypePublicKey,
				Format: "DER", // The value is the DER encoded SubjectPublicKeyInfo
				Value:  base64.StdEncoding.EncodeToString(x509CertificateWithMetadata.RawSubjectPublicKeyInfo),
			},
			OID: oid,
		},
	}
	if isNamed {
		component.Name = named.name
		if bitLength == named.publicKeySize*8 {
			size := bitLength
			component.CryptoProperties.RelatedCryptoMaterialProperties.Size = &size
		}
	}
	return component, nil
}
