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

package x509

import (
	"crypto/ed25519"
	"crypto/x509/pkix"
	"fmt"
	"slices"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const ed25519OID = "1.3.101.112"

// Metadata and validation rules for a signature algorithm identified by its OID.
type signatureAlgorithmDefinition struct {
	name                   string
	primitive              cdx.CryptoPrimitive
	parameterSetIdentifier string
	cryptoFunctions        []cdx.CryptoFunction
	publicKeySizeBytes     int  // Zero means the definition has no fixed public-key size.
	signatureSizeBytes     *int // Nil disables the signature length check.
	parametersMustBeAbsent bool
}

// Ed25519 (RFC 8410), ML-DSA (RFC 9881), and pure SLH-DSA (RFC 9909) all require absent parameters.
// See https://www.rfc-editor.org/rfc/rfc9909.html#appendix-B for the SLH-DSA sizes.
var signatureAlgorithmDefinitionsByOID = map[string]signatureAlgorithmDefinition{
	ed25519OID:                signatureAlgorithmWithoutParameters("Ed25519", "", ed25519.PublicKeySize, nil),
	"2.16.840.1.101.3.4.3.17": signatureAlgorithmWithoutParameters("ML-DSA-44", "44", 1312, nil),
	"2.16.840.1.101.3.4.3.18": signatureAlgorithmWithoutParameters("ML-DSA-65", "65", 1952, nil),
	"2.16.840.1.101.3.4.3.19": signatureAlgorithmWithoutParameters("ML-DSA-87", "87", 2592, nil),
	"2.16.840.1.101.3.4.3.20": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-128s", "128s", 32, new(7856)),
	"2.16.840.1.101.3.4.3.21": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-128f", "128f", 32, new(17088)),
	"2.16.840.1.101.3.4.3.22": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-192s", "192s", 48, new(16224)),
	"2.16.840.1.101.3.4.3.23": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-192f", "192f", 48, new(35664)),
	"2.16.840.1.101.3.4.3.24": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-256s", "256s", 64, new(29792)),
	"2.16.840.1.101.3.4.3.25": signatureAlgorithmWithoutParameters("SLH-DSA-SHA2-256f", "256f", 64, new(49856)),
	"2.16.840.1.101.3.4.3.26": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-128s", "128s", 32, new(7856)),
	"2.16.840.1.101.3.4.3.27": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-128f", "128f", 32, new(17088)),
	"2.16.840.1.101.3.4.3.28": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-192s", "192s", 48, new(16224)),
	"2.16.840.1.101.3.4.3.29": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-192f", "192f", 48, new(35664)),
	"2.16.840.1.101.3.4.3.30": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-256s", "256s", 64, new(29792)),
	"2.16.840.1.101.3.4.3.31": signatureAlgorithmWithoutParameters("SLH-DSA-SHAKE-256f", "256f", 64, new(49856)),
}

func signatureAlgorithmWithoutParameters(name, parameterSetIdentifier string, publicKeySizeBytes int, signatureSizeBytes *int) signatureAlgorithmDefinition {
	return signatureAlgorithmDefinition{
		name:                   name,
		primitive:              cdx.CryptoPrimitiveSignature,
		parameterSetIdentifier: parameterSetIdentifier,
		cryptoFunctions:        []cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify},
		publicKeySizeBytes:     publicKeySizeBytes,
		signatureSizeBytes:     signatureSizeBytes,
		parametersMustBeAbsent: true,
	}
}

func (definition signatureAlgorithmDefinition) validateParameters(identifier pkix.AlgorithmIdentifier) error {
	if definition.parametersMustBeAbsent && len(identifier.Parameters.FullBytes) != 0 {
		return fmt.Errorf("%s algorithm identifier has parameters, expected none", definition.name)
	}
	return nil
}

func (definition signatureAlgorithmDefinition) validateSignature(identifier pkix.AlgorithmIdentifier, bitLength int) error {
	// Check the encoding of the signature algorithm identifier first.
	if err := definition.validateParameters(identifier); err != nil {
		return err
	}

	// Check the exact bit length when the definition specifies a size.
	if definition.signatureSizeBytes == nil {
		return nil
	}
	expectedBits := *definition.signatureSizeBytes * 8
	if bitLength != expectedBits {
		return fmt.Errorf("%s signature is %d bits, expected %d bits", definition.name, bitLength, expectedBits)
	}
	return nil
}

func (definition signatureAlgorithmDefinition) applyToComponent(component *cdx.Component) {
	// Add metadata shared by signature and public-key algorithm components.
	component.Name = definition.name
	properties := component.CryptoProperties.AlgorithmProperties
	properties.ParameterSetIdentifier = definition.parameterSetIdentifier

	// Keep the role inferred from the certificate when the definition leaves it unspecified.
	if definition.primitive != "" {
		properties.Primitive = definition.primitive
	}
	if len(definition.cryptoFunctions) > 0 {
		functions := slices.Clone(definition.cryptoFunctions)
		properties.CryptoFunctions = &functions
	}
}
