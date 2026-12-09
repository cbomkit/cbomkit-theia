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
// SPDX-License-Identifier: Apache-2.0

package cryptography

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLookupCurve(t *testing.T) {
	// Every canonical name and alias resolves to its own curve, including names that differ only by family.
	for curve, definition := range curveDefinitions {
		names := append([]string{string(curve)}, definition.aliases...)
		for _, name := range names {
			found, ok := LookupCurve(" " + strings.ToUpper(name) + " ")
			require.True(t, ok, "curve name %s", name)
			require.Equal(t, curve, found, "curve name %s", name)
		}
	}

	// Check common equivalent names and preserve the distinction between curve families.
	for name, want := range map[string]Curve{
		"prime256v1":   CurveP256,
		"P-256":        CurveP256,
		"secp256k1":    CurveSecp256k1,
		"x25519":       CurveX25519,
		"Edwards25519": CurveEd25519,
		"B-233":        CurveSect233r1,
	} {
		curve, ok := LookupCurve(name)
		require.True(t, ok)
		require.Equal(t, want, curve)
	}
	unknown, ok := LookupCurve("256")
	require.False(t, ok)
	require.Zero(t, unknown.FieldSizeBits())
}

func TestLookupAlgorithm(t *testing.T) {
	const oid = "2.16.840.1.101.3.4.3.17"

	// Check both the finding and the key sizes used for parsing ML-DSA-44.
	definition, ok := LookupAlgorithm(oid)
	require.True(t, ok)
	require.Equal(t, Algorithm{
		Name:                   "ML-DSA-44",
		OID:                    oid,
		Family:                 FamilyMLDSA,
		Primitive:              Signature,
		ParameterSet:           "44",
		Functions:              []Function{Keygen, Sign, Verify},
		PublicKeyBytes:         1312,
		PrivateKeyBytes:        2560,
		SeedBytes:              32,
		ParametersMustBeAbsent: true,
	}, definition)

	// Callers can modify the result without changing the registry.
	definition.Functions[0] = Digest
	again, ok := LookupAlgorithm(oid)
	require.True(t, ok)
	require.Equal(t, []Function{Keygen, Sign, Verify}, again.Functions)

	_, ok = LookupAlgorithm("1.2.3.4")
	require.False(t, ok)
}

func TestLookupSignatureByNameCopiesParts(t *testing.T) {
	// A composite signature describes the signer and digest separately.
	algorithm, ok := LookupSignatureByName("SHA256-RSA")
	require.True(t, ok)
	require.Len(t, algorithm.Parts, 2)
	require.Equal(t, "RSA", algorithm.Parts[0].Name)
	require.Equal(t, "SHA256", algorithm.Parts[1].Name)

	// Changing a part or its operations must have no effect on later lookups.
	algorithm.Parts[0].Name = "local copy"
	algorithm.Parts[0].Functions[0] = Verify
	again, ok := LookupSignatureByName("SHA256-RSA")
	require.True(t, ok)
	require.Equal(t, "RSA", again.Parts[0].Name)
	require.Equal(t, []Function{Sign}, again.Parts[0].Functions)
}

func TestLookupSignatureByNameCopiesPSSParameters(t *testing.T) {
	// PSS parameters include a hash under the mask generation algorithm.
	algorithm, ok := LookupSignatureByName("SHA256-RSAPSS")
	require.True(t, ok)
	require.NotNil(t, algorithm.PSS)
	require.Len(t, algorithm.PSS.MaskGenerationAlgorithm.Parts, 1)

	// Updating a returned parameter or hash must leave the registry entry intact.
	algorithm.PSS.SaltLengthBytes = 1
	algorithm.PSS.MaskGenerationAlgorithm.Parts[0].Name = "local copy"
	again, ok := LookupSignatureByName("SHA256-RSAPSS")
	require.True(t, ok)
	require.Equal(t, 32, again.PSS.SaltLengthBytes)
	require.Equal(t, "SHA256", again.PSS.MaskGenerationAlgorithm.Parts[0].Name)
}
