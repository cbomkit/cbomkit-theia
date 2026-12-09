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
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLookupAlgorithm(t *testing.T) {
	const oid = "2.16.840.1.101.3.4.3.17"

	// Check both the finding and the key sizes used for parsing ML-DSA-44.
	definition, ok := LookupAlgorithm(oid)
	require.True(t, ok)
	require.Equal(t, Algorithm{
		Name:                   "ML-DSA-44",
		OID:                    oid,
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
