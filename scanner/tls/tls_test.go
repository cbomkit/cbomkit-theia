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

package tls

import (
	"testing"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/stretchr/testify/require"
)

func TestDescribeCipherSuitesPreservesAlgorithmRoles(t *testing.T) {
	// RSA appears as both a key exchange and an authentication algorithm.
	suites := DescribeCipherSuites([]string{"TLS_RSA_WITH_AES_128_CBC_SHA"})
	require.Len(t, suites, 1)
	require.Len(t, suites[0].Algorithms, 3)
	rsa, cipher, digest := suites[0].Algorithms[0], suites[0].Algorithms[1], suites[0].Algorithms[2]
	require.Equal(t, cryptography.FamilyRSA, rsa.Algorithm.Family)
	require.Equal(t, []cryptography.CipherSuiteRole{cryptography.CipherSuiteKeyExchange, cryptography.CipherSuiteAuthentication}, rsa.Roles)

	// The cipher and digest keep their own lengths and roles.
	require.Equal(t, []cryptography.CipherSuiteRole{cryptography.CipherSuiteEncryption}, cipher.Roles)
	require.Equal(t, cryptography.FamilyAES, cipher.Algorithm.Family)
	require.Equal(t, cryptography.CBC, cipher.Algorithm.Mode)
	require.Equal(t, 128, cipher.Algorithm.KeyLengthBits)
	require.Equal(t, []cryptography.CipherSuiteRole{cryptography.CipherSuiteDigest}, digest.Roles)
	require.Equal(t, cryptography.FamilySHA1, digest.Algorithm.Family)
	require.Equal(t, 160, digest.Algorithm.DigestLengthBits)
}

func TestDescribeCipherSuitesPreservesCCMTagLength(t *testing.T) {
	// CCM_8's tag length is separate from the length of its AES key.
	suites := DescribeCipherSuites([]string{"TLS_AES_128_CCM_8_SHA256"})
	require.Len(t, suites, 1)
	require.Len(t, suites[0].Algorithms, 2)
	cipher := suites[0].Algorithms[0]
	require.Equal(t, "AES 128 CCM 8", cipher.SourceName)
	require.Equal(t, cryptography.FamilyAES, cipher.Algorithm.Family)
	require.Equal(t, cryptography.AuthenticatedEncryption, cipher.Algorithm.Primitive)
	require.Equal(t, cryptography.CCM, cipher.Algorithm.Mode)
	require.Equal(t, 128, cipher.Algorithm.KeyLengthBits)
	require.Equal(t, 64, cipher.Algorithm.TagLengthBits)
}
