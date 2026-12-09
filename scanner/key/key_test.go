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

package key

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDescribeKey_Ed25519PublicKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	expectedValue, err := x509.MarshalPKIXPublicKey(publicKey)
	require.NoError(t, err)

	// crypto/x509 returns Ed25519 public keys by value, e.g. from a parsed certificate
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Ed25519 Test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	for name, key := range map[string]any{
		"value from parsed certificate": cert.PublicKey,
		"pointer":                       &publicKey,
	} {
		t.Run(name, func(t *testing.T) {
			material, err := DescribeKey(key)
			require.NoError(t, err)
			assert.Equal(t, "ED25519", material.Name)
			assert.False(t, material.Private)
			if assert.NotNil(t, material.SizeBits) {
				assert.Equal(t, 256, *material.SizeBits)
			}
			assert.Equal(t, expectedValue, material.PublicDER)
		})
	}
}
