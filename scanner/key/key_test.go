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
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateCdxComponent_Ed25519PublicKey(t *testing.T) {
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
			component, err := GenerateCdxComponent(key)
			require.NoError(t, err)
			assert.Equal(t, "ED25519", component.Name)
			properties := component.CryptoProperties.RelatedCryptoMaterialProperties
			assert.Equal(t, cdx.RelatedCryptoMaterialTypePublicKey, properties.Type)
			if assert.NotNil(t, properties.Size) {
				assert.Equal(t, 256, *properties.Size)
			}
			assert.Equal(t, base64.StdEncoding.EncodeToString(expectedValue), properties.Value)
		})
	}
}
