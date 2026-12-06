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

package key

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/scanner/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustParseOID(t *testing.T, dotted string) asn1.ObjectIdentifier {
	t.Helper()
	var oid asn1.ObjectIdentifier
	for _, part := range strings.Split(dotted, ".") {
		arc, err := strconv.Atoi(part)
		require.NoError(t, err)
		oid = append(oid, arc)
	}
	return oid
}

func marshalPKIXPublicKey(t *testing.T, oid string, parameters asn1.RawValue, keyBytes []byte, bitLength int) []byte {
	t.Helper()
	der, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: mustParseOID(t, oid), Parameters: parameters},
		PublicKey: asn1.BitString{Bytes: keyBytes, BitLength: bitLength},
	})
	require.NoError(t, err)
	return der
}

func marshalPKCS8PrivateKey(t *testing.T, oid string, parameters asn1.RawValue, privateKey []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{
		Version:    0,
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: mustParseOID(t, oid), Parameters: parameters},
		PrivateKey: privateKey,
	})
	require.NoError(t, err)
	return der
}

var nullParameters = asn1.RawValue{FullBytes: []byte{0x05, 0x00}}

func TestGenerateCdxComponentFromPKIXPublicKey(t *testing.T) {
	tests := []struct {
		name      string
		oid       string
		size      int
		component string
	}{
		{name: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17", size: 1312, component: "ML-DSA-44"},
		{name: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19", size: 2592, component: "ML-DSA-87"},
		{name: "ML-KEM-768", oid: "2.16.840.1.101.3.4.4.2", size: 1184, component: "ML-KEM-768"},
		{name: "SLH-DSA-SHAKE-256f", oid: "2.16.840.1.101.3.4.3.31", size: 64, component: "SLH-DSA-SHAKE-256f"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			der := marshalPKIXPublicKey(t, tt.oid, asn1.RawValue{}, make([]byte, tt.size), tt.size*8)

			component, err := GenerateCdxComponentFromPKIXPublicKey(der)
			require.NoError(t, err)
			assert.Equal(t, tt.component, component.Name)
			assert.Equal(t, tt.oid, component.CryptoProperties.OID)
			props := component.CryptoProperties.RelatedCryptoMaterialProperties
			assert.Equal(t, cdx.RelatedCryptoMaterialTypePublicKey, props.Type)
			require.NotNil(t, props.Size)
			assert.Equal(t, tt.size*8, *props.Size)
			assert.Equal(t, base64.StdEncoding.EncodeToString(der), props.Value)
		})
	}
}

func TestGenerateCdxComponentFromPKIXPublicKeyRejectsInvalidKeys(t *testing.T) {
	tests := []struct {
		name string
		der  func(t *testing.T) []byte
	}{
		{name: "unknown OID", der: func(t *testing.T) []byte {
			return marshalPKIXPublicKey(t, "1.2.3.4", asn1.RawValue{}, make([]byte, 32), 256)
		}},
		{name: "ML-DSA-44 key of the wrong size", der: func(t *testing.T) []byte {
			return marshalPKIXPublicKey(t, "2.16.840.1.101.3.4.3.17", asn1.RawValue{}, make([]byte, 1311), 1311*8)
		}},
		{name: "ML-KEM-512 key with parameters", der: func(t *testing.T) []byte {
			return marshalPKIXPublicKey(t, "2.16.840.1.101.3.4.4.1", nullParameters, make([]byte, 800), 800*8)
		}},
		{name: "trailing data", der: func(t *testing.T) []byte {
			return append(marshalPKIXPublicKey(t, "2.16.840.1.101.3.4.3.20", asn1.RawValue{}, make([]byte, 32), 256), 0x00)
		}},
		{name: "not DER", der: func(t *testing.T) []byte { return []byte{0x30, 0x00} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GenerateCdxComponentFromPKIXPublicKey(tt.der(t))
			assert.ErrorIs(t, err, errors.ErrUnknownKeyAlgorithm)
		})
	}
}

func TestGenerateCdxComponentFromPKCS8PrivateKey(t *testing.T) {
	der := marshalPKCS8PrivateKey(t, "2.16.840.1.101.3.4.4.3", asn1.RawValue{}, make([]byte, 64))

	component, err := GenerateCdxComponentFromPKCS8PrivateKey(der)
	require.NoError(t, err)
	assert.Equal(t, "ML-KEM-1024", component.Name)
	assert.Equal(t, "2.16.840.1.101.3.4.4.3", component.CryptoProperties.OID)
	props := component.CryptoProperties.RelatedCryptoMaterialProperties
	assert.Equal(t, cdx.RelatedCryptoMaterialTypePrivateKey, props.Type)
	assert.Empty(t, props.Value, "the private key value must not be included")
}

func TestGenerateCdxComponentFromPKCS8PrivateKeyRejectsInvalidKeys(t *testing.T) {
	tests := []struct {
		name string
		der  []byte
	}{
		{name: "unknown OID", der: marshalPKCS8PrivateKey(t, "1.2.3.4", asn1.RawValue{}, make([]byte, 32))},
		{name: "parameters present", der: marshalPKCS8PrivateKey(t, "2.16.840.1.101.3.4.3.18", nullParameters, make([]byte, 32))},
		{name: "empty private key", der: marshalPKCS8PrivateKey(t, "2.16.840.1.101.3.4.3.18", asn1.RawValue{}, nil)},
		{name: "not DER", der: []byte{0x30, 0x00}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := GenerateCdxComponentFromPKCS8PrivateKey(tt.der)
			assert.ErrorIs(t, err, errors.ErrUnknownKeyAlgorithm)
		})
	}
}
