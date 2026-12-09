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
	"encoding/pem"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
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

func TestDescribePKIXPublicKey(t *testing.T) {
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

			material, err := DescribePKIXPublicKey(der)
			require.NoError(t, err)
			algorithm, ok := cryptography.LookupAlgorithm(tt.oid)
			require.True(t, ok)

			// The key finding carries the full algorithm entry used to validate it.
			assert.Equal(t, algorithm, material.Algorithm)
			assert.Equal(t, tt.component, material.Algorithm.Name)
			assert.Equal(t, tt.oid, material.Algorithm.OID)
			assert.False(t, material.Private)
			require.NotNil(t, material.SizeBits)
			assert.Equal(t, tt.size*8, *material.SizeBits)
			assert.Equal(t, der, material.PublicDER)
		})
	}
}

func TestDescribePKIXPublicKeyRejectsInvalidKeys(t *testing.T) {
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
			_, err := DescribePKIXPublicKey(tt.der(t))
			assert.ErrorIs(t, err, errors.ErrUnknownKeyAlgorithm)
		})
	}
}

// The example keys from RFC 9881 (ML-DSA), RFC 9935 (ML-KEM) and RFC 9909 (SLH-DSA)
func readPEMFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("../../testdata/pqc_key/dir", name))
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	return block.Bytes
}

func TestDescribePKIXPublicKeyRFCExamples(t *testing.T) {
	tests := []struct {
		file      string
		component string
		oid       string
		size      int
	}{
		{file: "mldsa44_public.pem", component: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17", size: 1312 * 8},
		{file: "mldsa65_public.pem", component: "ML-DSA-65", oid: "2.16.840.1.101.3.4.3.18", size: 1952 * 8},
		{file: "mldsa87_public.pem", component: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19", size: 2592 * 8},
		{file: "mlkem512_public.pem", component: "ML-KEM-512", oid: "2.16.840.1.101.3.4.4.1", size: 800 * 8},
		{file: "mlkem768_public.pem", component: "ML-KEM-768", oid: "2.16.840.1.101.3.4.4.2", size: 1184 * 8},
		{file: "mlkem1024_public.pem", component: "ML-KEM-1024", oid: "2.16.840.1.101.3.4.4.3", size: 1568 * 8},
		{file: "slhdsa_sha2_128s_public.pem", component: "SLH-DSA-SHA2-128s", oid: "2.16.840.1.101.3.4.3.20", size: 32 * 8},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			material, err := DescribePKIXPublicKey(readPEMFixture(t, tt.file))
			require.NoError(t, err)
			assert.Equal(t, tt.component, material.Algorithm.Name)
			assert.Equal(t, tt.oid, material.Algorithm.OID)
			require.NotNil(t, material.SizeBits)
			assert.Equal(t, tt.size, *material.SizeBits)
		})
	}
}

func TestDescribePKCS8PrivateKeyRFCExamples(t *testing.T) {
	tests := []struct {
		file      string
		component string
		oid       string
	}{
		{file: "mldsa44_seed_private.pem", component: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17"},
		{file: "mldsa44_expanded_private.pem", component: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17"},
		{file: "mldsa44_both_private.pem", component: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17"},
		// The expanded key does not match the public key. This can only be found with the algorithm
		// implementation, so the key is still in the inventory.
		{file: "mldsa44_inconsistent_private.pem", component: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17"},
		{file: "mlkem768_seed_private.pem", component: "ML-KEM-768", oid: "2.16.840.1.101.3.4.4.2"},
		{file: "mlkem768_expanded_private.pem", component: "ML-KEM-768", oid: "2.16.840.1.101.3.4.4.2"},
		{file: "mlkem768_both_private.pem", component: "ML-KEM-768", oid: "2.16.840.1.101.3.4.4.2"},
		{file: "slhdsa_sha2_128s_private.pem", component: "SLH-DSA-SHA2-128s", oid: "2.16.840.1.101.3.4.3.20"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			material, err := DescribePKCS8PrivateKey(readPEMFixture(t, tt.file))
			require.NoError(t, err)
			assert.Equal(t, tt.component, material.Algorithm.Name)
			assert.Equal(t, tt.oid, material.Algorithm.OID)
			assert.True(t, material.Private)
			assert.Empty(t, material.PublicDER, "the private key value must not be included")
		})
	}
}

func TestDescribePKCS8PrivateKeyRejectsInvalidKeys(t *testing.T) {
	mldsa65 := "2.16.840.1.101.3.4.3.18"
	seed := func(size int) []byte {
		der, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: make([]byte, size)})
		require.NoError(t, err)
		return der
	}
	expanded := func(size int) []byte {
		der, err := asn1.Marshal(make([]byte, size))
		require.NoError(t, err)
		return der
	}
	both := func(seedSize, expandedSize int) []byte {
		der, err := asn1.Marshal(struct{ Seed, ExpandedKey []byte }{make([]byte, seedSize), make([]byte, expandedSize)})
		require.NoError(t, err)
		return der
	}

	// The synthetic keys with the right sizes are accepted, so the cases below only fail on the change they make.
	for _, valid := range [][]byte{seed(32), expanded(4032), both(32, 4032)} {
		_, err := DescribePKCS8PrivateKey(marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, valid))
		require.NoError(t, err)
	}

	tests := []struct {
		name string
		der  []byte
	}{
		{name: "unknown OID", der: marshalPKCS8PrivateKey(t, "1.2.3.4", asn1.RawValue{}, seed(32))},
		{name: "parameters present", der: marshalPKCS8PrivateKey(t, mldsa65, nullParameters, seed(32))},
		{name: "empty private key", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, nil)},
		{name: "raw key without a CHOICE", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, make([]byte, 32))},
		{name: "seed of the wrong size", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, seed(64))},
		{name: "expanded key of the wrong size", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, expanded(2560))},
		{name: "both with a seed of the wrong size", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, both(31, 4032))},
		{name: "trailing data after the CHOICE", der: marshalPKCS8PrivateKey(t, mldsa65, asn1.RawValue{}, append(seed(32), 0x00))},
		{name: "SLH-DSA key of the wrong size", der: marshalPKCS8PrivateKey(t, "2.16.840.1.101.3.4.3.20", asn1.RawValue{}, make([]byte, 63))},
		{name: "not DER", der: []byte{0x30, 0x00}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DescribePKCS8PrivateKey(tt.der)
			assert.ErrorIs(t, err, errors.ErrUnknownKeyAlgorithm)
		})
	}
}
