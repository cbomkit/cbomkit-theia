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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The TBSCertificate structure, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type testTBSCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           struct{ NotBefore, NotAfter time.Time }
	Subject            asn1.RawValue
	PublicKey          rawSubjectPublicKeyInfoStructure
	Extensions         []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

// Build a synthetic certificate whose signature and public key algorithm is the given algorithm identifier.
// crypto/x509 does not verify signatures while parsing, so the signature value is a placeholder.
func newCertificateWithAlgorithm(t *testing.T, algorithm pkix.AlgorithmIdentifier, publicKeySize int) *CertificateWithMetadata {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Synthetic PQC Test"},
		Issuer:       pkix.Name{CommonName: "Synthetic PQC Test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	require.NoError(t, err)

	var outer rawCertificateStructure
	_, err = asn1.Unmarshal(der, &outer)
	require.NoError(t, err)
	var tbs testTBSCertificate
	_, err = asn1.Unmarshal(outer.TBSCertificate.FullBytes, &tbs)
	require.NoError(t, err)

	tbs.Raw = nil
	tbs.SignatureAlgorithm = algorithm
	tbs.PublicKey = rawSubjectPublicKeyInfoStructure{
		Algorithm: algorithm,
		PublicKey: asn1.BitString{Bytes: make([]byte, publicKeySize), BitLength: publicKeySize * 8},
	}
	tbsDER, err := asn1.Marshal(tbs)
	require.NoError(t, err)

	certDER, err := asn1.Marshal(rawCertificateStructure{
		TBSCertificate:     asn1.RawValue{FullBytes: tbsDER},
		SignatureAlgorithm: algorithm, // Must match the inner algorithm identifier, see RFC 5280 section 4.1.1.2
		SignatureValue:     asn1.BitString{Bytes: make([]byte, 16), BitLength: 128},
	})
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)
	require.Equal(t, x509.UnknownSignatureAlgorithm, cert.SignatureAlgorithm)
	require.Equal(t, x509.UnknownPublicKeyAlgorithm, cert.PublicKeyAlgorithm)

	certWithMetadata, err := NewX509CertificateWithMetadata(cert, "certs/synthetic.pem")
	require.NoError(t, err)
	return certWithMetadata
}

func findComponentByBOMRef(components []cdx.Component, ref string) *cdx.Component {
	for i := range components {
		if components[i].BOMRef == ref {
			return &components[i]
		}
	}
	return nil
}

func findComponentsByAssetType(components []cdx.Component, assetType cdx.CryptoAssetType) []cdx.Component {
	result := make([]cdx.Component, 0)
	for _, component := range components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == assetType {
			result = append(result, component)
		}
	}
	return result
}

func TestGenerateCdxComponents_UnrecognizedAlgorithms(t *testing.T) {
	slhDSASHA2128s := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}
	slhDSASHAKE256f := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}
	// An OID we do not name, e.g. a composite ML-DSA signature (draft-ietf-lamps-pq-composite-sigs)
	compositeOID := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 41}

	tests := []struct {
		name               string
		algorithm          pkix.AlgorithmIdentifier
		publicKeySize      int
		wantName           string
		wantOID            string
		wantParameterSet   string
		wantKeySize        *int
		wantKeyAlgorithmIs cdx.CryptoPrimitive
	}{
		{
			name:               "SLH-DSA-SHA2-128s is named and sized",
			algorithm:          pkix.AlgorithmIdentifier{Algorithm: slhDSASHA2128s},
			publicKeySize:      32,
			wantName:           "SLH-DSA-SHA2-128s",
			wantOID:            "2.16.840.1.101.3.4.3.20",
			wantParameterSet:   "128s",
			wantKeySize:        intPointer(256),
			wantKeyAlgorithmIs: cdx.CryptoPrimitiveSignature,
		},
		{
			name:               "SLH-DSA-SHAKE-256f is named and sized",
			algorithm:          pkix.AlgorithmIdentifier{Algorithm: slhDSASHAKE256f},
			publicKeySize:      64,
			wantName:           "SLH-DSA-SHAKE-256f",
			wantOID:            "2.16.840.1.101.3.4.3.31",
			wantParameterSet:   "256f",
			wantKeySize:        intPointer(512),
			wantKeyAlgorithmIs: cdx.CryptoPrimitiveSignature,
		},
		{
			name:               "SLH-DSA with an unexpected key length keeps the name but omits the size",
			algorithm:          pkix.AlgorithmIdentifier{Algorithm: slhDSASHA2128s},
			publicKeySize:      33,
			wantName:           "SLH-DSA-SHA2-128s",
			wantOID:            "2.16.840.1.101.3.4.3.20",
			wantParameterSet:   "128s",
			wantKeySize:        nil,
			wantKeyAlgorithmIs: cdx.CryptoPrimitiveSignature,
		},
		{
			name:               "SLH-DSA OID with parameters is not named",
			algorithm:          pkix.AlgorithmIdentifier{Algorithm: slhDSASHA2128s, Parameters: asn1.NullRawValue},
			publicKeySize:      32,
			wantName:           "2.16.840.1.101.3.4.3.20",
			wantOID:            "2.16.840.1.101.3.4.3.20",
			wantParameterSet:   "",
			wantKeySize:        nil,
			wantKeyAlgorithmIs: "",
		},
		{
			name:               "unnamed OID is reported by its OID only",
			algorithm:          pkix.AlgorithmIdentifier{Algorithm: compositeOID},
			publicKeySize:      1344,
			wantName:           "1.3.6.1.5.5.7.6.41",
			wantOID:            "1.3.6.1.5.5.7.6.41",
			wantParameterSet:   "",
			wantKeySize:        nil,
			wantKeyAlgorithmIs: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cert := newCertificateWithAlgorithm(t, test.algorithm, test.publicKeySize)

			// The certificate must not be dropped because crypto/x509 does not know the algorithm
			components, dependencyMap, err := GenerateCdxComponents(cert)
			require.NoError(t, err)
			require.NotNil(t, components)
			require.NotNil(t, dependencyMap)

			certificates := findComponentsByAssetType(*components, cdx.CryptoAssetTypeCertificate)
			require.Len(t, certificates, 1)
			certificate := certificates[0]

			// Certificate metadata is preserved
			properties := certificate.CryptoProperties.CertificateProperties
			assert.Equal(t, "Synthetic PQC Test", certificate.Name)
			assert.Equal(t, "Synthetic PQC Test", properties.SubjectName)
			assert.Equal(t, "Synthetic PQC Test", properties.IssuerName)
			assert.Equal(t, "2026-01-01T00:00:00Z", properties.NotValidBefore)
			assert.Equal(t, "2036-01-01T00:00:00Z", properties.NotValidAfter)
			assert.Equal(t, "certs/synthetic.pem", (*certificate.Evidence.Occurrences)[0].Location)

			// Signature algorithm
			signatureAlgorithm := findComponentByBOMRef(*components, string(properties.SignatureAlgorithmRef))
			require.NotNil(t, signatureAlgorithm, "the certificate should reference its signature algorithm")
			assert.Equal(t, test.wantName, signatureAlgorithm.Name)
			assert.Equal(t, test.wantOID, signatureAlgorithm.CryptoProperties.OID)
			assert.Equal(t, cdx.CryptoAssetTypeAlgorithm, signatureAlgorithm.CryptoProperties.AssetType)
			assert.Equal(t, cdx.CryptoPrimitiveSignature, signatureAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
			assert.Equal(t, test.wantParameterSet, signatureAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
			// An unrecognized algorithm cannot be split into hash and signature components
			assert.Empty(t, (*dependencyMap)[cdx.BOMReference(signatureAlgorithm.BOMRef)])

			// Public key
			publicKey := findComponentByBOMRef(*components, string(properties.SubjectPublicKeyRef))
			require.NotNil(t, publicKey, "the certificate should reference its public key")
			keyProperties := publicKey.CryptoProperties.RelatedCryptoMaterialProperties
			assert.Equal(t, test.wantName, publicKey.Name)
			assert.Equal(t, test.wantOID, publicKey.CryptoProperties.OID)
			assert.Equal(t, cdx.RelatedCryptoMaterialTypePublicKey, keyProperties.Type)
			assert.Equal(t, "DER", keyProperties.Format)
			assert.Equal(t, base64.StdEncoding.EncodeToString(cert.RawSubjectPublicKeyInfo), keyProperties.Value)
			assert.Equal(t, test.wantKeySize, keyProperties.Size)

			// Public key algorithm
			publicKeyAlgorithm := findComponentByBOMRef(*components, string(keyProperties.AlgorithmRef))
			require.NotNil(t, publicKeyAlgorithm, "the public key should reference its algorithm")
			assert.Equal(t, test.wantName, publicKeyAlgorithm.Name)
			assert.Equal(t, test.wantOID, publicKeyAlgorithm.CryptoProperties.OID)
			assert.Equal(t, test.wantKeyAlgorithmIs, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
		})
	}
}

func TestGenerateCdxComponents_KnownAlgorithmUnchanged(t *testing.T) {
	// Regression guard: certificates with algorithms crypto/x509 knows keep their existing modelling
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ECDSA Test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	certWithMetadata, err := NewX509CertificateWithMetadata(cert, "certs/ecdsa.pem")
	require.NoError(t, err)

	components, dependencyMap, err := GenerateCdxComponents(certWithMetadata)
	require.NoError(t, err)
	certificates := findComponentsByAssetType(*components, cdx.CryptoAssetTypeCertificate)
	require.Len(t, certificates, 1)
	signatureAlgorithm := findComponentByBOMRef(*components, string(certificates[0].CryptoProperties.CertificateProperties.SignatureAlgorithmRef))
	require.NotNil(t, signatureAlgorithm)
	assert.Equal(t, x509.ECDSAWithSHA256.String(), signatureAlgorithm.Name)
	assert.Equal(t, "1.2.840.10045.4.3.2", signatureAlgorithm.CryptoProperties.OID)
	// Known algorithms are still split into hash and signature components
	assert.Len(t, (*dependencyMap)[cdx.BOMReference(signatureAlgorithm.BOMRef)], 2)
}

func intPointer(i int) *int {
	return &i
}
