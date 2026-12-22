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

package certificates

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx"
	"github.com/cbomkit/cbomkit-theia/provider/cyclonedx/mapper"
	"github.com/cbomkit/cbomkit-theia/provider/filesystem"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	scannererrors "github.com/cbomkit/cbomkit-theia/scanner/errors"
	x509scanner "github.com/cbomkit/cbomkit-theia/scanner/x509"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/smallstep/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIssue140_CombinedPEMFile(t *testing.T) {
	// A combined file containing both a private key and a certificate
	// The certificate plugin should find the certificate even though
	// it's in a file with a non-certificate extension
	combinedPEM := []byte("-----BEGIN RSA PRIVATE KEY-----\n" +
		"MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWep4PAtGoRBZ2gHaRGWJXjLN6Lxoob\n" +
		"XRn6jNrVPGx2Smxfnwh/K7gRqRBMToBJ6MW8A3C0m7LLGVlN7XuULAlWMBuSJlr5\n" +
		"d2pJxR3N6oFhMMUOuFMGJOjSk3CRljaKzRoSNl8lDB2L4oqI0t7bCgXBaEMH3bmd\n" +
		"NIqnATOC/WQHmJaTmXdkHFJDOKB1GQGqSBiEOYhSq8bO8F2APbnlMHR8lhIrNNBZ\n" +
		"m9r4fMaV1jOKDQwNjkb5MUPKk8LMPkVJfhvfAKnDnVOG2U7R7DBfaW6hEOK3liT\n" +
		"YMEf0cfIfn3caVVhF6m7+oFMnPkwIDAQABAoIBAC5RgZ+hBx7xHNaEjMGq0vRE\n" +
		"-----END RSA PRIVATE KEY-----\n" +
		"-----BEGIN CERTIFICATE-----\n" +
		"MIIB3DCCAYOgAwIBAgINAgPlfvU/k/2lCSGypjAKBggqhkjOPQQDAjBQMSQwIgYD\n" +
		"VQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0gUjQxEzARBgNVBAoTCkdsb2Jh\n" +
		"bFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMTIxMTEzMDAwMDAwWhcNMzgw\n" +
		"MTE5MDMxNDA3WjBQMSQwIgYDVQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0g\n" +
		"UjQxEzARBgNVBAoTCkdsb2JhbFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wWTAT\n" +
		"BgcqhkjOPQIBBggqhkjOPQMBBwNCAAS4xnnTj2wlDp8uORkcA6SumuU5BwkWymOx\n" +
		"uYb4ilfBV85C+nOh92VC/x7BALJucw7/xyHlGKSq2XE/qNS5zowdo0IwQDAOBgNV\n" +
		"HQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUVLB7rUW44kB/\n" +
		"+wpu+74zyTyjhNUwCgYIKoZIzj0EAwIDRwAwRAIgIk90crlgr/HmnKAWBVBfw147\n" +
		"bmF0774BxL4YSFlhgjICICadVGNA3jdgUM/I2O2dgq43mLyjj0xMqTQrbO/7lZsm\n" +
		"-----END CERTIFICATE-----\n")

	t.Run("parsePEMCertificatesFromPath finds cert in combined file", func(t *testing.T) {
		certs := parsePEMCertificatesFromPath(combinedPEM, "test.combined")
		assert.Len(t, certs, 1)
		assert.Equal(t, "GlobalSign", certs[0].Subject)
	})

	t.Run("parsePEMCertificatesFromPath returns nil for non-PEM file", func(t *testing.T) {
		certs := parsePEMCertificatesFromPath([]byte("not a PEM file"), "test.txt")
		assert.Nil(t, certs)
	})

	t.Run("parsePEMCertificatesFromPath returns nil for PEM with only keys", func(t *testing.T) {
		keyOnly := []byte("-----BEGIN RSA PRIVATE KEY-----\n" +
			"MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWep4PAtGoRBZ2gHaRGWJXjLN6Lxoob\n" +
			"-----END RSA PRIVATE KEY-----\n")
		certs := parsePEMCertificatesFromPath(keyOnly, "test.key")
		assert.Nil(t, certs)
	})
}

func TestIssue56(t *testing.T) {
	t.Run("Issue 56", func(t *testing.T) {
		EcdsaSha256RawCert := []byte("-----BEGIN CERTIFICATE-----\n" +
			"MIIB3DCCAYOgAwIBAgINAgPlfvU/k/2lCSGypjAKBggqhkjOPQQDAjBQMSQwIgYD\n" +
			"VQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0gUjQxEzARBgNVBAoTCkdsb2Jh\n" +
			"bFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wHhcNMTIxMTEzMDAwMDAwWhcNMzgw\n" +
			"MTE5MDMxNDA3WjBQMSQwIgYDVQQLExtHbG9iYWxTaWduIEVDQyBSb290IENBIC0g\n" +
			"UjQxEzARBgNVBAoTCkdsb2JhbFNpZ24xEzARBgNVBAMTCkdsb2JhbFNpZ24wWTAT\n" +
			"BgcqhkjOPQIBBggqhkjOPQMBBwNCAAS4xnnTj2wlDp8uORkcA6SumuU5BwkWymOx\n" +
			"uYb4ilfBV85C+nOh92VC/x7BALJucw7/xyHlGKSq2XE/qNS5zowdo0IwQDAOBgNV\n" +
			"HQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUVLB7rUW44kB/\n" +
			"+wpu+74zyTyjhNUwCgYIKoZIzj0EAwIDRwAwRAIgIk90crlgr/HmnKAWBVBfw147\n" +
			"bmF0774BxL4YSFlhgjICICadVGNA3jdgUM/I2O2dgq43mLyjj0xMqTQrbO/7lZsm\n" +
			"-----END CERTIFICATE-----")
		EcdsaSha256Certs, err := parseX509CertFromPath(EcdsaSha256RawCert, "EcdsaSha256Cert.pem")
		if err != nil {
			t.Fail()
		}
		assert.Len(t, EcdsaSha256Certs, 1)
		EcdsaSha256Cert := EcdsaSha256Certs[0]
		assert.Equal(t, x509.ECDSAWithSHA256.String(), EcdsaSha256Cert.Signature.Name)

		EcdsaSha384RawCert := []byte("-----BEGIN CERTIFICATE-----\n" +
			"MIICHjCCAaSgAwIBAgIRYFlJ4CYuu1X5CneKcflK2GwwCgYIKoZIzj0EAwMwUDEk\n" +
			"MCIGA1UECxMbR2xvYmFsU2lnbiBFQ0MgUm9vdCBDQSAtIFI1MRMwEQYDVQQKEwpH\n" +
			"bG9iYWxTaWduMRMwEQYDVQQDEwpHbG9iYWxTaWduMB4XDTEyMTExMzAwMDAwMFoX\n" +
			"DTM4MDExOTAzMTQwN1owUDEkMCIGA1UECxMbR2xvYmFsU2lnbiBFQ0MgUm9vdCBD\n" +
			"QSAtIFI1MRMwEQYDVQQKEwpHbG9iYWxTaWduMRMwEQYDVQQDEwpHbG9iYWxTaWdu\n" +
			"MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAER0UOlvt9Xb/pOdEh+J8LttV7HpI6SFkc\n" +
			"8GIxLcB6KP4ap1yztsyX50XUWPrRd21DosCHZTQKH3rd6zwzocWdTaRvQZU4f8ke\n" +
			"hOvRnkmSh5SHDDqFSmafnVmTTZdhBoZKo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYD\n" +
			"VR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUPeYpSJvqB8ohREom3m7e0oPQn1kwCgYI\n" +
			"KoZIzj0EAwMDaAAwZQIxAOVpEslu28YxuglB4Zf4+/2a4n0Sye18ZNPLBSWLVtmg\n" +
			"515dTguDnFt2KaAJJiFqYgIwcdK1j1zqO+F4CYWodZI7yFz9SO8NdCKoCOJuxUnO\n" +
			"xwy8p2Fp8fc74SrL+SvzZpA3\n" +
			"-----END CERTIFICATE-----")
		EcdsaSha384Certs, err := parseX509CertFromPath(EcdsaSha384RawCert, "EcdsaSha384Cert.pem")
		if err != nil {
			t.Fail()
		}
		assert.Len(t, EcdsaSha384Certs, 1)
		EcdsaSha384Cert := EcdsaSha384Certs[0]
		assert.Equal(t, x509.ECDSAWithSHA384.String(), EcdsaSha384Cert.Signature.Name)

		bom := cdx.NewBOM()
		components, dependencyMap := mapper.New(cyclonedx.BOMVersion16).Certificate(EcdsaSha256Cert)
		cyclonedx.AddComponents(bom, components)
		cyclonedx.AddDependencies(bom, dependencyMap)

		components, dependencyMap = mapper.New(cyclonedx.BOMVersion16).Certificate(EcdsaSha384Cert)
		cyclonedx.AddComponents(bom, components)
		cyclonedx.AddDependencies(bom, dependencyMap)

		collectedSignatureAlgorithms := make(map[string]bool)
		for _, component := range *bom.Components {
			if component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
				assert.Equal(t, component.Name, "GlobalSign")
				signatureAlgorithm := cyclonedx.GetByBomRef(component.CryptoProperties.CertificateProperties.SignatureAlgorithmRef, bom.Components)
				if signatureAlgorithm == nil {
					t.Fail()
				}
				collectedSignatureAlgorithms[signatureAlgorithm.Name] = true
			}
		}

		assert.Len(t, collectedSignatureAlgorithms, 2)
		err = cdx.NewBOMEncoder(os.Stdout, cdx.BOMFileFormatJSON).SetPretty(true).Encode(bom)
		if err != nil {
			t.Fail()
		}
	})
}

func TestIssue227_MLDSACertificates(t *testing.T) {
	// The example certificates from RFC 9881, see: https://www.rfc-editor.org/rfc/rfc9881.html
	tests := []struct {
		file         string
		name         string
		parameterSet string
		oid          string
		keySize      int
	}{
		{"mldsa44.pem", "ML-DSA-44", "44", "2.16.840.1.101.3.4.3.17", 1312 * 8},
		{"mldsa65.pem", "ML-DSA-65", "65", "2.16.840.1.101.3.4.3.18", 1952 * 8},
		{"mldsa87.pem", "ML-DSA-87", "87", "2.16.840.1.101.3.4.3.19", 2592 * 8},
	}
	cryptoFunctions := &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join("../../../testdata/mldsa_certificate/dir", test.file)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			certs, err := parseX509CertFromPath(raw, path)
			if err != nil {
				t.Fatal(err)
			}
			if !assert.Len(t, certs, 1) {
				return
			}

			// Keep the encoded subject key even when the standard library does not recognize its algorithm.
			block, _ := pem.Decode(raw)
			require.NotNil(t, block)
			parsed, err := x509.ParseCertificate(block.Bytes)
			require.NoError(t, err)
			assert.Equal(t, parsed.RawSubjectPublicKeyInfo, certs[0].PublicKey.PublicDER)

			components, dependencyMap := mapper.New(cyclonedx.BOMVersion16).Certificate(certs[0])
			bom := cdx.NewBOM()
			cyclonedx.AddComponents(bom, components)
			cyclonedx.AddDependencies(bom, dependencyMap)

			foundCertificate := false
			for _, component := range *bom.Components {
				if component.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
					continue
				}
				foundCertificate = true
				assert.Equal(t, "LAMPS WG", component.Name)

				signatureAlgorithm := cyclonedx.GetByBomRef(component.CryptoProperties.CertificateProperties.SignatureAlgorithmRef, bom.Components)
				if assert.NotNil(t, signatureAlgorithm) {
					assert.Equal(t, test.name, signatureAlgorithm.Name)
					assert.Equal(t, test.oid, signatureAlgorithm.CryptoProperties.OID)
					assert.Equal(t, test.parameterSet, signatureAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
					assert.Equal(t, cdx.CryptoPrimitiveSignature, signatureAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
					assert.Equal(t, cryptoFunctions, signatureAlgorithm.CryptoProperties.AlgorithmProperties.CryptoFunctions)
				}

				publicKey := cyclonedx.GetByBomRef(component.CryptoProperties.CertificateProperties.SubjectPublicKeyRef, bom.Components)
				if assert.NotNil(t, publicKey) {
					assert.Equal(t, test.name, publicKey.Name)
					assert.Equal(t, test.oid, publicKey.CryptoProperties.OID)
					assert.Equal(t, cdx.RelatedCryptoMaterialTypePublicKey, publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Type)
					assert.Equal(t, test.keySize, *publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Size)
					// The value is the DER encoded SubjectPublicKeyInfo, so the format should not be PEM
					assert.Equal(t, "DER", publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Format)
					assert.Equal(t, base64.StdEncoding.EncodeToString(certs[0].PublicKey.PublicDER), publicKey.CryptoProperties.RelatedCryptoMaterialProperties.Value)

					publicKeyAlgorithm := cyclonedx.GetByBomRef(publicKey.CryptoProperties.RelatedCryptoMaterialProperties.AlgorithmRef, bom.Components)
					if assert.NotNil(t, publicKeyAlgorithm) {
						assert.Equal(t, test.name, publicKeyAlgorithm.Name)
						assert.Equal(t, test.oid, publicKeyAlgorithm.CryptoProperties.OID)
						assert.Equal(t, cryptoFunctions, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.CryptoFunctions)
					}
				}
			}
			assert.True(t, foundCertificate)
		})
	}
}

// The fields of an X.509 certificate that the tests for malformed certificates change,
// see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type testCertificate struct {
	TBSCertificate     asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

type testPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// Change the signature algorithm and the public key of a DER encoded certificate. The signature is not updated,
// but that is fine since it is not verified when parsing the certificate.
func changeCertificate(t *testing.T, der []byte, change func(signatureAlgorithm *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo)) []byte {
	// Position of the signature algorithm and the public key in the TBSCertificate
	const signatureAlgorithmField, publicKeyInfoField = 2, 6

	marshal := func(value any) []byte {
		encoded, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	var cert testCertificate
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	var tbsCertificate []asn1.RawValue
	if _, err := asn1.Unmarshal(cert.TBSCertificate.FullBytes, &tbsCertificate); err != nil {
		t.Fatal(err)
	}
	var publicKeyInfo testPublicKeyInfo
	if _, err := asn1.Unmarshal(tbsCertificate[publicKeyInfoField].FullBytes, &publicKeyInfo); err != nil {
		t.Fatal(err)
	}

	change(&cert.SignatureAlgorithm, &publicKeyInfo)

	// The signature algorithm is in the TBSCertificate and in the certificate itself, both have to be equal
	tbsCertificate[signatureAlgorithmField] = asn1.RawValue{FullBytes: marshal(cert.SignatureAlgorithm)}
	tbsCertificate[publicKeyInfoField] = asn1.RawValue{FullBytes: marshal(publicKeyInfo)}
	cert.TBSCertificate = asn1.RawValue{FullBytes: marshal(tbsCertificate)}
	return marshal(cert)
}

// readCertificateDER reads the single PEM encoded certificate in the given file and returns its DER bytes
func readCertificateDER(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no PEM block in " + path)
	}
	return block.Bytes
}

func TestBOMUsesVersionedCurveName(t *testing.T) {
	// Use the same synthetic Ed25519 certificate for both versions.
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Ed25519"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(86400, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, publicKey, privateKey)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "ed25519.der"), der, 0o600))

	// Validate the curve's field and spelling against each embedded schema.
	plugin := &Plugin{}
	for _, test := range []struct {
		version cyclonedx.BOMVersion
		update  func(filesystem.Filesystem, *cdx.BOM) error
		want    string
		omit    string
	}{
		{cyclonedx.BOMVersion16, plugin.UpdateBOM16, `"curve": "Ed25519"`, `"ellipticCurve":`},
		{cyclonedx.BOMVersion17, plugin.UpdateBOM17, `"ellipticCurve": "other/Ed25519"`, `"curve":`},
	} {
		t.Run(string(test.version), func(t *testing.T) {
			bom, err := cyclonedx.NewBOMWithMetadata(test.version)
			require.NoError(t, err)
			require.NoError(t, test.update(filesystem.NewPlainFilesystem(dir), bom))

			var output bytes.Buffer
			require.NoError(t, cyclonedx.WriteBOM(bom, &output))
			require.Contains(t, output.String(), test.want)
			require.NotContains(t, output.String(), test.omit)
		})
	}
}

func TestCertificateRSAPSSSignatureParts(t *testing.T) {
	// Reuse the same issuer key so the signature parameters are the only difference.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	certificate := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test RSA-PSS"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(86400, 0),
	}

	for _, test := range []struct {
		scheme    x509.SignatureAlgorithm
		digest    string
		saltBytes int
	}{
		{x509.SHA256WithRSAPSS, "SHA256", 32},
		{x509.SHA384WithRSAPSS, "SHA384", 48},
		{x509.SHA512WithRSAPSS, "SHA512", 64},
	} {
		t.Run(test.scheme.String(), func(t *testing.T) {
			// Decode each variant through the same path used for scanned certificates.
			certificate.SignatureAlgorithm = test.scheme
			der, err := x509.CreateCertificate(rand.Reader, &certificate, &certificate, &key.PublicKey, key)
			require.NoError(t, err)
			certs, err := parseX509CertFromPath(der, "rsa-pss.der")
			require.NoError(t, err)
			require.Len(t, certs, 1)

			// All three variants use the same OID and retain their distinct digest.
			signature := certs[0].Signature
			require.Equal(t, test.scheme.String(), signature.Name)
			require.Equal(t, "1.2.840.113549.1.1.10", signature.OID)
			require.Equal(t, cryptography.FamilyRSAPSS, signature.Family)
			require.Equal(t, cryptography.PSS, signature.Padding)
			require.Len(t, signature.Parts, 2)
			assert.Equal(t, "RSA", signature.Parts[0].Name)
			assert.Equal(t, test.digest, signature.Parts[1].Name)
			assert.Equal(t, test.saltBytes*8, signature.Parts[1].DigestLengthBits)
			require.NotNil(t, signature.PSS)
			assert.Equal(t, test.saltBytes, signature.PSS.SaltLengthBytes)
			assert.Equal(t, "MGF1", signature.PSS.MaskGenerationAlgorithm.Name)
			assert.Equal(t, []cryptography.Algorithm{signature.Parts[1]}, signature.PSS.MaskGenerationAlgorithm.Parts)

			// The certificate is self-signed, so the key that signed it is its own key.
			assert.Equal(t, 2048, certs[0].KeyAlgorithm.KeyLengthBits)
			assert.Equal(t, 2048, signature.KeyLengthBits)
		})
	}
}

// issueCertificate creates a certificate for key, signed by signer under the issuer template.
func issueCertificate(t *testing.T, name string, isCA bool, key crypto.Signer, issuer *x509.Certificate, signer crypto.Signer, scheme x509.SignatureAlgorithm) (*x509.Certificate, []byte) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(86400, 0),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    scheme,
	}
	if issuer == nil {
		issuer = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), signer)
	require.NoError(t, err)
	return template, der
}

func signatureOf(t *testing.T, der []byte) cryptography.Algorithm {
	t.Helper()
	certs, err := parseX509CertFromPath(der, "certificate.der")
	require.NoError(t, err)
	require.Len(t, certs, 1)
	return certs[0].Signature
}

func TestIssue289_SelfSignedCertificateSignatureHasItsOwnKeyParameters(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	t.Run("ECDSA", func(t *testing.T) {
		// ecdsa-with-SHA256 on a P-384 key: the scheme alone does not name the curve.
		_, der := issueCertificate(t, "Root", true, p384, nil, p384, x509.ECDSAWithSHA256)
		signature := signatureOf(t, der)
		assert.Equal(t, cryptography.CurveP384, signature.Curve)
		assert.Equal(t, 384, signature.KeyLengthBits)
	})

	t.Run("RSA", func(t *testing.T) {
		_, der := issueCertificate(t, "Root", true, rsa2048, nil, rsa2048, x509.SHA256WithRSA)
		signature := signatureOf(t, der)
		assert.Empty(t, signature.Curve)
		assert.Equal(t, 2048, signature.KeyLengthBits)
	})

	t.Run("not a CA", func(t *testing.T) {
		// A self-signed certificate without CA:TRUE is still signed by its own key.
		_, der := issueCertificate(t, "Standalone", false, p384, nil, p384, x509.ECDSAWithSHA384)
		signature := signatureOf(t, der)
		assert.Equal(t, cryptography.CurveP384, signature.Curve)
		assert.Equal(t, 384, signature.KeyLengthBits)
	})
}

func TestIssue289_IssuedCertificateSignature(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	t.Run("ECDSA issuer stays unknown", func(t *testing.T) {
		// A P-384 leaf signed by a P-256 key must not be given its own curve.
		issuer, _ := issueCertificate(t, "Intermediate", true, p256, nil, p256, x509.ECDSAWithSHA256)
		_, der := issueCertificate(t, "leaf.example.test", false, p384, issuer, p256, x509.ECDSAWithSHA256)
		signature := signatureOf(t, der)
		assert.Empty(t, signature.Curve)
		assert.Zero(t, signature.KeyLengthBits)
	})

	t.Run("same name, different key", func(t *testing.T) {
		// Subject equal to issuer does not make a certificate self-signed.
		issuer, _ := issueCertificate(t, "Example CA", true, p256, nil, p256, x509.ECDSAWithSHA256)
		_, der := issueCertificate(t, "Example CA", true, p384, issuer, p256, x509.ECDSAWithSHA256)
		signature := signatureOf(t, der)
		assert.Empty(t, signature.Curve)
		assert.Zero(t, signature.KeyLengthBits)
	})

	for _, test := range []struct {
		name   string
		bits   int
		scheme x509.SignatureAlgorithm
	}{
		{"RSA-2048 issuer", 2048, x509.SHA256WithRSA},
		{"RSA-3072 issuer", 3072, x509.SHA256WithRSA},
		{"RSA-3072 issuer with PSS", 3072, x509.SHA256WithRSAPSS},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The signature value is as long as the issuer's modulus.
			issuerKey, err := rsa.GenerateKey(rand.Reader, test.bits)
			require.NoError(t, err)
			issuer, _ := issueCertificate(t, "RSA CA", true, issuerKey, nil, issuerKey, test.scheme)
			_, der := issueCertificate(t, "leaf.example.test", false, p384, issuer, issuerKey, test.scheme)
			signature := signatureOf(t, der)
			assert.Empty(t, signature.Curve)
			assert.Equal(t, test.bits, signature.KeyLengthBits)
		})
	}
}

func TestIssue289_BOMNamesTheSigningKeyOfASelfSignedCertificate(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	root, rootDER := issueCertificate(t, "Root", true, p384, nil, p384, x509.ECDSAWithSHA256)
	_, leafDER := issueCertificate(t, "leaf.example.test", false, p256, root, p384, x509.ECDSAWithSHA256)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "root.der"), rootDER, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "leaf.der"), leafDER, 0o600))

	bom, err := cyclonedx.NewBOMWithMetadata(cyclonedx.BOMVersion17)
	require.NoError(t, err)
	require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))

	// The signature component of each certificate, by the file it was found in.
	signatures := make(map[string]cdx.Component)
	for _, component := range *bom.Components {
		if strings.HasSuffix(component.Name, "-SHA-256") {
			signatures[(*component.Evidence.Occurrences)[0].Location] = component
		}
	}
	require.Len(t, signatures, 2)
	assert.Equal(t, "ECDSA-secp384r1-SHA-256", signatures["root.der"].Name)
	assert.Equal(t, "secg/secp384r1", signatures["root.der"].CryptoProperties.AlgorithmProperties.EllipticCurve)
	assert.Equal(t, "ECDSA-SHA-256", signatures["leaf.der"].Name)
	assert.Empty(t, signatures["leaf.der"].CryptoProperties.AlgorithmProperties.EllipticCurve)
}

func TestCertificateMLKEMSubjectPublicKey(t *testing.T) {
	// Reuse the synthetic ML-KEM SPKI from the standalone key tests.
	raw, err := os.ReadFile("../../../testdata/pqc_key/dir/mlkem768_public.pem")
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block)
	var keyInfo testPublicKeyInfo
	_, err = asn1.Unmarshal(block.Bytes, &keyInfo)
	require.NoError(t, err)
	certificate := readCertificateDER(t, "../../../testdata/certificate/dir/cert.pem")

	for _, tc := range []struct {
		name   string
		change func(*testPublicKeyInfo)
		reason string
	}{
		{name: "valid"},
		{name: "parameters present", change: func(info *testPublicKeyInfo) {
			info.Algorithm.Parameters = asn1.NullRawValue
		}, reason: "ML-KEM-768 algorithm identifier has parameters, expected none"},
		{name: "key too short", change: func(info *testPublicKeyInfo) {
			info.PublicKey.Bytes = info.PublicKey.Bytes[:len(info.PublicKey.Bytes)-1]
			info.PublicKey.BitLength -= 8
		}, reason: "ML-KEM-768 public key is 1183 bytes, expected 1184"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Replace the subject key while keeping the issuer's signing algorithm.
			der := changeCertificate(t, certificate, func(_ *pkix.AlgorithmIdentifier, info *testPublicKeyInfo) {
				*info = keyInfo
				if tc.change != nil {
					tc.change(info)
				}
			})
			findings, rejected, err := x509scanner.ParseCertificates(der, "mlkem.der")
			require.NoError(t, err)

			// A recognized KEM follows the same validation and reporting path as other keys.
			if tc.reason != "" {
				require.Empty(t, findings)
				require.Len(t, rejected, 1)
				require.ErrorIs(t, rejected[0], scannererrors.ErrX509UnknownAlgorithm)
				require.ErrorContains(t, rejected[0], tc.reason)
				return
			}
			require.Empty(t, rejected)
			require.Len(t, findings, 1)
			finding := findings[0]
			require.Equal(t, "ML-KEM-768", finding.KeyAlgorithm.Name)
			require.Equal(t, cryptography.KeyEncapsulation, finding.KeyAlgorithm.Primitive)
			require.Equal(t, finding.KeyAlgorithm, finding.PublicKey.Algorithm)
			require.NotNil(t, finding.PublicKey.SizeBits)
			require.Equal(t, 1184*8, *finding.PublicKey.SizeBits)
			require.Equal(t, block.Bytes, finding.PublicKey.PublicDER)
		})
	}
}

func TestMalformedEd25519SignatureParameters(t *testing.T) {
	// Use an Ed25519 signature identifier with the forbidden NULL parameters.
	der := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")
	der = changeCertificate(t, der, func(signatureAlgorithm *pkix.AlgorithmIdentifier, _ *testPublicKeyInfo) {
		signatureAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 101, 112}
		signatureAlgorithm.Parameters = asn1.NullRawValue
	})

	// Go reports the signature as unknown, but the scanner should reject this recognized OID.
	certs, rejected, err := x509scanner.ParseCertificates(der, "ed25519.der")
	require.NoError(t, err)
	assert.Empty(t, certs)
	require.Len(t, rejected, 1)
	assert.ErrorIs(t, rejected[0], scannererrors.ErrX509UnknownAlgorithm)
	assert.ErrorContains(t, rejected[0], "Ed25519 algorithm identifier has parameters, expected none")
}

func TestCertificateParseFailureWarnsAndContinues(t *testing.T) {
	// Put a file that fails parsing before a valid certificate in the scan directory.
	const invalidPath, validPath = "a-invalid.der", "b-valid.der"
	dir := t.TempDir()
	invalidDER := []byte{0x30, 0x00}
	_, parseErr := x509.ParseCertificates(invalidDER)
	require.Error(t, parseErr)
	require.NoError(t, os.WriteFile(filepath.Join(dir, invalidPath), invalidDER, 0o600))
	validDER := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")
	require.NoError(t, os.WriteFile(filepath.Join(dir, validPath), validDER, 0o600))

	// Capture the scan's diagnostic and restore the process settings after the test.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG"))
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
	hook := test.NewGlobal()

	// The parser warning should identify the rejected file and explain why it was skipped.
	bom := cdx.NewBOM()
	require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))
	var warnings []*log.Entry
	for _, entry := range hook.AllEntries() {
		if entry.Level == log.WarnLevel {
			warnings = append(warnings, entry)
		}
	}
	require.Len(t, warnings, 1)
	assert.Equal(t, invalidPath, warnings[0].Data["path"])
	reportedErr, ok := warnings[0].Data[log.ErrorKey].(error)
	require.True(t, ok)
	assert.EqualError(t, reportedErr, parseErr.Error())

	// The valid certificate in the next file should still be inventoried.
	require.NotNil(t, bom.Components)
	var certificateLocations []string
	for _, component := range *bom.Components {
		if component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			certificateLocations = append(certificateLocations, (*component.Evidence.Occurrences)[0].Location)
		}
	}
	assert.Equal(t, []string{validPath}, certificateLocations)
}

func TestIssue256_PEMBundleKeepsReadableCertificates(t *testing.T) {
	// Build PEM blocks that decode successfully but differ in whether X.509 accepts them.
	validDER := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")
	invalidDER := []byte{0x30, 0x00}
	_, parseErr := x509.ParseCertificates(invalidDER)
	require.Error(t, parseErr)
	validPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: validDER})
	invalidPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: invalidDER})

	// Capture warnings while preserving the logger and environment for other tests.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG"))
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
	hook := test.NewGlobal()

	// Cover both block orders, an unrecognized extension, and a file with no usable certificate.
	for _, testCase := range []struct {
		path            string
		blocks          [][]byte
		wantCertificate bool
	}{
		{"invalid-first.pem", [][]byte{invalidPEM, validPEM}, true},
		{"invalid-last.crt", [][]byte{validPEM, invalidPEM}, true},
		{"invalid-first.txt", [][]byte{invalidPEM, validPEM}, true},
		{"invalid-only.pem", [][]byte{invalidPEM}, false},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			// Scan the bundle on its own so the BOM can only contain certificates from this file.
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, testCase.path), bytes.Join(testCase.blocks, nil), 0o600))
			hook.Reset()
			bom := cdx.NewBOM()
			require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))

			// Check that the surviving certificate is attributed to the bundle.
			var certificateLocations, wantLocations []string
			if bom.Components != nil {
				for _, component := range *bom.Components {
					if component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
						certificateLocations = append(certificateLocations, (*component.Evidence.Occurrences)[0].Location)
					}
				}
			}
			if testCase.wantCertificate {
				wantLocations = []string{testCase.path}
			}
			assert.Equal(t, wantLocations, certificateLocations)

			// Expect one block-level warning even when every block was rejected.
			var warnings []*log.Entry
			for _, entry := range hook.AllEntries() {
				if entry.Level == log.WarnLevel {
					warnings = append(warnings, entry)
				}
			}
			require.Len(t, warnings, 1)
			assert.Equal(t, "Skipping PEM certificate block", warnings[0].Message)
			assert.Equal(t, testCase.path, warnings[0].Data["path"])
			reportedErr, ok := warnings[0].Data[log.ErrorKey].(error)
			require.True(t, ok)
			assert.EqualError(t, reportedErr, parseErr.Error())
		})
	}
}

func TestIssue256_PKCS7BundleKeepsReadableCertificates(t *testing.T) {
	// Put two readable certificates on opposite sides of a rejected certificate.
	first := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")
	last := readCertificateDER(t, "../../../testdata/mldsa_certificate/dir/mldsa44.pem")
	rejected := []byte{0x30, 0x00}
	_, parseErr := x509.ParseCertificate(rejected)
	require.Error(t, parseErr)
	makeBundle := func(entries ...[]byte) []byte {
		t.Helper()
		bundle, err := pkcs7.DegenerateCertificate(bytes.Join(entries, nil))
		require.NoError(t, err)
		return bundle
	}
	mixed := makeBundle(first, rejected, last)
	valid := makeBundle(first, last)
	brokenEntry := makeBundle(first, []byte{0x30, 0x01})
	badAlgorithm := changeCertificate(t, first, func(signatureAlgorithm *pkix.AlgorithmIdentifier, _ *testPublicKeyInfo) {
		signatureAlgorithm.Parameters = asn1.NullRawValue
	})
	mixedAlgorithms := makeBundle(first, badAlgorithm, last)

	// Capture diagnostics from the certificate plugin and restore process settings after the test.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG"))
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
	hook := test.NewGlobal()

	// Exercise mixed and clean bundles through both encodings, plus unreadable DER framing.
	for _, testCase := range []struct {
		name             string
		data             []byte
		wantCertificates int
		wantWarning      string
	}{
		{"mixed-der", mixed, 2, "Skipping PKCS#7 certificate"},
		{"mixed-pem", pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: mixed}), 2, "Skipping PKCS#7 certificate"},
		{"valid-der", valid, 2, ""},
		{"valid-pem", pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: valid}), 2, ""},
		{"malformed-algorithm", mixedAlgorithms, 2, "Skipping certificate"},
		{"truncated-container", valid[:len(valid)-1], 0, "Skipping certificate file"},
		{"truncated-entry", brokenEntry, 0, "Skipping certificate file"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			// Scan this bundle in isolation.
			dir := t.TempDir()
			path := testCase.name + ".p7b"
			require.NoError(t, os.WriteFile(filepath.Join(dir, path), testCase.data, 0o600))
			hook.Reset()
			bom := cdx.NewBOM()
			require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))

			// Check how many certificates survived and where the BOM says they were found.
			var certificateCount int
			if bom.Components != nil {
				for _, component := range *bom.Components {
					if component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
						certificateCount++
						assert.Equal(t, path, (*component.Evidence.Occurrences)[0].Location)
					}
				}
			}
			assert.Equal(t, testCase.wantCertificates, certificateCount)

			// Check the diagnostic for a rejected certificate or unreadable container.
			var warnings []*log.Entry
			for _, entry := range hook.AllEntries() {
				if entry.Level == log.WarnLevel {
					warnings = append(warnings, entry)
				}
			}
			if testCase.wantWarning == "" {
				assert.Empty(t, warnings)
				return
			}
			require.Len(t, warnings, 1)
			assert.Equal(t, testCase.wantWarning, warnings[0].Message)
			assert.Equal(t, path, warnings[0].Data["path"])
			reportedErr, ok := warnings[0].Data[log.ErrorKey].(error)
			require.True(t, ok)
			switch testCase.wantWarning {
			case "Skipping PKCS#7 certificate":
				assert.EqualError(t, reportedErr, parseErr.Error())
			case "Skipping certificate":
				assert.ErrorIs(t, reportedErr, scannererrors.ErrX509UnknownAlgorithm)
			}
		})
	}
}

// Certificates under the PEM labels TRUSTED CERTIFICATE and X509 CERTIFICATE are inventoried, and a
// certificate file that holds other PEM data is passed over without a warning (#292).
func TestIssue292_CertificatePEMLabels(t *testing.T) {
	// Build a self-signed certificate and OpenSSL's trust settings (X509_AUX) for serverAuth,
	// the bytes that "openssl x509 -trustout -addtrust serverAuth" appends to the certificate.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(292),
		Subject:      pkix.Name{CommonName: "labels.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	require.NoError(t, err)
	trustSettings, err := asn1.Marshal(struct{ Trust []asn1.ObjectIdentifier }{
		Trust: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}},
	})
	require.NoError(t, err)
	trustedDER := append(append([]byte{}, der...), trustSettings...)
	// Fuller settings, as "openssl x509 -trustout -addtrust serverAuth -addtrust clientAuth
	// -addreject emailProtection -setalias" writes them: trusted and rejected purposes and an alias.
	fullSettings, err := asn1.Marshal(struct {
		Trust  []asn1.ObjectIdentifier
		Reject []asn1.ObjectIdentifier `asn1:"tag:0"`
		Alias  string                  `asn1:"utf8"`
	}{
		Trust:  []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}, {1, 3, 6, 1, 5, 5, 7, 3, 2}},
		Reject: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 4}},
		Alias:  "Labels Example Root",
	})
	require.NoError(t, err)
	fullyTrustedDER := append(append([]byte{}, der...), fullSettings...)
	_, parseErr := x509.ParseCertificates(trustedDER)
	require.Error(t, parseErr, "crypto/x509 rejects the trusted form as it stands")
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)

	block := func(label string, bytes []byte) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: label, Bytes: bytes})
	}
	plain := block("CERTIFICATE", der)
	trusted := block("TRUSTED CERTIFICATE", trustedDER)
	legacy := block("X509 CERTIFICATE", der)

	// Capture warnings while preserving the logger and environment for other tests.
	t.Setenv("GODEBUG", os.Getenv("GODEBUG"))
	logger := log.StandardLogger()
	previousHooks := logger.ReplaceHooks(make(log.LevelHooks))
	t.Cleanup(func() { logger.ReplaceHooks(previousHooks) })
	hook := test.NewGlobal()

	for _, testCase := range []struct {
		path             string
		content          []byte
		wantCertificates int
		wantWarning      string
	}{
		// The two labels, in a certificate file and in a file the plugin only searches for blocks.
		{"trusted.crt", trusted, 1, ""},
		{"trusted-roots", trusted, 1, ""},
		{"trusted-without-settings.pem", block("TRUSTED CERTIFICATE", der), 1, ""},
		{"trusted-full-settings.crt", block("TRUSTED CERTIFICATE", fullyTrustedDER), 1, ""},
		{"key-and-trusted.pem", bytes.Join([][]byte{block("PRIVATE KEY", keyDER), trusted}, nil), 1, ""},
		{"legacy.pem", legacy, 1, ""},
		{"legacy-roots", legacy, 1, ""},
		{"all-labels.crt", bytes.Join([][]byte{plain, trusted, legacy}, nil), 3, ""},
		{"trusted-truncated.pem", block("TRUSTED CERTIFICATE", der[:len(der)-1]), 0, "Skipping PEM certificate block"},
		// A certificate file without certificate blocks is not a failed certificate.
		{"key-only.pem", block("PRIVATE KEY", keyDER), 0, ""},
		{"request-only.crt", block("CERTIFICATE REQUEST", []byte{0x30, 0x00}), 0, ""},
		// Binary DER and unreadable files behave as before.
		{"binary.crt", der, 1, ""},
		{"unreadable.crt", []byte("not a certificate"), 0, "Skipping certificate file"},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			// Scan the file on its own so the BOM can only contain certificates from it.
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, testCase.path), testCase.content, 0o600))
			hook.Reset()
			bom := cdx.NewBOM()
			require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))

			// Each certificate is the one that was written, attributed to the file.
			certificates := 0
			if bom.Components != nil {
				for _, component := range *bom.Components {
					if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
						assert.Equal(t, "labels.example.test", component.Name)
						assert.Equal(t, testCase.path, (*component.Evidence.Occurrences)[0].Location)
						certificates++
					}
				}
			}
			assert.Equal(t, testCase.wantCertificates, certificates)

			var warnings []string
			for _, entry := range hook.AllEntries() {
				if entry.Level == log.WarnLevel {
					assert.Equal(t, testCase.path, entry.Data["path"])
					warnings = append(warnings, entry.Message)
				}
			}
			if testCase.wantWarning == "" {
				assert.Empty(t, warnings)
			} else {
				assert.Equal(t, []string{testCase.wantWarning}, warnings)
			}
		})
	}
}

func TestIssue227_MalformedMLDSACertificates(t *testing.T) {
	block := readCertificateDER(t, "../../../testdata/mldsa_certificate/dir/mldsa44.pem")

	t.Run("unchanged certificate is still an ML-DSA certificate", func(t *testing.T) {
		der := changeCertificate(t, block, func(*pkix.AlgorithmIdentifier, *testPublicKeyInfo) {})
		assert.Equal(t, block, der)
	})

	// RFC 9881 requires absent parameters and a public key of 1312 bytes for ML-DSA-44,
	// see: https://www.rfc-editor.org/rfc/rfc9881.html
	tests := []struct {
		name   string
		reason string // the reason the certificate is dropped with, so a user can tell what was wrong
		change func(signatureAlgorithm *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo)
	}{
		{"signature algorithm with NULL parameters", "ML-DSA-44 algorithm identifier has parameters, expected none", func(signatureAlgorithm *pkix.AlgorithmIdentifier, _ *testPublicKeyInfo) {
			signatureAlgorithm.Parameters = asn1.NullRawValue
		}},
		{"public key algorithm with NULL parameters", "ML-DSA-44 algorithm identifier has parameters, expected none", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.Algorithm.Parameters = asn1.NullRawValue
		}},
		{"public key one byte too short", "ML-DSA-44 public key is 1311 bytes, expected 1312", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.PublicKey.Bytes = publicKeyInfo.PublicKey.Bytes[:1311]
			publicKeyInfo.PublicKey.BitLength = 1311 * 8
		}},
		{"public key one byte too long", "ML-DSA-44 public key is 1313 bytes, expected 1312", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.PublicKey.Bytes = append(publicKeyInfo.PublicKey.Bytes, 0)
			publicKeyInfo.PublicKey.BitLength = 1313 * 8
		}},
		{"public key with the OID of another parameter set", "ML-DSA-65 public key is 1312 bytes, expected 1952", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18} // ML-DSA-65
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			der := changeCertificate(t, block, test.change)
			certs, rejected, err := x509scanner.ParseCertificates(der, "mldsa44.der")
			if err != nil {
				// From Go 1.27 on crypto/x509 knows ML-DSA and rejects a malformed certificate itself,
				// so it never reaches the code under test. Skip rather than return, so that the lost
				// coverage shows up in the test output instead of looking like a pass. The same checks
				// still run over the SLH-DSA cases below, which share this code.
				t.Skip("crypto/x509 rejected the certificate itself: " + err.Error())
			}
			assert.Empty(t, certs)
			require.Len(t, rejected, 1)
			assert.ErrorIs(t, rejected[0], scannererrors.ErrX509UnknownAlgorithm)
			assert.ErrorContains(t, rejected[0], test.reason)
		})
	}
}

func TestSLHDSACertificate(t *testing.T) {
	// The example certificate from RFC 9909, see: https://www.rfc-editor.org/rfc/rfc9909.html#appendix-C.3
	const (
		name              = "SLH-DSA-SHA2-128s"
		parameterSet      = "128s"
		oid               = "2.16.840.1.101.3.4.3.20"
		keySize           = 32 * 8
		distinguishedName = "O=Bogus SLH-DSA-SHA2-128s CA,L=Paris,C=FR"
	)
	cryptoFunctions := &[]cdx.CryptoFunction{cdx.CryptoFunctionKeygen, cdx.CryptoFunctionSign, cdx.CryptoFunctionVerify}

	path := "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := parseX509CertFromPath(raw, path)
	if err != nil {
		t.Fatal(err)
	}
	if !assert.Len(t, certs, 1) {
		return
	}

	// The certificate should not be dropped because crypto/x509 does not know the algorithm
	components, dependencyMap := mapper.New(cyclonedx.BOMVersion16).Certificate(certs[0])
	bom := cdx.NewBOM()
	cyclonedx.AddComponents(bom, components)
	cyclonedx.AddDependencies(bom, dependencyMap)

	foundCertificate := false
	for _, component := range *bom.Components {
		if component.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
			continue
		}
		foundCertificate = true
		properties := component.CryptoProperties.CertificateProperties

		// The fixture uses distinguished names without a common name.
		assert.Equal(t, distinguishedName, component.Name)
		assert.Equal(t, distinguishedName, properties.SubjectName)
		assert.Equal(t, distinguishedName, properties.IssuerName)
		assert.Equal(t, "2024-10-16T13:42:12Z", properties.NotValidBefore)
		assert.Equal(t, "2034-10-14T13:42:12Z", properties.NotValidAfter)

		signatureAlgorithm := cyclonedx.GetByBomRef(properties.SignatureAlgorithmRef, bom.Components)
		if assert.NotNil(t, signatureAlgorithm) {
			assert.Equal(t, name, signatureAlgorithm.Name)
			assert.Equal(t, oid, signatureAlgorithm.CryptoProperties.OID)
			assert.Equal(t, parameterSet, signatureAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
			assert.Equal(t, cdx.CryptoPrimitiveSignature, signatureAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
			assert.Equal(t, cryptoFunctions, signatureAlgorithm.CryptoProperties.AlgorithmProperties.CryptoFunctions)
		}

		publicKey := cyclonedx.GetByBomRef(properties.SubjectPublicKeyRef, bom.Components)
		if assert.NotNil(t, publicKey) {
			keyProperties := publicKey.CryptoProperties.RelatedCryptoMaterialProperties
			assert.Equal(t, name, publicKey.Name)
			assert.Equal(t, oid, publicKey.CryptoProperties.OID)
			assert.Equal(t, cdx.RelatedCryptoMaterialTypePublicKey, keyProperties.Type)
			if assert.NotNil(t, keyProperties.Size) {
				assert.Equal(t, keySize, *keyProperties.Size)
			}
			// The value is the DER encoded SubjectPublicKeyInfo, so the format should not be PEM
			assert.Equal(t, "DER", keyProperties.Format)
			assert.Equal(t, base64.StdEncoding.EncodeToString(certs[0].PublicKey.PublicDER), keyProperties.Value)

			publicKeyAlgorithm := cyclonedx.GetByBomRef(keyProperties.AlgorithmRef, bom.Components)
			if assert.NotNil(t, publicKeyAlgorithm) {
				assert.Equal(t, name, publicKeyAlgorithm.Name)
				assert.Equal(t, oid, publicKeyAlgorithm.CryptoProperties.OID)
				assert.Equal(t, parameterSet, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
				assert.Equal(t, cryptoFunctions, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.CryptoFunctions)
			}
		}
	}
	assert.True(t, foundCertificate)
}

func TestMalformedSLHDSACertificates(t *testing.T) {
	block := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")

	t.Run("unchanged certificate is still an SLH-DSA certificate", func(t *testing.T) {
		der := changeCertificate(t, block, func(*pkix.AlgorithmIdentifier, *testPublicKeyInfo) {})
		assert.Equal(t, block, der)
	})

	// RFC 9909 requires absent parameters and a public key of 32 bytes for SLH-DSA-SHA2-128s,
	// see: https://www.rfc-editor.org/rfc/rfc9909.html
	tests := []struct {
		name   string
		reason string // the reason the certificate is dropped with, so a user can tell what was wrong
		change func(signatureAlgorithm *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo)
	}{
		{"signature algorithm with NULL parameters", "SLH-DSA-SHA2-128s algorithm identifier has parameters, expected none", func(signatureAlgorithm *pkix.AlgorithmIdentifier, _ *testPublicKeyInfo) {
			signatureAlgorithm.Parameters = asn1.NullRawValue
		}},
		{"public key algorithm with NULL parameters", "SLH-DSA-SHA2-128s algorithm identifier has parameters, expected none", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.Algorithm.Parameters = asn1.NullRawValue
		}},
		{"public key one byte too short", "SLH-DSA-SHA2-128s public key is 31 bytes, expected 32", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.PublicKey.Bytes = publicKeyInfo.PublicKey.Bytes[:31]
			publicKeyInfo.PublicKey.BitLength = 31 * 8
		}},
		{"public key one byte too long", "SLH-DSA-SHA2-128s public key is 33 bytes, expected 32", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.PublicKey.Bytes = append(publicKeyInfo.PublicKey.Bytes, 0)
			publicKeyInfo.PublicKey.BitLength = 33 * 8
		}},
		{"public key with the OID of another parameter set", "SLH-DSA-SHA2-256s public key is 32 bytes, expected 64", func(_ *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
			publicKeyInfo.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 24} // SLH-DSA-SHA2-256s
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			der := changeCertificate(t, block, test.change)
			certs, rejected, err := x509scanner.ParseCertificates(der, "slhdsa_sha2_128s.der")
			if err != nil {
				// A future crypto/x509 may know SLH-DSA and reject a malformed certificate itself,
				// as it already does for ML-DSA from Go 1.27 on. Skip rather than return, so that the
				// lost coverage shows up in the test output instead of looking like a pass.
				t.Skip("crypto/x509 rejected the certificate itself: " + err.Error())
			}
			assert.Empty(t, certs)
			require.Len(t, rejected, 1)
			assert.ErrorIs(t, rejected[0], scannererrors.ErrX509UnknownAlgorithm)
			assert.ErrorContains(t, rejected[0], test.reason)
		})
	}
}

func TestMalformedSLHDSASignatureLength(t *testing.T) {
	// The RFC 9909 example uses the SHA2-128s parameter set with a 7,856-byte signature.
	const expectedBits = 7856 * 8
	der := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")
	var certificate testCertificate
	_, err := asn1.Unmarshal(der, &certificate)
	require.NoError(t, err)
	require.Equal(t, expectedBits, certificate.SignatureValue.BitLength)

	tests := []struct {
		name      string
		bitLength int
	}{
		{name: "one byte short", bitLength: expectedBits - 8},
		{name: "one byte long", bitLength: expectedBits + 8},
		{name: "one bit short", bitLength: expectedBits - 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// Encode a DER bit string of the wrong length so it still reaches the scanner's fallback.
			changed := certificate
			changed.SignatureValue = asn1.BitString{
				Bytes:     make([]byte, (test.bitLength+7)/8),
				BitLength: test.bitLength,
			}
			der, err := asn1.Marshal(changed)
			require.NoError(t, err)
			// A wrong-sized signature should skip the certificate and report the exact length mismatch.
			certs, rejected, err := x509scanner.ParseCertificates(der, "slhdsa_sha2_128s.der")
			require.NoError(t, err)
			assert.Empty(t, certs)
			require.Len(t, rejected, 1)
			require.ErrorIs(t, rejected[0], scannererrors.ErrX509UnknownAlgorithm)
			assert.ErrorContains(t, rejected[0], fmt.Sprintf("SLH-DSA-SHA2-128s signature is %d bits, expected %d bits", test.bitLength, expectedBits))
		})
	}
}

// An OID we do not recognize is not a malformed certificate, just an algorithm that is new to us.
// Keep the certificate and report the algorithm by its OID, without guessing a primitive, a parameter
// set or a key size.
func TestUnrecognizedAlgorithmCertificates(t *testing.T) {
	block := readCertificateDER(t, "../../../testdata/slhdsa_certificate/dir/slhdsa_sha2_128s.pem")

	tests := []struct {
		name string
		oid  asn1.ObjectIdentifier
		want string
	}{
		// HashSLH-DSA, which we deliberately do not name, see: https://www.rfc-editor.org/rfc/rfc9909.html#section-4
		{"HashSLH-DSA-SHA2-128s-with-SHA256", asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 35}, "2.16.840.1.101.3.4.3.35"},
		{"OID that is not assigned to any algorithm", asn1.ObjectIdentifier{1, 2, 3, 4, 5}, "1.2.3.4.5"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			der := changeCertificate(t, block, func(signatureAlgorithm *pkix.AlgorithmIdentifier, publicKeyInfo *testPublicKeyInfo) {
				signatureAlgorithm.Algorithm = test.oid
				publicKeyInfo.Algorithm.Algorithm = test.oid
			})
			certs, err := parseX509CertFromPath(der, "unrecognized.der")
			if err != nil {
				t.Fatal(err)
			}
			if !assert.Len(t, certs, 1) {
				return
			}

			components, dependencyMap := mapper.New(cyclonedx.BOMVersion16).Certificate(certs[0])
			bom := cdx.NewBOM()
			cyclonedx.AddComponents(bom, components)
			cyclonedx.AddDependencies(bom, dependencyMap)

			foundCertificate := false
			for _, component := range *bom.Components {
				if component.CryptoProperties.AssetType != cdx.CryptoAssetTypeCertificate {
					continue
				}
				foundCertificate = true
				properties := component.CryptoProperties.CertificateProperties

				// Whatever the OID, in this position it signs the certificate
				signatureAlgorithm := cyclonedx.GetByBomRef(properties.SignatureAlgorithmRef, bom.Components)
				if assert.NotNil(t, signatureAlgorithm) {
					assert.Equal(t, test.want, signatureAlgorithm.Name)
					assert.Equal(t, test.want, signatureAlgorithm.CryptoProperties.OID)
					assert.Equal(t, cdx.CryptoPrimitiveSignature, signatureAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
					assert.Empty(t, signatureAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
				}

				publicKey := cyclonedx.GetByBomRef(properties.SubjectPublicKeyRef, bom.Components)
				if assert.NotNil(t, publicKey) {
					keyProperties := publicKey.CryptoProperties.RelatedCryptoMaterialProperties
					assert.Equal(t, test.want, publicKey.Name)
					assert.Equal(t, test.want, publicKey.CryptoProperties.OID)
					assert.Equal(t, "DER", keyProperties.Format)
					assert.Equal(t, base64.StdEncoding.EncodeToString(certs[0].PublicKey.PublicDER), keyProperties.Value)
					// We do not know the key size of an algorithm we do not know
					assert.Nil(t, keyProperties.Size)

					publicKeyAlgorithm := cyclonedx.GetByBomRef(keyProperties.AlgorithmRef, bom.Components)
					if assert.NotNil(t, publicKeyAlgorithm) {
						assert.Equal(t, test.want, publicKeyAlgorithm.Name)
						assert.Equal(t, test.want, publicKeyAlgorithm.CryptoProperties.OID)
						// We cannot know whether it signs, encapsulates a key or does something else
						assert.Empty(t, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.Primitive)
						assert.Nil(t, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.CryptoFunctions)
						assert.Empty(t, publicKeyAlgorithm.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier)
					}
				}
			}
			assert.True(t, foundCertificate)
		})
	}
}

// Certificates are found as PEM embedded in YAML and JSON, as Kubernetes manifests and application
// configuration hold them (#291).
func TestIssue291_EmbeddedPEMCertificates(t *testing.T) {
	// Build a self-signed certificate to embed.
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(291),
		Subject:      pkix.Name{CommonName: "embedded.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, priv.Public(), priv)
	require.NoError(t, err)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	indented := "    " + strings.ReplaceAll(strings.TrimSuffix(certPEM, "\n"), "\n", "\n    ") + "\n"
	asJSON := func(value string) string {
		encoded, err := json.Marshal(map[string]string{"certificate": value})
		require.NoError(t, err)
		return string(encoded)
	}
	files := map[string]string{
		"configmap.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: trust\ndata:\n  ca.crt: |\n" + indented,
		"app.json":       asJSON(certPEM),
		"compact.json":   asJSON(strings.TrimSuffix(certPEM, "\n")),
	}

	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	bom := cdx.NewBOM()
	require.NoError(t, (&Plugin{}).UpdateBOM17(filesystem.NewPlainFilesystem(dir), bom))

	// Expect one certificate from each file, named after the subject.
	var locations []string
	require.NotNil(t, bom.Components)
	for _, component := range *bom.Components {
		if component.CryptoProperties != nil && component.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate {
			assert.Equal(t, "embedded.example.test", component.Name)
			locations = append(locations, (*component.Evidence.Occurrences)[0].Location)
		}
	}
	assert.ElementsMatch(t, []string{"app.json", "compact.json", "configmap.yaml"}, locations)
}
