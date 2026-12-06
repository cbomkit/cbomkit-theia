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

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/scanner/errors"
)

// A post-quantum key algorithm that crypto/x509 may not parse yet, identified by its OID.
// ML-DSA and ML-KEM private keys hold a seed, an expanded key, or both. SLH-DSA private
// keys hold the raw key, which is twice the size of the public key.
type pqcKeyAlgorithm struct {
	name                        string
	publicKeySizeBytes          int
	seedSizeBytes               int
	expandedPrivateKeySizeBytes int
}

// ML-DSA (RFC 9881), ML-KEM (RFC 9935) and pure SLH-DSA (RFC 9909) keys. All of them require
// absent algorithm parameters. The OIDs are from the NIST Computer Security Objects Register.
// HashSLH-DSA is not included, as for certificates.
var pqcKeyAlgorithmsByOID = map[string]pqcKeyAlgorithm{
	"2.16.840.1.101.3.4.3.17": {name: "ML-DSA-44", publicKeySizeBytes: 1312, seedSizeBytes: 32, expandedPrivateKeySizeBytes: 2560},
	"2.16.840.1.101.3.4.3.18": {name: "ML-DSA-65", publicKeySizeBytes: 1952, seedSizeBytes: 32, expandedPrivateKeySizeBytes: 4032},
	"2.16.840.1.101.3.4.3.19": {name: "ML-DSA-87", publicKeySizeBytes: 2592, seedSizeBytes: 32, expandedPrivateKeySizeBytes: 4896},
	"2.16.840.1.101.3.4.4.1":  {name: "ML-KEM-512", publicKeySizeBytes: 800, seedSizeBytes: 64, expandedPrivateKeySizeBytes: 1632},
	"2.16.840.1.101.3.4.4.2":  {name: "ML-KEM-768", publicKeySizeBytes: 1184, seedSizeBytes: 64, expandedPrivateKeySizeBytes: 2400},
	"2.16.840.1.101.3.4.4.3":  {name: "ML-KEM-1024", publicKeySizeBytes: 1568, seedSizeBytes: 64, expandedPrivateKeySizeBytes: 3168},
	"2.16.840.1.101.3.4.3.20": {name: "SLH-DSA-SHA2-128s", publicKeySizeBytes: 32},
	"2.16.840.1.101.3.4.3.21": {name: "SLH-DSA-SHA2-128f", publicKeySizeBytes: 32},
	"2.16.840.1.101.3.4.3.22": {name: "SLH-DSA-SHA2-192s", publicKeySizeBytes: 48},
	"2.16.840.1.101.3.4.3.23": {name: "SLH-DSA-SHA2-192f", publicKeySizeBytes: 48},
	"2.16.840.1.101.3.4.3.24": {name: "SLH-DSA-SHA2-256s", publicKeySizeBytes: 64},
	"2.16.840.1.101.3.4.3.25": {name: "SLH-DSA-SHA2-256f", publicKeySizeBytes: 64},
	"2.16.840.1.101.3.4.3.26": {name: "SLH-DSA-SHAKE-128s", publicKeySizeBytes: 32},
	"2.16.840.1.101.3.4.3.27": {name: "SLH-DSA-SHAKE-128f", publicKeySizeBytes: 32},
	"2.16.840.1.101.3.4.3.28": {name: "SLH-DSA-SHAKE-192s", publicKeySizeBytes: 48},
	"2.16.840.1.101.3.4.3.29": {name: "SLH-DSA-SHAKE-192f", publicKeySizeBytes: 48},
	"2.16.840.1.101.3.4.3.30": {name: "SLH-DSA-SHAKE-256s", publicKeySizeBytes: 64},
	"2.16.840.1.101.3.4.3.31": {name: "SLH-DSA-SHAKE-256f", publicKeySizeBytes: 64},
}

// The structure of a public key, see: https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// The structure of an unencrypted PKCS #8 private key, see: https://datatracker.ietf.org/doc/html/rfc5958#section-2
type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
	Attributes asn1.RawValue `asn1:"optional,tag:0"`
	PublicKey  asn1.RawValue `asn1:"optional,tag:1"`
}

// Look up a post-quantum key algorithm. The parameters have to be absent.
func lookupPQCKeyAlgorithm(algorithm pkix.AlgorithmIdentifier) (string, pqcKeyAlgorithm, bool) {
	if len(algorithm.Parameters.FullBytes) != 0 {
		return "", pqcKeyAlgorithm{}, false
	}
	oid := algorithm.Algorithm.String()
	keyAlgorithm, ok := pqcKeyAlgorithmsByOID[oid]
	return oid, keyAlgorithm, ok
}

// Check the encoding and the sizes of a private key. Whether the seed and the expanded key belong
// together cannot be checked without the algorithm implementation, so it is not checked.
func (a pqcKeyAlgorithm) isValidPrivateKey(privateKey []byte) bool {
	if a.seedSizeBytes == 0 {
		// SLH-DSA, see: https://datatracker.ietf.org/doc/html/rfc9909
		return len(privateKey) == 2*a.publicKeySizeBytes
	}

	// ML-DSA and ML-KEM, see: https://datatracker.ietf.org/doc/html/rfc9881 and https://datatracker.ietf.org/doc/html/rfc9935
	var choice asn1.RawValue
	rest, err := asn1.Unmarshal(privateKey, &choice)
	if err != nil || len(rest) != 0 {
		return false
	}
	switch {
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == 0 && !choice.IsCompound:
		return len(choice.Bytes) == a.seedSizeBytes
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString && !choice.IsCompound:
		return len(choice.Bytes) == a.expandedPrivateKeySizeBytes
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence && choice.IsCompound:
		var both struct {
			Seed        []byte
			ExpandedKey []byte
		}
		rest, err := asn1.Unmarshal(choice.FullBytes, &both)
		return err == nil && len(rest) == 0 &&
			len(both.Seed) == a.seedSizeBytes && len(both.ExpandedKey) == a.expandedPrivateKeySizeBytes
	default:
		return false
	}
}

// GenerateCdxComponentFromPKIXPublicKey Generate the CycloneDX component for a post-quantum public key
// from its DER encoded SubjectPublicKeyInfo. crypto/x509 does not know every algorithm (e.g., ML-DSA
// before Go 1.27), so the key is identified by the OID. The key has to have the size of its parameter set.
func GenerateCdxComponentFromPKIXPublicKey(der []byte) (*cdx.Component, error) {
	var publicKeyInfo subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &publicKeyInfo)
	if err != nil || len(rest) != 0 {
		return nil, errors.ErrUnknownKeyAlgorithm
	}
	oid, keyAlgorithm, ok := lookupPQCKeyAlgorithm(publicKeyInfo.Algorithm)
	if !ok || publicKeyInfo.PublicKey.BitLength != keyAlgorithm.publicKeySizeBytes*8 {
		return nil, errors.ErrUnknownKeyAlgorithm
	}

	c := getGenericPublicKeyComponent()
	c.Name = keyAlgorithm.name
	size := keyAlgorithm.publicKeySizeBytes * 8
	c.CryptoProperties.RelatedCryptoMaterialProperties.Size = &size
	c.CryptoProperties.RelatedCryptoMaterialProperties.Value = base64.StdEncoding.EncodeToString(der)
	c.CryptoProperties.OID = oid
	return c, nil
}

// GenerateCdxComponentFromPKCS8PrivateKey Generate the CycloneDX component for a post-quantum private key
// from its DER encoded, unencrypted PKCS #8 structure. Like for the other private keys, the key value is
// not included. The private key encoding differs between the algorithms, so its size is not reported.
// The encoding and the sizes are checked, see isValidPrivateKey.
func GenerateCdxComponentFromPKCS8PrivateKey(der []byte) (*cdx.Component, error) {
	var privateKeyInfo oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &privateKeyInfo)
	if err != nil || len(rest) != 0 || (privateKeyInfo.Version != 0 && privateKeyInfo.Version != 1) {
		return nil, errors.ErrUnknownKeyAlgorithm
	}
	oid, keyAlgorithm, ok := lookupPQCKeyAlgorithm(privateKeyInfo.Algorithm)
	if !ok || !keyAlgorithm.isValidPrivateKey(privateKeyInfo.PrivateKey) {
		return nil, errors.ErrUnknownKeyAlgorithm
	}

	c := getGenericPrivateKeyComponent()
	c.Name = keyAlgorithm.name
	c.CryptoProperties.OID = oid
	return c, nil
}
