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
	"slices"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/cbomkit/cbomkit-theia/scanner/errors"
)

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

func lookupPQCKeyAlgorithm(identifier pkix.AlgorithmIdentifier) (cryptography.Algorithm, bool) {
	// This fallback handles algorithms with a registered public and private key encoding.
	algorithm, ok := cryptography.LookupPublicKeyAlgorithm(identifier.Algorithm.String())
	if !ok || algorithm.PrivateKeyBytes == 0 {
		return cryptography.Algorithm{}, false
	}

	if algorithm.ParametersMustBeAbsent && len(identifier.Parameters.FullBytes) != 0 {
		return cryptography.Algorithm{}, false
	}
	return algorithm, true
}

// Check the encoding and the sizes of a private key. Whether the seed and the expanded key belong
// together cannot be checked without the algorithm implementation, so it is not checked.
func isValidPrivateKey(algorithm cryptography.Algorithm, privateKey []byte) bool {
	// SLH-DSA stores the private key as raw bytes (RFC 9909).
	if algorithm.SeedBytes == 0 {
		return len(privateKey) == algorithm.PrivateKeyBytes
	}

	// ML-DSA and ML-KEM, see: https://datatracker.ietf.org/doc/html/rfc9881 and https://datatracker.ietf.org/doc/html/rfc9935
	var choice asn1.RawValue
	rest, err := asn1.Unmarshal(privateKey, &choice)
	if err != nil || len(rest) != 0 {
		return false
	}
	switch {
	case choice.Class == asn1.ClassContextSpecific && choice.Tag == 0 && !choice.IsCompound:
		return len(choice.Bytes) == algorithm.SeedBytes
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagOctetString && !choice.IsCompound:
		return len(choice.Bytes) == algorithm.PrivateKeyBytes
	case choice.Class == asn1.ClassUniversal && choice.Tag == asn1.TagSequence && choice.IsCompound:
		var both struct {
			Seed        []byte
			ExpandedKey []byte
		}
		rest, err := asn1.Unmarshal(choice.FullBytes, &both)
		return err == nil && len(rest) == 0 &&
			len(both.Seed) == algorithm.SeedBytes && len(both.ExpandedKey) == algorithm.PrivateKeyBytes
	default:
		return false
	}
}

// DescribePKIXPublicKey identifies a post-quantum public key
// from its DER encoded SubjectPublicKeyInfo. crypto/x509 does not know every algorithm (e.g., ML-DSA
// before Go 1.27), so the key is identified by the OID. The key has to have the size of its parameter set.
func DescribePKIXPublicKey(der []byte) (*cryptography.Key, error) {
	var publicKeyInfo subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &publicKeyInfo)
	if err != nil || len(rest) != 0 {
		return nil, errors.ErrUnknownKeyAlgorithm
	}
	algorithm, ok := lookupPQCKeyAlgorithm(publicKeyInfo.Algorithm)
	if !ok || publicKeyInfo.PublicKey.BitLength != algorithm.PublicKeyBytes*8 {
		return nil, errors.ErrUnknownKeyAlgorithm
	}

	return &cryptography.Key{
		Algorithm: algorithm,
		SizeBits:  new(algorithm.PublicKeyBytes * 8),
		PublicDER: slices.Clone(der),
	}, nil
}

// DescribePKCS8PrivateKey identifies a post-quantum private key
// from its DER encoded, unencrypted PKCS #8 structure. Like for the other private keys, the key value is
// not included. The private key encoding differs between the algorithms, so its size is not reported.
// The encoding and the sizes are checked, see isValidPrivateKey.
func DescribePKCS8PrivateKey(der []byte) (*cryptography.Key, error) {
	var privateKeyInfo oneAsymmetricKey
	rest, err := asn1.Unmarshal(der, &privateKeyInfo)
	if err != nil || len(rest) != 0 || (privateKeyInfo.Version != 0 && privateKeyInfo.Version != 1) {
		return nil, errors.ErrUnknownKeyAlgorithm
	}
	algorithm, ok := lookupPQCKeyAlgorithm(privateKeyInfo.Algorithm)
	if !ok || !isValidPrivateKey(algorithm, privateKeyInfo.PrivateKey) {
		return nil, errors.ErrUnknownKeyAlgorithm
	}

	return &cryptography.Key{Algorithm: algorithm, Private: true}, nil
}
