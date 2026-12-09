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

package cryptography

import (
	"crypto/ed25519"
	"slices"
)

var algorithmsByOID = map[string]Algorithm{
	// Ed25519, ML-DSA (RFC 9881), ML-KEM (RFC 9935), and pure SLH-DSA (RFC 9909)
	// require absent algorithm parameters.
	"1.3.101.112": {
		Name:                   "Ed25519",
		Primitive:              Signature,
		Curve:                  "Ed25519",
		Functions:              []Function{Keygen, Sign, Verify},
		PublicKeyBytes:         ed25519.PublicKeySize,
		ParametersMustBeAbsent: true,
	},
	"2.16.840.1.101.3.4.3.17": mlDSA("44", 1312, 2560),
	"2.16.840.1.101.3.4.3.18": mlDSA("65", 1952, 4032),
	"2.16.840.1.101.3.4.3.19": mlDSA("87", 2592, 4896),
	"2.16.840.1.101.3.4.4.1":  mlKEM("512", 800, 1632),
	"2.16.840.1.101.3.4.4.2":  mlKEM("768", 1184, 2400),
	"2.16.840.1.101.3.4.4.3":  mlKEM("1024", 1568, 3168),
	"2.16.840.1.101.3.4.3.20": slhDSA("SHA2", "128s", 32, 7856),
	"2.16.840.1.101.3.4.3.21": slhDSA("SHA2", "128f", 32, 17088),
	"2.16.840.1.101.3.4.3.22": slhDSA("SHA2", "192s", 48, 16224),
	"2.16.840.1.101.3.4.3.23": slhDSA("SHA2", "192f", 48, 35664),
	"2.16.840.1.101.3.4.3.24": slhDSA("SHA2", "256s", 64, 29792),
	"2.16.840.1.101.3.4.3.25": slhDSA("SHA2", "256f", 64, 49856),
	"2.16.840.1.101.3.4.3.26": slhDSA("SHAKE", "128s", 32, 7856),
	"2.16.840.1.101.3.4.3.27": slhDSA("SHAKE", "128f", 32, 17088),
	"2.16.840.1.101.3.4.3.28": slhDSA("SHAKE", "192s", 48, 16224),
	"2.16.840.1.101.3.4.3.29": slhDSA("SHAKE", "192f", 48, 35664),
	"2.16.840.1.101.3.4.3.30": slhDSA("SHAKE", "256s", 64, 29792),
	"2.16.840.1.101.3.4.3.31": slhDSA("SHAKE", "256f", 64, 49856),

	// Password-based encryption, KDFs, and PBKDF2 PRFs (RFC 8018 and RFC 7914).
	PBES2OID:                 {Name: "PBES2"},
	PBKDF2OID:                {Name: "PBKDF2", Primitive: KeyDerivation},
	"1.3.6.1.4.1.11591.4.11": {Name: "scrypt", Primitive: KeyDerivation},
	HMACSHA1OID:              {Name: "HMAC-SHA1", Primitive: MessageAuthentication},
	"1.2.840.113549.2.8":     {Name: "HMAC-SHA224", Primitive: MessageAuthentication},
	"1.2.840.113549.2.9":     {Name: "HMAC-SHA256", Primitive: MessageAuthentication},
	"1.2.840.113549.2.10":    {Name: "HMAC-SHA384", Primitive: MessageAuthentication},
	"1.2.840.113549.2.11":    {Name: "HMAC-SHA512", Primitive: MessageAuthentication},
	"1.2.840.113549.2.12":    {Name: "HMAC-SHA512-224", Primitive: MessageAuthentication},
	"1.2.840.113549.2.13":    {Name: "HMAC-SHA512-256", Primitive: MessageAuthentication},

	// Block cipher identifiers used by PBES2.
	"2.16.840.1.101.3.4.1.2":  aes128CBC,
	"2.16.840.1.101.3.4.1.22": aes192CBC,
	"2.16.840.1.101.3.4.1.42": aes256CBC,
	"2.16.840.1.101.3.4.1.6":  aes128GCM,
	"2.16.840.1.101.3.4.1.26": blockCipher("AES-192-GCM", GCM),
	"2.16.840.1.101.3.4.1.46": aes256GCM,
	"2.16.840.1.101.3.4.1.3":  blockCipher("AES-128-OFB", OFB),
	"2.16.840.1.101.3.4.1.23": blockCipher("AES-192-OFB", OFB),
	"2.16.840.1.101.3.4.1.43": blockCipher("AES-256-OFB", OFB),
	"2.16.840.1.101.3.4.1.4":  blockCipher("AES-128-CFB", CFB),
	"2.16.840.1.101.3.4.1.24": blockCipher("AES-192-CFB", CFB),
	"2.16.840.1.101.3.4.1.44": blockCipher("AES-256-CFB", CFB),
	"1.2.840.113549.3.7":      desEDE3CBC,
	"1.3.14.3.2.7":            desCBC,
}

// LookupAlgorithm returns the registered algorithm for a dotted OID.
func LookupAlgorithm(oid string) (Algorithm, bool) {
	definition, ok := algorithmsByOID[oid]
	if ok {
		definition.OID = oid
	}
	return cloneAlgorithm(definition), ok
}

// LookupPublicKeyAlgorithm returns a registered algorithm with a fixed-size public key.
func LookupPublicKeyAlgorithm(oid string) (Algorithm, bool) {
	algorithm, ok := LookupAlgorithm(oid)
	if !ok || algorithm.PublicKeyBytes == 0 {
		return Algorithm{}, false
	}
	return algorithm, true
}

func cloneAlgorithm(algorithm Algorithm) Algorithm {
	// A lookup returns its own copy of any nested algorithms and their operations.
	algorithm.Functions = slices.Clone(algorithm.Functions)
	algorithm.Parts = slices.Clone(algorithm.Parts)
	for i, part := range algorithm.Parts {
		algorithm.Parts[i] = cloneAlgorithm(part)
	}
	return algorithm
}

func mlDSA(parameterSet string, publicKeyBytes, privateKeyBytes int) Algorithm {
	return Algorithm{
		Name:                   "ML-DSA-" + parameterSet,
		Primitive:              Signature,
		ParameterSet:           parameterSet,
		Functions:              []Function{Keygen, Sign, Verify},
		PublicKeyBytes:         publicKeyBytes,
		PrivateKeyBytes:        privateKeyBytes,
		SeedBytes:              32,
		ParametersMustBeAbsent: true,
	}
}

func mlKEM(parameterSet string, publicKeyBytes, privateKeyBytes int) Algorithm {
	return Algorithm{
		Name:                   "ML-KEM-" + parameterSet,
		Primitive:              KeyEncapsulation,
		ParameterSet:           parameterSet,
		Functions:              []Function{Keygen, Encapsulate, Decapsulate},
		PublicKeyBytes:         publicKeyBytes,
		PrivateKeyBytes:        privateKeyBytes,
		SeedBytes:              64,
		ParametersMustBeAbsent: true,
	}
}

func slhDSA(hash, parameterSet string, publicKeyBytes, signatureBytes int) Algorithm {
	return Algorithm{
		Name:                   "SLH-DSA-" + hash + "-" + parameterSet,
		Primitive:              Signature,
		ParameterSet:           parameterSet,
		Functions:              []Function{Keygen, Sign, Verify},
		PublicKeyBytes:         publicKeyBytes,
		PrivateKeyBytes:        2 * publicKeyBytes, // RFC 9909 defines a 4n-byte private key and a 2n-byte public key.
		SignatureBytes:         signatureBytes,
		ParametersMustBeAbsent: true,
	}
}
