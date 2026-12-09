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

import "slices"

// Algorithm describes the cryptographic details identified by a detector.
type Algorithm struct {
	Name         string
	OID          string
	Family       Family
	Variant      string // A distinction within the family, such as SHAKE for SLH-DSA.
	Primitive    Primitive
	ParameterSet string
	Mode         Mode
	Padding      Padding
	Curve        Curve
	Functions    []Function
	Parts        []Algorithm // Constituent algorithms, such as the signer and digest.

	// Observed algorithm parameters, separate from encoded key and signature sizes.
	KeyLengthBits    int
	DigestLengthBits int
	IVLengthBytes    int
	TagLengthBits    int
	PSS              *PSSParameters
	KDF              *KDFParameters

	// Encoded sizes for this algorithm. Zero means the size is unspecified.
	PublicKeyBytes  int
	PrivateKeyBytes int // Size of the full private key before ASN.1 wrapping.
	SeedBytes       int
	SignatureBytes  int

	ParametersMustBeAbsent bool // ASN.1 AlgorithmIdentifier parameters.
}

// Clone returns an independent copy of the algorithm and its parameters.
func (algorithm Algorithm) Clone() Algorithm {
	algorithm.Functions = slices.Clone(algorithm.Functions)
	algorithm.Parts = slices.Clone(algorithm.Parts)
	for i, part := range algorithm.Parts {
		algorithm.Parts[i] = part.Clone()
	}
	if algorithm.PSS != nil {
		parameters := *algorithm.PSS
		parameters.MaskGenerationAlgorithm = parameters.MaskGenerationAlgorithm.Clone()
		algorithm.PSS = &parameters
	}
	if algorithm.KDF != nil {
		parameters := *algorithm.KDF
		parameters.PRF = parameters.PRF.Clone()
		algorithm.KDF = &parameters
	}
	return algorithm
}

// PSSParameters describes the mask generation and salt used by an RSA-PSS variant.
type PSSParameters struct {
	MaskGenerationAlgorithm Algorithm
	SaltLengthBytes         int
}

// KDFParameters describes the values found in a key derivation algorithm's parameters.
type KDFParameters struct {
	PRF                   Algorithm
	Iterations            uint64
	SaltLengthBytes       int
	DerivedKeyLengthBytes int
	Cost                  int // scrypt N.
	BlockSize             int // scrypt r.
	Parallelization       int // scrypt p.
}

type Family string

const (
	FamilyAES       Family = "AES"
	FamilyChaCha20  Family = "ChaCha20"
	FamilyDES       Family = "DES"
	FamilyTripleDES Family = "3DES"
	FamilyDSA       Family = "DSA"
	FamilyECDH      Family = "ECDH"
	FamilyECDSA     Family = "ECDSA"
	FamilyEdDSA     Family = "EdDSA"
	FamilyHMAC      Family = "HMAC"
	FamilyMLDSA     Family = "ML-DSA"
	FamilyMLKEM     Family = "ML-KEM"
	FamilyPBKDF2    Family = "PBKDF2"
	FamilyRC2       Family = "RC2"
	FamilyRC4       Family = "RC4"
	FamilyRSA       Family = "RSA"
	FamilyRSAPKCS1  Family = "RSASSA-PKCS1"
	FamilyRSAPSS    Family = "RSASSA-PSS"
	FamilySHA1      Family = "SHA-1"
	FamilySHA2      Family = "SHA-2"
	FamilySLHDSA    Family = "SLH-DSA"
	FamilyBcrypt    Family = "bcrypt"
	FamilyScrypt    Family = "scrypt"
)

type Primitive string

const (
	BlockCipher             Primitive = "block-cipher"
	StreamCipher            Primitive = "stream-cipher"
	Hash                    Primitive = "hash"
	Signature               Primitive = "signature"
	PublicKeyEncryption     Primitive = "pke"
	KeyAgreement            Primitive = "key-agree"
	KeyEncapsulation        Primitive = "kem"
	KeyDerivation           Primitive = "kdf"
	MessageAuthentication   Primitive = "mac"
	AuthenticatedEncryption Primitive = "ae"
	Unknown                 Primitive = "unknown"
)

type Mode string

const (
	CBC Mode = "cbc"
	CCM Mode = "ccm"
	CFB Mode = "cfb"
	CTR Mode = "ctr"
	ECB Mode = "ecb"
	GCM Mode = "gcm"
	OFB Mode = "ofb"
)

type Padding string

const (
	PKCS1v15 Padding = "pkcs1v15"
	PSS      Padding = "pss"
	MD2      Padding = "md2"
)

type Function string

const (
	Decapsulate Function = "decapsulate"
	Decrypt     Function = "decrypt"
	Digest      Function = "digest"
	Encapsulate Function = "encapsulate"
	Encrypt     Function = "encrypt"
	Keygen      Function = "keygen"
	Sign        Function = "sign"
	Tag         Function = "tag"
	Verify      Function = "verify"
)
