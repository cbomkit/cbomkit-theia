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

// Algorithm describes the cryptographic details identified by a detector.
type Algorithm struct {
	Name         string
	OID          string
	Primitive    Primitive
	ParameterSet string
	Mode         Mode
	Padding      Padding
	Curve        string
	Functions    []Function
	Parts        []Algorithm // Constituent algorithms, such as the signer and digest.

	// Encoded sizes used by detectors. Zero means a size check is unavailable.
	PublicKeyBytes  int
	PrivateKeyBytes int // Size of the full private key before ASN.1 wrapping.
	SeedBytes       int
	SignatureBytes  int

	ParametersMustBeAbsent bool // ASN.1 AlgorithmIdentifier parameters.
}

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
