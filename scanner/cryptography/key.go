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

// Key describes detected key material. PublicDER holds the DER-encoded
// SubjectPublicKeyInfo for a public key. The model never holds private key bytes.
type Key struct {
	Algorithm   Algorithm
	Name        string // Optional label specific to the key.
	Description string
	Private     bool
	SizeBits    *int
	PublicDER   []byte
}

// KeyFinding contains detected keys and any encryption protecting them.
type KeyFinding struct {
	Keys       []Key
	Encryption *KeyEncryption
}

// KeyEncryption describes the cipher and optional key derivation used to protect a key.
type KeyEncryption struct {
	Cipher Algorithm
	KDF    *Algorithm
}
