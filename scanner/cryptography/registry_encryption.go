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
// SPDX-License-Identifier: Apache-2.0

package cryptography

import (
	"fmt"
	"strings"
)

const (
	PBES2OID    = "1.2.840.113549.1.5.13"
	PBKDF2OID   = "1.2.840.113549.1.5.12"
	ScryptOID   = "1.3.6.1.4.1.11591.4.11"
	HMACSHA1OID = "1.2.840.113549.2.7"
)

var (
	desCBC           = NewBlockCipher("DES-CBC", FamilyDES, 56, CBC)
	desEDE2CBC       = NewBlockCipher("DES-EDE2-CBC", FamilyTripleDES, 112, CBC)
	desEDE3CBC       = NewBlockCipher("DES-EDE3-CBC", FamilyTripleDES, 168, CBC)
	rc2CBC           = NewBlockCipher("RC2-CBC", FamilyRC2, 0, CBC)
	rc2With40BitKey  = NewBlockCipher("RC2-40-CBC", FamilyRC2, 40, CBC)
	rc2With128BitKey = NewBlockCipher("RC2-128-CBC", FamilyRC2, 128, CBC)
	aes128CBC        = NewAES(128, CBC)
	aes192CBC        = NewAES(192, CBC)
	aes256CBC        = NewAES(256, CBC)
	aes128GCM        = NewAES(128, GCM)
	aes256GCM        = NewAES(256, GCM)
	rc4With128BitKey = Algorithm{Name: "RC4-128", Family: FamilyRC4, KeyLengthBits: 128, Primitive: StreamCipher}
	rc4With40BitKey  = Algorithm{Name: "RC4-40", Family: FamilyRC4, KeyLengthBits: 40, Primitive: StreamCipher}
	chaCha20Poly1305 = Algorithm{
		Name:          "ChaCha20-Poly1305",
		Family:        FamilyChaCha20,
		Variant:       "Poly1305",
		Primitive:     AuthenticatedEncryption,
		KeyLengthBits: 256,
		TagLengthBits: 128,
	}
)

var ciphersByName = map[string]Algorithm{
	desCBC.Name:                            desCBC,
	desEDE2CBC.Name:                        desEDE2CBC,
	desEDE3CBC.Name:                        desEDE3CBC,
	rc2CBC.Name:                            rc2CBC,
	rc2With40BitKey.Name:                   rc2With40BitKey,
	rc2With128BitKey.Name:                  rc2With128BitKey,
	aes128CBC.Name:                         aes128CBC,
	aes192CBC.Name:                         aes192CBC,
	aes256CBC.Name:                         aes256CBC,
	aes128GCM.Name:                         aes128GCM,
	aes256GCM.Name:                         aes256GCM,
	rc4With128BitKey.Name:                  rc4With128BitKey,
	rc4With40BitKey.Name:                   rc4With40BitKey,
	strings.ToUpper(chaCha20Poly1305.Name): chaCha20Poly1305,
}

// LookupCipherByName returns a shared cipher definition for a case-insensitive name.
func LookupCipherByName(name string) (Algorithm, bool) {
	cipher, found := ciphersByName[strings.ToUpper(name)]
	return cipher.Clone(), found
}

// These scheme OIDs identify both the KDF and the cipher.
var pbeSchemesByOID = map[string]KeyEncryption{
	// PBES1 (RFC 8018) uses PBKDF1 with DES-CBC or RC2-CBC.
	"1.2.840.113549.1.5.1":  pbkdf1(md2, desCBC),
	"1.2.840.113549.1.5.3":  pbkdf1(md5, desCBC),
	"1.2.840.113549.1.5.10": pbkdf1(sha1, desCBC),
	"1.2.840.113549.1.5.4":  pbkdf1(md2, rc2CBC),
	"1.2.840.113549.1.5.6":  pbkdf1(md5, rc2CBC),
	"1.2.840.113549.1.5.11": pbkdf1(sha1, rc2CBC),

	// PKCS#12 Appendix B uses its SHA1-based KDF for every cipher.
	"1.2.840.113549.1.12.1.1": pkcs12PBE("PKCS#12 KDF-SHA1", rc4With128BitKey),
	"1.2.840.113549.1.12.1.2": pkcs12PBE("PKCS#12 KDF-SHA1", rc4With40BitKey),
	"1.2.840.113549.1.12.1.3": pkcs12PBE("PKCS#12 KDF-SHA1", desEDE3CBC),
	"1.2.840.113549.1.12.1.4": pkcs12PBE("PKCS#12 KDF-SHA1", desEDE2CBC),
	"1.2.840.113549.1.12.1.5": pkcs12PBE("PKCS#12 KDF-SHA1", rc2With128BitKey),
	"1.2.840.113549.1.12.1.6": pkcs12PBE("PKCS#12 KDF-SHA1", rc2With40BitKey),
}

// LookupPBEScheme describes the cipher and KDF for a PBES1 or PKCS#12 scheme OID.
func LookupPBEScheme(oid string) (KeyEncryption, bool) {
	scheme, ok := pbeSchemesByOID[oid]
	if !ok {
		return KeyEncryption{}, false
	}

	// Return copies so callers can refine the finding without modifying the registry.
	return KeyEncryption{Cipher: scheme.Cipher.Clone(), KDF: new(scheme.KDF.Clone())}, true
}

// NewBlockCipher describes an algorithm built on a block cipher in the selected mode.
func NewBlockCipher(name string, family Family, keyLengthBits int, mode Mode) Algorithm {
	// GCM and CCM provide authenticated encryption through the block cipher.
	primitive := BlockCipher
	if family != "" && (mode == GCM || mode == CCM) {
		primitive = AuthenticatedEncryption
	}
	return Algorithm{Name: name, Family: family, KeyLengthBits: keyLengthBits, Primitive: primitive, Mode: mode}
}

// NewAES describes AES with the given mode and key length in bits.
func NewAES(keyLengthBits int, mode Mode) Algorithm {
	name := fmt.Sprintf("AES-%d-%s", keyLengthBits, strings.ToUpper(string(mode)))
	return NewBlockCipher(name, FamilyAES, keyLengthBits, mode)
}

func hmac(digest Algorithm) Algorithm {
	return Algorithm{Name: "HMAC-" + digest.Name, Family: FamilyHMAC, Primitive: MessageAuthentication, Parts: []Algorithm{digest}}
}

func pbkdf1(digest, cipher Algorithm) KeyEncryption {
	kdf := Algorithm{Name: "PBKDF1-" + digest.Name, Family: "PBKDF1", Primitive: KeyDerivation, Parts: []Algorithm{digest}}
	return KeyEncryption{Cipher: cipher, KDF: &kdf}
}

func pkcs12PBE(kdfName string, cipher Algorithm) KeyEncryption {
	return KeyEncryption{Cipher: cipher, KDF: &Algorithm{Name: kdfName, Primitive: KeyDerivation}}
}
