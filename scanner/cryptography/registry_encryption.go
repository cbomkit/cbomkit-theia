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

import "strings"

const (
	PBES2OID    = "1.2.840.113549.1.5.13"
	PBKDF2OID   = "1.2.840.113549.1.5.12"
	HMACSHA1OID = "1.2.840.113549.2.7"
)

var (
	desCBC           = blockCipher("DES-CBC", CBC)
	desEDE3CBC       = blockCipher("DES-EDE3-CBC", CBC)
	rc2CBC           = blockCipher("RC2-CBC", CBC)
	aes128CBC        = blockCipher("AES-128-CBC", CBC)
	aes192CBC        = blockCipher("AES-192-CBC", CBC)
	aes256CBC        = blockCipher("AES-256-CBC", CBC)
	aes128GCM        = blockCipher("AES-128-GCM", GCM)
	aes256GCM        = blockCipher("AES-256-GCM", GCM)
	rc4With128BitKey = Algorithm{Name: "RC4-128", Primitive: StreamCipher}
)

// The legacy scheme OID identifies both the KDF and the cipher.
var legacyPBESchemes = map[string]KeyEncryption{
	// PBES1 (RFC 8018) uses PBKDF1 with DES-CBC or RC2-CBC.
	"1.2.840.113549.1.5.1":  legacyPBE("PBKDF1-MD2", desCBC),
	"1.2.840.113549.1.5.3":  legacyPBE("PBKDF1-MD5", desCBC),
	"1.2.840.113549.1.5.10": legacyPBE("PBKDF1-SHA1", desCBC),
	"1.2.840.113549.1.5.4":  legacyPBE("PBKDF1-MD2", rc2CBC),
	"1.2.840.113549.1.5.6":  legacyPBE("PBKDF1-MD5", rc2CBC),
	"1.2.840.113549.1.5.11": legacyPBE("PBKDF1-SHA1", rc2CBC),

	// PKCS#12 Appendix B uses its SHA1-based KDF for every cipher.
	"1.2.840.113549.1.12.1.1": legacyPBE("PKCS#12 KDF-SHA1", rc4With128BitKey),
	"1.2.840.113549.1.12.1.2": legacyPBE("PKCS#12 KDF-SHA1", Algorithm{Name: "RC4-40", Primitive: StreamCipher}),
	"1.2.840.113549.1.12.1.3": legacyPBE("PKCS#12 KDF-SHA1", desEDE3CBC),
	"1.2.840.113549.1.12.1.4": legacyPBE("PKCS#12 KDF-SHA1", blockCipher("DES-EDE2-CBC", CBC)),
	"1.2.840.113549.1.12.1.5": legacyPBE("PKCS#12 KDF-SHA1", blockCipher("RC2-128-CBC", CBC)),
	"1.2.840.113549.1.12.1.6": legacyPBE("PKCS#12 KDF-SHA1", blockCipher("RC2-40-CBC", CBC)),
}

var openSSHCiphers = map[string]Algorithm{
	// Older OpenSSH files can use ciphers that current releases no longer offer.
	"blowfish-cbc":                blockCipher("Blowfish-128-CBC", CBC),
	"cast128-cbc":                 blockCipher("CAST-128-CBC", CBC),
	"rijndael-cbc@lysator.liu.se": aes256CBC,
	"arcfour":                     rc4With128BitKey,
	"arcfour128":                  {Name: "RC4-128", Primitive: StreamCipher, ParameterSet: "1536-byte keystream discard"},
	"arcfour256":                  {Name: "RC4-256", Primitive: StreamCipher, ParameterSet: "1536-byte keystream discard"},
	"3des-cbc":                    desEDE3CBC,
	"aes128-cbc":                  aes128CBC,
	"aes192-cbc":                  aes192CBC,
	"aes256-cbc":                  aes256CBC,
	"aes128-ctr":                  blockCipher("AES-128-CTR", CTR),
	"aes192-ctr":                  blockCipher("AES-192-CTR", CTR),
	"aes256-ctr":                  blockCipher("AES-256-CTR", CTR),

	// OpenSSH adds its own parameters to AES-GCM and ChaCha20-Poly1305.
	"aes128-gcm@openssh.com": openSSHGCM(aes128GCM),
	"aes256-gcm@openssh.com": openSSHGCM(aes256GCM),
	"chacha20-poly1305@openssh.com": {
		Name:         "ChaCha20-Poly1305",
		Primitive:    AuthenticatedEncryption,
		ParameterSet: "512-bit key (two 256-bit ChaCha20 subkeys: payload+MAC, length field), 64-bit sequence-number nonce, 128-bit tag",
		Functions:    []Function{Encrypt, Decrypt, Tag},
	},
}

// LookupPasswordAlgorithm looks up the PBES2 wrapper, its KDFs, and PBKDF2 PRFs.
func LookupPasswordAlgorithm(oid string) (Algorithm, bool) {
	algorithm, ok := LookupAlgorithm(oid)
	if !ok || (oid != PBES2OID && algorithm.Primitive != KeyDerivation && algorithm.Primitive != MessageAuthentication) {
		return Algorithm{}, false
	}
	return algorithm, true
}

// LookupLegacyPBE describes the cipher and KDF for a PBES1 or PKCS#12 scheme OID.
func LookupLegacyPBE(oid string) (KeyEncryption, bool) {
	scheme, ok := legacyPBESchemes[oid]
	if !ok {
		return KeyEncryption{}, false
	}

	// Return copies so callers can refine the finding without modifying the registry.
	return KeyEncryption{Cipher: cloneAlgorithm(scheme.Cipher), KDF: new(cloneAlgorithm(*scheme.KDF))}, true
}

// DescribePBES2Encryption resolves the cipher, KDF, and optional PBKDF2 PRF.
func DescribePBES2Encryption(cipherOID, kdfOID, prfOID string) KeyEncryption {
	// Preserve the identifier when the cipher is unknown in this context.
	cipher, found := LookupAlgorithm(cipherOID)
	if !found || cipher.Primitive != BlockCipher {
		cipher = Algorithm{Name: cipherOID, Primitive: Unknown}
	}

	// Include the PRF in the PBKDF2 description when the parser resolved one.
	kdf, found := LookupPasswordAlgorithm(kdfOID)
	if !found {
		kdf = Algorithm{Name: kdfOID}
	}
	kdf.Primitive = KeyDerivation
	if kdfOID == PBKDF2OID && prfOID != "" {
		prfName := prfOID
		if prf, ok := LookupPasswordAlgorithm(prfOID); ok {
			prfName = prf.Name
		}
		kdf.Name += "-" + prfName
	}
	return KeyEncryption{Cipher: cipher, KDF: &kdf}
}

// DescribeOpenSSHEncryption resolves the cipher and KDF names from an OpenSSH key header.
func DescribeOpenSSHEncryption(cipherName, kdfName string) KeyEncryption {
	cipher, found := openSSHCiphers[cipherName]
	if !found {
		cipher = Algorithm{Name: cipherName, Primitive: Unknown}
	}
	return KeyEncryption{
		Cipher: cloneAlgorithm(cipher),
		KDF:    &Algorithm{Name: kdfName, Primitive: KeyDerivation},
	}
}

// DescribeLegacyPEMCipher describes the cipher named in an OpenSSL DEK-Info header.
func DescribeLegacyPEMCipher(name string) Algorithm {
	if name == "" {
		return Algorithm{Name: "PEM legacy encryption,Cipher Unknown", Primitive: Unknown}
	}

	// DEK-Info is free text. Use the mode token when present and preserve the label.
	lower := strings.ToLower(name)
	for _, mode := range []Mode{GCM, CBC, OFB, CFB, CTR, ECB} {
		if strings.Contains(lower, string(mode)) {
			return blockCipher(name, mode)
		}
	}
	return blockCipher(name, "")
}

func blockCipher(name string, mode Mode) Algorithm {
	return Algorithm{Name: name, Primitive: BlockCipher, Mode: mode}
}

func legacyPBE(kdfName string, cipher Algorithm) KeyEncryption {
	return KeyEncryption{Cipher: cipher, KDF: &Algorithm{Name: kdfName, Primitive: KeyDerivation}}
}

func openSSHGCM(cipher Algorithm) Algorithm {
	cipher.ParameterSet = "96-bit nonce (RFC 5647: 4-byte fixed field + 8-byte invocation counter), 128-bit tag"
	cipher.Functions = []Function{Encrypt, Decrypt, Tag}
	return cipher
}
