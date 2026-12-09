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

package pem

import (
	"strconv"
	"strings"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
)

var openSSHCipherAliases = map[string]string{
	"3des-cbc":                      "DES-EDE3-CBC",
	"arcfour":                       "RC4-128",
	"arcfour128":                    "RC4-128",
	"rijndael-cbc@lysator.liu.se":   "AES-256-CBC",
	"aes128-cbc":                    "AES-128-CBC",
	"aes192-cbc":                    "AES-192-CBC",
	"aes256-cbc":                    "AES-256-CBC",
	"aes128-gcm@openssh.com":        "AES-128-GCM",
	"aes256-gcm@openssh.com":        "AES-256-GCM",
	"chacha20-poly1305@openssh.com": "ChaCha20-Poly1305",
}

var openSSHCiphers = map[string]cryptography.Algorithm{
	// Older OpenSSH files can use ciphers that current releases no longer offer.
	"blowfish-cbc": cryptography.NewBlockCipher("Blowfish-128-CBC", "Blowfish", 128, cryptography.CBC),
	"cast128-cbc":  cryptography.NewBlockCipher("CAST-128-CBC", "CAST5", 128, cryptography.CBC),
	"arcfour256":   {Name: "RC4-256", Family: cryptography.FamilyRC4, KeyLengthBits: 256, Primitive: cryptography.StreamCipher, ParameterSet: "1536-byte keystream discard"},
	"aes128-ctr":   cryptography.NewAES(128, cryptography.CTR),
	"aes192-ctr":   cryptography.NewAES(192, cryptography.CTR),
	"aes256-ctr":   cryptography.NewAES(256, cryptography.CTR),
}

func openSSHGCM(cipher cryptography.Algorithm) cryptography.Algorithm {
	cipher.ParameterSet = "96-bit nonce (RFC 5647: 4-byte fixed field + 8-byte invocation counter), 128-bit tag"
	cipher.Functions = []cryptography.Function{cryptography.Encrypt, cryptography.Decrypt, cryptography.Tag}
	cipher.IVLengthBytes = 12
	cipher.TagLengthBits = 128
	return cipher
}

func describeOpenSSHAlgorithms(cipherName, kdfName string) cryptography.KeyEncryption {
	cipher := describeOpenSSHCipher(cipherName)

	// The OpenSSH bcrypt KDF has additional parameters in the key header.
	kdf := cryptography.Algorithm{Name: kdfName, Primitive: cryptography.KeyDerivation}
	if kdfName == "bcrypt" {
		kdf.Family = cryptography.FamilyBcrypt
	}
	return cryptography.KeyEncryption{Cipher: cipher, KDF: &kdf}
}

func describeOpenSSHCipher(name string) cryptography.Algorithm {
	// Apply OpenSSH's parameters to a copy of the shared cipher definition.
	if cipher, found := cryptography.LookupCipherByName(openSSHCipherAliases[name]); found {
		switch {
		case cipher.Mode == cryptography.GCM:
			return openSSHGCM(cipher)
		case name == "chacha20-poly1305@openssh.com":
			cipher.KeyLengthBits = 512
			cipher.IVLengthBytes = 8
			cipher.ParameterSet = "512-bit key (two 256-bit ChaCha20 subkeys: payload+MAC, length field), 64-bit sequence-number nonce, 128-bit tag"
			cipher.Functions = []cryptography.Function{cryptography.Encrypt, cryptography.Decrypt, cryptography.Tag}
		case name == "arcfour128":
			cipher.ParameterSet = "1536-byte keystream discard"
		}
		return cipher
	}

	// Keep cipher variants defined by OpenSSH and preserve unknown header labels.
	if cipher, found := openSSHCiphers[name]; found {
		return cipher.Clone()
	}
	return cryptography.Algorithm{Name: name, Primitive: cryptography.Unknown}
}

func describeLegacyPEMCipher(name string) cryptography.Algorithm {
	if name == "" {
		return cryptography.Algorithm{Name: "PEM legacy encryption,Cipher Unknown", Primitive: cryptography.Unknown}
	}
	if cipher, found := cryptography.LookupCipherByName(name); found {
		return cipher
	}

	// DEK-Info is free text. Preserve its label and recognize known cipher aliases.
	family, bits := legacyPEMCipherFamily(strings.ToUpper(name))
	lower := strings.ToLower(name)
	for _, mode := range []cryptography.Mode{cryptography.GCM, cryptography.CBC, cryptography.OFB, cryptography.CFB, cryptography.CTR, cryptography.ECB} {
		if strings.Contains(lower, string(mode)) {
			return cryptography.NewBlockCipher(name, family, bits, mode)
		}
	}
	return cryptography.NewBlockCipher(name, family, bits, "")
}

func legacyPEMCipherFamily(name string) (cryptography.Family, int) {
	// Triple DES key sizes count the distinct 56-bit DES keys before encoding parity.
	if strings.HasPrefix(name, "DES-EDE") {
		keying, _, _ := strings.Cut(strings.TrimPrefix(name, "DES-"), "-")
		switch keying {
		case "EDE", "EDE2":
			return cryptography.FamilyTripleDES, 112
		case "EDE3":
			return cryptography.FamilyTripleDES, 168
		}
		return cryptography.FamilyTripleDES, 0
	}

	// AES and RC2 names can carry a key length as their first suffix.
	family, suffix, _ := strings.Cut(name, "-")
	switch family {
	case "AES", "RC2":
		size, _, _ := strings.Cut(suffix, "-")
		bits, _ := strconv.Atoi(size)
		return cryptography.Family(family), max(bits, 0)
	case "DES":
		return cryptography.FamilyDES, 56
	}
	return "", 0
}
