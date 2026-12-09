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

var openSSHCiphers = map[string]cryptography.Algorithm{
	// Older OpenSSH files can use ciphers that current releases no longer offer.
	"blowfish-cbc":                cryptography.NewBlockCipher("Blowfish-128-CBC", "Blowfish", 128, cryptography.CBC),
	"cast128-cbc":                 cryptography.NewBlockCipher("CAST-128-CBC", "CAST5", 128, cryptography.CBC),
	"rijndael-cbc@lysator.liu.se": cryptography.NewAES(256, cryptography.CBC),
	"arcfour":                     {Name: "RC4-128", Family: cryptography.FamilyRC4, KeyLengthBits: 128, Primitive: cryptography.StreamCipher},
	"arcfour128":                  {Name: "RC4-128", Family: cryptography.FamilyRC4, KeyLengthBits: 128, Primitive: cryptography.StreamCipher, ParameterSet: "1536-byte keystream discard"},
	"arcfour256":                  {Name: "RC4-256", Family: cryptography.FamilyRC4, KeyLengthBits: 256, Primitive: cryptography.StreamCipher, ParameterSet: "1536-byte keystream discard"},
	"3des-cbc":                    cryptography.NewBlockCipher("DES-EDE3-CBC", cryptography.FamilyTripleDES, 0, cryptography.CBC),
	"aes128-cbc":                  cryptography.NewAES(128, cryptography.CBC),
	"aes192-cbc":                  cryptography.NewAES(192, cryptography.CBC),
	"aes256-cbc":                  cryptography.NewAES(256, cryptography.CBC),
	"aes128-ctr":                  cryptography.NewAES(128, cryptography.CTR),
	"aes192-ctr":                  cryptography.NewAES(192, cryptography.CTR),
	"aes256-ctr":                  cryptography.NewAES(256, cryptography.CTR),

	// OpenSSH adds its own parameters to AES-GCM and ChaCha20-Poly1305.
	"aes128-gcm@openssh.com": openSSHGCM(cryptography.NewAES(128, cryptography.GCM)),
	"aes256-gcm@openssh.com": openSSHGCM(cryptography.NewAES(256, cryptography.GCM)),
	"chacha20-poly1305@openssh.com": {
		Name:          "ChaCha20-Poly1305",
		Family:        cryptography.FamilyChaCha20,
		Variant:       "Poly1305",
		KeyLengthBits: 512,
		IVLengthBytes: 8,
		TagLengthBits: 128,
		Primitive:     cryptography.AuthenticatedEncryption,
		ParameterSet:  "512-bit key (two 256-bit ChaCha20 subkeys: payload+MAC, length field), 64-bit sequence-number nonce, 128-bit tag",
		Functions:     []cryptography.Function{cryptography.Encrypt, cryptography.Decrypt, cryptography.Tag},
	},
}

func openSSHGCM(cipher cryptography.Algorithm) cryptography.Algorithm {
	cipher.ParameterSet = "96-bit nonce (RFC 5647: 4-byte fixed field + 8-byte invocation counter), 128-bit tag"
	cipher.Functions = []cryptography.Function{cryptography.Encrypt, cryptography.Decrypt, cryptography.Tag}
	cipher.IVLengthBytes = 12
	cipher.TagLengthBits = 128
	return cipher
}

func describeOpenSSHAlgorithms(cipherName, kdfName string) cryptography.KeyEncryption {
	// Keep the recorded cipher name when the OpenSSH alias is unknown.
	cipher, found := openSSHCiphers[cipherName]
	if !found {
		cipher = cryptography.Algorithm{Name: cipherName, Primitive: cryptography.Unknown}
	}

	// The OpenSSH bcrypt KDF has additional parameters in the key header.
	kdf := cryptography.Algorithm{Name: kdfName, Primitive: cryptography.KeyDerivation}
	if kdfName == "bcrypt" {
		kdf.Family = cryptography.FamilyBcrypt
	}
	return cryptography.KeyEncryption{Cipher: cipher.Clone(), KDF: &kdf}
}

func describeLegacyPEMCipher(name string) cryptography.Algorithm {
	if name == "" {
		return cryptography.Algorithm{Name: "PEM legacy encryption,Cipher Unknown", Primitive: cryptography.Unknown}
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
	// Triple DES aliases describe different keying options.
	if strings.HasPrefix(name, "DES-EDE") {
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
