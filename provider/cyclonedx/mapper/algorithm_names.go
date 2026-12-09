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

package mapper

import (
	"strconv"
	"strings"

	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
)

// algorithmIdentity maps a finding to a registry name and family, independent of the BOM version.
func algorithmIdentity(algorithm cryptography.Algorithm) (name, family string) {
	name = registeredAlgorithmName(algorithm)
	if name == "" {
		return algorithm.Name, ""
	}
	if algorithm.Family == cryptography.FamilyRSA {
		// A bare RSA key identifies the primitive. The registry families identify padding schemes.
		return name, ""
	}
	return name, string(algorithm.Family)
}

// registeredAlgorithmName uses the naming patterns in the CycloneDX Cryptography Registry.
func registeredAlgorithmName(algorithm cryptography.Algorithm) string {
	family := string(algorithm.Family)
	keyLength := positiveNumber(algorithm.KeyLengthBits)
	mode := strings.ToUpper(string(algorithm.Mode))

	switch algorithm.Family {
	case cryptography.FamilyAES, "SM4":
		if algorithm.Family == "SM4" {
			keyLength = ""
		}
		return blockCipherName(algorithm, keyLength, mode)
	case cryptography.FamilyDES, cryptography.FamilyTripleDES, cryptography.FamilyRC2,
		"ARIA", "CAMELLIA", "SEED", "Blowfish", "CAST5":
		return joinName(family, keyLength, mode)
	case "IDEA":
		return joinName(family, mode)
	case cryptography.FamilyRC4:
		return joinName(family, keyLength)
	case cryptography.FamilyChaCha20:
		return joinName(family, algorithm.Variant)
	case cryptography.FamilySHA1, cryptography.FamilySHA2, "MD2", "MD5", "SM3":
		return digestName(algorithm)
	case cryptography.FamilyHMAC:
		return joinName(family, partDigest(algorithm), positiveNumber(algorithm.TagLengthBits/8))
	case cryptography.FamilyRSA:
		return joinName(family, keyLength)
	case cryptography.FamilyRSAPKCS1:
		return joinName("RSA-PKCS1-1.5", partDigest(algorithm), keyLength)
	case cryptography.FamilyRSAPSS:
		return rsaPSSName(algorithm)
	case cryptography.FamilyDSA:
		return joinName(family, keyLength, partDigest(algorithm))
	case cryptography.FamilyECDSA:
		return joinName(family, string(algorithm.Curve), partDigest(algorithm))
	case cryptography.FamilyECDH:
		switch algorithm.Variant {
		case "X25519", "X448":
			return strings.ToLower(algorithm.Variant)
		case "ECDHE":
			family = "ECDHE"
		}
		return joinName(family, string(algorithm.Curve))
	case "FFDH":
		if algorithm.Variant == "DHE" {
			return "FFDHE"
		}
		return family
	case "SRP", "PBES2":
		return algorithm.Name
	case cryptography.FamilyEdDSA:
		return algorithm.Variant
	case cryptography.FamilyMLDSA, cryptography.FamilyMLKEM:
		return joinName(family, algorithm.ParameterSet)
	case cryptography.FamilySLHDSA:
		return joinName(family, algorithm.Variant, algorithm.ParameterSet)
	case "PBKDF1", cryptography.FamilyPBKDF2:
		return pbkdfName(algorithm)
	case cryptography.FamilyScrypt:
		if parameters := algorithm.KDF; parameters != nil {
			return joinName(family, positiveNumber(parameters.Cost), positiveNumber(parameters.BlockSize),
				positiveNumber(parameters.Parallelization), positiveNumber(parameters.DerivedKeyLengthBytes))
		}
		return family
	case cryptography.FamilyBcrypt:
		// OpenSSH records bcrypt_pbkdf rounds. The bcrypt naming pattern uses a different cost parameter.
		return family
	}
	return ""
}

func blockCipherName(algorithm cryptography.Algorithm, keyLength, mode string) string {
	// The registry's AE names use octet lengths for the tag and IV.
	family := string(algorithm.Family)
	if (algorithm.Mode == cryptography.GCM || algorithm.Mode == cryptography.CCM) &&
		algorithm.TagLengthBits > 0 && algorithm.TagLengthBits%8 == 0 {
		return joinName(family, keyLength, mode, positiveNumber(algorithm.TagLengthBits/8),
			positiveNumber(algorithm.IVLengthBytes))
	}
	return joinName(family, keyLength, mode)
}

func algorithmParameterSet(algorithm cryptography.Algorithm) string {
	// A signature's digest length does not identify its signing key size.
	if algorithm.Primitive == cryptography.Signature && partDigest(algorithm) != "" {
		return positiveNumber(algorithm.KeyLengthBits)
	}
	if algorithm.ParameterSet == "" {
		return positiveNumber(algorithm.KeyLengthBits)
	}
	return algorithm.ParameterSet
}

func rsaPSSName(algorithm cryptography.Algorithm) string {
	// Use the signature parameters and the signing key size when the finding supplies it.
	digest := partDigest(algorithm)
	keyLength := positiveNumber(algorithm.KeyLengthBits)
	if parameters := algorithm.PSS; parameters != nil && parameters.MaskGenerationAlgorithm.Name != "" {
		return joinName("RSA-PSS", digest, parameters.MaskGenerationAlgorithm.Name,
			strconv.Itoa(parameters.SaltLengthBytes), keyLength)
	}
	return joinName("RSA-PSS", digest, keyLength)
}

func pbkdfName(algorithm cryptography.Algorithm) string {
	// PBKDF1 directly uses a digest. PBKDF2 can supply one through its PRF.
	digest := partDigest(algorithm)
	parameters := algorithm.KDF
	if parameters != nil && algorithm.Family == cryptography.FamilyPBKDF2 {
		digest = partDigest(parameters.PRF)
		if digest == "" && parameters.PRF.Name != "" {
			return algorithm.Name
		}
	}

	// Iterations and output length are available only when decoded from the key.
	if parameters == nil || parameters.Iterations == 0 {
		return joinName(string(algorithm.Family), digest)
	}
	return joinName(string(algorithm.Family), digest, strconv.FormatUint(parameters.Iterations, 10),
		positiveNumber(parameters.DerivedKeyLengthBytes))
}

func partDigest(algorithm cryptography.Algorithm) string {
	for _, part := range algorithm.Parts {
		if part.Primitive == cryptography.Hash {
			return digestName(part)
		}
	}
	return ""
}

func digestName(algorithm cryptography.Algorithm) string {
	switch algorithm.Family {
	case cryptography.FamilySHA1:
		return "SHA-1"
	case cryptography.FamilySHA2:
		if algorithm.ParameterSet == "512/224" || algorithm.ParameterSet == "512/256" {
			return "SHA-" + algorithm.ParameterSet
		}
		return joinName("SHA", positiveNumber(algorithm.DigestLengthBits))
	}
	return algorithm.Name
}

func positiveNumber(value int) string {
	if value > 0 {
		return strconv.Itoa(value)
	}
	return ""
}

func joinName(base string, parts ...string) string {
	// Registry patterns omit parameters the detector did not observe.
	for _, part := range parts {
		if part != "" {
			base += "-" + part
		}
	}
	return base
}
