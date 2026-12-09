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

import "strconv"

const rsaPSSOID = "1.2.840.113549.1.1.10"

var (
	rsaSignature   = Algorithm{OID: "1.2.840.113549.1.1.1", Name: "RSA", Family: FamilyRSA, Primitive: Signature, Functions: []Function{Sign}}
	dsaSignature   = Algorithm{OID: "1.2.840.10040.4.1", Name: "DSA", Family: FamilyDSA, Primitive: Signature, Functions: []Function{Sign}}
	ecdsaSignature = Algorithm{OID: "1.2.840.10045.2.1", Name: "ECDSA", Family: FamilyECDSA, Primitive: Signature, Functions: []Function{Sign}}

	md2    = Algorithm{Name: "MD2", Family: "MD2", DigestLengthBits: 128, Primitive: Hash, ParameterSet: "2", Padding: MD2, Functions: []Function{Digest}}
	md5    = digestAlgorithm("MD5", "MD5", "5", 128)
	sha1   = digestAlgorithm("SHA1", FamilySHA1, "1", 160)
	sha224 = digestAlgorithm("SHA224", FamilySHA2, "224", 224)
	sha256 = digestAlgorithm("SHA256", FamilySHA2, "256", 256)
	sha384 = digestAlgorithm("SHA384", FamilySHA2, "384", 384)
	sha512 = digestAlgorithm("SHA512", FamilySHA2, "512", 512)
	sm3    = digestAlgorithm("SM3", "SM3", "", 256)
)

var signaturesByName = map[string]Algorithm{
	"RSA":   rsaSignature,
	"DSA":   dsaSignature,
	"ECDSA": ecdsaSignature,

	// X.509 signature schemes combine a signing primitive and a digest.
	"MD2-RSA":      signatureWithDigest("1.2.840.113549.1.1.2", "", PKCS1v15, rsaSignature, md2),
	"MD5-RSA":      signatureWithDigest("1.2.840.113549.1.1.4", "", PKCS1v15, rsaSignature, md5),
	"SHA1-RSA":     signatureWithDigest("1.2.840.113549.1.1.5", "160", PKCS1v15, rsaSignature, sha1),
	"SHA256-RSA":   signatureWithDigest("1.2.840.113549.1.1.11", "256", PKCS1v15, rsaSignature, sha256),
	"SHA384-RSA":   signatureWithDigest("1.2.840.113549.1.1.12", "384", PKCS1v15, rsaSignature, sha384),
	"SHA512-RSA":   signatureWithDigest("1.2.840.113549.1.1.13", "512", PKCS1v15, rsaSignature, sha512),
	"DSA-SHA1":     signatureWithDigest("1.2.840.10040.4.3", "160", "", dsaSignature, sha1),
	"DSA-SHA256":   signatureWithDigest("2.16.840.1.101.3.4.3.2", "256", "", dsaSignature, sha256),
	"ECDSA-SHA1":   signatureWithDigest("1.2.840.10045.4.1", "160", "", ecdsaSignature, sha1),
	"ECDSA-SHA256": signatureWithDigest("1.2.840.10045.4.3.2", "256", "", ecdsaSignature, sha256),
	"ECDSA-SHA384": signatureWithDigest("1.2.840.10045.4.3.3", "384", "", ecdsaSignature, sha384),
	"ECDSA-SHA512": signatureWithDigest("1.2.840.10045.4.3.4", "512", "", ecdsaSignature, sha512),

	// RSA-PSS variants share an OID and are selected by the decoded parameters.
	"SHA256-RSAPSS": rsaPSSSignature(sha256),
	"SHA384-RSAPSS": rsaPSSSignature(sha384),
	"SHA512-RSAPSS": rsaPSSSignature(sha512),
}

// LookupSignatureByName returns the signing primitive or a signature scheme with its parts.
func LookupSignatureByName(name string) (Algorithm, bool) {
	algorithm, ok := signaturesByName[name]
	if ok {
		algorithm.Name = name
	}
	return algorithm.Clone(), ok
}

var digestsByName = map[string]Algorithm{
	"MD2":    md2,
	"MD5":    md5,
	"SHA1":   sha1,
	"SHA224": sha224,
	"SHA256": sha256,
	"SHA384": sha384,
	"SHA512": sha512,
	"SM3":    sm3,
}

// LookupDigestByName returns the registered hash and its parameters.
func LookupDigestByName(name string) (Algorithm, bool) {
	digest, found := digestsByName[name]
	return digest.Clone(), found
}

func signatureWithDigest(oid, parameterSet string, padding Padding, signer, digest Algorithm) Algorithm {
	// RSA signature schemes have a distinct family from a bare RSA key.
	family := signer.Family
	if padding == PKCS1v15 {
		family = FamilyRSAPKCS1
	}
	return Algorithm{
		OID:          oid,
		Family:       family,
		Primitive:    Signature,
		ParameterSet: parameterSet,
		Padding:      padding,
		Functions:    []Function{Sign},
		Parts:        []Algorithm{signer, digest},
	}
}

func rsaPSSSignature(digest Algorithm) Algorithm {
	// These variants use the same digest for MGF1 and the message, and a digest-sized salt.
	signature := signatureWithDigest(rsaPSSOID, strconv.Itoa(digest.DigestLengthBits), PSS, rsaSignature, digest)
	signature.Family = FamilyRSAPSS
	signature.PSS = &PSSParameters{
		MaskGenerationAlgorithm: Algorithm{Name: "MGF1", OID: "1.2.840.113549.1.1.8", Parts: []Algorithm{digest}},
		SaltLengthBytes:         digest.DigestLengthBits / 8,
	}
	return signature
}

func digestAlgorithm(name string, family Family, parameterSet string, bits int) Algorithm {
	return Algorithm{Name: name, Family: family, Primitive: Hash, ParameterSet: parameterSet, DigestLengthBits: bits, Functions: []Function{Digest}}
}
