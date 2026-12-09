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

package javasecurity

import (
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/cbomkit/cbomkit-theia/scanner/cryptography"
	"github.com/cbomkit/cbomkit-theia/utils"
)

var (
	legacySignatureSeparators = strings.NewReplacer("WITH", " ", "AND", " ")
	algorithmSeparators       = strings.NewReplacer("-", "", "_", "", " ", "", "/", "", ".", "")
)

// Java policy rules and CBOMs can use different names for the same algorithm.
var javaAlgorithmAliases = map[string]string{
	"SHA":           "SHA1",
	"DIFFIEHELLMAN": "DH",
	"FFDH":          "DH",
	"FFDHE":         "DHE",
	"RSASSAPSS":     "RSAPSS",
	"DESEDE":        "3DES",
	"3DESEDECBC":    "3DESCBC",
	"DESEDECBC":     "3DESCBC",
	"DESEDE3CBC":    "3DESCBC",
}

// Java's RSA restriction also covers the registered RSA signature and encryption families.
var javaNamesByFamily = map[string]string{
	"RSASSA-PKCS1": "RSA",
	"RSASSA-PSS":   "RSA",
	"RSAES-PKCS1":  "RSA",
	"RSAES-OAEP":   "RSA",
}

func matchesAlgorithmRestriction(name string, properties *cdx.CryptoAlgorithmProperties, restriction string) bool {
	// Compare the full name before matching family, curve, and constituent algorithms.
	wanted := javaAlgorithmName(restriction)
	if wanted == "" {
		return false
	}
	if wanted == javaAlgorithmName(name) || matchesJavaFamily(wanted, properties.AlgorithmFamily) ||
		matchesJavaCurve(restriction, properties) {
		return true
	}

	// Input names can include components joined by "with" and "and".
	parts := strings.Fields(legacySignatureSeparators.Replace(strings.ToUpper(name)))
	for _, part := range parts {
		if matchesAlgorithmNamePart(part, wanted) {
			return true
		}
	}
	return false
}

func matchesJavaFamily(wanted, family string) bool {
	// Java's ECDH restriction identifies static ECDH and the registry family also includes ephemeral variants.
	return wanted == javaNamesByFamily[family] || (wanted != "ECDH" && wanted == javaAlgorithmName(family))
}

func matchesJavaCurve(restriction string, properties *cdx.CryptoAlgorithmProperties) bool {
	// Curve restrictions can use a different spelling than the BOM.
	wanted, known := cryptography.LookupCurve(restriction)
	if !known {
		return false
	}
	curveName := properties.Curve
	if _, registeredName, found := strings.Cut(properties.EllipticCurve, "/"); found {
		curveName = registeredName
	}
	curve, found := cryptography.LookupCurve(curveName)
	return found && curve == wanted
}

func matchesAlgorithmNamePart(part, wanted string) bool {
	// Keep family matching for names such as RSA-2048 or AES128-GCM.
	if strings.HasPrefix(part, "DES-EDE") {
		return wanted == "3DES" || wanted == javaAlgorithmName(part)
	}
	if wanted == "3DESCBC" && strings.HasPrefix(part, "3DES-") && strings.HasSuffix(part, "-CBC") {
		return true
	}
	if wanted == "RSAPSS" && strings.HasPrefix(part, "RSA-PSS-") {
		return true
	}
	if javaAlgorithmName(part) == wanted || utils.StandardizeString(part) == wanted {
		return true
	}
	tokens := strings.FieldsFunc(part, func(r rune) bool { return r == '-' || r == '_' })
	if len(tokens) > 0 && tokens[0] != "SHA" && javaAlgorithmName(tokens[0]) == wanted {
		return true
	}
	if wanted == "DH" && javaAlgorithmName(part) == "DHE" {
		return true
	}

	// Match a digest within a signature or MAC without collapsing SHA-1 and SHA-256.
	for index, token := range tokens {
		if token == "SHA" && index+1 < len(tokens) {
			token += tokens[index+1]
		}
		if (strings.HasPrefix(token, "SHA") || token == "MD2" || token == "MD4" || token == "MD5") &&
			javaAlgorithmName(token) == wanted {
			return true
		}
	}
	return false
}

func javaAlgorithmName(name string) string {
	// Normalize punctuation while keeping digits that distinguish algorithms.
	name = algorithmSeparators.Replace(strings.ToUpper(name))
	if alias, found := javaAlgorithmAliases[name]; found {
		return alias
	}
	return name
}
