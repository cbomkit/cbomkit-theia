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

import "strings"

// Curve identifies a named elliptic curve. The zero value means no curve was identified.
type Curve string

const (
	CurveP192            Curve = "secp192r1"
	CurveP224            Curve = "secp224r1"
	CurveP256            Curve = "secp256r1"
	CurveP384            Curve = "secp384r1"
	CurveP521            Curve = "secp521r1"
	CurveSecp256k1       Curve = "secp256k1"
	CurveSect163k1       Curve = "sect163k1"
	CurveSect163r2       Curve = "sect163r2"
	CurveSect233k1       Curve = "sect233k1"
	CurveSect233r1       Curve = "sect233r1"
	CurveSect283k1       Curve = "sect283k1"
	CurveSect283r1       Curve = "sect283r1"
	CurveSect409k1       Curve = "sect409k1"
	CurveSect409r1       Curve = "sect409r1"
	CurveSect571k1       Curve = "sect571k1"
	CurveSect571r1       Curve = "sect571r1"
	CurveBrainpoolP256r1 Curve = "brainpoolP256r1"
	CurveBrainpoolP384r1 Curve = "brainpoolP384r1"
	CurveBrainpoolP512r1 Curve = "brainpoolP512r1"
	CurveX25519          Curve = "Curve25519"
	CurveX448            Curve = "Curve448"
	CurveEd25519         Curve = "Ed25519"
	CurveEd448           Curve = "Edwards448"
)

// curveDefinitions covers the curves modeled by sonar-cryptography and the names used by its detectors.
var curveDefinitions = map[Curve]struct {
	fieldSizeBits int
	aliases       []string
}{
	// Standard prime curves, including the NIST, OpenSSL, Go, and .NET spellings.
	CurveP192:      {192, []string{"P-192", "P192", "NIST P-192", "nistp192", "prime192v1", "X9.62 prime192v1", "1.2.840.10045.3.1.1"}},
	CurveP224:      {224, []string{"P-224", "P224", "NIST P-224", "nistp224", "1.3.132.0.33"}},
	CurveP256:      {256, []string{"P-256", "P256", "NIST P-256", "nistp256", "prime256v1", "X9.62 prime256v1", "x962p256v1", "ECDSA_P256", "ECDH_P256", "1.2.840.10045.3.1.7"}},
	CurveP384:      {384, []string{"P-384", "P384", "NIST P-384", "nistp384", "ECDSA_P384", "ECDH_P384", "1.3.132.0.34"}},
	CurveP521:      {521, []string{"P-521", "P521", "NIST P-521", "nistp521", "ECDSA_P521", "ECDH_P521", "1.3.132.0.35"}},
	CurveSecp256k1: {256, []string{"1.3.132.0.10"}},

	// SEC binary curves and their NIST aliases.
	CurveSect163k1: {163, []string{"K-163", "NIST K-163", "1.3.132.0.1"}},
	CurveSect163r2: {163, []string{"B-163", "NIST B-163", "1.3.132.0.15"}},
	CurveSect233k1: {233, []string{"K-233", "NIST K-233", "1.3.132.0.26"}},
	CurveSect233r1: {233, []string{"B-233", "NIST B-233", "1.3.132.0.27"}},
	CurveSect283k1: {283, []string{"K-283", "NIST K-283", "1.3.132.0.16"}},
	CurveSect283r1: {283, []string{"B-283", "NIST B-283", "1.3.132.0.17"}},
	CurveSect409k1: {409, []string{"K-409", "NIST K-409", "1.3.132.0.36"}},
	CurveSect409r1: {409, []string{"B-409", "NIST B-409", "1.3.132.0.37"}},
	CurveSect571k1: {571, []string{"K-571", "NIST K-571", "1.3.132.0.38"}},
	CurveSect571r1: {571, []string{"B-571", "NIST B-571", "1.3.132.0.39"}},

	// Brainpool prime curves.
	CurveBrainpoolP256r1: {256, []string{"1.3.36.3.3.2.8.1.1.7"}},
	CurveBrainpoolP384r1: {384, []string{"1.3.36.3.3.2.8.1.1.11"}},
	CurveBrainpoolP512r1: {512, []string{"1.3.36.3.3.2.8.1.1.13"}},

	// RFC 8410 identifiers name algorithms tied to a single curve.
	CurveX25519:  {255, []string{"X25519", "1.3.101.110"}},
	CurveX448:    {448, []string{"X448", "1.3.101.111"}},
	CurveEd25519: {255, []string{"Edwards25519", "1.3.101.112"}},
	CurveEd448:   {448, []string{"Ed448", "1.3.101.113"}},
}

var curvesByName = func() map[string]Curve {
	// Index the canonical names and aliases for case-insensitive lookup.
	byName := make(map[string]Curve, len(curveDefinitions))
	for curve, definition := range curveDefinitions {
		byName[strings.ToLower(string(curve))] = curve
		for _, alias := range definition.aliases {
			byName[strings.ToLower(alias)] = curve
		}
	}
	return byName
}()

// LookupCurve resolves a canonical name, alias, or dotted OID.
func LookupCurve(name string) (Curve, bool) {
	curve, found := curvesByName[strings.ToLower(strings.TrimSpace(name))]
	return curve, found
}

// FieldSizeBits returns the field size in bits, or zero for an unknown curve.
func (curve Curve) FieldSizeBits() int {
	return curveDefinitions[curve].fieldSizeBits
}
