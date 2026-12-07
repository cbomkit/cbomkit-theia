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

package tls

import "strings"

// GroupsForCipherSuite returns the IANA names of the configured groups that
// can be negotiated with the named cipher suite, in preference order. The
// result is meant for the CycloneDX cipherSuite.tlsGroups field.
//
// The rule follows how TLS negotiates key exchange:
//   - TLS 1.3 suites (TLS_AES_*, TLS_CHACHA20_*, ...) carry no key exchange,
//     so every configured group applies.
//   - TLS 1.2 ECDHE suites use the elliptic-curve groups (RFC 8422). Hybrid
//     and ML-KEM groups exist only in TLS 1.3.
//   - TLS 1.2 DHE suites use the ffdhe groups (RFC 7919).
//   - Other suites (RSA, static DH or ECDH, PSK, SRP, ...) negotiate no group.
//
// It returns nil when the list contains DEFAULT, because the groups DEFAULT
// stands for depend on the OpenSSL version, when the suite is not in the
// cipher suite table, and when no configured group applies. Groups that are
// not in the group table are left out.
func GroupsForCipherSuite(suiteName string, groups GroupList) []string {
	if groups.IncludesDefault || len(groups.Groups) == 0 {
		return nil
	}
	if err := loadCipherSuitesDB(); err != nil {
		return nil
	}
	cs, ok := cipherSuiteDB.byName[suiteName]
	if !ok {
		return nil
	}

	var applies func(GroupInfo) bool
	switch strings.ToUpper(strings.TrimSpace(cs.KexAlgorithm)) {
	case "-":
		applies = func(GroupInfo) bool { return true }
	case "ECDHE":
		applies = isEllipticCurveGroup
	case "DHE":
		applies = isFFDHEGroup
	default:
		return nil
	}

	var out []string
	for _, g := range groups.Groups {
		if g.Known && applies(g.GroupInfo) {
			out = append(out, g.Name)
		}
	}
	return out
}

// isEllipticCurveGroup reports whether g is a classical elliptic-curve group
// (IANA code points 0x0017 to 0x0021: the secp, x25519/x448 and brainpool
// curves).
func isEllipticCurveGroup(g GroupInfo) bool {
	return g.Kind == GroupKindClassical && g.Codepoint >= 0x0017 && g.Codepoint <= 0x0021
}

// isFFDHEGroup reports whether g is a finite-field Diffie-Hellman group
// (RFC 7919, IANA code points 0x0100 to 0x01FF).
func isFFDHEGroup(g GroupInfo) bool {
	return g.Kind == GroupKindClassical && g.Codepoint >= 0x0100 && g.Codepoint <= 0x01FF
}
