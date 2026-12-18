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

import (
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// GroupsForCipherSuite returns the IANA names of the configured groups that
// OpenSSL can negotiate with the named cipher suite, in preference order.
// The result is meant for the CycloneDX cipherSuite.tlsGroups field.
// suiteName is the IANA cipher suite name, e.g. TLS_AES_128_GCM_SHA256;
// OpenSSL suite names are not looked up.
//
// The rule follows OpenSSL 3.5:
//   - TLS 1.3 suites carry no key exchange, so every configured group that
//     OpenSSL allows in TLS 1.3 applies, including hybrid and ML-KEM groups.
//   - TLS 1.2 ECDHE suites take the groups OpenSSL allows in TLS 1.2: the
//     elliptic curves, but not the TLS 1.3 brainpool code points, the ffdhe
//     groups or the ML-KEM groups.
//   - TLS 1.2 DHE suites take nothing from the group list: OpenSSL uses DH
//     parameters for them.
//   - Other suites (RSA, static DH or ECDH, PSK, SRP, ...) negotiate no group.
//
// It returns nil unless the list is Accurate (well formed, no DEFAULT, no
// required group outside the table), when the suite is not in the cipher
// suite table, and when no configured group applies. Like Accurate, it
// assumes a stock OpenSSL 3.5 default provider.
func GroupsForCipherSuite(suiteName string, groups GroupList) []string {
	if !groups.Accurate() || len(groups.Groups) == 0 {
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
	switch {
	case isTLS13Suite(cs):
		applies = func(g GroupInfo) bool { return g.TLS13 }
	case strings.EqualFold(strings.TrimSpace(cs.KexAlgorithm), "ECDHE"):
		applies = func(g GroupInfo) bool { return g.TLS12 }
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

// isTLS13Suite reports whether the suite exists only in TLS 1.3. The
// TLS 1.3 suites are listed with TLS 1.3 alone and no key exchange.
func isTLS13Suite(cs *cipherSuite) bool {
	return len(cs.TLSVersion) == 1 && cs.TLSVersion[0] == "TLS1.3"
}

// IsTLS13Suite reports whether the IANA-named suite is a TLS 1.3 suite in the
// cipher suite table. Unknown names and table load errors give false.
func IsTLS13Suite(suiteName string) bool {
	if err := loadCipherSuitesDB(); err != nil {
		return false
	}
	cs, ok := cipherSuiteDB.byName[suiteName]
	return ok && isTLS13Suite(cs)
}

// AddTLSGroups sets cipherSuites[].tlsGroups on a TLS protocol component
// as the CycloneDX mapper emits it, using GroupsForCipherSuite for each
// suite. Suites it maps to no group are left without tlsGroups.
//
// Groups are only set on suites that belong to the component's TLS version:
// TLS 1.3 suites on a "1.3" component, other suites on other versions. A
// suite listed under the wrong version gets none, so the component never
// claims a key exchange its version can't negotiate.
func AddTLSGroups(proto *cdx.Component, groups GroupList) {
	if proto == nil || proto.CryptoProperties == nil || proto.CryptoProperties.ProtocolProperties == nil {
		return
	}
	pp := proto.CryptoProperties.ProtocolProperties
	if pp.CipherSuites == nil {
		return
	}
	if err := loadCipherSuitesDB(); err != nil {
		return
	}
	tls13Protocol := strings.TrimSpace(pp.Version) == "1.3"
	for i := range *pp.CipherSuites {
		cs := &(*pp.CipherSuites)[i]
		entry, ok := cipherSuiteDB.byName[cs.Name]
		if !ok || isTLS13Suite(entry) != tls13Protocol {
			continue
		}
		if names := GroupsForCipherSuite(cs.Name, groups); len(names) > 0 {
			cs.TLSGroups = &names
		}
	}
}
