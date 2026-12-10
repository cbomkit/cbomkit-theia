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
	"fmt"
	"strings"
)

// GroupKind says whether a TLS key-exchange group resists a quantum attacker.
type GroupKind int

const (
	// GroupKindUnknown is a group name this package does not recognise.
	GroupKindUnknown GroupKind = iota
	// GroupKindClassical is an elliptic-curve or finite-field group (ECDHE, FFDHE).
	GroupKindClassical
	// GroupKindHybrid combines a classical group with ML-KEM, e.g. X25519MLKEM768.
	GroupKindHybrid
	// GroupKindPostQuantum is ML-KEM on its own, e.g. MLKEM768.
	GroupKindPostQuantum
)

func (k GroupKind) String() string {
	switch k {
	case GroupKindClassical:
		return "classical"
	case GroupKindHybrid:
		return "hybrid"
	case GroupKindPostQuantum:
		return "post-quantum"
	default:
		return "unknown"
	}
}

// GroupInfo describes a TLS named group by its name in the IANA
// "TLS Supported Groups" registry.
type GroupInfo struct {
	Name      string // IANA name, e.g. "X25519MLKEM768" or "secp256r1"
	Codepoint uint16 // IANA code point, e.g. 0x11EC
	Kind      GroupKind
	// NISTLevel is the NIST post-quantum security category of the ML-KEM
	// part (1, 3 or 5). It is 0 for classical groups.
	NISTLevel int
	// TLS12 is set when OpenSSL negotiates the group in TLS 1.2 and
	// earlier, TLS13 when it does in TLS 1.3. DTLS limits are not recorded.
	TLS12 bool
	TLS13 bool
}

func group(name string, codepoint uint16, kind GroupKind, nistLevel int, tls12, tls13 bool) GroupInfo {
	return GroupInfo{Name: name, Codepoint: codepoint, Kind: kind, NISTLevel: nistLevel, TLS12: tls12, TLS13: tls13}
}

// knownGroups mirrors the group table of the OpenSSL 3.5 default provider
// (providers/common/capabilities.c), including the TLS versions each group
// is limited to, with the IANA name and code point of each group.
var knownGroups = []GroupInfo{
	// Deprecated curves, TLS 1.2 and earlier only (RFC 4492, RFC 8422).
	group("sect163k1", 0x0001, GroupKindClassical, 0, true, false),
	group("sect163r1", 0x0002, GroupKindClassical, 0, true, false),
	group("sect163r2", 0x0003, GroupKindClassical, 0, true, false),
	group("sect193r1", 0x0004, GroupKindClassical, 0, true, false),
	group("sect193r2", 0x0005, GroupKindClassical, 0, true, false),
	group("sect233k1", 0x0006, GroupKindClassical, 0, true, false),
	group("sect233r1", 0x0007, GroupKindClassical, 0, true, false),
	group("sect239k1", 0x0008, GroupKindClassical, 0, true, false),
	group("sect283k1", 0x0009, GroupKindClassical, 0, true, false),
	group("sect283r1", 0x000A, GroupKindClassical, 0, true, false),
	group("sect409k1", 0x000B, GroupKindClassical, 0, true, false),
	group("sect409r1", 0x000C, GroupKindClassical, 0, true, false),
	group("sect571k1", 0x000D, GroupKindClassical, 0, true, false),
	group("sect571r1", 0x000E, GroupKindClassical, 0, true, false),
	group("secp160k1", 0x000F, GroupKindClassical, 0, true, false),
	group("secp160r1", 0x0010, GroupKindClassical, 0, true, false),
	group("secp160r2", 0x0011, GroupKindClassical, 0, true, false),
	group("secp192k1", 0x0012, GroupKindClassical, 0, true, false),
	group("secp192r1", 0x0013, GroupKindClassical, 0, true, false),
	group("secp224k1", 0x0014, GroupKindClassical, 0, true, false),
	group("secp224r1", 0x0015, GroupKindClassical, 0, true, false),
	group("secp256k1", 0x0016, GroupKindClassical, 0, true, false),
	// Curves for all TLS versions.
	group("secp256r1", 0x0017, GroupKindClassical, 0, true, true),
	group("secp384r1", 0x0018, GroupKindClassical, 0, true, true),
	group("secp521r1", 0x0019, GroupKindClassical, 0, true, true),
	group("x25519", 0x001D, GroupKindClassical, 0, true, true),
	group("x448", 0x001E, GroupKindClassical, 0, true, true),
	// Brainpool curves: one code point for TLS 1.2 (RFC 7027), another for
	// TLS 1.3 (RFC 8734).
	group("brainpoolP256r1", 0x001A, GroupKindClassical, 0, true, false),
	group("brainpoolP384r1", 0x001B, GroupKindClassical, 0, true, false),
	group("brainpoolP512r1", 0x001C, GroupKindClassical, 0, true, false),
	group("brainpoolP256r1tls13", 0x001F, GroupKindClassical, 0, false, true),
	group("brainpoolP384r1tls13", 0x0020, GroupKindClassical, 0, false, true),
	group("brainpoolP512r1tls13", 0x0021, GroupKindClassical, 0, false, true),
	// Finite-field groups (RFC 7919). OpenSSL negotiates them in TLS 1.3
	// only; TLS 1.2 DHE suites use DH parameters instead.
	group("ffdhe2048", 0x0100, GroupKindClassical, 0, false, true),
	group("ffdhe3072", 0x0101, GroupKindClassical, 0, false, true),
	group("ffdhe4096", 0x0102, GroupKindClassical, 0, false, true),
	group("ffdhe6144", 0x0103, GroupKindClassical, 0, false, true),
	group("ffdhe8192", 0x0104, GroupKindClassical, 0, false, true),
	// ML-KEM and hybrid groups, TLS 1.3 only.
	group("MLKEM512", 0x0200, GroupKindPostQuantum, 1, false, true),
	group("MLKEM768", 0x0201, GroupKindPostQuantum, 3, false, true),
	group("MLKEM1024", 0x0202, GroupKindPostQuantum, 5, false, true),
	group("SecP256r1MLKEM768", 0x11EB, GroupKindHybrid, 3, false, true),
	group("X25519MLKEM768", 0x11EC, GroupKindHybrid, 3, false, true),
	group("SecP384r1MLKEM1024", 0x11ED, GroupKindHybrid, 5, false, true),
}

// groupAliases maps the other names OpenSSL 3.5 accepts for a group (its
// TLS aliases and the curve names it also matches) to the IANA name.
var groupAliases = map[string]string{
	"K-163":      "sect163k1",
	"B-163":      "sect163r2",
	"K-233":      "sect233k1",
	"B-233":      "sect233r1",
	"K-283":      "sect283k1",
	"B-283":      "sect283r1",
	"K-409":      "sect409k1",
	"B-409":      "sect409r1",
	"K-571":      "sect571k1",
	"B-571":      "sect571r1",
	"P-192":      "secp192r1",
	"prime192v1": "secp192r1",
	"P-224":      "secp224r1",
	"P-256":      "secp256r1",
	"prime256v1": "secp256r1",
	"P-384":      "secp384r1",
	"P-521":      "secp521r1",
}

const (
	// maxKeyShares is OpenSSL's limit on "*" groups (OPENSSL_CLIENT_MAX_KEY_SHARES).
	maxKeyShares = 4
	// maxGroupNameLength is the longest group name OpenSSL accepts
	// (GROUP_NAME_BUFFER_LENGTH minus the terminating NUL).
	maxGroupNameLength = 63
)

// defaultPseudoGroups are the names OpenSSL expands into a built-in list.
var defaultPseudoGroups = []string{"DEFAULT", "DEFAULT_SUITE_B"}

var groupsByLowerName = func() map[string]GroupInfo {
	m := make(map[string]GroupInfo, len(knownGroups)+len(groupAliases))
	for _, g := range knownGroups {
		m[strings.ToLower(g.Name)] = g
	}
	for alias, name := range groupAliases {
		g, ok := m[strings.ToLower(name)]
		if !ok {
			panic(fmt.Sprintf("tls: group alias %q points to unknown group %q", alias, name))
		}
		m[strings.ToLower(alias)] = g
	}
	return m
}()

// LookupGroup returns the group for a name OpenSSL accepts and whether the
// name is known. Names are matched case-insensitively, as OpenSSL 3.5 does;
// earlier OpenSSL versions match them case-sensitively.
func LookupGroup(name string) (GroupInfo, bool) {
	g, ok := groupsByLowerName[strings.ToLower(strings.TrimSpace(name))]
	return g, ok
}

// ConfiguredGroup is one entry of a configured group list.
type ConfiguredGroup struct {
	GroupInfo
	// Configured is the name as written in the configuration, without prefixes.
	Configured string
	// Known is false when the name is not in the group table. Name is then
	// the configured name and Kind is GroupKindUnknown.
	Known bool
	// Tuple is the 0-based index of the "/"-separated tuple the group is
	// written in. Unlike OpenSSL, empty tuples are not compacted away.
	Tuple int
	// KeyShare is set for a "*" prefix: a key share is sent for this group.
	KeyShare bool
	// Optional is set for a "?" prefix: the group is skipped if unsupported.
	Optional bool
}

// GroupList is a parsed OpenSSL group list.
type GroupList struct {
	// Groups are the configured groups in preference order. Duplicates and
	// groups removed with a "-" prefix are left out.
	Groups []ConfiguredGroup
	// Removed are the groups written with a "-" prefix, whether or not they
	// were in the list before.
	Removed []ConfiguredGroup
	// IncludesDefault is set when the list contains DEFAULT or
	// DEFAULT_SUITE_B. The groups these stand for depend on the OpenSSL
	// version and are not added to Groups.
	IncludesDefault bool
	// UnknownRequired are names that are not in the group table and have no
	// "?" prefix, including ones written with "-". OpenSSL's default provider
	// rejects such a list; a third-party provider may supply the group.
	UnknownRequired []string
	// UnknownOptional are names that are not in the group table and have a
	// "?" prefix. OpenSSL's default provider skips them; a third-party
	// provider such as oqsprovider may supply and negotiate them.
	UnknownOptional []string
	// SyntaxError is set when OpenSSL would reject the list as malformed.
	SyntaxError string
}

// Accurate reports whether the configured groups are exactly the groups a
// stock OpenSSL 3.5 (or later) default provider would use: the list is well
// formed, does not rely on a built-in DEFAULT list, and needs no group
// outside the table.
//
// It cannot tell what the configuration string alone does not say. OpenSSL
// 3.0 to 3.4 reject the "?", "*", "-" and "/" syntax and have no ML-KEM
// groups; FIPS and no-ec2m builds drop some curves; and a loaded provider
// can add the groups in UnknownOptional. A caller that knows the OpenSSL
// version, FIPS state or providers should check them before relying on
// this.
func (l GroupList) Accurate() bool {
	return l.SyntaxError == "" && !l.IncludesDefault && len(l.UnknownRequired) == 0
}

// HasPostQuantum reports whether any configured group is hybrid or
// post-quantum.
func (l GroupList) HasPostQuantum() bool {
	for _, g := range l.Groups {
		if g.Kind == GroupKindHybrid || g.Kind == GroupKindPostQuantum {
			return true
		}
	}
	return false
}

// ParseOpenSSLGroups parses the value of an OpenSSL "Groups" or "Curves"
// directive, nginx "ssl_ecdh_curve" or a similar setting.
//
// It follows the OpenSSL 3.5 syntax (SSL_CTX_set1_groups_list): groups
// separated by ":", tuples separated by "/", at most one each of the
// prefixes "?" (ignore if unknown), "*" (send a key share) and "-" (remove
// from the list), and the DEFAULT and DEFAULT_SUITE_B pseudo-groups, which
// take only a "*" prefix. Lists in the older plain colon-separated form
// parse as a single tuple. An empty value is an empty list.
//
// nginx's "auto" value for ssl_ecdh_curve means OpenSSL's defaults; callers
// reading nginx configuration should treat it like DEFAULT before calling
// this function.
func ParseOpenSSLGroups(value string) GroupList {
	var list GroupList
	if strings.TrimSpace(value) == "" {
		return list
	}
	fail := func(format string, args ...any) {
		if list.SyntaxError == "" {
			list.SyntaxError = fmt.Sprintf(format, args...)
		}
	}
	seen := make(map[string]bool)

	for tupleIndex, tuple := range strings.Split(value, "/") {
		if strings.TrimSpace(tuple) == "" {
			fail("empty tuple %d", tupleIndex)
			continue
		}
		for _, element := range strings.Split(tuple, ":") {
			element = strings.TrimSpace(element)
			if element == "" {
				fail("empty group in tuple %d", tupleIndex)
				continue
			}

			name := element
			optional, keyShare, remove := false, false, false
		prefixes:
			for len(name) > 0 {
				var flag *bool
				switch name[0] {
				case '?':
					flag = &optional
				case '*':
					flag = &keyShare
				case '-':
					flag = &remove
				default:
					break prefixes
				}
				if *flag {
					fail("repeated %q prefix in %q", name[0], element)
				}
				*flag = true
				name = name[1:]
			}
			if name == "" {
				fail("prefix without a group name in %q", element)
				continue
			}
			if len(name) > maxGroupNameLength {
				fail("group name longer than %d characters in %q", maxGroupNameLength, element)
				continue
			}

			if isDefaultPseudoGroup(name) {
				if optional || remove {
					fail("only the \"*\" prefix is allowed before %s", name)
					continue
				}
				list.IncludesDefault = true
				continue
			}

			entry := ConfiguredGroup{
				Configured: name,
				Tuple:      tupleIndex,
				KeyShare:   keyShare,
				Optional:   optional,
			}
			// OpenSSL looks the name up as written after the prefixes, so a
			// space there makes it an unknown name.
			if info, ok := groupsByLowerName[strings.ToLower(name)]; ok {
				entry.GroupInfo = info
				entry.Known = true
			} else {
				entry.GroupInfo = GroupInfo{Name: name, Kind: GroupKindUnknown}
				if optional {
					list.UnknownOptional = append(list.UnknownOptional, name)
				} else {
					list.UnknownRequired = append(list.UnknownRequired, name)
				}
			}
			key := strings.ToLower(entry.Name)

			if remove {
				list.Removed = append(list.Removed, entry)
				if seen[key] {
					delete(seen, key)
					kept := list.Groups[:0]
					for _, g := range list.Groups {
						if strings.ToLower(g.Name) != key {
							kept = append(kept, g)
						}
					}
					list.Groups = kept
				}
				continue
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			list.Groups = append(list.Groups, entry)
		}
	}
	// OpenSSL checks the key share limit after removals, on the final list.
	keyShares := 0
	for _, g := range list.Groups {
		if g.KeyShare && g.Known {
			keyShares++
		}
	}
	if keyShares > maxKeyShares {
		fail("more than %d key shares", maxKeyShares)
	}
	return list
}

func isDefaultPseudoGroup(name string) bool {
	for _, d := range defaultPseudoGroups {
		if strings.EqualFold(name, d) {
			return true
		}
	}
	return false
}
