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
	Codepoint uint16 // IANA codepoint, e.g. 0x11EC
	Kind      GroupKind
	// NISTLevel is the NIST post-quantum security category of the ML-KEM
	// part (1, 3 or 5). It is 0 for classical groups.
	NISTLevel int
}

var knownGroups = []GroupInfo{
	{Name: "secp256r1", Codepoint: 0x0017, Kind: GroupKindClassical},
	{Name: "secp384r1", Codepoint: 0x0018, Kind: GroupKindClassical},
	{Name: "secp521r1", Codepoint: 0x0019, Kind: GroupKindClassical},
	{Name: "brainpoolP256r1", Codepoint: 0x001A, Kind: GroupKindClassical},
	{Name: "brainpoolP384r1", Codepoint: 0x001B, Kind: GroupKindClassical},
	{Name: "brainpoolP512r1", Codepoint: 0x001C, Kind: GroupKindClassical},
	{Name: "x25519", Codepoint: 0x001D, Kind: GroupKindClassical},
	{Name: "x448", Codepoint: 0x001E, Kind: GroupKindClassical},
	{Name: "brainpoolP256r1tls13", Codepoint: 0x001F, Kind: GroupKindClassical},
	{Name: "brainpoolP384r1tls13", Codepoint: 0x0020, Kind: GroupKindClassical},
	{Name: "brainpoolP512r1tls13", Codepoint: 0x0021, Kind: GroupKindClassical},
	{Name: "ffdhe2048", Codepoint: 0x0100, Kind: GroupKindClassical},
	{Name: "ffdhe3072", Codepoint: 0x0101, Kind: GroupKindClassical},
	{Name: "ffdhe4096", Codepoint: 0x0102, Kind: GroupKindClassical},
	{Name: "ffdhe6144", Codepoint: 0x0103, Kind: GroupKindClassical},
	{Name: "ffdhe8192", Codepoint: 0x0104, Kind: GroupKindClassical},
	{Name: "MLKEM512", Codepoint: 0x0200, Kind: GroupKindPostQuantum, NISTLevel: 1},
	{Name: "MLKEM768", Codepoint: 0x0201, Kind: GroupKindPostQuantum, NISTLevel: 3},
	{Name: "MLKEM1024", Codepoint: 0x0202, Kind: GroupKindPostQuantum, NISTLevel: 5},
	{Name: "SecP256r1MLKEM768", Codepoint: 0x11EB, Kind: GroupKindHybrid, NISTLevel: 3},
	{Name: "X25519MLKEM768", Codepoint: 0x11EC, Kind: GroupKindHybrid, NISTLevel: 3},
	{Name: "SecP384r1MLKEM1024", Codepoint: 0x11ED, Kind: GroupKindHybrid, NISTLevel: 5},
}

// groupAliases maps the lower-cased names OpenSSL accepts that differ from
// the IANA name to the IANA name.
var groupAliases = map[string]string{
	"p-256":      "secp256r1",
	"prime256v1": "secp256r1",
	"p-384":      "secp384r1",
	"p-521":      "secp521r1",
}

var groupsByLowerName = func() map[string]GroupInfo {
	m := make(map[string]GroupInfo, len(knownGroups)+len(groupAliases))
	for _, g := range knownGroups {
		m[strings.ToLower(g.Name)] = g
	}
	for alias, name := range groupAliases {
		m[alias] = m[strings.ToLower(name)]
	}
	return m
}()

// LookupGroup returns the group for a name OpenSSL accepts, matched
// case-insensitively, and whether the name is known.
func LookupGroup(name string) (GroupInfo, bool) {
	g, ok := groupsByLowerName[strings.ToLower(strings.TrimSpace(name))]
	return g, ok
}

// ConfiguredGroup is one entry of a configured group list.
type ConfiguredGroup struct {
	GroupInfo
	// Configured is the name as written in the configuration, without prefixes.
	Configured string
	// Known is false when the name is not in the IANA registry table above.
	// Name is then the configured name and Kind is GroupKindUnknown.
	Known bool
	// Tuple is the 0-based index of the "/"-separated tuple the group is in.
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
	// Removed are the groups named with a "-" prefix.
	Removed []ConfiguredGroup
	// IncludesDefault is set when the list contains the DEFAULT keyword. The
	// groups DEFAULT stands for depend on the OpenSSL version and are not
	// added to Groups.
	IncludesDefault bool
}

// ParseOpenSSLGroups parses the value of an OpenSSL "Groups" or "Curves"
// directive, nginx "ssl_ecdh_curve" or a similar setting.
//
// It reads the syntax OpenSSL 3.5 accepts: groups separated by ":",
// tuples separated by "/", the prefixes "?" (ignore if unknown), "*"
// (send a key share) and "-" (remove from the list), and the DEFAULT
// keyword. Lists in the older plain colon-separated form parse as a single
// tuple.
func ParseOpenSSLGroups(value string) GroupList {
	var list GroupList
	seen := make(map[string]bool)

	for tupleIndex, tuple := range strings.Split(value, "/") {
		for _, token := range strings.Split(tuple, ":") {
			token = strings.TrimSpace(token)
			optional, keyShare, remove := false, false, false
		prefixes:
			for len(token) > 0 {
				switch token[0] {
				case '?':
					optional = true
				case '*':
					keyShare = true
				case '-':
					remove = true
				default:
					break prefixes
				}
				token = token[1:]
			}
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			if strings.EqualFold(token, "DEFAULT") {
				if !remove {
					list.IncludesDefault = true
				}
				continue
			}

			entry := ConfiguredGroup{
				Configured: token,
				Tuple:      tupleIndex,
				KeyShare:   keyShare,
				Optional:   optional,
			}
			if info, ok := LookupGroup(token); ok {
				entry.GroupInfo = info
				entry.Known = true
			} else {
				entry.GroupInfo = GroupInfo{Name: token, Kind: GroupKindUnknown}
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
	return list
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
